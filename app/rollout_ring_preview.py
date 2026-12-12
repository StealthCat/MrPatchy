"""Read-only preview of a saved rollout ring definition against the current fleet.

Pure: callers pass the stored definition and a snapshot of server rows. Nothing
here queues, schedules or approves work. A ring entry targets a server only when
it names exactly one current enabled server (by ID, or by a unique exact name).
Disabled, deleted, unknown and ambiguous entries are listed separately and never
targeted. A limit is reported satisfied only when every relevant membership is
known; missing membership makes it ``unverified`` rather than satisfied.
"""
import hashlib
import json

from . import rollout_rings

PREVIEW_VERSION = 1
# The asset catalog records a site per server. No canonical per-server service
# membership exists yet, so service limits can never be verified by this preview.
MEMBERSHIP_SOURCES = {'site': 'asset_catalog', 'service': None}


def _site(asset):
    value = asset.get('site') if isinstance(asset, dict) else None
    if not isinstance(value, str) or not value.strip():
        return None, 'site_missing'
    value = value.strip()
    if not rollout_rings._NAME.fullmatch(value):
        return None, 'site_name_unsupported'
    return value, None


def _membership(server):
    site, site_gap = _site(server.get('asset'))
    gaps = {'service': 'service_membership_unavailable'}
    if site_gap:
        gaps['site'] = site_gap
    return {'site': site, 'service': None}, gaps


def _resolve(entry, by_id, by_name):
    if entry in by_id:
        return [by_id[entry]]
    return by_name.get(entry, [])


def preview(record, servers):
    """Return the preview for a stored ``record`` (id, name, revision, definition).

    ``servers`` is an iterable of dicts with id, name, enabled, deleted and asset.
    """
    definition = rollout_rings.validate(record['definition'])
    by_id, by_name = {}, {}
    for server in servers:
        by_id[server['id']] = server
        by_name.setdefault(server['name'], []).append(server)
    current = {server['id']: server for server in by_id.values() if not server['deleted'] and server['enabled']}
    memberships = {}
    for server_id in sorted(current):
        membership, gaps = _membership(current[server_id])
        memberships[server_id] = {'membership': membership, 'gaps': gaps}

    rings, excluded, targeted = [], [], set()
    for ring in definition['rings']:
        targets = []
        for entry in ring['hosts']:
            matches = _resolve(entry, by_id, by_name)
            live = [m for m in matches if not m['deleted']]
            if not matches:
                reason, server = 'not_found', None
            elif len(live) > 1:
                reason, server = 'ambiguous', None
            elif not live:
                # Host names are not unique: name a deleted server only when exactly
                # one matches, so identical fleet data always yields one digest.
                reason, server = 'deleted', matches[0] if len(matches) == 1 else None
            elif not live[0]['enabled']:
                reason, server = 'disabled', live[0]
            else:
                reason, server = None, live[0]
            if reason:
                excluded.append({'ring': ring['name'], 'entry': entry, 'reason': reason,
                                 'server_id': server['id'] if server else None,
                                 'server_name': server['name'] if server else None})
                continue
            if server['id'] in targeted:
                # Two entries (an ID and a name) resolve to one server: target it once.
                excluded.append({'ring': ring['name'], 'entry': entry, 'reason': 'duplicate_server',
                                 'server_id': server['id'], 'server_name': server['name']})
                continue
            targeted.add(server['id'])
            info = memberships[server['id']]
            targets.append({'entry': entry, 'server_id': server['id'], 'server_name': server['name'],
                            'membership': info['membership'], 'gaps': info['gaps']})
        rings.append({'name': ring['name'], 'canary': ring['canary'], 'max_parallel': ring['max_parallel'],
                      'soak_seconds': ring['soak_seconds'], 'max_failures': ring['max_failures'],
                      'targets': targets})

    limits = []
    for limit in definition['limits']:
        scope, name, budget = limit['scope'], limit['name'], limit['max_unavailable']
        members = sorted(sid for sid, info in memberships.items() if info['membership'][scope] == name)
        unknown = sorted(sid for sid, info in memberships.items() if scope in info['gaps'])
        violations = []
        for ring in rings:
            in_group = [t['server_id'] for t in ring['targets'] if t['membership'][scope] == name]
            if in_group and budget == 0:
                violations.append({'ring': ring['name'], 'servers': in_group,
                                   'reason': 'max_unavailable 0 blocks every targeted member'})
        if violations:
            status = 'violation'
        elif unknown:
            status = 'unverified'
        else:
            status = 'satisfied'
        limits.append({'scope': scope, 'name': name, 'max_unavailable': budget, 'status': status,
                       'membership_source': MEMBERSHIP_SOURCES[scope], 'members': members,
                       'unknown_membership': unknown, 'violations': violations})

    scopes = {limit['scope'] for limit in limits}
    blockers = []
    if any(not ring['targets'] for ring in rings):
        blockers.append('A ring has no current enabled target')
    if excluded:
        blockers.append('Some ring entries are excluded')
    if any(limit['status'] != 'satisfied' for limit in limits):
        blockers.append('Some availability limits are violated or unverified')

    body = {'preview_version': PREVIEW_VERSION, 'definition_id': record['id'],
            'definition_revision': record['revision'], 'definition': definition,
            'rings': [{'name': r['name'], 'targets': [t['server_id'] for t in r['targets']]} for r in rings],
            'availability_members': memberships, 'excluded': excluded, 'limits': limits}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'definition_id': record['id'], 'definition_name': record['name'],
            'definition_revision': record['revision'], 'preview_version': PREVIEW_VERSION,
            'digest': digest, 'rings': rings, 'excluded': excluded, 'limits': limits,
            'unknown_membership_servers': sorted(sid for sid, info in memberships.items()
                                                 if scopes & set(info['gaps'])),
            'current_server_count': len(memberships), 'blockers': blockers,
            'plannable': not blockers, 'read_only': True}
