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

PREVIEW_VERSION = 2
MEMBERSHIP_SOURCES = {'site': 'asset_catalog', 'service': 'asset_catalog'}


def _membership(server):
    asset = server.get('asset')
    membership, gaps = {}, {}
    for scope in MEMBERSHIP_SOURCES:
        value = asset.get(scope) if isinstance(asset, dict) else None
        membership[scope] = None
        if not isinstance(value, str) or not value.strip():
            gaps[scope] = scope + '_missing'
        elif not rollout_rings._NAME.fullmatch(value.strip()):
            gaps[scope] = scope + '_name_unsupported'
        else:
            membership[scope] = value.strip()
    return membership, gaps


def _resolve(entry, by_id, by_name):
    if entry in by_id:
        return [by_id[entry]]
    return by_name.get(entry, [])


def availability(server, now):
    """Classify contact and holds independently of application health."""
    if server.get('held') is True:
        return 'operation_or_response_hold'
    if server.get('held') is not False:
        return 'hold_unknown'
    if server.get('state') != 'online':
        return 'not_online'
    seen = server.get('last_seen')
    if type(seen) not in (int, float) or not 0 < seen <= now or now - seen > 120:
        return 'stale_contact'
    return None


def preview(record, servers, *, now):
    """Return the preview for a stored ``record`` (id, name, revision, definition).

    Each server carries id, name, enabled, deleted, asset, state, last_seen and held.
    The caller supplies the controller clock in epoch seconds.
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

    unavailable = {sid: reason for sid, server in current.items()
                   if (reason := availability(server, now)) is not None}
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
        down = [sid for sid in members if sid in unavailable]
        remaining = max(0, budget - len(down))
        violations = []
        for ring in rings:
            in_group = [t['server_id'] for t in ring['targets'] if t['membership'][scope] == name]
            if in_group and remaining == 0:
                violations.append({'ring': ring['name'], 'servers': in_group,
                                   'reason': 'No remaining capacity for a targeted member'})
        if len(down) > budget and not violations:
            violations.append({'ring': 'fleet', 'servers': down, 'reason': 'Existing outages exceed the limit'})
        if violations:
            status = 'violation'
        elif unknown:
            status = 'unverified'
        else:
            status = 'satisfied'
        limits.append({'scope': scope, 'name': name, 'max_unavailable': budget, 'status': status,
                       'unavailable': down, 'remaining': None if unknown else remaining,
                       'membership_source': MEMBERSHIP_SOURCES[scope], 'members': members,
                       'unknown_membership': unknown, 'violations': violations})

    scopes = {limit['scope'] for limit in limits}
    blockers = []
    if targeted.intersection(unavailable):
        blockers.append('A target has an active hold, missing contact or an offline state')
    relevant = targeted.union(*(limit['members'] for limit in limits))
    affected = {sid: unavailable[sid] for sid in sorted(relevant.intersection(unavailable))}
    if any(not ring['targets'] for ring in rings):
        blockers.append('A ring has no current enabled target')
    if excluded:
        blockers.append('Some ring entries are excluded')
    if any(limit['status'] != 'satisfied' for limit in limits):
        blockers.append('Some availability limits are violated or unverified')

    body = {'preview_version': PREVIEW_VERSION, 'definition_id': record['id'],
            'definition_revision': record['revision'], 'definition': definition,
            'rings': [{'name': r['name'], 'targets': [t['server_id'] for t in r['targets']]} for r in rings],
            'availability_members': memberships, 'unavailable': affected, 'excluded': excluded, 'limits': limits}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {'definition_id': record['id'], 'definition_name': record['name'],
            'definition_revision': record['revision'], 'preview_version': PREVIEW_VERSION,
            'digest': digest, 'rings': rings, 'excluded': excluded, 'limits': limits,
            'unknown_membership_servers': sorted(sid for sid, info in memberships.items()
                                                 if scopes & set(info['gaps'])),
            'current_server_count': len(memberships), 'blockers': blockers,
            'unavailable': affected, 'plannable': not blockers, 'read_only': True}
