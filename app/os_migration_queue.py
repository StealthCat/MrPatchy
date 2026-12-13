"""Report-only fleet queue of servers whose verified OS release needs migrating (#1948).

``os_lifecycle.evaluate`` reports each server's reviewed vendor lifecycle and
``os_lifecycle_notifications`` tells administrators when one crosses a
boundary, but there was no fleet view of what needs migrating. This module
builds one from stored state only:

* the queue lists enabled servers whose verified release has **ended**, has
  **passed standard support** (Ubuntu Pro or Debian LTS phases, including
  Debian LTS with unverified architecture), or is still covered but inside the
  administrator's ``os_lifecycle_warning_days`` window;
* a separate **needs evidence** list holds servers with missing, stale,
  malformed, unmatched or unsupported-distribution inventory. These are never
  presented as safe or as "not needing migration".

Each queue row carries the reviewed catalog release, phase, deadline, days
remaining and the candidate supported release path from the release-upgrade
planner's ``TRANSITIONS`` table (``app/releases.py`` plans exactly those
paths), or ``None`` ("none known").

Reads are bounded: only ``os``, ``architecture`` and ``collected`` are
extracted from each stored inventory in SQL, plus the compact per-server
``os-upgrade`` summary that ingestion already maintains. Full inventories are
never loaded. The derivative (Raspberry Pi) check comes from that summary's
detected status; a summary that cannot rule a derivative out, or that describes
a different inventory collection, sends the server to the needs-evidence list.

Rows also carry the server's descriptive asset metadata (owner, site,
criticality, environment) so the same queue can be grouped by owner, site or
criticality (#2341). Metadata that fails validation is reported as invalid and
grouped as unassigned; it is never guessed.

Nothing here contacts a server or starts, schedules, authorizes or changes an
upgrade.
"""
from datetime import date, datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import defer

from . import asset_groups, os_lifecycle, os_lifecycle_notifications, os_upgrade
from .db import Host, Setting
from target import release as release_rules

MAX_LIMIT = 200
DEFAULT_LIMIT = 50
# SQLite's JSON extraction rounds doubles to 15 significant digits; a summary of
# the same collection still matches within a millisecond.
COLLECTED_TOLERANCE = 0.001
PI_MESSAGE_PREFIX = 'Raspberry Pi OS major upgrades'

GROUP_BY = ('release', 'owner', 'site', 'criticality')
UNASSIGNED_LABELS = {'owner': 'No owner assigned', 'site': 'No site assigned',
                     'criticality': 'No criticality assigned'}
ASSET_FIELDS = ('owner', 'site', 'criticality', 'environment')

PHASE_LABELS = {
    'ended': 'Vendor support ended',
    'subscription_required': 'Standard support ended; Ubuntu Pro entitlement not observed',
    'debian_lts': 'Standard support ended; Debian LTS',
    'architecture_unverified': 'Standard support ended; Debian LTS eligibility unverified',
    'maintenance_ending': 'Security maintenance ending soon',
    'ending_soon': 'Standard support ending soon',
    'lts_ending_soon': 'Debian LTS ending soon',
}
EVIDENCE_REASONS = {
    'missing_inventory': 'No usable operating-system inventory has been collected.',
    'stale_inventory': 'The stored inventory is stale or has an invalid collection time; refresh it before relying on lifecycle status.',
    'unsupported_distribution': 'No reviewed lifecycle mapping exists for this distribution or derivative.',
    'unknown_release': 'This exact release is not in the reviewed lifecycle catalog.',
    'invalid_inventory': 'Distribution provenance cannot be verified from the stored inventory.',
    'derivative_unverified': 'The stored inventory summary cannot rule out a vendor derivative; await an inventory refresh.',
}


def _summary_derivative(summary, collected):
    """Return True (derivative), False (verified not a derivative) or None (cannot tell)."""
    if (not isinstance(summary, dict) or type(summary.get('version')) is not int or summary['version'] != 1
            or summary.get('valid') is not True):
        return None
    stored = os_upgrade._timestamp(summary.get('collected'))
    if stored is None or isinstance(collected, bool) or not isinstance(collected, (int, float)) or abs(stored - collected) > COLLECTED_TOLERANCE:
        return None
    detected = summary.get('detected')
    if not isinstance(detected, dict) or detected.get('status') not in ('available', 'supported', 'unsupported', 'unknown'):
        return None
    if detected['status'] == 'unknown':
        return None
    message = detected.get('message')
    if detected['status'] == 'unsupported':
        if not isinstance(message, str):
            return None
        return message.startswith(PI_MESSAGE_PREFIX)
    return False


def _candidate(distro, version, today):
    pair = release_rules.TRANSITIONS.get(distro, {}).get(version)
    if not pair:
        return None
    # The planner's adjacency table cannot establish ongoing target support.
    target = os_lifecycle.CATALOG.get((distro, pair[0]))
    if not target or today > date.fromisoformat(target['extended'] or target['standard']):
        return None
    return {'distribution': distro, 'version': pair[0], 'suite': pair[2],
            'label': target['label'], 'method': 'reviewed release plan',
            'conditional': today > date.fromisoformat(target['standard'])}


def classify(inventory, summary, now, max_age_seconds, warning_days):
    """Return ``('queue', row)``, ``('evidence', row)`` or ``(None, None)`` for one enabled server."""
    collected = inventory.get('collected')
    derivative = _summary_derivative(summary, collected)
    distro = os_lifecycle._parse_os_release(inventory.get('os')).get('ID', '')
    if derivative and distro in ('ubuntu', 'debian'):
        # Raspberry Pi OS reports ID=debian/ubuntu; vendor lifecycle never applies to it.
        return 'evidence', {'coverage': 'unsupported_distribution', 'vendor': None, 'release': None,
                            'observed_at': os_upgrade._timestamp(collected),
                            'reason': 'Raspberry Pi vendor inventory does not establish Debian or Ubuntu lifecycle coverage.'}
    probe = dict(inventory, status='', files={})
    assessment = os_lifecycle.evaluate(probe, now, max_age_seconds)
    state, coverage = assessment.get('state'), assessment.get('coverage')
    if state != 'unknown' or coverage == 'architecture_unverified':
        if derivative is None and distro in ('debian', 'ubuntu'):
            return 'evidence', {'coverage': 'derivative_unverified', 'vendor': assessment.get('vendor'),
                                'release': assessment.get('release'), 'observed_at': assessment.get('observed_at'),
                                'reason': EVIDENCE_REASONS['derivative_unverified']}
    if state == 'unknown' and coverage != 'architecture_unverified':
        return 'evidence', {'coverage': coverage, 'vendor': assessment.get('vendor'),
                            'release': assessment.get('release'), 'observed_at': assessment.get('observed_at'),
                            'reason': EVIDENCE_REASONS.get(coverage, assessment.get('message'))}
    today = datetime.fromtimestamp(now, timezone.utc).date()
    if state == 'ended':
        phase, deadline = 'ended', assessment['extended_until'] or assessment['standard_until']
    elif state == 'extended':
        # A conditional subscription date is not a verified support deadline.
        phase = coverage
        deadline = assessment['standard_until'] if coverage == 'subscription_required' else assessment['extended_until']
        if coverage == 'debian_lts' and os_lifecycle_notifications._upcoming(assessment, now, warning_days):
            phase = 'lts_ending_soon'
    elif coverage == 'architecture_unverified':
        # LTS eligibility is unverified, so the deadline is the end of standard support, not of LTS.
        phase, deadline = 'architecture_unverified', assessment['standard_until']
    else:
        boundary = os_lifecycle_notifications._upcoming(assessment, now, warning_days)
        if not boundary:
            return None, None
        phase = 'maintenance_ending' if state == 'maintenance' else 'ending_soon'
        deadline = boundary
    candidate = _candidate(distro, assessment['release'], today)
    prerequisites = ['offer', 'review'] if candidate else ['no_path']
    if candidate and candidate['conditional']:
        prerequisites.insert(0, 'target_coverage')
    if coverage == 'subscription_required':
        prerequisites.insert(0, 'entitlement')
    if coverage == 'architecture_unverified':
        prerequisites.insert(0, 'architecture')
    return 'queue', {
        'vendor': assessment['vendor'], 'release': assessment['release'], 'label': assessment['label'],
        'phase': phase, 'phase_label': PHASE_LABELS[phase], 'state': state, 'coverage': coverage,
        'standard_until': assessment['standard_until'], 'extended_until': assessment['extended_until'],
        'deadline': deadline, 'days_remaining': (date.fromisoformat(deadline) - today).days,
        'candidate': candidate, 'prerequisites': prerequisites,
        'coverage_gaps': assessment.get('coverage_gaps', []), 'observed_at': assessment.get('observed_at'),
        'source': assessment.get('source'),
    }


def _page(items, limit, offset):
    return items[offset:offset + limit]


def _asset(value):
    """Return the descriptive metadata for one row; invalid stored metadata is never guessed."""
    try:
        asset = asset_groups.normalize_asset(value or {})
    except ValueError:
        return {**{field: '' for field in ASSET_FIELDS}, 'asset_valid': False}
    return {**{field: asset[field] for field in ASSET_FIELDS}, 'asset_valid': True}


def _group_key(row, group_by):
    """Sort key placing each group contiguously; unassigned groups sort last."""
    value = row[group_by]
    if group_by == 'criticality':
        rank = (len(asset_groups.CRITICALITIES) - asset_groups.CRITICALITIES.index(value)) if value else 99
        return (rank, value)
    return (0 if value else 1, value.casefold(), value)


def _groups(rows, group_by='release'):
    groups = {}
    for row in rows:
        if group_by == 'release':
            key = (row['vendor'], row['release'])
            group = groups.setdefault(key, {'vendor': row['vendor'], 'release': row['release'], 'label': row['label'],
                                            'deadline': row['deadline'], 'candidate': row['candidate'], 'servers': []})
        else:
            value = row[group_by]
            group = groups.setdefault(value, {'group_by': group_by, 'value': value or None, 'assigned': bool(value),
                                              'label': value or UNASSIGNED_LABELS[group_by],
                                              'deadline': row['deadline'], 'releases': [], 'servers': []})
            if row['label'] not in group['releases']:
                group['releases'].append(row['label'])
        group['deadline'] = min(group['deadline'], row['deadline'])
        group['servers'].append(row)
    return list(groups.values())


def build(session, now, max_age_seconds, warning_days, *, limit=DEFAULT_LIMIT, offset=0,
          evidence_limit=DEFAULT_LIMIT, evidence_offset=0, group_by='release'):
    """Return the bounded report-only queue for enabled, non-deleted, enrolled servers."""
    if group_by not in GROUP_BY:
        raise ValueError('group_by must be one of ' + ', '.join(GROUP_BY))
    limit, evidence_limit = max(1, min(int(limit), MAX_LIMIT)), max(1, min(int(evidence_limit), MAX_LIMIT))
    offset, evidence_offset = max(0, int(offset)), max(0, int(evidence_offset))
    days = os_lifecycle_notifications.warning_days(warning_days)
    rows = session.execute(
        select(Host, Host.inventory['os'], Host.inventory['architecture'], Host.inventory['collected'], Setting.value)
        .outerjoin(Setting, Setting.key == os_upgrade.PREFIX + Host.id)
        .options(defer(Host.inventory), defer(Host.telemetry), defer(Host.baseline))
        .where(Host.enabled == True, Host.deleted_at == 0, Host.state != 'enrolling')  # noqa: E712
        .order_by(Host.name, Host.id)).all()
    queue, evidence = [], []
    for host, os_text, architecture, collected, summary in rows:
        inventory = {'os': os_text, 'architecture': architecture, 'collected': collected}
        kind, item = classify(inventory, summary, now, max_age_seconds, days)
        if not kind:
            continue
        if kind == 'queue' and host.state != 'online':
            item['prerequisites'].insert(0, 'contact')
        item = {'host_id': host.id, 'name': host.name, 'state_seen': host.state, 'last_seen': host.last_seen,
                **item, **_asset(host.asset)}
        (queue if kind == 'queue' else evidence).append(item)
    queue.sort(key=lambda row: (row['deadline'], row['vendor'], row['release'], row['name'], row['host_id']))
    if group_by != 'release':
        # Stable sort: groups stay contiguous across pages and keep deadline order inside each group.
        queue.sort(key=lambda row: _group_key(row, group_by))
    evidence.sort(key=lambda row: (row['coverage'], row['name'], row['host_id']))
    page = _page(queue, limit, offset)
    return {
        'generated_at': now, 'warning_days': days, 'catalog_reviewed': os_lifecycle.CATALOG_REVIEWED,
        'catalog_revision': os_lifecycle.CATALOG_REVISION,
        'total': len(queue), 'limit': limit, 'offset': offset, 'group_by': group_by, 'groups': _groups(page, group_by),
        'needs_evidence': {'total': len(evidence), 'limit': evidence_limit, 'offset': evidence_offset,
                           'items': _page(evidence, evidence_limit, evidence_offset)},
        'report_only': True,
    }
