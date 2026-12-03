"""Read-only host placement of registered controllers and workers (issue #1966, part of roadmap #444).

A host identity comes only from the optional MRPATCHY_HOST_ID that a process declares in its own registration.
It is recorded as declared and never verified: no hostname, IP address, Docker socket or host command is used.
Components without a declared identity are unknown, stale or stopped registrations are stale, and none of these
is ever counted as an independent host. Placement goes through the pure deployment_topology.classify contract,
so declared placement can never become proof of a separate failure domain.
"""
import os
import re
import time

from . import deployment_topology

HOST_ENV = 'MRPATCHY_HOST_ID'
HOST_PATTERN = r'[A-Za-z0-9_.:-]{1,64}'
ACTIVE_STATES = ('reporting', 'draining', 'drained', 'version_mismatch')
MAX_PER_KIND = 500  # bounded read: at most 10 registry pages per component kind
PARTIAL_GAP = ('Placement is partial: not every retained registration was read, so host and co-location counts '
               'cover only the listed components and are not fleet totals.')
GAPS = [
    'Host identity is declared by each process through MRPATCHY_HOST_ID; it is never verified.',
    'Declared placement is not proof of independent failure domains, so no component is counted as host-redundant.',
    'Hostname and IP address matches are not used as evidence of placement.',
]


def configured_host():
    """Return the declared host identity for this process, None when unset; reject malformed values at startup."""
    value = os.getenv(HOST_ENV, '').strip()
    if not value:
        return None
    if not re.fullmatch(HOST_PATTERN, value):
        raise ValueError(HOST_ENV + ' must use 1-64 letters, numbers, dot, underscore, colon or hyphen')
    return value


def clean_host(value):
    """Sanitize a stored host identity for display; anything malformed reads as missing."""
    return value if isinstance(value, str) and re.fullmatch(HOST_PATTERN, value) else None


def build(controllers, workers, now, fresh_seconds=deployment_topology.FRESH_SECONDS, coverage=None):
    """Pure placement from registry items; kept separate so tests can cover every case without a database.

    coverage maps 'controllers'/'workers' to whether every retained registration of that kind was read. A kind
    that is missing from coverage is treated as complete only when the caller passed no coverage at all.
    """
    coverage = {'controllers': True, 'workers': True} if coverage is None else coverage
    complete = {kind: coverage.get(kind) is True for kind in ('controllers', 'workers')}
    components = []
    registry = {}
    for kind, items in (('controller', controllers), ('worker', workers)):
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get('id'), str):
                continue
            cid = kind + ':' + item['id']
            if cid in registry:
                continue
            host = clean_host(item.get('host_identity'))
            heartbeat = item.get('heartbeat')
            components.append({'id': cid, 'kind': kind, 'host_identity': host, 'source': 'config', 'confidence': 'declared',
                               'observed_at': heartbeat if heartbeat is not None else float('nan')})
            registry[cid] = {'id': item['id'], 'kind': kind, 'role': item.get('role') or kind, 'host_identity': host,
                             'registry_state': item.get('state')}
    rows = deployment_topology.classify(components, now, fresh_seconds)
    placed = []
    for row in rows:
        entry = dict(registry[row['id']])
        if entry['host_identity'] is None:
            state = 'unknown'
        elif row['state'] == 'stale' or entry['registry_state'] not in ACTIVE_STATES:
            state = 'stale'
        elif row['state'] == 'unknown':
            state = 'unknown'
        else:
            # classify reports a fresh declared observation as 'unverified'; it is never 'verified'.
            state = 'declared'
        entry['state'] = state
        placed.append(entry)
    hosts = {}
    for entry in placed:
        if entry['state'] == 'declared':
            hosts.setdefault(entry['host_identity'], []).append(entry)
    for entry in placed:
        peers = hosts.get(entry['host_identity'], []) if entry['state'] == 'declared' else []
        entry['co_located_with'] = sorted(p['kind'] + ':' + p['id'] for p in peers if p is not entry)
        entry['co_located'] = bool(entry['co_located_with'])
    groups = [{'host_identity': host, 'components': sorted(e['kind'] + ':' + e['id'] for e in members),
               'co_located': len(members) > 1} for host, members in sorted(hosts.items())]

    def counts(kind):
        members = [e for e in placed if e['kind'] == kind]
        return {'declared_hosts': len({e['host_identity'] for e in members if e['state'] == 'declared'}),
                'declared': sum(e['state'] == 'declared' for e in members),
                'unknown': sum(e['state'] == 'unknown' for e in members),
                'stale': sum(e['state'] == 'stale' for e in members),
                'listed': len(members), 'complete': complete[kind + 's']}

    whole = all(complete.values())
    return {
        'source': 'declared',
        'verified_independent': False,
        'complete': whole,
        'components': sorted(placed, key=lambda e: (e['kind'], e['id'])),
        'hosts': groups,
        'counts': {'controllers': counts('controller'), 'workers': counts('worker')},
        'gaps': GAPS if whole else GAPS + [PARTIAL_GAP],
    }


def collect(page, now, limit=MAX_PER_KIND):
    """Read registry pages until exhausted or the bound is reached; return (items, complete).

    A registry that reports a truncated scan, an unexpected page shape, or more rows past the bound is incomplete.
    """
    items, offset, complete = [], 0, True
    while True:
        data = page(offset, now)
        batch = data.get('items') if isinstance(data, dict) else None
        if not isinstance(batch, list):
            return items, False
        if data.get('truncated'):
            complete = False
        items.extend(batch)
        offset += len(batch)
        if not data.get('more'):
            return items, complete
        if not batch or offset >= limit:
            return items, False


def summary(now=None):
    from . import controller_registry, worker_registry

    now = time.time() if now is None else now
    controllers, controllers_complete = collect(controller_registry.page, now)
    workers, workers_complete = collect(worker_registry.page, now)
    return build(controllers, workers, now, worker_registry.FRESH_SECONDS,
                 {'controllers': controllers_complete, 'workers': workers_complete})
