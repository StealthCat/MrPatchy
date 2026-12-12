"""Read-only high-availability readiness summary (issue #1974, part of roadmap #454).

States the effective deployment mode and which high-availability capabilities are absent, so operators do not
infer redundancy that does not exist. It only reads the database dialect, retained controller and worker
registrations (including each process's declared, unverified MRPATCHY_HOST_ID) and operator-supplied
recovery receipts. It never reports HA as supported: missing evidence reads
as a gap, and it runs no check, drill, failover or repair.
"""
import math
import time

from .deployment_placement import clean_host

# Registry states that mean a process reported recently enough to count as a running instance.
ACTIVE_STATES = ('reporting', 'draining', 'drained', 'version_mismatch')
MODES = {
    'standalone_sqlite': 'Standalone: one controller with a local SQLite database.',
    'single_controller_mysql': 'Single controller with MySQL; scheduled work runs inside the controller.',
    'split_controller_workers': 'Split deployment: controller with separate worker processes on MySQL.',
    'unknown': 'The deployment mode cannot be established from configuration and registrations.',
}
UNSUPPORTED = [
    {'id': 'controller_failover', 'text': 'No controller failover: a second controller is not a supported standby or active peer.'},
    {'id': 'redundant_ingress', 'text': 'No redundant ingress: Caddy/TLS runs on one controller host.'},
    {'id': 'database_ha', 'text': 'Database high availability is not verified: MySQL replication, routing and failover are not checked.'},
    {'id': 'failure_drill', 'text': 'No HA failure drill has been recorded; there is no drill workflow yet.'},
]
HOST_GAP = ('Host identities are declared by each process through MRPATCHY_HOST_ID and never verified. '
            'Several instances may share one host, instances on one host are not host redundancy, and distinct '
            'declared hosts are not proof of independent failure domains.')
UNDECLARED_GAP = ('{count} reporting {noun} instance(s) declare no host identity (MRPATCHY_HOST_ID), so the distinct {noun} host '
                  'count is a lower bound; hostname and IP address are not used to infer it.')
PARTIAL_GAP = ('Not every retained registration was read, so instance and host counts cover only the listed '
               'registrations and are lower bounds.')
SQLITE_GAP = 'SQLite is a single local file; it cannot be shared between hosts or made highly available.'


def _number(value):
    return value if type(value) in (int, float) and math.isfinite(value) else None


def _active(items, role=None):
    return [item for item in items if item.get('state') in ACTIVE_STATES and (role is None or item.get('role') == role)]


def host_counts(active, complete):
    """Distinct declared hosts among active instances; undeclared instances make the count a lower bound."""
    declared = {clean_host(item.get('host_identity')) for item in active} - {None}
    undeclared = sum(clean_host(item.get('host_identity')) is None for item in active)
    return {'declared_hosts': len(declared), 'undeclared_instances': undeclared,
            'complete': complete and undeclared == 0}


def mode(dialect, workers):
    """Classify the effective mode from the database dialect and active separate-worker registrations."""
    if dialect == 'sqlite':
        return 'standalone_sqlite'
    if dialect in ('mysql', 'mariadb'):
        return 'split_controller_workers' if _active(workers, 'worker') else 'single_controller_mysql'
    return 'unknown'


def latest_drill(receipts, now):
    """Age of the most recent non-backup recovery receipt, or None when no drill receipt exists."""
    times = [_number(item.get('completed')) for item in receipts
             if isinstance(item, dict) and item.get('stage') not in (None, 'backup')]
    times = [value for value in times if value is not None and value <= now + 300]
    if not times:
        return None
    latest = max(times)
    return {'completed': latest, 'age_seconds': max(0, now - latest)}


def build(dialect, controllers, workers, receipts, now, coverage=None):
    """Pure summary from already-read inputs; kept separate so tests can cover every mode without a database.

    coverage maps 'controllers'/'workers' to whether every retained registration of that kind was read; without
    it the inputs are taken as complete.
    """
    coverage = {'controllers': True, 'workers': True} if coverage is None else coverage
    complete = {kind: coverage.get(kind) is True for kind in ('controllers', 'workers')}
    effective = mode(dialect, workers)
    active_controllers = _active(controllers)
    active_workers = _active(workers, 'worker')
    hosts = {'controllers': host_counts(active_controllers, complete['controllers']),
             'workers': host_counts(active_workers, complete['workers'])}
    gaps = [HOST_GAP]
    for kind, noun in (('controllers', 'controller'), ('workers', 'worker')):
        if hosts[kind]['undeclared_instances']:
            gaps.append(UNDECLARED_GAP.format(count=hosts[kind]['undeclared_instances'], noun=noun))
    if not all(complete.values()):
        gaps.append(PARTIAL_GAP)
    if effective == 'standalone_sqlite':
        gaps.append(SQLITE_GAP)
    if len(active_controllers) > 1:
        gaps.append('More than one controller is reporting against this database; this is not a supported HA configuration.')
    if not active_controllers:
        gaps.append('No controller is currently reporting, so the controller count is not established.')
    drill = latest_drill(receipts, now)
    return {
        'ha_supported': False,
        'mode': effective,
        'mode_text': MODES[effective],
        'database': dialect if dialect in ('sqlite', 'mysql', 'mariadb') else 'unknown',
        'instances': {'controllers': len(active_controllers), 'workers': len(active_workers)},
        'instances_complete': all(complete.values()),
        'hosts': {**hosts, 'source': 'declared', 'verified': False},
        'unsupported': UNSUPPORTED,
        'recovery_drill': drill,
        'recovery_drill_text': ('No recovery drill receipt is recorded.' if drill is None else
                                'A recovery drill receipt is recorded; it is an operator attestation, not an HA failure drill.'),
        'gaps': gaps,
    }


def summary(now=None):
    from . import controller_registry, deployment_placement, worker_registry
    from .db import Session, Setting, engine

    now = time.time() if now is None else now
    # Bounded paged read (not just the first registry page), with truthful coverage when the bound is reached.
    controllers, controllers_complete = deployment_placement.collect(controller_registry.page, now)
    workers, workers_complete = deployment_placement.collect(worker_registry.page, now)
    with Session() as s:
        row = s.get(Setting, 'recovery-receipts')
        value = row.value if row is not None and isinstance(row.value, dict) else {}
    receipts = value.get('items', []) if isinstance(value.get('items'), list) else []
    return build(engine.dialect.name, controllers, workers, receipts, now,
                 {'controllers': controllers_complete, 'workers': workers_complete})
