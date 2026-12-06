"""Read-only high-availability readiness summary (issue #1974, part of roadmap #454).

States the effective deployment mode and which high-availability capabilities are absent, so operators do not
infer redundancy that does not exist. It only reads the database dialect, retained controller and worker
registrations and operator-supplied recovery receipts. It never reports HA as supported: missing evidence reads
as a gap, and it runs no check, drill, failover or repair.
"""
import math
import time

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
HOST_GAP = ('Registrations carry no host identity, so distinct hosts cannot be counted. '
            'Several instances may share one host, and instances on one host are not host redundancy.')
SQLITE_GAP = 'SQLite is a single local file; it cannot be shared between hosts or made highly available.'


def _number(value):
    return value if type(value) in (int, float) and math.isfinite(value) else None


def _active(items, role=None):
    return [item for item in items if item.get('state') in ACTIVE_STATES and (role is None or item.get('role') == role)]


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


def build(dialect, controllers, workers, receipts, now):
    """Pure summary from already-read inputs; kept separate so tests can cover every mode without a database."""
    effective = mode(dialect, workers)
    active_controllers = _active(controllers)
    active_workers = _active(workers, 'worker')
    gaps = [HOST_GAP]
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
        'hosts': {'controllers': None, 'workers': None, 'source': 'not_recorded'},
        'unsupported': UNSUPPORTED,
        'recovery_drill': drill,
        'recovery_drill_text': ('No recovery drill receipt is recorded.' if drill is None else
                                'A recovery drill receipt is recorded; it is an operator attestation, not an HA failure drill.'),
        'gaps': gaps,
    }


def summary(now=None):
    from . import controller_registry, worker_registry
    from .db import Session, Setting, engine

    now = time.time() if now is None else now
    controllers = controller_registry.page(0, now)['items']
    workers = worker_registry.page(0, now)['items']
    with Session() as s:
        row = s.get(Setting, 'recovery-receipts')
        value = row.value if row is not None and isinstance(row.value, dict) else {}
    receipts = value.get('items', []) if isinstance(value.get('items'), list) else []
    return build(engine.dialect.name, controllers, workers, receipts, now)
