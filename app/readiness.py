"""Read-only controller readiness for ``GET /readyz`` (#1971, part of #450).

``/healthz`` answers liveness only: the process responds. Readiness asks whether this controller's
dependencies are usable, so a load balancer can stop sending traffic without restarting the process:

* a database connection answers ``SELECT 1``;
* every table and column this release maps exists (a newer schema with extra tables or columns is
  still compatible; a missing one is not).

The verdict goes through the pure ``ingress_routing`` contract with this standalone controller as role
``active``. Only a fixed reason code leaves this module: never a hostname, DSN, credential or exception
text. The probe never migrates, writes, audits or retries. Each call is bounded by ``TIMEOUT_SECONDS``.
At most one probe runs at a time; a caller that arrives while one is still in flight waits on that same
probe instead of starting another, so a hung database cannot accumulate probe threads.

The probe runs on its own daemon thread, not a ``ThreadPoolExecutor``: Python joins executor workers at
interpreter exit, so a connect or query stuck in I/O would keep the controller from shutting down after
its caller had already timed out (#2097). A daemon thread is abandoned at exit instead.
"""
import threading
import time
from concurrent.futures import Future, TimeoutError as FutureTimeout

from sqlalchemy import inspect, text

from . import ingress_routing

TIMEOUT_SECONDS = 2.0
# A verified schema is rechecked at most this often; the database round trip runs on every probe.
SCHEMA_RECHECK_SECONDS = 60.0
REASONS = ('database_unavailable', 'database_timeout', 'schema_incompatible')

_lock = threading.Lock()
_inflight = None
_schema_verified_at = None


def expected_schema(metadata):
    """Map each table this release maps to the set of column names it requires."""
    return {table.name: frozenset(column.name for column in table.columns) for table in metadata.sorted_tables}


def schema_compatible(connection, expected):
    inspector = inspect(connection)
    present = set(inspector.get_table_names())
    if not set(expected) <= present:
        return False
    for table, columns in expected.items():
        if not columns <= {column['name'] for column in inspector.get_columns(table)}:
            return False
    return True


def _probe(engine, expected, now):
    global _schema_verified_at
    try:
        with engine.connect() as connection:
            connection.execute(text('SELECT 1')).scalar()
            if _schema_verified_at is not None and 0 <= now - _schema_verified_at < SCHEMA_RECHECK_SECONDS:
                return 'ok'
            if not schema_compatible(connection, expected):
                _schema_verified_at = None
                return 'schema_incompatible'
    except Exception:
        _schema_verified_at = None
        return 'database_unavailable'
    _schema_verified_at = now
    return 'ok'


def _start(engine, expected, now):
    """Run one probe on a daemon thread and return its future."""
    future = Future()

    def run():
        if not future.set_running_or_notify_cancel():
            return
        try:
            future.set_result(_probe(engine, expected, now))
        except BaseException as exc:  # _probe catches Exception; keep the future resolvable regardless
            future.set_exception(exc)

    threading.Thread(target=run, name='mrpatchy-readyz', daemon=True).start()
    return future


def check(engine, metadata, timeout=TIMEOUT_SECONDS, clock=time.monotonic):
    """Return ``'ok'`` or one reason code from ``REASONS`` within ``timeout`` seconds."""
    global _inflight
    with _lock:
        if _inflight is None or _inflight.done():
            _inflight = _start(engine, expected_schema(metadata), clock())
        future = _inflight
    try:
        return future.result(timeout=timeout)
    except FutureTimeout:
        return 'database_timeout'
    except Exception:
        return 'database_unavailable'


def readiness(engine, metadata, timeout=TIMEOUT_SECONDS):
    """Return ``(status_code, body)`` for ``/readyz``."""
    reason = check(engine, metadata, timeout)
    verdict = ingress_routing.eligibility({'live': True, 'ready': reason == 'ok', 'role': 'active'},
                                          'active_standby')
    if verdict['serving']:
        return 200, {'ready': True}
    return 503, {'ready': False, 'reason': reason if reason in REASONS else 'database_unavailable'}


def reset():
    """Forget the cached schema verdict (tests and a restore that changes the schema)."""
    global _schema_verified_at
    _schema_verified_at = None
