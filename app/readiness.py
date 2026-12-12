"""Read-only controller readiness for ``GET /readyz`` (#1971, part of #450).

``/healthz`` answers liveness only: the process responds. Readiness asks whether this controller's
dependencies are usable, so a load balancer can stop sending traffic without restarting the process:

* a database connection answers ``SELECT 1``;
* every table and column this release maps exists (a newer schema with extra tables or columns is
  still compatible; a missing one is not);
* when the caller supplies ``key_check`` (the ``/readyz`` route does), this controller's instance key
  (``secret.key``) is a readable, valid Fernet key that still decrypts the database's controller-state
  receipt canary (#2494). Without it every sealed secret would fail to decrypt while ``/readyz`` said
  ready. The key file is opened read-only: it is never created, rewritten or cached here, and the
  receipt is never republished.

The verdict goes through the pure ``ingress_routing`` contract with this standalone controller as role
``active``. Only a fixed reason code leaves this module: never a hostname, DSN, credential or exception
text. The probe never migrates, writes, audits or retries. Each call is bounded by ``TIMEOUT_SECONDS``.
At most one probe runs at a time; a caller that arrives while one is still in flight waits on that same
probe instead of starting another, so a hung database cannot accumulate probe threads.

The probe runs on its own daemon thread, not a ``ThreadPoolExecutor``: Python joins executor workers at
interpreter exit, so a connect or query stuck in I/O would keep the controller from shutting down after
its caller had already timed out (#2097). A daemon thread is abandoned at exit instead.
"""
import os
import stat
import threading
import time
from concurrent.futures import Future, TimeoutError as FutureTimeout

from sqlalchemy import inspect, select, text

from . import ingress_routing

TIMEOUT_SECONDS = 2.0
# A verified schema is rechecked at most this often; the database round trip runs on every probe.
SCHEMA_RECHECK_SECONDS = 60.0
REASONS = ('database_unavailable', 'database_timeout', 'schema_incompatible', 'instance_key_unavailable',
           'instance_key_mismatch')
# A Fernet key is 44 bytes of URL-safe base64; read a little more so trailing data is still rejected.
KEY_READ_LIMIT = 64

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


def key_path():
    from .db import DATA
    return DATA / 'secret.key'


def read_instance_key(path):
    """Return a cipher for the key at ``path``, or ``None``. Read-only: never creates or caches the key."""
    from .security import cipher_for_key
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        return cipher_for_key(os.read(fd, KEY_READ_LIMIT))
    except Exception:
        return None
    finally:
        os.close(fd)


def instance_key_check(connection):
    """Return ``None`` when the local key decrypts the receipt canary, else one fixed reason code."""
    from .db import Setting
    from .worker_preflight import KEY, MARKER
    from .security import decrypt_token
    cipher = read_instance_key(key_path())
    if cipher is None:
        return 'instance_key_unavailable'
    try:
        receipt = connection.execute(select(Setting.value).where(Setting.key == KEY)).scalar()
        if isinstance(receipt, dict) and isinstance(receipt.get('encrypted'), str) \
                and decrypt_token(cipher, receipt['encrypted']) == MARKER:
            return None
    except Exception:
        pass
    return 'instance_key_mismatch'


def _probe(engine, expected, now, key_check=None):
    global _schema_verified_at
    try:
        with engine.connect() as connection:
            connection.execute(text('SELECT 1')).scalar()
            if _schema_verified_at is None or not 0 <= now - _schema_verified_at < SCHEMA_RECHECK_SECONDS:
                if not schema_compatible(connection, expected):
                    _schema_verified_at = None
                    return 'schema_incompatible'
                _schema_verified_at = now
            # The key and receipt are checked on every probe: the key file can change under a running process.
            reason = key_check(connection) if key_check is not None else None
    except Exception:
        _schema_verified_at = None
        return 'database_unavailable'
    if reason is None:
        return 'ok'
    return reason if reason in REASONS else 'instance_key_unavailable'  # fail closed on an unexpected verdict


def _start(engine, expected, now, key_check=None):
    """Run one probe on a daemon thread and return its future."""
    future = Future()

    def run():
        if not future.set_running_or_notify_cancel():
            return
        try:
            future.set_result(_probe(engine, expected, now, key_check))
        except BaseException as exc:  # _probe catches Exception; keep the future resolvable regardless
            future.set_exception(exc)

    threading.Thread(target=run, name='mrpatchy-readyz', daemon=True).start()
    return future


def check(engine, metadata, timeout=TIMEOUT_SECONDS, clock=time.monotonic, key_check=None):
    """Return ``'ok'`` or one reason code from ``REASONS`` within ``timeout`` seconds."""
    global _inflight
    with _lock:
        if _inflight is None or _inflight.done():
            _inflight = _start(engine, expected_schema(metadata), clock(), key_check)
        future = _inflight
    try:
        return future.result(timeout=timeout)
    except FutureTimeout:
        return 'database_timeout'
    except Exception:
        return 'database_unavailable'


def readiness(engine, metadata, timeout=TIMEOUT_SECONDS, key_check=None):
    """Return ``(status_code, body)`` for ``/readyz``."""
    reason = check(engine, metadata, timeout, key_check=key_check)
    verdict = ingress_routing.eligibility({'live': True, 'ready': reason == 'ok', 'role': 'active'},
                                          'active_standby')
    if verdict['serving']:
        return 200, {'ready': True}
    return 503, {'ready': False, 'reason': reason if reason in REASONS else 'database_unavailable'}


def reset():
    """Forget the cached schema verdict (tests and a restore that changes the schema)."""
    global _schema_verified_at
    _schema_verified_at = None
