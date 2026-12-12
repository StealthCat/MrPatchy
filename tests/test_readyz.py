"""Readiness endpoint (#1971): bounded, read-only, fixed reason codes, liveness unchanged."""
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, event, text

from app import readiness
from app.db import Audit, Session

WRITES = ('INSERT', 'UPDATE', 'DELETE', 'CREATE', 'ALTER', 'DROP', 'REPLACE')


@pytest.fixture(autouse=True)
def fresh_readiness():
    readiness.reset()
    yield
    if readiness._inflight is not None:
        readiness._inflight.result(timeout=10)
    readiness.reset()


def schema():
    metadata = MetaData()
    Table('hosts', metadata, Column('id', String(36), primary_key=True), Column('name', String(120)))
    Table('jobs', metadata, Column('id', Integer, primary_key=True), Column('state', String(40)))
    return metadata


def sqlite_engine(path):
    return create_engine('sqlite:///' + str(path))


def statements(engine):
    seen = []
    event.listen(engine, 'before_cursor_execute', lambda conn, cursor, sql, *rest: seen.append(sql))
    return seen


def test_route_is_public_ready_and_read_only(client):
    with Session() as s:
        audits = s.query(Audit).count()
    response = client.get('/readyz')
    assert response.status_code == 200
    assert response.json() == {'ready': True}
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['content-type'].startswith('application/json')
    with Session() as s:
        assert s.query(Audit).count() == audits


def test_liveness_is_unchanged(client):
    from app.main import APP_VERSION
    assert client.get('/healthz').json() == {'status': 'ok', 'version': APP_VERSION}


def test_browser_navigation_gets_json_not_an_error_page(client, monkeypatch):
    monkeypatch.setattr(readiness, 'check', lambda *args, **kwargs: 'database_unavailable')
    response = client.get('/readyz', headers={'accept': 'text/html', 'sec-fetch-dest': 'document'})
    assert response.status_code == 503
    assert response.json() == {'ready': False, 'reason': 'database_unavailable'}


def test_ready_against_matching_and_newer_schema(tmp_path):
    engine = sqlite_engine(tmp_path / 'ready.db')
    metadata = schema()
    metadata.create_all(engine)
    with engine.begin() as connection:
        connection.execute(text('ALTER TABLE hosts ADD COLUMN added_by_newer_release TEXT'))
        connection.execute(text('CREATE TABLE newer_release_table (id INTEGER)'))
    seen = statements(engine)
    assert readiness.readiness(engine, metadata) == (200, {'ready': True})
    assert seen and not [sql for sql in seen if sql.lstrip().upper().startswith(WRITES)]


@pytest.mark.parametrize('ddl', ['DROP TABLE jobs', 'ALTER TABLE hosts DROP COLUMN name'])
def test_missing_table_or_column_is_schema_incompatible(tmp_path, ddl):
    engine = sqlite_engine(tmp_path / 'old.db')
    metadata = schema()
    metadata.create_all(engine)
    with engine.begin() as connection:
        connection.execute(text(ddl))
    seen = statements(engine)
    assert readiness.readiness(engine, metadata) == (503, {'ready': False, 'reason': 'schema_incompatible'})
    assert not [sql for sql in seen if sql.lstrip().upper().startswith(WRITES)]


def test_empty_database_is_not_migrated(tmp_path):
    path = tmp_path / 'empty.db'
    engine = sqlite_engine(path)
    assert readiness.readiness(engine, schema())[1] == {'ready': False, 'reason': 'schema_incompatible'}
    with engine.connect() as connection:
        assert connection.execute(text("SELECT count(*) FROM sqlite_master")).scalar() == 0


def test_database_failure_exposes_only_a_fixed_reason(tmp_path):
    secret = 'secret-host-and-password-xyz'
    engine = create_engine('sqlite:///' + str(tmp_path / secret / 'missing' / 'db.sqlite'))
    status, body = readiness.readiness(engine, schema())
    assert (status, body) == (503, {'ready': False, 'reason': 'database_unavailable'})
    assert secret not in repr(body)


def test_hung_database_times_out_without_stacking_probes(tmp_path):
    engine = sqlite_engine(tmp_path / 'slow.db')
    metadata = schema()
    metadata.create_all(engine)
    engine.dispose()
    release, connects = threading.Event(), []

    @event.listens_for(engine, 'connect')
    def hang(*args):
        connects.append(1)
        release.wait(10)

    try:
        first = readiness.readiness(engine, metadata, timeout=0.2)
        second = readiness.readiness(engine, metadata, timeout=0.2)
    finally:
        release.set()
    assert first == second == (503, {'ready': False, 'reason': 'database_timeout'})
    readiness._inflight.result(timeout=10)
    assert connects == [1]


STALLED_PROBE_CHILD = """
import threading
from sqlalchemy import MetaData
from app import readiness
entered = threading.Event()
class StalledDatabase:
    def connect(self):
        entered.set()
        threading.Event().wait()  # never released: models a connect or query stuck in I/O
print(readiness.check(StalledDatabase(), MetaData(), timeout=0.05), flush=True)
assert entered.wait(5)
print(readiness.check(StalledDatabase(), MetaData(), timeout=0.05), flush=True)
print(sum(t.name.startswith('mrpatchy-readyz') for t in threading.enumerate()), flush=True)
print('exit requested', flush=True)
"""


def test_timed_out_probe_does_not_block_process_exit():
    """#2097: a stalled probe must not keep the interpreter alive after the caller timed out."""
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([sys.executable, '-c', STALLED_PROBE_CHILD], cwd=root, capture_output=True,
                            text=True, timeout=10)
    assert result.stdout.split() == ['database_timeout', 'database_timeout', '1', 'exit', 'requested']
    assert result.returncode == 0, result.stderr


MYSQL_SILENT_SERVER_CHILD = """
import socket, threading
from sqlalchemy import MetaData, create_engine
from app import readiness
server = socket.socket()
server.bind(('127.0.0.1', 0))
server.listen(1)
held = []
threading.Thread(target=lambda: held.append(server.accept()), daemon=True).start()
port = server.getsockname()[1]
# The server accepts but never sends a MySQL greeting; the driver's own connect timeout is far longer.
engine = create_engine(f'mysql+pymysql://probe:probe@127.0.0.1:{port}/probe', connect_args={'connect_timeout': 30})
print(readiness.check(engine, MetaData(), timeout=0.2), flush=True)
print('exit requested', flush=True)
"""


def test_timed_out_real_mysql_driver_connect_does_not_block_process_exit():
    """#2097 with the real PyMySQL client against a local listener that withholds its greeting."""
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run([sys.executable, '-c', MYSQL_SILENT_SERVER_CHILD], cwd=root, capture_output=True,
                            text=True, timeout=10)
    assert result.stdout.split() == ['database_timeout', 'exit', 'requested']
    assert result.returncode == 0, result.stderr


def test_control_child_exits(tmp_path):
    """The subprocess harness itself exits promptly when no probe is stalled."""
    root = Path(__file__).resolve().parents[1]
    child = 'from app import readiness\nprint(readiness.REASONS[1], flush=True)\n'
    result = subprocess.run([sys.executable, '-c', child], cwd=root, capture_output=True, text=True, timeout=20)
    assert result.returncode == 0 and result.stdout.strip() == 'database_timeout'


def test_verified_schema_is_cached_but_the_database_is_probed_every_time(tmp_path, monkeypatch):
    engine = sqlite_engine(tmp_path / 'cache.db')
    metadata = schema()
    metadata.create_all(engine)
    inspections, clock = [], [1000.0]
    real = readiness.schema_compatible
    monkeypatch.setattr(readiness, 'schema_compatible', lambda *a: inspections.append(1) or real(*a))
    seen = statements(engine)
    for _ in range(3):
        assert readiness.check(engine, metadata, clock=lambda: clock[0]) == 'ok'
    assert len(inspections) == 1
    assert [sql for sql in seen if sql == 'SELECT 1'] == ['SELECT 1'] * 3
    clock[0] += readiness.SCHEMA_RECHECK_SECONDS
    assert readiness.check(engine, metadata, clock=lambda: clock[0]) == 'ok'
    assert len(inspections) == 2


def test_failed_database_clears_the_cached_schema(tmp_path, monkeypatch):
    engine = sqlite_engine(tmp_path / 'flip.db')
    metadata = schema()
    metadata.create_all(engine)
    assert readiness.check(engine, metadata) == 'ok'
    broken = create_engine('sqlite:///' + str(tmp_path / 'nowhere' / 'db.sqlite'))
    assert readiness.check(broken, metadata) == 'database_unavailable'
    assert readiness._schema_verified_at is None


def test_every_non_serving_verdict_is_a_known_reason(monkeypatch):
    for reason in readiness.REASONS + ('unexpected',):
        monkeypatch.setattr(readiness, 'check', lambda *args, r=reason, **kwargs: r)
        status, body = readiness.readiness(None, None)
        assert status == 503 and body['ready'] is False and body['reason'] in readiness.REASONS


# Instance key readiness (#2494): the key file and the receipt canary are checked read-only on every probe.

def _route_reason(client):
    readiness.reset()
    response = client.get('/readyz')
    return response.status_code, response.json()


def test_route_checks_the_instance_key_and_receipt(client, tmp_path, monkeypatch):
    from app.security import cipher_for_key
    from cryptography.fernet import Fernet
    real = readiness.key_path()
    assert _route_reason(client) == (200, {'ready': True})

    missing = tmp_path / 'secret-key-path-xyz' / 'secret.key'
    monkeypatch.setattr(readiness, 'key_path', lambda: missing)
    status, body = _route_reason(client)
    assert (status, body) == (503, {'ready': False, 'reason': 'instance_key_unavailable'})
    assert 'secret-key-path-xyz' not in repr(body)
    assert not missing.exists() and not missing.parent.exists()  # never created

    directory = tmp_path / 'is-a-directory'
    directory.mkdir()
    monkeypatch.setattr(readiness, 'key_path', lambda: directory)
    assert _route_reason(client)[1]['reason'] == 'instance_key_unavailable'

    garbage = tmp_path / 'garbage.key'
    garbage.write_bytes(b'not a fernet key')
    monkeypatch.setattr(readiness, 'key_path', lambda: garbage)
    assert _route_reason(client)[1]['reason'] == 'instance_key_unavailable'

    other = tmp_path / 'other.key'
    other.write_bytes(Fernet.generate_key())
    monkeypatch.setattr(readiness, 'key_path', lambda: other)
    assert _route_reason(client) == (503, {'ready': False, 'reason': 'instance_key_mismatch'})
    assert other.read_bytes() and cipher_for_key(other.read_bytes())  # left exactly as found

    monkeypatch.setattr(readiness, 'key_path', lambda: real)
    assert _route_reason(client) == (200, {'ready': True})


@pytest.mark.parametrize('receipt', [None, 'not-a-dict', {'format': 1}, {'format': 1, 'encrypted': 'gAAAAA-bogus'}])
def test_missing_or_malformed_receipt_is_a_mismatch_and_not_republished(client, receipt):
    from app.db import Setting
    from app.worker_preflight import KEY
    with Session() as s:
        row = s.get(Setting, KEY)
        original = row.value
        if receipt is None:
            s.delete(row)
        else:
            row.value = receipt
        s.commit()
    try:
        assert _route_reason(client) == (503, {'ready': False, 'reason': 'instance_key_mismatch'})
        with Session() as s:
            row = s.get(Setting, KEY)
            assert (row.value if row else None) == receipt
    finally:
        with Session() as s:
            s.merge(Setting(key=KEY, value=original))
            s.commit()
    assert _route_reason(client) == (200, {'ready': True})


def test_key_check_issues_no_writes_and_runs_every_probe(client, tmp_path, monkeypatch):
    from app.main import engine
    from app.db import Base
    seen = statements(engine)
    clock = [1000.0]
    assert readiness.check(engine, Base.metadata, clock=lambda: clock[0],
                           key_check=readiness.instance_key_check) == 'ok'
    other = tmp_path / 'rotated.key'
    from cryptography.fernet import Fernet
    other.write_bytes(Fernet.generate_key())
    monkeypatch.setattr(readiness, 'key_path', lambda: other)
    # The schema verdict is still cached, but the key is re-read.
    assert readiness.check(engine, Base.metadata, clock=lambda: clock[0] + 1,
                           key_check=readiness.instance_key_check) == 'instance_key_mismatch'
    assert not [sql for sql in seen if sql.lstrip().upper().startswith(WRITES)]


def test_schema_and_database_failures_take_precedence_over_the_key(tmp_path):
    calls = []
    engine = sqlite_engine(tmp_path / 'empty.db')
    assert readiness.check(engine, schema(), key_check=lambda c: calls.append(1) or 'instance_key_mismatch') \
        == 'schema_incompatible'
    broken = create_engine('sqlite:///' + str(tmp_path / 'nowhere' / 'db.sqlite'))
    assert readiness.check(broken, schema(), key_check=lambda c: calls.append(1)) == 'database_unavailable'
    assert calls == []


def test_unknown_key_check_result_is_ready_only_when_none(tmp_path):
    engine = sqlite_engine(tmp_path / 'ok.db')
    metadata = schema()
    metadata.create_all(engine)
    assert readiness.check(engine, metadata, key_check=lambda c: None) == 'ok'
    readiness.reset()
    assert readiness.check(engine, metadata, key_check=lambda c: 'instance_key_unavailable') == 'instance_key_unavailable'
    readiness.reset()
    assert readiness.check(engine, metadata, key_check=lambda c: 'surprise') == 'instance_key_unavailable'
    readiness.reset()
    assert readiness.check(engine, metadata, key_check=lambda c: False) == 'instance_key_unavailable'


@pytest.mark.parametrize('key_id', ['local-1', 'unavailable'])
def test_readiness_and_preflight_agree_on_enveloped_receipts(client, key_id):
    from app.db import Setting
    from app.worker_preflight import KEY
    with Session() as session:
        row = session.get(Setting, KEY)
        original = row.value
        wrapped = dict(original, encrypted=f"mp1:{key_id}:{original['encrypted']}")
        row.value = wrapped
        session.commit()
    try:
        expected = ((200, {'ready': True}) if key_id == 'local-1' else
                    (503, {'ready': False, 'reason': 'instance_key_mismatch'}))
        assert _route_reason(client) == expected
        with Session() as session:
            assert session.get(Setting, KEY).value == wrapped
    finally:
        with Session() as session:
            session.get(Setting, KEY).value = original
            session.commit()
