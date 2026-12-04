"""Stored descriptive metadata never grants operational authority (#1941)."""
import json
from concurrent.futures import ThreadPoolExecutor
import pytest
from sqlalchemy import select, event, create_engine, text, inspect
from app.db import Host, Session, Audit, Job, engine
from app import main
from tests.test_route_roles import session_for

HOST = 'asset-fixture'
EMPTY = {'tags': [], 'site': '', 'owner': '', 'environment': '', 'criticality': ''}
ASSET = {'tags': ['Web', 'web', 'backup'], 'site': ' London ', 'owner': 'Ops',
         'environment': 'Production', 'criticality': 'HIGH'}
NORMAL = EMPTY | {'tags': ['backup', 'web'], 'site': 'London', 'owner': 'Ops',
                  'environment': 'production', 'criticality': 'high'}
PATH = '/api/hosts/' + HOST + '/asset'


def seed():
    with Session() as s:
        s.add(Host(id=HOST, name='Asset fixture', address='192.0.2.1', fingerprint=''))
        s.commit()


def save(client, asset=ASSET, revision=''):
    return client.put(PATH, json={'asset': asset, 'expected_revision': revision})


def test_read_contract_on_new_host(admin):
    seed()
    row = next(h for h in admin.get('/api/hosts').json() if h['id'] == HOST)
    assert row['asset'] == EMPTY and row['asset_revision'] == ''
    assert admin.get('/api/hosts/' + HOST + '/summary').json()['host']['asset'] == EMPTY


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_protects_roles_and_reads(admin, role):
    seed()
    user = session_for(admin, role)
    assert save(user).status_code == 403
    assert user.get('/api/hosts').status_code == 200
    assert user.get('/api/hosts/' + HOST + '/summary').status_code == 200
    assert admin.get('/api/hosts').json()[0]['asset'] == EMPTY


def test_normalized_update_audit_conflict_noop_and_existing_authority(admin):
    seed()
    with Session() as s:
        before = s.get(Host, HOST)
        original = (before.enabled, before.lifecycle_revision, before.inventory)
        jobs = list(s.scalars(select(Job.id)))
    response = save(admin)
    assert response.status_code == 200, response.text
    result = response.json()
    assert result['asset'] == NORMAL and result['asset_revision']
    assert save(admin, EMPTY).status_code == 409
    assert save(admin, NORMAL, result['asset_revision']).json() == result
    with Session() as s:
        host = s.get(Host, HOST)
        assert (host.enabled, host.lifecycle_revision, host.inventory) == original
        assert list(s.scalars(select(Job.id))) == jobs
        records = list(s.scalars(select(Audit).where(Audit.action == 'host-asset-update')))
        assert len(records) == 1
        detail = json.loads(records[0].detail)
        assert detail['actor'] == 'admin' and detail['host_id'] == HOST
        assert detail['old'] == EMPTY and detail['new'] == NORMAL
        assert detail['revision'] == result['asset_revision']
    cleared = save(admin, EMPTY, result['asset_revision'])
    assert cleared.status_code == 200 and cleared.json()['asset'] == EMPTY
    assert cleared.json()['asset_revision'] != result['asset_revision']


def test_csrf_missing_host_and_inactive_guards(admin):
    seed()
    csrf = admin.headers.pop('X-CSRF-Token')
    assert save(admin).status_code == 403
    admin.headers['X-CSRF-Token'] = csrf
    assert admin.put('/api/hosts/missing/asset', json={'asset': EMPTY, 'expected_revision': ''}).status_code == 404
    for state in ['disabled', 'deleted']:
        with Session() as s:
            h = s.get(Host, HOST); h.enabled = False
            h.deleted_at = 1 if state == 'deleted' else 0
            s.commit()
        assert save(admin).status_code == 409
        assert admin.get('/api/hosts/' + HOST + '/summary').json()['host']['asset'] == EMPTY


@pytest.mark.parametrize('asset', [
    {'tags': ['bad tag']}, {'tags': [1]}, {'tags': ['x' * 33]}, {'tags': ['x'] * 21},
    {'site': 'x' * 65}, {'owner': 'secret\nline'}, {'environment': 'other'},
    {'criticality': 'urgent'}, {'permissions': 'admin'}, {'tags': {'x': 1}},
])
def test_invalid_input_never_writes(admin, asset):
    seed()
    assert save(admin, asset).status_code == 422
    with Session() as s:
        assert s.get(Host, HOST).asset_revision == ''
        assert not s.scalar(select(Audit.id).where(Audit.action == 'host-asset-update'))


def test_compare_and_swap_allows_only_one_writer(admin):
    seed()
    from app.host_assets import replace
    def write(site):
        with Session() as s:
            try:
                result = replace(s, HOST, '', EMPTY | {'site': site}, 'admin')
                s.commit()
                return result
            except main.HTTPException as error:
                return error.status_code
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(write, ['A', 'B']))
    assert sum(isinstance(r, dict) for r in results) == 1
    assert results.count(409) == 1
    with Session() as s:
        assert len(list(s.scalars(select(Audit).where(Audit.action == 'host-asset-update')))) == 1


def test_list_and_summary_do_not_add_per_host_reads(admin):
    seed()
    with Session() as s:
        s.add_all(Host(id=f'other-{n}', name=str(n), address='192.0.2.1', fingerprint='') for n in range(30))
        s.commit()
    statements = []
    def capture(conn, cursor, statement, *args): statements.append(statement)
    event.listen(engine, 'before_cursor_execute', capture)
    try:
        rows = main.hosts(user={'role': 'viewer'})
        assert len(rows) == 31 and all(row['asset'] == EMPTY for row in rows)
        assert len(statements) == 1
        statements.clear()
        assert main.host_summary(HOST, user={'role': 'viewer'})['host']['asset'] == EMPTY
        assert len(statements) <= 7
    finally:
        event.remove(engine, 'before_cursor_execute', capture)


def test_old_schema_migration_is_idempotent(tmp_path):
    from app import host_assets
    legacy = create_engine('sqlite:///' + str(tmp_path / 'legacy-assets.db'))
    with legacy.begin() as connection:
        connection.execute(text("CREATE TABLE hosts (id VARCHAR(36) PRIMARY KEY, name VARCHAR(120))"))
        connection.execute(text("INSERT INTO hosts VALUES ('old', 'Retained')"))
        host_assets.migrate(connection); host_assets.migrate(connection)
        row = connection.execute(text('SELECT name, asset, asset_revision FROM hosts')).one()
        assert row[0] == 'Retained' and json.loads(row[1]) == EMPTY and row[2] == ''
        assert {'asset', 'asset_revision'} <= {c['name'] for c in inspect(connection).get_columns('hosts')}
    legacy.dispose()


def test_existing_schema_migrates_on_current_backend_and_resumes(admin):
    from app import db, host_assets
    seed()
    with engine.begin() as connection:
        connection.execute(text('ALTER TABLE hosts DROP COLUMN asset_revision'))
        connection.execute(text('ALTER TABLE hosts DROP COLUMN asset'))
    db.init(); db.init()
    assert admin.get('/api/hosts').json()[0]['asset'] == EMPTY
    with engine.begin() as connection:
        connection.execute(text('UPDATE hosts SET asset=NULL'))
        host_assets.migrate(connection)
        row = connection.execute(text('SELECT asset, asset_revision FROM hosts WHERE id=:id'), {'id': HOST}).one()
        assert json.loads(row[0]) == EMPTY and row[1] == ''
    assert save(admin).status_code == 200
    db.init()
    assert admin.get('/api/hosts').json()[0]['asset'] == NORMAL


def test_audit_failure_rolls_back_asset_update(admin, monkeypatch):
    from app import host_assets
    seed()
    def failed(*args, **kwargs):
        raise RuntimeError('fixture audit failure')
    monkeypatch.setattr(host_assets, 'audit', failed)
    with pytest.raises(RuntimeError), Session.begin() as s:
        host_assets.replace(s, HOST, '', NORMAL, 'admin')
    with Session() as s:
        row = s.get(Host, HOST)
        assert row.asset_revision == '' and (row.asset or {}) == {}
