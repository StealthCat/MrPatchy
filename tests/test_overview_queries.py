"""/api/hosts and /api/dashboard must not load per-host blobs or every Package row (#147)."""
import time
import re
from sqlalchemy import event
from app.db import Session, Host, Package, engine


def seed(count=3):
    with Session() as s:
        for i in range(count):
            s.add(Host(id=f'h{i}', name=f'h{i}', address='192.0.2.1', fingerprint='', state='online', last_seen=time.time(),
                       inventory={'architecture': 'amd64', 'os': 'Debian', 'package_manager': 'apt', 'dpkg_status': 'x' * 1000},
                       telemetry={'processes': ['p'] * 50}, baseline={'b': 1}, integrity=[1, 2] if i == 0 else []))
        s.add(Host(id='nomgr', name='nomgr', address='192.0.2.1', fingerprint='', inventory={}))
        s.add(Host(id='off', name='off', address='192.0.2.1', fingerprint='', enabled=False))
        long_ago = time.time() - 10 * 24 * 3600
        s.add_all([
            Package(id='a', host_id='h0', name='a', installed='1', candidate='2', priority='critical', available_since=long_ago),
            Package(id='b', host_id='h0', name='b', installed='1', candidate='2', priority='low', available_since=time.time()),
            Package(id='c', host_id='h1', name='c', installed='1', candidate=''),
            Package(id='d', host_id='off', name='d', installed='1', candidate='2', priority='critical', available_since=long_ago),
        ])
        s.commit()


def capture(client, path):
    statements = []
    def listener(conn, cursor, statement, *a): statements.append(statement)
    event.listen(engine, 'before_cursor_execute', listener)
    try: response = client.get(path)
    finally: event.remove(engine, 'before_cursor_execute', listener)
    assert response.status_code == 200
    return response.json(), statements


def test_hosts_does_not_select_blob_columns(admin):
    seed()
    body, statements = capture(admin, '/api/hosts')
    assert len(statements) <= 3
    assert not any('hosts.telemetry' in q or 'hosts.baseline' in q for q in statements)
    by = {h['id']: h for h in body}
    assert by['h0']['architecture'] == 'amd64' and by['h0']['os'] == 'Debian' and by['h0']['package_manager'] == 'apt'
    assert by['nomgr']['architecture'] == '' and by['nomgr']['package_manager'] == 'apt'
    assert 'inventory' not in by['h0'] and 'telemetry' not in by['h0']


def test_dashboard_counts_in_sql_without_loading_packages(admin):
    seed()
    body, statements = capture(admin, '/api/dashboard')
    assert not any('SELECT packages.id' in q or 'packages.name' in q for q in statements)
    assert body['servers'] == 4 and body['packages'] == 3 and body['updates'] == 2
    assert body['overdue'] == 1 and body['integrity_alerts'] == 2


def test_hosts_preserves_explicit_null_versus_missing_metadata(admin):
    with Session() as s:
        s.add(Host(id='nulls', name='nulls', address='192.0.2.1', fingerprint='',
                   inventory={'architecture': None, 'os': None, 'package_manager': None}))
        s.add(Host(id='partial', name='partial', address='192.0.2.1', fingerprint='', inventory={'os': 'Debian'}))
        s.commit()
    body, _ = capture(admin, '/api/hosts')
    by = {h['id']: h for h in body}
    assert (by['nulls']['architecture'], by['nulls']['os'], by['nulls']['package_manager']) == (None, None, None)
    assert (by['partial']['architecture'], by['partial']['os'], by['partial']['package_manager']) == ('', 'Debian', 'apt')


def test_host_overview_aggregates_without_materializing_inventory_rows(admin):
    seed()
    body, statements = capture(admin, '/api/hosts/h0/summary')
    assert not any('hosts.baseline' in q for q in statements)
    assert body['counts'] == dict(packages=2, updates=2, held=0, overdue=1,
                                  investigations=0, unapproved=0, pending_ai=0)
    for table in ('packages', 'behaviors'):
        reads = [q.lower() for q in statements if f'from {table}' in q.lower()]
        assert len(reads) == 1
        assert 'count(' in reads[0] and f'{table}.id' not in reads[0]

    _, spool_reads = capture(admin, '/api/hosts/h0/spool-health')
    assert not any('hosts.inventory' in q or 'hosts.baseline' in q for q in spool_reads)


def test_shell_revalidates_and_loads_matching_release_assets(admin):
    version = admin.get('/healthz').json()['version']
    shell = admin.get('/')
    assert shell.headers['cache-control'] == 'no-cache'
    assets = re.findall(r'(?:src|href)="(/static/[^"]+\.(?:css|js)[^"]*)"', shell.text)
    assert any('/file-status.js?' in url for url in assets)
    assert all(url.endswith('?v=' + version) for url in assets)
    assert all(admin.get(url).status_code == 200 for url in assets)
