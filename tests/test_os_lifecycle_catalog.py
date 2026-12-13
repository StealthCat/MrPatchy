"""Versioned OS lifecycle catalog history, drift guard and read-only API (#2502, part of #341)."""
import copy
from datetime import date, datetime, timezone

from sqlalchemy import event, func, select

from app import os_lifecycle
from app.db import Job, Session, Setting, engine
from app.identity import User

URL = '/api/os-lifecycle/catalog'


def login_as(client, name, role):
    from app.security import password_hash
    with Session() as s:
        s.add(User(username=name, password=password_hash('long-test-password'), role=role))
        s.commit()
    r = client.post('/api/login', json={'username': name, 'password': 'long-test-password'})
    assert r.status_code == 200
    client.headers['X-CSRF-Token'] = r.json()['csrf']


def test_current_catalog_matches_latest_reviewed_revision():
    # Drift guard: changing any entry requires appending a new revision whose
    # fingerprint, review date and sources describe the change.
    latest = os_lifecycle.CATALOG_HISTORY[-1]
    assert os_lifecycle.catalog_fingerprint() == latest['fingerprint']
    assert os_lifecycle.CATALOG_REVISION == latest['revision']
    assert os_lifecycle.CATALOG_REVIEWED == latest['reviewed']


def test_history_is_append_only_and_well_formed():
    history = os_lifecycle.CATALOG_HISTORY
    assert history and history[0]['revision'] == 1
    assert [item['revision'] for item in history] == list(range(1, len(history) + 1))
    reviewed = [date.fromisoformat(item['reviewed']) for item in history]
    assert reviewed == sorted(reviewed)
    assert len({item['fingerprint'] for item in history}) == len(history)
    for item in history:
        assert set(item) == {'revision', 'reviewed', 'sources', 'fingerprint', 'summary'}
        assert len(item['fingerprint']) == 64 and int(item['fingerprint'], 16) >= 0
        assert item['sources'] and all(url.startswith('https://') for url in item['sources'])
        assert item['summary'].strip()


def test_fingerprint_detects_every_material_change_and_ignores_order():
    base = os_lifecycle.catalog_fingerprint()
    reordered = dict(reversed(list(os_lifecycle.CATALOG.items())))
    assert os_lifecycle.catalog_fingerprint(reordered) == base
    changes = [
        lambda c: c[('debian', '12')].update(standard='2026-07-12'),
        lambda c: c[('ubuntu', '24.04')].update(extended=None),
        lambda c: c[('ubuntu', '26.10')].update(label='Ubuntu 26.10 (interim)'),
        lambda c: c[('debian', '12')].update(lts_architectures=frozenset({'amd64'})),
        lambda c: c[('debian', '13')].update(lts_architectures=frozenset()),
        lambda c: c.pop(('ubuntu', '20.04')),
        lambda c: c.update({('debian', '14'): {'label': 'Debian 14', 'standard': '2030-01-01', 'extended': None}}),
    ]
    for change in changes:
        catalog = copy.deepcopy(os_lifecycle.CATALOG)
        change(catalog)
        assert os_lifecycle.catalog_fingerprint(catalog) != base


def test_unrecorded_catalog_edit_fails_the_guard(monkeypatch):
    catalog = copy.deepcopy(os_lifecycle.CATALOG)
    catalog[('debian', '12')]['extended'] = '2029-06-30'
    monkeypatch.setattr(os_lifecycle, 'CATALOG', catalog)
    assert os_lifecycle.catalog_fingerprint() != os_lifecycle.CATALOG_HISTORY[-1]['fingerprint']


def test_assessments_report_the_catalog_revision_they_used():
    now = datetime(2026, 11, 4, 13, tzinfo=timezone.utc).timestamp()
    covered = os_lifecycle.evaluate({'os': 'ID=ubuntu\nVERSION_ID=24.04', 'collected': now - 60}, now, 7200)
    unknown = os_lifecycle.evaluate({'os': 'ID=fedora\nVERSION_ID=43', 'collected': now - 60}, now, 7200)
    missing = os_lifecycle.evaluate(None, now, 7200)
    for result in (covered, unknown, missing):
        assert result['catalog_revision'] == os_lifecycle.CATALOG_REVISION
        assert result['catalog_reviewed'] == os_lifecycle.CATALOG_REVIEWED


def test_report_lists_entries_with_sources_and_history():
    report = os_lifecycle.catalog_report()
    assert report['revision'] == os_lifecycle.CATALOG_REVISION
    assert report['fingerprint'] == os_lifecycle.catalog_fingerprint()
    assert [(row['distribution'], row['release']) for row in report['entries']] == sorted(os_lifecycle.CATALOG)
    debian12 = next(row for row in report['entries'] if row['release'] == '12')
    assert debian12['extended_coverage'] == 'debian_lts'
    assert debian12['lts_architectures'] == sorted(os_lifecycle.CATALOG[('debian', '12')]['lts_architectures'])
    assert debian12['source']['url'] == 'https://www.debian.org/releases/'
    ubuntu2004 = next(row for row in report['entries'] if row['release'] == '20.04')
    assert ubuntu2004['extended_coverage'] == 'ubuntu_pro_entitlement'
    interim = next(row for row in report['entries'] if row['release'] == '26.10')
    assert interim['extended_until'] is None and interim['extended_coverage'] is None
    assert report['history'][0]['revision'] == report['revision']
    # The report is a copy: callers cannot mutate the shipped catalog.
    report['entries'][0]['source']['url'] = 'https://example.invalid/'
    report['history'][0]['sources'].append('https://example.invalid/')
    assert os_lifecycle.catalog_report()['entries'][0]['source']['url'] != 'https://example.invalid/'
    assert 'https://example.invalid/' not in os_lifecycle.CATALOG_HISTORY[-1]['sources']


def test_every_role_reads_the_catalog_without_inventory_or_changes(client):
    def state():
        with Session() as s:
            return (s.scalar(select(func.count()).select_from(Job)),
                    sorted((row.key, repr(row.value)) for row in s.scalars(select(Setting))))
    for role in ('viewer', 'operator', 'admin'):
        client.cookies.clear()
        login_as(client, 'catalog-' + role, role)
        before, statements = state(), []

        def sql(conn, cursor, statement, parameters, context, many):
            statements.append(statement)
        event.listen(engine, 'before_cursor_execute', sql)
        try:
            r = client.get(URL)
        finally:
            event.remove(engine, 'before_cursor_execute', sql)
        assert r.status_code == 200
        assert r.json() == os_lifecycle.catalog_report()
        assert not any('FROM hosts' in item for item in statements)
        assert state() == before
    client.cookies.clear()
    client.headers.pop('X-CSRF-Token', None)
    assert client.get(URL).status_code == 401


def test_migration_queue_reports_the_catalog_revision(client):
    login_as(client, 'catalog-queue', 'viewer')
    r = client.get('/api/os-lifecycle/migration-queue')
    assert r.status_code == 200
    assert r.json()['catalog_revision'] == os_lifecycle.CATALOG_REVISION
    assert r.json()['catalog_reviewed'] == os_lifecycle.CATALOG_REVIEWED


def test_security_scope_and_architectures_are_covered_by_revision():
    base = os_lifecycle.catalog_fingerprint()
    for field, value in [('channel', 'standard'), ('architectures', frozenset({'s390x'}))]:
        catalog = copy.deepcopy(os_lifecycle.CATALOG)
        catalog['almalinux', '8.10'][field] = value
        assert os_lifecycle.catalog_fingerprint(catalog) != base
