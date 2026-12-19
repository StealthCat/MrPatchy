"""Report-only OS migration queue for servers near or past support end (#1948, part of #341)."""
import time
from datetime import datetime, timezone

import pytest
from sqlalchemy import event, func, inspect, select

from app import os_migration_queue as mq, os_upgrade
from app.db import Host, Job, Session, Setting, engine
from app.identity import User

URL = '/api/os-lifecycle/migration-queue'
UBUNTU_2004 = 'ID=ubuntu\nVERSION_ID="20.04"\n'
UBUNTU_2204 = 'ID=ubuntu\nVERSION_ID="22.04"\n'
UBUNTU_2404 = 'ID=ubuntu\nVERSION_ID="24.04"\n'
UBUNTU_2610 = 'ID=ubuntu\nVERSION_ID="26.10"\n'
DEBIAN_11 = 'ID=debian\nVERSION_ID="11"\n'
DEBIAN_12 = 'ID=debian\nVERSION_ID="12"\n'
DEBIAN_13 = 'ID=debian\nVERSION_ID="13"\n'
PI_STATUS = 'Package: raspi-config\nStatus: install ok installed\n'


def ts(value):
    return datetime.fromisoformat(value).replace(tzinfo=timezone.utc).timestamp()


def add(host_id, os_text, *, architecture='amd64', age=60, now=None, state='online', status='', files=None,
        summary=True, **fields):
    now = time.time() if now is None else now
    inventory = {'os': os_text, 'architecture': architecture, 'status': status, 'files': files or {},
                 'collected': now - age, 'private': 'x' * 2000}
    with Session() as s:
        host = Host(id=host_id, name=fields.pop('name', host_id), address='192.0.2.70', fingerprint='fixture',
                    state=state, last_seen=now, inventory=inventory, **fields)
        s.add(host)
        s.flush()
        if summary:
            os_upgrade.store(s, host, inventory)
        s.commit()


def login_as(client, name, role):
    from app.security import password_hash
    with Session() as s:
        s.add(User(username=name, password=password_hash('long-test-password'), role=role))
        s.commit()
    r = client.post('/api/login', json={'username': name, 'password': 'long-test-password'})
    assert r.status_code == 200
    client.headers['X-CSRF-Token'] = r.json()['csrf']


def queue_rows(result):
    return [row for group in result['groups'] for row in group['servers']]


def by_id(result):
    return {row['host_id']: row for row in queue_rows(result)}


def evidence(result):
    return {row['host_id']: row for row in result['needs_evidence']['items']}


# Pure classification at fixed dates ------------------------------------------------------------------------

NOW = ts('2026-11-04T13:00:00')


def summary_for(inventory):
    return os_upgrade.snapshot({'status': '', 'files': {}, **inventory})


def classify(os_text, now=NOW, architecture='amd64', warning=90, summary=None, collected=None):
    inventory = {'os': os_text, 'architecture': architecture, 'collected': now - 60 if collected is None else collected}
    return mq.classify(inventory, summary_for(inventory) if summary is None else summary, now, 7200, warning)


def test_lts_and_interim_phases_deadlines_and_candidate_paths():
    kind, row = classify(UBUNTU_2004)
    assert kind == 'queue' and row['phase'] == 'subscription_required' and row['deadline'] == '2025-05-31'
    assert row['days_remaining'] < 0 and row['extended_until'] == '2030-05-31'
    assert row['candidate']['version'] == '22.04' and row['candidate']['suite'] == 'jammy'
    assert not row['candidate']['conditional']
    kind, row = classify(DEBIAN_12)
    assert kind == 'queue' and row['phase'] == 'debian_lts' and row['deadline'] == '2028-06-30'
    assert row['candidate']['version'] == '13' and row['candidate']['suite'] == 'trixie'
    kind, row = classify(DEBIAN_12, architecture='riscv64')
    assert kind == 'queue' and row['phase'] == 'architecture_unverified'
    assert row['deadline'] == '2026-07-11' and row['days_remaining'] < 0  # never the unverified LTS date
    # Interim 26.10 is standard until 2027-07-31: inside a 300-day window, outside a 90-day one.
    assert classify(UBUNTU_2610) == (None, None)
    kind, row = classify(UBUNTU_2610, warning=300)
    assert kind == 'queue' and row['phase'] == 'ending_soon' and row['deadline'] == '2027-07-31'
    assert row['candidate'] is None and row['days_remaining'] == (datetime(2027, 7, 31).date() - datetime(2026, 11, 4).date()).days
    # LTS release well inside standard support, and a disabled warning window.
    assert classify(UBUNTU_2404) == (None, None)
    kind, row = classify(UBUNTU_2204, now=ts('2027-04-01T00:00:00'))
    assert kind == 'queue' and row['phase'] == 'ending_soon' and row['candidate']['version'] == '24.04'
    assert classify(UBUNTU_2204, now=ts('2027-04-01T00:00:00'), warning=0) == (None, None)


def test_ended_release_reports_last_reviewed_date():
    later = ts('2031-01-01T00:00:00')
    kind, row = classify(UBUNTU_2610, now=later)
    assert kind == 'queue' and row['phase'] == 'ended' and row['deadline'] == '2027-07-31' and row['days_remaining'] < 0
    kind, row = classify(DEBIAN_12, now=later)
    assert kind == 'queue' and row['phase'] == 'ended' and row['deadline'] == '2028-06-30'


def test_debian_lts_end_inside_window_is_flagged():
    kind, row = classify(DEBIAN_12, now=ts('2028-05-01T00:00:00'))
    assert kind == 'queue' and row['phase'] == 'lts_ending_soon' and row['deadline'] == '2028-06-30'


@pytest.mark.parametrize('os_text,expected', [
    (DEBIAN_11.replace('11', '99'), 'unknown_release'),
    ('ID=fedora\nVERSION_ID=41\n', 'unsupported_distribution'),
    ('ID=linuxmint\nVERSION_ID="22"\n', 'unsupported_distribution'),
    ('ID=raspbian\nVERSION_ID="12"\n', 'unsupported_distribution'),
    ('', 'unsupported_distribution'),
])
def test_unmatched_releases_need_evidence(os_text, expected):
    kind, row = classify(os_text)
    assert kind == 'evidence' and row['coverage'] == expected and row['reason']


def test_missing_and_stale_dates_need_evidence_never_safe():
    assert classify(UBUNTU_2004, collected=NOW - 86400)[1]['coverage'] == 'stale_inventory'
    assert classify(UBUNTU_2404, collected=NOW - 86400)[0] == 'evidence'  # stale is never "safe"
    assert classify(UBUNTU_2004, collected='yesterday')[1]['coverage'] == 'missing_inventory'
    assert classify(UBUNTU_2004, collected=None, summary={})[0] == 'evidence'


def test_debian_id_derivative_is_not_given_debian_lifecycle():
    inventory = {'os': DEBIAN_12, 'architecture': 'arm64', 'collected': NOW - 60}
    pi = os_upgrade.snapshot({**inventory, 'status': PI_STATUS, 'files': {}})
    kind, row = mq.classify(inventory, pi, NOW, 7200, 90)
    assert kind == 'evidence' and row['coverage'] == 'unsupported_distribution'


@pytest.mark.parametrize('summary', [None, {}, {'version': 2}, {'version': 1, 'valid': False},
                                     {'version': 1, 'valid': True, 'collected': NOW - 60},
                                     {'version': 1, 'valid': True, 'collected': NOW - 60, 'detected': {'status': 'unknown'}},
                                     {'version': 1, 'valid': True, 'collected': NOW - 61, 'detected': {'status': 'available'}}])
def test_summary_that_cannot_rule_out_a_derivative_needs_evidence(summary):
    inventory = {'os': DEBIAN_12, 'architecture': 'arm64', 'collected': NOW - 60}
    kind, row = mq.classify(inventory, summary, NOW, 7200, 90)
    assert kind == 'evidence' and row['coverage'] == 'derivative_unverified'


# API ------------------------------------------------------------------------------------------------------

def test_api_groups_sorts_paginates_and_separates_evidence(admin):
    now = time.time()
    add('u20-b', UBUNTU_2004, name='beta')
    add('u20-a', UBUNTU_2004, name='alpha')
    add('d12', DEBIAN_12, name='debian twelve')
    add('unmapped', DEBIAN_11.replace('11', '99'), name='unmapped debian')
    add('stale', UBUNTU_2004, name='stale one', age=10 * 86400)
    add('legacy', UBUNTU_2004, name='no summary', summary=False)
    add('pi', DEBIAN_12, name='pi', status=PI_STATUS)
    add('offline', UBUNTU_2004, name='offline server', state='offline', age=120)
    add('fresh', UBUNTU_2404, name='current lts')
    add('off', UBUNTU_2004, name='disabled', enabled=False)
    add('gone', UBUNTU_2004, name='deleted', deleted_at=now)
    add('enrolling', UBUNTU_2004, name='enrolling', state='enrolling')
    r = admin.get(URL)
    assert r.status_code == 200, r.text
    result = r.json()
    assert result['report_only'] is True and result['total'] == 4
    rows = queue_rows(result)
    # Unverified Pro coverage must not move Ubuntu behind Debian LTS.
    assert [row['host_id'] for row in rows] == ['u20-a', 'u20-b', 'offline', 'd12']
    assert rows[2]['prerequisites'] == ['contact', 'entitlement', 'offer', 'review']
    assert [(g['vendor'], g['release'], len(g['servers'])) for g in result['groups']] == [('Ubuntu', '20.04', 3), ('Debian', '12', 1)]
    assert result['groups'][0]['candidate'] == rows[2]['candidate'] and result['groups'][1]['candidate']['version'] == '13'
    found = evidence(result)
    assert set(found) == {'unmapped', 'stale', 'legacy', 'pi'}
    assert found['legacy']['coverage'] == 'derivative_unverified' and found['stale']['coverage'] == 'stale_inventory'
    assert 'fresh' not in by_id(result) and 'fresh' not in found
    for hidden in ('off', 'gone', 'enrolling'):
        assert hidden not in by_id(result) and hidden not in found
    assert all('private' not in str(row) and 'inventory' not in row for row in rows + list(found.values()))
    page = admin.get(URL, params={'limit': 2, 'offset': 2, 'evidence_limit': 1, 'evidence_offset': 3}).json()
    assert [row['host_id'] for row in queue_rows(page)] == ['offline', 'd12'] and page['total'] == 4
    assert len(page['needs_evidence']['items']) == 1 and page['needs_evidence']['total'] == 4
    for bad in ({'limit': 0}, {'limit': 201}, {'offset': -1}, {'evidence_limit': 500}):
        assert admin.get(URL, params=bad).status_code == 422


def test_every_role_can_read_and_nothing_is_started(client):
    add('u20', UBUNTU_2004)

    def state():
        with Session() as s:
            return (s.scalar(select(func.count()).select_from(Job)),
                    sorted((row.key, repr(row.value)) for row in s.scalars(select(Setting))))
    for role in ('viewer', 'operator', 'admin'):
        client.cookies.clear()
        login_as(client, 'mq-' + role, role)
        before = state()
        r = client.get(URL)
        assert r.status_code == 200 and r.json()['total'] == 1
        assert state() == before  # no job, schedule, setting or summary change
    client.cookies.clear()
    client.headers.pop('X-CSRF-Token', None)
    assert client.get(URL).status_code == 401


def test_queue_reads_one_projection_without_loading_full_inventory(admin):
    for index in range(15):
        add('bounded-' + str(index), UBUNTU_2004)
    queries, loaded = [], []

    def sql(conn, cursor, statement, parameters, context, many):
        if 'FROM hosts' in statement:
            queries.append(statement)

    def load(host, context):
        loaded.append(host.id)
        assert {'inventory', 'telemetry', 'baseline'} <= inspect(host).unloaded

    event.listen(engine, 'before_cursor_execute', sql)
    event.listen(Host, 'load', load)
    try:
        response = admin.get(URL)
    finally:
        event.remove(engine, 'before_cursor_execute', sql)
        event.remove(Host, 'load', load)
    assert response.status_code == 200 and response.json()['total'] == 15
    assert len(loaded) == 15 and len(queries) == 1


def test_fleet_page_has_report_only_queue_section():
    from pathlib import Path
    app_js = (Path(__file__).resolve().parent.parent / 'app/static/app.js').read_text()
    assert "/os-lifecycle/migration-queue" in app_js and "['lifecycle','OS support']" in app_js
    assert 'renderOsMigrationQueue' in app_js


# Grouping by asset owner, site or criticality (#2341) -----------------------------------------------------


def asset(owner='', site='', criticality='', environment='', tags=()):
    return {'tags': list(tags), 'owner': owner, 'site': site, 'criticality': criticality, 'environment': environment}


def seed_assets():
    add('u20-ops', UBUNTU_2004, name='alpha', asset=asset('ops', 'lon', 'critical', 'production'))
    add('d12-ops', DEBIAN_12, name='bravo', asset=asset('ops', 'nyc', 'low'))
    add('u20-dev', UBUNTU_2004, name='charlie', asset=asset('Dev', 'lon', 'high'))
    add('d12-none', DEBIAN_12, name='delta', asset=asset())
    add('u20-bad', UBUNTU_2004, name='echo', asset={'owner': 'ops', 'criticality': 'extreme'})
    add('fresh', UBUNTU_2404, name='current', asset=asset('ops'))


def test_default_release_grouping_is_unchanged_and_rows_carry_asset(admin):
    seed_assets()
    result = admin.get(URL).json()
    assert result['group_by'] == 'release' and result['total'] == 5
    assert [(g['vendor'], g['release']) for g in result['groups']] == [('Ubuntu', '20.04'), ('Debian', '12')]
    assert all('group_by' not in g and 'releases' not in g for g in result['groups'])
    rows = by_id(result)
    assert {k: rows['u20-ops'][k] for k in ('owner', 'site', 'criticality', 'environment', 'asset_valid')} == {
        'owner': 'ops', 'site': 'lon', 'criticality': 'critical', 'environment': 'production', 'asset_valid': True}
    # Invalid stored metadata is reported, never partially trusted.
    assert rows['u20-bad']['asset_valid'] is False and rows['u20-bad']['owner'] == '' and rows['u20-bad']['criticality'] == ''


def test_group_by_owner_site_and_criticality(admin):
    seed_assets()
    owner = admin.get(URL, params={'group_by': 'owner'}).json()
    assert owner['group_by'] == 'owner' and owner['total'] == 5
    assert [(g['label'], g['value'], g['assigned'], [r['host_id'] for r in g['servers']]) for g in owner['groups']] == [
        ('Dev', 'Dev', True, ['u20-dev']),
        ('ops', 'ops', True, ['u20-ops', 'd12-ops']),
        ('No owner assigned', None, False, ['u20-bad', 'd12-none'])]
    ops = owner['groups'][1]
    assert ops['deadline'] == '2025-05-31' and ops['releases'] == ['Ubuntu 20.04 LTS', 'Debian 12 (bookworm)']
    assert ops['servers'][1]['candidate']['version'] == '13' and ops['servers'][0]['candidate']['version'] == '22.04'
    site = admin.get(URL, params={'group_by': 'site'}).json()
    assert [(g['label'], len(g['servers'])) for g in site['groups']] == [
        ('lon', 2), ('nyc', 1), ('No site assigned', 2)]
    crit = admin.get(URL, params={'group_by': 'criticality'}).json()
    assert [g['label'] for g in crit['groups']] == ['critical', 'high', 'low', 'No criticality assigned']
    assert sum(len(g['servers']) for g in crit['groups']) == crit['total'] == 5
    for bad in ('host', 'environment', 'RELEASE', ''):
        assert admin.get(URL, params={'group_by': bad}).status_code == 422


def test_grouped_pages_keep_groups_contiguous(admin):
    seed_assets()
    full = [r['host_id'] for r in queue_rows(admin.get(URL, params={'group_by': 'owner'}).json())]
    pages = []
    for offset in range(0, 5, 2):
        page = admin.get(URL, params={'group_by': 'owner', 'limit': 2, 'offset': offset}).json()
        assert page['total'] == 5
        pages += [r['host_id'] for r in queue_rows(page)]
    assert pages == full
    second = admin.get(URL, params={'group_by': 'owner', 'limit': 2, 'offset': 2}).json()
    assert [(g['label'], len(g['servers'])) for g in second['groups']] == [('ops', 1), ('No owner assigned', 1)]


def test_pure_builder_rejects_unknown_grouping():
    with Session() as s, pytest.raises(ValueError):
        mq.build(s, NOW, 7200, 90, group_by='environment')


def test_queue_ui_offers_group_by_and_stays_report_only():
    from pathlib import Path
    app_js = (Path(__file__).resolve().parent.parent / 'app/static/app.js').read_text()
    assert 'os-migration-group-by' in app_js and 'group_by:state.group' in app_js
    assert "OS_MIGRATION_GROUPS={release:'Release',owner:'Owner',site:'Site',criticality:'Criticality'}" in app_js
    assert 'It never starts, schedules or approves an upgrade' in app_js


def test_vendor_deadlines_are_distinct_from_upgrade_offers():
    kind, row = classify(DEBIAN_11)
    assert kind == 'queue' and row['deadline'] == '2026-08-31'
    assert row['phase'] == 'ended' and row['candidate']['version'] == '12'
    assert 'review' in row['prerequisites']
    assert 'offer' in row['prerequisites']
    assert 'target_coverage' in row['prerequisites']
    assert classify(DEBIAN_11, now=ts('2028-07-01T00:00:00'))[1]['candidate'] is None
    alma = 'ID=almalinux\nVERSION_ID=8.10'
    kind, row = classify(alma, now=ts('2029-05-20T00:00:00'), architecture='x86_64')
    assert kind == 'queue' and row['deadline'] == '2029-05-31'
    assert row['candidate'] is None and 'no_path' in row['prerequisites']
    assert classify(alma, architecture='unknown')[0] == 'evidence'
    assert classify(alma.replace('8.10', '8.9'))[0] == 'evidence'
    assert classify(alma.replace('almalinux', 'rocky'))[0] == 'evidence'
    assert classify(alma, architecture='x86_64')[0] is None
    assert classify(alma, now=ts('2029-06-01T00:00:00'), architecture='x86_64')[1]['phase'] == 'ended'
