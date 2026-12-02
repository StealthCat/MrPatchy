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
    assert kind == 'queue' and row['phase'] == 'subscription_required' and row['deadline'] == '2030-05-31'
    assert row['candidate'] is None  # no reviewed adjacent path from 20.04: "none known"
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
    (DEBIAN_11, 'unknown_release'),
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
    add('d11', DEBIAN_11, name='old debian')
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
    # Sorted by deadline: Debian 12 LTS (2028-06-30) before Ubuntu 20.04 Pro (2030-05-31); names break ties.
    assert [row['host_id'] for row in rows] == ['d12', 'u20-a', 'u20-b', 'offline']
    assert [(g['vendor'], g['release'], len(g['servers'])) for g in result['groups']] == [('Debian', '12', 1), ('Ubuntu', '20.04', 3)]
    assert result['groups'][1]['candidate'] is None and result['groups'][0]['candidate']['version'] == '13'
    found = evidence(result)
    assert set(found) == {'d11', 'stale', 'legacy', 'pi'}
    assert found['legacy']['coverage'] == 'derivative_unverified' and found['stale']['coverage'] == 'stale_inventory'
    assert 'fresh' not in by_id(result) and 'fresh' not in found
    for hidden in ('off', 'gone', 'enrolling'):
        assert hidden not in by_id(result) and hidden not in found
    assert all('private' not in str(row) and 'inventory' not in row for row in rows + list(found.values()))
    page = admin.get(URL, params={'limit': 2, 'offset': 2, 'evidence_limit': 1, 'evidence_offset': 3}).json()
    assert [row['host_id'] for row in queue_rows(page)] == ['u20-b', 'offline'] and page['total'] == 4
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
