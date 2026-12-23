import time

import pytest
from sqlalchemy import event

from app import exposure_timing
from app.advisories import ExposureHistory
from app.db import Host, Session
from tests.test_route_roles import session_for

URL = '/api/cve-exposure/timing'


def seed():
    now = time.time()
    with Session() as s:
        for index in range(8):
            s.add(Host(id=str(index), name='Node '+str(index), address='192.0.2.1', fingerprint='',
                       enabled=index != 6, deleted_at=now if index == 7 else 0, last_seen=now,
                       inventory={'collected':now if index != 1 else 1,
                                  'reboot':{'required':True,'packages':['libc'],'packages_truncated':False}}))
            s.add(ExposureHistory(id=str(index), host_id=str(index), package='libc', advisory_id='fixture',
                     first_affected_at=now-10*86400, last_observed_at=now-(8*86400 if index == 4 else 1),
                     resolved_at=now-86400 if index in (0,1,2) else 0, reopened=int(index==1),
                     resolved_status='not-listed' if index==2 else 'fixed' if index in (0,1) else '',
                     resolved_version='2', first_affected_version='1'))
        s.get(ExposureHistory,'5').last_observed_at = now+86400
        s.commit()


def test_inventory_cutoff_tracks_live_policy_on_pinned_and_empty_pages(admin, monkeypatch):
    seed()
    monkeypatch.setattr(exposure_timing.fleet_queries, 'freshness_window', lambda cfg: 7200)
    first = admin.get(URL).json()
    assert first['inventory_fresh_after'] == first['inventory_checked_at'] - 7200
    pinned = {key: first[key] for key in ('revision', 'as_of')}
    monkeypatch.setattr(exposure_timing.fleet_queries, 'freshness_window', lambda cfg: 600)
    for offset in (0, 100):
        page = admin.get(URL, params={**pinned, 'offset': offset}).json()
        assert page['revision'] == first['revision'] and page['as_of'] == first['as_of']
        assert page['inventory_fresh_after'] == page['inventory_checked_at'] - 600
        assert bool(page['items']) == (offset == 0)


def test_exposure_cohort_and_paged_drilldown_match_without_loading_host_objects(admin):
    seed()
    loaded = []
    def seen(target, context):
        loaded.append(target)
    event.listen(Host, 'load', seen)
    try:
        body = admin.get(URL+'?limit=2').json()
        assert body['cohort'] == 5 and body['servers_in_window'] == 6
        assert body['time_to_fix']['median_seconds'] == 9*86400
        assert not body['effective_fix_verified']
        assert body['items'][0]['reboot_state'] == 'required'
        assert body['items'][1]['reboot_state'] == 'unknown'
        params = {'revision':body['revision'], 'as_of':body['as_of']}
        second = admin.get(URL, params={**params, 'limit':2, 'offset':2}).json()
        assert [x['id'] for x in second['items']] == ['2','3']
        for bucket in exposure_timing.BUCKETS:
            result = admin.get(URL, params={**params,'bucket':bucket}).json()
            assert result['matching_rows'] == body[bucket] == 1
            assert result['items'][0]['category'] == bucket
        assert not loaded
    finally:
        event.remove(Host, 'load', seen)
    with Session() as s:
        s.get(Host,'0').enabled = False
        s.commit()
    assert admin.get(URL, params=params).status_code == 409
    assert admin.get(URL+'?days=1').json()['cohort'] == 0


def test_limits_and_no_partial_denominator(admin, monkeypatch):
    seed()
    monkeypatch.setattr(exposure_timing, 'MAX_COHORT', 3)
    assert admin.get(URL).status_code == 422
    assert admin.get(URL+'?bucket=other').status_code == 400
    assert admin.get(URL+'?as_of=10').status_code == 409
    assert admin.get(URL+'?days=366').status_code == 422
    assert admin.get(URL+'?limit=101').status_code == 422


@pytest.mark.parametrize('role', ['viewer','operator'])
def test_restricted(admin, role):
    seed()
    assert session_for(admin, role).get(URL).status_code == 403


def test_scale_projection_is_bounded_and_never_loads_inventory_blobs(admin):
    from app.db import engine
    now = time.time()
    with Session() as s:
        for start in range(0, 5000, 500):
            s.bulk_insert_mappings(Host, [dict(id=str(i), name='node'+str(i), address='192.0.2.1', fingerprint='')
                                          for i in range(start,start+500)])
            s.bulk_insert_mappings(ExposureHistory, [dict(id=str(i), host_id=str(i), advisory_id='test', package='fixture',
                                                         first_affected_at=now-3600, last_observed_at=now-1)
                                                    for i in range(start,start+500)])
        s.commit()
    statements = []
    def observe(conn, cursor, statement, *args):
        if statement.lstrip().upper().startswith('SELECT'):
            statements.append(statement.lower())
    event.listen(engine, 'before_cursor_execute', observe)
    try:
        with Session() as s:
            data = exposure_timing.report(s, 7, 'open', 4900, 100)
    finally:
        event.remove(engine, 'before_cursor_execute', observe)
    assert data['matching_rows'] == data['cohort'] == 5000
    assert len(data['items']) == 100 and len(statements) <= 5
    assert all('hosts.telemetry' not in query and 'hosts.baseline' not in query for query in statements)
    assert 'hosts.inventory' not in statements[0]


STATUS = ('Package: libc-bin\nArchitecture: amd64\nVersion: 2+b1\n'
          'Source: libc (2)\nStatus: install ok installed\n')


def test_check_selected_source_and_pin_evidence(admin):
    seed()
    with Session() as s:
        h = s.get(Host, '0')
        h.inventory = {**h.inventory, 'os':'ID=debian\nVERSION_ID=12', 'status':STATUS, 'private':'SECRET'}
        s.get(ExposureHistory, '0').ecosystem = 'Debian:12'
        s.commit()
    first = admin.get(URL).json()
    assert all('installed_source' not in item for item in first['items'])
    params = dict(as_of=first['as_of'], revision=first['revision'], inspect_id='0')
    response = admin.get(URL, params=params)
    assert response.status_code == 200
    assert 'SECRET' not in response.text and 'libc-bin' not in response.text
    checked = response.json()
    assert checked['items'][0]['installed_source'] == {
        'state': 'matches_resolution', 'version': '2', 'binary_count': 1, 'reboot_marker': 'no_match'}
    assert checked['items'][0]['reboot_state'] == 'required'
    assert checked['effective_fix_verified'] == 0
    assert admin.get(URL, params={**params, 'offset':1}).status_code == 409
    with Session() as s:
        s.get(ExposureHistory, '0').resolved_version = '3'
        s.commit()
    assert admin.get(URL, params=params).status_code == 409


@pytest.mark.parametrize('status, expected', [
    (STATUS.replace('libc (2)', 'libc (3)'), 'different_version'),
    (STATUS + '\n' + STATUS.replace('amd64','arm64').replace('libc (2)','libc (3)'), 'mixed_versions'),
    (STATUS + '\n' + STATUS, 'package_unverified'),
    (STATUS.replace('ok installed','ok unpacked'), 'package_unverified'),
    (STATUS.replace('libc (2)','another (2)'), 'source_not_observed'),
    (STATUS.replace('Source:', 'Source: fake\nSource:'), 'inventory_unavailable'),
])
def test_installed_source_limits(status, expected):
    item = dict(package='libc', resolved_version='2', resolved_status='fixed',
                ecosystem='Debian:12', resolved_at=9, reboot_observed=10)
    inv = {'os':'ID=debian\nVERSION_ID=12', 'status':status}
    check = exposure_timing.installed_source
    assert check(item, inv, True)['state'] == expected
    assert check(item, inv, False)['state'] == 'stale_inventory'
    assert check({**item, 'resolved_status':'not-listed'}, inv, True)['state'] == 'no_explicit_resolution'
    assert check({**item, 'resolved_at':11}, inv, True)['state'] == 'inventory_predates_resolution'
    assert check(item, {**inv, 'package_manager':'rpm'}, True)['state'] == 'ecosystem_unverified'


def test_missing_or_ineligible_evidence_is_never_a_match(admin):
    seed()
    assert admin.get(URL, params={'inspect_id':'3'}).status_code == 409
    assert admin.get(URL, params={'inspect_id':'2'}).status_code == 409
    result = admin.get(URL, params={'inspect_id':'0'}).json()
    assert result['items'][0]['installed_source']['state'] == 'inventory_unavailable'
    assert result['effective_fix_verified'] == 0
    assert session_for(admin, 'viewer').get(URL, params={'inspect_id':'0'}).status_code == 403


@pytest.mark.parametrize('required,names,truncated,expected', [
    (True, ['libc-bin'], False, 'binary_listed'),
    (True, ['libc-bin:amd64'], True, 'binary_listed'),
    (True, ['libc-bin:arm64'], False, 'no_match'),
    (True, ['libc'], False, 'no_match'),
    (True, ['other'], True, 'incomplete'),
    (True, [], False, 'incomplete'),
    (False, [], False, 'no_marker'),
    (False, ['libc-bin'], False, 'unknown'),
    (True, ['libc-bin', 'libc-bin'], False, 'unknown'),
    (True, ['libc-bin'], 1, 'unknown'),
])
def test_marker_only_matches_fresh_installed_binary_names(required, names, truncated, expected):
    item = dict(package='libc', resolved_version='2', resolved_status='fixed',
                ecosystem='Debian:12', resolved_at=9, reboot_observed=10)
    inv = {'os': 'ID=debian\nVERSION_ID=12', 'status': STATUS, 'collected': 10,
           'reboot': {'required': required, 'packages': names, 'packages_truncated': truncated}}
    check = exposure_timing.installed_source
    assert check(item, inv, True)['reboot_marker'] == expected
    assert 'reboot_marker' not in check(item, inv, False)
    assert 'reboot_marker' not in check({**item, 'resolved_version': '3'}, inv, True)
    assert 'reboot_marker' not in check({**item, 'resolved_at': 11}, inv, True)
