"""Read-only rollout ring plan preview against the current enabled fleet (#1946)."""

import time
from copy import deepcopy

import pytest
from sqlalchemy import func, select

from app import rollout_ring_preview
from app.db import Audit, Host, Job, Session
from tests.test_route_roles import session_for

API = '/api/operations/rollout-ring-definitions'
DEFINITION = {
    'version': 1,
    'rings': [{'name': 'canary', 'canary': True, 'hosts': ['alpha'], 'max_parallel': 1},
              {'name': 'stable', 'hosts': ['beta', 'gamma', 'retired', 'paused', 'ghost', 'twin'],
               'max_parallel': 2}],
    'limits': [{'scope': 'site', 'name': 'east', 'max_unavailable': 1}],
}


def preview(record, servers, now=1000):
    return rollout_ring_preview.preview(record, servers, now=now)


def server(sid, name, site='east', enabled=True, deleted=False):
    return {'id': sid, 'name': name, 'last_seen': 1000, 'held': False, 'state': 'online', 'enabled': enabled, 'deleted': deleted,
            'asset': {'site': site} if site is not None else {}}


FLEET = [server('h-alpha', 'alpha'), server('h-beta', 'beta'), server('h-gamma', 'gamma', 'west'),
         server('h-retired', 'retired', deleted=True), server('h-paused', 'paused', enabled=False),
         server('h-twin-1', 'twin'), server('h-twin-2', 'twin'), server('h-other', 'other')]
RECORD = {'id': 'r1', 'name': 'production', 'revision': 3, 'definition': DEFINITION}


def test_targets_only_current_enabled_servers_and_lists_exclusions():
    result = preview(RECORD, FLEET)
    assert [[t['server_id'] for t in ring['targets']] for ring in result['rings']] == [
        ['h-alpha'], ['h-beta', 'h-gamma']]
    assert {(e['entry'], e['reason'], e['server_id']) for e in result['excluded']} == {
        ('retired', 'deleted', 'h-retired'), ('paused', 'disabled', 'h-paused'),
        ('ghost', 'not_found', None), ('twin', 'ambiguous', None)}
    assert result['read_only'] is True and result['plannable'] is False
    assert 'Some ring entries are excluded' in result['blockers']


def test_entry_matching_several_deleted_hosts_names_none_and_keeps_a_stable_digest():
    record = deepcopy(RECORD)
    record['definition']['rings'][1]['hosts'] = ['beta', 'gamma', 'retired']
    base = [server('h-alpha', 'alpha'), server('h-beta', 'beta'), server('h-gamma', 'gamma', 'west')]
    olds = [server('old-a', 'retired', deleted=True), server('old-b', 'retired', deleted=True)]
    forward = preview(record, base + olds)
    reverse = preview(record, base + olds[::-1])
    assert forward['excluded'] == reverse['excluded'] == [
        {'ring': 'stable', 'entry': 'retired', 'reason': 'deleted', 'server_id': None, 'server_name': None}]
    assert forward['digest'] == reverse['digest']
    # A unique deleted match still names its server.
    single = preview(record, base + olds[:1])
    assert single['excluded'][0]['server_id'] == 'old-a'


def test_site_limit_is_satisfied_only_with_known_membership():
    record = deepcopy(RECORD)
    record['definition']['rings'][1]['hosts'] = ['beta', 'gamma']
    clean = preview(record, FLEET[:3])
    [limit] = clean['limits']
    assert (limit['status'], limit['members'], limit['membership_source']) == (
        'satisfied', ['h-alpha', 'h-beta'], 'asset_catalog')
    assert clean['plannable'] is True and clean['blockers'] == []
    # A server outside the rings with no site may still share the budget: unverified, not satisfied.
    unknown = preview(record, FLEET[:3] + [server('h-x', 'x', site=None)])
    assert unknown['limits'][0]['status'] == 'unverified'
    assert unknown['limits'][0]['unknown_membership'] == ['h-x']
    assert unknown['unknown_membership_servers'] == ['h-x']
    assert unknown['plannable'] is False
    # Free-text sites that a limit cannot name are reported as a gap too.
    spaced = preview(record, FLEET[:3] + [server('h-y', 'y', site='East DC')])
    assert spaced['limits'][0]['status'] == 'unverified'


def test_zero_budget_and_missing_service_membership_block_planning():
    record = deepcopy(RECORD)
    record['definition']['rings'][1]['hosts'] = ['beta', 'gamma']
    record['definition']['limits'] = [{'scope': 'site', 'name': 'east', 'max_unavailable': 0},
                                      {'scope': 'service', 'name': 'web', 'max_unavailable': 5}]
    site, service = preview(record, FLEET[:3])['limits']
    assert site['status'] == 'violation'
    assert [(v['ring'], v['servers']) for v in site['violations']] == [('canary', ['h-alpha']), ('stable', ['h-beta'])]
    assert (service['status'], service['membership_source']) == ('unverified', 'asset_catalog')
    assert service['unknown_membership'] == ['h-alpha', 'h-beta', 'h-gamma']


def test_id_entries_resolve_and_duplicate_resolution_targets_once():
    record = deepcopy(RECORD)
    record['definition']['rings'] = [{'name': 'canary', 'canary': True, 'hosts': ['h-twin-1', 'h-alpha']},
                                     {'name': 'stable', 'hosts': ['alpha']}]
    result = preview(record, FLEET)
    assert [t['server_id'] for t in result['rings'][0]['targets']] == ['h-twin-1', 'h-alpha']
    assert result['rings'][1]['targets'] == []
    assert result['excluded'] == [{'ring': 'stable', 'entry': 'alpha', 'reason': 'duplicate_server',
                                   'server_id': 'h-alpha', 'server_name': 'alpha'}]
    assert 'A ring has no current enabled target' in result['blockers']


def test_digest_binds_revision_targets_membership_and_exclusions():
    base = preview(RECORD, FLEET)
    assert base['digest'] == preview(RECORD, list(reversed(FLEET)))['digest']
    changed = [preview({**RECORD, 'revision': 4}, FLEET),
               preview(RECORD, FLEET[:2] + [server('h-gamma', 'gamma', 'east')] + FLEET[3:]),
               preview(RECORD, FLEET[:4] + [server('h-paused', 'paused')] + FLEET[5:]),
               preview(RECORD, FLEET + [server('h-late', 'late', site=None)])]
    assert len({base['digest']} | {c['digest'] for c in changed}) == 5


def add_hosts(rows):
    with Session() as s:
        for sid, name, enabled, deleted_at, site in rows:
            s.add(Host(id=sid, name=name, address='192.0.2.1', fingerprint='test', state='online',
                       last_seen=time.time(), enabled=enabled, deleted_at=deleted_at, asset={'site': site} if site else {}))
        s.commit()


def test_preview_endpoint_is_read_only_for_every_reader_role(admin, monkeypatch):
    monkeypatch.setattr('app.worker.enqueue', lambda *args, **kwargs: pytest.fail('preview must not queue jobs'))
    add_hosts([('p-alpha', 'alpha', True, 0, 'east'), ('p-beta', 'beta', True, 0, 'east'),
               ('p-gamma', 'gamma', True, 0, 'west'), ('p-retired', 'retired', True, time.time(), 'east'),
               ('p-paused', 'paused', False, 0, 'east')])
    created = admin.post(API, json={'name': 'production', 'definition': DEFINITION})
    assert created.status_code == 201, created.text
    url = f"{API}/{created.json()['id']}/preview"
    readers = [admin] + [session_for(admin, role) for role in ('viewer', 'operator')]
    with Session() as s:
        audits = s.scalar(select(func.count()).select_from(Audit))
    responses = [reader.get(url) for reader in readers]
    assert all(r.status_code == 200 for r in responses), [r.text for r in responses]
    bodies = [r.json() for r in responses]
    assert bodies[0] == bodies[1] == bodies[2]
    body = bodies[0]
    assert body['definition_revision'] == 1
    assert [[t['server_id'] for t in ring['targets']] for ring in body['rings']] == [['p-alpha'], ['p-beta', 'p-gamma']]
    assert {(e['entry'], e['reason']) for e in body['excluded']} == {
        ('retired', 'deleted'), ('paused', 'disabled'), ('ghost', 'not_found'), ('twin', 'not_found')}
    assert body['limits'][0]['members'] == ['p-alpha', 'p-beta']
    with Session() as s:
        assert s.scalar(select(func.count()).select_from(Job)) == 0
        assert s.scalar(select(func.count()).select_from(Audit)) == audits
    assert admin.get(f'{API}/missing/preview').status_code == 404


def test_preview_requires_authentication(client):
    assert client.get(f'{API}/anything/preview').status_code == 401


def test_service_limit_follows_explicit_assets_and_binds_digest(admin):
    add_hosts([('s1', 'alpha', True, 0, 'east'), ('s2', 'beta', True, 0, 'east'),
               ('s3', 'gamma', True, 0, 'west')])
    definition = deepcopy(DEFINITION)
    definition['rings'][1]['hosts'] = ['beta', 'gamma']
    definition['limits'] = [{'scope': 'service', 'name': 'web', 'max_unavailable': 0}]
    created = admin.post(API, json={'name': 'by-service', 'definition': definition})
    url = f"{API}/{created.json()['id']}/preview"
    def save(sid, value, revision=''):
        return admin.put(f'/api/hosts/{sid}/asset', json={'asset': value, 'expected_revision': revision})
    assert save('s1', {'service': 'bad name'}).status_code == 422
    for sid in ('s1', 's2'):
        assert save(sid, {'service': 'cache'}).status_code == 200
    assert admin.get(url).json()['limits'][0]['unknown_membership'] == ['s3']
    revision = save('s3', {'service': 'web'}).json()['asset_revision']
    old_client = save('s3', {'site': 'west'}, revision).json()
    assert old_client['asset']['service'] == 'web'
    blocked = admin.get(url).json()
    limit = blocked['limits'][0]
    assert limit['status'] == 'violation' and limit['members'] == ['s3']
    assert limit['violations'][0]['servers'] == ['s3']
    revision = save('s3', {'service': 'cache'}, old_client['asset_revision']).json()['asset_revision']
    allowed = admin.get(url).json()
    assert allowed['plannable'] and allowed['digest'] != blocked['digest']
    assert save('s3', {'service': ''}, revision).status_code == 200
    assert admin.get(url).json()['limits'][0]['status'] == 'unverified'


@pytest.mark.parametrize('changes,reason', [
    ({'last_seen':879},'stale_contact'), ({'last_seen':1001},'stale_contact'),
    ({'held':True,'state':'offline'},'operation_or_response_hold'),
    ({'held':None},'hold_unknown'), ({'state':'offline'},'not_online')])
def test_outage_outside_ring_consumes_capacity(changes,reason):
    record=deepcopy(RECORD)
    record['definition']['rings'][1]['hosts']=['beta','gamma']
    fleet=[dict(row,last_seen=880) for row in FLEET[:3]+[server('h-extra','extra')]]
    ready=preview(record,fleet,now=1000)
    assert ready['plannable'] and ready['limits'][0]['remaining']==1
    fleet[-1].update(changes)
    blocked=preview(record,fleet,now=1000)
    assert blocked['digest']!=ready['digest'] and not blocked['plannable']
    assert blocked['unavailable']=={'h-extra':reason}
    assert blocked['limits'][0]['remaining']==0
    assert blocked['limits'][0]['unavailable']==['h-extra']


def test_two_holds_count_once_and_recovery_requires_both_to_clear(admin):
    add_hosts([(name,name,True,0,'east') for name in ('alpha','beta','gamma','other')])
    definition=deepcopy(DEFINITION)
    definition['rings'][1]['hosts']=['beta','gamma']
    created=admin.post(API,json={'name':'capacity','definition':definition})
    url=f"{API}/{created.json()['id']}/preview"
    ready=admin.get(url).json()
    assert ready['plannable']
    with Session() as s:
        s.add_all([Job(id='a',host_id='other',action='patch',state='running'),
                   Job(id='b',host_id='other',action='patch',state='recovery_required')])
        s.commit()
    for job in ('a','b'):
        blocked=admin.get(url).json()
        assert not blocked['plannable']
        assert blocked['limits'][0]['unavailable']==['other']
        with Session() as s:
            s.get(Job,job).state='completed'
            s.commit()
    assert admin.get(url).json()['digest']==ready['digest']
