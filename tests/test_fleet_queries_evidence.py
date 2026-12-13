import pytest

from app.db import Session, Host
from app.file_trust import Trust
from tests.test_route_roles import session_for
from test_asset_group_preview import seed
from test_asset_group_store import DRAFT
from test_fleet_queries import save
from test_fleet_queries_cve import results

URL = '/api/fleet/queries'
CHECKSUM = 'ab'*32


def set_groups(admin, groups, revision=''):
    draft = {'groups': groups, 'expected_revision': revision}
    review = admin.post('/api/asset-groups/review', json=draft).json()
    response = admin.put('/api/asset-groups', json={**draft, 'review': review['review']})
    assert response.status_code == 200
    return response.json()


def test_group_queries_match_preview_and_do_not_widen_on_removal(admin):
    seed()
    groups = DRAFT['groups'] + [{'id':'mixed', 'kind':'rule', 'match':'any', 'conditions':[
        {'field':'tag', 'op':'in', 'value':['api','db']}, {'field':'site', 'value':'fra1'}]}]
    data = set_groups(admin, groups)
    for group in data['membership']:
        query = save(admin, group['id'], group_id=group['id'])
        body = results(admin, query)
        assert body['group_revision'] == data['revision']
        assert sorted(h['id'] for h in body['hosts']) == [h['id'] for h in group['members']]
    set_groups(admin, [], data['revision'])
    assert admin.get(URL+'/'+query['id']+'/results').status_code == 409
    assert admin.post(URL, json={'name':'Missing','filter':{'group_id':'gone'}}).status_code == 409


def test_exact_retained_hash_scoped_count_and_bounded_samples(admin):
    seed()
    set_groups(admin, DRAFT['groups'])
    with Session() as s:
        for host in ('h-web','h-stage','h-gone'):
            for i in range(31):
                s.add(Trust(id=host+str(i), host_id=host, path='/test/'+str(i), source='fixture',
                            reference={'never':'disclose'}, sha256=CHECKSUM, created=i+1))
        s.commit()
    query = save(admin, 'hash', sha256=CHECKSUM.upper(), group_id='prod')
    assert query['filter']['sha256'] == CHECKSUM
    data = results(admin, query)
    assert data['matched_hosts'] == 1 and 'disclose' not in str(data)
    row = data['hosts'][0]
    assert row['id'] == 'h-web' and row['matching_file_count'] == 31
    assert [f['observed'] for f in row['matching_files']] == list(range(31,11,-1))
    with Session() as s:
        s.get(Host,'h-web').asset = {'environment':'test'}
        s.commit()
    assert results(admin, query)['matched_hosts'] == 0
    for invalid in (CHECKSUM[:63], 'z'*64, CHECKSUM+'0'):
        assert admin.post(URL, json={'name':'Invalid','filter':{'sha256':invalid}}).status_code == 422


@pytest.mark.parametrize('role', ['viewer','operator'])
def test_private_queries_hidden_and_cannot_be_run_by_id(admin, role):
    seed()
    set_groups(admin, DRAFT['groups'])
    hidden = [save(admin,'hash',sha256=CHECKSUM),save(admin,'group',group_id='prod')]
    visible = save(admin,'normal')
    other = session_for(admin, role)
    assert [q['id'] for q in other.get(URL).json()] == [visible['id']]
    for query in hidden:
        response = other.get(URL+'/'+query['id']+'/results')
        assert response.status_code == 403 and 'matched_hosts' not in response.text


def test_incident_indicator_and_saved_queries_share_exact_match(admin):
    from app.incidents import Incident
    seed()
    with Session() as s:
        s.add(Incident(id='seen', host_id='h-db', scan_id='scan', updated=100,
                       evidence={'sha256':CHECKSUM, 'path':'/db', 'private':'omit'}))
        s.add(Incident(id='other', host_id='h-stage', scan_id='scan',
                       evidence={'sha256':'b'*64, 'path':'/other'}))
        s.commit()
    indicator = admin.get('/api/security/indicators/'+CHECKSUM).json()['items'][0]
    report = results(admin, save(admin, 'indicator', sha256=CHECKSUM))
    assert report['matched_hosts'] == 1
    row = report['hosts'][0]
    assert row['id'] == indicator['host_id'] and 'private' not in str(row)
    assert row['matching_files'][0] == dict(kind='incident', id=indicator['id'], path='/db', source='open', observed=100)
