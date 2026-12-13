import json
from concurrent.futures import ThreadPoolExecutor

import pytest
from sqlalchemy import select

from app import asset_group_store as store
from app.db import Session, Setting, Host, Audit, Job
from tests.test_route_roles import session_for
from test_asset_group_preview import seed, GROUPS

URL = '/api/asset-groups'
DRAFT = {'groups': GROUPS[:3]+[dict(GROUPS[3], hosts=['h-stage'])],
         'expected_revision': '', 'host_id': 'h-web'}


def test_review_save_conflict_inheritance_audit_and_remove(admin):
    seed()
    assert admin.get(URL).json()['groups'] == []
    result = admin.post(URL+'/review', json=DRAFT).json()
    assert result['host']['conflicts'][0]['key'] == 'reboot_window'
    assert not result['grants_access']
    assert admin.get(URL).json()['groups'] == []
    request = dict(DRAFT, review=result['review'])
    saved = admin.put(URL, json=request).json()
    assert saved['revision'] and saved['review'] is None
    assert admin.put(URL, json=request).status_code == 409
    assert admin.get(URL).json()['groups'] == saved['groups']
    updated = dict(DRAFT, host_id='h-db', expected_revision=saved['revision'])
    result = admin.post(URL+'/review', json=updated).json()
    assert result['host']['policy']['auto_patch']['value'] is False
    assert result['changes'] == []
    empty = dict(updated, groups=[])
    delta = admin.post(URL+'/review', json=empty).json()
    assert sum(x['removed'] for x in delta['changes']) == 6
    assert admin.put(URL, json=dict(empty, review=delta['review'])).json()['groups'] == []
    with Session() as s:
        assert not s.scalar(select(Job.id))
        entries = [json.loads(x) for x in s.scalars(select(Audit.detail).where(Audit.action == 'asset groups saved'))]
        assert len(entries) == 2 and all(e['actor'] == 'admin' for e in entries)
        assert {e['revision'] for e in entries} >= {saved['revision']}


def test_refuses_new_static_unknown_cycle_forged_review_and_changed_assets(admin):
    seed()
    for groups in (GROUPS, [dict(GROUPS[0], parent='prod')], GROUPS[:1]*2):
        assert admin.post(URL+'/review', json=dict(DRAFT, groups=groups)).status_code == 422
    review = admin.post(URL+'/review', json=DRAFT).json()['review']
    assert admin.put(URL, json=dict(DRAFT, groups=[], review=review)).status_code == 409
    assert admin.put('/api/hosts/h-stage/asset', json={'expected_revision':'','asset':{'tags':['db']}}).status_code == 200
    assert admin.put(URL, json=dict(DRAFT, review=review)).status_code == 409
    assert not admin.get(URL).json()['groups']


def test_concurrent_saves_one_winner(admin):
    seed()
    review = admin.post(URL+'/review', json=DRAFT).json()['review']
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _: admin.put(URL, json=dict(DRAFT, review=review)).status_code, range(2))) == [200,409]


def test_binds_unlisted_members_and_recomputes_on_lifecycle_change(admin):
    with Session() as s:
        s.add_all(Host(id=str(i), name='Server '+str(i), address='192.0.2.1', fingerprint='', asset={'tags':['web']})
                  for i in range(501))
        s.commit()
    draft = {'groups':[GROUPS[2]],'expected_revision':''}
    review = admin.post(URL+'/review', json=draft).json()
    group = review['membership'][0]
    assert group['count'] == 501 and len(group['members']) == 200 and group['truncated']
    with Session() as s:
        s.get(Host,'99').enabled = False
        s.commit()
    assert admin.put(URL, json=dict(draft, review=review['review'])).status_code == 409
    assert admin.post(URL+'/review', json=draft).json()['membership'][0]['count'] == 500


def test_invalid_saved_config_blocks_overwrite(admin):
    with Session() as s:
        s.add(Setting(key=store.KEY, value={'groups': [], 'revision': 'bad'}))
        s.commit()
    assert admin.get(URL).status_code == 409
    assert admin.put(URL, json=dict(DRAFT, review='0'*64)).status_code == 409


@pytest.mark.parametrize('role',['viewer','operator'])
def test_role_boundary(admin, role):
    client = session_for(admin, role)
    assert client.get(URL).status_code == 403
    assert client.post(URL+'/review', json=DRAFT).status_code == 403
    assert client.put(URL, json=dict(DRAFT, review='0'*64)).status_code == 403
