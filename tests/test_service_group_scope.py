from app import worker
from app.db import Host, Session, Job, Setting
from app.asset_group_store import KEY
from tests.test_asset_group_preview import seed, STAGE, WEB
from tests.test_asset_group_store import DRAFT, URL
from tests.test_service_tokens import PATH, bearer, issue, rotate


def groups(admin):
    seed()
    review = admin.post(URL+'/review', json=DRAFT).json()['review']
    assert admin.put(URL, json=dict(DRAFT, review=review)).status_code == 200


def test_dynamic_group_membership_can_only_narrow_approved_hosts(admin):
    groups(admin)
    issued = issue(admin, host_ids=['h-db','h-web'], group_id='prod')
    assert issued['scope']['group_id']=='prod'
    assert admin.get(PATH).json()[0]['scope']==issued['scope']
    with Session() as s:
        s.get(Host,'h-web').asset=STAGE
        s.get(Host,'h-stage').asset=WEB
        s.commit()
    new = rotate(admin, issued['id'])
    assert new['scope']==issued['scope']
    headers = bearer(new['token'])
    assert [h['id'] for h in admin.get('/api/hosts',headers=headers).json()]==['h-db']
    for host in ('h-web','h-stage'):
        assert admin.get('/api/hosts/'+host+'/packages',headers=headers).status_code==403
    assert admin.get('/api/hosts/h-db/spool-health',headers=headers).status_code==200


def test_static_membership_and_deleted_group(admin):
    groups(admin)
    token = issue(admin, host_ids=['h-stage'], group_id='pinned')
    headers=bearer(token['token'])
    assert [h['id'] for h in admin.get('/api/hosts',headers=headers).json()]==['h-stage']
    with Session() as s:
        s.delete(s.get(Setting,KEY))
        s.commit()
    assert admin.get('/api/hosts',headers=headers).status_code==403
    rotate(admin, token['id'], expect=409)


def test_selection_must_be_reviewed_and_bound_to_group(admin):
    groups(admin)
    for fields in [{'group_id':'prod'}, {'host_ids':['h-web'],'group_id':'unknown'},
                   {'host_ids':['h-stage'],'group_id':'prod'}, {'host_ids':['h-web'],'group_id':None}]:
        response=admin.post(PATH,json={'name':'review','expires_in_seconds':60,**fields})
        assert response.status_code==400
    token = issue(admin, host_ids=['h-web'], group_id='prod')
    with Session() as s:
        record = s.get(Setting,'service-hosts:'+token['id'])
        record.value = {'host_ids':['h-web']}
        s.commit()
    assert admin.get('/api/hosts',headers=bearer(token['token'])).status_code==403


def test_lost_group_membership_blocks_replay_and_dispatch(admin, monkeypatch):
    groups(admin)
    with Session() as s:
        s.get(Host,'h-web').fingerprint='fixture'
        s.commit()
    token = issue(admin, host_ids=['h-web'], group_id='prod', allow_refresh=True)
    headers = bearer(token['token']) | {'Idempotency-Key':'group-refresh'}
    endpoint='/api/hosts/h-web/actions/refresh'
    job_id=admin.post(endpoint,headers=headers).json()['job_id']
    with Session() as s:
        s.get(Host,'h-web').asset=STAGE
        s.commit()
    assert admin.post(endpoint,headers=headers).status_code==403
    calls=[]
    monkeypatch.setattr(worker,'update_repos',lambda s,h:calls.append(h.id))
    worker.execute(job_id)
    assert not calls
    with Session() as s:
        assert s.get(Job,job_id).state=='cancelled'
