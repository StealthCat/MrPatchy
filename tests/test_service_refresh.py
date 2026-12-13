from concurrent.futures import ThreadPoolExecutor
import pytest

from app import service_tokens, worker
from app.db import Audit, Host, Job, Session, Setting
from tests.test_service_host_scope import seed
from tests.test_service_tokens import PATH, issue, bearer, rotate

URL = '/api/hosts/one/actions/refresh'
KEY = {'Idempotency-Key': 'test-key-123'}


def test_no_implicit_refresh_rights(admin):
    seed()
    assert admin.post(PATH, json={'name':'x','expires_in_seconds':60,'allow_refresh':True}).status_code==400
    for item in (issue(admin), issue(admin, host_ids=['one'])):
        assert admin.post(URL, headers=bearer(item['token'])|KEY).status_code==403
    token = issue(admin, host_ids=['one'], allow_refresh=True)
    headers = bearer(token['token'])
    assert admin.post(URL, headers=headers).status_code==422
    assert admin.post(URL, headers=headers|KEY, json={'action':'patch'}).status_code==422
    assert admin.post(URL+'?extra=1', headers=headers|KEY).status_code==422
    for path in [URL.replace('one','two'), URL.replace('refresh','repair'), '/api/hosts/one/patch', PATH]:
        assert admin.post(path, json={}, headers=headers|KEY).status_code==403
    with Session() as s:
        assert not s.query(Job).count()


def test_concurrent_refresh_replays_and_binds_target(admin, monkeypatch):
    seed()
    token = issue(admin, host_ids=['one','two'], allow_refresh=True)
    token = rotate(admin, token['id'])
    assert token['scope']['post_routes']==[service_tokens.REFRESH_ROUTE]
    headers = bearer(token['token']) | KEY
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses=list(pool.map(lambda _:admin.post(URL, headers=headers, json={}), range(2)))
    assert all(r.status_code==200 for r in responses)
    assert sum(r.headers.get('Idempotency-Replayed')=='true' for r in responses)==1
    job_id = responses[0].json()['job_id']
    assert responses[1].json()['job_id']==job_id
    assert admin.post(URL.replace('one','two'), headers=headers).status_code==422
    calls=[]
    monkeypatch.setattr(worker,'update_repos',lambda s,h:calls.append(h.id) or 'checked')
    worker.execute(job_id)
    assert calls==['one']
    with Session() as s:
        job=s.get(Job,job_id)
        assert job.state=='complete' and job.action=='service-refresh'
        assert token['token'] not in repr(job.payload)
        assert token['id'] in s.query(Audit).filter_by(action='service refresh dispatched').one().detail


@pytest.mark.parametrize('change',['revoke','expire','corrupt','disabled','unpin'])
def test_worker_checks_again_before_dispatch(admin, monkeypatch, change):
    seed()
    token = issue(admin, host_ids=['one'], allow_refresh=True)
    headers = bearer(token['token']) | KEY
    job_id=admin.post(URL, headers=headers).json()['job_id']
    with Session() as s:
        if change=='revoke':
            assert admin.delete(PATH+'/'+token['id']).status_code==200
        elif change=='expire':
            s.get(service_tokens.ServiceToken,token['id']).expires=1
        elif change=='corrupt':
            s.delete(s.get(Setting,'service-hosts:'+token['id']))
        elif change=='disabled':
            s.get(Host,'one').enabled=False
        else:
            s.get(Host,'one').fingerprint=''
        s.commit()
    assert admin.post(URL, headers=headers).status_code in (400,401,403,409)
    calls=[]
    monkeypatch.setattr(worker,'update_repos',lambda s,h:calls.append(h.id))
    worker.execute(job_id)
    assert not calls
    with Session() as s:
        assert s.get(Job,job_id).state=='cancelled'
