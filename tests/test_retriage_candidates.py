"""Select every matching investigation for bulk Re-triage without visiting each page (#2254)."""
import time
import pytest
from sqlalchemy import select
from app import ai, ai_assessments, ai_claims, ai_retry
from app.db import Session, Behavior, Host, Audit
from app.identity import User
from tests.test_investigation_cached_filter import setup_rows, hit, behavior


def candidates(client,query=''):
    response=client.get('/api/investigations/retriage-candidates'+query)
    assert response.status_code==200,response.text
    return response.json()


def listed(client,query=''):
    rows=[]
    for offset in range(0,1000,50):
        page=client.get('/api/investigations?'+query+f'offset={offset}&limit=50').json()
        rows+=page
        if len(page)<50:break
    return rows


def test_candidates_follow_list_order_with_exact_revisions_and_bulk_accepts_them(admin,monkeypatch):
    setup_rows()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:pytest.fail('Selecting must not call AI'))
    body=candidates(admin)
    expected=[r for r in listed(admin) if r['verdict'] in ai_assessments.COMPLETE]
    assert body['limit']==50 and body['more'] is False
    assert [i['id'] for i in body['items']]==[r['id'] for r in expected]
    assert {i['id']:i['expected_revision'] for i in body['items']}=={r['id']:r['revision'] for r in expected}
    assert all(i['executable']=='/srv/'+i['id'] and i['host_id']=='host' and i['approved'] is False for i in body['items'])
    with Session() as s:
        assert not s.scalars(select(ai_assessments.Refresh)).first()
        assert not s.scalars(select(Audit).where(Audit.action.like('%re-triage%'))).first()
    response=admin.post('/api/investigations/retriage',json={'items':[{'id':i['id'],'expected_revision':i['expected_revision']} for i in body['items']],'reason':'Threat context changed for all'})
    assert response.status_code==200,response.text
    assert response.json()['queued']==8
    assert candidates(admin)['items']==[]


def test_cached_scope_matches_the_badge_and_host_scope(admin):
    setup_rows()
    with Session() as s:
        s.add(behavior('elsewhere',host='other',seen=5000.0));s.flush()
        ai_assessments.record_reuse(s,s.get(Behavior,'elsewhere'),hit());s.commit()
    cached=[r['id'] for r in listed(admin,'cached=true&')]
    assert [i['id'] for i in candidates(admin,'?cached=true')['items']]==cached
    assert 'elsewhere' in cached
    assert [i['id'] for i in candidates(admin,'?cached=true&host_id=host')['items']]==[r for r in cached if r!='elsewhere']
    assert [i['id'] for i in candidates(admin,'?host_id=other')['items']]==['elsewhere']
    assert admin.get('/api/investigations/retriage-candidates?host_id=missing').status_code==404


def test_only_rows_bulk_retriage_would_accept_are_offered(admin):
    setup_rows(reused=2,fresh=4)
    now=time.time()
    with Session() as s:
        s.get(Behavior,'f0').approved=True
        s.add(ai_claims.Claim(subject='f1',host_id='host',token='t',worker_id='w',boot_id='b',run_id='r',revision='a'*64,configuration='c',created=now,renewed=now,expires=now+60))
        s.add(ai_retry.TriageRetry(subject='f2',configuration='c',state='deferred',provider_until=now+600,reason='Provider asked to wait'))
        s.commit()
    revision=next(i for i in candidates(admin)['items'] if i['id']=='f3')['expected_revision']
    assert admin.post('/api/investigations/f3/retriage',json={'expected_revision':revision,'reason':'Single request first'}).status_code==200
    items={i['id']:i for i in candidates(admin)['items']}
    # pending (incomplete), f1 (running), f2 (provider Retry-After) and f3 (already requested) are excluded.
    assert set(items)=={'r0','r1','f0'}
    assert items['f0']['approved'] is True
    with Session() as s:
        s.get(ai_claims.Claim,'f1').expires=now-1
        s.get(ai_retry.TriageRetry,'f2').provider_until=now-1;s.commit()
    assert {'f1','f2'}<=set(i['id'] for i in candidates(admin)['items'])
    with Session() as s:s.get(Host,'host').enabled=False;s.commit()
    assert candidates(admin)['items']==[]


def test_more_than_the_bulk_limit_is_reported_not_silently_truncated(admin):
    with Session() as s:
        s.add(Host(id='host',name='Fixture',address='192.0.2.1',fingerprint=''))
        for i in range(260):s.add(behavior(f'b{i:03d}',seen=float(i)))
        s.commit()
    body=candidates(admin)
    assert len(body['items'])==50 and body['more'] is True
    assert [i['id'] for i in body['items']]==[f'b{i:03d}' for i in range(259,209,-1)]
    with Session() as s:
        for row in s.scalars(select(Behavior).where(Behavior.id>='b011')):s.delete(row)
        s.commit()
    body=candidates(admin)
    assert len(body['items'])==11 and body['more'] is False


@pytest.mark.parametrize('role',['viewer','operator'])
def test_candidates_are_admin_only(admin,role):
    setup_rows()
    with Session() as s:s.get(User,'admin').role=role;s.commit()
    assert admin.get('/api/investigations/retriage-candidates').status_code==403
