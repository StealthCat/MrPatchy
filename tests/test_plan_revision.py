"""Manual scanner plans cannot cross a review boundary (#103)."""
import time

import pytest
from sqlalchemy import select

from app import ai, ai_admission, incidents, plan_evidence, worker
from app.db import Job, Session
from tests.test_ai_plan_deferral import seed_security_plan, plan
from tests import test_plan_evidence
from tests.test_plan_evidence import generate

configured=test_plan_evidence.configured
recorded=test_plan_evidence.recorded

BASE='/api/hosts/plan-host/security/incidents/'


def review(admin,identifier,state):
    with Session() as s:
        updated=s.get(incidents.Incident,identifier).updated
    response=admin.put(BASE+identifier,json={'state':state,'expected_updated':updated,
                                           'reason':'Manual review with supporting evidence'})
    assert response.status_code==200,response.text


@pytest.mark.parametrize('state',['resolved','false_positive'])
@pytest.mark.parametrize('related',[False,True])
def test_close_cancels_wait_and_reopen_requires_new_request(admin,monkeypatch,state,related):
    old,identifier=seed_security_plan()
    url=BASE+identifier+'/plan'
    with Session() as s:
        job=s.get(Job,old)
        job.payload={**job.payload,'include_related':related}
        s.add(ai_admission.Admission(id='global',next_at=time.time()+180,
                                     admitted=1,updated=time.time(),model='fixture-model'))
        s.commit()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:pytest.fail('provider call'))
    worker.execute(old)
    with Session() as s:
        assert s.get(Job,old).payload['_ai_deferred']
    review(admin,identifier,state)
    with Session() as s:
        job=s.get(Job,old)
        assert job.state=='cancelled' and 'superseded' in job.output.lower()
        assert job.next_at==0 and '_ai_deferred' not in job.payload
        assert s.scalar(select(incidents.IncidentEvent).where(incidents.IncidentEvent.kind=='plan_superseded'))
        s.get(ai_admission.Admission,'global').next_at=0
        s.commit()
    assert admin.post(url).status_code==409
    review(admin,identifier,'open')
    worker.execute(old)
    with Session() as s:
        assert s.scalar(select(incidents.Plan)) is None
    fresh=admin.post(url,json={'include_related':related})
    assert fresh.status_code==200,fresh.text
    monkeypatch.setattr(ai,'request',lambda *a,**kw:plan(identifier))
    worker.execute(fresh.json()['job_id'])
    with Session() as s:
        draft=s.scalar(select(incidents.Plan))
        assert draft and draft.state=='draft'
        approval='/api/hosts/plan-host/security/plans/'+draft.id+'/approve'
        digest=draft.evidence_digest
    assert admin.post(approval,json={'evidence_digest':digest}).json()['execution']=='manual_only'


@pytest.mark.parametrize('related',[True,False])
def test_close_reopen_during_provider(configured,monkeypatch,related):
    def changed(*args):
        with Session() as s:
            row=s.get(incidents.Incident,configured)
            for state in ('resolved','open'):
                incidents.review(s,row,state,'Review state changed','admin',row.updated)
                s.commit()
    with pytest.raises(ValueError,match='changed'):
        generate(configured,monkeypatch,changed,related=related)
    with Session() as s:
        assert s.scalar(select(incidents.Plan)) is None


def test_change_during_evidence_stops_send(configured,monkeypatch):
    real=plan_evidence.capture
    def capture(s,row,*args):
        result=real(s,row,*args)
        if not args:
            row.updated+=1
            row.state='false_positive'
            s.commit()
        return result
    monkeypatch.setattr(plan_evidence,'capture',capture)
    monkeypatch.setattr(ai,'request',lambda *a,**kw:pytest.fail('stale evidence was sent'))
    with Session() as s,pytest.raises(ValueError,match='changed'):
        incidents.generate(s,s.get(incidents.Incident,configured),include_related=True)


@pytest.mark.parametrize('related',[False,True])
@pytest.mark.parametrize('change',['expired','revision','closed','scan'])
def test_approval_rechecks_receipt(admin,configured,monkeypatch,related,change):
    pid,checksum,_=generate(configured,monkeypatch,related=related)
    with Session() as s:
        # Compare persisted receipts across the refusal. MySQL may print
        # fractional JSON times differently from the pre-commit Python dict.
        content=s.get(incidents.Plan,pid).content
        row=s.get(incidents.Incident,configured)
        if change=='expired':s.get(incidents.Plan,pid).created-=86401
        if change=='revision':row.updated+=1
        if change=='closed':row.state='resolved'
        if change=='scan':row.scan_id='new'
        s.commit()
    result=admin.post('/api/hosts/a/security/plans/'+pid+'/approve',json={'evidence_digest':checksum})
    assert result.status_code==409
    with Session() as s:
        draft=s.get(incidents.Plan,pid)
        assert draft.content==content and draft.evidence_digest==checksum and not draft.approved_by


@pytest.mark.parametrize('phase',['legacy','dispatch','provider','defer'])
def test_worker_stale_request_never_resumes(admin,monkeypatch,phase):
    job_id,identifier=seed_security_plan()

    def change_revision():
        with Session() as s:
            s.get(incidents.Incident,identifier).updated+=1
            s.commit()

    def callback(*args,**kwargs):
        if phase not in ('provider','defer'):pytest.fail('provider called for stale request')
        change_revision()
        if phase=='defer':raise ai.AIError('Shared wait',policy_wait=True,retry_after=90)
        return plan(identifier)

    if phase=='legacy':
        with Session() as s:
            job=s.get(Job,job_id)
            job.payload={k:v for k,v in job.payload.items() if k!='review_digest'}
            s.commit()
    if phase=='dispatch':change_revision()
    monkeypatch.setattr(ai,'request',callback)
    worker.execute(job_id)
    with Session() as s:
        job=s.get(Job,job_id)
        assert job.state=='cancelled' and job.next_at==0
        assert job.output==incidents.PLAN_SUPERSEDED
        assert s.scalar(select(incidents.Plan)) is None


def test_review_between_request_and_insert(admin,configured):
    with Session() as s:
        row=s.get(incidents.Incident,configured)
        revision=incidents.plan_revision(row)
        incidents.review(s,row,'acknowledged','Review already started','admin',row.updated)
        s.commit()
        with pytest.raises(incidents.PlanSuperseded):
            worker.enqueue(s,'a','security-plan',{'incident_id':configured,'review_digest':revision})
    assert admin.post('/api/hosts/a/security/incidents/'+configured+'/plan').status_code==200
