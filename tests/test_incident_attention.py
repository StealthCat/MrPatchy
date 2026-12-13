import time

import pytest
from sqlalchemy import select

from app import incident_attention as attention, incidents, notifications, operations, security_coverage
from app.db import Host,Session
from app.incident_suppression_store import IncidentSuppression
from tests import test_incidents
from tests.test_incident_suppression_store import base,body

recorded=test_incidents.recorded


def revisions(s,host='a'):
    n,r=notifications.NotificationEvent,notifications.NotificationRevision
    return list(s.scalars(select(r).join(n,n.id==r.event_id).where(
        n.source=='security-scan',n.host_id==host).order_by(r.revision)))


def assert_counts(s,now,total,suppressed):
    summary=security_coverage.page(s,now=now)['summary']
    assert summary['open_incidents']==total
    assert summary['needs_attention']==total-suppressed
    assert summary['suppressed']==suppressed


def test_expiry_without_scan_and_no_duplicate_notice(admin,recorded):
    identifier,report=recorded
    now=int(time.time())+2
    result=admin.post(base(identifier),json=body(expires_at=now+600))
    assert result.status_code==200,result.text
    with Session() as s:
        assert_counts(s,now,1,1)
        assert len(revisions(s))==1
    operations.collect_alerts(now=now)
    operations.collect_alerts(now=now+60)
    with Session() as s:
        assert [r.lifecycle for r in revisions(s)]==['active','resolved']
        incidents.record(s,'a','same',report)
        s.commit()
        assert len(revisions(s))==2
        assert_counts(s,now+600,1,0)
    operations.collect_alerts(now=now+600)
    operations.collect_alerts(now=now+700)
    with Session() as s:
        rows=revisions(s)
        assert [r.lifecycle for r in rows]==['active','resolved','active']
        assert rows[-1].severity=='high' and 'vendor' not in rows[-1].reason
        assert s.get(incidents.Incident,identifier).state=='open'


def test_first_detection_across_explicit_scope_and_changed_evidence(admin,recorded):
    identifier,report=recorded
    assert admin.post(base(identifier),json=body(server_ids=['a','b'])).status_code==200
    with Session() as s:
        s.add(Host(id='c',name='c',address='192.0.2.4',fingerprint='test'))
        s.commit()
        incidents.record(s,'b','match',report)
        incidents.record(s,'c','outside',report)
        s.commit()
        assert revisions(s,'b')[-1].lifecycle=='resolved'
        assert revisions(s,'c')[-1].lifecycle=='active'
        assert_counts(s,time.time(),3,2)
        changed=dict(report,findings=[dict(report['findings'][0],rule_ids=['new-version'])])
        incidents.record(s,'b','changed',changed)
        s.commit()
        assert [r.lifecycle for r in revisions(s,'b')]==['resolved','active']
        assert_counts(s,time.time(),3,1)
    assert admin.get(base(identifier,'b')).status_code==404


@pytest.mark.parametrize('end',['tamper','revoke','overflow','close','wrong_identity'])
def test_only_valid_records_hold_attention(admin,recorded,monkeypatch,end):
    identifier,_=recorded
    record=admin.post(base(identifier),json=body()).json()
    now=time.time()
    with Session() as s:
        attention.reconcile(s,now)
        s.commit()
        assert revisions(s)[-1].lifecycle=='resolved'
    if end=='revoke':
        assert admin.post(base(identifier)+'/'+record['id']+'/revoke',json={
            'expected_digest':record['digest'],'note':'Owner requested review'}).status_code==200
    with Session() as s:
        row=s.get(IncidentSuppression,record['id'])
        if end=='tamper':row.record=dict(row.record,reason='changed')
        if end=='wrong_identity':row.incident_id='0'*64
        if end=='overflow':monkeypatch.setattr(attention,'MAX_ACTIVE',0)
        if end=='close':
            incident=s.get(incidents.Incident,identifier)
            incidents.review(s,incident,'resolved','Restoration verified','admin',incident.updated)
        s.commit()
        attention.reconcile(s,now+1)
        s.commit()
        assert_counts(s,now+1,int(end!='close'),0)
        assert revisions(s)[-1].lifecycle==('resolved' if end=='close' else 'active')
        assert security_coverage.page(s,now=now+1)['summary']['exceptions_evaluated']==(end!='overflow')


def test_new_evidence_before_first_reconciliation(admin,recorded):
    identifier,report=recorded
    assert admin.post(base(identifier),json=body()).status_code==200
    changed=dict(report,findings=[dict(report['findings'][0],rule_ids=['new-version'])])
    with Session() as s:
        incidents.record(s,'a','changed',changed)
        s.commit()
        incidents.record(s,'a','repeat',changed)
        s.commit()
        assert [r.lifecycle for r in revisions(s)]==['active','active']
        assert revisions(s)[-1].subject_revision.startswith('attention-restored:')
        assert_counts(s,time.time(),1,0)
