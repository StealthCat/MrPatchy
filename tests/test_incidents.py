import copy
import time
import pytest
from sqlalchemy import select
from app import incidents,ai
from app.db import Session,Host,Setting,engine
from app.security import seal
from app.identity import User

@pytest.fixture
def recorded(admin):
    with Session() as s:
        for host in ('a','b'):s.add(Host(id=host,name=host,address='192.0.2.1',fingerprint='test'))
        s.commit()
        report={'state':'completed_with_findings','findings':[{'path':'/tmp/fixture','sha256':'a'*64,'evidence':'fixture rule'}]}
        incidents.record(s,'a','scan-1',report);s.commit()
        row=s.scalar(select(incidents.Incident));return row.id,report

def content(identifier,scan='scan-1'):
    return {'summary':'Review a scanner alert','severity':'unknown','uncertainty':'A signature can be a false positive','steps':[{'action':'preserve_evidence','reason':'Retain artifact','impact':'Storage use','verification':'Compare digest','evidence_ids':[identifier,scan]}]}

def test_scan_receipts_are_immutable_and_recurrence_reopens(admin,recorded):
    identifier,report=recorded
    with Session() as s:
        row=s.get(incidents.Incident,identifier);row.state='closed'
        incidents.record(s,'a','scan-1',{'findings':[]});s.commit()
        assert s.get(incidents.Scan,'scan-1').report==report
        incidents.record(s,'a','scan-2',report);s.commit()
        assert row.state=='open' and row.scan_id=='scan-2'
    assert len(admin.get('/api/hosts/a/security/history').json()['items'])==2
    assert admin.get('/api/hosts/b/security/history').json()['items']==[]
    assert admin.get('/api/hosts/b/security/incidents').json()['items']==[]

@pytest.mark.parametrize('alteration', ['unknown_evidence','command','empty','bad_type'])
def test_ai_plan_validation_rejects_unbound_output(alteration):
    value=content('incident')
    if alteration=='unknown_evidence':value['steps'][0]['evidence_ids']=['invented']
    if alteration=='command':value['steps'][0]['action']='execute_shell'
    if alteration=='empty':value['steps']=[]
    if alteration=='bad_type':value['steps'][0]['impact']=None
    with pytest.raises(ValueError):incidents.validate_plan(value,{'incident','scan-1'})

def test_generation_and_approval_bind_to_current_evidence(admin,recorded,monkeypatch):
    identifier,report=recorded
    with Session() as s:
        s.add(Setting(key='openai_key',value={'encrypted':seal('fixture-key')}))
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture'}));s.commit()
        monkeypatch.setattr(ai,'request',lambda payload,key:content(identifier))
        plan=incidents.generate(s,s.get(incidents.Incident,identifier));pid=plan.id;checksum=plan.evidence_digest
    assert admin.post('/api/hosts/b/security/plans/'+pid+'/approve',json={'evidence_digest':checksum}).status_code==404
    assert admin.post('/api/hosts/a/security/plans/'+pid+'/approve',json={'evidence_digest':'wrong'}).status_code==409
    result=admin.post('/api/hosts/a/security/plans/'+pid+'/approve',json={'evidence_digest':checksum})
    assert result.status_code==200 and result.json()['execution']=='manual_only'
    assert admin.post('/api/hosts/a/security/plans/'+pid+'/approve',json={'evidence_digest':checksum}).status_code==409
    with Session() as s:
        incidents.record(s,'a','scan-2',report);s.commit()
        assert s.get(incidents.Plan,pid).state=='superseded'
    runs=admin.get('/api/ai/runs?host_id=a&purpose=security_plan').json()['items']
    assert len(runs)==1 and runs[0]['subject']==identifier

@pytest.mark.parametrize('role',['viewer','operator'])
def test_security_subresources_admin_only(admin,recorded,role):
    identifier,_=recorded
    with Session() as s:s.get(User,'admin').role=role;s.commit()
    for path in ['history','incidents']:
        assert admin.get('/api/hosts/a/security/'+path).status_code==403
    assert admin.post('/api/hosts/a/security/incidents/'+identifier+'/plan').status_code==403

def test_plan_queue_duplicate_and_cross_host_rejection(admin,recorded):
    identifier,_=recorded
    path='/api/hosts/a/security/incidents/'+identifier+'/plan'
    assert admin.post('/api/hosts/b/security/incidents/'+identifier+'/plan').status_code==404
    assert admin.post(path).status_code==200
    assert admin.post(path).status_code==409

def test_schedule_policy_queues_once_and_preserves_host_scope(admin,recorded):
    from app.db import Job
    assert admin.put('/api/hosts/a/security/policy',json={'paths':['/tmp'],'enabled':True,'interval_hours':0}).status_code==422
    assert admin.put('/api/hosts/a/security/policy',json={'paths':['/tmp/../etc'],'enabled':True,'interval_hours':1}).status_code==400
    assert admin.put('/api/hosts/a/security/policy',json={'paths':['/tmp'],'enabled':True,'interval_hours':1}).status_code==200
    incidents.schedule_tick();incidents.schedule_tick()
    with Session() as s:
        rows=list(s.scalars(select(Job).where(Job.action=='security-scan')))
        assert len(rows)==1 and rows[0].host_id=='a' and rows[0].payload['scheduled']


def test_automatic_plans_are_opt_in_bounded_and_do_not_retry_same_evidence(admin,recorded):
    from app.db import Job
    identifier,report=recorded
    with Session() as s:
        s.add(Setting(key='openai_key',value={'encrypted':seal('fixture')}))
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture'}));s.commit()
    incidents.auto_plan_tick()
    with Session() as s:assert not list(s.scalars(select(Job).where(Job.action=='security-plan')))
    assert admin.put('/api/hosts/a/security/policy',json={'paths':['/tmp'],'auto_ai_plan':True}).status_code==200
    incidents.auto_plan_tick();incidents.auto_plan_tick()
    with Session() as s:
        jobs=list(s.scalars(select(Job).where(Job.action=='security-plan')))
        assert len(jobs)==1 and jobs[0].payload['scan_id']=='scan-1' and jobs[0].payload['automatic']
        jobs[0].state='failed';s.commit()
    incidents.auto_plan_tick()
    with Session() as s:
        assert len(list(s.scalars(select(Job).where(Job.action=='security-plan'))))==1
        incidents.record(s,'a','new-scan',report);s.commit()
    incidents.auto_plan_tick()
    with Session() as s:assert len(list(s.scalars(select(Job).where(Job.action=='security-plan'))))==2


def test_failed_plan_history_does_not_replace_shared_provider_pacing(admin,recorded):
    from app.db import Job
    with Session() as s:
        s.add(Setting(key='openai_key',value={'encrypted':seal('fixture')}))
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture'}))
        s.add(Setting(key='security-policy:a',value={'auto_ai_plan':True}))
        for n in range(10):s.add(Job(id='plan-'+str(n),host_id='b',action='security-plan',state='failed'))
        s.commit()
    incidents.auto_plan_tick()
    # A tick is bounded separately. Only actual provider starts spend the shared rate.
    from app.ai_admission import Admission
    with Session() as s:
        jobs=list(s.scalars(select(Job).where(Job.action=='security-plan')))
        assert len([j for j in jobs if j.state=='failed' and j.host_id=='b'])==10
        assert [(j.host_id,j.state) for j in jobs if j.state!='failed']==[('a','queued')]
        assert s.get(Admission,'global') is None


def test_automatic_plan_batches_host_and_occupancy_reads(admin):
    from sqlalchemy import event
    from app.db import Job
    with Session() as session:
        session.add(Setting(key='openai_key',value={'encrypted':seal('fixture')}))
        session.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture'}))
        for number in range(12):
            host_id=f'plan-host-{number}'
            session.add(Host(id=host_id,name=host_id,address='192.0.2.1',fingerprint='test'))
            session.add(Setting(key='security-policy:'+host_id,value={'auto_ai_plan':True}))
            session.add(incidents.Incident(id=f'incident-{number}',host_id=host_id,scan_id=f'scan-{number}',evidence={}))
        session.commit()
    statements=[]
    def observe(conn,cursor,statement,parameters,context,executemany):statements.append(statement.lower())
    event.listen(engine,'before_cursor_execute',observe)
    try:incidents.auto_plan_tick()
    finally:event.remove(engine,'before_cursor_execute',observe)
    eligibility_batches=[query for query in statements if 'select security_incidents.host_id' in query and 'join hosts' in query and 'exists (select jobs.id' in query]
    assert len(eligibility_batches)==1
    with Session() as session:
        jobs=list(session.scalars(select(Job).where(Job.action=='security-plan')))
    assert len(jobs)==10 and len({job.host_id for job in jobs})==10


def test_automatic_plan_keeps_one_active_plan_per_host(admin):
    from app.db import Job
    with Session() as session:
        session.add(Setting(key='openai_key',value={'encrypted':seal('fixture')}))
        session.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture'}))
        for host_id in ('shared','occupied'):
            session.add(Host(id=host_id,name=host_id,address='192.0.2.1',fingerprint='test'))
            session.add(Setting(key='security-policy:'+host_id,value={'auto_ai_plan':True}))
        session.add_all([
            incidents.Incident(id='shared-first',host_id='shared',scan_id='scan-1',evidence={}),
            incidents.Incident(id='shared-second',host_id='shared',scan_id='scan-2',evidence={}),
            incidents.Incident(id='occupied-incident',host_id='occupied',scan_id='scan-3',evidence={}),
            Job(id='occupied-plan',host_id='occupied',action='startup-plan',state='queued'),
        ])
        session.commit()
    incidents.auto_plan_tick()
    with Session() as session:
        jobs=list(session.scalars(select(Job).where(Job.state.in_(['queued','running']),Job.action.in_(['security-plan','startup-plan']))))
    assert {(job.host_id,job.action) for job in jobs}=={('occupied','startup-plan'),('shared','security-plan')}


def test_automatic_plan_preserves_database_collation_identity(admin):
    if engine.dialect.name!='mysql':pytest.skip('requires native case-insensitive MySQL collation')
    from app.db import Job
    with Session() as session:
        session.add(Setting(key='openai_key',value={'encrypted':seal('fixture')}))
        session.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture'}))
        session.add_all([
            Host(id='OCCUPIED-HOST',name='occupied',address='192.0.2.1',fingerprint='test'),
            Host(id='CANONICAL-HOST',name='canonical',address='192.0.2.2',fingerprint='test'),
            Host(id='SHARED-HOST',name='shared',address='192.0.2.3',fingerprint='test'),
            Setting(key='security-policy:occupied-host',value={'auto_ai_plan':True}),
            Setting(key='security-policy:canonical-host',value={'auto_ai_plan':True}),
            Setting(key='security-policy:shared-host',value={'auto_ai_plan':True}),
            incidents.Incident(id='collation-occupied',host_id='occupied-host',scan_id='scan-occupied',evidence={}),
            incidents.Incident(id='collation-canonical',host_id='canonical-host',scan_id='scan-canonical',evidence={}),
            incidents.Incident(id='collation-shared-lower',host_id='shared-host',scan_id='scan-shared-lower',evidence={}),
            incidents.Incident(id='collation-shared-upper',host_id='SHARED-HOST',scan_id='scan-shared-upper',evidence={}),
            Job(id='collation-existing-plan',host_id='OCCUPIED-HOST',action='startup-plan',state='queued'),
        ])
        session.commit()
    incidents.auto_plan_tick()
    with Session() as session:
        jobs=list(session.scalars(select(Job).where(Job.state.in_(['queued','running']),Job.action.in_(['security-plan','startup-plan']))))
    assert len([job for job in jobs if job.host_id.lower()=='occupied-host'])==1
    assert len([job for job in jobs if job.host_id.lower()=='canonical-host' and job.action=='security-plan'])==1
    assert len([job for job in jobs if job.host_id.lower()=='shared-host' and job.action=='security-plan'])==1

def test_ai_receives_bounded_signature_and_coverage_context(admin,recorded,monkeypatch):
    import json
    identifier,original=recorded
    report={**original,'state':'incomplete','engine_version':'ClamAV fixture','signatures':{'state':'stale','built_at':100,'private_extra':'do not forward'},'gaps':['gap '*400]*30}
    with Session() as s:
        incidents.record(s,'a','coverage-scan',report);s.commit()
        stored=s.get(incidents.Scan,'coverage-scan').report
        assert 'scan_context' not in stored['findings'][0]
        row=s.get(incidents.Incident,identifier)
        context=row.evidence['scan_context']
        assert context['signatures']['state']=='stale' and 'private_extra' not in context['signatures']
        assert context['gaps_truncated'] and len(context['gaps'])==20 and len(context['gaps'][0])==500
        s.add(Setting(key='openai_key',value={'encrypted':seal('fixture-key')}))
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture'}));s.commit()
        def request(payload,key):
            assert json.loads(payload['input'])['finding']['scan_context']==context
            return content(identifier,'coverage-scan')
        monkeypatch.setattr(ai,'request',request)
        plan=incidents.generate(s,row);pid=plan.id;checksum=plan.evidence_digest
        row.evidence={**row.evidence,'scan_context':{**context,'state':'changed'}};s.commit()
    assert admin.post('/api/hosts/a/security/plans/'+pid+'/approve',json={'evidence_digest':checksum}).status_code==409


def test_case_owner_and_notes_are_revisioned_and_do_not_touch_incident(admin,recorded):
    identifier,_=recorded
    base='/api/hosts/a/security/incidents/'+identifier
    with Session() as s:
        before=s.get(incidents.Incident,identifier);state,updated=before.state,before.updated
    assert admin.get(base+'/case').json()=={'owner':'','revision':0,'severity':None,'deadline':None,'overdue':False,'links':[]}
    reason='Taking the investigation'
    assert admin.put(base+'/owner',json={'owner':'admin','reason':reason,'expected_revision':1}).status_code==409
    assert admin.put(base+'/owner',json={'owner':'nobody','reason':reason,'expected_revision':0}).status_code==422
    assert admin.put(base+'/owner',json={'owner':'admin','reason':'short','expected_revision':0}).status_code==422
    assert admin.put(base+'/owner',json={'owner':'admin','reason':reason,'expected_revision':0}).json()=={'owner':'admin','revision':1,'severity':None,'deadline':None,'overdue':False,'links':[]}
    assert admin.put(base+'/owner',json={'owner':'admin','reason':reason,'expected_revision':1}).status_code==422
    assert admin.put(base+'/owner',json={'owner':'admin','reason':reason,'expected_revision':0}).status_code==409
    assert admin.post(base+'/notes',json={'note':'  '}).status_code==422
    assert admin.post(base+'/notes',json={'note':'Checked the file hash with the owner'}).json()=={'recorded':True}
    assert admin.put(base+'/owner',json={'owner':'','reason':'Handing back to the queue','expected_revision':1}).json()=={'owner':'','revision':2,'severity':None,'deadline':None,'overdue':False,'links':[]}
    kinds=[e['kind'] for e in admin.get(base+'/timeline').json()['items']]
    assert sorted(k for k in kinds if k!='detection')==['assign','assign','note']
    with Session() as s:
        after=s.get(incidents.Incident,identifier)
        assert (after.state,after.updated)==(state,updated)


def test_case_priority_shares_revision_and_preserves_incident(admin,recorded):
    identifier,_=recorded
    base='/api/hosts/a/security/incidents/'+identifier
    payload={'severity':'critical','deadline':int(time.time())-600,
             'reason':'Prioritizing this investigation','expected_revision':0}
    with Session() as s:
        row=s.get(incidents.Incident,identifier)
        original=(row.state,row.updated,row.scan_id,copy.deepcopy(row.evidence))
        plan_id='case-priority-approved-plan'
        s.add(incidents.Plan(id=plan_id,incident_id=identifier,state='approved',evidence_digest='fixture',content={}))
        s.commit()

    initial=admin.get(base+'/case').json()
    assert initial=={'owner':'','revision':0,'severity':None,'deadline':None,'overdue':False,'links':[]}
    response=admin.put(base+'/case',json=payload)
    assert response.status_code==200,response.text
    assert response.json()=={'owner':'','revision':1,'severity':'critical',
                             'deadline':payload['deadline'],'overdue':True,'links':[]}
    assert admin.put(base+'/case',json={**payload,'severity':'low'}).status_code==409
    owner={'owner':'admin','reason':'Taking the investigation','expected_revision':0}
    assert admin.put(base+'/owner',json=owner).status_code==409
    assert admin.put(base+'/owner',json={**owner,'expected_revision':1}).json()['revision']==2
    assert admin.put(base+'/case',json={**payload,'expected_revision':1}).status_code==409

    entries=admin.get(base+'/timeline').json()['items']
    event=next(item for item in entries if item['kind']=='case-priority')
    assert event['actor']=='admin'
    assert event['details']=={'from':{'severity':None,'deadline':None},
        'to':{'severity':'critical','deadline':payload['deadline']},
        'reason':payload['reason'],'expected_revision':0}
    with Session() as s:
        row=s.get(incidents.Incident,identifier)
        assert (row.state,row.updated,row.scan_id,row.evidence)==original
        assert s.get(incidents.Plan,plan_id).state=='approved'
    assert admin.get(base+'/case').json()['overdue'] is True
    cleared=admin.put(base+'/case',json={**payload,'deadline':None,'expected_revision':2}).json()
    assert cleared=={'owner':'admin','revision':3,'severity':'critical','deadline':None,'overdue':False,'links':[]}


@pytest.mark.parametrize('state',['resolved','false_positive','acknowledged','open'])
def test_case_overdue_uses_server_time_and_incident_state(admin,recorded,state):
    identifier,_=recorded
    with Session() as s:
        row=s.get(incidents.Incident,identifier)
        row.state=state
        s.commit()
        now=int(time.time())
        incidents.update_case_priority(s,row,'high',now+10,'Review this finding','admin',0)
        s.commit()
        assert incidents.case_state(s,row,now=now)['overdue'] is False
        assert incidents.case_state(s,row,now=now+10)['overdue'] is False
        assert incidents.case_state(s,row,now=now+11)['overdue'] is (state in ('acknowledged','open'))


@pytest.mark.parametrize('role',['viewer','operator'])
def test_case_priority_is_admin_only_and_host_scoped(admin,recorded,role):
    identifier,_=recorded
    path='/security/incidents/'+identifier+'/case'
    payload={'severity':'medium','deadline':None,'reason':'Reviewing this finding','expected_revision':0}
    assert admin.put('/api/hosts/b'+path,json=payload).status_code==404
    assert admin.put('/api/hosts/a'+path,json={**payload,'severity':'urgent'}).status_code==422
    assert admin.put('/api/hosts/a'+path,json={**payload,'deadline':-1}).status_code==422
    with Session() as s:
        s.get(User,'admin').role=role
        s.commit()
    assert admin.put('/api/hosts/a'+path,json=payload).status_code==403


def test_case_endpoints_admin_only_and_host_scoped(admin,recorded):
    identifier,_=recorded
    assert admin.get('/api/hosts/b/security/incidents/'+identifier+'/case').status_code==404
    assert admin.post('/api/hosts/b/security/incidents/'+identifier+'/notes',json={'note':'x'}).status_code==404
    with Session() as s:s.get(User,'admin').role='operator';s.commit()
    assert admin.get('/api/hosts/a/security/incidents/'+identifier+'/case').status_code==403
    assert admin.post('/api/hosts/a/security/incidents/'+identifier+'/notes',json={'note':'x'}).status_code==403


def test_case_links_share_revision_and_preserve_incident(admin,recorded):
    identifier,_=recorded
    base='/api/hosts/a/security/incidents/'+identifier
    with Session() as s:
        row=s.get(incidents.Incident,identifier)
        original=(row.state,row.updated,row.scan_id,copy.deepcopy(row.evidence))
        plan_id='case-link-approved-plan'
        s.add(incidents.Plan(id=plan_id,incident_id=identifier,state='approved',evidence_digest='fixture',content={}))
        s.commit()
    ticket={'kind':'ticket','label':'INC-4821','url':'https://tickets.example.test/browse/INC-4821',
            'reason':'Tracking the host owner response','expected_revision':0}
    added=admin.post(base+'/case/links',json=ticket)
    assert added.status_code==200,added.text
    state=added.json()
    assert state['revision']==1
    [link]=state['links']
    assert {k:link[k] for k in ('kind','label','url')}=={'kind':'ticket','label':'INC-4821','url':ticket['url']}
    assert admin.post(base+'/case/links',json=ticket).status_code==409
    assert admin.post(base+'/case/links',json={**ticket,'expected_revision':1}).status_code==422  # duplicate
    recovery={**ticket,'kind':'recovery','label':'Restore web tier','url':'http://wiki.example.test/runbooks/web#restore','expected_revision':1}
    state=admin.post(base+'/case/links',json=recovery).json()
    assert [item['label'] for item in state['links']]==['INC-4821','Restore web tier']
    # Owner and priority edits share the case revision with links.
    owner={'owner':'admin','reason':'Taking the investigation','expected_revision':1}
    assert admin.put(base+'/owner',json=owner).status_code==409
    assert admin.put(base+'/owner',json={**owner,'expected_revision':2}).json()['revision']==3
    removal={'reason':'Ticket was a duplicate','expected_revision':2}
    assert admin.request('DELETE',base+'/case/links/'+link['id'],json=removal).status_code==409
    assert admin.request('DELETE',base+'/case/links/unknown',json={**removal,'expected_revision':3}).status_code==404
    assert admin.request('DELETE',base+'/case/links/'+link['id'],json={**removal,'reason':'short','expected_revision':3}).status_code==422
    state=admin.request('DELETE',base+'/case/links/'+link['id'],json={**removal,'expected_revision':3}).json()
    assert state['revision']==4 and [item['label'] for item in state['links']]==['Restore web tier']
    assert admin.get(base+'/case').json()==state
    assert admin.request('DELETE',base+'/case/links/'+link['id'],json={**removal,'expected_revision':4}).status_code==404
    # The removed link can be added again as a new reference.
    readded=admin.post(base+'/case/links',json={**ticket,'expected_revision':4}).json()
    assert [item['label'] for item in readded['links']]==['Restore web tier','INC-4821']
    assert readded['links'][1]['id']!=link['id']

    entries=[item for item in admin.get(base+'/timeline').json()['items'] if item['kind']=='case-link']
    assert sorted(item['details']['action'] for item in entries)==['add','add','add','remove']
    removed=next(item for item in entries if item['details']['action']=='remove')
    assert removed['actor']=='admin'
    assert removed['details']=={'action':'remove','link':link,'reason':removal['reason'],'expected_revision':3}
    with Session() as s:
        row=s.get(incidents.Incident,identifier)
        assert (row.state,row.updated,row.scan_id,row.evidence)==original
        assert s.get(incidents.Plan,plan_id).state=='approved'


@pytest.mark.parametrize('url',[
    'ftp://files.example.test/x','javascript:alert(1)','//example.test/x','/runbooks/web','https://',
    'https://user:secret@example.test/x','https://user@example.test/x','https://example.test/a b',
    'https://example.test/\nx','https://example.test:99999/x','https://example.test/'+'a'*2000,'data:text/html,x',
])
def test_case_links_reject_unsafe_urls(admin,recorded,url):
    identifier,_=recorded
    response=admin.post('/api/hosts/a/security/incidents/'+identifier+'/case/links',json={
        'kind':'ticket','label':'Ticket','url':url,'reason':'Tracking the host owner response','expected_revision':0})
    assert response.status_code==422,url
    assert admin.get('/api/hosts/a/security/incidents/'+identifier+'/case').json()['links']==[]


def test_case_links_are_bounded_and_validated(admin,recorded):
    identifier,_=recorded
    path='/api/hosts/a/security/incidents/'+identifier+'/case/links'
    payload={'kind':'ticket','label':'Ticket','url':'https://tickets.example.test/1','reason':'Tracking the host owner response','expected_revision':0}
    assert admin.post(path,json={**payload,'kind':'email'}).status_code==422
    assert admin.post(path,json={**payload,'label':'   '}).status_code==422
    assert admin.post(path,json={**payload,'label':'a\x07b'}).status_code==422
    assert admin.post(path,json={**payload,'reason':'short'}).status_code==422
    for index in range(incidents.CASE_LINK_LIMIT):
        response=admin.post(path,json={**payload,'url':f'https://tickets.example.test/{index}','expected_revision':index})
        assert response.status_code==200,response.text
    limit=incidents.CASE_LINK_LIMIT
    over=admin.post(path,json={**payload,'url':'https://tickets.example.test/over','expected_revision':limit})
    assert over.status_code==422 and 'at most' in over.json()['detail']


@pytest.mark.parametrize('role',['viewer','operator'])
def test_case_links_are_admin_only_and_host_scoped(admin,recorded,role):
    identifier,_=recorded
    path='/security/incidents/'+identifier+'/case/links'
    payload={'kind':'ticket','label':'Ticket','url':'https://tickets.example.test/1','reason':'Tracking the host owner response','expected_revision':0}
    assert admin.post('/api/hosts/b'+path,json=payload).status_code==404
    link=admin.post('/api/hosts/a'+path,json=payload).json()['links'][0]
    removal={'reason':'Ticket was a duplicate','expected_revision':1}
    assert admin.request('DELETE','/api/hosts/b'+path+'/'+link['id'],json=removal).status_code==404
    with Session() as s:
        s.get(User,'admin').role=role
        s.commit()
    assert admin.post('/api/hosts/a'+path,json={**payload,'expected_revision':1}).status_code==403
    assert admin.request('DELETE','/api/hosts/a'+path+'/'+link['id'],json=removal).status_code==403


def test_scan_paths_share_target_rules_across_entry_points(admin,recorded):
    bad=['//tmp','/proc','/proc/1','/run/user','/tmp/a\x00b','/tmp/','/tmp//x','/sys','/var/lib/mrpatchy-quarantine/x']
    for path in bad:
        assert admin.put('/api/hosts/a/security/policy',json={'paths':[path],'enabled':True,'interval_hours':1}).status_code==400,path
        assert admin.post('/api/hosts/a/security',json={'paths':[path]}).status_code==400,path
        assert admin.post('/api/hosts/a/security/yara',json={'paths':[path],'bundle_id':'b1'}).status_code==400,path
    assert admin.put('/api/hosts/a/security/policy',json={'paths':['/usr/local/bin','/tmp'],'enabled':True,'interval_hours':1}).status_code==200


@pytest.mark.parametrize('bad',[10**400,-10**400,float('nan'),float('inf'),float('-inf'),True],ids=['huge','huge_negative','nan','inf','negative_inf','bool'])
def test_coverage_context_drops_unrepresentable_numbers(bad):
    context=incidents.coverage_context({'state':'completed','started':bad,'finished':5,'signatures':{'state':'recent','built_at':bad,'checked_at':7}})
    assert 'started' not in context and context['finished']==5
    assert 'built_at' not in context['signatures'] and context['signatures']['checked_at']==7


def test_oversized_coverage_number_keeps_scan_findings(admin):
    with Session() as s:
        s.add(Host(id='a',name='a',address='192.0.2.1',fingerprint='test'));s.commit()
        report={'state':'completed_with_findings','started':10**400,'signatures':{'state':'recent','age_seconds':-10**400},
                'findings':[{'path':'/tmp/fixture','sha256':'b'*64,'evidence':'fixture rule'}]}
        incidents.record(s,'a','oversized-scan',report);s.commit()
        import hashlib,json
        raw=s.get(incidents.ScanOriginal,'oversized-scan')
        assert json.loads(raw.serialized)==report
        assert hashlib.sha256(raw.serialized.encode()).hexdigest()==raw.sha256
        assert s.get(incidents.Scan,'oversized-scan').report['started'] is None
        incidents.record(s,'a','oversized-scan',{})
        s.commit()
        assert json.loads(s.get(incidents.ScanOriginal,'oversized-scan').serialized)==report
        row=s.scalar(select(incidents.Incident))
        assert row.state=='open' and row.evidence['sha256']=='b'*64
        assert 'started' not in row.evidence['scan_context'] and 'age_seconds' not in row.evidence['scan_context']['signatures']
