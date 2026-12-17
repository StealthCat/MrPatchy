import pytest
from app import ai_policy,ai,ai_runs
from app.db import Session,Host,Setting,Audit,Job,Behavior
from app.coordination import Lock
from app.identity import User
from sqlalchemy import event,select

BASE='/api/hosts/one/security/ai-policy'
@pytest.fixture
def managed(admin):
    with Session() as s:
        s.add_all([Host(id=x,name=x,address='192.0.2.1',fingerprint='') for x in ('one','two')]);s.add(Setting(key='config',value={'ai_enabled':True,'ai_control_mode':'unthrottled'}));s.commit()
    return admin

def pause(client,**changes):
    current=client.get(BASE).json()
    return client.put(BASE,json={'paused':True,'expected_revision':current['revision'],'reason':'Pause provider processing for review',**changes})

def configure(client,limit,**changes):
    current=client.get(BASE).json()
    return client.put(BASE,json={'paused':current['paused'],'concurrency_limit':limit,
        'expected_revision':current['revision'],'reason':'Adjust investigation capacity after review',**changes})

def test_provider_pause_checks_global_state_and_batches_scoped_reads(managed,monkeypatch):
    from app.db import engine
    hosts = ['one','two','three','four','five']
    with Session() as s:
        s.add_all([Setting(key=ai_policy.PREFIX+host,value={'paused':False}) for host in hosts[:-1]])
        s.add(Setting(key=ai_policy.PREFIX+'other',value={'paused':True}))
        s.commit()
    selects = []

    def record(conn,cursor,statement,parameters,context,executemany):
        if statement.lstrip().upper().startswith('SELECT'):
            selects.append(statement)

    event.listen(engine,'before_cursor_execute',record)
    try:
        ai_policy.require([])
        assert len(selects)==1 and ' IN (' not in selects[0].upper()
        selects.clear()
        ai_policy.require([*hosts,'one'])
        assert len(selects)==2
        assert sum(' IN (' in statement.upper() for statement in selects)==1
        selects.clear()
        monkeypatch.setattr(ai_policy,'POLICY_READ_BATCH',2)
        ai_policy.require([*hosts,'one'])
        assert len(selects)==4
        assert sum(' IN (' in statement.upper() for statement in selects)==3
    finally:
        event.remove(engine,'before_cursor_execute',record)


def test_provider_pause_checks_refuse_malformed_rows_before_global_disable(managed,monkeypatch):
    monkeypatch.setattr(ai_policy,'POLICY_READ_BATCH',2,raising=False)
    with Session() as s:
        s.get(Setting,'config').value={'ai_enabled':False}
        s.add(Setting(key=ai_policy.PREFIX+'zzz',value=['invalid policy']))
        s.commit()
    with pytest.raises(ai.AIError,match='paused') as error:
        ai_policy.require(['one','two','zzz'])
    assert error.value.policy_wait
    with pytest.raises(ai.AIError,match='globally disabled'):
        ai_policy.require(['one','two'])
    ai_policy.require([])


def test_persistence_isolation_revision_audit_and_global_precedence(managed):
    assert pause(managed).status_code==200
    with Session() as s:
        assert ai_policy.status(s,'one')['paused']
        assert not ai_policy.status(s,'two')['paused']
        assert 'one admin' in s.scalar(select(Audit).where(Audit.action=='server AI paused')).detail
        assert list(s.scalars(ai_policy.paused_ids()))==['one']
        s.get(Setting,'config').value={'ai_enabled':False};s.commit()
    assert pause(managed,expected_revision='').status_code==400
    assert pause(managed,paused=False).json()['state']=='globally_disabled'
    with pytest.raises(ai.AIError,match='globally disabled'):ai_policy.require(['one'])


def test_per_server_investigation_limit_is_revisioned_validated_and_audited(managed):
    current=managed.get(BASE).json()
    assert current['concurrency_limit']==2
    assert current['concurrency_limit_min']==1
    assert current['concurrency_limit_max']==4
    saved=configure(managed,1).json()
    assert saved['concurrency_limit']==1 and not saved['paused']
    with Session() as s:
        assert ai_policy.investigation_limit(s,'one')==1
        assert ai_policy.investigation_limit(s,'two')==2
        event=s.scalar(select(Audit).where(Audit.action=='server AI concurrency changed'))
        assert 'one admin' in event.detail and '1 slot' in event.detail
    assert configure(managed,3,expected_revision=current['revision']).status_code==400
    for invalid in (0,5,'2',2.0,True):
        assert configure(managed,invalid).status_code==422


def test_legacy_update_preserves_custom_limit_and_corrupt_value_fails_closed(managed):
    assert configure(managed,3).status_code==200
    current=managed.get(BASE).json()
    saved=managed.put(BASE,json={'paused':True,'expected_revision':current['revision'],
        'reason':'Pause while retaining the reviewed investigation capacity'}).json()
    assert saved['paused'] and saved['concurrency_limit']==3
    with Session() as s:
        row=s.get(Setting,'server-ai:one')
        row.value={**row.value,'concurrency_limit':'unbounded'};s.commit()
        assert ai_policy.status(s,'one')['concurrency_limit']==1

def test_actual_provider_boundary_blocks_queued_shared_and_followup_calls(managed,monkeypatch):
    calls=[];monkeypatch.setattr(ai,'_request',lambda *a,**k:calls.append(1) or {})
    with ai_runs.track('triage','fixture',host_id='one'):
        ai.request({'model':'fixture'},'key')
        assert pause(managed).status_code==200
        with pytest.raises(ai.AIError,match='paused'):ai.request({'model':'fixture'},'key')
    with ai_runs.track('update_scoring','fixture',host_ids=['two','one']):
        with pytest.raises(ai.AIError,match='paused'):ai.request({'model':'fixture'},'key')
    with ai_runs.track('security_plan','fixture',host_id='one'):
        with pytest.raises(ai.AIError,match='paused'):ai.request({'model':'fixture'},'key')
    with ai_runs.track('triage','fixture',host_id='two'):ai.request({'model':'fixture'},'key')
    assert len(calls)==2 and ai_policy.scope.get()==()

def test_inflight_conflict_permissions_csrf_deleted_and_non_ai(managed):
    with Lock('ai-provider:one'):assert pause(managed).status_code==409
    assert not managed.get(BASE).json()['paused']
    pause(managed)
    with Session() as s:
        assert s.get(Host,'one').enabled
        s.add(Job(id='scan',host_id='one',action='security-scan'));s.commit()
    assert managed.get('/api/hosts/one/summary').status_code==200
    csrf=managed.headers.pop('X-CSRF-Token')
    assert pause(managed).status_code==403
    managed.headers['X-CSRF-Token']=csrf
    for role in ('operator','viewer'):
        with Session() as s:s.get(User,'admin').role=role;s.commit()
        assert managed.get(BASE).status_code==403
        assert managed.put(BASE,json={'paused':False,'reason':'A meaningful reason'}).status_code==403

def test_manual_entry_points_reject_before_mocked_provider(managed,monkeypatch):
    from app import incidents,releases,worker,startup_ai
    from types import SimpleNamespace
    pause(managed)
    monkeypatch.setattr(ai,'request',lambda *a,**k:pytest.fail('provider bypass'))
    with Session() as s:
        for fn in (lambda:incidents.generate(s,SimpleNamespace(host_id='one',id='i',state='open',scan_id='s',updated=1,evidence={})),lambda:startup_ai.generate(s,SimpleNamespace(host_id='one',updated=0),0),lambda:releases.ai_review(s,'','','','','',host_id='one'),lambda:worker._assess_behavior(s,SimpleNamespace(host_id='one'),{},None)):
            with pytest.raises(ai.AIError,match='paused'):fn()


def test_automatic_scoring_and_triage_skip_paused_host_without_starvation(managed,monkeypatch):
    from app import worker,update_scores
    from app.db import Package
    from app.security import seal
    with Session() as s:
        s.get(Setting,'config').value={'ai_enabled':True,'ai_model':'fixture'}
        s.add(Setting(key='openai_key',value={'encrypted':seal('fixture-key')}))
        for host in ('one','two'):
            s.add(Behavior(id=host,host_id=host,evidence={'executable':'/srv/test','sha256':'a'*64}))
            s.add(Package(id=host+':pkg',host_id=host,name='pkg',installed='1',candidate='2'))
        s.commit()
    pause(managed)
    seen=[]
    monkeypatch.setattr(worker,'_assess_behavior',lambda s,row,*args:seen.append(row.host_id))
    worker.investigate_one();assert seen==['two']
    def provider(payload,*args,**kwargs):
        import json
        batch=json.loads(payload['input']);assert len(batch)==1
        with Session() as s:assert s.get(update_scores.UpdateScore,batch[0]['id']).host_id=='two'
        return {'assessments':[{'id':batch[0]['id'],'score':40,'confidence':'low','explanation':'fixture assessment','limitations':'No advisory evidence'}]}
    monkeypatch.setattr(ai,'request',provider);update_scores.run_one()
    with Session() as s:
        assert list(s.scalars(select(update_scores.UpdateScore.host_id)))==['two']
        assert s.get(Behavior,'one').attempted==0


def test_scoring_reuses_selected_servers_for_run_scope(managed, monkeypatch):
    import json
    from app import update_scores
    from app.db import Package
    from app.security import seal

    with Session() as s:
        s.get(Setting, 'config').value = {'ai_enabled': True, 'ai_model': 'fixture'}
        s.add(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        for host, name in (('one', 'alpha'), ('one', 'beta'), ('two', 'gamma')):
            s.add(Package(id=f'{host}:{name}', host_id=host, name=name,
                          installed='1', candidate='2'))
        s.commit()
        engine = s.get_bind()

    def provider(payload, key):
        batch = json.loads(payload['input'])
        assert {item['package'] for item in batch} == {'alpha', 'beta', 'gamma'}
        assert all('host_id' not in item for item in batch)
        assert set(ai_policy.scope.get()) == {'one', 'two'}
        return {'assessments': [
            {'id': item['id'], 'score': 40, 'confidence': 'low',
             'explanation': 'Fixture assessment', 'limitations': 'No advisory evidence'}
            for item in batch
        ]}

    duplicate_reads = []

    def capture_host_reads(conn, cursor, statement, parameters, context, executemany):
        sql = ' '.join(statement.lower().split())
        if sql.startswith('select distinct update_scores.host_id'):
            duplicate_reads.append(sql)

    monkeypatch.setattr(ai, 'request', provider)
    event.listen(engine, 'before_cursor_execute', capture_host_reads)
    try:
        update_scores.run_one()
    finally:
        event.remove(engine, 'before_cursor_execute', capture_host_reads)

    with Session() as s:
        run_id = s.scalar(select(ai_runs.AIRun.id).where(ai_runs.AIRun.purpose == 'update_scoring'))
        assert run_id is not None
        assert sorted(s.scalars(select(ai_runs.AIRunHost.host_id).where(
            ai_runs.AIRunHost.run_id == run_id))) == ['one', 'two']
        assert list(s.scalars(select(update_scores.UpdateScore.state))) == ['complete'] * 3
    assert duplicate_reads == []


def test_deleted_state_is_read_only(managed):
    import time
    with Session() as s:s.get(Host,'one').deleted_at=time.time();s.commit()
    assert managed.get(BASE).status_code==200
    assert pause(managed).status_code==409


def test_pause_can_be_preconfigured_while_management_disabled(managed):
    with Session() as s:s.get(Host,'one').enabled=False;s.commit()
    assert pause(managed).status_code==200
    with Session() as s:assert s.get(Host,'one').enabled is False


def test_queued_security_plan_rechecks_pause_at_worker_execution(managed,monkeypatch):
    from app import incidents,worker
    with Session() as s:
        s.add(incidents.Incident(id='queued-incident',host_id='one',scan_id='scan',evidence={'path':'/srv/test','sha256':'a'*64}));s.commit()
        job_id=worker.enqueue(s,'one','security-plan',{'incident_id':'queued-incident'})
    assert pause(managed).status_code==200
    monkeypatch.setattr(ai,'request',lambda *a,**k:pytest.fail('Paused queued work reached provider'))
    worker.execute(job_id)
    with Session() as s:
        job=s.get(Job,job_id)
        assert job.state=='queued',job.output
        assert job.next_at==0 and job.payload['_ai_deferred'] is True
        assert 'resumed' in job.output
        assert not list(s.scalars(select(incidents.Plan)))
