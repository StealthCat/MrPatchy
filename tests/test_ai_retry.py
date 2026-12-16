import json
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from email.utils import formatdate
import httpx
import pytest
from sqlalchemy import event, select
from app import ai, ai_provider_backoff, ai_retry, ai_runs, worker
from app.db import Session, Setting, Behavior, Host, Audit, engine
from app.identity import User
from app.security import seal


def setup():
    with Session() as s:
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture','ai_control_mode':'unthrottled'}))
        s.merge(Setting(key='openai_key',value={'encrypted':seal('private-key')}))
        s.add(Host(id='host',name='Fixture',address='192.0.2.1',fingerprint=''))
        s.add(Behavior(id='subject',host_id='host',evidence={'executable':'/srv/fixture','sha256':'a'*64,'identity_verified':True}))
        s.commit()


def response(status=503,code='server_error',headers=None):
    return httpx.Response(status,json={'error':{'code':code,'message':'private-key raw-evidence'}},headers=headers,request=httpx.Request('POST',ai.URL))


def success(checks=None):
    result={'risk':'low','explanation':'Fixture assessment','recommended_checks':'Review uncertainty','requested_checks':checks or []}
    return httpx.Response(200,json={'status':'completed','output':[{'content':[{'type':'output_text','text':json.dumps(result)}]}]},request=httpx.Request('POST',ai.URL))


@pytest.mark.parametrize('status,code,transient',[(429,'rate_limit_exceeded',True),(429,'slow_down',True),(429,'insufficient_quota',False),(429,'private-code',False),(503,'server_error',True),(502,None,True),(500,'invalid_api_key',False),(401,'invalid_api_key',False),(400,'invalid_json_schema',False),(408,None,True),(404,'model_not_found',False)])
def test_http_classification_is_conservative(status,code,transient):
    error=ai.http_error(response(status,code,{'retry-after':'120','x-private':'raw-secret'}))
    assert error.transient is transient
    assert error.retry_after==(120 if transient else 0)
    assert 'raw-secret' not in str(error) and 'private-key' not in str(error)


@pytest.mark.parametrize('header,expected',[('60',60),('-1',0),('1.5',0),('nan',0),('infinity',0),('private-key',0),('x'*129,0)])
def test_retry_after_parsing(header,expected):
    assert ai.retry_after(response(headers={'retry-after':header}))==expected


def test_http_date_and_past_retry_after(monkeypatch):
    now=1793380000
    monkeypatch.setattr(ai.time,'time',lambda:now)
    assert ai.retry_after(response(headers={'retry-after':formatdate(now+100,usegmt=True)}))==100
    assert ai.retry_after(response(headers={'retry-after':formatdate(now-100,usegmt=True)}))==0


@pytest.mark.parametrize('state', ['blocked', 'interrupted'])
def test_observation_explains_retained_provider_floor_after_configuration_change(state):
    floor = 2_000_000_000
    retry = ai_retry.TriageRetry(
        subject='subject', configuration='old', state=state, attempts=ai_retry.MAX_ATTEMPTS,
        provider_until=floor, next_at=floor + 3600, reason='Previous configuration failure.',
    )
    held = ai_retry.summary(retry, 'new', floor - 1)
    assert (held['state'], held['next_at'], held['attempts']) == ('deferred', floor, ai_retry.MAX_ATTEMPTS)
    assert 'provider Retry-After' in held['reason']
    due = ai_retry.summary(retry, 'new', floor)
    assert (due['state'], due['next_at'], due['attempts']) == ('ready', 0, ai_retry.MAX_ATTEMPTS)
    assert ai_retry.summary(retry, 'old', floor)['state'] == 'blocked'
    assert (retry.state, retry.next_at) == (state, floor + 3600)


def test_investigation_list_uses_provider_floor_after_model_change(admin):
    setup()
    floor = time.time() + 120
    with Session() as s:
        s.get(Behavior, 'subject').verdict = 'error'
        s.add(ai_retry.TriageRetry(
            subject='subject', configuration=ai_retry.configuration(s), state='blocked',
            attempts=ai_retry.MAX_ATTEMPTS, provider_until=floor, next_at=floor + 3600,
            reason='Previous configuration failure.',
        ))
        cfg = s.get(Setting, 'config')
        cfg.value = {**cfg.value, 'ai_model': 'new-model'}
        s.commit()

    reply = admin.get('/api/investigations')
    assert reply.status_code == 200
    shown = reply.json()[0]['retry']
    assert shown['state'] == 'deferred' and shown['next_at'] == pytest.approx(floor)
    assert 'provider Retry-After' in shown['reason']
    assert admin.post('/api/investigations/subject/retry').status_code == 409
    with Session() as s:
        s.add(Setting(key='server-ai:host', value={'paused': True}))
        s.commit()
    assert admin.get('/api/investigations').json()[0]['retry']['state'] == 'paused'


def test_durable_deferral_restart_manual_floor_receipts_and_success(admin,monkeypatch):
    setup();calls=[]
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or response(headers={'retry-after':'120'}))
    worker.investigate_one();worker.investigate_one()
    assert len(calls)==1
    with Session() as s:
        retry=s.get(ai_retry.TriageRetry,'subject');assert retry.state=='deferred' and retry.attempts==1
        assert 119<retry.next_at-time.time()<=120
        assert list(s.scalars(select(ai_runs.AICall)))[0].status=='unavailable'
        assert s.get(Behavior,'subject').approved is False
    # A fresh session / worker entry point reads the durable delay, not memory.
    persisted=json.loads(subprocess.check_output([sys.executable,'-c',"import json;from app.db import Session;from app.ai_retry import TriageRetry; s=Session();r=s.get(TriageRetry,'subject');print(json.dumps({'state':r.state,'next_at':r.next_at}));s.close()"],text=True,timeout=20))
    assert persisted['state']=='deferred' and persisted['next_at']>time.time()
    assert admin.post('/api/investigations/subject/retry').status_code==409
    with Session() as s:
        s.get(Setting,'config').value={**s.get(Setting,'config').value,'ai_model':'changed-model'};s.commit()
    worker.investigate_one();assert len(calls)==1  # Configuration changes cannot skip a provider floor.
    item=admin.get('/api/investigations').json()[0]
    assert item['retry']['state']=='deferred' and 'configuration' not in item['retry']
    ai_runs.heartbeat();status=admin.get('/api/investigation-status').json()
    assert status['ready']==0 and status['retry_at']>time.time() and status['reason']=='backoff'
    with Session() as s:
        r=s.get(ai_retry.TriageRetry,'subject');r.next_at=0;r.provider_until=0
        s.get(ai_provider_backoff.ProviderBackoff,'global').blocked_until=0;s.commit()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or success())
    retry_statements = []
    original_measure = ai_runs.measure

    def capture_retry_io(_connection, _cursor, statement, _parameters, _context, _many):
        if 'ai_triage_retries' in statement.lower():
            retry_statements.append(statement.split()[0])

    @contextmanager
    def measure(stage):
        with original_measure(stage):
            if stage != 'result_persistence':
                yield
                return
            event.listen(engine, 'before_cursor_execute', capture_retry_io)
            try:
                yield
            finally:
                event.remove(engine, 'before_cursor_execute', capture_retry_io)

    monkeypatch.setattr(ai_runs, 'measure', measure)
    worker.investigate_one()
    assert len(calls)==2
    assert retry_statements == ['DELETE']
    with Session() as s:
        assert s.get(Behavior,'subject').verdict=='low' and not s.get(Behavior,'subject').approved
        assert s.get(ai_retry.TriageRetry,'subject') is None
        assert len(list(s.scalars(select(ai_runs.AICall))))==2


def test_result_cleanup_rolls_back_and_leaves_other_retry_state(admin):
    setup()
    with Session() as s:
        s.add_all([
            ai_retry.TriageRetry(subject='subject', configuration='fixture', attempts=1),
            ai_retry.TriageRetry(subject='other', configuration='fixture', attempts=2),
        ])
        s.commit()

    with Session() as s:
        row = s.get(Behavior, 'subject')
        retry = s.get(ai_retry.TriageRetry, row.id)
        row.verdict = 'low'
        ai_retry.clear(s, row)
        s.flush()
        assert s.get(ai_retry.TriageRetry, row.id) is None
        s.rollback()
        assert s.get(ai_retry.TriageRetry, row.id) is retry
        assert retry.attempts == 1
        assert row.verdict == 'pending'

        ai_retry.clear(s, row)
        s.flush()
        ai_retry.clear(s, row)
        s.commit()

    with Session() as s:
        assert s.get(ai_retry.TriageRetry, 'subject') is None
        assert s.get(ai_retry.TriageRetry, 'other').attempts == 2


def _retry_statements():
    seen = []

    def capture(_connection, _cursor, statement, _parameters, _context, _many):
        if 'ai_triage_retries' in statement.lower():
            seen.append(statement.split()[0].upper())

    return seen, capture


@pytest.mark.parametrize('loaded', [False, True])
def test_manual_retry_clears_eligible_state_with_one_guarded_delete(admin, loaded):
    setup()
    now = time.time()
    with Session() as s:
        s.add_all([
            ai_retry.TriageRetry(subject='subject', configuration='fixture', attempts=3, state='blocked',
                                 next_at=0, provider_until=now - 1),
            ai_retry.TriageRetry(subject='other', configuration='fixture', attempts=2, state='deferred',
                                 next_at=now + 60, provider_until=now + 600),
        ])
        s.commit()

    seen, capture = _retry_statements()
    with Session() as s:
        row = s.get(Behavior, 'subject')
        retry = s.get(ai_retry.TriageRetry, row.id) if loaded else None
        event.listen(engine, 'before_cursor_execute', capture)
        try:
            ai_retry.manual(s, row, now)
            s.flush()
        finally:
            event.remove(engine, 'before_cursor_execute', capture)
        assert seen == ['DELETE']
        assert s.get(ai_retry.TriageRetry, row.id) is None
        s.rollback()
        restored = s.get(ai_retry.TriageRetry, row.id)
        assert restored.attempts == 3 and restored.state == 'blocked'
        if loaded:
            assert restored is retry
        ai_retry.manual(s, row, now)
        s.commit()

    with Session() as s:
        assert s.get(ai_retry.TriageRetry, 'subject') is None
        other = s.get(ai_retry.TriageRetry, 'other')
        assert other.attempts == 2 and other.provider_until == pytest.approx(now + 600)


@pytest.mark.parametrize('loaded', [False, True])
def test_manual_retry_keeps_active_provider_wait_and_ignores_missing_state(admin, loaded):
    setup()
    now = time.time()
    with Session() as s:
        s.add(ai_retry.TriageRetry(subject='subject', configuration='fixture', attempts=4, state='deferred',
                                   next_at=now + 600, provider_until=now + 600))
        s.add(Behavior(id='fresh', host_id='host', evidence={}))
        s.commit()

    with Session() as s:
        row = s.get(Behavior, 'subject')
        if loaded:
            s.get(ai_retry.TriageRetry, row.id)
        with pytest.raises(ValueError, match='Provider Retry-After is still active'):
            ai_retry.manual(s, row, now)
        retry = s.get(ai_retry.TriageRetry, row.id)
        assert retry.attempts == 4 and retry.provider_until == pytest.approx(now + 600)
        # The guard compares against the supplied clock, so the same row
        # becomes eligible once its provider wait has passed.
        ai_retry.manual(s, row, now + 601)
        assert s.get(ai_retry.TriageRetry, row.id) is None
        s.rollback()

        seen, capture = _retry_statements()
        event.listen(engine, 'before_cursor_execute', capture)
        try:
            ai_retry.manual(s, s.get(Behavior, 'fresh'), now)
        finally:
            event.remove(engine, 'before_cursor_execute', capture)
        assert seen == ['DELETE', 'SELECT']
        s.commit()

    with Session() as s:
        assert s.get(ai_retry.TriageRetry, 'subject').attempts == 4
        assert s.get(ai_retry.TriageRetry, 'fresh') is None


def test_local_pool_timeout_keeps_triage_in_its_bounded_retry_schedule(admin, monkeypatch):
    setup()

    def pool_timeout(*args, **kwargs):
        raise httpx.PoolTimeout('local contention')

    monkeypatch.setattr(ai.transport, 'post', pool_timeout)
    worker.investigate_one()

    with Session() as session:
        retry = session.get(ai_retry.TriageRetry, 'subject')
        assert retry.state == 'deferred' and retry.attempts == 1
        assert retry.next_at > time.time() and retry.provider_until == 0
        assert session.get(ai_provider_backoff.ProviderBackoff, 'global') is None
        assert session.get(Behavior, 'subject').approved is False


def test_configuration_block_does_not_starve_other_work_and_key_change_recovers(admin,monkeypatch):
    setup();calls=[]
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or response(429,'insufficient_quota'))
    worker.investigate_one();worker.investigate_one();assert len(calls)==1
    with Session() as s:
        r=s.get(ai_retry.TriageRetry,'subject');assert r.state=='blocked'
        s.add(Behavior(id='other',host_id='host',evidence={}));s.commit()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or success())
    worker.investigate_one();assert len(calls)==2
    with Session() as s:
        assert s.get(Behavior,'subject').verdict=='error'
        s.get(Setting,'openai_key').value={'encrypted':seal('replacement-key')};s.commit()
    worker.investigate_one();assert len(calls)==3
    with Session() as s:assert s.get(Behavior,'subject').verdict=='low'


def test_bounded_retries_and_manual_reset_is_audited(admin,monkeypatch):
    setup();calls=[];bounds=[]
    monkeypatch.setattr(ai_retry.random,'uniform',lambda low,high:bounds.append((low,high)) or high)
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or response())
    for i in range(5):
        worker.investigate_one()
        with Session() as s:
            r=s.get(ai_retry.TriageRetry,'subject');assert r.attempts==i+1
            if i<4:
                r.next_at=0;r.provider_until=0
                s.get(ai_provider_backoff.ProviderBackoff,'global').blocked_until=0;s.commit()
    worker.investigate_one();assert len(calls)==5 and bounds==[(30,60),(30,60),(30,120),(30,120),(30,240),(30,240),(30,480),(30,480),(30,960)]
    with Session() as s:assert s.get(ai_retry.TriageRetry,'subject').state=='blocked'
    # Only a provider-sent Retry-After blocks a manual retry; local exponential backoff does not.
    with Session() as s:assert s.get(ai_retry.TriageRetry,'subject').provider_until==0
    assert admin.post('/api/investigations/subject/retry').status_code==200
    with Session() as s:
        assert s.get(ai_retry.TriageRetry,'subject') is None
        assert s.scalar(select(Audit).where(Audit.action=='retry AI investigation'))
        s.get(ai_provider_backoff.ProviderBackoff,'global').blocked_until=0;s.commit()
    worker.investigate_one();assert len(calls)==6


def test_pause_lifecycle_and_follow_up_remain_gated(admin,monkeypatch):
    setup();calls=[]
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(k['json']) or success(['executable']))
    def evidence(*a,**k):
        with Session() as s:s.merge(Setting(key='server-ai:host',value={'paused':True}));s.commit()
        return {'identity_verified':True,'sha256':'a'*64}
    monkeypatch.setattr(worker.ssh,'call',evidence)
    worker.investigate_one();assert len(calls)==1
    with Session() as s:
        assert s.get(Behavior,'subject').verdict=='error' and not s.get(Behavior,'subject').approved
        assert 'investigation' in s.get(Behavior,'subject').evidence
    ai_runs.heartbeat();status=admin.get('/api/investigation-status').json();assert status['paused']==1 and status['ready']==0
    assert admin.get('/api/investigations').json()[0]['retry']['state']=='paused'
    worker.investigate_one();assert len(calls)==1
    with Session() as s:
        s.get(Setting,'server-ai:host').value={'paused':False};s.get(Host,'host').enabled=False;s.commit()
    worker.investigate_one();assert len(calls)==1
    with Session() as s:s.get(Host,'host').enabled=True;s.commit()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(k['json']) or success())
    worker.investigate_one();assert len(calls)==2
    with Session() as s:assert s.get(Behavior,'subject').verdict=='low'


def test_oversized_delay_blocks_without_early_automatic_retry():
    error=ai.http_error(response(headers={'retry-after':'999999999999999999999999999999999'}))
    assert not error.transient and 'outside supported bounds' in str(error)


def test_interrupted_attempts_have_durable_recovery_and_finite_limit(admin,monkeypatch):
    setup();calls=[]
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or success())
    with Session() as s:
        row=s.get(Behavior,'subject');signature=ai_retry.configuration(s)
        ai_retry.begin(s,row,signature,time.time());s.commit()
    worker.investigate_one();assert calls==[]
    with Session() as s:
        retry=s.get(ai_retry.TriageRetry,'subject');retry.attempts=5;retry.next_at=0;s.commit()
    worker.investigate_one();assert calls==[]
    assert admin.get('/api/investigations').json()[0]['retry']['state']=='blocked'
    assert admin.post('/api/investigations/subject/retry').status_code==200
    worker.investigate_one();assert len(calls)==1


def test_failed_follow_up_retains_evidence_receipts_and_repeats_required_checks(admin,monkeypatch):
    setup();calls=[];ssh_calls=[]
    def post(*a,**k):
        calls.append(k['json'])
        if len(calls)==2:raise httpx.ReadTimeout('private-key lost response')
        return success(['executable'] if len(calls) in (1,3) else [])
    monkeypatch.setattr(ai.transport,'post',post)
    monkeypatch.setattr(worker.ssh,'call',lambda *a,**k:ssh_calls.append(1) or {'identity_verified':True,'sha256':'a'*64})
    worker.investigate_one()
    with Session() as s:
        assert s.get(Behavior,'subject').verdict=='error'
        assert 'investigation' in s.get(Behavior,'subject').evidence
        assert len(list(s.scalars(select(ai_runs.AICall))))==2
        assert all(r.status=='unavailable' for r in s.scalars(select(ai_runs.AICall)))
        retry=s.get(ai_retry.TriageRetry,'subject');retry.next_at=0;retry.provider_until=0
        s.get(ai_provider_backoff.ProviderBackoff,'global').blocked_until=0;s.commit()
    worker.investigate_one();assert len(calls)==4 and len(ssh_calls)==2
    assert all(c['model']=='fixture' and c['max_output_tokens']==1600 and c['text']['format']['schema']==ai.SCHEMA for c in calls)
    with Session() as s:
        row=s.get(Behavior,'subject');assert row.verdict=='low' and not row.approved
        assert len(list(s.scalars(select(ai_runs.AICall))))==4
def test_same_host_independent_subject_respects_shared_provider_floor_and_duplicate_workers(admin,monkeypatch):
    setup();calls=[]
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or response(headers={'retry-after':'120'}))
    worker.investigate_one()
    with Session() as s:s.add(Behavior(id='other',host_id='host',evidence={}));s.commit()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:calls.append(1) or success())
    with ThreadPoolExecutor(max_workers=2) as pool:list(pool.map(lambda _:worker.investigate_one(),range(2)))
    assert len(calls)==1
    with Session() as s:
        assert s.get(Behavior,'subject').verdict=='error'
        # The active shared floor is checked before claiming: no run, attempt or error is created.
        other=s.get(Behavior,'other');assert other.verdict=='pending' and not other.approved
        assert s.get(ai_retry.TriageRetry,'other') is None
        assert len(list(s.scalars(select(ai_runs.AIRun).where(ai_runs.AIRun.subject=='other'))))==0


def test_manual_retry_roles_and_csrf(admin):
    setup()
    for role in ('viewer','operator'):
        with Session() as s:s.get(User,'admin').role=role;s.commit()
        assert admin.post('/api/investigations/subject/retry').status_code==403
    with Session() as s:s.get(User,'admin').role='admin';s.commit()
    admin.headers.pop('X-CSRF-Token')
    assert admin.post('/api/investigations/subject/retry').status_code==403


@pytest.mark.parametrize('headers,expected',[
    ({'retry-after-ms':'1500'},1.5),
    ({'retry-after-ms':'250.5'},0.2505),
    ({'retry-after-ms':'0'},0),
    ({'retry-after-ms':'45000','retry-after':'5'},45),  # never earlier than either header asks
    ({'retry-after-ms':'2000','retry-after':'60'},60),
    ({'retry-after-ms':'-5','retry-after':'7'},7),  # malformed ms is ignored, standard header applies
    ({'retry-after-ms':'nan','retry-after':'7'},7),
    ({'retry-after-ms':'1e3'},0),
    ({'retry-after-ms':'private-key'},0),
    ({'retry-after-ms':'9'*129},0),
])
def test_retry_after_ms_parsing(headers,expected):
    assert ai.retry_after(response(headers=headers))==pytest.approx(expected)


def test_excessive_retry_after_ms_blocks_automatic_retry():
    assert ai.retry_after(response(headers={'retry-after-ms':str(315360001*1000)}))is None
    error=ai.http_error(response(503,'server_error',{'retry-after-ms':str(315360001*1000),'retry-after':'5'}))
    assert error.transient is False and error.retry_after==0


@pytest.mark.parametrize('status,code,transient',[(429,'rate_limit_exceeded',True),(429,'insufficient_quota',False),(503,'server_error',True),(401,'invalid_api_key',False)])
def test_retry_after_ms_only_applies_to_transient_errors(status,code,transient):
    error=ai.http_error(response(status,code,{'retry-after-ms':'2500'}))
    assert error.transient is transient
    assert error.retry_after==(2.5 if transient else 0)


def test_redacted_snapshot_keeps_retry_after_ms_only():
    from app import ai_transport
    raw=httpx.Response(503,headers={'retry-after-ms':'1200','retry-after':'2','x-request-id':'req_fixture','x-private':'raw-secret'},
        content=b'private-key',request=httpx.Request('POST',ai.URL))
    snapshot=ai_transport._safe_snapshot(raw)
    assert dict(snapshot.headers)=={'retry-after-ms':'1200','retry-after':'2','x-request-id':'req_fixture'}
    assert ai.retry_after(snapshot)==2


def test_shared_backoff_uses_retry_after_ms_floor(admin,monkeypatch):
    setup()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:response(429,'rate_limit_exceeded',{'retry-after-ms':'4500'}))
    worker.investigate_one()
    with Session() as s:
        row=s.get(ai_provider_backoff.ProviderBackoff,'global')
        assert row.reason=='Provider Retry-After floor is active.'
        assert 0<row.blocked_until-time.time()<=4.5
        retry=s.get(ai_retry.TriageRetry,'subject')
        # The provider floor is exact; the failed item keeps its own attempt jitter on top.
        assert retry.state=='deferred' and 0<retry.provider_until-time.time()<=4.5
        assert retry.next_at>=retry.provider_until
