"""Real threaded runtime acceptance; all provider/SSH work is disposable I/O."""
import json
import math
import threading
import time
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
import httpx
import pytest
from sqlalchemy import select,event
from app import ai, ai_claims, ai_runs, ai_assessments, ai_policy, ai_retry, host_lifecycle, worker, worker_registry
from app.db import Session, Host, Behavior, Package, Setting,engine
from app.security import seal


def seed(count=4,limit=None,same_host=False):
    with Session() as s:
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'fixture-model','ai_control_mode':'unthrottled' if limit is None else 'rate','ai_rate_per_hour':limit or 20}))
        s.merge(Setting(key='openai_key',value={'encrypted':seal('private-key')}))
        for n in range(1 if same_host else count):s.add(Host(id='host-'+str(n),name='Fixture',address='192.0.2.1',fingerprint=''))
        for n in range(count):s.add(Behavior(id='subject-'+str(n),host_id='host-'+str(0 if same_host else n),
            evidence={'executable':'/srv/fixture-'+str(n),'sha256':'a'*64,'uid':'1000','identity_verified':True}))
        s.commit()


def result(checks=None):
    data={'risk':'low','explanation':'Advisory fixture','recommended_checks':'Review limitations','requested_checks':checks or []}
    return httpx.Response(200,json={'status':'completed','output':[{'content':[{'type':'output_text','text':json.dumps(data)}]}]},request=httpx.Request('POST',ai.URL))


@pytest.mark.parametrize('followup',[False,True])
def test_four_investigations_overlap_and_keep_full_capability(admin,monkeypatch,followup):
    seed();barrier=threading.Barrier(4);guard=threading.Lock();sent=[];intervals=[];ssh_calls=[]
    def post(*a,**k):
        evidence=json.loads(k['json']['input']);first='investigation' not in evidence
        if first:barrier.wait(timeout=15)
        started=time.perf_counter();time.sleep(.2)
        with guard:
            sent.append((ai_policy_scope(),ai_runs.active.get(),k['json']))
            intervals.append((started,time.perf_counter()))
        return result(['executable','service'] if first and followup else [])
    def ssh(host,request,**kwargs):
        time.sleep(.05)
        with guard:ssh_calls.append((host.id,request))
        return {'identity_verified':True,'sha256':'a'*64,'context':host.id}
    monkeypatch.setattr(ai.transport,'post',post);monkeypatch.setattr(worker.ssh,'call',ssh)
    with ThreadPoolExecutor(max_workers=4) as pool:list(pool.map(lambda _:worker.investigate_one(),range(4)))
    assert len(sent)==4*(1+followup) and len(ssh_calls)==4*followup
    # All four first calls really overlap; this is not four serial submissions.
    first_calls=sorted(intervals)[:4]
    assert max(i[0] for i in first_calls)<min(i[1] for i in first_calls)
    assert len({entry[1] for entry in sent})==4
    with Session() as s:
        assert not list(s.scalars(select(ai_claims.Claim)))
        saved=list(s.scalars(select(ai_assessments.Assessment)));assert len(saved)==4
        assert len(list(s.scalars(select(ai_runs.AICall))))==len(sent)
        for row in s.scalars(select(Behavior)):
            assert row.verdict=='low' and not row.approved
            record=next(r for r in saved if r.subject==row.id)
            assert len(record.inputs)==1+followup and record.host_id==row.host_id
            supplied=[payload for scope,run,payload in sent if run==record.run_id]
            assert all(scope==(row.host_id,) for scope,run,payload in sent if run==record.run_id)
            assert [i['evidence'] for i in record.inputs]==[json.loads(p['input']) for p in supplied]
            assert all(p['model']=='fixture-model' and p['max_output_tokens']==1600 and p['text']['format']['schema']==ai.SCHEMA for p in supplied)
        assert all(r.state=='complete' for r in s.scalars(select(ai_runs.AIRun)))


def ai_policy_scope():
    from app.ai_policy import scope
    return scope.get()


@pytest.mark.parametrize('error_seen,expected', [(1, 'subject-1'), (2, 'subject-0')])
def test_claim_loads_candidate_evidence_only_after_the_queue_gate(admin, error_seen, expected):
    seed(count=3,same_host=True)
    with Session() as s:
        pending=s.get(Behavior,'subject-0')
        error=s.get(Behavior,'subject-1')
        deferred=s.get(Behavior,'subject-2')
        pending.first_seen=2
        error.first_seen=error_seen;error.verdict='error'
        deferred.first_seen=0;deferred.attempted=time.time()
        for subject in (pending,error):
            subject.evidence={**subject.evidence,'local_fixture':'x'*48_000}
        expected_evidence=s.get(Behavior,expected).evidence
        s.commit()

    evidence_queries=[]
    settings_reads = []

    def capture(_connection, _cursor, statement, parameters, *_args):
        projection = statement.lower().split('from', 1)[0].lstrip()
        if projection.startswith('select') and 'behaviors.evidence' in projection:
            evidence_queries.append(statement)
        if projection.startswith('select settings.') and 'settings.value' in projection:
            keys = set(parameters.values() if isinstance(parameters, dict) else parameters)
            if keys.intersection({'config', 'openai_key'}):
                settings_reads.append(keys)

    event.listen(engine,'before_cursor_execute',capture)
    try:
        lease=ai_claims.acquire()
    finally:
        event.remove(engine,'before_cursor_execute',capture)
    assert lease
    with lease:
        assert lease.subject==expected and lease.work.evidence==expected_evidence
        assert len(evidence_queries)==1
        # The credential still reloads after the transaction restarts at the queue gate.
        # Active model routes are read in the same admission snapshot (#1939).
        assert settings_reads == [{'config', 'openai_key', 'ai_active_feature_models'}, {'openai_key'}]


def test_atomic_shared_admission_and_no_duplicate_subject(admin,monkeypatch):
    seed(count=4,limit=2);sent=[]
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:sent.append(ai_runs.active.get()) or result())
    with ThreadPoolExecutor(max_workers=8) as pool:list(pool.map(lambda _:worker.investigate_one(),range(8)))
    assert len(sent)==len(set(sent))==1
    with Session() as s:
        # Concurrent claims can be recorded before shared admission closes.
        runs=list(s.scalars(select(ai_runs.AIRun)))
        assert [r.id for r in runs if r.state=='complete']==sent
        assert all(r.state in ('deferred','complete') for r in runs)


def test_refused_admission_lock_does_not_mutate_work(admin,monkeypatch):
    seed(count=1)
    class Refused:
        def acquire(self):return False
        def release(self):pytest.fail('An unowned admission lock cannot be released')
    monkeypatch.setattr(ai_claims,'Lock',lambda name:Refused())
    assert ai_claims.acquire() is None
    with Session() as s:
        assert s.get(Behavior,'subject-0').attempted==0
        assert not list(s.scalars(select(ai_claims.Claim)))
        assert not list(s.scalars(select(ai_runs.AIRun)))


def test_admission_balances_live_occupancy_before_another_same_host_slot(admin):
    seed(count=2)
    with Session() as s:
        s.get(Behavior,'subject-0').first_seen=1
        s.get(Behavior,'subject-1').first_seen=100
        s.add(Behavior(id='subject-0b',host_id='host-0',first_seen=2,
            evidence={'executable':'/srv/fixture-0b','sha256':'b'*64,'uid':'1000','identity_verified':True}))
        s.commit()
    first=ai_claims.acquire();second=ai_claims.acquire()
    assert first.host_id=='host-0'
    assert second.host_id=='host-1'
    with first,second:pass


def test_least_recent_host_turn_survives_claim_release(admin):
    seed(count=2)
    with Session() as s:
        s.get(Behavior,'subject-0').first_seen=1
        s.get(Behavior,'subject-1').first_seen=100
        s.add(Behavior(id='subject-0b',host_id='host-0',first_seen=2,
            evidence={'executable':'/srv/fixture-0b','sha256':'b'*64,'uid':'1000','identity_verified':True}))
        s.commit()
    first=ai_claims.acquire();assert first.host_id=='host-0'
    with first:pass
    # No process-local scheduler state is retained. The next acquisition reads
    # the committed turn and serves the never-admitted host before host-0 again.
    second=ai_claims.acquire();assert second.host_id=='host-1'
    with second:pass
    turn_statements = []

    def observe_turn_statement(connection, cursor, statement, *args):
        query = statement.lstrip().lower()
        if query.startswith(('select ai_triage_host_turns.', 'update ai_triage_host_turns')):
            turn_statements.append(query.split()[0])

    event.listen(engine, 'before_cursor_execute', observe_turn_statement)
    try:
        third = ai_claims.acquire()
    finally:
        event.remove(engine, 'before_cursor_execute', observe_turn_statement)

    assert third.host_id == 'host-0'
    with third, Session() as s:
        assert turn_statements == ['update']
        assert s.get(ai_claims.HostTurn, 'host-0').last_turn == 3
        assert s.get(ai_claims.HostTurn, 'host-1').last_turn == 2


def test_successful_claim_retains_separate_monotonic_lock_wait_and_hold(admin,monkeypatch):
    seed(count=1)
    ticks=iter((40.0,40.125,40.5))
    monkeypatch.setattr(ai_claims,'perf_counter',lambda:next(ticks),raising=False)
    lease=ai_claims.acquire()
    assert lease and lease.claim_lock_wait==pytest.approx(.125)
    assert lease.claim_lock_hold==pytest.approx(.375)
    with lease:pass

def test_same_host_uses_two_slots_but_cannot_occupy_the_pool(admin,monkeypatch):
    seed(count=4,same_host=True);started=threading.Event();release=threading.Event();sent=[];guard=threading.Lock()
    def post(*a,**k):
        with guard:
            sent.append(time.perf_counter())
            if len(sent)==2:started.set()
        assert release.wait(15);return result()
    monkeypatch.setattr(ai.transport,'post',post)
    with ThreadPoolExecutor(max_workers=4) as pool:
        running=[pool.submit(worker.investigate_one) for _ in range(2)];assert started.wait(15)
        refused=[pool.submit(worker.investigate_one) for _ in range(2)]
        for future in refused:future.result(15)
        assert len(sent)==2
        assert admin.post('/api/investigations/subject-0/retry').status_code==409
        status=admin.get('/api/investigation-status').json()
        assert status['active']==2 and status['queued']==2 and status['per_server_limit']==2
        assert pause_policy(admin).status_code==409
        with pytest.raises(host_lifecycle.Busy,match='AI investigation'):
            with host_lifecycle.changing('host-0'):pass
        release.set()
        for future in running:future.result(15)


def test_server_ai_policy_occupancy_counts_only_live_host_leases(admin):
    seed(count=2)
    now=time.time()
    with Session() as s:
        s.add_all([
            ai_claims.Claim(subject=subject,host_id=host_id,token='private-token',
                worker_id='private-worker',boot_id='private-boot',run_id=subject,
                revision='fixture',configuration='fixture',created=now-60,renewed=now,
                expires=expires)
            for subject,host_id,expires in [
                ('first-live','host-0',now+30),('second-live','host-0',now+60),
                ('expired','host-0',now-1),('other-host','host-1',now+15),
            ]
        ])
        s.commit()
    response=admin.get('/api/hosts/host-0/security/ai-policy')
    assert response.status_code==200
    assert response.json()['active_lease_count']==2
    assert response.json()['earliest_lease_expires_at']==pytest.approx(now+30,abs=.01)
    assert 'private-token' not in response.text and 'private-worker' not in response.text


def test_status_reports_earliest_live_lease_expiry(admin):
    seed(count=2)
    first=ai_claims.acquire();second=ai_claims.acquire()
    assert first and second
    now=time.time()
    with Session() as s:
        s.get(ai_claims.Claim,first.subject).expires=now+45
        s.get(ai_claims.Claim,second.subject).expires=now+90
        s.commit()

    status=admin.get('/api/investigation-status').json()
    assert status['active']==2
    assert status['active_lease_expires_at']==pytest.approx(now+45)

    with Session() as s:
        s.get(ai_claims.Claim,first.subject).expires=now-1
        s.commit()
    status=admin.get('/api/investigation-status').json()
    assert status['active']==1
    assert status['active_lease_expires_at']==pytest.approx(now+90)

    with Session() as s:
        s.get(ai_claims.Claim,second.subject).expires=now-1
        s.commit()
    status=admin.get('/api/investigation-status').json()
    assert status['active']==0
    assert status['active_lease_expires_at'] is None


def test_lowered_server_limit_preserves_live_leases_and_blocks_later_admission(admin):
    seed(count=4,same_host=True)
    current=admin.get('/api/hosts/host-0/security/ai-policy').json()
    assert current['active_lease_count']==0 and current['earliest_lease_expires_at'] is None
    configured=admin.put('/api/hosts/host-0/security/ai-policy',json={
        'paused':False,'concurrency_limit':3,'expected_revision':current['revision'],
        'reason':'Allow three reviewed investigations for this server',
    })
    assert configured.status_code==200
    leases=[ai_claims.acquire() for _ in range(3)]
    assert all(leases) and ai_claims.acquire() is None

    current=admin.get('/api/hosts/host-0/security/ai-policy').json()
    lowered=admin.put('/api/hosts/host-0/security/ai-policy',json={
        'paused':False,'concurrency_limit':1,'expected_revision':current['revision'],
        'reason':'Return this server to serial investigation capacity',
    })
    assert lowered.status_code==200 and lowered.json()['concurrency_limit']==1
    assert lowered.json()['active_lease_count']==3
    assert lowered.json()['earliest_lease_expires_at']>time.time()
    for lease in leases:lease.check()
    assert ai_claims.acquire() is None
    with leases.pop():pass
    assert ai_claims.acquire() is None
    while leases:
        with leases.pop():pass
    replacement=ai_claims.acquire();assert replacement
    with replacement:pass


def pause_policy(admin):
    current=admin.get('/api/hosts/host-0/security/ai-policy').json()
    return admin.put('/api/hosts/host-0/security/ai-policy',json={
        'paused':True,'expected_revision':current['revision'],
        'reason':'Pause this server for an operator review',
    })


@pytest.mark.parametrize('host_present', (True, False))
def test_claim_recheck_reads_candidate_and_only_server_lifecycle_together(admin, host_present):
    seed(count=1)
    with Session() as s:
        host=s.get(Host,'host-0')
        if host_present:
            host.inventory={'retained_output':'x'*256_000}
        else:
            s.delete(host)
        s.commit()

    rechecks = []
    guard_projections = []

    def capture(_connection,_cursor,statement,*_args):
        sql = ' '.join(statement.lower().split())
        projection = sql.split(' from ', 1)[0]
        if sql.startswith('select behaviors.') and 'behaviors.evidence' in projection:
            rechecks.append(sql)
        elif sql.startswith('select hosts.enabled, hosts.deleted_at') and ' from hosts where hosts.id =' in sql:
            rechecks.append(sql)
        elif sql.startswith('select hosts.') and ' from hosts ' in sql:
            guard_projections.append(projection)

    event.listen(engine,'before_cursor_execute',capture)
    try:
        lease=ai_claims.acquire()
    finally:
        event.remove(engine,'before_cursor_execute',capture)
    assert lease and lease.host_id=='host-0'
    with lease:
        assert len(rechecks) == 1
        assert 'left outer join hosts on hosts.id = behaviors.host_id' in rechecks[0]
        projection = rechecks[0].split(' from ', 1)[0]
        assert [field for field in projection.split(', ') if field.startswith('hosts.')] == [
            'hosts.id as managed_host_id', 'hosts.enabled', 'hosts.deleted_at',
        ]
        # MySQL may repeat the guard's narrow read when the server row is missing.
        assert guard_projections
        assert all(sql == 'select hosts.id, hosts.enabled, hosts.deleted_at, hosts.lifecycle_revision'
                   for sql in guard_projections)


def test_claim_recheck_refuses_candidate_from_a_different_server(admin, monkeypatch):
    seed(count=2)
    with Session() as session:
        session.get(Behavior, 'subject-0').first_seen = 1
        session.get(Behavior, 'subject-1').first_seen = 2
        session.commit()

    # The selected subject must still match the server whose queue is fenced.
    monkeypatch.setattr(ai_claims, '_oldest_subject', lambda *args: 'subject-1')
    lease = ai_claims.acquire()
    if lease:
        with lease:
            pytest.fail('The claim admitted work from a different server')
    with Session() as session:
        assert session.get(Behavior, 'subject-1').attempted == 0
        assert list(session.scalars(select(ai_claims.Claim))) == []


def test_claim_waiting_for_lifecycle_change_rechecks_disabled_host(admin,monkeypatch):
    seed(count=1)
    queue=worker.Lock('server-queue:host-0');assert queue.acquire(False)
    attempted=threading.Event();native_lock=host_lifecycle.Lock
    class ObservedLock:
        def __init__(self,name):self.name=name;self.inner=native_lock(name)
        def acquire(self,blocking=True):
            if self.name=='server-queue:host-0':attempted.set()
            return self.inner.acquire(blocking)
        def release(self):self.inner.release()
    monkeypatch.setattr(host_lifecycle,'Lock',ObservedLock)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            waiting=pool.submit(ai_claims.acquire)
            assert attempted.wait(15) and not waiting.done()
            with Session() as s:
                s.get(Host,'host-0').enabled=False;s.commit()
            queue.release();queue=None
            assert waiting.result(15) is None
    finally:
        if queue is not None:queue.release()
    with Session() as s:
        assert s.get(Behavior,'subject-0').attempted==0
        assert not list(s.scalars(select(ai_claims.Claim)))
        assert not list(s.scalars(select(ai_claims.HostTurn)))


def test_new_pid_refresh_does_not_fence_in_flight_triage(admin,monkeypatch):
    seed(count=1)
    identity=lambda pid:{'pid':pid,'start_ticks':5,'pid_namespace':1,'boot_id':'a'*8+'-aaaa-aaaa-aaaa-'+'a'*12,'proc_device':1,'proc_inode':2}
    with Session() as s:
        row=s.get(Behavior,'subject-0');row.evidence={**row.evidence,'process_identity':identity(10)};s.commit()
    def post(*a,**k):
        with Session() as s:  # the same behavior re-spawns under a new PID
            row=s.get(Behavior,'subject-0');row.evidence={**row.evidence,'process_identity':identity(11)};s.commit()
        return result()
    monkeypatch.setattr(ai.transport,'post',post)
    worker.investigate_one()
    with Session() as s:
        row=s.get(Behavior,'subject-0')
        assert row.verdict=='low' and row.evidence['process_identity']['pid']==11
        assert len(list(s.scalars(select(ai_assessments.Assessment))))==1
        assert not list(s.scalars(select(ai_claims.Claim)))


@pytest.mark.parametrize('respawn',['first_call','evidence','second_call'])
def test_new_pid_refresh_survives_followup_persistence(admin,monkeypatch,respawn):
    seed(count=1);sent=[];requests=[]
    identity=lambda pid:{'pid':pid,'start_ticks':5,'pid_namespace':1,'boot_id':'a'*8+'-aaaa-aaaa-aaaa-'+'a'*12,'proc_device':1,'proc_inode':2}
    def respawned():
        with Session() as s:
            row=s.get(Behavior,'subject-0');row.evidence={**row.evidence,'process_identity':identity(11)};s.commit()
    with Session() as s:
        row=s.get(Behavior,'subject-0');row.evidence={**row.evidence,'process_identity':identity(10)};s.commit()
    def post(*a,**k):
        sent.append(json.loads(k['json']['input']))
        if respawn==('first_call' if len(sent)==1 else 'second_call'):respawned()
        return result(['executable'] if len(sent)==1 else [])
    def ssh(host,request,**kwargs):
        requests.append(request)
        if respawn=='evidence':respawned()
        return {'identity_verified':True,'sha256':'a'*64,'context':'fixture'}
    monkeypatch.setattr(ai.transport,'post',post);monkeypatch.setattr(worker.ssh,'call',ssh)
    worker.investigate_one()
    with Session() as s:
        row=s.get(Behavior,'subject-0')
        assert len(sent)==2 and row.verdict=='low'
        # Remote evidence is never requested for the unverified replacement PID.
        assert [r['process_identity']['pid'] for r in requests]==[10]
        assert row.evidence['investigation']['details']['context']=='fixture'
        assert row.evidence['process_identity']['pid']==11
        assert all('process_identity' not in payload for payload in sent)
        saved=s.scalar(select(ai_assessments.Assessment));assert saved and [i['evidence'] for i in saved.inputs]==sent
        assert not list(s.scalars(select(ai_claims.Claim)))


@pytest.mark.parametrize('change',['evidence','approval','configuration','expiry','token','worker_boot','worker_heartbeat','worker_identity'])
def test_changed_state_fences_late_provider_result(admin,monkeypatch,change):
    seed(count=1)
    with worker_registry.Registration() as node:
        def post(*a,**k):
            with Session() as s:
                if change=='evidence':s.get(Behavior,'subject-0').evidence={'executable':'changed'}
                elif change=='approval':s.get(Behavior,'subject-0').approved=True
                elif change=='configuration':s.get(Setting,'config').value={'ai_enabled':True,'ai_model':'changed-model'}
                elif change=='expiry':s.get(ai_claims.Claim,'subject-0').expires=0
                elif change=='token':s.get(ai_claims.Claim,'subject-0').token='replacement'
                elif change=='worker_boot':
                    row=s.get(Setting,worker_registry.record_key(node.id));row.value={**row.value,'boot_id':'f'*32}
                elif change=='worker_heartbeat':
                    row=s.get(Setting,worker_registry.record_key(node.id));row.value={**row.value,'heartbeat':0}
                elif change=='worker_identity':ai_claims.abandon_owner((node.id,node.boot))
                s.commit()
            return result()
        monkeypatch.setattr(ai.transport,'post',post)
        worker.investigate_one((node.id,node.boot))
        with Session() as s:
            assert s.get(Behavior,'subject-0').verdict=='pending'
            assert not list(s.scalars(select(ai_assessments.Assessment)))
            assert len(list(s.scalars(select(ai_runs.AICall))))==1 # Possible charges survive rejection.


def test_renewal_reconciliation_and_expired_owner_cannot_release_successor(admin):
    seed(count=2);one=ai_claims.acquire();assert one
    with one:
        before=time.time()
        with Session() as s:s.get(ai_claims.Claim,one.subject).expires=before+1;s.commit()
        one.renew()
        with Session() as s:assert s.get(ai_claims.Claim,one.subject).expires>=before+ai_claims.LEASE_SECONDS
        # A second worker admission must not interrupt this live run.
        two=ai_claims.acquire();assert two and two.subject!=one.subject
        with Session() as s:assert s.get(ai_runs.AIRun,one.run_id).state=='running'
        with two:pass
        with Session() as s:
            s.get(ai_claims.Claim,one.subject).expires=0
            s.get(ai_retry.TriageRetry,one.subject).next_at=0;s.commit()
        successor=ai_claims.acquire();assert successor and successor.subject==one.subject
        with pytest.raises(ai_claims.Lost):one.check()
    with Session() as s:
        assert s.get(ai_claims.Claim,successor.subject).token==successor.token
        assert s.get(ai_runs.AIRun,one.run_id).state=='interrupted'
    with successor:pass


def test_idle_triage_polls_do_not_take_the_claim_lock(admin, monkeypatch):
    seed(count=2)
    with Session() as s:
        s.get(Behavior, 'subject-0').verdict = 'low'
        s.get(Behavior, 'subject-1').approved = True
        s.add(ai_runs.AIRun(id='past-run', purpose='triage', state='complete'))
        s.commit()

    lock_calls, statements = [], []
    original_lock = ai_claims.Lock

    def observe_lock(name):
        lock_calls.append(name)
        return original_lock(name)

    def observe_sql(_conn, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement)

    monkeypatch.setattr(ai_claims, 'Lock', observe_lock)
    event.listen(engine, 'before_cursor_execute', observe_sql)
    try:
        for _ in range(4):
            assert ai_claims.acquire() is None
    finally:
        event.remove(engine, 'before_cursor_execute', observe_sql)

    assert lock_calls == []
    assert len(statements) == 4
    assert all(query.lstrip().upper().startswith('SELECT') for query in statements)


def test_fully_leased_queue_skips_idle_locks_but_admits_peers_and_recovers(admin, monkeypatch):
    seed(count=2)
    with Session() as s:
        s.get(Behavior, 'subject-1').verdict = 'low'
        s.commit()
    first = ai_claims.acquire()
    assert first is not None and first.subject == 'subject-0'

    locks = []
    original_lock = ai_claims.Lock

    def observe_lock(name):
        locks.append(name)
        return original_lock(name)

    monkeypatch.setattr(ai_claims, 'Lock', observe_lock)
    for _ in range(4):
        assert ai_claims.acquire() is None
    assert locks == []

    with Session() as s:
        assert s.get(ai_claims.Claim, first.subject).token == first.token
        assert s.get(ai_runs.AIRun, first.run_id).state == 'running'
        s.get(Behavior, 'subject-1').verdict = 'pending'
        s.commit()
    peer = ai_claims.acquire()
    assert peer is not None and peer.subject == 'subject-1'
    assert locks == ['ai-triage']

    with Session() as s:
        s.get(Behavior, first.subject).verdict = 'low'
        s.get(ai_claims.Claim, first.subject).expires = 0
        s.commit()
    assert ai_claims.acquire() is None
    assert locks == ['ai-triage', 'ai-triage']
    with Session() as s:
        assert s.get(ai_claims.Claim, first.subject) is None
        assert s.get(ai_runs.AIRun, first.run_id).state == 'interrupted'
        assert s.get(ai_claims.Claim, peer.subject).token == peer.token
        assert s.get(ai_runs.AIRun, peer.run_id).state == 'running'
    with peer:
        pass


@pytest.mark.parametrize('claim_state', ['expired', 'orphaned', 'live'])
def test_idle_triage_still_recovers_abandoned_runs(admin, claim_state):
    seed(count=1)
    lease = ai_claims.acquire()
    assert lease is not None
    with Session() as s:
        s.get(Behavior, lease.subject).verdict = 'low'
        claim = s.get(ai_claims.Claim, lease.subject)
        if claim_state == 'expired':
            claim.expires = 0
        elif claim_state == 'orphaned':
            s.delete(claim)
        s.commit()

    assert ai_claims.acquire() is None
    with Session() as s:
        claim = s.get(ai_claims.Claim, lease.subject)
        run = s.get(ai_runs.AIRun, lease.run_id)
        if claim_state == 'live':
            assert claim.token == lease.token and run.state == 'running'
        else:
            assert claim is None and run.state == 'interrupted'
            assert s.scalar(select(ai_runs.AIEvent.id).where(
                ai_runs.AIEvent.run_id == run.id, ai_runs.AIEvent.stage == 'interrupted')) is not None


@pytest.mark.parametrize('hold', ['paused', 'disabled', 'deleted'])
def test_held_only_queue_skips_claim_lock_and_preserves_eligible_work(admin, monkeypatch, hold):
    seed(count=2)
    policy_key = ai_policy.PREFIX + 'host-0'
    with Session() as s:
        host = s.get(Host, 'host-0')
        if hold == 'paused':
            s.add(Setting(key=policy_key, value={'paused': True}))
        elif hold == 'disabled':
            host.enabled = False
        else:
            host.deleted_at = time.time()
        s.get(Behavior, 'subject-1').verdict = 'low'
        s.commit()

    lock_calls = []
    original_lock = ai_claims.Lock

    def observe_lock(name):
        lock_calls.append(name)
        return original_lock(name)

    monkeypatch.setattr(ai_claims, 'Lock', observe_lock)
    for _ in range(4):
        assert ai_claims.acquire() is None
    assert lock_calls == []

    with Session() as s:
        # Legacy observations may have no retained host row.
        if hold != 'paused':
            s.delete(s.get(Host, 'host-1'))
        s.get(Behavior, 'subject-1').verdict = 'pending'
        s.commit()
    peer = ai_claims.acquire()
    assert peer is not None and peer.subject == 'subject-1'
    with peer:
        with peer.mutation() as (_session, observation):
            observation.verdict = 'low'

    if hold == 'deleted':
        return
    with Session() as s:
        if hold == 'paused':
            s.delete(s.get(Setting, policy_key))
        else:
            s.get(Host, 'host-0').enabled = True
        s.commit()
    resumed = ai_claims.acquire()
    assert resumed is not None and resumed.subject == 'subject-0'
    with resumed:
        pass


@pytest.mark.parametrize('missing_claim', [False, True], ids=['expired', 'orphaned'])
@pytest.mark.parametrize('hold', ['paused', 'disabled'])
def test_held_only_queue_still_recovers_abandoned_work(admin, missing_claim, hold):
    seed(count=1)
    lease = ai_claims.acquire()
    assert lease is not None
    with Session() as s:
        if hold == 'paused':
            s.add(Setting(key=ai_policy.PREFIX + lease.host_id, value={'paused': True}))
        else:
            s.get(Host, lease.host_id).enabled = False
        claim = s.get(ai_claims.Claim, lease.subject)
        if missing_claim:
            s.delete(claim)
        else:
            claim.expires = 0
        s.commit()

    assert ai_claims.acquire() is None
    with Session() as s:
        assert s.get(ai_claims.Claim, lease.subject) is None
        assert s.get(ai_runs.AIRun, lease.run_id).state == 'interrupted'


def test_drain_blocks_new_claims_but_keeps_existing_owner_valid(admin):
    seed(count=2)
    with worker_registry.Registration() as node:
        owner=(node.id,node.boot);lease=ai_claims.acquire(owner);assert lease
        worker_registry.request_control(node.id,node.boot,0,'drain','Planned fixture maintenance','admin')
        assert ai_claims.acquire(owner) is None
        with lease:lease.renew();lease.check()


def test_registered_claim_reads_admission_settings_together(admin):
    seed(count=1)
    with worker_registry.Registration() as node:
        keys = {'config', 'openai_key', worker_registry.record_key(node.id),
                worker_registry.control_key(node.id)}
        reads = []

        def capture(_connection, _cursor, statement, parameters, *_args):
            if statement.lstrip().lower().startswith('select settings.'):
                bound = set(parameters.values() if isinstance(parameters, dict) else parameters)
                if bound & keys:
                    reads.append(bound)

        event.listen(engine, 'before_cursor_execute', capture)
        try:
            lease = ai_claims.acquire((node.id, node.boot))
        finally:
            event.remove(engine, 'before_cursor_execute', capture)
        assert lease
        with lease:
            assert lease.subject == 'subject-0'
            # The credential still reloads later, after entering the host queue gate.
            # Active model routes are read in the same admission snapshot (#1939).
            assert reads == [keys | {'ai_active_feature_models'}, {'openai_key'}]


@pytest.mark.parametrize('state', ['stale', 'replaced-boot', 'previous-drain', 'invalid-control'])
def test_registered_claim_fences_worker_and_control_snapshot(admin, state):
    seed(count=1)
    with worker_registry.Registration() as node:
        with Session() as s:
            registration = s.get(Setting, worker_registry.record_key(node.id))
            if state == 'stale':
                registration.value = {**registration.value, 'heartbeat': time.time() - 600}
            elif state == 'replaced-boot':
                registration.value = {**registration.value, 'boot_id': 'new-boot'}
            else:
                current = state == 'invalid-control'
                s.add(Setting(key=worker_registry.control_key(node.id), value={
                    'boot_id': node.boot if current else 'old-boot',
                    'revision': 0 if current else 1,
                    'action': 'drain',
                }))
            s.commit()

        owner = (node.id, node.boot)
        if state == 'invalid-control':
            with pytest.raises(ValueError, match='Worker control record is invalid'):
                ai_claims.acquire(owner)
        elif state == 'previous-drain':
            lease = ai_claims.acquire(owner)
            assert lease
            with lease:
                assert lease.subject == 'subject-0'
        else:
            assert ai_claims.acquire(owner) is None
        with Session() as s:
            assert s.get(ai_claims.Claim, 'subject-0') is None
            if state != 'previous-drain':
                assert s.get(ai_retry.TriageRetry, 'subject-0') is None


def test_live_background_renewal(admin,monkeypatch):
    seed(count=1);monkeypatch.setattr(ai_claims,'RENEW_SECONDS',.02)
    lease=ai_claims.acquire();renewed=threading.Event();original=lease.renew
    def renew():original();renewed.set()
    monkeypatch.setattr(lease,'renew',renew)
    with lease:assert renewed.wait(5)
    assert not lease.thread.is_alive()


@pytest.mark.parametrize('hosts',[1,4])
def test_claims_are_exclusive_across_fresh_processes(admin,hosts):
    seed(count=hosts)
    script="""
import json,sys
from app import ai_claims
lease=ai_claims.acquire()
print(json.dumps({'subject':lease.subject,'token':lease.token} if lease else None),flush=True)
sys.stdin.readline()
if lease:
    with lease:pass
"""
    children=[subprocess.Popen([sys.executable,'-c',script],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) for _ in range(4)]
    try:
        claims=[json.loads(child.stdout.readline()) for child in children]
        live=[value for value in claims if value]
        assert len(live)==hosts and len({value['subject'] for value in live})==hosts
        with Session() as s:assert len(list(s.scalars(select(ai_claims.Claim))))==hosts
    finally:
        for child in children:
            if child.poll() is None:child.stdin.write('\n');child.stdin.flush()
        for child in children:
            _,err=child.communicate(timeout=20);assert child.returncode==0,err


@pytest.mark.parametrize('capacity',[1,4])
@pytest.mark.parametrize('shutdown',[False,True])
def test_scheduler_bounds_slots_alternates_purposes_and_drains(admin,monkeypatch,capacity,shutdown):
    from concurrent.futures import Future
    from app import persistence,response_monitor,service_monitor,execution_scans
    monkeypatch.setattr(worker.update_scores, '_MEMO', {})
    with Session() as session:
        session.merge(Setting(key='config', value={'ai_enabled': True, 'ai_updates_enabled': True,
                                                   'ai_model': 'fixture-model'}))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-scoring-key')}))
        session.add(Host(id='score-host', name='Scoring fixture', address='192.0.2.1', fingerprint=''))
        session.add(Package(id='score-host:fixture', host_id='score-host', name='fixture',
                            installed='1', candidate='2'))
        session.commit()
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY',str(capacity))
    monkeypatch.delenv('MRPATCHY_AI_RESERVE_SCORING_SLOT', raising=False)
    for module in (worker.scheduling,worker.incidents,persistence,response_monitor,service_monitor,execution_scans):
        monkeypatch.setattr(module,'tick' if module is worker.scheduling else 'schedule_tick',lambda *a:None)
    monkeypatch.setattr(worker.incidents,'auto_plan_tick',lambda *a:None)
    monkeypatch.setattr(worker.operations,'collect_alerts',lambda **_:None)
    pending=[];submitted=[];tick=[0];now=time.time()
    class Pool:
        def __init__(self,**kwargs):pass
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def submit(self,fn,*args):
            future=Future()
            if fn in (worker.investigate_one,worker.update_scores.run_one):
                future.set_running_or_notify_cancel();pending.append(future);submitted.append((tick[0],fn,args))
            else:future.set_result(None)
            return future
    monkeypatch.setattr(worker.concurrent.futures,'ThreadPoolExecutor',Pool)
    monkeypatch.setattr(worker.time,'time',lambda:now+tick[0]*6)
    with worker_registry.Registration() as node:
        def wait(_):
            tick[0]+=1
            if tick[0]==2:
                assert len(pending)==capacity
                for f in pending:f.set_result(None)
                pending.clear()
            if tick[0]==3:
                assert len(pending)==capacity
                if not shutdown:worker_registry.request_control(node.id,node.boot,0,'drain','Planned scheduler maintenance','admin')
            if tick[0]==4:
                assert node.draining
                other=worker.Lock('scheduler');assert other.acquire(False);other.release()
                for f in pending:f.set_result(None)
                pending.clear()
            return tick[0]>=5 or (shutdown and tick[0]>=3)
        monkeypatch.setattr(worker.stop,'wait',wait)
        worker._loop(node)
        assert node.last_state=='drained'
        assert len(submitted)==2*capacity and all(tick<3 for tick,_,_ in submitted)
        assert submitted[0][1] is worker.update_scores.run_one
        assert any(fn is worker.investigate_one for _,fn,_ in submitted)
        assert all(args==((node.id,node.boot),) for _,fn,args in submitted if fn is worker.investigate_one)


@pytest.mark.parametrize('role_change', [False, True])
def test_scheduler_reserves_capacity_for_newly_eligible_scoring(admin, monkeypatch, role_change):
    from concurrent.futures import Future

    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '3')
    monkeypatch.setenv('MRPATCHY_AI_RESERVE_SCORING_SLOT', '1')
    monkeypatch.setattr(worker, 'periodic_ticks', lambda *_: None)
    monkeypatch.setattr(worker.operations, 'collect_alerts', lambda **_: None)
    monkeypatch.setattr(worker, 'reconcile_interrupted_advisory_jobs', lambda: None)
    monkeypatch.setattr(worker.update_scores, '_MEMO', {})
    submissions = []
    tick = 0
    now = time.time()

    class Pool:
        def __init__(self, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def submit(self, fn, *args):
            future = Future()
            if fn in (worker.investigate_one, worker.update_scores.run_one):
                future.set_running_or_notify_cancel()
                submissions.append((fn, future))
            else:
                future.set_result(None)
            return future

    class SchedulerLock:
        scheduler_token=None
        def __init__(self, name):
            assert name == 'scheduler'

        def acquire(self, blocking):
            assert not blocking
            return self.owned()

        def owned(self):
            return not role_change or tick == 2

        def release(self):
            pass

    def wait(_):
        nonlocal tick
        tick += 1
        if tick == 2:
            if role_change:
                assert [fn for fn, _ in submissions] == [worker.investigate_one] * 3
                submissions[-1][1].set_result(None)
            with Session() as session:
                session.merge(Setting(key='config', value={'ai_enabled': True,
                    'ai_updates_enabled': True, 'ai_model': 'fixture-model'}))
                session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-scoring-key')}))
                session.add(Host(id='score-host', name='Score fixture', address='192.0.2.1',
                                 fingerprint=''))
                session.add(Package(id='score-host:fixture', host_id='score-host',
                                    name='fixture', installed='1', candidate='2'))
                session.commit()
        if tick == 3:
            assert [fn for fn, future in submissions if not future.done()] == [
                worker.investigate_one, worker.investigate_one, worker.update_scores.run_one]
            if role_change:
                submissions[0][1].set_result(None)
        if tick == 4:
            active = [fn for fn, future in submissions if not future.done()]
            assert len(active) == 3 and active.count(worker.update_scores.run_one) == 1
            for _, future in submissions:
                if not future.done():
                    future.set_result(None)
        return tick >= 4

    monkeypatch.setattr(worker, 'Lock', SchedulerLock)
    monkeypatch.setattr(worker.concurrent.futures, 'ThreadPoolExecutor', Pool)
    monkeypatch.setattr(worker.time, 'time', lambda: now + tick * 6)
    monkeypatch.setattr(worker.stop, 'wait', wait)
    with worker_registry.Registration() as node:
        worker._loop(node)
        assert node.last_state == 'drained'
    assert len(submissions) == (5 if role_change else 3)


@pytest.mark.parametrize('value',[1,8])
def test_supported_serial_and_parallel_capacity_is_reported(admin,monkeypatch,value):
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY',str(value))
    with worker_registry.Registration() as node:
        assert node.capacity['ai']==value
        node.last-=16;node.heartbeat(False,[],0,value)
        item=worker_registry.page()['items'][0]
        assert item['ai_capacity']==value and item['active_ai_tasks']==value
        assert admin.get('/api/investigation-status').json()['reported_capacity']==value


def test_database_json_normalization_is_bound_before_followup(admin,monkeypatch):
    if engine.dialect.name!='sqlite':pytest.skip('Deterministic DB-roundtrip simulation; native MySQL runs the complete pipeline separately')
    seed(count=1);sent=[];normalized=[]
    # Change only the bytes stored by the DB, leaving the ORM's in-memory value
    # untouched, as native JSON numeric representation can do on MySQL. One ULP
    # is enough to expose hashing an unrefreshed ORM value after a flush.
    def storage(connection,cursor,statement,parameters,context,many):
        if not statement.startswith('UPDATE behaviors SET') or 'evidence=' not in statement:return statement,parameters
        values=list(parameters)
        for n,value in enumerate(values):
            if not isinstance(value,str):continue
            try:data=json.loads(value)
            except ValueError:continue
            if not isinstance(data,dict) or not isinstance(data.get('investigation'),dict):continue
            data['investigation']['collected']=math.nextafter(data['investigation']['collected'],math.inf)
            normalized.append(data['investigation']['collected']);values[n]=json.dumps(data)
        return statement,tuple(values)
    def post(*a,**k):
        sent.append(json.loads(k['json']['input']));return result(['executable'] if len(sent)==1 else [])
    event.listen(engine,'before_cursor_execute',storage,retval=True)
    monkeypatch.setattr(ai.transport,'post',post)
    monkeypatch.setattr(worker.ssh,'call',lambda *a,**k:{'identity_verified':False,'reason':'exited'})
    try:worker.investigate_one()
    finally:event.remove(engine,'before_cursor_execute',storage)
    with Session() as s:
        runs=list(s.scalars(select(ai_runs.AIRun)))
        assert len(sent)==2,[(r.state,r.message) for r in runs]
        assert len(normalized)==1 and sent[1]['investigation']['collected']==normalized[0]
        saved=s.scalar(select(ai_assessments.Assessment));assert saved and saved.inputs[1]['evidence']==sent[1]
        assert s.get(Behavior,'subject-0').verdict=='low'


@pytest.mark.parametrize('held_by', ('attempts', 'runs', None))
def test_triage_no_longer_reads_separate_allowance_windows(admin, monkeypatch, held_by):
    from types import SimpleNamespace

    now=1_750_000_000
    seed(count=1,limit=2)
    monkeypatch.setattr(ai_claims, 'time', SimpleNamespace(time=lambda: now))
    with Session() as s:
        for index, age in enumerate((45, 3599 if held_by=='attempts' else 3600)):
            s.add(Behavior(id=f'old-attempt-{index}',host_id='host-0',verdict='low',
                           attempted=now-age,evidence={}))
        for index, age in enumerate((45, 3599 if held_by=='runs' else 3600)):
            s.add(ai_runs.AIRun(id=f'old-run-{index}',purpose='triage',state='complete',
                               started=now-age))
        s.add(ai_runs.AIRun(id='unrelated-run',purpose='update_scoring',state='complete',started=now-30))
        s.commit()

    queries=[]
    def capture(_connection,_cursor,statement,*_args):
        sql=' '.join(statement.lower().split())
        if 'behaviors.attempted >' in sql or 'ai_runs.started >' in sql:
            queries.append(sql)

    event.listen(engine,'before_cursor_execute',capture)
    try:
        lease=ai_claims.acquire()
    finally:
        event.remove(engine,'before_cursor_execute',capture)

    assert lease and lease.subject=='subject-0'
    with lease:pass
    assert queries==[]


def test_rate_throttled_triage_is_not_claimed_and_deferrals_are_spread(admin,monkeypatch):
    seed(count=4)
    with Session() as s:
        cfg=s.get(Setting,'config');cfg.value={**cfg.value,'ai_control_mode':'rate','ai_rate_per_hour':1};s.commit()
    sent=[]
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:sent.append(1) or result())
    for _ in range(4):worker.investigate_one()
    assert len(sent)==1
    with Session() as s:
        states=sorted(r.state for r in s.scalars(select(ai_runs.AIRun)))
        # The gate closed after the first admission: no runs/attempts for the rest.
        assert states==['complete']
        assert not list(s.scalars(select(ai_retry.TriageRetry)))
    # Force a refused item through the failure path: it must be deferred, not errored,
    # and later waiters must not share an identical wake time.
    from app.ai import AIError
    now=time.time();wakes=[]
    with Session() as s:
        rows=list(s.scalars(select(Behavior).order_by(Behavior.id)))[1:]
        for row in rows:
            ai_retry.begin(s,row,'sig',now)
            wakes.append(ai_retry.failed(s,row,AIError('wait',policy_wait=True,retry_after=600),now).next_at)
        s.commit()
    assert len(set(wakes))==3 and wakes==sorted(wakes)


@pytest.mark.parametrize('cap,spent',[(0.01,0),(0.1,0.095)])
def test_insufficient_safe_budget_does_not_create_triage_attempts(admin,monkeypatch,cap,spent):
    from app import ai_budget
    seed(count=2)
    with Session() as s:
        cfg=s.get(Setting,'config');cfg.value={**cfg.value,'ai_model':'gpt-6-astra',
            'ai_control_mode':'daily_cap','ai_daily_cap_usd':cap}
        if spent:
            s.add(ai_budget.BudgetEntry(id='prior-spend',reset_at=time.time()+3600,timezone='UTC',
                model='gpt-6-astra',status='settled',reservation_usd=spent,actual_usd=spent,
                pricing_version='fixture',pricing_source='fixture'))
        s.commit()
    monkeypatch.setattr(ai.transport,'post',lambda *a,**k:pytest.fail('Insufficient reservation must not send'))
    for _ in range(2):worker.investigate_one()
    with Session() as s:
        assert not list(s.scalars(select(ai_runs.AIRun)))
        retries=list(s.scalars(select(ai_retry.TriageRetry)))
        if spent:assert not retries  # ordinary exhaustion defers the queue until the reset
        else:
            # Each quote alone exceeds the whole cap (#1003): blocked with an explained
            # reason so it cannot stall the queue, with no attempt counted.
            assert retries and all(r.state=='blocked' and r.attempts==0 and 'daily spend cap' in r.reason for r in retries)
        assert all(row.attempted==0 for row in s.scalars(select(Behavior)))


def test_staggered_waiters_reserve_after_existing_tail_with_different_clocks(admin):
    seed(count=4);now=time.time()
    with Session() as s:
        cfg=s.get(Setting,'config');cfg.value={**cfg.value,'ai_control_mode':'rate','ai_rate_per_hour':1}
        s.add(ai_retry.TriageRetry(subject='occupied-tail',configuration='sig',state='deferred',
            attempts=0,next_at=now+7200,provider_until=0,reason=ai_retry.RATE_WAIT_REASON))
        s.commit()
        wakes=[]
        for index,row in enumerate(s.scalars(select(Behavior).order_by(Behavior.id))):
            at=now+index*.01
            ai_retry.begin(s,row,'sig',at)
            wakes.append(ai_retry.failed(s,row,ai.AIError('wait',policy_wait=True,retry_after=600),at).next_at)
            s.flush()
        assert wakes[0]>=now+10800
        assert all(b-a>=3600 for a,b in zip(wakes,wakes[1:]))


@pytest.mark.parametrize('start_delay',[0,121])
def test_provider_policy_waits_keep_exact_floor_without_rate_staggering(admin,start_delay):
    seed(count=3);now=time.time();floor=now+120
    with Session() as s:
        cfg=s.get(Setting,'config');cfg.value={**cfg.value,'ai_control_mode':'rate','ai_rate_per_hour':1}
        s.add(ai_retry.TriageRetry(subject='rate-tail',configuration='sig',state='deferred',
            attempts=0,next_at=now+7200,provider_until=0,reason=ai_retry.RATE_WAIT_REASON))
        s.commit()
        for index,row in enumerate(s.scalars(select(Behavior).order_by(Behavior.id))):
            at=now+start_delay+index*.01
            ai_retry.begin(s,row,'sig',at)
            error=ai.AIError('provider wait',policy_wait=True,retry_after=floor-at+.25)
            error.provider_wait_until=floor
            retry=ai_retry.failed(s,row,error,at)
            assert retry.next_at==max(at,floor) and retry.provider_until==floor
            s.flush()
