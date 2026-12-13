"""Event-only polling between full inspections. Never contact a host."""
import time
import uuid
from types import SimpleNamespace

import pytest

from app import worker
from app.db import Host, Session


class Pool:
    def __init__(self):
        self.requests = []

    def submit(self, callback, *args):
        assert callback is worker.poll_host
        self.requests.append(args)
        return object()


@pytest.mark.parametrize('raw', ['0','31','-1','nan','3.5','', ' 5'])
def test_invalid_interval(monkeypatch, raw):
    monkeypatch.setenv('MRPATCHY_EVENT_POLL_SECONDS',raw)
    with pytest.raises(ValueError):
        worker.event_poll_interval()


def test_backlog_has_priority_over_time_but_waits_for_busy_host(monkeypatch):
    monkeypatch.delenv('MRPATCHY_EVENT_POLL_SECONDS', raising=False)
    schedule = worker.EventPollSchedule(worker.event_poll_interval())
    active, pool = {}, Pool()
    schedule.completed('idle','caught_up',0)
    schedule.completed('burst','backlog',0)
    schedule.completed('failed',None,0)
    schedule.tick(.9,active,pool,8,set())
    schedule.tick(1,active,pool,8,{'burst'})
    assert not pool.requests
    schedule.tick(2,active,pool,8,set())
    assert pool.requests == [('burst',True)]
    schedule.full(['burst','idle'],active,pool)
    assert pool.requests[-1] == ('idle',)
    schedule.tick(3,active,pool,8,set())
    assert len(pool.requests) == 2
    del active['burst']
    schedule.completed('burst','backlog',3)
    schedule.tick(4,active,pool,8,set())
    assert pool.requests[-1] == ('burst',)
    assert not schedule.due and not schedule.waiting


def test_sustained_pressure_does_not_starve_scheduled_hosts(monkeypatch):
    monkeypatch.setenv('MRPATCHY_EVENT_POLL_SECONDS','5')
    schedule = worker.EventPollSchedule(worker.event_poll_interval())
    active, pool = {}, Pool()
    for i in range(5000):
        schedule.completed(str(i),'caught_up',0)
    schedule.tick(4,active,pool,32,set())
    assert not active
    for tick in range(5,318):
        schedule.tick(tick,active,pool,32,set())
        assert len(active) <= 16
        for host_id in active:
            schedule.completed(host_id,'backlog',tick)
        active.clear()
    assert len(set(pool.requests[:5000])) == 5000


def test_durable_order_before_ack_and_bounded_burst(monkeypatch):
    trace = []
    session = SimpleNamespace(commit=lambda:trace.append('commit'))
    host = SimpleNamespace(id='burst')
    def events():
        return {'events':[{'id':str(uuid.uuid4())}], 'spool':{'pending':100}}
    def call(host,request,**kw):
        trace.append(request['action'])
        return events()
    monkeypatch.setattr(worker,'ingest_events',lambda s,h,r:[r['events'][0]['id']])
    monkeypatch.setattr(worker.ssh,'call',call)
    assert worker.drain_events(session,host,events(),max_batches=2)=='backlog'
    assert trace == ['commit','ack','events','commit','ack']


@pytest.mark.parametrize('failure',[True, False])
def test_events_only_preserves_snapshot_and_replays_after_ack_loss(admin,monkeypatch,failure):
    from app.worker import Observation
    with Session() as s:
        s.add(Host(id='extra',name='Extra',address='192.0.2.11',fingerprint='x',state='online',
                   telemetry={'collected':100}))
        s.commit()
    event = {'id':str(uuid.uuid4()),'observed':time.time()-1,'processes':[]}
    actions = []
    def call(host,request,**kwargs):
        actions.append(request['action'])
        if request['action']=='events':
            return {'events':[event],'spool':{'pending':1}}
        assert request == {'action':'ack','ids':[event['id']]}
        with Session() as s:
            assert s.query(Observation).filter_by(host_id='extra').count()==1
        if failure and len(actions)==2:
            raise OSError('lost ack')
    monkeypatch.setattr(worker.ssh,'call',call)
    if failure:
        assert worker.poll_host('extra',True) is None
    assert worker.poll_host('extra',True)=='caught_up'
    assert actions == ['events','ack'] * (2 if failure else 1)
    with Session() as s:
        host = s.get(Host,'extra')
        assert host.telemetry['collected']==100 and host.state=='online'
        assert s.query(Observation).filter_by(host_id='extra').count()==1


def test_fairness_survives_repeated_full_poll_cycles():
    schedule = worker.EventPollSchedule(30)
    active, pool = {}, Pool()
    hosts = [str(i) for i in range(100)]
    for cycle in range(25):
        now = cycle * 30
        schedule.full(hosts,active,pool)
        active.clear()
        for host_id in hosts:
            schedule.completed(host_id,'backlog',now)
        schedule.tick(now+1,active,pool,8,set())
        for host_id in active:
            schedule.completed(host_id,'backlog',now+2)
        active.clear()
    assert {args[0] for args in pool.requests if len(args)==2} == set(hosts)


@pytest.mark.parametrize('state',['disabled','quarantined','untrusted'])
def test_auxiliary_polls_obey_host_guards(admin,monkeypatch,state):
    from app.db import Setting
    with Session() as s:
        s.add(Host(id='guard',name='Guard',address='192.0.2.12',fingerprint='x',state='online',
                   enabled=state!='disabled',baseline={'version':1} if state=='untrusted' else {}))
        if state=='untrusted':
            s.add(Setting(key='agent-status:guard',value={'state':'modified','checked':time.time()}))
        s.commit()
    monkeypatch.setattr(worker.operations,'host_quarantined',lambda *a:state=='quarantined')
    monkeypatch.setattr(worker.ssh,'call',lambda *a, **kw:pytest.fail('no contact permitted'))
    assert worker.poll_host('guard',True) is None


@pytest.mark.parametrize('workload,delay,total,expected', [
    ('steady',1,300,[(29,0),(6,40)]),
    ('burst',1,3200,[(42,30),(24,70)]),
    ('slow',4,300,[(32,0),(12,36)]),
])
def test_model_ack_latency_and_pull_count(workload,delay,total,expected):
    """Virtual seconds, one host, eight small batches per response. No network timings."""
    class Receiver:
        def submit(self,callback,host,events_only=False):
            rounds = 8 if events_only else 32
            return now+delay,min(len(queue),rounds*8)

    results = []
    for interval in (30,5):
        schedule = worker.EventPollSchedule(interval)
        active,queue,latency = {},[],[]
        pulls = 0
        for now in range(500):
            if now < 300:
                if workload != 'burst':
                    queue.append(now)
                elif now%60 == 1:
                    queue.extend([now]*640)
            if 'h' in active and active['h'][0] == now:
                _,received = active.pop('h')
                latency.extend(now-start for start in queue[:received])
                del queue[:received]
                backlog = queue and queue[0] <= now-delay
                schedule.completed('h','backlog' if backlog else 'caught_up',now)
            if now >= 300 and not queue:
                break
            if now%30 == 0:
                schedule.full(['h'],active,Receiver())
            else:
                before = bool(active)
                schedule.tick(now,active,Receiver(),8,set())
                if not before and active:
                    pulls += 1
        assert len(latency) == total
        results.append((sorted(latency)[int(total*.95)],pulls))
    assert results == expected
