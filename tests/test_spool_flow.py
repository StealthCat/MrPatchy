"""Spool flow and controller receipt continuity, using only local storage."""
import time
import uuid
from types import SimpleNamespace

from app import agent_spool_health as health, worker, agent_maintenance
from app.db import Host, Session
from target import agent


def report(previous, stamp, epoch='a', losses=4, offset=0):
    spool = dict(reported_at=stamp+offset, oldest_observed=stamp-3, counter_epoch=epoch*32,
                 dropped=losses, dropped_observations=losses*2, pending=1,
                 pending_observations=2, enqueued_observations=stamp*3,
                 acknowledged_observations=stamp, capacity_bytes=100, queued_bytes=20)
    return dict(collected=stamp, spool=spool,
                spool_monitor=health.monitor_receipt(previous, spool, stamp))


def test_queue_growth_eviction_and_replayed_ack(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    monkeypatch.setattr(agent, 'SPOOL_READY', set())
    monkeypatch.setattr(agent, 'SPOOL_CAPACITY_BYTES', 1500)
    for i in range(12):
        agent.spool([{'path': 'x'*210}]*2, time.time())
    result = agent.pending_events()
    info = result['spool']
    assert info['enqueued_observations'] == 24
    assert info['pending_observations'] == 24-info['dropped_observations'] > 0
    assert info['dropped_observations'] > 0
    ids = [result['events'][0]['id']]
    agent.acknowledge(ids)
    agent.acknowledge(ids)
    after = agent.pending_events()['spool']
    assert after['pending_observations'] == info['pending_observations']-2
    assert after['acknowledged_observations'] == 2


def test_receipt_rates_expiry_clock_and_history():
    first = report({}, 1000)
    second = report(first, 1020)
    host = SimpleNamespace(id='a', name='host', telemetry=second)
    flow = health.health(host, 1020)['flow']
    assert flow['ingest_per_second'] == 3 and flow['flush_per_second'] == 1
    assert health.health(host, 2020)['flow']['flush_per_second'] is None
    host.telemetry = report(second, 1040, offset=121)
    skew = health.health(host, 1040)
    assert skew['status'] == 'stale' and skew['flow']['clock_skew']
    assert skew['flow']['ingest_per_second'] is None
    replacement = report(second, 1050, 'b', 1)
    assert replacement['spool_monitor']['flush_per_second'] is None
    restored = report(replacement, 1060)['spool_monitor']
    assert restored['observed_lost_observations'] == 10
    assert restored['replacements'] == 2
    assert report(second, 1070, losses=1)['spool_monitor']['continuity'] == 'regressed'
    assert report(second, 1080, epoch='')['spool_monitor']['continuity'] == 'unknown'


def test_fleet_bounds_and_private_fields():
    data = report({}, 1000)
    data['spool']['queued_bytes'] = 99
    data['spool_monitor']['secret'] = 'private text'
    data['spool'].update(acknowledged_batches=1, last_acknowledged_at=990,
                         last_acknowledged_oldest_delay_ms=450)
    import weakref
    class HostName(str):
        pass
    def hosts():
        live = weakref.WeakSet()
        for i in range(5000):
            name = HostName(str(i))
            live.add(name)
            assert len(live) <= health.FLEET_LIMIT+2
            yield SimpleNamespace(id=str(i), name=name, telemetry=data)
    result = health.fleet(hosts(), 1001)
    assert result['flow']['pending_observations'] == 10000
    assert result['flow']['max_delay_ms'] == 450
    assert len(result['servers']) == 10 and result['more'] == 4990
    assert 'private text' not in str(result)


def test_committed_replay_failed_ack_and_loss_recovery(admin, monkeypatch):
    with Session() as session:
        session.add(Host(id='retry', name='retry', address='192.0.2.4', state='online', fingerprint='test'))
        session.commit()
    event = dict(id=str(uuid.uuid4()), observed=time.time(), processes=[])
    calls = []
    def transport(host, request, **kwargs):
        if request['action']=='snapshot':
            data = report({}, int(time.time()), epoch='b' if len(calls)==2 else 'a',
                          losses=0 if len(calls)==2 else 4)
            data.update(errors=[], processes=[], hashed_at=data['collected'], spool_monitor={'retry_batches':1000})
            return dict(telemetry=data, spool=data.pop('spool'), events=[event] if len(calls)<2 else [])
        calls.append(request['action'])
        if len(calls)==1:
            raise TimeoutError('local fixture')
        return {}
    monkeypatch.setattr(worker.ssh, 'call', transport)
    monkeypatch.setattr(agent_maintenance, 'inspect', lambda *args: None)
    for _ in range(3):
        worker._poll_active_host('retry')
    calls.append('restore')
    worker._poll_active_host('retry')
    with Session() as session:
        host = session.get(Host, 'retry')
        assert host.state!='offline' and not any(i['path']=='event spool' for i in host.integrity), host.error
        flow = health.health(host)['flow']
        assert flow['retry_batches']==1 and flow['failed_drains']==1
        assert flow['observed_lost_observations']==8
        assert health._active_state(session, host.id)==''
        assert session.query(worker.Observation).filter_by(host_id='retry').count()==1


def test_stale_outbox_survives_restart_and_only_fresh_evidence_clears(admin):
    with Session() as session:
        host=Host(id='stale', name='stale', address='192.0.2.5', fingerprint='test',
                  telemetry=report({}, 1000))
        session.add(host)
        session.flush()
        assert health.publish_notification(session, host, False, now=2000)=='publish'
        session.commit()
    with Session() as session:
        host=session.get(Host, 'stale')
        assert health.publish_notification(session, host, False, now=2001)=='hold'
        host.telemetry=report(host.telemetry, 2002, losses=1)
        assert health.publish_notification(session, host, False, now=2002)=='hold'
        host.telemetry=report(host.telemetry, 2003)
        assert health.publish_notification(session, host, False, now=2003)=='resolve'
        session.commit()
