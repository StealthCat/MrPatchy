import time

import pytest

from app.agent_spool_health import health
from app.db import Host
from target import agent


def setup_queue(tmp_path, monkeypatch, slots):
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    width=len(agent.spool_payloads([{'capture':'ebpf'}],agent.DEFAULT_SPOOL_BATCH_BYTES)[0][0])
    monkeypatch.setattr(agent,'SPOOL_CAPACITY_BYTES',slots*width)
    return width


@pytest.mark.parametrize('first,burst,kind', [('ebpf','poll','snapshot'), ('poll','ebpf','exec')])
def test_burst_keeps_other_source_and_restarts(tmp_path,monkeypatch,first,burst,kind):
    width=setup_queue(tmp_path,monkeypatch,3)
    agent.spool([{'capture':first}],1)
    for i in range(2,32):
        agent.spool([{'capture':burst}],i)
    agent.SPOOL_READY.discard(str(tmp_path/'events.db'))
    report=agent.pending_events()
    stats=report['spool']
    assert [r['observed'] for r in report['events']]==[1,30,31]
    assert stats['pending_observations']==3 and stats['queued_bytes']==3*width
    assert stats['evictions'][kind]==stats['dropped']==stats['dropped_observations']==28
    host=Host(id='test',telemetry={'collected':time.time(),'spool':stats})
    assert health(host)['evictions']==stats['evictions']
    for malformed in [None,False,-1,29,'28']:
        stats['evictions'][kind]=malformed
        assert 'evictions' not in health(host)
    agent.acknowledge([r['id'] for r in report['events']])
    assert agent.pending_events()['spool']['pending']==0


@pytest.mark.parametrize('stream,slots,expected',[
    ('eeee',3,[2,3,4]),('ssss',3,[2,3,4]),('eses',3,[1,3,4]),
    ('se',1,[2]),('es',1,[1]),('see',2,[1,3]),('ess',2,[1,3]),
])
def test_pressure_order(tmp_path,monkeypatch,stream,slots,expected):
    setup_queue(tmp_path,monkeypatch,slots)
    for i,c in enumerate(stream,1):
        agent.spool([{'capture':'ebpf' if c=='e' else 'poll'}],i)
    assert [r['observed'] for r in agent.pending_events()['events']]==expected


def test_reserve_victim_rollback(tmp_path,monkeypatch):
    setup_queue(tmp_path,monkeypatch,4)
    for i,c in enumerate(['poll','ebpf','ebpf','ebpf'],1):
        agent.spool([{'capture':c}],i)
    with pytest.raises(RuntimeError):
        with agent.spool_db() as db:
            db.execute('BEGIN IMMEDIATE')
            agent.spool_evict(db,'reserve')
            assert db.execute('SELECT observed FROM events ORDER BY rowid').fetchall()==[(1,),(3,),(4,)]
            assert db.execute("SELECT value FROM counters WHERE name='dropped_reserve_batches'").fetchone()==(1,)
            raise RuntimeError
    stats=agent.pending_events()['spool']
    assert stats['pending']==4 and stats['dropped']==sum(stats['evictions'].values())==0


@pytest.mark.parametrize('kind,source', [('ebpf','exec'), ('poll','snapshot')])
def test_failed_reserve_admission_preserves_backlog_and_counts_only_new_loss(tmp_path,monkeypatch,kind,source):
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    agent.spool([{'capture':'ebpf','pid':1}],1)
    initial=agent.pending_events()
    settings=dict(agent.spool_settings(),reserve_bytes=1_000_000,batch_limit_bytes=65536)
    monkeypatch.setattr(agent,'spool_settings',lambda:settings)
    monkeypatch.setattr(agent,'spool_free_bytes',lambda:0)
    agent.spool([{'capture':kind,'pid':i,'label':'x'*42000} for i in (2,3)],2)
    agent.SPOOL_READY.discard(str(tmp_path/'events.db'))
    blocked=agent.pending_events()
    assert blocked['events']==initial['events']
    stats=blocked['spool']
    assert stats['pending_observations']==stats['pending']==1
    assert stats['queued_bytes']==initial['spool']['queued_bytes']
    assert stats['evictions'][source]==stats['dropped']==2
    assert stats['drop_reasons']['capacity']=={'batches':2,'observations':2}
    assert stats['reserve']['evicted_batches']==2
    assert stats['enqueued_observations']==3
    monkeypatch.setattr(agent,'spool_free_bytes',lambda:10_000_000)
    agent.spool([{'capture':'poll','pid':4}],3)
    agent.acknowledge([initial['events'][0]['id']])
    final=agent.pending_events()
    assert [row['observed'] for row in final['events']]==[3]
    assert final['spool']['dropped']==2
    assert final['spool']['pending_observations']==1


def test_reserve_trial_work_is_bounded_and_atomic(tmp_path,monkeypatch):
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    for i in range(70):
        agent.spool([{'capture':'poll','pid':i}],i+1)
    initial=agent.pending_events()['spool']
    settings=dict(agent.spool_settings(),reserve_bytes=1_000_000)
    monkeypatch.setattr(agent,'spool_settings',lambda:settings)
    monkeypatch.setattr(agent,'spool_free_bytes',lambda:0)
    monkeypatch.setattr(agent,'spool_reusable_bytes',lambda db:0)
    victims=[]
    original=agent.spool_evict
    def observe(db,cause):
        victims.append(cause)
        return original(db,cause)
    monkeypatch.setattr(agent,'spool_evict',observe)
    agent.spool([{'capture':'ebpf'}],80)
    stats=agent.pending_events()['spool']
    assert victims==['reserve']*64
    assert stats['pending']==initial['pending']==70
    assert stats['queued_bytes']==initial['queued_bytes']
    assert stats['evictions']=={'snapshot':0,'exec':1,'invalid':0}
