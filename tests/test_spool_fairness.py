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
