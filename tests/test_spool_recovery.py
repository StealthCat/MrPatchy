"""Malformed agent batches are never acknowledged or silently rewritten."""
import json
import time

import pytest

from app import agent_spool_health
from app.db import Host, Session
from target import agent
from tests.test_spool_health_notifications import items, revisions, seed, spool


@pytest.mark.parametrize('broken', [
    b'{"processes":[', b'\xff', b'null', b'{"processes":null}',
    b'{"processes":[1]}', b'{"processes":[],"id":"replacement"}',
    b'{"processes":[{"bad":NaN}]}', b'{"processes":[{"bad":1e999}]}',
    b'{"processes":[],"processes":[]}', b'['*1100+b']'*1100,
])
def test_damage_between_valid_records_survives_restart_and_ack(tmp_path, monkeypatch, broken):
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    for i in range(3):
        agent.spool([{'pid':i}],i+1)
    before=agent.pending_events()
    ids=[row['id'] for row in before['events']]
    with agent.spool_db() as db:
        db.execute('UPDATE events SET payload=CAST(? AS TEXT) WHERE id=?',(broken,ids[1]))
        db.execute("DELETE FROM counters WHERE name='queued_bytes'")
    agent.SPOOL_READY.discard(str(tmp_path/'events.db'))
    report=agent.pending_events()
    assert [row['id'] for row in report['events']]==ids[::2]
    assert report['spool']['invalid_batches']==1
    assert report['spool']['response_bytes']==len(json.dumps(report).encode())
    with pytest.raises(ValueError,match='Invalid stored'):
        agent.acknowledge(ids)
    assert agent.pending_events()['spool']['pending']==3
    agent.acknowledge(ids[::2])
    remaining=agent.pending_events()
    assert remaining['events']==[]
    info=remaining['spool']
    assert info['pending']==info['invalid_batches']==1
    assert info['queued_bytes']==len(broken)
    assert info['counter_epoch']==before['spool']['counter_epoch']
    assert info['acknowledged_batches']==2 and info['dropped']==0
    with agent.spool_db() as db:
        assert db.execute('SELECT CAST(payload AS BLOB) FROM events').fetchone()[0]==broken


def test_scan_limit_retains_all_rows(tmp_path,monkeypatch):
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    for i in range(65):
        agent.spool([],i+1)
    with agent.spool_db() as db:
        db.execute("UPDATE events SET payload='!' WHERE rowid<=64")
    report=agent.pending_events()
    assert report['events']==[]
    assert report['spool']['invalid_batches']==64
    assert report['spool']['pending']==65


def test_invalid_record_notification_keeps_one_episode(admin):
    seed()
    with Session() as s:
        host=s.get(Host,'sp')
        for invalid in [1,1,True,None]:
            host.telemetry={'collected':time.time(),'spool':dict(spool(),invalid_batches=invalid)}
            agent_spool_health.publish_notification(s,host,False)
            s.commit()
        assert revisions()==1
        host.telemetry={'collected':time.time(),'spool':dict(spool(),pending=9,invalid_batches=0)}
        agent_spool_health.publish_notification(s,host,False)
        s.commit()
        assert revisions()==1
        host.telemetry={'collected':time.time(),'spool':dict(spool(),invalid_batches=0)}
        agent_spool_health.publish_notification(s,host,False)
        s.commit()
    assert revisions()==2
    assert items(admin)[0]['lifecycle']=='resolved'


def test_existing_capacity_policy_counts_a_damaged_eviction(tmp_path,monkeypatch):
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    monkeypatch.setattr(agent,'SPOOL_CAPACITY_BYTES',35)
    agent.spool([{'pid':1}],1)
    with agent.spool_db() as db:
        db.execute('UPDATE events SET payload=CAST(? AS TEXT)',(b'\xff'*25,))
        db.execute("DELETE FROM counters WHERE name='queued_bytes'")
    agent.SPOOL_READY.discard(str(tmp_path/'events.db'))
    agent.spool([{'pid':2}],2)
    report=agent.pending_events()
    assert report['spool']['dropped']==1
    assert report['spool']['invalid_batches']==0
    assert report['spool']['pending_observations'] is None
    assert report['events'][0]['processes']==[{'pid':2}]
