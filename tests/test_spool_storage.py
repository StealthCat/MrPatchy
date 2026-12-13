"""Allocated files and reserve status are independent of payload pressure."""
from pathlib import Path
import stat
from types import SimpleNamespace

import pytest

from app import agent_spool_health as health
from target import agent


def test_open_database_sample(tmp_path, monkeypatch):
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    original=Path.lstat
    def sample(path):
        if not path.name.startswith('events.db'):return original(path)
        assert path.parent==tmp_path
        if path.name=='events.db-journal':raise FileNotFoundError
        blocks={'events.db':8,'events.db-wal':16,'events.db-shm':24}[path.name]
        return SimpleNamespace(st_mode=stat.S_IFREG,st_size=99,st_blocks=blocks)
    monkeypatch.setattr(Path,'lstat',sample)
    spool=agent.pending_events()['spool']
    assert spool['queued_bytes']==0
    assert spool['storage']==dict(database_bytes=4096,wal_bytes=8192,shared_memory_bytes=12288,
                                  journal_bytes=0,reusable_bytes=0)


@pytest.mark.parametrize('failure',[PermissionError,FileNotFoundError,stat.S_IFLNK,stat.S_IFDIR,stat.S_IFREG])
def test_incomplete_measurements_are_unknown(monkeypatch,failure):
    def sample(path):
        if isinstance(failure,type):raise failure
        return SimpleNamespace(st_mode=failure)
    monkeypatch.setattr(Path,'lstat',sample)
    assert agent.spool_storage(None) is None


def test_reserve_coverage():
    def host(name,free,collected=10000,blocks=512,enabled=True):
        spool=dict(queued_bytes=0,capacity_bytes=100,pending=0,
                   reserve=dict(reserve_bytes=100,free_bytes=free),
                   storage=dict(database_bytes=blocks,wal_bytes=512,shared_memory_bytes=0,journal_bytes=0))
        return SimpleNamespace(id=name,name=name,enabled=enabled,telemetry=dict(collected=collected,spool=spool))
    hosts=[host('full',100),host('ok',101),host('old',0,1),host('off',0,enabled=False),
           host('unknown',None,blocks=True)]
    result=health.fleet(hosts,10001)
    assert result['storage']==dict(reporting=2,allocated_bytes=2048,reserve_measured=2,reserve_exhausted=1)
    assert [row['name'] for row in result['servers'] if row.get('reserve_exhausted')]==['full']
    assert health.health(hosts[0],10001)['pressure']=='ok'
    assert health.health(hosts[2],10001)['reserve_exhausted'] is None
    assert health.health(hosts[-1],10001)['storage'] is None
    hosts[0].telemetry['spool']['reserve']['free_bytes']=101
    recovered=health.fleet(hosts,10002)
    assert recovered['storage']['reserve_exhausted']==0
    assert all(row['name']!='full' for row in recovered['servers'])
