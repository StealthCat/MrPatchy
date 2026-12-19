"""Collector shutdown tests with isolated SQLite storage and a simulated trace pipe."""
import io
import json
import os
import selectors
import shutil
import signal
from types import SimpleNamespace

import pytest
from target import agent


@pytest.mark.parametrize('sig',[signal.SIGINT,signal.SIGTERM])
def test_stop_mid_snapshot_preserves_batch_and_restores_handlers(tmp_path,monkeypatch,sig):
    previous=signal.getsignal(sig)
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    monkeypatch.setattr(agent,'_bridge',lambda:SimpleNamespace(AGENT_FILES=[],AGENT_DROPIN=tmp_path/'absent'))
    monkeypatch.setattr(agent,'atomic',lambda *a:None)
    joined=[]
    def trace(stop):
        stop.pause(60)
        joined.append(stop.requested)
    monkeypatch.setattr(agent,'ebpf_loop',trace)
    def collect(cache):
        if hasattr(signal,'raise_signal'):signal.raise_signal(sig)
        else:os.kill(os.getpid(),sig)
        return [{'pid':333}], []
    monkeypatch.setattr(agent,'collect',collect)
    monkeypatch.setattr(agent,'inventory',lambda:pytest.fail('inventory started after stop'))
    agent.main()
    assert signal.getsignal(sig)==previous
    assert joined==[True]
    agent.SPOOL_READY.discard(str(tmp_path/'events.db'))
    events=agent.pending_events()['events']
    assert [e['processes'] for e in events]==[[{'pid':333}]]


@pytest.mark.parametrize('tail',['complete','partial','timeout'])
def test_stop_drains_complete_records_and_reports_gaps(tmp_path,monkeypatch,tail):
    stop=agent.CollectorStop()
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    (tmp_path/'observability.json').write_text('{"ebpf":true}')
    monkeypatch.setattr(shutil,'which',lambda name:name)
    monkeypatch.setattr(agent,'atomic',lambda path,data:path.write_text(json.dumps(data)))
    actions=[]
    trace=SimpleNamespace(stdout=io.BytesIO(),stderr=io.BytesIO(),returncode=-15,
        poll=lambda:None,terminate=lambda:actions.append('term'),kill=lambda:actions.append('kill'),
        wait=lambda timeout=None:actions.append('wait'))
    monkeypatch.setattr(agent.subprocess,'Popen',lambda *a,**kw:trace)
    clock=SimpleNamespace(time=agent.time.time,monotonic=lambda:now[0])
    now=[100]
    monkeypatch.setattr(agent,'time',clock)
    def select(timeout):
        if tail=='timeout' and actions:
            now[0]+=timeout
            return []
        return [(SimpleNamespace(fd=3),None)]
    selector=SimpleNamespace(register=lambda *a:None,select=select,close=lambda:actions.append('close'))
    monkeypatch.setattr(selectors,'DefaultSelector',lambda:selector)
    chunks=iter([b'{"type":"printf","data":1}\n{"type":"pri',
                 b'ntf","data":2}\n'+(b'{' if tail=='partial' else b''),b''])
    monkeypatch.setattr(agent,'os',SimpleNamespace(read=lambda *a:next(chunks),access=os.access,W_OK=os.W_OK))
    def observe(data,cache):
        stop.requested=True
        return {'pid':data}
    monkeypatch.setattr(agent,'ebpf_process',observe)
    agent.ebpf_loop(stop)
    assert trace.stdout.closed
    assert actions==(['term','kill','wait','close'] if tail=='timeout' else ['term','wait','close'])
    events=agent.pending_events()['events']
    assert [e['processes'][0]['pid'] for e in events]==([1] if tail=='timeout' else [1,2])
    diagnostic=tmp_path/'ebpf-diagnostic.json'
    if tail=='complete':assert not diagnostic.exists()
    else:assert ('Incomplete' if tail=='partial' else 'timed out') in diagnostic.read_text()
