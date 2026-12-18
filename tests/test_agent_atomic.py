import json,os,stat
import pytest
from pathlib import Path
from target import agent


def test_atomic_writes_private_file_and_syncs_directory(tmp_path,monkeypatch):
    synced=[]
    real=os.fsync
    monkeypatch.setattr(os,'fsync',lambda fd:(synced.append(stat.S_ISDIR(os.fstat(fd).st_mode)),real(fd))[1])
    target=tmp_path/'status.json'
    agent.atomic(target,{'ok':True})
    assert json.loads(target.read_text())=={'ok':True}
    assert stat.S_IMODE(target.stat().st_mode)==0o600
    assert synced==[False,True]
    assert [p.name for p in tmp_path.iterdir()]==['status.json']


def test_atomic_refuses_symlink_destination(tmp_path):
    victim=tmp_path/'victim';victim.write_text('keep')
    link=tmp_path/'telemetry.json';link.symlink_to(victim)
    with pytest.raises(ValueError,match='symlink'):agent.atomic(link,{'x':1})
    assert victim.read_text()=='keep' and link.is_symlink()
    assert sorted(p.name for p in tmp_path.iterdir())==['telemetry.json','victim']


def test_managed_hash_and_metadata_come_from_one_descriptor(tmp_path):
    path=tmp_path/'managed';path.write_bytes(b'abc');path.chmod(0o640)
    found={}
    digest=agent.hash_artifact(str(path),{},metadata=found)
    assert digest==agent.digest(str(path))
    assert (found['uid'],found['gid'],found['mode'])==(path.stat().st_uid,path.stat().st_gid,0o640)


def test_agent_atomic_delegates_to_the_bridge_writer(tmp_path,monkeypatch):
    calls=[]
    monkeypatch.setattr(agent._bridge(),'atomic',lambda path,data,mode=0o600:calls.append((path,data,mode)))
    agent.atomic(tmp_path/'status.json',{'b':[1,'x'],'a':None})
    assert calls==[(tmp_path/'status.json',json.dumps({'b':[1,'x'],'a':None}).encode(),0o600)]


def test_target_tree_has_one_atomic_writer():
    """agent.atomic stays a JSON wrapper; only bridge.atomic creates and renames temp files."""
    import ast
    root=Path(__file__).resolve().parents[1]/'target'
    writers=[]
    for path in sorted(root.glob('*.py')):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)) and any(
                    isinstance(call,ast.Call) and getattr(call.func,'attr',getattr(call.func,'id',None))=='mkstemp'
                    for call in ast.walk(node)):
                writers.append((path.name,node.name))
    assert writers==[('bridge.py','atomic')]


def test_atomic_sets_private_mode_before_the_file_fsync(tmp_path,monkeypatch):
    events=[]
    real_fsync,real_fchmod=os.fsync,os.fchmod
    def fsync(fd):
        events.append('dir-fsync' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file-fsync');return real_fsync(fd)
    def fchmod(fd,mode):
        events.append(('fchmod',mode));return real_fchmod(fd,mode)
    monkeypatch.setattr(os,'fsync',fsync);monkeypatch.setattr(os,'fchmod',fchmod)
    agent.atomic(tmp_path/'telemetry.json',{'ok':1})
    assert events==[('fchmod',0o600),'file-fsync','dir-fsync']


def test_atomic_removes_temp_file_when_replace_fails(tmp_path,monkeypatch):
    target=tmp_path/'inventory.json';target.write_text('{"old":true}')
    def fail(src,dst):raise OSError('replace failed')
    monkeypatch.setattr(os,'replace',fail)
    with pytest.raises(OSError,match='replace failed'):agent.atomic(target,{'new':True})
    assert json.loads(target.read_text())=={'old':True}
    assert [p.name for p in tmp_path.iterdir()]==['inventory.json']


def test_main_loads_the_bridge_before_any_thread_or_write(tmp_path,monkeypatch):
    started=[]
    monkeypatch.setattr(agent,'ROOT',tmp_path/'agent-root')
    monkeypatch.setattr(agent.threading,'Thread',lambda *a,**k:started.append(k) or pytest.fail('thread started'))
    def unavailable():raise SyntaxError('bridge truncated')
    monkeypatch.setattr(agent,'_bridge',unavailable)
    with pytest.raises(SystemExit,match='cannot load the bridge module: SyntaxError: bridge truncated'):agent.main()
    assert started==[] and not (tmp_path/'agent-root').exists()


def test_error_reports_use_the_bridge_module_loaded_at_startup(tmp_path,monkeypatch):
    import sys
    bridge=agent._bridge()
    # After startup the bridge comes from the module cache, so a damaged file on
    # disk cannot stop collector-error.json from being written.
    monkeypatch.setattr(sys,'path',[])
    assert agent._bridge() is bridge
    agent.atomic(tmp_path/'collector-error.json',{'error':'x'})
    assert json.loads((tmp_path/'collector-error.json').read_text())=={'error':'x'}


@pytest.mark.parametrize('broken_stderr',[False,True])
def test_collector_resumes_after_spool_and_report_writes_fail(tmp_path,monkeypatch,broken_stderr):
    from types import SimpleNamespace
    import sqlite3
    from target import bridge
    fake=SimpleNamespace(AGENT_FILES=[],AGENT_DROPIN=tmp_path/'missing',atomic=bridge.atomic)
    monkeypatch.setattr(agent,'_bridge',lambda:fake)
    monkeypatch.setattr(agent,'ROOT',tmp_path)
    monkeypatch.setattr(agent,'collect',lambda cache:([{'capture':'sample'}],[]))
    monkeypatch.setattr(agent,'telemetry_snapshot',lambda *a:{'ok':True})
    monkeypatch.setattr(agent,'inventory',lambda:{})
    calls=[]
    def spool(*args):
        calls.append('append')
        if len(calls)==1:raise sqlite3.OperationalError('sensitive observation')
    monkeypatch.setattr(agent,'spool',spool)
    original=agent.atomic
    def write(path,value):
        if path.name=='collector-error.json':raise OSError('sensitive path')
        original(path,value)
    monkeypatch.setattr(agent,'atomic',write)
    warnings=[]
    def warn(fd,data):
        assert fd==2
        warnings.append(data)
        if broken_stderr:raise OSError('closed')
    monkeypatch.setattr(agent,'os',SimpleNamespace(write=warn))
    class Stop:
        requested=False
        def pause(self,seconds):
            assert 0<seconds<=30
            self.requested=len(calls)>=2
    agent.collect_until_stopped(Stop())
    assert len(warnings)==1 and b'sensitive' not in warnings[0] and b'Retrying' in warnings[0]
    assert json.loads((tmp_path/'telemetry.json').read_text())=={'ok':True}
