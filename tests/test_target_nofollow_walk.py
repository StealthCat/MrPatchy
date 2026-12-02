"""#190: one O_NOFOLLOW ancestor walk on the target (bridge.nofollow_directory)."""
import inspect,os,stat
from contextlib import contextmanager
from pathlib import Path

import pytest

from target import agent,bridge


def _open_fds():
    return set(os.listdir('/proc/self/fd'))


def _parts(path):
    return Path(path).parts[1:]


def test_walk_yields_the_named_directory_and_closes_every_handle(tmp_path):
    (tmp_path/'a'/'b').mkdir(parents=True)
    before=_open_fds()
    with bridge.nofollow_directory(_parts(tmp_path/'a'/'b')) as fd:
        assert os.path.samestat(os.fstat(fd),os.stat(tmp_path/'a'/'b'))
    assert _open_fds()==before


def test_walk_never_resolves_a_symlinked_ancestor(tmp_path):
    (tmp_path/'real'/'leaf').mkdir(parents=True)
    (tmp_path/'link').symlink_to(tmp_path/'real')
    before=_open_fds()
    with pytest.raises(OSError):
        with bridge.nofollow_directory(_parts(tmp_path/'link'/'leaf')):pass
    with pytest.raises(OSError):
        with agent.scan_root(tmp_path/'link'/'leaf'):pass
    assert _open_fds()==before


def test_check_rejects_an_ancestor_and_closes_the_child(tmp_path):
    (tmp_path/'a'/'b').mkdir(parents=True)
    seen=[]
    def check(fd):
        seen.append(os.fstat(fd).st_ino)
        if os.path.samestat(os.fstat(fd),os.stat(tmp_path/'a')):raise ValueError('rejected')
    before=_open_fds()
    with pytest.raises(ValueError,match='^rejected$'):
        with bridge.nofollow_directory(_parts(tmp_path/'a'/'b'),check=check):pass
    assert _open_fds()==before
    assert seen[-1]==os.stat(tmp_path/'a').st_ino and os.stat(tmp_path/'a'/'b').st_ino not in seen


def test_missing_components_raise_unless_a_create_mode_is_given(tmp_path):
    target=tmp_path/'new'/'vault'
    with pytest.raises(FileNotFoundError):
        with bridge.nofollow_directory(_parts(target)):pass
    assert not (tmp_path/'new').exists()
    old=os.umask(0)
    try:
        with bridge.nofollow_directory(_parts(target),create=0o700) as fd:
            assert os.path.samestat(os.fstat(fd),os.stat(target))
    finally:os.umask(old)
    assert stat.S_IMODE(os.stat(tmp_path/'new').st_mode)==0o700
    assert stat.S_IMODE(os.stat(target).st_mode)==0o700


def test_scan_root_and_evidence_directory_delegate_to_the_bridge_walk(tmp_path,monkeypatch):
    calls=[]
    @contextmanager
    def walk(parts,check=None,create=None):
        calls.append((tuple(parts),check,create))
        fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
        try:yield fd
        finally:os.close(fd)
    monkeypatch.setattr(bridge,'nofollow_directory',walk)
    monkeypatch.setattr(agent,'_bridge',lambda:bridge)
    with agent.scan_root(Path('/var/lib/x')) as fd:assert isinstance(fd,int)
    assert calls[-1]==(('var','lib','x'),None,None)
    tmp_path.chmod(0o700)
    with agent.evidence_directory(Path('/var/lib/mrpatchy/evidence'),create=True):pass
    assert calls[-1]==(('var','lib','mrpatchy','evidence'),agent._evidence_ancestor,0o700)
    with agent.evidence_directory(Path('/var/lib/mrpatchy/evidence/one')):pass
    assert calls[-1][2] is None
    tmp_path.chmod(0o755)
    with pytest.raises(ValueError,match='must be mode 0700'):
        with agent.evidence_directory(Path('/var/lib/mrpatchy/evidence')):pass


def test_evidence_ancestor_check_rejects_writable_or_non_root_directories(tmp_path,monkeypatch):
    fd=os.open(tmp_path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        for uid,mode in ((0,0o40755),(1000,0o40755),(0,0o40775),(0,0o40757)):
            monkeypatch.setattr(agent.os,'fstat',lambda _fd,uid=uid,mode=mode:os.stat_result((mode,0,0,0,uid,0,0,0,0,0)))
            if (uid,mode)==(0,0o40755):agent._evidence_ancestor(fd)
            else:
                with pytest.raises(ValueError,match='Evidence vault ancestors must be root-owned'):agent._evidence_ancestor(fd)
    finally:
        monkeypatch.undo();os.close(fd)


def test_agent_file_status_rejects_unsafe_or_symlinked_parents(tmp_path,monkeypatch):
    (tmp_path/'real').mkdir();(tmp_path/'real'/'managed').write_bytes(b'x')
    (tmp_path/'link').symlink_to(tmp_path/'real')
    before=_open_fds()
    assert bridge.agent_file_status(str(tmp_path/'link'/'managed'))=={'unsafe':True}
    # tmp directories are not root-owned 0755 chains, so the parent check rejects them
    monkeypatch.setattr(bridge.os,'fstat',lambda fd,real=os.fstat:_with(real(fd),uid=1000))
    assert bridge.agent_file_status(str(tmp_path/'real'/'managed'))=={'unsafe':True}
    monkeypatch.setattr(bridge.os,'fstat',lambda fd,real=os.fstat:_with(real(fd),uid=0,clear=0o022))
    assert bridge.agent_file_status(str(tmp_path/'real'/'managed'))['sha256']
    assert bridge.agent_file_status(str(tmp_path/'absent'/'managed'))=={'missing':True}
    monkeypatch.undo()
    assert _open_fds()==before


def _with(info,uid,clear=0):
    values=list(info[:10]);values[4]=uid;values[0]=info.st_mode&~clear
    return os.stat_result(values)


def test_no_other_hand_written_ancestor_walk_remains_in_the_routed_helpers():
    for function in (agent.scan_root,agent.evidence_directory,bridge.agent_file_status,agent.response_parent):
        source=inspect.getsource(function)
        assert 'O_DIRECTORY' not in source and 'nofollow_directory' in source,function.__name__


def test_check_root_runs_the_check_on_slash_first_and_closes_it_on_rejection(tmp_path):
    (tmp_path/'a').mkdir()
    seen=[]
    def check(fd):seen.append(os.fstat(fd).st_ino)
    with bridge.nofollow_directory(_parts(tmp_path/'a'),check=check,check_root=True):pass
    assert seen[0]==os.stat('/').st_ino and seen[-1]==os.stat(tmp_path/'a').st_ino
    assert len(seen)==len(_parts(tmp_path/'a'))+1
    seen.clear()
    with bridge.nofollow_directory(_parts(tmp_path/'a'),check=check):pass
    assert seen[0]==os.stat(Path('/',_parts(tmp_path)[0])).st_ino and len(seen)==len(_parts(tmp_path/'a'))
    def reject_root(fd):
        if os.path.samestat(os.fstat(fd),os.stat('/')):raise ValueError('root rejected')
    before=_open_fds()
    with pytest.raises(ValueError,match='^root rejected$'):
        with bridge.nofollow_directory(_parts(tmp_path/'a'),check=reject_root,check_root=True):pass
    assert _open_fds()==before


def _rootlike(monkeypatch):
    """Report the tmp chain as root-owned and not group/world writable, as on a host."""
    real=os.fstat
    monkeypatch.setattr(os,'fstat',lambda fd:_with(real(fd),uid=0,clear=0o022))


def test_response_parent_walks_through_the_bridge_and_keeps_the_root_first_identity_chain(tmp_path,monkeypatch):
    (tmp_path/'srv'/'app').mkdir(parents=True)
    target=tmp_path/'srv'/'app'
    monkeypatch.setattr(agent,'_bridge',lambda:bridge)
    calls=[];original=bridge.nofollow_directory
    def spy(parts,**options):
        calls.append((tuple(parts),options.get('check_root')))
        return original(parts,**options)
    monkeypatch.setattr(bridge,'nofollow_directory',spy)
    _rootlike(monkeypatch)
    before=_open_fds()
    with agent.response_parent(target) as (fd,chain):
        assert os.path.samestat(os.fstat(fd),os.stat(target))
        ancestors=[Path('/'),*(Path('/',*_parts(target)[:i]) for i in range(1,len(_parts(target))+1))]
        assert [(c['dev'],c['ino']) for c in chain]==[(os.stat(a).st_dev,os.stat(a).st_ino) for a in ancestors]
        assert all(c['uid']==0 and not c['mode']&0o022 and set(c)=={'dev','ino','uid','gid','mode'} for c in chain)
    assert calls==[(_parts(target),True)]
    assert _open_fds()==before


def test_response_parent_rejects_writable_root_symlinks_and_deep_paths_without_leaking(tmp_path,monkeypatch):
    (tmp_path/'real'/'leaf').mkdir(parents=True);(tmp_path/'link').symlink_to(tmp_path/'real')
    monkeypatch.setattr(agent,'_bridge',lambda:bridge)
    before=_open_fds()
    real=os.fstat
    root=os.stat('/')
    # '/' itself is checked: a non-root-owned '/' is refused before any child is opened.
    monkeypatch.setattr(os,'fstat',lambda fd:_with(real(fd),uid=1000 if os.path.samestat(real(fd),root) else 0,clear=0o022))
    with pytest.raises(ValueError,match='Response ancestors must be root-owned'):
        with agent.response_parent(tmp_path/'real'/'leaf'):pass
    _rootlike(monkeypatch)
    with pytest.raises(OSError):
        with agent.response_parent(tmp_path/'link'/'leaf'):pass
    with pytest.raises(ValueError,match='too deeply nested'):
        with agent.response_parent(Path('/',*['d']*32)):pass
    monkeypatch.undo()
    assert _open_fds()==before
