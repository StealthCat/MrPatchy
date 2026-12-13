"""Focused systemd and SCL integration for syslog-ng with a private review."""
import time

import pytest

from app import persistence, startup_ai, startup_inventory, syslog_ng_unit, systemd_units
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_syslog_ng_service_unit import VENDOR, DROPIN_DIR, UBUNTU_UNIT
from tests.test_syslog_ng_config_view import CONF, entry, inventory, tree


def unit(path, content):
    text=agent.syslog_ng_unit_text(content)
    assert text==syslog_ng_unit.reduce_unit_text(content)
    return dict(kind='file', path=path, text=text)


def receipt():
    assert agent.SYSLOG_UNIT_ROOTS==tuple(root for root,_ in systemd_units.SEARCH_PATHS)
    assert list(agent.SYSLOG_DROPINS)==syslog_ng_unit.dropin_dirs('syslog-ng.service')
    inv=inventory(tree())
    override='[Service]\nEnvironment=OTHER=secret\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F --user nobody\n'
    inv['syslog_context']=dict(units=[unit(VENDOR,UBUNTU_UNIT),unit(DROPIN_DIR+'/10-change.conf',override)],
                               roots=list(agent.SYSLOG_UNIT_ROOTS),library={},listings={})
    persistence.validate(inv)
    return inv


def test_dropin_changes_account_and_advisory_excludes_arguments(admin):
    inv=receipt()
    view=startup_inventory.syslog_ng_view(inv)
    assert view['runs_as']['user']=='nobody', view['gaps']
    assert view['unit']['dropins']==[DROPIN_DIR+'/10-change.conf']
    assert 'OTHER' not in repr(inv['syslog_context'])
    with Session() as session:
        session.add(Host(id='syslog', name='syslog', address='192.0.2.1', fingerprint='test'))
        session.add(Inspection(id='log-inspect', host_id='syslog', created=time.time()-1, report={'persistence':inv}))
        session.commit()
        plan=startup_ai.file_review(session,'syslog',inv)
    assert plan['items'][0]['syslog_programs']
    for text in ('s3cret','hunter2','/usr/local/bin/alert','nobody'):
        assert text not in repr(plan)


def test_uncollected_root_and_mask_prevent_running_claim():
    inv=receipt()
    inv['syslog_context']['roots'].pop()
    view=startup_inventory.syslog_ng_view(inv)
    assert not view['running'] and view['service_status']=='unresolved'
    inv=receipt()
    inv['syslog_context']['units'].append(dict(path='/etc/systemd/system/syslog-ng.service',
                                            kind='symlink', target='/dev/null'))
    persistence.validate(inv)
    view=startup_inventory.syslog_ng_view(inv)
    assert view['service_status']=='not_started' and not view['running']


def test_scl_and_untrusted_unit_data():
    inv=receipt()
    root=agent.SYSLOG_INCLUDE
    inv['entries']=[entry(CONF,b'@version: 4.3\n@include "scl.conf"\n')]
    context=inv['syslog_context']
    context['library'][root+'/scl.conf']=agent.parse_syslog_ng_config(
        b'source s { internal(); };\ndestination d { program("/bin/local"); };\nlog {source(s);destination(d);};\n')
    context['listings'][root]=['scl.conf']
    persistence.validate(inv)
    view=startup_inventory.syslog_ng_view(inv)
    assert view['running']==1,view['gaps']
    assert view['commands'][0]['path']==root+'/scl.conf'
    context['units'][0]['text']+='Environment=API_KEY=private\n'
    with pytest.raises(ValueError):
        persistence.validate(inv)
    context['units']=[]
    context['listings'].clear()
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_expired_capture_never_claims_empty_roots():
    assert agent.syslog_ng_context(0)==dict(units=[],roots=[],library={},listings={})


def test_language_bindings_are_attributed_without_inline_code():
    data=(b'@version: 4.3\n@module mod-python\n'
          b'source s { python(class("PrivateSource")); };\n'
          b'destination d { java(class("PrivateDestination")); };\n'
          b'log {source(s);destination(d);};\n'
          b'python {\nfoo="}"\nprivate_value="fake_secret"\n};\n')
    inv=receipt()
    inv['entries']=[entry(CONF,data)]
    persistence.validate(inv)
    assert 'Private' not in repr(inv) and 'fake_secret' not in repr(inv)
    view=startup_inventory.syslog_ng_view(inv)
    assert not view['complete']
    assert {(b['language'],b['line'],b['referenced']) for b in view['bindings']}=={
        ('python',2,None),('python',3,True),('java',4,True),('python',6,None)}
    assert any(g['code']=='language_code' for g in view['gaps'])


def test_collect_context_from_simulated_descriptors(monkeypatch):
    from contextlib import nullcontext
    from pathlib import PurePosixPath
    from types import SimpleNamespace

    root=agent.SYSLOG_INCLUDE
    files={VENDOR:UBUNTU_UNIT.encode(),root+'/scl.conf':b'@version: 4.3\n',
           DROPIN_DIR+'/20.conf':b'[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng --user alice\n'}
    folders={path.rpartition('/')[0] for path in files}
    folders.add(DROPIN_DIR.rpartition('/')[0])

    def directory(path):
        if str(path) not in folders:
            raise FileNotFoundError
        return nullcontext(str(path))

    def info(name, *, dir_fd=None, follow_symlinks=False):
        path=dir_fd+'/'+name if dir_fd else name
        if path not in files:
            raise FileNotFoundError
        return SimpleNamespace(st_size=len(files[path]),st_mode=0o100644,st_dev=1,st_ino=1,
                               st_mtime_ns=1,st_ctime_ns=1)

    def listing(parent):
        return nullcontext([SimpleNamespace(name=p.rpartition('/')[2],is_dir=lambda **kw:False)
                            for p in files if p.rpartition('/')[0]==parent])

    monkeypatch.setattr(agent,'Path',PurePosixPath)
    monkeypatch.setattr(agent,'scan_root',directory)
    monkeypatch.setattr(agent,'os',SimpleNamespace(
        O_RDONLY=0,O_NONBLOCK=1,O_NOFOLLOW=2,path=SimpleNamespace(islink=lambda p:False),
        stat=info,fstat=info,scandir=listing,open=lambda name,flags,dir_fd:dir_fd+'/'+name,
        read=lambda fd,size:files[fd][:size],close=lambda fd:None))
    inv=receipt()
    context=agent.syslog_ng_context(time.monotonic()+5)
    inv['syslog_context']=context
    persistence.validate(inv)
    assert context['listings']=={root:['scl.conf']}
    assert startup_inventory.syslog_ng_view(inv)['runs_as']['user']=='alice'


def test_driver_named_python_is_not_embedded_code():
    data=b'source python { program("keep"); }; log { source(python); };'
    assert 'keep' in agent.parse_syslog_ng_config(data)['text']
