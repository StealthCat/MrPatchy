import shutil
import time

import pytest

from app import mercurial_inventory as hg, persistence, startup_ai
from app.db import Session
from target import agent
from tests.test_mercurial_scope import inventory, entry
from tests.test_request_key_dpkg import store
from tests.test_request_key_rpm import unowned

ROOT, LOCAL, USR = hg.ROOTS
MAIN=ROOT+'/hgrc'
DROP=ROOT+'/hgrc.d/z.rc'
PREFIX=LOCAL+'/hgrc'
EXTRA='/opt/selected/site.rc'


def capture(monkeypatch, rpm=True):
    def bounded(args,**kwargs):
        if rpm:
            assert args[:3]==['rpm','--noplugins','-qf']
            return unowned(args[-1])['stdout'],'',1
        assert args[:3]==['dpkg-query','-S','--']
        return '', ''.join(f'dpkg-query: no path found matching pattern {p}\n' for p in args[3:]),1
    monkeypatch.setattr(agent._bridge(),'bounded',bounded)
    monkeypatch.setattr(agent._bridge(),'rpm_backend',lambda:rpm)
    monkeypatch.setattr(shutil,'which',lambda program:'/usr/local/bin/hg')
    source={MAIN:b'\xef\xbb\xbf[auth]\nkey.password=PRIVATE\n[hooks]\npre.a=PRIVATE\n%include /opt/selected/site.rc\n',
            EXTRA:b'[alias]\ncheck=!PRIVATE\n[hooks]\npre.b=python:PRIVATE\npriority.pre.b=5\n',
            PREFIX:b'[extensions]\nalpha=/PRIVATE\nbeta=!\n[hooks]\nremoved=PRIVATE\n',
            DROP:b'[hooks]\n%unset removed\nfinal=PRIVATE\n  PRIVATE\n'}
    report=inventory([*hg.ROOTS,EXTRA],[entry(p) for p in source])
    report['missing_roots']=[USR]
    agent.hg_capture(report,source,[ROOT,LOCAL,ROOT+'/hgrc.d'],time.monotonic()+5)
    assert 'PRIVATE' not in repr(report)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('rpm',[True,False])
def test_review_and_display(admin,monkeypatch,rpm):
    report=capture(monkeypatch,rpm)
    store(report)
    result=admin.get('/api/hosts/one/security/startup-inventory?q=pre.b').json()
    assert len(result['items'])==1
    view=result['items'][0]['mercurial']
    assert not view['assumed'] and not view['gaps'] and view['starts']
    assert [(i['name'],i['kind'],i['line']) for i in view['items']]==[
        ('pre.b','python',4),('pre.a','shell',4),('final','shell',4),
        ('alpha','path',2),('beta','disabled',3),('check','shell',2)]
    assert set(view['files'].values())=={'custom'}
    with Session() as session:
        plan=startup_ai.file_review(session,'one',report)
    assert 'pre.b' not in repr(plan) and 'PRIVATE' not in repr(plan)
    items={i['path']:i['mercurial'] for i in plan['items']}
    assert items[MAIN]['entries']==[{'line':4,'group':'hooks','kind':'shell'}]


@pytest.mark.parametrize('change',[
    lambda d:d.update(binary='/unobserved/hg'),
    lambda d:d['files'].update({MAIN:'[auth]\npassword=SECRET\n'}),
    lambda d:d['files'].update({'/etc/mercurial/new.rc':None}),
    lambda d:d.update(directories=['/etc']),
    lambda d:d['packages']['files'].pop(),
])
def test_forged(monkeypatch,change):
    report=capture(monkeypatch)
    change(report['mercurial'])
    with pytest.raises(ValueError):persistence.validate(report)


def test_unknowns(monkeypatch):
    report=capture(monkeypatch)
    data=report['mercurial']
    data['binary']=None
    assert hg.view(report)['assumed'] and not hg.view(report)['gaps']
    for content, gap in [(b'%include /etc/other.rc','file_not_observed'),
                         (b'%include hgrc','include_limit'),(b'\xff','file_not_observed'),
                         (b'[extensions]\nname=~/local','path_host_dependent')]:
        data['files'][MAIN]=agent.hg_reduce(content)
        assert hg.view(report)['gaps']==[gap]
        assert hg.view(report)['items']==[]
    data['files'][MAIN]=agent.hg_reduce(b' bad PRIVATE')
    assert hg.view(report)['starts'] is False and 'PRIVATE' not in repr(report)
    report.update(state='incomplete',gaps=['Inventory: cutoff'])
    assert hg.view(report)['gaps']==['incomplete_inventory']
    del report['mercurial']
    assert hg.view(report) is None


def test_inventory_hash_and_review_share_one_read(monkeypatch):
    import hashlib
    from contextlib import nullcontext
    from pathlib import PurePosixPath
    from types import SimpleNamespace

    data=b'[hooks]\npre=echo PRIVATE\n'
    st=SimpleNamespace(st_mode=0o100644,st_size=len(data),st_ino=1,st_dev=1,st_uid=0,
                       st_gid=0,st_mtime_ns=1,st_ctime_ns=1)
    reads=[]

    def hashed(fd,*args,**kwargs):
        reads.append(fd)
        if kwargs['sink']:kwargs['sink'](data)
        return hashlib.sha256(data).hexdigest(),len(data)

    def root(p):
        if str(p)!=ROOT:raise FileNotFoundError
        return nullcontext(ROOT)

    monkeypatch.setattr(agent,'Path',PurePosixPath)
    monkeypatch.setattr(agent,'PERSISTENCE_ROOTS',(ROOT,USR))
    monkeypatch.setattr(agent,'PERSISTENCE_FILES',())
    monkeypatch.setattr(agent,'scan_root',root)
    monkeypatch.setattr(agent,'bounded_fd_sha256',hashed)
    monkeypatch.setattr(agent,'os',SimpleNamespace(
        O_RDONLY=0,O_NOFOLLOW=1,O_NONBLOCK=2,stat=lambda *a,**kw:st,fstat=lambda fd:st,
        scandir=lambda fd:nullcontext([SimpleNamespace(name='hgrc',stat=lambda **kw:st)]),
        open=lambda name,flags,dir_fd:dir_fd+'/'+name,close=lambda fd:None))
    monkeypatch.setattr(shutil,'which',lambda name:'/usr/bin/hg')
    monkeypatch.setattr(agent._bridge(),'rpm_backend',lambda:True)
    monkeypatch.setattr(agent._bridge(),'bounded',lambda *a,**kw:(unowned(MAIN)['stdout'],'',1))
    report=agent.persistence_inventory(time.monotonic()+5,cron_jobs=True)
    persistence.validate(report)
    assert reads==[MAIN] and 'PRIVATE' not in repr(report)
    assert hg.view(report)['items'][0]['name']=='pre'
    assert 'mercurial' not in agent.persistence_inventory(time.monotonic()+5)


def test_bounded_empty_includes_and_long_lines():
    assert agent.hg_reduce(b'a'*2049) is None
    files={MAIN:'%include empty\n'*4100,ROOT+'/empty':''}
    assert hg.contract.assess(files,[ROOT],'/bin/hg')['gaps'][0]['code']=='include_limit'
