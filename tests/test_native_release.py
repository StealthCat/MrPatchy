"""Exercise the real planner and durable target runner with inert vendor commands."""
import json
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from app import releases
from target import release

JOB='a'*36


def inventory(kind,version):
    return {'os':f'ID={kind}\nVERSION_ID="{version}"\n','package_manager':'rpm',
            'rpm_packages':[],'machine_id':'abc','architecture':'x86_64',
            'foreign_architectures':[],'files':{},'keys':{},'status':'[]'}


@pytest.fixture
def runner(monkeypatch,tmp_path):
    calls=[]
    inv=inventory('fedora','44')
    boot=['before']

    def run(args,timeout):
        calls.append(args)
        if args[:2]==['systemctl','is-active']:return 'active'
        return ''

    def recovery(action,identifier):
        calls.append([action])
        return {'ready':True,'release_upgrade_ready':True,'snapshot':'checkpoint'}

    def handle(req):
        if req['action']=='inventory':return dict(inv)
        assert req['action']=='health'
        return {'failed_units':'','collector_active':True,'reboot_required':False}

    stub=SimpleNamespace(handle=handle,run=run,boot_id=lambda:boot[0],recovery_hook=recovery,
        atomic=lambda p,data:p.write_bytes(data),bounded=lambda *a,**kw:('','',0))
    monkeypatch.setattr(release,'bridge',lambda:stub)
    monkeypatch.setattr(release,'ROOT',tmp_path)
    monkeypatch.setattr(release,'execution_files',lambda:{})
    monkeypatch.setattr(release,'custom_validator',lambda:False)
    monkeypatch.setattr(release,'command',lambda args,*a:calls.append(args))
    monkeypatch.setattr(release.shutil,'disk_usage',lambda p:SimpleNamespace(free=50*1024**3))
    original=Path.is_dir
    monkeypatch.setattr(Path,'is_dir',lambda p:p.as_posix()=='/run/systemd/system' or original(p))
    return inv,boot,calls,stub


def approve(inv):
    check=release.inspection()
    plan=releases.native_plan('host',check)
    assert not plan['blockers']
    req={'job_id':JOB,'plan':plan,'digest':release.digest(release.canonical(plan))}
    assert release.start(req)['state']=='accepted'
    return req


@pytest.mark.parametrize('kind,source,destination,commands',[
    ('fedora','43','44',[['dnf5','-y','system-upgrade','download','--releasever','44'],
                         ['dnf5','-y','system-upgrade','reboot']]),
    ('fedora','44','45',[['dnf5','-y','system-upgrade','download','--releasever','45'],
                         ['dnf5','-y','system-upgrade','reboot']]),
    ('rhel','8.10','9.8',[['leapp','preupgrade','--target','9.8'],['leapp','upgrade','--target','9.8']]),
    ('rhel','9.8','10.2',[['leapp','preupgrade','--target','10.2'],['leapp','upgrade','--target','10.2']]),
    ('almalinux','8.10','9.9',[['leapp','preupgrade'],['leapp','upgrade']]),
    ('almalinux','9.8','10.2',[['leapp','preupgrade'],['leapp','upgrade']]),
    ('almalinux','9.9','10.3',[['leapp','preupgrade'],['leapp','upgrade']]),
])
def test_native_approved_upgrade(runner,kind,source,destination,commands):
    inv,boot,calls,_=runner
    inv.update(inventory(kind,source))
    req=approve(inv)
    assert ['snapshot'] not in calls and commands[0] not in calls
    release.run_upgrade(JOB)
    assert calls.index(['snapshot'])<calls.index(commands[0])<calls.index(commands[1])
    assert release.start(req)['state']=='reboot_pending'
    assert calls.count(commands[0])==1
    with pytest.raises(ValueError,match='reboot'):release.verify(JOB)
    boot[0]='after'
    with pytest.raises(ValueError,match='mismatch'):release.verify(JOB)
    inv.update(inventory(kind,destination))
    assert release.verify(JOB)['state']=='complete'
    assert not any(cmd[0] in ('apt-get','dpkg','apt-mark') for cmd in calls)


def test_inhibitor_restores_once(runner,monkeypatch):
    inv,_,calls,_=runner
    inv.update(inventory('rhel','9.8'))
    approve(inv)
    def inhibited(args,*unused):
        assert args[1]=='preupgrade'
        raise RuntimeError('inhibited')
    monkeypatch.setattr(release,'command',inhibited)
    release.run_upgrade(JOB)
    assert release.read_state(JOB)['state']=='rolled_back'
    assert calls.count(['rollback'])==1


def test_stale_or_unsupported_target(runner):
    inv,_,calls,stub=runner
    stub.bounded=lambda *a,**kw:('','',100)
    assert release.inspection()['blockers']
    stub.bounded=lambda *a,**kw:('','',0)
    check=release.inspection()
    plan=releases.native_plan('host',check)
    plan['target']['version']='99'
    with pytest.raises(ValueError,match='path'):
        release.start({'job_id':JOB,'plan':plan,'digest':release.digest(release.canonical(plan))})
    assert ['snapshot'] not in calls
    inv['os']+='VARIANT_ID=silverblue\n'
    assert release.inspection()['blockers']


def test_image_adapter_requires_same_artifact(runner,monkeypatch,tmp_path):
    inv,boot,calls,stub=runner
    inv.update(inventory('raspbian','12'))
    inv.pop('package_manager')
    hook=tmp_path/'release-migrate'
    hook.write_text('test')
    monkeypatch.setattr(release,'safe_file',lambda name:(hook,SimpleNamespace(st_mode=stat.S_IXUSR)))
    result={'ready':True,'artifact':'a'*64,'version':'13'}
    stub.bounded=lambda *a,**kw:(json.dumps(result),'')
    req=approve(inv)
    result['artifact']='b'*64
    with pytest.raises(ValueError,match='path'):release.check_drift(req['plan'])
    result['artifact']='a'*64
    release.run_upgrade(JOB)
    assert [release.MIGRATION_HOOK,'stage','13','a'*64] in calls
    inv['os']='ID=raspbian\nVERSION_ID=13'
    boot[0]='after'
    assert release.verify(JOB)['state']=='complete'


def test_controller_refuses_a_different_native_target(runner):
    check=release.inspection()
    check['target']['version']='99'
    assert releases.native_plan('host',check)['blockers']


def adapter_inspection():
    inv=inventory('fedora','44')
    inv['os']+='VARIANT_ID=silverblue\n'
    target={'executor':'adapter','distribution':'fedora','from_version':'44','version':'45',
            'artifact':'a'*64,'adapter_sha256':'b'*64}
    return {'inventory':inv,'target':target,'fingerprint':release.fingerprint(inv),
            'runner_sha256':release.digest(Path(release.__file__).read_bytes()),
            'services':[],'execution_files':{},'blockers':[]}


@pytest.mark.parametrize('change',[
    {'distribution':'other'}, {'from_version':'43'}, {'version':'44'}, {'version':'43'},
    {'version':'45beta'}, {'version':45}, {'artifact':'A'*64}, {'adapter_sha256':None},
    {'unexpected':True},
])
def test_controller_blocks_inconsistent_adapter_target(change):
    check=adapter_inspection()
    check['target'].update(change)
    assert releases.native_plan('host',check)['blockers']


def test_adapter_compares_numeric_release_components():
    check=adapter_inspection()
    inv=check['inventory']
    inv['os']='ID=raspbian\nVERSION_ID="9.9"\n'
    inv.pop('package_manager')
    check['fingerprint']=release.fingerprint(inv)
    check['target'].update(distribution='raspbian',from_version='9.9',version='10.1')
    assert not releases.native_plan('host',check)['blockers']


@pytest.mark.parametrize('missing_artifact',[True,False])
def test_adapter_release_review_and_go(admin,monkeypatch,missing_artifact):
    from app import ssh,worker
    from app.db import Host,Job,Session
    check=adapter_inspection()
    if missing_artifact:
        del check['target']['artifact']
    with Session() as s:
        s.add(Host(id='image',name='Image',address='192.0.2.1',fingerprint='fixture',
                   inventory=check['inventory'],baseline={'/usr/local/lib/mrpatchy/release.py':check['runner_sha256']}))
        s.commit()
    def inspect(host,request,**kwargs):
        assert request['action']=='release-inspect'
        return check
    monkeypatch.setattr(ssh,'call',inspect)
    # The inspected snapshot is already stored. Avoid invoking native RPM inventory tools.
    monkeypatch.setattr(worker,'save_inventory',lambda *args:None)
    url='/api/hosts/image/releases'
    submitted=admin.post(url)
    assert submitted.status_code==200
    worker.execute(submitted.json()['job_id'])
    url+='/'+submitted.json()['plan_id']
    review=admin.get(url).json()
    assert review['state'] in ('ready','blocked'),review['error']
    decision=admin.post(url+'/decision',json={'decision':'go','digest':review['digest']})
    assert decision.status_code==(409 if missing_artifact else 200),review
    assert review['state']==('blocked' if missing_artifact else 'ready')
    assert bool(review['plan']['blockers'])==missing_artifact
    with Session() as s:
        assert s.query(Job).filter_by(host_id='image',action='release-upgrade').count()==(0 if missing_artifact else 1)


def test_preflight_held_packages_and_pending_reboot(runner):
    inv,_,calls,stub=runner
    inv['rpm_packages']=[{'held':True}]
    assert release.inspection()['blockers']
    inv['rpm_packages']=[]
    old=stub.handle
    stub.handle=lambda req:{**old(req),'reboot_required':True} if req['action']=='health' else old(req)
    assert releases.native_plan('host',release.inspection())['blockers']
    assert ['snapshot'] not in calls


def test_changed_receipt_stops_before_snapshot(runner):
    inv,_,calls,_=runner
    req=approve(inv)
    req['plan']['target']['version']='99'
    (release.directory(JOB)/'plan.json').write_bytes(release.canonical(req['plan']))
    release.run_upgrade(JOB)
    state = release.read_state(JOB)
    assert state['state'] == 'refused'
    assert state['error'] == 'Invalid native release receipt or changed plan'
    assert not state.get('snapshot')
    assert ['snapshot'] not in calls


def test_native_verification_requires_same_host(runner):
    inv,boot,_,_=runner
    approve(inv)
    release.run_upgrade(JOB)
    boot[0]='after'
    inv.update(inventory('fedora','45'))
    inv['machine_id']='different'
    with pytest.raises(ValueError,match='identity'):release.verify(JOB)
