"""Recovery check/restore write version-2 drill receipts the controller accepts unchanged (#1951)."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

import pytest

from app import recovery_readiness as rr
from test_recovery_ssh import recovery, deployment  # noqa: F401  (fixture)
from test_recovery_state import durable_state

ROOT=Path(__file__).parents[1]
SNAPSHOT='c'*64
CONNECT=socket.socket.connect
SECRETS=('encryption fixture','disposable-restic-password','s3:https://user:hunter2@bucket','mysql+pymysql://u:pw@db')


def options(**over):
    now=time.time()
    value={'parent_id':'d'*32,'environment':'isolated-dr','backup_id':'nightly-2026-12-01','archive_sha256':SNAPSHOT,
           'database_id':'mrpatchy-prod','trust_id':'trust-2026','key_fingerprint':'e'*64,'key_verified_at':str(int(now-3600))}
    value.update(over);return value


@pytest.fixture
def isolated(recovery,tmp_path,monkeypatch):  # noqa: F811
    """Mocked restic and no network: a receipt must never contact the controller."""
    def no_network(*args,**kwargs):raise AssertionError('recovery receipts must not open network connections')
    monkeypatch.setattr(socket.socket,'connect',no_network)
    monkeypatch.setattr(recovery,'output',lambda args:(recovery.calls.append(args),json.dumps([{'id':args[-1]}]))[1])
    monkeypatch.setenv('RESTIC_PASSWORD_FILE',str(tmp_path/'password'))
    monkeypatch.setenv('DATABASE_URL',SECRETS[3])
    return recovery


def restic_restore(recovery,bundle,monkeypatch):
    def run(args,**kwargs):
        recovery.calls.append(args)
        if args[:2]==['restic','restore']:shutil.copytree(bundle,Path(args[args.index('--target')+1])/'bundle')
    monkeypatch.setattr(recovery,'run',run)


def backed_up(recovery,tmp_path,durable=True):
    data,others=deployment(tmp_path,hosts=[('host-a',0)],keys=['host-a'])
    if durable:durable_state(data)
    url=os.environ.pop('DATABASE_URL',None)  # Back up the fixture's SQLite database.
    try:recovery.backup(data,*others)
    finally:
        if url:os.environ['DATABASE_URL']=url
    recovery.calls.clear()
    bundle,=recovery.bundles
    return data,bundle


def test_check_writes_success_receipt_the_validator_accepts_unchanged(isolated,tmp_path):
    path=tmp_path/'check.json'
    binding=isolated.receipt_binding(options(),'archive_verification',path)
    data=isolated.drill('archive_verification',binding,path,lambda:isolated.check_drill(SNAPSHOT))
    written=json.loads(path.read_text())
    assert written==data and written['result']=='success' and written['stage']=='archive_verification'
    assert written['backup_id']=='nightly-2026-12-01' and written['archive_sha256']==SNAPSHOT and written['adapter']=='restic'
    assert written['verified']==['repository-read-data'] and written['gaps']==[]
    rr.receipt(written)  # The exact file content passes the controller's validator.
    assert isolated.calls==[['restic','snapshots','--json',SNAPSHOT],['restic','check','--read-data']]
    assert oct(path.stat().st_mode&0o777)=='0o600'


def test_failed_check_writes_failed_receipt_with_reason(isolated,tmp_path,monkeypatch):
    def run(args,**kwargs):raise subprocess.CalledProcessError(1,['restic','check','--read-data'],output=SECRETS[2])
    monkeypatch.setattr(isolated,'run',run)
    path=tmp_path/'check.json'
    data=isolated.drill('archive_verification',isolated.receipt_binding(options(),'archive_verification',path),path,
        lambda:isolated.check_drill(SNAPSHOT))
    assert data['result']=='failure' and data['verified']==[] and data['gaps']==['failed: restic exited with status 1']
    rr.receipt(json.loads(path.read_text()))
    assert not any(secret in path.read_text() for secret in SECRETS)


def test_missing_bound_snapshot_is_a_failure_not_a_success(isolated,tmp_path,monkeypatch):
    monkeypatch.setattr(isolated,'output',lambda args:'[]')
    path=tmp_path/'check.json'
    data=isolated.drill('archive_verification',isolated.receipt_binding(options(),'archive_verification',path),path,
        lambda:isolated.check_drill(SNAPSHOT))
    assert data['result']=='failure' and data['gaps']==['failed: Bound archive snapshot is not in the repository']
    assert ['restic','check','--read-data'] not in isolated.calls


def test_staged_restore_receipt_lists_verified_components_and_leaves_deployment_untouched(isolated,tmp_path,monkeypatch):
    data,bundle=backed_up(isolated,tmp_path)
    before={p.relative_to(data).as_posix():p.read_bytes() for p in data.rglob('*') if p.is_file()}
    restic_restore(isolated,bundle,monkeypatch)
    path=tmp_path/'restore.json';staging=tmp_path/'staging'
    receipt=isolated.drill('isolated_restore',isolated.receipt_binding(options(),'isolated_restore',path),path,
        lambda:isolated.restore_drill(SNAPSHOT,staging))
    assert receipt['result']=='success' and receipt['gaps']==[]
    assert receipt['verified']==sorted(['database','secret-key','ssh','tls','caddy-data','caddy-config',
        'evidence-archive','vendor-packages','yara-rules','gcloud'])
    rr.receipt(json.loads(path.read_text()))
    # Only restic reads into the empty staging directory: no stop, activation or upload.
    assert [call[:2] for call in isolated.calls]==[['restic','snapshots'],['restic','restore']]
    assert isolated.calls[1][2]==SNAPSHOT
    assert {p.relative_to(data).as_posix():p.read_bytes() for p in data.rglob('*') if p.is_file()}==before
    assert not any(secret in path.read_text() for secret in SECRETS)


def test_restore_reports_absent_durable_state_as_gaps(isolated,tmp_path,monkeypatch):
    _data,bundle=backed_up(isolated,tmp_path,durable=False)
    restic_restore(isolated,bundle,monkeypatch)
    path=tmp_path/'restore.json'
    receipt=isolated.drill('isolated_restore',isolated.receipt_binding(options(),'isolated_restore',path),path,
        lambda:isolated.restore_drill(SNAPSHOT,tmp_path/'staging'))
    assert receipt['result']=='success'
    assert receipt['gaps']==[name+': absent at backup' for name in ('evidence-archive','vendor-packages','yara-rules','gcloud')]
    assert 'evidence-archive' not in receipt['verified']


@pytest.mark.parametrize('damage',['durable','ssh-key','tls'])
def test_damaged_restore_writes_failed_receipt(isolated,tmp_path,monkeypatch,damage):
    _data,bundle=backed_up(isolated,tmp_path)
    if damage=='durable':(bundle/'evidence-archive/sample/content').write_bytes(b'tampered')
    elif damage=='ssh-key':(bundle/'ssh/host-a.key').unlink()
    else:shutil.rmtree(bundle/'tls')
    restic_restore(isolated,bundle,monkeypatch)
    path=tmp_path/'restore.json'
    receipt=isolated.drill('isolated_restore',isolated.receipt_binding(options(),'isolated_restore',path),path,
        lambda:isolated.restore_drill(SNAPSHOT,tmp_path/'staging'))
    assert receipt['result']=='failure' and receipt['verified']==[]
    assert len(receipt['gaps'])==1 and receipt['gaps'][0].startswith('failed: ') and len(receipt['gaps'][0])<=60
    rr.receipt(json.loads(path.read_text()))


@pytest.mark.parametrize('over,message',[
    ({'parent_id':''},'--parent-id'),
    ({'archive_sha256':'C'*64},'full 64-character'),
    ({'key_verified_at':'2026-12-01T00:00:00'},'timezone'),
    ({'key_verified_at':str(int(time.time()+86400))},'key_verified_at'),
    ({'parent_id':'not-hex'},'parent receipt ID'),
    ({'key_fingerprint':'secret'},'key_fingerprint'),
    ({'adapter':'other-backend'},'--adapter must be restic'),
])
def test_invalid_binding_is_refused_before_any_work(isolated,tmp_path,over,message):
    path=tmp_path/'receipt.json'
    with pytest.raises(ValueError,match=message):isolated.receipt_binding(options(**over),'archive_verification',path)
    assert not path.exists() and isolated.calls==[]


def test_existing_receipt_file_is_never_replaced(isolated,tmp_path):
    path=tmp_path/'receipt.json';path.write_text('keep')
    with pytest.raises(ValueError,match='already exists'):isolated.receipt_binding(options(),'archive_verification',path)
    link=tmp_path/'link.json';link.symlink_to(tmp_path/'missing')
    with pytest.raises(ValueError,match='already exists'):isolated.receipt_binding(options(),'archive_verification',link)
    assert path.read_text()=='keep'


def test_explicit_restic_adapter_is_accepted(isolated,tmp_path):
    assert isolated.receipt_binding(options(adapter='restic'),'archive_verification',tmp_path/'r.json')['adapter']=='restic'


def test_cli_rejects_non_restic_adapter_before_any_command(tmp_path):
    flags=[]
    for key,value in options(adapter='other-backend').items():flags+=['--'+key.replace('_','-'),value]
    result=run_cli('check','--receipt',str(tmp_path/'r.json'),*flags)
    assert result.returncode==2 and '--adapter must be restic' in result.stderr
    assert not (tmp_path/'r.json').exists()


def test_iso_key_verification_time_with_timezone(isolated,tmp_path):
    binding=isolated.receipt_binding(options(key_verified_at='2026-12-01T00:00:00Z'),'archive_verification',tmp_path/'r.json')
    assert binding['key_verified_at']==1796083200.0


def test_api_accepts_script_receipts_unchanged_and_binds_the_chain(admin,isolated,tmp_path,monkeypatch):
    """A backup receipt recorded by an administrator, then script check and restore receipts uploaded as written."""
    # The controller under test may use a networked database (MySQL CI). The no-network
    # guarantee for the script itself is covered by the other receipt tests.
    monkeypatch.setattr(socket.socket,'connect',CONNECT)
    now=time.time()
    backup={'version':2,'stage':'backup','result':'success','completed':now-600,'environment':'isolated-dr','adapter':'restic',
            'backup_id':'nightly-2026-12-01','archive_sha256':SNAPSHOT,'database_id':'mrpatchy-prod','trust_id':'trust-2026',
            'key_fingerprint':'e'*64,'key_verified_at':now-3600,'key_custody':'external',
            'declared_scope':['database','secret-key','ssh','tls','evidence-archive']}
    response=admin.post('/api/recovery/receipts',json=backup);assert response.status_code==200
    parent=response.json()['receipt']['id']
    check=tmp_path/'check.json'
    isolated.drill('archive_verification',isolated.receipt_binding(options(parent_id=parent,key_verified_at=str(now-3600)),
        'archive_verification',check),check,lambda:isolated.check_drill(SNAPSHOT))
    response=admin.post('/api/recovery/receipts',json=json.loads(check.read_text()));assert response.status_code==200
    parent=response.json()['receipt']['id']
    _data,bundle=backed_up(isolated,tmp_path)
    restic_restore(isolated,bundle,monkeypatch)
    restore=tmp_path/'restore.json'
    isolated.drill('isolated_restore',isolated.receipt_binding(options(parent_id=parent,key_verified_at=str(now-3600)),
        'isolated_restore',restore),restore,lambda:isolated.restore_drill(SNAPSHOT,tmp_path/'staging'))
    response=admin.post('/api/recovery/receipts',json=json.loads(restore.read_text()));assert response.status_code==200
    readiness=response.json()['readiness']
    for stage in ('backup','archive_verification','isolated_restore'):assert readiness['stages'][stage]['state']=='ok'
    assert readiness['unverified_scope']==[]
    # Application recovery is still an operator drill; the script never claims it.
    assert readiness['stages']['application_recovery']['state']=='missing' and not readiness['ready']


def run_cli(*args):
    env={**os.environ,'RESTIC_REPOSITORY':'','RESTIC_PASSWORD_FILE':''}
    return subprocess.run([sys.executable,str(ROOT/'scripts/recovery.py'),*args],capture_output=True,text=True,env=env,timeout=60)


def test_cli_refuses_receipts_for_other_actions_and_stray_options(tmp_path):
    result=run_cli('backup','--app-stopped','--receipt',str(tmp_path/'r.json'))
    assert result.returncode==2 and '--receipt applies to check and restore only' in result.stderr
    result=run_cli('check','--backup-id','x')
    assert result.returncode==2 and 'Receipt options require --receipt' in result.stderr
    result=run_cli('check','--receipt',str(tmp_path/'r.json'))
    assert result.returncode==2 and '--parent-id' in result.stderr
    flags=[]
    for key,value in options().items():flags+=['--'+key.replace('_','-'),value]
    result=run_cli('check','--receipt',str(tmp_path/'r.json'),'--snapshot','latest',*flags)
    assert result.returncode==2 and 'Omit --snapshot' in result.stderr
    assert not (tmp_path/'r.json').exists()


def test_cli_failure_writes_failed_receipt_and_exits_nonzero(tmp_path):
    """An unconfigured repository is a failed drill: a failed receipt, exit status 1, nothing contacted."""
    flags=[]
    for key,value in options().items():flags+=['--'+key.replace('_','-'),value]
    path=tmp_path/'r.json'
    result=run_cli('check','--receipt',str(path),*flags)
    assert result.returncode==1 and 'Wrote failure receipt' in result.stderr
    written=json.loads(path.read_text())
    assert written['result']=='failure' and written['gaps']==['failed: Configure an off-host RESTIC_REPOSITORY']
    rr.receipt(written)


def test_native_restic_check_and_restore_receipts(tmp_path,monkeypatch):
    """Real restic repository: the receipts bind the actual snapshot ID."""
    if not shutil.which('restic'):pytest.skip('Native restic is installed in SQLite/MySQL CI')
    from test_recovery_ssh import recovery_module
    module=recovery_module();monkeypatch.setattr(module,'remote',lambda:None)
    monkeypatch.delenv('DATABASE_URL',raising=False)
    data,others=deployment(tmp_path,hosts=[('host-a',0)],keys=['host-a']);durable_state(data)
    password=tmp_path/'password';password.write_text('disposable-restic-drill-password')
    monkeypatch.setenv('RESTIC_PASSWORD_FILE',str(password));monkeypatch.setenv('RESTIC_REPOSITORY',str(tmp_path/'repository'))
    module.run(['restic','init'],capture_output=True);module.backup(data,*others)
    snapshot,=json.loads(module.output(['restic','snapshots','--json']))
    check=tmp_path/'check.json';restore=tmp_path/'restore.json'
    receipt=module.drill('archive_verification',module.receipt_binding(options(archive_sha256=snapshot['id']),'archive_verification',check),
        check,lambda:module.check_drill(snapshot['id']))
    assert receipt['result']=='success';rr.receipt(json.loads(check.read_text()))
    receipt=module.drill('isolated_restore',module.receipt_binding(options(archive_sha256=snapshot['id']),'isolated_restore',restore),
        restore,lambda:module.restore_drill(snapshot['id'],tmp_path/'staging'))
    assert receipt['result']=='success' and 'database' in receipt['verified'] and receipt['gaps']==[]
    rr.receipt(json.loads(restore.read_text()))
    assert 'disposable-restic-drill-password' not in restore.read_text()+check.read_text()
    missing=tmp_path/'missing.json'
    receipt=module.drill('archive_verification',module.receipt_binding(options(archive_sha256='0'*64),'archive_verification',missing),
        missing,lambda:module.check_drill('0'*64))
    assert receipt['result']=='failure'
