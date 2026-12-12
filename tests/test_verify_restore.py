import json
import shutil
import time
from datetime import datetime, timezone
import pytest
from scripts import verify_restore as drill
from test_recovery_ssh import deployment


def test_real_restore_without_activation(tmp_path,monkeypatch):
    if not shutil.which('restic'):pytest.skip('restic needed')
    r=drill.recovery
    monkeypatch.setattr(r,'remote',lambda:None)
    monkeypatch.delenv('DATABASE_URL',raising=False)
    password=tmp_path/'pw'
    password.write_text('test-only-disposable')
    monkeypatch.setenv('RESTIC_PASSWORD_FILE',str(password))
    monkeypatch.setenv('RESTIC_REPOSITORY',str(tmp_path/'repository'))
    data,others=deployment(tmp_path)
    r.run(['restic','init'],capture_output=True)
    r.backup(data,*others)
    original=(data/'mrpatchy.db').read_bytes()
    snapshot,=json.loads(r.output(['restic','snapshots','--json']))
    result=drill.verify(snapshot['hostname'])
    assert result['snapshot']==snapshot['id'] and 'database' in result['verified']
    assert (data/'mrpatchy.db').read_bytes()==original
    with pytest.raises(ValueError):drill.verify('wrong-host')


def test_no_stale_restore(monkeypatch):
    r=drill.recovery
    monkeypatch.setattr(r,'remote',lambda:None)
    row={'id':'a'*64,'hostname':'test','tags':['mrpatchy'],
         'time':datetime.fromtimestamp(time.time()-49*3600,timezone.utc).isoformat()}
    monkeypatch.setattr(r,'output',lambda args:json.dumps([row]))
    with pytest.raises(ValueError,match='freshness'):drill.verify('test')


def test_mysql_bundle_requires_actual_import(tmp_path,monkeypatch):
    r=drill.recovery
    monkeypatch.setattr(r,'remote',lambda:None)
    row={'id':'b'*64,'hostname':'test','tags':['mrpatchy'],
         'time':datetime.now(timezone.utc).isoformat()}
    monkeypatch.setattr(r,'output',lambda args:json.dumps([row]))
    monkeypatch.setattr(r,'restore_bundle',lambda *a:(tmp_path,{'database':'mysql','format':2}))
    monkeypatch.setattr(r,'verify_bundle',lambda *a:(['ssh'],['database: MySQL dump not load-tested by restore']))
    paths=[]
    def check(dump,directory):
        assert dump==tmp_path/'database.sql' and directory.is_dir()
        paths.append(directory)
        if len(paths)==1:raise ValueError('bad dump')
    monkeypatch.setattr(drill,'mysql_drill',check)
    with pytest.raises(ValueError,match='bad dump'):drill.verify('test')
    assert drill.verify('test')['verified']==['ssh','database']
    assert all(not p.exists() for p in paths)
