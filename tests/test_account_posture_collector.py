"""Read-only local-account and authorized-keys posture collection (#2447)."""
import base64
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from app import posture_accounts
from target import bridge

ME=os.getuid()
# Root owns test files when running as root, and root's files satisfy owner_ok, so alice keeps a non-zero UID.
ALICE=ME or 1000
HASH='$y$j9T$abcdefghijklmnop$ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijk01234'


def wire(*parts):
    return b''.join(len(p).to_bytes(4,'big')+p for p in parts)


def rsa_blob(bits,cert=False):
    modulus=(1<<(bits-1)|1).to_bytes((bits+7)//8,'big')
    if modulus[0]&0x80:modulus=b'\0'+modulus
    name=b'ssh-rsa-cert-v01@openssh.com' if cert else b'ssh-rsa'
    parts=[name]+([b'nonce'] if cert else [])+[b'\x01\x00\x01',modulus]
    return name.decode()+' '+base64.b64encode(wire(*parts)).decode()


ED25519='ssh-ed25519 '+base64.b64encode(wire(b'ssh-ed25519',b'k'*32)).decode()


@pytest.fixture
def target(tmp_path,monkeypatch):
    etc=tmp_path/'etc';etc.mkdir()
    home=tmp_path/'home'/'alice';(home/'.ssh').mkdir(parents=True)
    for folder in (tmp_path,tmp_path/'home',home,home/'.ssh'):folder.chmod(0o755)
    (etc/'login.defs').write_text('# comment\nUID_MIN 500\nUID_MIN\t1000\n')
    # Homes stay inside tmp_path so the host's own /root keys never leak into a test.
    (etc/'passwd').write_text(f'root:x:0:0:root:{tmp_path}/root:/bin/bash\ndaemon:x:1:1::{tmp_path}/nonexistent:/usr/sbin/nologin\nalice:x:{ALICE}:{ALICE}::{home}:/bin/sh\n')
    (etc/'shadow').write_text(f'root:{HASH}:1:0:99999:7:::\ndaemon:*:1:0:99999:7:::\nalice:!{HASH}:1:0:99999:7:::\n')
    keys=home/'.ssh'/'authorized_keys'
    keys.write_text(f'# admin keys\n\n{ED25519} alice@laptop\nfrom="10.0.0.1",command="echo \\"x y\\"" {rsa_blob(3072)} secret-comment\n')
    keys.chmod(0o600)
    monkeypatch.setattr(bridge,'ACCOUNT_PATHS',{'login_defs':str(etc/'login.defs'),'users':str(etc/'passwd'),'shadow':str(etc/'shadow')})
    monkeypatch.setattr(bridge,'account_sshd_key_files',lambda:('.ssh/authorized_keys','.ssh/authorized_keys2'))
    return {'etc':etc,'home':home,'keys':keys}


def collect():
    return bridge.handle({'action':'account-posture'})


def test_collects_documented_shape_without_secrets(target):
    result=collect()
    assert result['uid_min']==1000 and result['accounts_complete'] is True and result['keys_complete'] is True
    assert result['accounts']==[{'name':'root','uid':0,'password':'usable'},{'name':'daemon','uid':1,'password':'locked'},
                                {'name':'alice','uid':ALICE,'password':'locked'}]
    assert result['key_files']==[{'account':'alice','writable_by_others':False,'owner_ok':True,
                                  'keys':[{'type':'ssh-ed25519','bits':None},{'type':'ssh-rsa','bits':3072}]}]
    text=str(result)
    for secret in ('j9T','secret-comment','alice@laptop','10.0.0.1',str(target['keys']),str(target['home']),'kkkk'):
        assert secret not in text
    report=posture_accounts.evaluate_accounts(result,time.time())
    assert report['state']=='pass',report


def test_rejects_arguments():
    with pytest.raises(ValueError):bridge.handle({'action':'account-posture','path':'/etc'})


@pytest.mark.parametrize('field,state',[('','empty'),('!','locked'),('!!','locked'),('*','locked'),('*LK*','locked'),
    (HASH,'usable'),('$6$salt$hash','usable'),('abcdefghijklm','usable'),('x','unreadable'),('NP','unreadable'),('$6$','unreadable')])
def test_password_classification(field,state):
    assert bridge.account_field_state(field)==state


def test_empty_password_in_shadow_or_passwd_fails(target):
    (target['etc']/'shadow').write_text(f'root:{HASH}:1:0:99999:7:::\ndaemon::1:0:99999:7:::\nalice:!:1:0:99999:7:::\n')
    (target['etc']/'passwd').write_text(f'root:x:0:0::/nonexistent-root:/bin/sh\ndaemon:x:1:1::/nonexistent-daemon:/bin/false\nalice:x:{ALICE}:{ALICE}::{target["home"]}:/bin/sh\nbob::1001:1001::/nonexistent:/bin/sh\n')
    result=collect()
    states={a['name']:a['password'] for a in result['accounts']}
    assert states=={'root':'usable','daemon':'empty','alice':'locked','bob':'empty'}
    report={r['rule']:r['state'] for r in posture_accounts.evaluate_accounts(result,time.time())['results']}
    assert report['accounts.no_empty_password']=='fail' and report['accounts.system_no_password']=='fail'


def test_unreadable_shadow_is_incomplete_and_never_passes(target,monkeypatch):
    paths=dict(bridge.ACCOUNT_PATHS,shadow=str(target['etc']/'missing'))
    monkeypatch.setattr(bridge,'ACCOUNT_PATHS',paths)
    result=collect()
    assert result['accounts_complete'] is False and {a['password'] for a in result['accounts']}=={'unreadable'}
    report=posture_accounts.evaluate_accounts(result,time.time())
    assert report['state']=='unknown' and all(r['state']!='pass' for r in report['results'][:3])


def test_missing_shadow_row_is_unreadable(target):
    (target['etc']/'shadow').write_text(f'root:{HASH}:1:0:99999:7:::\n')
    states={a['name']:a['password'] for a in collect()['accounts']}
    assert states['daemon']=='unreadable' and states['alice']=='unreadable'


@pytest.mark.parametrize('line',['+::::::','-bob:::::: ','+nisuser:x:1005:1005::/tmp:/bin/sh','-blocked:x:1006:1006::/tmp:/bin/sh','broken:x:12','bad:x:notanumber:0::/:/bin/sh',f'big:x:{2**32}:0::/:/bin/sh'])
def test_unenumerable_or_malformed_passwd_lines_make_accounts_incomplete(target,line):
    with open(target['etc']/'passwd','a') as handle:handle.write(line+'\n')
    result=collect()
    assert result['accounts_complete'] is False
    assert posture_accounts.evaluate_accounts(result,time.time())['results'][0]['state']!='pass'


def test_malformed_shadow_line_makes_accounts_incomplete(target):
    with open(target['etc']/'shadow','a') as handle:handle.write('short:field\n')
    assert collect()['accounts_complete'] is False


def test_account_bound(target,monkeypatch):
    monkeypatch.setattr(bridge,'ACCOUNT_MAX',2)
    result=collect()
    assert len(result['accounts'])==2 and result['accounts_complete'] is False
    # alice was never inspected, so her authorized_keys coverage is unknown (#2452).
    assert result['keys_complete'] is False and result['key_files']==[]
    report={r['rule']:r['state'] for r in posture_accounts.evaluate_accounts(result,time.time())['results']}
    assert report['keys.file_permissions']=='unknown' and report['keys.strong_algorithms']=='unknown'


def test_skipped_passwd_line_makes_keys_incomplete(target):
    with open(target['etc']/'passwd','a') as handle:handle.write('+nisuser:x:1005:1005::/tmp:/bin/sh\n')
    result=collect()
    assert result['keys_complete'] is False and len(result['key_files'])==1


def test_shadow_gap_leaves_key_coverage_complete(target):
    # Names and homes come from a fully parsed passwd; a password-evidence gap is reported separately.
    (target['etc']/'shadow').write_text('root:x\n')
    result=collect()
    assert result['accounts_complete'] is False and result['keys_complete'] is True and len(result['key_files'])==1


def test_only_the_configured_default_file_is_read(target,monkeypatch):
    (target['home']/'.ssh'/'authorized_keys2').write_text(rsa_blob(1024)+'\n')
    monkeypatch.setattr(bridge,'account_sshd_key_files',lambda:('.ssh/authorized_keys',))
    result=collect()
    assert result['key_files_checked']==['.ssh/authorized_keys'] and result['keys_complete'] is True
    assert [k['bits'] for k in result['key_files'][0]['keys']]==[None,3072] and len(result['key_files'])==1
    monkeypatch.setattr(bridge,'account_sshd_key_files',lambda:('.ssh/authorized_keys2',))
    result=collect()
    assert result['key_files_checked']==['.ssh/authorized_keys2'] and result['key_files'][0]['keys']==[{'type':'ssh-rsa','bits':1024}]


def test_coverage_scope_is_disclosed(target):
    result=collect()
    assert result['key_settings_scope']=='global_sshd_settings'
    assert result['key_files_checked']==['.ssh/authorized_keys','.ssh/authorized_keys2']


@pytest.mark.parametrize('text,value',[('UID_MIN 1000\n',1000),('UID_MIN 0x3e8\n',None),('',None),('UID_MIN\n',None),
    ('UID_MIN 1000\nUID_MIN 2000\n',2000),('  UID_MIN   "1000"\n',1000),('UID_MINIMUM 5\n',None)])
def test_uid_min(text,value):
    assert bridge.account_uid_min(text.encode())==value


def test_missing_login_defs_gives_none(target):
    (target['etc']/'login.defs').unlink()
    result=collect()
    assert result['uid_min'] is None
    report={r['rule']:r['state'] for r in posture_accounts.evaluate_accounts(result,time.time())['results']}
    assert report['accounts.system_no_password']=='unknown'


def test_unreadable_passwd_is_an_error(target):
    (target['etc']/'passwd').unlink()
    result=collect()
    assert result['error']=='passwd_unreadable'
    assert posture_accounts.evaluate_accounts(result,time.time())['state']=='unknown'


def test_writable_key_file_or_directory_is_flagged(target):
    target['keys'].chmod(0o620)
    assert collect()['key_files'][0]['writable_by_others'] is True
    target['keys'].chmod(0o600);(target['home']/'.ssh').chmod(0o777)
    assert collect()['key_files'][0]['writable_by_others'] is True
    (target['home']/'.ssh').chmod(0o700);target['home'].chmod(0o775)
    result=collect()
    assert result['key_files'][0]['writable_by_others'] is True
    report={r['rule']:r['state'] for r in posture_accounts.evaluate_accounts(result,time.time())['results']}
    assert report['keys.file_permissions']=='fail'


def test_foreign_owner_is_flagged(target):
    if ME!=0:pytest.skip('changing ownership needs root')
    os.chown(target['keys'],4242,-1)
    assert collect()['key_files'][0]['owner_ok'] is False


def test_owner_check_uses_the_account_uid(target):
    (target['etc']/'passwd').write_text(f'alice:x:4242:4242::{target["home"]}:/bin/sh\n')
    (target['etc']/'shadow').write_text('alice:!:1:0:99999:7:::\n')
    assert collect()['key_files'][0]['owner_ok']==(ME==0)


def test_weak_and_unassessable_keys(target):
    target['keys'].write_text(f'{rsa_blob(1024)}\nssh-dss AAAA\n')
    result=collect()
    assert result['key_files'][0]['keys']==[{'type':'ssh-rsa','bits':1024},{'type':'ssh-dss','bits':None}]
    report={r['rule']:r['state'] for r in posture_accounts.evaluate_accounts(result,time.time())['results']}
    assert report['keys.strong_algorithms']=='fail'
    target['keys'].write_text('ssh-rsa !!notbase64\nnot a key at all\n')
    result=collect()
    assert result['key_files'][0]['keys']==[{'type':'ssh-rsa','bits':None},{'type':'','bits':None}]
    report={r['rule']:r['state'] for r in posture_accounts.evaluate_accounts(result,time.time())['results']}
    assert report['keys.strong_algorithms']=='unknown'


def test_rsa_certificate_and_options_with_quoted_blanks():
    key=bridge.account_key('cert-authority,principals="a b" '+rsa_blob(4096,cert=True)+' comment')
    assert key=={'type':'ssh-rsa-cert-v01@openssh.com','bits':4096}
    assert bridge.account_key('   # comment') is None and bridge.account_key('') is None
    blob=rsa_blob(2048).split()[1]
    assert bridge.account_rsa_bits('ssh-ed25519',blob) is None  # embedded type must match
    assert bridge.account_rsa_bits('ssh-rsa',rsa_blob(4096,cert=True).split()[1]) is None
    assert bridge.account_rsa_bits('ssh-rsa',base64.b64encode(wire(b'ssh-rsa',b'\x03')).decode()) is None


def test_second_default_file_is_checked(target):
    (target['home']/'.ssh'/'authorized_keys2').write_text(ED25519+'\n')
    (target['home']/'.ssh'/'authorized_keys2').chmod(0o666)
    files=collect()['key_files']
    assert len(files)==2 and files[1]['writable_by_others'] is True


def test_missing_home_or_key_file_is_complete_with_no_entry(target):
    target['keys'].unlink()
    (target['etc']/'passwd').write_text(f'alice:x:{ALICE}:{ALICE}::{target["home"]}:/bin/sh\nghost:x:1002:1002::/does/not/exist:/bin/sh\nrel:x:1003:1003::relative:/bin/sh\n')
    result=collect()
    assert result['key_files']==[] and result['keys_complete'] is True


def test_symlinked_key_file_or_directory_is_incomplete(target,tmp_path):
    real=tmp_path/'elsewhere';real.write_text(ED25519+'\n')
    target['keys'].unlink();target['keys'].symlink_to(real)
    result=collect()
    assert result['keys_complete'] is False and result['key_files']==[]
    assert posture_accounts.evaluate_accounts(result,time.time())['state']!='pass'
    target['keys'].unlink();ssh=target['home']/'.ssh';ssh.rmdir();(tmp_path/'sshdir').mkdir();ssh.symlink_to(tmp_path/'sshdir')
    assert collect()['keys_complete'] is False


def test_symlinked_home_is_resolved(target,tmp_path):
    link=tmp_path/'homelink';link.symlink_to(target['home'])
    (target['etc']/'passwd').write_text(f'alice:x:{ALICE}:{ALICE}::{link}:/bin/sh\n')
    (target['etc']/'shadow').write_text('alice:!:1:0:99999:7:::\n')
    result=collect()
    assert result['keys_complete'] is True and len(result['key_files'])==1


def test_non_regular_key_file_is_incomplete(target):
    target['keys'].unlink();target['keys'].mkdir()
    assert collect()['keys_complete'] is False


def test_oversized_key_file_and_key_count_bounds(target,monkeypatch):
    monkeypatch.setattr(bridge,'ACCOUNT_MAX_KEYS',1)
    assert collect()['keys_complete'] is False
    monkeypatch.setattr(bridge,'ACCOUNT_MAX_KEYS',1000)
    monkeypatch.setattr(bridge,'ACCOUNT_KEY_FILE_LIMIT',10)
    assert collect()['keys_complete'] is False


def test_key_file_count_bound_and_deadline(target,monkeypatch):
    monkeypatch.setattr(bridge,'ACCOUNT_MAX_KEY_FILES',0)
    assert collect()['keys_complete'] is False
    monkeypatch.setattr(bridge,'ACCOUNT_MAX_KEY_FILES',10000)
    monkeypatch.setattr(bridge,'ACCOUNT_DEADLINE',-1)
    result=collect()
    assert result['keys_complete'] is False and result['key_files']==[]


def test_unverified_sshd_key_settings_skip_keys(target,monkeypatch):
    monkeypatch.setattr(bridge,'account_sshd_key_files',lambda:None)
    result=collect()
    assert result['keys_complete'] is False and result['key_files']==[]
    report={r['rule']:r['state'] for r in posture_accounts.evaluate_accounts(result,time.time())['results']}
    assert report['keys.file_permissions']=='unknown' and report['keys.strong_algorithms']=='unknown'


SSHD_DEFAULT='authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2\nauthorizedkeyscommand none\nport 22\n'


@pytest.mark.parametrize('output,code,expected',[
    (SSHD_DEFAULT,0,('.ssh/authorized_keys','.ssh/authorized_keys2')),
    ('authorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand none\n',0,('.ssh/authorized_keys',)),
    ('authorizedkeysfile .ssh/authorized_keys2\nauthorizedkeyscommand none\n',0,('.ssh/authorized_keys2',)),
    ('authorizedkeysfile .ssh/authorized_keys2 .ssh/authorized_keys .ssh/authorized_keys2\nauthorizedkeyscommand none\n',0,('.ssh/authorized_keys2','.ssh/authorized_keys')),
    ('authorizedkeysfile .ssh/authorized_keys /etc/ssh/keys/%u\nauthorizedkeyscommand none\n',0,None),
    ('authorizedkeysfile /etc/ssh/keys/%u\nauthorizedkeyscommand none\n',0,None),
    ('authorizedkeysfile .ssh/authorized_keys\nauthorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys\n',0,None),
    ('authorizedkeysfile none\nauthorizedkeyscommand none\n',0,None),
    ('authorizedkeyscommand none\n',0,None),
    (SSHD_DEFAULT+'authorizedkeysfile .ssh/authorized_keys\n',0,None),
    (SSHD_DEFAULT,255,None)])
def test_sshd_key_settings(monkeypatch,output,code,expected):
    calls=[]
    def fake(args,**kwargs):
        calls.append((args,kwargs));return output,'',code
    monkeypatch.setattr(bridge,'bounded',fake)
    monkeypatch.setattr(Path,'is_file',lambda p:p.as_posix()=='/usr/sbin/sshd')
    assert bridge.account_sshd_key_files()==expected
    [(args,kw)]=calls
    assert args==['/usr/sbin/sshd','-T'] and kw['stdin'] is subprocess.DEVNULL and kw['env']=={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}


def test_sshd_missing_or_failing(monkeypatch):
    monkeypatch.setattr(Path,'is_file',lambda p:False)
    assert bridge.account_sshd_key_files() is None
    monkeypatch.setattr(Path,'is_file',lambda p:True)
    def boom(*a,**k):raise TimeoutError('slow')
    monkeypatch.setattr(bridge,'bounded',boom)
    assert bridge.account_sshd_key_files() is None


def test_writerless_fifo_is_refused_without_blocking(tmp_path):
    fifo=tmp_path/'passwd';os.mkfifo(fifo)
    code=("import sys;sys.path.insert(0,sys.argv[2]);from target import bridge\n"
          "try:bridge.account_read(sys.argv[1],100)\nexcept ValueError:print('refused')\n")
    done=subprocess.run([sys.executable,'-c',code,str(fifo),str(Path(__file__).resolve().parents[1])],capture_output=True,text=True,timeout=10)
    assert done.stdout.strip()=='refused',done.stderr


def test_fifo_key_file_is_incomplete(target):
    target['keys'].unlink();os.mkfifo(target['keys'])
    assert collect()['keys_complete'] is False


def test_collection_performs_no_writes(target,monkeypatch):
    def fail(*a,**k):raise AssertionError('write attempted')
    monkeypatch.setattr(bridge,'atomic',fail)
    real_open=os.open
    def guarded(path,flags,*a,**k):
        assert not flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND),path
        return real_open(path,flags,*a,**k)
    monkeypatch.setattr(os,'open',guarded)
    before={p:p.stat().st_mtime_ns for p in target['etc'].iterdir()}
    collect()
    assert before=={p:p.stat().st_mtime_ns for p in target['etc'].iterdir()}
    assert stat.S_IMODE(target['keys'].stat().st_mode)==0o600
