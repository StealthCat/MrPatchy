"""Read-only SELinux/AppArmor posture collection through the bridge (#2429, part of #335)."""
import json
import os
import subprocess
import sys
import time

import pytest

from target import bridge

ARGS_REJECTED=({'action':'mac-posture','path':'/etc/shadow'},{'action':'mac-posture','command':'touch /tmp/no'})


@pytest.fixture
def fs(tmp_path,monkeypatch):
    """A fixture root with every MAC path redirected under tmp_path; nothing exists yet."""
    paths={key:str(tmp_path/value.lstrip('/')) for key,value in bridge.MAC_PATHS.items()}
    monkeypatch.setattr(bridge,'MAC_PATHS',paths)

    def write(key,data):
        path=paths[key];os.makedirs(os.path.dirname(path),exist_ok=True)
        with open(path,'wb') as handle:handle.write(data if isinstance(data,bytes) else data.encode())
        return path

    def module():
        os.makedirs(paths['apparmor_module'],exist_ok=True)

    write.module=module
    write.paths=paths
    return write


def apparmor(fs,profiles,flag='Y',lsm='lockdown,capability,landlock,yama,apparmor'):
    fs.module();fs('apparmor_enabled',flag+'\n')
    if lsm is not None:fs('lsm',lsm)
    if profiles is not None:fs('apparmor_profiles',profiles)


def collect():
    result=bridge.handle({'action':'mac-posture'})
    assert result['version']==1 and 'error' not in result
    assert 0<result['collected_at']<=time.time()
    return result


def test_no_framework_reports_both_absent(fs):
    result=collect()
    assert result['selinux']=={'present':False} and result['apparmor']=={'present':False}


@pytest.mark.parametrize('enforce,mode',[('1','enforcing'),('0','permissive'),('1\n','enforcing')])
def test_selinux_runtime_mode_from_selinuxfs(fs,enforce,mode):
    fs('selinux_enforce',enforce);fs('selinux_config','# comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n')
    assert collect()['selinux']=={'present':True,'mode':mode,'config_mode':'enforcing'}


def test_selinux_config_without_selinuxfs_is_runtime_disabled(fs):
    fs('selinux_config','SELINUX=disabled\n')
    assert collect()['selinux']=={'present':True,'mode':'disabled','config_mode':'disabled'}


def test_selinuxfs_without_config_reports_no_configured_mode(fs):
    fs('selinux_enforce','1')
    assert collect()['selinux']=={'present':True,'mode':'enforcing','config_mode':None}


@pytest.mark.parametrize('text,mode',[
    ('SELINUXTYPE=targeted\nSELINUX=permissive\nSELINUX=enforcing\n','permissive'),  # first valid tag wins
    ('SELINUX=Enforcing\n','enforcing'),  # libselinux compares the value case-insensitively
    ('SELINUX=bogus\nSELINUX=disabled\n','disabled'),  # an unknown value is skipped
    (' SELINUX=enforcing\n',None),  # the tag must start the line
    ('#commentenforcing SELINUX=x\n',None),  # a tag inside a line is not read
    ('selinux=enforcing\n',None),  # the tag itself is case-sensitive
    ('SELINUX= enforcing\n',None),
    ('SELINUX=\n',None),
    ('',None),
])
def test_selinux_config_mode_follows_libselinux(fs,text,mode):
    fs('selinux_enforce','0');fs('selinux_config',text)
    assert collect()['selinux']['config_mode']==mode


@pytest.mark.parametrize('value',['2','','enforcing','1 0','-1'])
def test_unexpected_enforce_value_is_not_checked(fs,value):
    fs('selinux_enforce',value);fs('selinux_config','SELINUX=enforcing\n')
    assert collect()['selinux'] is None


def test_unreadable_enforce_is_not_checked(fs):
    os.makedirs(fs.paths['selinux_enforce'])  # reading a directory raises OSError
    assert collect()['selinux'] is None


def test_oversized_enforce_is_not_checked(fs):
    fs('selinux_enforce','1'+' '*bridge.MAC_SMALL_LIMIT)
    assert collect()['selinux'] is None


def test_symlinked_or_oversized_config_has_no_configured_mode(fs,tmp_path):
    fs('selinux_enforce','1')
    target=tmp_path/'elsewhere';target.write_text('SELINUX=enforcing\n')
    os.makedirs(os.path.dirname(fs.paths['selinux_config']),exist_ok=True)
    os.symlink(target,fs.paths['selinux_config'])
    assert collect()['selinux']=={'present':True,'mode':'enforcing','config_mode':None}
    os.unlink(fs.paths['selinux_config'])
    fs('selinux_config','SELINUX=enforcing\n'+'#'*bridge.MAC_CONFIG_LIMIT)
    assert collect()['selinux']=={'present':True,'mode':'enforcing','config_mode':None}


def test_dangling_config_symlink_still_marks_selinux_present(fs,tmp_path):
    os.makedirs(os.path.dirname(fs.paths['selinux_config']),exist_ok=True)
    os.symlink(tmp_path/'missing',fs.paths['selinux_config'])
    assert collect()['selinux']=={'present':True,'mode':'disabled','config_mode':None}


PROFILES=(
    '/usr/sbin/cupsd (enforce)\n'
    '/usr/lib/cups/backend/cups-pdf (enforce)\n'
    'nvidia_modprobe (kill)\n'
    'man_filter (complain)\n'
    'firefox (unconfined)\n'
    'profile with spaces (and parens) (enforce)\n'
)


def test_apparmor_counts_modes_without_names(fs):
    apparmor(fs,PROFILES)
    result=collect()
    assert result['apparmor']=={'present':True,'enabled':True,'enforce':4,'complain':1}
    text=repr(result)
    for leaked in ('cupsd','firefox','nvidia','man_filter','spaces'):assert leaked not in text


def test_apparmor_with_no_profiles_counts_zero(fs):
    apparmor(fs,'')
    assert collect()['apparmor']=={'present':True,'enabled':True,'enforce':0,'complain':0}


def test_apparmor_disabled_parameter(fs):
    apparmor(fs,None,flag='N')
    assert collect()['apparmor']=={'present':True,'enabled':False,'enforce':None,'complain':None}


def test_apparmor_parameter_on_but_not_an_active_lsm_is_disabled(fs):
    apparmor(fs,PROFILES,lsm='lockdown,capability,yama,selinux')
    assert collect()['apparmor']=={'present':True,'enabled':False,'enforce':None,'complain':None}


def test_unreadable_lsm_list_keeps_the_parameter(fs):
    apparmor(fs,'a (enforce)\n',lsm=None)
    assert collect()['apparmor']=={'present':True,'enabled':True,'enforce':1,'complain':0}


@pytest.mark.parametrize('flag',['y','1','','Y Y'])
def test_unexpected_enabled_parameter_is_not_checked(fs,flag):
    apparmor(fs,PROFILES,flag=flag)
    assert collect()['apparmor'] is None


def test_module_without_parameter_is_not_checked(fs):
    fs.module()
    assert collect()['apparmor'] is None


def test_unreadable_profiles_are_not_checked(fs):
    apparmor(fs,None)  # securityfs not mounted or not readable
    assert collect()['apparmor'] is None


@pytest.mark.parametrize('profiles',[
    'a (enforce)\nb (prompt)\n',  # a mode this collector does not interpret
    'a (enforce)\nb\n',  # no mode
    'a (Enforce)\n',
    'a (enforce) \n',
    '(enforce)\n',
])
def test_unrecognised_profile_lines_are_not_checked(fs,profiles):
    apparmor(fs,profiles)
    assert collect()['apparmor'] is None


def test_profile_count_and_size_bounds(fs,monkeypatch):
    apparmor(fs,'a (enforce)\n'*4)
    monkeypatch.setattr(bridge,'MAC_MAX_PROFILES',3)
    assert collect()['apparmor'] is None
    monkeypatch.setattr(bridge,'MAC_MAX_PROFILES',4)
    assert collect()['apparmor']['enforce']==4
    monkeypatch.setattr(bridge,'MAC_PROFILES_LIMIT',len('a (enforce)\n'*4)-1)
    assert collect()['apparmor'] is None


def test_unexpected_failure_reports_an_error_not_status(fs,monkeypatch):
    def boom():raise RuntimeError('boom /secret')
    monkeypatch.setattr(bridge,'mac_apparmor',boom)
    result=bridge.handle({'action':'mac-posture'})
    assert result['error']=='collection_failed' and 'selinux' not in result and 'apparmor' not in result
    assert 'secret' not in repr(result)


@pytest.mark.parametrize('request_body',ARGS_REJECTED)
def test_arguments_are_rejected(fs,request_body):
    with pytest.raises(ValueError):bridge.handle(request_body)


def test_collection_runs_no_command_and_writes_nothing(fs,monkeypatch,tmp_path):
    fs('selinux_enforce','1');fs('selinux_config','SELINUX=enforcing\n');apparmor(fs,PROFILES)
    def forbidden(*args,**kwargs):raise AssertionError('no command may run')
    for name in ('bounded','run'):monkeypatch.setattr(bridge,name,forbidden)
    monkeypatch.setattr(subprocess,'Popen',forbidden)
    real_open=os.open
    def read_only(path,flags,*rest):
        assert flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND)==0
        return real_open(path,flags,*rest)
    monkeypatch.setattr(os,'open',read_only)
    before={p:os.stat(p).st_mtime_ns for p in map(str,tmp_path.rglob('*'))}
    collect()
    assert {p:os.stat(p).st_mtime_ns for p in map(str,tmp_path.rglob('*'))}==before


def test_paths_are_the_fixed_kernel_and_config_locations():
    assert bridge.MAC_PATHS=={
        'selinux_enforce':'/sys/fs/selinux/enforce','selinux_config':'/etc/selinux/config',
        'apparmor_module':'/sys/module/apparmor','apparmor_enabled':'/sys/module/apparmor/parameters/enabled',
        'lsm':'/sys/kernel/security/lsm','apparmor_profiles':'/sys/kernel/security/apparmor/profiles',
    }


def evaluate(evidence):
    posture_mac=pytest.importorskip('app.posture_mac')  # the #2374 rule family, once merged
    return posture_mac.evaluate_mac(evidence,time.time())


@pytest.mark.parametrize('setup,overall',[
    (lambda fs:(fs('selinux_enforce','1'),fs('selinux_config','SELINUX=enforcing\n')),'pass'),
    (lambda fs:apparmor(fs,'a (enforce)\n'),'pass'),
    (lambda fs:apparmor(fs,'a (enforce)\nb (complain)\n'),'fail'),
    (lambda fs:apparmor(fs,'a (enforce)\nb (prompt)\n'),'unknown'),
    (lambda fs:apparmor(fs,None),'unknown'),
    (lambda fs:(fs('selinux_enforce','1'),fs('selinux_config','SELINUX=bogus\n')),'unknown'),
    (lambda fs:fs('selinux_enforce','2'),'unknown'),
    (lambda fs:None,'fail'),  # neither framework present: nothing confines
])
def test_collected_evidence_cross_checks_with_the_rule_family(fs,setup,overall):
    setup(fs)
    assert evaluate(collect())['state']==overall


@pytest.mark.parametrize('key',['selinux_config','selinux_enforce','apparmor_enabled','apparmor_profiles'])
def test_fifo_at_a_fixed_path_does_not_block(fs,key):
    """A FIFO with no writer must be refused, not block the open (native child, short deadline)."""
    fs('selinux_enforce','1');fs('selinux_config','SELINUX=enforcing\n');apparmor(fs,'a (enforce)\n')
    os.unlink(fs.paths[key]);os.mkfifo(fs.paths[key])
    script=('import json,sys;sys.path.insert(0,sys.argv[1]);from target import bridge;'
            'bridge.MAC_PATHS=json.loads(sys.argv[2]);print(json.dumps(bridge.mac_posture()))')
    root=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    done=subprocess.run([sys.executable,'-c',script,root,json.dumps(fs.paths)],capture_output=True,text=True,timeout=10)
    assert done.returncode==0,done.stderr
    result=json.loads(done.stdout)
    if key=='selinux_config':assert result['selinux']=={'present':True,'mode':'enforcing','config_mode':None}
    elif key=='selinux_enforce':assert result['selinux'] is None
    else:assert result['apparmor'] is None
