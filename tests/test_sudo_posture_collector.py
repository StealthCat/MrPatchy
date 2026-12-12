"""Read-only sudoers posture collection through the bridge (#2466, part of #335)."""
import os
import stat
import time

import pytest

from app.posture_sudo import evaluate_sudo
from target import bridge


@pytest.fixture
def fs(tmp_path,monkeypatch):
    """Sudo paths redirected under tmp_path; files are written root-trusted unless the test changes them."""
    paths={key:str(tmp_path/value.lstrip('/')) for key,value in bridge.SUDO_PATHS.items()}
    monkeypatch.setattr(bridge,'SUDO_PATHS',paths)
    monkeypatch.setattr(bridge,'sudo_version',lambda:'1.9.15p5')
    owners={}
    real_trusted=bridge.sudo_trusted

    class Owned:
        """The real file type with the owner and write bits the test assigned (default: root, read-only)."""
        def __init__(self,info):
            uid,writable=owners.get((info.st_dev,info.st_ino),(0,0))
            self.st_mode=stat.S_IFMT(info.st_mode)|stat.S_IRUSR|writable;self.st_uid=uid

    # The fixture runs as any user and umask without chmod; trust uses the assigned owner and bits.
    monkeypatch.setattr(bridge,'sudo_trusted',lambda info:real_trusted(Owned(info)))

    def write(rel,text,writable=0,uid=0):
        path=rel if rel.startswith(str(tmp_path)) else str(tmp_path/rel.lstrip('/'))
        os.makedirs(os.path.dirname(path),exist_ok=True)
        with open(path,'w',encoding='utf-8',newline='\n') as handle:handle.write(text)
        info=os.stat(path);owners[(info.st_dev,info.st_ino)]=(uid,writable)
        return path

    write.root=tmp_path
    write.paths=paths
    return write


def collect():
    result=bridge.handle({'action':'sudo-posture'})
    assert result['version']==1 and 'error' not in result
    assert 0<result['collected_at']<=time.time()
    return result


DEBIAN="""#
# This file MUST be edited with the 'visudo' command as root.
Defaults\tenv_reset
Defaults\tmail_badpass
Defaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
Defaults\tuse_pty
# Defaults:%sudo env_keep += "http_proxy https_proxy ftp_proxy all_proxy no_proxy"
root\tALL=(ALL:ALL) ALL
%sudo\tALL=(ALL:ALL) ALL
@includedir /etc/sudoers.d
"""


def rule(principal,nopasswd,all_commands):
    return {'principal':principal,'nopasswd':nopasswd,'all_commands':all_commands}


def test_absent_sudoers_is_not_applicable(fs):
    result=collect()
    assert result['applicable'] is False and result['defaults']==[] and result['rules']==[]
    assert evaluate_sudo(result,time.time())['state']=='not_applicable'


def test_debian_default_policy_is_complete(fs):
    fs('/etc/sudoers',DEBIAN.replace('/etc/sudoers.d',str(fs.root/'etc/sudoers.d')));fs('/etc/sudoers.d/README','# comments only\n')
    result=collect()
    assert result['applicable'] is True and result['complete'] is True and result['sudo_version']=='1.9.15p5'
    assert result['defaults']==[{'name':'use_pty','negated':False,'value':None}]
    assert result['rules']==[rule('root',False,True),rule('%sudo',False,True)]
    report=evaluate_sudo(result,time.time())
    assert {r['rule']:r['state'] for r in report['results']}=={'sudo.no_nopasswd_all':'pass','sudo.authenticate':'pass','sudo.use_pty':'pass','sudo.logfile':'fail'}


def test_rhel_style_policy_with_legacy_includedir(fs):
    fs('/etc/sudoers',"""Defaults   !visiblepw
Defaults    always_set_home
Defaults    env_keep =  "COLORS DISPLAY HOSTNAME HISTSIZE KDEDIR LS_COLORS"
Defaults    env_keep += "MAIL QTDIR USERNAME LANG LC_ADDRESS LC_CTYPE"
Defaults    secure_path = /sbin:/bin:/usr/sbin:/usr/bin
## Cmnd_Alias NETWORKING = /sbin/route, /sbin/ifconfig
root    ALL=(ALL)       ALL
%wheel  ALL=(ALL)       ALL
# %wheel        ALL=(ALL)       NOPASSWD: ALL
#includedir /etc/sudoers.d
""".replace('/etc/sudoers.d',str(fs.root/'etc/sudoers.d')))
    os.makedirs(fs.root/'etc/sudoers.d')
    result=collect()
    assert result['complete'] is True and result['defaults']==[]
    assert result['rules']==[rule('root',False,True),rule('%wheel',False,True)]


def test_nopasswd_all_in_include_directory_fails(fs):
    fs('/etc/sudoers',DEBIAN.replace('/etc/sudoers.d',str(fs.root/'etc/sudoers.d')))
    fs('/etc/sudoers.d/90-cloud','deploy ALL=(ALL) NOPASSWD:ALL\n')
    result=collect()
    assert result['complete'] is True and rule('deploy',True,True) in result['rules']
    nopasswd=evaluate_sudo(result,time.time())['results'][0]
    assert nopasswd['state']=='fail' and nopasswd['measured']=='deploy'


def test_includedir_skips_names_with_dot_or_tilde(fs):
    fs('/etc/sudoers','@includedir '+str(fs.root/'d')+'\n')
    fs('/d/backup~','a ALL=NOPASSWD: ALL\n');fs('/d/x.dpkg-old','b ALL=NOPASSWD: ALL\n');fs('/d/ok','c ALL=/bin/ls\n')
    assert collect()['rules']==[rule('c',False,False)]


def test_relative_include_resolves_beside_the_including_file(fs):
    fs('/etc/sudoers','@include extra\n');fs('/etc/extra','alice ALL=(root) NOPASSWD: ALL\n')
    result=collect()
    assert result['complete'] is True and result['rules']==[rule('alice',True,True)]


@pytest.mark.parametrize('line,expected',[
    ('alice ALL = NOPASSWD: /bin/ls, ALL',[rule('alice',True,False),rule('alice',True,True)]),
    ('alice ALL = NOPASSWD: /bin/ls, PASSWD: ALL',[rule('alice',True,False),rule('alice',False,True)]),
    ('alice ALL = (root : wheel) NOEXEC: SETENV: NOPASSWD: ALL',[rule('alice',True,True)]),
    ('alice ALL = TIMEOUT=5 CWD=* NOPASSWD: ALL',[rule('alice',True,True)]),
    ('alice ALL = !ALL',[rule('alice',False,False)]),
    ('alice ALL = sha256:0f1e /usr/bin/id, NOPASSWD: ALL',[rule('alice',False,False),rule('alice',True,True)]),
    ('alice web1 = /bin/ls : db1, db2 = NOPASSWD: ALL',[rule('alice',False,False),rule('alice',True,True)]),
    ('alice, %ops, #1001 ALL = NOPASSWD: ALL',[rule('alice,%ops,#1001',True,True)]),
    ('alice ALL = /usr/bin/printf a\\,b\\:c\\=d',[rule('alice',False,False)]),
    ('alice ALL = NOPASSWD: /bin/ls # ALL is not granted',[rule('alice',True,False)]),
    ('alice ALL = NOPASSWD: \\\n    /bin/ls, \\\n    ALL',[rule('alice',True,False),rule('alice',True,True)]),
])
def test_rule_tags_and_commands(fs,line,expected):
    fs('/etc/sudoers',line+'\n')
    result=collect()
    assert result['complete'] is True and result['rules']==expected


def test_command_alias_expansion_including_nested_and_multiple_definitions(fs):
    fs('/etc/sudoers',"""Cmnd_Alias SAFE = /bin/ls, /usr/bin/id : EVERYTHING = INNER
Cmnd_Alias INNER = /bin/true, ALL
alice ALL = NOPASSWD: EVERYTHING
bob ALL = NOPASSWD: SAFE
carol ALL = NOPASSWD: !EVERYTHING
""")
    result=collect()
    assert result['complete'] is True
    assert result['rules']==[rule('alice',True,True),rule('bob',True,False),rule('carol',True,False)]


def test_undefined_alias_is_incomplete_and_never_passes(fs):
    fs('/etc/sudoers','alice ALL = NOPASSWD: MISSING\n')
    result=collect()
    assert result['complete'] is False
    assert evaluate_sudo(result,time.time())['results'][0]['state']=='unknown'


def test_defaults_order_negation_and_logfile_value(fs):
    fs('/etc/sudoers','Defaults logfile = "/var/log/sudo.log", !use_pty\nDefaults use_pty, mailto="root"\nDefaults !!authenticate\n')
    result=collect()
    assert result['defaults']==[{'name':'logfile','negated':False,'value':'/var/log/sudo.log'},{'name':'use_pty','negated':True,'value':None},
        {'name':'use_pty','negated':False,'value':None},{'name':'authenticate','negated':False,'value':None}]
    states={r['rule']:r['state'] for r in evaluate_sudo(result,time.time())['results']}
    assert states=={'sudo.no_nopasswd_all':'pass','sudo.authenticate':'pass','sudo.use_pty':'pass','sudo.logfile':'pass'}


def test_global_authenticate_disabled_fails(fs):
    fs('/etc/sudoers','Defaults !authenticate\n')
    states={r['rule']:r['state'] for r in evaluate_sudo(collect(),time.time())['results']}
    assert states['sudo.authenticate']=='fail'


@pytest.mark.parametrize('scoped',['Defaults:alice !authenticate','Defaults:%wheel env_reset, !authenticate','Defaults>root !authenticate','Defaults!/bin/ls !authenticate'])
def test_scoped_authenticate_negation_is_incomplete(fs,scoped):
    fs('/etc/sudoers',scoped+'\nalice ALL = ALL\n')
    result=collect()
    assert result['complete'] is False and result['defaults']==[]
    assert evaluate_sudo(result,time.time())['results'][0]['state']=='unknown'


def test_harmless_scoped_defaults_stay_complete_and_out_of_scope(fs):
    fs('/etc/sudoers','Defaults:%sudo env_keep += "http_proxy"\nDefaults!/usr/bin/sudoreplay !log_output\nDefaults:alice !use_pty\n')
    result=collect()
    assert result['complete'] is True and result['defaults']==[]


@pytest.mark.parametrize('problem',['missing_include','symlink','world_writable','group_writable','not_root','oversized','escape','unparsable','missing_dir','depth'])
def test_untrusted_or_unknown_policy_is_incomplete(fs,problem):
    target=str(fs.root/'inc')
    if problem=='missing_include':main='@include '+target
    elif problem=='missing_dir':main='@includedir '+str(fs.root/'nodir')
    elif problem=='escape':
        main='@include '+str(fs.root/'host.%h')
        fs('/host.%h','x ALL=ALL\n')  # sudo expands %h; the literal file must not be trusted as the target
    elif problem=='unparsable':main='alice ALL = (root NOPASSWD: ALL'
    elif problem=='depth':
        main='@include '+str(fs.root/'chain0')
        for index in range(bridge.SUDO_MAX_DEPTH+2):fs(f'/chain{index}','@include '+str(fs.root/f'chain{index+1}')+'\n')
        fs(f'/chain{bridge.SUDO_MAX_DEPTH+2}','x ALL=ALL\n')
    else:
        main='@include '+target
        if problem=='symlink':
            fs('/real','x ALL=ALL\n');os.symlink(str(fs.root/'real'),target)
        elif problem=='oversized':fs('/inc','#'*(bridge.SUDO_FILE_LIMIT+1))
        else:fs('/inc','x ALL=ALL\n',writable={'world_writable':stat.S_IWOTH,'group_writable':stat.S_IWGRP}.get(problem,0),uid=1000 if problem=='not_root' else 0)
    fs('/etc/sudoers','root ALL=(ALL) ALL\n'+main+'\n')
    result=collect()
    assert result['applicable'] is True and result['complete'] is False
    assert result['rules'][0]==rule('root',False,True)
    assert evaluate_sudo(result,time.time())['state']=='unknown'


def test_grant_found_before_a_problem_still_fails(fs):
    fs('/etc/sudoers','ops ALL = NOPASSWD: ALL\n@include '+str(fs.root/'missing')+'\n')
    result=collect()
    assert result['complete'] is False and result['rules']==[rule('ops',True,True)]
    assert evaluate_sudo(result,time.time())['results'][0]['state']=='fail'


@pytest.mark.parametrize('name,text,complete',[
    ('nsswitch','passwd: files\nsudoers: files sss\n',False),
    ('nsswitch','sudoers: ldap files\n',False),
    ('nsswitch','sudoers:   files   # local only\n',True),
    ('nsswitch','passwd: files systemd\n',True),
    ('sudo_conf','Plugin sudoers_policy sudoers.so sudoers_file=/opt/sudoers\n',False),
    ('sudo_conf','#Plugin sudoers_policy sudoers.so\nPath askpass /usr/bin/ssh-askpass\n',True),
])
def test_external_rule_sources_make_evidence_incomplete(fs,name,text,complete):
    fs('/etc/sudoers','root ALL=(ALL) ALL\n')
    fs(fs.paths[name],text)
    assert collect()['complete'] is complete


def test_entry_bound_is_incomplete(fs):
    fs('/etc/sudoers','u ALL=/bin/ls\n'*(bridge.SUDO_MAX_ENTRIES+1))
    result=collect()
    assert result['complete'] is False and len(result['rules'])<=bridge.SUDO_MAX_ENTRIES


def test_no_command_text_or_other_defaults_leave_the_target(fs):
    fs('/etc/sudoers','Defaults secure_path="/opt/secret-path", mailto="ops@example.invalid"\nCmnd_Alias PRIVATE = /opt/secret-tool --token abc\nalice ALL = PRIVATE, /usr/local/bin/hidden\n')
    text=repr(collect())
    for leaked in ('secret','example.invalid','token','hidden','PRIVATE'):assert leaked not in text


def test_arguments_are_rejected():
    for request in ({'action':'sudo-posture','path':'/etc/shadow'},{'action':'sudo-posture','command':'id'}):
        with pytest.raises(ValueError):bridge.handle(request)


def test_unexpected_failure_reports_error_without_detail(fs,monkeypatch):
    fs('/etc/sudoers','root ALL=ALL\n')
    def boom(*_args):raise KeyError('internal detail')
    monkeypatch.setattr(bridge,'SudoParser',boom)
    result=bridge.handle({'action':'sudo-posture'})
    assert result['error']=='collection_failed' and 'detail' not in repr(result) and 'rules' not in result


def test_version_parsing(monkeypatch):
    monkeypatch.setattr(bridge.Path,'is_file',lambda self:self.as_posix()=='/usr/bin/sudo')
    monkeypatch.setattr(bridge,'bounded',lambda *a,**k:('Sudo version 1.9.13p3\nSudoers policy plugin version 1.9.13p3\n','',0))
    assert bridge.sudo_version()=='1.9.13p3'
    monkeypatch.setattr(bridge,'bounded',lambda *a,**k:('unexpected\n','',0))
    assert bridge.sudo_version() is None
    monkeypatch.setattr(bridge,'bounded',lambda *a,**k:('Sudo version 1.9.13p3\n','',1))
    assert bridge.sudo_version() is None


def test_capability_is_read_only_inventory():
    from app.transport_capabilities import CAPABILITIES
    capability=CAPABILITIES['sudo-posture']
    assert capability.category=='inventory' and capability.mutates_host is False and capability.transports['ssh'] is True
