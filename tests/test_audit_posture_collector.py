"""Read-only audit and logging posture collection through the bridge (#2471, part of #335)."""
import os
import stat
import time

import pytest

from app import posture_audit
from target import bridge

FIELDS=('Id','LoadState','ActiveState','UnitFileState')


def unit(name,load='loaded',active='active',file_state='enabled',unit_id=None):
    return {'Id':unit_id or name,'LoadState':load,'ActiveState':active,'UnitFileState':file_state}


def show(units):
    return '\n\n'.join('\n'.join(f'{key}={u[key]}' for key in FIELDS) for u in units)+'\n'


def default_units(**overrides):
    units={
        'auditd.service':unit('auditd.service'),
        'systemd-journald.service':unit('systemd-journald.service',file_state='static'),
        'rsyslog.service':unit('rsyslog.service'),
        'syslog-ng.service':unit('syslog-ng.service',load='not-found',active='inactive',file_state=''),
        'sysklogd.service':unit('sysklogd.service',load='not-found',active='inactive',file_state=''),
        'syslog.service':unit('syslog.service',unit_id='rsyslog.service'),
    }
    units.update(overrides)
    return [units[name] for name in bridge.AUDIT_UNITS]


class Host:
    """Canned command replies: the reply for a command is (stdout, exit code), or None for a failure."""

    def __init__(self,tmp_path,monkeypatch):
        self.root=tmp_path
        self.binaries={'systemctl','auditctl','systemd-detect-virt'}
        self.replies={
            'systemctl':(show(default_units()),0),
            'auditctl -s':('enabled 1\nfailure 1\npid 812\nrate_limit 0\nbacklog_limit 8192\n',0),
            'auditctl -l':('-w /etc/passwd -p wa -k identity\n-a always,exit -F arch=b64 -S execve -k exec\n',0),
            'systemd-detect-virt --container':('none\n',1),
        }
        self.calls=[]
        systemd=tmp_path/'run/systemd/system';systemd.mkdir(parents=True)
        dirs=tuple(str(tmp_path/folder.lstrip('/')) for folder in bridge.AUDIT_JOURNALD_DIRS)
        monkeypatch.setattr(bridge,'AUDIT_SYSTEMD_DIR',str(systemd))
        monkeypatch.setattr(bridge,'AUDIT_JOURNALD_DIRS',dirs)
        monkeypatch.setattr(bridge,'AUDIT_JOURNAL_DIR',str(tmp_path/'var/log/journal'))
        monkeypatch.setattr(bridge,'audit_binary',lambda name:'/fake/'+name if name in self.binaries else None)
        monkeypatch.setattr(bridge,'audit_command',self.command)
        self.dirs=dirs

    def command(self,args,limit):
        assert args[0].startswith('/fake/')
        self.calls.append(list(args))
        name=os.path.basename(args[0])
        key=name if name=='systemctl' else ' '.join([name,*args[1:]])
        if name=='systemctl':
            assert args[1:4]==['show','--no-pager','--property=Id,LoadState,ActiveState,UnitFileState']
            assert tuple(args[4:])==bridge.AUDIT_UNITS
        return self.replies[key]

    def conf(self,folder_index,relative,text):
        path=os.path.join(self.dirs[folder_index],relative)
        os.makedirs(os.path.dirname(path),exist_ok=True)
        with open(path,'w') as handle:handle.write(text)
        return path

    def journal_dir(self):
        (self.root/'var/log/journal').mkdir(parents=True)


@pytest.fixture
def host(tmp_path,monkeypatch):
    return Host(tmp_path,monkeypatch)


def collect():
    result=bridge.handle({'action':'audit-posture'})
    assert result['version']==1
    assert 0<result['collected_at']<=time.time()
    return result


def evaluate(result):
    return posture_audit.evaluate_audit(result,result['collected_at'])


def states(result):
    return {r['rule']:r['state'] for r in evaluate(result)['results']}


def test_healthy_host_reports_every_field_and_passes(host):
    host.journal_dir()
    result=collect()
    assert 'error' not in result
    assert result['applicable'] is True and result['complete'] is True
    assert result['audit']=={'daemon_active':True,'enabled_at_boot':True,'kernel_enabled':1,'rule_count':2}
    assert result['logging']=={'journald_active':True,'journald_storage':'auto','journal_dir_exists':True,
        'syslog_daemons':[{'name':'rsyslog','active':True},{'name':'syslog-ng','active':False},{'name':'sysklogd','active':False}]}
    report=evaluate(result)
    assert report['state']=='pass' and report['counts']['pass']==5


def test_no_rule_text_or_paths_leave_the_target(host):
    host.conf(0,'journald.conf','[Journal]\nStorage=persistent\n')
    text=repr(collect())
    for secret in ('/etc/passwd','execve','identity','812',str(host.root)):
        assert secret not in text


@pytest.mark.parametrize('args',[{'action':'audit-posture','path':'/etc/shadow'},{'action':'audit-posture','command':'touch /tmp/no'}])
def test_arguments_are_rejected(host,args):
    with pytest.raises(ValueError):bridge.handle(args)
    assert host.calls==[]


def test_missing_auditd_is_a_direct_failure(host):
    host.replies['systemctl']=(show(default_units(**{'auditd.service':unit('auditd.service',load='not-found',active='inactive',file_state='')})),0)
    host.binaries.discard('auditctl')
    result=collect()
    assert result['audit']=={'daemon_active':False,'enabled_at_boot':False,'kernel_enabled':None,'rule_count':None}
    got=states(result)
    assert got['audit.daemon_active']=='fail' and got['audit.enabled_at_boot']=='fail'
    assert got['audit.kernel_enabled']=='unknown' and got['audit.rules_loaded']=='unknown'


@pytest.mark.parametrize('active,load,expected',[('active','loaded',True),('inactive','loaded',False),('failed','loaded',False),
    ('inactive','masked',False),('activating','loaded',None),('deactivating','loaded',None),('reloading','loaded',None),
    ('active','error',None),('active','bad-setting',None),('weird','loaded',None)])
def test_auditd_active_state_mapping(host,active,load,expected):
    host.replies['systemctl']=(show(default_units(**{'auditd.service':unit('auditd.service',load=load,active=active)})),0)
    assert collect()['audit']['daemon_active'] is expected


@pytest.mark.parametrize('file_state,expected',[('enabled',True),('enabled-runtime',True),('disabled',False),('masked',False),
    ('masked-runtime',False),('static',None),('indirect',None),('generated',None),('alias',None),('',None)])
def test_auditd_boot_enablement_mapping(host,file_state,expected):
    host.replies['systemctl']=(show(default_units(**{'auditd.service':unit('auditd.service',file_state=file_state)})),0)
    assert collect()['audit']['enabled_at_boot'] is expected


@pytest.mark.parametrize('status,expected',[('enabled 0\n',0),('enabled 1\n',1),('enabled 2\nfailure 1\n',2),
    ('enabled 3\n',None),('enabled\n',None),('enabled 1 2\n',None),('enabled 1\nenabled 1\n',None),('failure 1\n',None),
    ('enabled one\n',None),('',None)])
def test_kernel_audit_flag_mapping(host,status,expected):
    host.replies['auditctl -s']=(status,0)
    assert collect()['audit']['kernel_enabled']==expected


def test_auditctl_status_failure_is_not_checked(host):
    host.replies['auditctl -s']=('enabled 1\n',1)
    assert collect()['audit']['kernel_enabled'] is None
    host.replies['auditctl -s']=None
    assert collect()['audit']['kernel_enabled'] is None


@pytest.mark.parametrize('listing,code,expected',[('No rules\n',0,0),('-w /etc/shadow -p wa\n',0,1),('-a always,exit -S open\n\n-w /x\n',0,2),
    ('No rules\n',1,None),('garbage\n',0,None),('-w /x\nNo rules\n',0,None),('',0,None)])
def test_rule_count_mapping(host,listing,code,expected):
    host.replies['auditctl -l']=(listing,code)
    result=collect()
    assert result['audit']['rule_count']==expected
    assert 'shadow' not in repr(result)


def test_rule_count_bound(host,monkeypatch):
    monkeypatch.setattr(bridge,'AUDIT_MAX_RULES',2)
    host.replies['auditctl -l']=('-w /a\n-w /b\n-w /c\n',0)
    assert collect()['audit']['rule_count'] is None
    host.replies['auditctl -l']=None
    assert collect()['audit']['rule_count'] is None


def test_disabled_kernel_and_no_rules_fail(host):
    host.replies['auditctl -s']=('enabled 0\n',0);host.replies['auditctl -l']=('No rules\n',0)
    got=states(collect())
    assert got['audit.kernel_enabled']=='fail' and got['audit.rules_loaded']=='fail'


@pytest.mark.parametrize('files,expected',[
    ({},'auto'),
    ({(0,'journald.conf'):'[Journal]\n#Storage=volatile\n'},'auto'),
    ({(0,'journald.conf'):'[Journal]\nStorage=persistent\n'},'persistent'),
    ({(0,'journald.conf'):'[Journal]\n  Storage = volatile  \n'},'volatile'),
    ({(0,'journald.conf'):'[Journal]\nStorage=none\n'},'none'),
    # A key outside [Journal] is not journald's Storage=.
    ({(0,'journald.conf'):'[Other]\nStorage=persistent\n'},'auto'),
    # The first main file found wins; /usr/lib is not read when /etc has one.
    ({(0,'journald.conf'):'[Journal]\n',(3,'journald.conf'):'[Journal]\nStorage=persistent\n'},'auto'),
    ({(3,'journald.conf'):'[Journal]\nStorage=persistent\n'},'persistent'),
    # Drop-ins apply after the main file, sorted by name across directories.
    ({(0,'journald.conf'):'[Journal]\nStorage=persistent\n',(3,'journald.conf.d/10-v.conf'):'[Journal]\nStorage=volatile\n'},'volatile'),
    ({(0,'journald.conf.d/20-p.conf'):'[Journal]\nStorage=persistent\n',(3,'journald.conf.d/10-v.conf'):'[Journal]\nStorage=volatile\n'},'persistent'),
    ({(3,'journald.conf.d/20-p.conf'):'[Journal]\nStorage=persistent\n',(0,'journald.conf.d/10-v.conf'):'[Journal]\nStorage=volatile\n'},'persistent'),
    # A same-named drop-in in /etc masks the vendor one.
    ({(3,'journald.conf.d/50-x.conf'):'[Journal]\nStorage=persistent\n',(0,'journald.conf.d/50-x.conf'):'[Journal]\nStorage=volatile\n'},'volatile'),
    # Only *.conf drop-ins are read.
    ({(0,'journald.conf.d/50-x.conf.bak'):'[Journal]\nStorage=volatile\n'},'auto'),
    # An empty assignment restores the default.
    ({(0,'journald.conf'):'[Journal]\nStorage=persistent\n',(0,'journald.conf.d/z.conf'):'[Journal]\nStorage=\n'},'auto'),
    ({(0,'journald.conf'):'[Journal]\nStorage=Persistent\n'},None),
    ({(0,'journald.conf'):'[Journal]\nStorage=persistent \\\n'},None),
    ({(0,'journald.conf'):'[Journal\nStorage=persistent\n'},None),
    ({(0,'journald.conf'):'[Journal]\nStorage persistent\n'},None),
    ({(0,'journald.conf'):b'[Journal]\nStorage=\xff\n'},None),
])
def test_journald_storage_resolution(host,files,expected):
    for (index,relative),text in files.items():
        path=os.path.join(host.dirs[index],relative);os.makedirs(os.path.dirname(path),exist_ok=True)
        with open(path,'wb') as handle:handle.write(text if isinstance(text,bytes) else text.encode())
    result=collect()
    assert result['logging']['journald_storage']==expected
    assert result['complete'] is (expected is not None)


def test_masked_dropin_is_skipped_and_fifo_is_not_opened(host):
    host.conf(0,'journald.conf','[Journal]\nStorage=persistent\n')
    os.makedirs(os.path.join(host.dirs[0],'journald.conf.d'))
    os.symlink('/dev/null',os.path.join(host.dirs[0],'journald.conf.d/10-v.conf'))
    host.conf(3,'journald.conf.d/10-v.conf','[Journal]\nStorage=volatile\n')
    assert collect()['logging']['journald_storage']=='persistent'
    os.mkfifo(os.path.join(host.dirs[0],'journald.conf.d/20-fifo.conf'))
    result=collect()
    assert result['logging']['journald_storage'] is None and result['complete'] is False
    assert stat.S_ISFIFO(os.stat(os.path.join(host.dirs[0],'journald.conf.d/20-fifo.conf')).st_mode)


def test_oversized_or_too_many_config_files_are_not_checked(host,monkeypatch):
    host.conf(0,'journald.conf','[Journal]\n'+'#'*bridge.AUDIT_CONF_LIMIT+'\nStorage=persistent\n')
    assert collect()['logging']['journald_storage'] is None
    os.remove(os.path.join(host.dirs[0],'journald.conf'))
    monkeypatch.setattr(bridge,'AUDIT_MAX_DROPINS',2)
    for name in ('a','b','c'):host.conf(0,f'journald.conf.d/{name}.conf','[Journal]\n')
    assert collect()['logging']['journald_storage'] is None


def test_journal_directory_must_be_a_directory(host):
    (host.root/'var/log').mkdir(parents=True);(host.root/'var/log/journal').write_text('')
    assert collect()['logging']['journal_dir_exists'] is False


def test_volatile_journal_and_no_syslog_fails_only_with_complete_evidence(host):
    host.conf(0,'journald.conf','[Journal]\nStorage=volatile\n')
    host.replies['systemctl']=(show(default_units(**{
        'rsyslog.service':unit('rsyslog.service',active='inactive',file_state='disabled'),
        'syslog.service':unit('syslog.service',load='not-found',active='inactive',file_state='')})),0)
    result=collect()
    assert result['complete'] is True
    assert states(result)['logging.retained']=='fail'


@pytest.mark.parametrize('alias,complete',[('rsyslog.service',True),('syslog-ng.service',True),('sysklogd.service',True),('busybox-syslogd.service',False)])
def test_foreign_syslog_alias_makes_evidence_incomplete(host,alias,complete):
    host.conf(0,'journald.conf','[Journal]\nStorage=volatile\n')
    host.replies['systemctl']=(show(default_units(**{
        'rsyslog.service':unit('rsyslog.service',active='inactive',file_state='disabled'),
        'syslog.service':unit('syslog.service',unit_id=alias,active='inactive')})),0)
    result=collect()
    assert result['complete'] is complete
    assert states(result)['logging.retained']==('fail' if complete else 'unknown')


def test_unrecognised_syslog_state_is_omitted_and_incomplete(host):
    host.conf(0,'journald.conf','[Journal]\nStorage=volatile\n')
    host.replies['systemctl']=(show(default_units(**{'rsyslog.service':unit('rsyslog.service',active='activating')})),0)
    result=collect()
    assert result['complete'] is False
    assert [d['name'] for d in result['logging']['syslog_daemons']]==['syslog-ng','sysklogd']
    assert states(result)['logging.retained']=='unknown'


def test_unknown_journald_state_is_incomplete(host):
    host.replies['systemctl']=(show(default_units(**{'systemd-journald.service':unit('systemd-journald.service',active='reloading')})),0)
    result=collect()
    assert result['logging']['journald_active'] is None and result['complete'] is False


@pytest.mark.parametrize('reply',[None,('',1),('Id=a\n',0),(show(default_units()[:5]),0),
    (show(default_units()).replace('UnitFileState=enabled','UnitFileStat=enabled',1),0),
    (show(default_units()).replace('LoadState=loaded','LoadState=loaded\nLoadState=loaded',1),0),
    (show(default_units()).replace('Id=auditd.service','auditd.service',1),0)])
def test_unreadable_unit_states_are_not_checked(host,reply):
    host.journal_dir()
    host.replies['systemctl']=reply
    result=collect()
    assert result['complete'] is False
    assert result['audit']['daemon_active'] is None and result['audit']['enabled_at_boot'] is None
    assert result['logging']['journald_active'] is None and result['logging']['syslog_daemons']==[]
    report=evaluate(result)
    assert report['state']=='unknown' and report['counts']['pass']==2  # only the auditctl rules


def test_missing_systemctl_is_not_checked(host):
    host.binaries.discard('systemctl')
    assert collect()['complete'] is False


def test_host_without_systemd_init_is_an_error(host,tmp_path,monkeypatch):
    monkeypatch.setattr(bridge,'AUDIT_SYSTEMD_DIR',str(tmp_path/'absent'))
    result=collect()
    assert result['error']=='systemd_unavailable' and 'audit' not in result
    assert host.calls==[]
    assert evaluate(result)['state']=='unknown'


def test_container_is_not_applicable(host):
    host.replies['systemd-detect-virt --container']=('docker\n',0)
    result=collect()
    assert result['applicable'] is False and 'audit' not in result and 'logging' not in result
    assert evaluate(result)['state']=='not_applicable'


@pytest.mark.parametrize('reply',[None,('',2)])
def test_undetermined_virtualization_still_collects(host,reply):
    host.replies['systemd-detect-virt --container']=reply
    assert collect()['applicable'] is True
    host.binaries.discard('systemd-detect-virt')
    assert collect()['applicable'] is True


def test_unexpected_exception_reports_collection_failed(host,monkeypatch):
    def boom():raise RuntimeError('secret detail')
    monkeypatch.setattr(bridge,'audit_units',boom)
    result=collect()
    assert result['error']=='collection_failed' and 'secret' not in repr(result)
    assert evaluate(result)['state']=='unknown'


def test_real_commands_run_with_fixed_environment(tmp_path,monkeypatch):
    """audit_command runs the fixed binaries through bounded() with a fixed PATH and no stdin."""
    bin_dir=tmp_path/'bin';bin_dir.mkdir()
    units=show(default_units()).replace('\n','\\n')
    scripts={
        'systemctl':f'#!/bin/sh\nprintf "{units}"\n',
        'auditctl':'#!/bin/sh\nif [ "$1" = "-s" ]; then echo "enabled 2"; else echo "No rules"; fi\n[ "$PATH" = "/usr/sbin:/usr/bin:/sbin:/bin" ] || exit 9\n',
        'systemd-detect-virt':'#!/bin/sh\necho none\nexit 1\n',
    }
    for name,body in scripts.items():
        path=bin_dir/name;path.write_text(body);path.chmod(0o755)
    systemd=tmp_path/'run/systemd/system';systemd.mkdir(parents=True)
    monkeypatch.setattr(bridge,'AUDIT_BIN_DIRS',(str(bin_dir),))
    monkeypatch.setattr(bridge,'AUDIT_SYSTEMD_DIR',str(systemd))
    monkeypatch.setattr(bridge,'AUDIT_JOURNALD_DIRS',(str(tmp_path/'etc'),))
    monkeypatch.setattr(bridge,'AUDIT_JOURNAL_DIR',str(tmp_path/'journal'))
    result=collect()
    assert 'error' not in result,result
    assert result['audit']=={'daemon_active':True,'enabled_at_boot':True,'kernel_enabled':2,'rule_count':0}
    assert result['complete'] is True and result['logging']['journald_storage']=='auto'


def test_command_timeout_and_oversize_are_not_checked(tmp_path,monkeypatch):
    bin_dir=tmp_path/'bin';bin_dir.mkdir()
    path=bin_dir/'auditctl';path.write_text('#!/bin/sh\nif [ "$1" = "-s" ]; then sleep 5; else yes -- "-w /x"; fi\n');path.chmod(0o755)
    monkeypatch.setattr(bridge,'AUDIT_BIN_DIRS',(str(bin_dir),))
    monkeypatch.setattr(bridge,'AUDIT_TIMEOUT',1)
    monkeypatch.setattr(bridge,'AUDIT_RULES_LIMIT',4096)
    assert bridge.audit_kernel()==(None,None)


def test_transport_capability_is_read_only():
    from app.transport_capabilities import CAPABILITIES
    capability=CAPABILITIES['audit-posture']
    assert capability.mutates_host is False and capability.category=='inventory'
