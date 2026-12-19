"""Compare bounded, immutable startup inventories; differences are not malware verdicts."""
from . import dhcpd_execute, git_system_config, haproxy_programs, host_lifecycle, ifplugd_init, samba_commands, syslog_ng_programs
import re
from pathlib import PurePosixPath


def path_ok(value):
    return (isinstance(value,str) and 1<len(value)<=4096 and value.startswith('/')
            and not value.startswith('//') and '\x00' not in value
            and str(PurePosixPath(value))==value and '..' not in PurePosixPath(value).parts)


CRON_FILE_JOBS=64
CRON_TOTAL_JOBS=256
CRON_COMMAND_LIMIT=512


CRON_JOB_KEYS=frozenset({'line','schedule','account','command','redacted','command_truncated','stdin'})
CRON_ENVIRONMENT_KEYS=frozenset({'shell','shell_truncated','path','path_truncated'})


def validate_cron(cron):
    """Strictly validate optional parsed crontab jobs reported by newer agents."""
    if not isinstance(cron,dict) or set(cron)!={'format','jobs','unparsed','environment','truncated'} or cron['format'] not in ('system','user'):
        raise ValueError('Invalid cron job inventory')
    if any(type(cron[k]) is not int or cron[k]<0 for k in ('unparsed','environment')) or type(cron['truncated']) is not bool:
        raise ValueError('Invalid cron job inventory')
    jobs=cron['jobs']
    if not isinstance(jobs,list) or len(jobs)>CRON_FILE_JOBS:raise ValueError('Invalid cron job inventory')
    for job in jobs:
        if not isinstance(job,dict) or set(job) not in (CRON_JOB_KEYS,CRON_JOB_KEYS|CRON_ENVIRONMENT_KEYS):raise ValueError('Invalid cron job')
        # Newer agents report the SHELL/PATH the file assigned above the job (None: not set in the file).
        if 'shell' in job and any(type(job[k+'_truncated']) is not bool or (job[k] is not None and (not isinstance(job[k],str) or len(job[k])>CRON_COMMAND_LIMIT or '\x00' in job[k])) for k in ('shell','path')):
            raise ValueError('Invalid cron job')
        if type(job['line']) is not int or job['line']<1 or type(job['redacted']) is not bool or type(job['command_truncated']) is not bool or type(job['stdin']) is not bool:raise ValueError('Invalid cron job')
        if not isinstance(job['schedule'],str) or not 1<=len(job['schedule'])<=400 or not isinstance(job['command'],str) or not 1<=len(job['command'])<=CRON_COMMAND_LIMIT:
            raise ValueError('Invalid cron job')
        if job['account'] is not None and (not isinstance(job['account'],str) or not 1<=len(job['account'])<=33):raise ValueError('Invalid cron job')
        if any('\x00' in job[k] for k in ('schedule','command')):raise ValueError('Invalid cron job')
    return len(jobs)


AT_SPOOL_DIR='/var/spool/cron/atjobs'
AT_COMMAND_LINES=32
AT_KEYS={'queue','job','scheduled_at','running','uid','gid','account','commands','environment','parsed','truncated','redacted'}


def validate_at(at,path):
    """Strictly validate an optional parsed at job reported by newer agents for a spool file."""
    name=path.rsplit('/',1)
    if len(name)!=2 or name[0]!=AT_SPOOL_DIR or not re.fullmatch(r'[a-zA-Z=][0-9a-f]{5}[0-9a-f]{8}',name[1]):raise ValueError('At job outside the at spool')
    if not isinstance(at,dict) or set(at)!=AT_KEYS:raise ValueError('Invalid at job')
    letter=name[1][0]
    if at['queue']!=letter or at['running'] is not (letter=='=') or at['job']!=int(name[1][1:6],16) or at['scheduled_at']!=int(name[1][6:],16)*60:
        raise ValueError('At job does not match its spool file name')
    if any(type(at[k]) is not bool for k in ('running','parsed','truncated','redacted')) or type(at['environment']) is not int or not 0<=at['environment']<=1000000:
        raise ValueError('Invalid at job')
    for key in ('uid','gid'):
        if at[key] is not None and (type(at[key]) is not int or not 0<=at[key]<2**32):raise ValueError('Invalid at job')
    if at['account'] is not None and (not isinstance(at['account'],str) or not re.fullmatch(r'[A-Za-z0-9_.][A-Za-z0-9_.-]{0,31}\$?',at['account'])):raise ValueError('Invalid at job')
    commands=at['commands']
    if not isinstance(commands,list) or len(commands)>AT_COMMAND_LINES or (commands and not at['parsed']) or (at['parsed'] and at['uid'] is None):
        raise ValueError('Invalid at job')
    if any(not isinstance(c,str) or not 1<=len(c)<=CRON_COMMAND_LIMIT or '\x00' in c for c in commands):raise ValueError('Invalid at job')


ANACRONTAB='/etc/anacrontab'
ANACRON_KEYS={'parsed','jobs','environment','settings','unparsed','truncated','redacted'}
ANACRON_JOB_KEYS={'line','period_days','period_name','delay_minutes','identifier','command','command_truncated','redacted','duplicate_of_line'}
ANACRON_PERIODS={'daily':1,'weekly':7,'monthly':30,'yearly':365,'annually':365}


def validate_anacron(anacron,path):
    """Strictly validate optional parsed /etc/anacrontab jobs reported by newer agents."""
    if path!=ANACRONTAB:raise ValueError('Anacron jobs outside /etc/anacrontab')
    if not isinstance(anacron,dict) or set(anacron)!=ANACRON_KEYS:raise ValueError('Invalid anacron jobs')
    if any(type(anacron[k]) is not bool for k in ('parsed','truncated','redacted')) or any(type(anacron[k]) is not int or not 0<=anacron[k]<=1000000 for k in ('environment','unparsed')):
        raise ValueError('Invalid anacron jobs')
    settings=anacron['settings']
    if not isinstance(settings,dict) or set(settings)!={'start_hours_range','random_delay'}:raise ValueError('Invalid anacron settings')
    hours=settings['start_hours_range']
    if hours is not None and (not isinstance(hours,dict) or set(hours)!={'start','end'} or any(type(hours[k]) is not int or not 0<=hours[k]<=24 for k in ('start','end'))):
        raise ValueError('Invalid anacron settings')
    if settings['random_delay'] is not None and (type(settings['random_delay']) is not int or not 0<=settings['random_delay']<=999999):raise ValueError('Invalid anacron settings')
    jobs=anacron['jobs']
    if not isinstance(jobs,list) or len(jobs)>CRON_FILE_JOBS or (not anacron['parsed'] and (jobs or anacron['environment'] or anacron['unparsed'] or anacron['truncated'] or anacron['redacted'] or hours is not None or settings['random_delay'] is not None)):
        raise ValueError('Invalid anacron jobs')
    lines={}
    for job in jobs:
        if not isinstance(job,dict) or set(job)!=ANACRON_JOB_KEYS:raise ValueError('Invalid anacron job')
        if type(job['line']) is not int or job['line']<1 or job['line'] in lines or any(type(job[k]) is not bool for k in ('command_truncated','redacted')):raise ValueError('Invalid anacron job')
        if type(job['delay_minutes']) is not int or not 0<=job['delay_minutes']<=999999:raise ValueError('Invalid anacron job')
        name=job['period_name']
        if name is None:
            if type(job['period_days']) is not int or not 1<=job['period_days']<=99999:raise ValueError('Invalid anacron job')
        elif name not in ANACRON_PERIODS or job['period_days']!=ANACRON_PERIODS[name] or type(job['period_days']) is not int:raise ValueError('Invalid anacron job')
        if not isinstance(job['identifier'],str) or not re.fullmatch(r'[^\s/\x00]{1,255}',job['identifier']):raise ValueError('Invalid anacron job')
        if not isinstance(job['command'],str) or not 1<=len(job['command'])<=CRON_COMMAND_LIMIT or '\x00' in job['command']:raise ValueError('Invalid anacron job')
        duplicate=job['duplicate_of_line']
        if duplicate is not None and (type(duplicate) is not int or lines.get(duplicate)!=job['identifier']):raise ValueError('Invalid anacron job')
        lines[job['line']]=job['identifier']
    return len(jobs)


TCP_WRAPPERS_FILES=('/etc/hosts.allow','/etc/hosts.deny')
TCP_WRAPPERS_KEYS={'parsed','entries','skipped','option_errors','error_line','unconditional_line','aclexec_through_unconditional','commands','truncated','redacted'}
TCP_WRAPPERS_COMMAND_KEYS={'line','option','command','command_truncated','redacted','daemons','clients','matches_every_request','identity_options_ignored','after_runtime_checks'}
TCP_WRAPPERS_RUNTIME=('user','group','umask','linger','keepalive','nice','severity','setenv','rfc931','banners','aclexec')


def _tcpw_line(value):
    return value is None or (type(value) is int and 1<=value<=1000000)


def validate_tcp_wrapper_host(inventory):
    data = inventory['tcp_wrapper_host']
    paths = {e['path'] for e in inventory['entries'] if 'tcp_wrappers' in e}
    if not paths or not isinstance(data, dict) or set(data) not in (
            {'executables', 'limited'}, {'executables', 'limited', 'setup'}):
        raise ValueError('Invalid TCP wrappers host evidence')
    names = data['executables']
    if (type(data['limited']) is not bool or not isinstance(names, list) or len(names) > 32
            or not all(isinstance(n, str) and re.fullmatch(r'[A-Za-z0-9_.+@-]{1,80}', n) for n in names)
            or names != sorted(set(names))):
        raise ValueError('Invalid libwrap observation')
    if 'setup' in data:
        owned = data['setup']
        if 'startup_dpkg' in inventory or (owned is not None and (
                not isinstance(owned, list) or len(owned) > 2
                or not all(isinstance(p, str) and p in paths for p in owned)
                or owned != sorted(set(owned)))):
            raise ValueError('Invalid setup ownership')


def validate_tcp_wrappers(tcpw,path):
    """Strictly validate optional parsed hosts.allow/hosts.deny commands reported by newer agents (#1390)."""
    if path not in TCP_WRAPPERS_FILES:raise ValueError('TCP wrappers commands outside hosts.allow/hosts.deny')
    if not isinstance(tcpw,dict) or set(tcpw)!=TCP_WRAPPERS_KEYS:raise ValueError('Invalid TCP wrappers commands')
    if any(type(tcpw[k]) is not bool for k in ('parsed','aclexec_through_unconditional','truncated','redacted')) or any(type(tcpw[k]) is not int or not 0<=tcpw[k]<=1000000 for k in ('entries','skipped','option_errors')):
        raise ValueError('Invalid TCP wrappers commands')
    if not _tcpw_line(tcpw['error_line']) or not _tcpw_line(tcpw['unconditional_line']) or (tcpw['aclexec_through_unconditional'] and tcpw['unconditional_line'] is None):
        raise ValueError('Invalid TCP wrappers commands')
    commands=tcpw['commands']
    if not isinstance(commands,list) or len(commands)>CRON_FILE_JOBS or (not tcpw['parsed'] and (commands or tcpw['entries'] or tcpw['skipped'] or tcpw['option_errors'] or tcpw['error_line'] or tcpw['unconditional_line'] or tcpw['truncated'] or tcpw['redacted'])):
        raise ValueError('Invalid TCP wrappers commands')
    if tcpw['option_errors']>tcpw['entries'] or (commands and not tcpw['entries']):raise ValueError('Invalid TCP wrappers commands')
    previous=0
    for item in commands:
        if not isinstance(item,dict) or set(item)!=TCP_WRAPPERS_COMMAND_KEYS or item['option'] not in ('spawn','twist','aclexec'):raise ValueError('Invalid TCP wrappers command')
        if type(item['line']) is not int or not previous<=item['line']<=1000000 or item['line']<1 or (tcpw['error_line'] is not None and item['line']>=tcpw['error_line']):raise ValueError('Invalid TCP wrappers command')
        previous=item['line']
        if any(type(item[k]) is not bool for k in ('command_truncated','redacted','matches_every_request')):raise ValueError('Invalid TCP wrappers command')
        if not isinstance(item['command'],str) or not 1<=len(item['command'])<=CRON_COMMAND_LIMIT or '\x00' in item['command']:raise ValueError('Invalid TCP wrappers command')
        for key in ('daemons','clients'):
            tokens=item[key]
            if not isinstance(tokens,list) or len(tokens)>32 or any(not isinstance(t,str) or not 1<=len(t)<=255 or '\x00' in t for t in tokens):raise ValueError('Invalid TCP wrappers command')
        for key,allowed in (('identity_options_ignored',('user','group')),('after_runtime_checks',TCP_WRAPPERS_RUNTIME)):
            names=item[key]
            if not isinstance(names,list) or any(type(n) is not str or n not in allowed for n in names) or len(set(names))!=len(names):raise ValueError('Invalid TCP wrappers command')
    return len(commands)


KDUMP_CONF='/etc/kdump.conf'
KDUMP_KEYS={'parsed','starts','refusals','hooks','extra_bins','truncated','redacted'}
KDUMP_REFUSAL_KEYS={'line','option','code'}
KDUMP_REFUSALS=('unknown_option','deprecated_option','empty_value','duplicate_option','multiple_targets','multiple_mount_targets')
KDUMP_HOOK_KEYS={'line','source','stage','program','args','program_truncated','redacted','on_failure','observations'}
# source -> (stage, args, on_failure, observations that may be reported), in capture order.
KDUMP_HOOKS={'kdump_pre':('pre',[],'skip_dump_and_run_final_action',('value_has_whitespace','relative_path','pre_failure_skips_dump')),
             'core_collector':('dump',None,'dump_failed',('args_rewritten_at_capture',)),
             'kdump_post':('post',['<dump status>'],'warn',('value_has_whitespace','relative_path')),
             'kdump_emergency':('emergency',[],'warn',('value_has_whitespace','relative_path','runs_on_capture_failure'))}


def _kdump_text(value,limit=CRON_COMMAND_LIMIT):
    return isinstance(value,str) and 1<=len(value)<=limit and '\x00' not in value


def validate_kdump(kdump,path):
    """Strictly validate optional parsed /etc/kdump.conf hooks reported by newer agents (#1538)."""
    if path!=KDUMP_CONF:raise ValueError('kdump hooks outside /etc/kdump.conf')
    if not isinstance(kdump,dict) or set(kdump)!=KDUMP_KEYS:raise ValueError('Invalid kdump hooks')
    if any(type(kdump[k]) is not bool for k in ('parsed','truncated','redacted')) or type(kdump['extra_bins']) is not int or not 0<=kdump['extra_bins']<=65536:
        raise ValueError('Invalid kdump hooks')
    refusals,hooks=kdump['refusals'],kdump['hooks']
    if not isinstance(refusals,list) or not isinstance(hooks,list) or len(refusals)>CRON_FILE_JOBS:raise ValueError('Invalid kdump hooks')
    if not kdump['parsed']:
        if kdump['starts'] is not None or refusals or hooks or kdump['extra_bins'] or kdump['truncated'] or kdump['redacted']:raise ValueError('Invalid kdump hooks')
        return 0
    if kdump['starts'] is not (not refusals):raise ValueError('Invalid kdump hooks')
    previous=0
    for item in refusals:
        if not isinstance(item,dict) or set(item)!=KDUMP_REFUSAL_KEYS or item['code'] not in KDUMP_REFUSALS:raise ValueError('Invalid kdump refusal')
        if type(item['line']) is not int or not max(previous,1)<=item['line']<2048 or item['line']==previous:raise ValueError('Invalid kdump refusal')
        if not _kdump_text(item['option'],64):raise ValueError('Invalid kdump refusal')
        previous=item['line']
    if not kdump['starts']:
        if hooks or kdump['extra_bins']:raise ValueError('Invalid kdump hooks')
        return 0
    sources=[item.get('source') if isinstance(item,dict) else None for item in hooks]
    if 'core_collector' not in sources or sources!=[s for s in KDUMP_HOOKS if s in sources]:raise ValueError('Invalid kdump hooks')
    lines=set()
    for item in hooks:
        if set(item)!=KDUMP_HOOK_KEYS:raise ValueError('Invalid kdump hook')
        stage,args,on_failure,allowed=KDUMP_HOOKS[item['source']]
        if item['stage']!=stage or item['on_failure']!=on_failure:raise ValueError('Invalid kdump hook')
        line=item['line']
        if line is None:
            if item['source']!='core_collector':raise ValueError('Invalid kdump hook')
        elif type(line) is not int or not 1<=line<2048 or line in lines:raise ValueError('Invalid kdump hook')
        else:lines.add(line)
        if any(type(item[k]) is not bool for k in ('program_truncated','redacted')) or not _kdump_text(item['program']):raise ValueError('Invalid kdump hook')
        if args is None:
            if not isinstance(item['args'],list) or len(item['args'])>32 or any(not _kdump_text(a) for a in item['args']):raise ValueError('Invalid kdump hook')
        elif item['args']!=args:raise ValueError('Invalid kdump hook')
        names=item['observations']
        if not isinstance(names,list) or any(type(n) is not str or n not in allowed for n in names) or len(set(names))!=len(names):raise ValueError('Invalid kdump hook')
        if item['source']=='kdump_pre' and 'pre_failure_skips_dump' not in names:raise ValueError('Invalid kdump hook')
        if item['source']=='kdump_emergency' and 'runs_on_capture_failure' not in names:raise ValueError('Invalid kdump hook')
    return len(hooks)


REQUEST_KEY_CONF='/etc/request-key.conf'
REQUEST_KEY_DIR='/etc/request-key.d'
REQUEST_KEY_KEYS={'parsed','rules','aborts','universal_abort_line','last_byte_dropped','truncated','redacted'}
REQUEST_KEY_RULE_KEYS={'line','op','type','description','callout_info','pipe','command','command_truncated','redacted',
                       'kernel_upcall','requester_controlled','fails_when_selected','code_runs'}
REQUEST_KEY_ABORT_KEYS={'line','reason','scope','universal'}
REQUEST_KEY_CONTROLLED=('callout_info','description','keysub_payload','stdin_callout_info')
REQUEST_KEY_FAILURES=('program_without_slash','too_many_arguments','missing_macro_name','unsupported_macro','malformed_keysub')
# fgets(4098) and the 64 KiB agent parse limit bound the line count of a parsed file.
REQUEST_KEY_LINES=65536


def request_key_reads(path):
    """Whether /sbin/request-key reads this path by name (drop-ins must also be regular files)."""
    if path==REQUEST_KEY_CONF:return True
    parent,_,name=path.rpartition('/')
    return parent==REQUEST_KEY_DIR and not name.startswith('.') and len(name)>=5 and name.endswith('.conf')


def request_key_dropins(entries):
    """Paths of the captured regular drop-ins /sbin/request-key reads (request-key.conf excluded)."""
    return [e['path'] for e in entries if e.get('kind')=='regular' and e['path']!=REQUEST_KEY_CONF and request_key_reads(e['path'])]


def validate_request_key_order(order,entries):
    """Newer agents report the readdir() order their walk met each captured request-key drop-in (#1632).

    It must name every captured regular drop-in request-key reads exactly once, and nothing else."""
    if not isinstance(order,list) or len(order)>PERSISTENCE_ENTRY_LIMIT or not all(isinstance(p,str) for p in order) or len(set(order))!=len(order):
        raise ValueError('Invalid request-key drop-in order')
    if set(order)!=set(request_key_dropins(entries)):raise ValueError('Invalid request-key drop-in order')


REQUEST_KEY_DPKG_KEYS={'files','search','packages','error'}
REQUEST_KEY_DPKG_FILES=65
REQUEST_KEY_DPKG_OUTPUT=256*1024


def _dpkg_output(value):
    return isinstance(value,str) and len(value)<=REQUEST_KEY_DPKG_OUTPUT and '\x00' not in value


def validate_request_key_rpm(report, entries):
    _validate_file_rpm(report,{e['path'] for e in entries if 'request_key' in e},REQUEST_KEY_DPKG_FILES,'request-key RPM')


def _validate_file_rpm(report,expected,limit,label):
    from . import rpm_provenance
    message = 'Invalid '+label+' evidence'
    if not isinstance(report, dict) or set(report) != REQUEST_KEY_DPKG_KEYS:
        raise ValueError(message)
    if report['error'] is not None:
        _validate_dpkg(report, expected, limit, label)
        return
    searches = report['search']
    if not isinstance(searches, list) or len(searches) != len(expected):
        raise ValueError(message)
    owners = set()
    for path, item in zip(sorted(expected), searches):
        if (not isinstance(item, dict) or set(item) != {'path', 'stdout', 'stderr', 'returncode'}
                or item['path'] != path or item['stderr'] != '' or not _dpkg_output(item['stdout'])
                or len(item['stdout']) > 4096):
            raise ValueError(message)
        parsed = rpm_provenance.parse_owner(**item)
        if not parsed['complete']:
            raise ValueError(message)
        owners.update(parsed['owners'])
    # Validate the common digest envelope independently of the per-path RPM queries.
    empty = {'stdout': '', 'stderr': '', 'returncode': 0}
    _validate_dpkg({**report, 'search': empty}, expected, limit, label)
    packages = report['packages']
    if bool(owners) != (packages is not None) or len(owners) > 128:
        raise ValueError(message)
    if packages is not None:
        for row in packages['stdout'].splitlines():
            fields = row.split('\t')
            if len(fields) != 7 or fields[-1] not in expected or tuple(fields[:2]) not in owners:
                raise ValueError(message)


def validate_request_key_dpkg(report,entries):
    """Newer agents on dpkg hosts report dpkg-query evidence for the request-key files they parsed (#1632).

    ``files`` names every parsed request-key file exactly once with the md5 of the bytes the agent hashed.
    ``search``/``packages`` are raw dpkg-query -S/-W outputs, which app/request_key_provenance parses
    strictly; here only their shape and size are checked. A failed or refused query carries no output."""
    _validate_dpkg(report,{e['path'] for e in entries if 'request_key' in e},REQUEST_KEY_DPKG_FILES,'request-key')


# LVM cascade files (#1599 increment 7): lvm.conf, lvmlocal.conf and at most 64 host-tag files, the limit
# app/lvm_provenance.MAX_FILES applies.
LVM_DPKG_FILES=66


def validate_lvm_dpkg(report,entries):
    """Newer agents on dpkg hosts report the same dpkg-query evidence for every LVM cascade file they
    reduced (``lvm`` entries); app/lvm_provenance classifies it."""
    _validate_dpkg(report,{e['path'] for e in entries if 'lvm' in e},LVM_DPKG_FILES,'LVM')


# autofs (#1375 increment 10): /etc/auto.master, /etc/autofs.conf and /etc/default/autofs, the Debian-family files
# app/autofs_provenance classifies. /etc/sysconfig/autofs is RPM-family and never queried.
AUTOFS_DPKG_PATHS=('/etc/auto.master','/etc/autofs.conf','/etc/default/autofs')
AUTOFS_DPKG_FILES=len(AUTOFS_DPKG_PATHS)


def validate_autofs_dpkg(report,entries):
    """Newer agents on dpkg hosts report the same dpkg-query evidence for every regular autofs file they parsed or
    reduced (the master map and the selection files); app/autofs_provenance classifies it."""
    expected={e['path'] for e in entries if e['path'] in AUTOFS_DPKG_PATHS and ('autofs' in e or 'autofs_config' in e)}
    _validate_dpkg(report,expected,AUTOFS_DPKG_FILES,'autofs')


# Reduced /etc/lighttpd/**/*.conf files (#1603 increment 6), the limit app/lighttpd_provenance.MAX_FILES applies.
LIGHTTPD_DPKG_FILES=128


def validate_lighttpd_dpkg(report,entries):
    """Newer agents on dpkg hosts report the same dpkg-query evidence for every lighttpd configuration file
    they reduced (``lighttpd`` entries); app/lighttpd_provenance classifies it."""
    _validate_dpkg(report,{e['path'] for e in entries if 'lighttpd' in e},LIGHTTPD_DPKG_FILES,'lighttpd')


# syslog-ng files (#1570 increment 11): every reduced /etc/syslog-ng file and the two option files, at most
# app/syslog_ng_provenance.MAX_FILES.
SYSLOG_NG_DPKG_FILES=256


def validate_syslog_ng_dpkg(report,entries):
    """Newer agents on dpkg hosts report the same dpkg-query evidence for every syslog-ng file they reduced
    (``syslog_ng`` and ``syslog_ng_options`` entries); app/syslog_ng_provenance classifies it."""
    _validate_dpkg(report,{e['path'] for e in entries if 'syslog_ng' in e or 'syslog_ng_options' in e},SYSLOG_NG_DPKG_FILES,'syslog-ng')


def _validate_dpkg(report,expected,max_files,label):
    message=f'Invalid {label} package evidence'
    if not isinstance(report,dict) or set(report)!=REQUEST_KEY_DPKG_KEYS:raise ValueError(message)
    files=report['files']
    if not isinstance(files,list) or not files or len(files)>PERSISTENCE_ENTRY_LIMIT:raise ValueError(message)
    paths=[]
    for item in files:
        if not isinstance(item,dict) or set(item)!={'path','md5'} or not isinstance(item['path'],str) or not isinstance(item['md5'],str) or not re.fullmatch('[a-f0-9]{32}',item['md5']):
            raise ValueError(message)
        paths.append(item['path'])
    if len(set(paths))!=len(paths) or set(paths)!=expected:raise ValueError(message)
    error=report['error']
    if error is not None:
        if error not in ('query_failed','too_many_files') or report['search'] is not None or report['packages'] is not None:raise ValueError(message)
        if (error=='too_many_files')!=(len(files)>max_files):raise ValueError(message)
        return
    if len(files)>max_files:raise ValueError(message)
    search=report['search'];packages=report['packages']
    if not isinstance(search,dict) or set(search)!={'stdout','stderr','returncode'} or not _dpkg_output(search['stdout']) or not _dpkg_output(search['stderr']) or search['returncode'] not in (0,1) or type(search['returncode']) is not int:
        raise ValueError(message)
    if packages is not None and (not isinstance(packages,dict) or set(packages)!={'stdout','returncode'} or not _dpkg_output(packages['stdout']) or packages['returncode'] not in (0,1) or type(packages['returncode']) is not int):
        raise ValueError(message)


def _request_key_pattern(value):
    return isinstance(value,str) and 1<=len(value)<=256 and '\x00' not in value


def validate_request_key(report,path):
    """Strictly validate an optional parsed request-key configuration file reported by newer agents (#1632)."""
    if not request_key_reads(path):raise ValueError('request-key rules outside files request-key reads')
    if not isinstance(report,dict) or set(report)!=REQUEST_KEY_KEYS:raise ValueError('Invalid request-key rules')
    if any(type(report[k]) is not bool for k in ('parsed','last_byte_dropped','truncated','redacted')):raise ValueError('Invalid request-key rules')
    rules,aborts,first=report['rules'],report['aborts'],report['universal_abort_line']
    if not isinstance(rules,list) or not isinstance(aborts,list) or len(rules)>CRON_FILE_JOBS or len(aborts)>CRON_FILE_JOBS:raise ValueError('Invalid request-key rules')
    if not report['parsed']:
        if rules or aborts or first is not None or report['last_byte_dropped'] or report['truncated'] or report['redacted']:raise ValueError('Invalid request-key rules')
        return 0
    if first is not None and (type(first) is not int or not 1<=first<=REQUEST_KEY_LINES):raise ValueError('Invalid request-key rules')
    lines=set();universal=[]
    for item in aborts:
        if not isinstance(item,dict) or set(item)!=REQUEST_KEY_ABORT_KEYS or item['reason'] not in ('line_too_long','syntax_error'):raise ValueError('Invalid request-key abort')
        if type(item['line']) is not int or not 1<=item['line']<=REQUEST_KEY_LINES or item['line'] in lines or type(item['universal']) is not bool:raise ValueError('Invalid request-key abort')
        scope=item['scope']
        if not isinstance(scope,list) or len(scope)>(0 if item['reason']=='line_too_long' else 4) or any(not _request_key_pattern(p) for p in scope):raise ValueError('Invalid request-key abort')
        if item['reason']=='line_too_long' and not item['universal']:raise ValueError('Invalid request-key abort')
        lines.add(item['line'])
        if item['universal']:universal.append(item['line'])
    # The first universal abort line is always recorded, even when the abort list itself is truncated.
    if universal and first!=min(universal):raise ValueError('Invalid request-key rules')
    if not universal and first is not None and (not report['truncated'] or len(aborts)<CRON_FILE_JOBS or first in lines):raise ValueError('Invalid request-key rules')
    for item in rules:
        if not isinstance(item,dict) or set(item)!=REQUEST_KEY_RULE_KEYS:raise ValueError('Invalid request-key rule')
        if type(item['line']) is not int or not 1<=item['line']<=REQUEST_KEY_LINES or item['line'] in lines:raise ValueError('Invalid request-key rule')
        lines.add(item['line'])
        if any(not _request_key_pattern(item[k]) for k in ('op','type','description','callout_info')):raise ValueError('Invalid request-key rule')
        if any(type(item[k]) is not bool for k in ('pipe','command_truncated','redacted','kernel_upcall')):raise ValueError('Invalid request-key rule')
        if not isinstance(item['command'],str) or len(item['command'])>CRON_COMMAND_LIMIT or '\x00' in item['command']:raise ValueError('Invalid request-key rule')
        names=item['requester_controlled']
        if not isinstance(names,list) or names!=sorted(set(names)) or any(n not in REQUEST_KEY_CONTROLLED for n in names) or ('stdin_callout_info' in names)!=item['pipe']:raise ValueError('Invalid request-key rule')
        failure=item['fails_when_selected']
        if failure is not None and failure not in REQUEST_KEY_FAILURES:raise ValueError('Invalid request-key rule')
        expected='never' if not item['kernel_upcall'] else 'fails_when_selected' if failure else 'on_matching_request'
        if item['code_runs']!=expected:raise ValueError('Invalid request-key rule')
    return len(rules)


CLAMAV_FILES={'/etc/clamav/clamd.conf':'clamd','/etc/clamav/freshclam.conf':'freshclam','/etc/freshclam.conf':'freshclam'}
CLAMAV_INSTANCE_DIR='/etc/clamd.d'


def clamav_tool(path):
    """'clamd' or 'freshclam' for a parsed ClamAV file: the Debian files, the RPM /etc/freshclam.conf, or an
    RPM clamd@<instance> file /etc/clamd.d/<instance>.conf (#1607). None for every other path."""
    tool=CLAMAV_FILES.get(path)
    if tool:return tool
    parent,_,name=path.rpartition('/')
    return 'clamd' if parent==CLAMAV_INSTANCE_DIR and name.endswith('.conf') and len(name)>len('.conf') else None


def clamav_unit_name(path):
    units = {'/etc/clamav/clamd.conf': 'clamav-daemon.service',
             '/etc/clamav/freshclam.conf': 'clamav-freshclam.service',
             '/etc/freshclam.conf': 'clamav-freshclam.service'}
    match = re.fullmatch(r'/etc/clamd\.d/([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})\.conf', path)
    return 'clamd@' + match[1] + '.service' if match else units.get(path)


def clamav_instance(path):
    """The clamd@ instance name an RPM /etc/clamd.d/<instance>.conf belongs to, else None."""
    parent,_,name=path.rpartition('/')
    return name[:-len('.conf')] if parent==CLAMAV_INSTANCE_DIR and clamav_tool(path)=='clamd' else None
CLAMAV_KEYS={'parsed','accepted','error','values','redacted'}
CLAMAV_VALUE_KEYS={'line','value','truncated','redacted'}
CLAMAV_REASONS=('example_config','missing_argument','missing_closing_quote','empty_argument','unknown_option',
                'incorrect_argument_format','parser_crash')
CLAMAV_COMMANDS=('VirusEvent','OnUpdateExecute','on-update-execute','OnErrorExecute','on-error-execute',
                 'OnOutdatedExecute','on-outdated-execute')
CLAMAV_KEPT={'clamd':('VirusEvent','User'),
             'freshclam':('OnUpdateExecute','on-update-execute','OnErrorExecute','on-error-execute',
                          'OnOutdatedExecute','on-outdated-execute','DatabaseOwner','user','daemon')}
CLAMAV_VALUE_LIMIT=256
# fgets(1024) chunks of the 1 MiB inventory limit bound the line number.
CLAMAV_LINES=1024*1024


def validate_clamav(report,path):
    """Strictly validate an optional parsed clamd.conf, clamd.d instance or freshclam.conf reported by newer agents (#1607)."""
    tool=clamav_tool(path)
    if tool is None:raise ValueError('ClamAV options outside the parsed configuration files')
    if not isinstance(report,dict) or set(report)!=CLAMAV_KEYS:raise ValueError('Invalid ClamAV options')
    if any(type(report[k]) is not bool for k in ('parsed','accepted','redacted')):raise ValueError('Invalid ClamAV options')
    values,error=report['values'],report['error']
    if not isinstance(values,dict):raise ValueError('Invalid ClamAV options')
    if not report['parsed']:
        if report['accepted'] or error is not None or values or report['redacted']:raise ValueError('Invalid ClamAV options')
        return 0
    if report['accepted']!=(error is None):raise ValueError('Invalid ClamAV options')
    if error is not None:
        if not isinstance(error,dict) or set(error)!={'line','reason'} or error['reason'] not in CLAMAV_REASONS:raise ValueError('Invalid ClamAV error')
        if type(error['line']) is not int or not 1<=error['line']<=CLAMAV_LINES:raise ValueError('Invalid ClamAV error')
    redacted=False
    for name,item in values.items():
        if name not in CLAMAV_KEPT[tool]:raise ValueError('ClamAV option not retained by agents')
        if not isinstance(item,dict) or set(item)!=CLAMAV_VALUE_KEYS:raise ValueError('Invalid ClamAV option')
        limit=CRON_COMMAND_LIMIT if name in CLAMAV_COMMANDS else CLAMAV_VALUE_LIMIT
        if type(item['line']) is not int or not 1<=item['line']<=CLAMAV_LINES:raise ValueError('Invalid ClamAV option')
        if error is not None and item['line']>=error['line']:raise ValueError('Invalid ClamAV option')
        if not isinstance(item['value'],str) or len(item['value'])>limit or '\x00' in item['value']:raise ValueError('Invalid ClamAV option')
        if type(item['truncated']) is not bool or type(item['redacted']) is not bool:raise ValueError('Invalid ClamAV option')
        if item['redacted'] and name not in CLAMAV_COMMANDS:raise ValueError('Invalid ClamAV option')
        redacted=redacted or item['redacted']
    if redacted!=report['redacted']:raise ValueError('Invalid ClamAV options')
    if len({item['line'] for item in values.values()})!=len(values):raise ValueError('Invalid ClamAV options')
    return sum(name in CLAMAV_COMMANDS for name in values)


AUTOFS_NSS='/etc/nsswitch.conf'


def validate_autofs_nss(data,path):
    if path!=AUTOFS_NSS or not isinstance(data,dict):raise ValueError('Invalid automount source file')
    if data.get('state')=='reported':
        names=data.get('sources')
        if (set(data)!={'state','sources'} or not isinstance(names,list) or not 1<=len(names)<=16
                or any(n not in ('files','yp','nis','ldap','nisplus','hesiod','sss') for n in names)):
            raise ValueError('Invalid automount sources')
    elif set(data)!={'state'} or data.get('state') not in ('default','unsupported','binary','over_limit'):
        raise ValueError('Invalid automount source state')


AUTOFS_MASTER='/etc/auto.master'
AUTOFS_KEYS={'text','error'}
AUTOFS_TEXT_LIMIT=65536


def validate_autofs(autofs,path):
    """Strictly validate the optional bounded master-map text (#1375). Map paths are never observed."""
    if path!=AUTOFS_MASTER:raise ValueError('autofs master map outside /etc/auto.master')
    if not isinstance(autofs,dict) or set(autofs)!=AUTOFS_KEYS:raise ValueError('Invalid autofs master map')
    text,error=autofs['text'],autofs['error']
    if error is not None:
        if error not in ('over_limit','binary') or text is not None:raise ValueError('Invalid autofs master map')
        return 0
    if not isinstance(text,str) or len(text)>AUTOFS_TEXT_LIMIT or '\x00' in text or any(ord(c)>0xFF for c in text):raise ValueError('Invalid autofs master map')
    return 1


# autofs master-map selection inputs (#1375 increment 6): the agent reduces autofs.conf and the service
# environment file to the lines app/autofs_program_maps.select_master_map reads. Every line must be one of
# the reduced forms; anything else (another setting, a comment, a secret) is rejected.
AUTOFS_CONF='/etc/autofs.conf'
AUTOFS_ENVIRONMENT_FILES=('/etc/default/autofs','/etc/sysconfig/autofs')
AUTOFS_CONFIG_ERRORS=('over_limit','binary','not_utf8')
AUTOFS_OVER_LIMIT_LINE='#'*255
_AUTOFS_SECTION=re.compile(r'\[[ \t]*[A-Za-z0-9_./-]+[ \t]*\][ \t]*')
_AUTOFS_VALUE=re.compile(r'[^\s"\'#\\$`]+')


def _autofs_config_line(line,setting,environment):
    if line in ('','[',AUTOFS_OVER_LIMIT_LINE,setting,setting+'=') or _AUTOFS_SECTION.fullmatch(line):return True
    if environment and line in ('OPTIONS','OPTIONS='):return True
    key,sep,value=line.partition('=')
    return bool(sep) and key.lower()==setting.lower() and bool(_AUTOFS_VALUE.fullmatch(value))


def validate_autofs_config(report,path):
    """Strictly validate reduced autofs.conf or autofs environment-file text (#1375 increment 6)."""
    if path!=AUTOFS_CONF and path not in AUTOFS_ENVIRONMENT_FILES:raise ValueError('autofs configuration outside its files')
    if not isinstance(report,dict) or set(report)!=AUTOFS_KEYS:raise ValueError('Invalid autofs configuration')
    text,error=report['text'],report['error']
    if error is not None:
        if error not in AUTOFS_CONFIG_ERRORS or text is not None:raise ValueError('Invalid autofs configuration')
        return 0
    if type(text) is not str or len(text)>AUTOFS_TEXT_LIMIT or '\x00' in text or any(0xd800<=ord(c)<=0xdfff for c in text):
        raise ValueError('Invalid autofs configuration')
    environment=path!=AUTOFS_CONF
    setting='MASTER_MAP_NAME' if environment else 'master_map_name'
    if not all(_autofs_config_line(line,setting,environment) for line in text.split('\n')):raise ValueError('Invalid autofs configuration line')
    return 1


# ifplugd defaults (#1377 increment 5): the agent reduces /etc/default/ifplugd, line for line, to the
# assignments app/ifplugd_init and app/ifplugd_hotplug read. Every line must be empty, the "!" placeholder,
# a value-keeping assignment whose canonical value parses back completely, or a presence-only "NAME=".
# Anything else (a comment, another variable, a value of a presence-only variable) is rejected.
IFPLUGD_DEFAULTS='/etc/default/ifplugd'
IFPLUGD_DEFAULTS_ERRORS=('over_limit','binary','not_utf8')
IFPLUGD_VALUE_NAMES=frozenset(('INTERFACES','HOTPLUG_INTERFACES','ARGS','IFPLUGD','DAEMON'))
IFPLUGD_PRESENCE_NAMES=frozenset(('IFS','PATH','ENV','CDPATH','INTERFACE','ACTION'))
_IFPLUGD_ARGS_NAME=re.compile(r'ARGS_[A-Za-z0-9_]*')


def _ifplugd_defaults_line(line):
    if line in ('','!'):return True
    name,sep,value=line.partition('=')
    if not sep:return False
    if name in IFPLUGD_PRESENCE_NAMES:return value==''
    if name not in IFPLUGD_VALUE_NAMES and not _IFPLUGD_ARGS_NAME.fullmatch(name):return False
    _,rest=ifplugd_init._value(value)
    return rest==''


def validate_ifplugd_defaults(report,path):
    """Strictly validate the reduced /etc/default/ifplugd (#1377 increment 5)."""
    if path!=IFPLUGD_DEFAULTS:raise ValueError('ifplugd defaults outside /etc/default/ifplugd')
    if not isinstance(report,dict) or set(report)!={'text','error'}:raise ValueError('Invalid ifplugd defaults')
    text,error=report['text'],report['error']
    if error is not None:
        if error not in IFPLUGD_DEFAULTS_ERRORS or text is not None:raise ValueError('Invalid ifplugd defaults')
        return
    if type(text) is not str or '\x00' in text or any(0xd800<=ord(c)<=0xdfff for c in text) or len(text.encode('utf-8'))>65536:
        raise ValueError('Invalid ifplugd defaults')
    lines=text.split('\n')
    if len(lines)>4096 or not all(_ifplugd_defaults_line(line) for line in lines):raise ValueError('Invalid ifplugd defaults line')


# Dovecot (#1620): the agent reduces every regular file under /etc/dovecot to the statement stream
# app/dovecot_services reads. Only section headers, include patterns and the global/service keys the
# contract evaluates keep values; every other value is dropped by the agent.
DOVECOT_DIR='/etc/dovecot'
# Packaged protocol includes (#1620 increment 4), which the stock Debian/Ubuntu dovecot.conf includes with
# `!include_try /usr/share/dovecot/protocols.d/*.protocol`; reduced the same way.
DOVECOT_PROTOCOLS_DIR='/usr/share/dovecot/protocols.d'
DOVECOT_DIRS=(DOVECOT_DIR,DOVECOT_PROTOCOLS_DIR)
DOVECOT_KEYS={'parsed','statements','truncated','dropped'}
DOVECOT_KEPT_KEYS=frozenset(('protocols','default_internal_user','default_login_user','libexec_dir','executable',
                             'user','group','drop_priv_before_exec','process_min_avail','protocol','chroot'))
DOVECOT_STATEMENT_KEYS={'error':{'line','op'},'close':{'line','op'},'include':{'line','op','optional','pattern'},
                        'open':{'line','op','kind','name'},'set':{'line','op','key','value','file','redacted'}}
DOVECOT_STATEMENTS=2000
DOVECOT_LINES=1024*1024
DOVECOT_VALUE=1024


def _dovecot_text(value,limit=DOVECOT_VALUE):
    return isinstance(value,str) and len(value)<=limit and '\x00' not in value and '\n' not in value and '\r' not in value


def validate_dovecot(report,path):
    """Strictly validate one file's Dovecot statement stream."""
    if not any(path.startswith(d+'/') for d in DOVECOT_DIRS):raise ValueError('Dovecot statements outside the Dovecot directories')
    if not isinstance(report,dict) or set(report)!=DOVECOT_KEYS:raise ValueError('Invalid Dovecot statements')
    if type(report['parsed']) is not bool or type(report['truncated']) is not bool or type(report['dropped']) is not int or not 0<=report['dropped']<=DOVECOT_LINES:
        raise ValueError('Invalid Dovecot statements')
    items=report['statements']
    if not isinstance(items,list) or len(items)>DOVECOT_STATEMENTS or (not report['parsed'] and (items or report['truncated'] or report['dropped'])):
        raise ValueError('Invalid Dovecot statements')
    last=0
    for item in items:
        if not isinstance(item,dict) or item.get('op') not in DOVECOT_STATEMENT_KEYS or set(item)!=DOVECOT_STATEMENT_KEYS[item['op']]:
            raise ValueError('Invalid Dovecot statement')
        if type(item['line']) is not int or not last<item['line']<=DOVECOT_LINES:raise ValueError('Invalid Dovecot statement')
        last=item['line']
        if item['op']=='include' and (type(item['optional']) is not bool or not _dovecot_text(item['pattern']) or not item['pattern'].strip()):
            raise ValueError('Invalid Dovecot include')
        if item['op']=='open' and (not isinstance(item['kind'],str) or not re.fullmatch('[A-Za-z0-9_-]{1,128}',item['kind']) or (item['name'] is not None and not _dovecot_text(item['name']))):
            raise ValueError('Invalid Dovecot section')
        if item['op']=='set':
            if not isinstance(item['key'],str) or not re.fullmatch('[A-Za-z0-9_/-]{1,128}',item['key']) or type(item['file']) is not bool or type(item['redacted']) is not bool:
                raise ValueError('Invalid Dovecot setting')
            kept=item['value'] is not None
            if kept and (item['key'] not in DOVECOT_KEPT_KEYS or item['file'] or not _dovecot_text(item['value'])):raise ValueError('Invalid Dovecot setting')
            if item['redacted'] and (not kept or item['key']!='executable'):raise ValueError('Invalid Dovecot setting')


# strongSwan swanctl (#1624): the agent reduces every regular *.conf file under /etc/swanctl and
# /etc/strongswan/swanctl to the statement stream app/strongswan_updown reads. Section names, include
# patterns and setting keys are kept; only updown values keep their text, every other value is dropped.
SWANCTL_DIRS=('/etc/swanctl','/etc/strongswan/swanctl')
# strongswan.conf (#1624 increment 5): reduced the same way, keeping only load and load_modular values, so the
# view can decide whether charon loads the updown plugin; Debian /etc/strongswan.conf and /etc/strongswan.d,
# RPM /etc/strongswan/strongswan.conf and /etc/strongswan/strongswan.d.
STRONGSWAN_CONF_FILES=('/etc/strongswan.conf','/etc/strongswan/strongswan.conf')
STRONGSWAN_CONF_DIRS=('/etc/strongswan.d','/etc/strongswan/strongswan.d')
STRONGSWAN_CONF_KEPT=frozenset({'load','load_modular'})
SWANCTL_KEYS={'parsed','statements','truncated','dropped'}
SWANCTL_STATEMENT_KEYS={'error':{'line','op','code'},'close':{'line','op'},'include':{'line','op','pattern'},
                        'open':{'line','op','name'},'set':{'line','op','key','value','redacted'}}
SWANCTL_ERRORS=('syntax','unterminated_quote','escape_sequence')
SWANCTL_STATEMENTS=2000
SWANCTL_LINES=1024*1024+1
SWANCTL_NAME=1024


def strongswan_conf_reads(path):
    return path in STRONGSWAN_CONF_FILES or (path.endswith('.conf') and any(path.startswith(d+'/') for d in STRONGSWAN_CONF_DIRS))


def swanctl_reads(path):
    return strongswan_conf_reads(path) or (path.endswith('.conf') and any(path.startswith(d+'/') for d in SWANCTL_DIRS))


def _swanctl_text(value,limit=SWANCTL_NAME):
    return isinstance(value,str) and len(value)<=limit and '\x00' not in value


def validate_swanctl(report,path):
    """Strictly validate one file's swanctl statement stream."""
    if not swanctl_reads(path):raise ValueError('strongSwan statements outside the swanctl configuration')
    if not isinstance(report,dict) or set(report)!=SWANCTL_KEYS:raise ValueError('Invalid strongSwan statements')
    # Agents before #1680 also counted the value of the setting that hit the statement cap, so a truncated
    # file can report one more dropped value than statements; the view still blocks on truncated files.
    if type(report['parsed']) is not bool or type(report['truncated']) is not bool or type(report['dropped']) is not int or not 0<=report['dropped']<=SWANCTL_STATEMENTS+report['truncated']:
        raise ValueError('Invalid strongSwan statements')
    items=report['statements']
    if not isinstance(items,list) or len(items)>SWANCTL_STATEMENTS or (not report['parsed'] and (items or report['truncated'] or report['dropped'])):
        raise ValueError('Invalid strongSwan statements')
    kept=STRONGSWAN_CONF_KEPT if strongswan_conf_reads(path) else frozenset({'updown'})
    last=1
    for index,item in enumerate(items):
        if not isinstance(item,dict) or item.get('op') not in SWANCTL_STATEMENT_KEYS or set(item)!=SWANCTL_STATEMENT_KEYS[item['op']]:
            raise ValueError('Invalid strongSwan statement')
        if type(item['line']) is not int or not last<=item['line']<=SWANCTL_LINES:raise ValueError('Invalid strongSwan statement')
        last=item['line']
        op=item['op']
        if op=='error':
            # Lexing gaps make strongSwan drop the whole file, so they are the only statement; a syntax gap ends the file.
            if item['code'] not in SWANCTL_ERRORS or index!=len(items)-1 or (item['code']!='syntax' and len(items)!=1) or report['truncated']:
                raise ValueError('Invalid strongSwan error')
        # An empty pattern is reported as-is: strongSwan ignores it and keeps loading the file (#1680).
        if op=='include' and not _swanctl_text(item['pattern']):raise ValueError('Invalid strongSwan include')
        if op=='open' and not _swanctl_text(item['name']):raise ValueError('Invalid strongSwan section')
        if op=='set':
            if not _swanctl_text(item['key']) or type(item['redacted']) is not bool:raise ValueError('Invalid strongSwan setting')
            if item['key'] in kept:
                if not _swanctl_text(item['value'],CRON_COMMAND_LIMIT):raise ValueError('Invalid strongSwan value')
            elif item['value'] is not None or item['redacted']:raise ValueError('strongSwan value not retained by agents')
    return len(items)


# Legacy strongSwan ipsec.conf (#1624 increment 8): the agent reduces /etc/ipsec.conf, /etc/strongswan/ipsec.conf
# and every regular *.conf file under /etc/ipsec.d and /etc/strongswan/ipsec.d (never private/) to the statement
# stream app/strongswan_ipsec_conf reads. Section keywords and names, include patterns and setting keys are kept;
# only auto, also, left, right, leftfirewall, rightfirewall, leftupdown and rightupdown values keep their text.
IPSEC_CONF_FILES=('/etc/ipsec.conf','/etc/strongswan/ipsec.conf')
IPSEC_CONF_DIRS=('/etc/ipsec.d','/etc/strongswan/ipsec.d')
IPSEC_CONF_KEPT=frozenset({'auto','also','left','right','leftfirewall','rightfirewall'})
IPSEC_CONF_COMMANDS=frozenset({'leftupdown','rightupdown'})
IPSEC_CONF_STATEMENT_KEYS={'error':{'line','op','code','indented','at'},'set':{'line','op','key','value','redacted'},
                           **{op:{'line','op','args'} for op in ('include','conn','ca','config')}}
IPSEC_CONF_ERRORS=('syntax','unterminated_quote')
IPSEC_CONF_WORD=re.compile('[^ \t\r\n#="]+')


def ipsec_conf_reads(path):
    if path in IPSEC_CONF_FILES:return True
    return any(path.startswith(d+'/') and path.endswith('.conf') and not path.startswith(d+'/private/') for d in IPSEC_CONF_DIRS)


def validate_ipsec_host(inventory):
    import ipaddress
    from .strongswan_provenance import config_path
    host = inventory['ipsec_host']
    paths = {e['path'] for e in inventory['entries'] if e['kind']=='regular' and config_path(e['path'])}
    required = {'daemons','uid','limited','local'}
    if not paths or not isinstance(host, dict) or set(host) not in (required, required | {'rpm'}):
        raise ValueError('Invalid IPsec host evidence')
    daemons, uid, local = host['daemons'], host['uid'], host['local']
    if (type(host['limited']) is not bool or not isinstance(daemons,list) or len(daemons)>4
            or any(name not in ('charon','charon-systemd','starter','pluto') for name in daemons)
            or daemons!=sorted(set(daemons)) or (uid is not None and (type(uid) is not int
            or not 0<=uid<=0xffffffff or not {'charon','charon-systemd'}.intersection(daemons)))):
        raise ValueError('Invalid IPsec daemon evidence')
    if local is not None:
        candidates = set()
        for row in inventory['entries']:
            for item in row.get('ipsec_conf',{}).get('statements',[]):
                if item.get('op')=='set' and item.get('key') in ('left','right'):
                    for address in (item.get('value') or '').split(','):
                        try:
                            candidates.add(str(ipaddress.ip_address(address.strip())))
                        except ValueError:
                            continue
        if (not candidates or len(candidates)>256 or not isinstance(local,list) or len(local)>len(candidates)
                or any(not isinstance(x,str) or x not in candidates for x in local) or local!=sorted(set(local))):
            raise ValueError('Unexpected local address evidence')
    records = host.get('rpm')
    if ('rpm' in host and 'startup_dpkg' in inventory) or (records is not None and (
            not isinstance(records,dict) or len(records)>512 or set(records)-paths or any(
                v is not None and (not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)) for v in records.values()))):
        raise ValueError('Invalid IPsec RPM ownership')


def validate_ipsec_conf(report,path):
    """Strictly validate one legacy ipsec.conf file's statement stream."""
    if not ipsec_conf_reads(path):raise ValueError('ipsec.conf statements outside the legacy IPsec configuration')
    if not isinstance(report,dict) or set(report)!=SWANCTL_KEYS:raise ValueError('Invalid ipsec.conf statements')
    if type(report['parsed']) is not bool or type(report['truncated']) is not bool or type(report['dropped']) is not int or not 0<=report['dropped']<=SWANCTL_STATEMENTS:
        raise ValueError('Invalid ipsec.conf statements')
    items=report['statements']
    if not isinstance(items,list) or len(items)>SWANCTL_STATEMENTS or (not report['parsed'] and (items or report['truncated'] or report['dropped'])):
        raise ValueError('Invalid ipsec.conf statements')
    last=0
    for index,item in enumerate(items):
        if not isinstance(item,dict) or item.get('op') not in IPSEC_CONF_STATEMENT_KEYS or set(item)!=IPSEC_CONF_STATEMENT_KEYS[item['op']]:
            raise ValueError('Invalid ipsec.conf statement')
        # Statements are separated by newlines, so each starts on a later line than the one before.
        if type(item['line']) is not int or not last<item['line']<=SWANCTL_LINES:raise ValueError('Invalid ipsec.conf statement')
        last=item['line']
        op=item['op']
        if op=='error':
            # starter rejects the configuration at the first error, so it ends the file; a lexing gap is the whole file.
            if item['code'] not in IPSEC_CONF_ERRORS or index!=len(items)-1 or (item['code']!='syntax' and len(items)!=1) or report['truncated']:
                raise ValueError('Invalid ipsec.conf error')
            # 'at' is the line starter reports: a stray '=' in an indented value can follow a multi-line string.
            if type(item['indented']) is not bool or type(item['at']) is not int or not item['line']<=item['at']<=SWANCTL_LINES or \
                    ((item['code']!='syntax' or not item['indented']) and item['at']!=item['line']):
                raise ValueError('Invalid ipsec.conf error')
        elif op=='set':
            # A key is one unquoted word, as starter reads it.
            if not _swanctl_text(item['key']) or not IPSEC_CONF_WORD.fullmatch(item['key']) or type(item['redacted']) is not bool:raise ValueError('Invalid ipsec.conf setting')
            if item['key'] in IPSEC_CONF_COMMANDS:
                if not _swanctl_text(item['value'],CRON_COMMAND_LIMIT):raise ValueError('Invalid ipsec.conf value')
            elif item['key'] in IPSEC_CONF_KEPT:
                if not _swanctl_text(item['value']) or item['redacted']:raise ValueError('Invalid ipsec.conf value')
            elif item['value'] is not None or item['redacted']:raise ValueError('ipsec.conf value not retained by agents')
        else:
            args=item['args']
            if not isinstance(args,list) or not args or not all(_swanctl_text(a) for a in args):raise ValueError('Invalid ipsec.conf section')
            if (op in ('conn','ca') and len(args)!=1) or (op=='config' and args!=['setup']):raise ValueError('Invalid ipsec.conf section')
    return len(items)


# lighttpd (#1603): the agent reduces every regular *.conf file under /etc/lighttpd to the token stream
# app/lighttpd_commands reads. Keys, references, operators, conditionals and integers are kept; strings only
# where the contract reads them, every other string is a 'drop' marker carrying no value.
LIGHTTPD_DIR='/etc/lighttpd'
LIGHTTPD_KEYS={'parsed','tokens','truncated','dropped','redacted'}
# server.username/server.groupname NSS lookups (#1603 increment 5), as target/agent.py lighttpd_accounts reports them.
LIGHTTPD_ACCOUNT_KEYS=('server.username','server.groupname')
LIGHTTPD_ACCOUNTS=16
LIGHTTPD_ACCOUNT_NAME=256
LIGHTTPD_ID_MAX=2**32-2
LIGHTTPD_EXPRESSION_OPS=('=','+=',':=','+','(',',','=>','==','!=','=~','!~','=^','=$')
LIGHTTPD_TOKENS=4000
LIGHTTPD_STRING=1024
LIGHTTPD_LINES=1024*1024+1
LIGHTTPD_OPS=frozenset(('=>','+=',':=','==','!=','=~','!~','=^','=$')+tuple('=+(){}[],'))
LIGHTTPD_ERRORS=('unterminated_string','bad_conditional')
_LIGHTTPD_WORD=re.compile(r'[A-Za-z_][A-Za-z0-9_.\-]{0,255}')
_LIGHTTPD_COND=re.compile(r'\$[A-Z_]{1,63}')


def lighttpd_reads(path):
    return path.startswith(LIGHTTPD_DIR+'/') and path.endswith('.conf')


def lighttpd_account_names(tokens):
    """The literal names a file assigns to server.username/server.groupname with = or := and no '+' continuation,
    exactly as target/agent.py lighttpd_account_names selects them for NSS lookup."""
    users=[];groups=[]
    for index in range(len(tokens)-2):
        (k0,v0,_),(k1,v1,_),(k2,v2,_)=tokens[index][:3],tokens[index+1][:3],tokens[index+2][:3]
        if k0!='word' or v0 not in LIGHTTPD_ACCOUNT_KEYS or k1!='op' or v1 not in ('=',':=') or k2!='str':continue
        if index and tokens[index-1][0]=='op' and tokens[index-1][1] in LIGHTTPD_EXPRESSION_OPS:continue
        if index+3<len(tokens) and list(tokens[index+3][:2])==['op','+']:continue
        if not 0<len(v2)<=LIGHTTPD_ACCOUNT_NAME or ':' in v2 or not v2.isprintable():continue
        names=users if v0=='server.username' else groups
        if v2 not in names:names.append(v2)
    return users,groups


def _lighttpd_accounts(report):
    """Only the literal server.username/server.groupname names the file's own tokens assign may be looked up, so no
    other passwd/group entry leaves the host. Lookups cut short report nothing, so no name reads as missing."""
    if 'accounts' not in report:return
    accounts=report['accounts']
    if not report['parsed'] or report['truncated'] or any(t[0] in ('error','char') for t in report['tokens']):
        raise ValueError('lighttpd accounts without evaluated tokens')
    if not isinstance(accounts,dict) or set(accounts)!={'passwd','group','complete'} or type(accounts['complete']) is not bool:raise ValueError('Invalid lighttpd accounts')
    passwd,table=accounts['passwd'],accounts['group']
    if not isinstance(passwd,dict) or not isinstance(table,dict) or len(passwd)>LIGHTTPD_ACCOUNTS or len(table)>LIGHTTPD_ACCOUNTS:raise ValueError('Invalid lighttpd accounts')
    if not accounts['complete'] and (passwd or table):raise ValueError('Invalid lighttpd accounts')
    users,groups=lighttpd_account_names(report['tokens'])
    if not set(passwd)<=set(users) or not set(table)<=set(groups):raise ValueError('lighttpd account not assigned by this file')
    def number(value):return type(value) is int and 0<=value<=LIGHTTPD_ID_MAX
    for entry in passwd.values():
        if not isinstance(entry,list) or len(entry)!=2 or not all(number(v) for v in entry):raise ValueError('Invalid lighttpd accounts')
    if not all(number(v) for v in table.values()):raise ValueError('Invalid lighttpd accounts')


def validate_lighttpd(report,path):
    """Strictly validate one file's lighttpd token stream."""
    if not lighttpd_reads(path):raise ValueError('lighttpd tokens outside /etc/lighttpd')
    if not isinstance(report,dict) or set(report)-{'accounts'}!=LIGHTTPD_KEYS:raise ValueError('Invalid lighttpd tokens')
    if any(type(report[k]) is not bool for k in ('parsed','truncated','redacted')) or type(report['dropped']) is not int or not 0<=report['dropped']<=LIGHTTPD_TOKENS:
        raise ValueError('Invalid lighttpd tokens')
    items=report['tokens']
    if not isinstance(items,list) or len(items)>LIGHTTPD_TOKENS or (not report['parsed'] and (items or report['truncated'] or report['dropped'] or report['redacted'])):
        raise ValueError('Invalid lighttpd tokens')
    last=1;dropped=0
    for index,item in enumerate(items):
        if not isinstance(item,list) or len(item)!=3:raise ValueError('Invalid lighttpd token')
        kind,value,line=item
        if type(line) is not int or not 1<=line<=LIGHTTPD_LINES:raise ValueError('Invalid lighttpd token')
        start=line-value.count('\n') if kind=='str' and isinstance(value,str) else line
        if start<last:raise ValueError('Invalid lighttpd token')
        last=line
        if kind in ('error','char'):
            # A lexing gap rejects the whole file, so it is the only token.
            if len(items)!=1 or report['truncated'] or report['dropped'] or report['redacted']:raise ValueError('Invalid lighttpd error')
            if kind=='error' and value not in LIGHTTPD_ERRORS:raise ValueError('Invalid lighttpd error')
            if kind=='char' and (not isinstance(value,str) or len(value)!=1 or not value.isprintable() or value.isspace() or
                                 value in '"#$=+(){}[],' or value.isdigit() or _LIGHTTPD_WORD.match(value)):raise ValueError('Invalid lighttpd error')
        elif kind=='str':
            if not isinstance(value,str) or len(value)>LIGHTTPD_STRING or '\x00' in value or value.endswith('\\'):raise ValueError('Invalid lighttpd string')
        elif kind=='drop':
            if value is not None:raise ValueError('lighttpd value not retained by agents')
            dropped+=1
        elif kind=='int':
            if type(value) is not int or not 0<=value<10**18:raise ValueError('Invalid lighttpd integer')
        elif kind=='word':
            if not isinstance(value,str) or not _LIGHTTPD_WORD.fullmatch(value):raise ValueError('Invalid lighttpd word')
        elif kind=='cond':
            if not isinstance(value,str) or not _LIGHTTPD_COND.fullmatch(value):raise ValueError('Invalid lighttpd conditional')
        elif kind=='op':
            if value not in LIGHTTPD_OPS:raise ValueError('Invalid lighttpd operator')
        else:raise ValueError('Invalid lighttpd token')
    if dropped!=report['dropped']:raise ValueError('Invalid lighttpd dropped count')
    _lighttpd_accounts(report)
    return len(items)


# LVM2 program settings (#1599): agents parse /etc/lvm/lvm.conf and lvmlocal.conf and keep only the reduced
# tree app/lvm_commands evaluates (target/agent.py parse_lvm_conf).
LVM_FILES=('/etc/lvm/lvm.conf','/etc/lvm/lvmlocal.conf')
# Host-tag files /etc/lvm/lvm_<tag>.conf (#1599 increment 4) carry the same reduced tree. Agents list
# /etc/lvm one level deep for them while no custom path overlaps it.
LVM_TAG_ROOT='/etc/lvm'
_LVM_TAG_NAME=re.compile(r'lvm_([A-Za-z0-9._+-]+)\.conf')


def lvm_tag_file(path):
    match=_LVM_TAG_NAME.fullmatch(path[len(LVM_TAG_ROOT)+1:]) if isinstance(path,str) and path.startswith(LVM_TAG_ROOT+'/') else None
    return match is not None and not match.group(1).startswith('-') and match.group(1) not in ('.','..')


def lvm_reads(path):
    return path in LVM_FILES or lvm_tag_file(path)


LVM_KEYS={'parsed','error','sections','inexact','nodename'}
LVM_SETTINGS={'global':('thin_check_executable','thin_dump_executable','thin_repair_executable','cache_check_executable',
                        'cache_dump_executable','cache_repair_executable','vdo_format_executable','fsadm_executable',
                        'lvmlockctl_kill_command','tags'),
              'dmeventd':('executable','mirror_library','raid_library','snapshot_library','thin_library','vdo_library',
                          'thin_command','vdo_command','tags')}
LVM_REASONS=('nul_byte','invalid_utf8','unterminated_string','expected_value','unexpected_token','empty_section_identifier','nesting_limit')
LVM_LINES=1024*1024
LVM_VALUES=64
LVM_TAGS=64


def _lvm_text(value,limit):
    return isinstance(value,str) and len(value)<=limit and '\x00' not in value


def _lvm_values(values):
    if not isinstance(values,list) or not 1<=len(values)<=LVM_VALUES:raise ValueError('Invalid LVM value')
    for item in values:
        if not isinstance(item,list) or len(item)!=2:raise ValueError('Invalid LVM value')
        kind,value=item
        if kind=='string':ok=_lvm_text(value,CRON_COMMAND_LIMIT)
        elif kind=='int':ok=type(value) is int and -(1<<63)<=value<(1<<64)
        elif kind=='float':ok=isinstance(value,str) and 1<=len(value)<=64 and re.fullmatch(r'[0-9.+-]+',value) is not None
        elif kind=='empty_array':ok=value is None and len(values)==1
        else:ok=False
        if not ok:raise ValueError('Invalid LVM value')


def _lvm_assignments(items,allowed):
    if not isinstance(items,list) or len(items)>len(allowed):raise ValueError('Invalid LVM section')
    keys=[]
    for item in items:
        if not isinstance(item,dict) or set(item)!={'key','values'} or item['key'] not in allowed:raise ValueError('LVM value not retained by agents')
        if item['values'] is not None or item['key']!='tags' or 'hosttags' in allowed or 'host_list' in allowed:_lvm_values(item['values'])
        keys.append(item['key'])
    if len(set(keys))!=len(keys):raise ValueError('Duplicate LVM value')


def validate_lvm(report,path):
    """Strictly validate the reduced LVM configuration tree reported by newer agents (#1599)."""
    if not lvm_reads(path):raise ValueError('LVM settings outside /etc/lvm')
    if not isinstance(report,dict) or set(report)!=LVM_KEYS or type(report['parsed']) is not bool:raise ValueError('Invalid LVM settings')
    if report['nodename'] is not None and not (_lvm_text(report['nodename'],255) and report['nodename']):raise ValueError('Invalid LVM node name')
    inexact=report['inexact'];sections=report['sections'];error=report['error']
    if not isinstance(inexact,list) or len(inexact)>LVM_VALUES or not all(_lvm_text(i,600) and i for i in inexact):raise ValueError('Invalid LVM inexact values')
    if not isinstance(sections,list):raise ValueError('Invalid LVM settings')
    if not report['parsed']:
        if not isinstance(error,dict) or set(error)!={'reason','line'} or error['reason'] not in LVM_REASONS:raise ValueError('Invalid LVM error')
        if error['reason'] in ('nul_byte','invalid_utf8'):
            if error['line'] is not None:raise ValueError('Invalid LVM error')
        elif type(error['line']) is not int or not 1<=error['line']<=LVM_LINES:raise ValueError('Invalid LVM error')
        if sections or inexact:raise ValueError('Rejected LVM configuration retains settings')
        return 0
    if error is not None or len(sections)>3:raise ValueError('Invalid LVM settings')
    keys=[]
    for section in sections:
        if not isinstance(section,dict) or section.get('key') not in ('global','dmeventd','tags'):raise ValueError('LVM section not retained by agents')
        keys.append(section['key'])
        if section['key']=='tags':
            if set(section)!={'key','values','tags'}:raise ValueError('Invalid LVM tags')
            _lvm_assignments(section['values'],('hosttags',))
            tags=section['tags']
            if not isinstance(tags,list) or len(tags)>LVM_TAGS:raise ValueError('Invalid LVM tags')
            names=[]
            for tag in tags:
                if not isinstance(tag,dict) or set(tag)!={'key','values'} or not _lvm_text(tag['key'],255) or not tag['key']:raise ValueError('Invalid LVM tag')
                names.append(tag['key'])
                if not isinstance(tag['values'],list) or len(tag['values'])>2:raise ValueError('Invalid LVM tag')
                _lvm_assignments(tag['values'],('host_list','host_filter'))
            if len(set(names))!=len(names):raise ValueError('Duplicate LVM tag')
        else:
            if set(section)!={'key','values'}:raise ValueError('Invalid LVM section')
            _lvm_assignments(section['values'],LVM_SETTINGS[section['key']])
    if len(set(keys))!=len(keys):raise ValueError('Duplicate LVM section')
    return sum(len(s['values']) for s in sections if s['key']!='tags')


# PostgreSQL (#1597): the agent reduces every regular file under /etc/postgresql to the statement stream
# app/postgresql_commands reads. Include directives and the settings the contract evaluates keep values;
# other assignments are dropped and counted, syntax errors keep only their line.
POSTGRESQL_DIR='/etc/postgresql'
# postgresql.auto.conf in a Debian-family cluster data directory (#1597, target/agent.py postgresql_clusters).
POSTGRESQL_DATA_ROOT='/var/lib/postgresql'
POSTGRESQL_AUTO_CONF=re.compile(r'/var/lib/postgresql/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}/postgresql\.auto\.conf')
# RPM-family data directories (#1597 increment 5, target/agent.py postgresql_rpm_clusters): only
# postgresql.conf and postgresql.auto.conf in /var/lib/pgsql/data or /var/lib/pgsql/<version>/data.
POSTGRESQL_RPM_ROOT='/var/lib/pgsql'
POSTGRESQL_RPM_FILE=re.compile(r'/var/lib/pgsql/(?:[0-9]{1,3}(?:\.[0-9]{1,2})?/)?data/postgresql(?:\.auto)?\.conf')
POSTGRESQL_KEYS={'parsed','statements','truncated','dropped'}
POSTGRESQL_STATEMENT_KEYS={'error':{'line','op'},'include':{'line','op','directive','value'},
                           'set':{'line','op','name','value','redacted'}}
POSTGRESQL_COMMANDS=frozenset(('archive_command','restore_command','recovery_end_command','archive_cleanup_command',
                               'ssl_passphrase_command'))
POSTGRESQL_KEPT=frozenset(POSTGRESQL_COMMANDS|{'shared_preload_libraries','session_preload_libraries','local_preload_libraries',
                                               'archive_mode','wal_level','ssl','ssl_passphrase_command_supports_reload',
                                               'archive_library','data_directory','dynamic_library_path'})
POSTGRESQL_INCLUDES=('include','include_if_exists','include_dir')
POSTGRESQL_STATEMENTS=2000
POSTGRESQL_LINES=1024*1024+1
POSTGRESQL_VALUE=4096
POSTGRESQL_LISTING=256
POSTGRESQL_ENTRY_KINDS=('file','dir','other','unstatable')


def _postgresql_value(value):
    return isinstance(value,str) and len(value)<=POSTGRESQL_VALUE


def validate_postgresql(report,path):
    """Strictly validate one file's PostgreSQL statement stream."""
    if not path.startswith(POSTGRESQL_DIR+'/') and not POSTGRESQL_AUTO_CONF.fullmatch(path) and not POSTGRESQL_RPM_FILE.fullmatch(path):
        raise ValueError('PostgreSQL statements outside /etc/postgresql and cluster data-directory configuration')
    if not isinstance(report,dict) or set(report)!=POSTGRESQL_KEYS:raise ValueError('Invalid PostgreSQL statements')
    if type(report['parsed']) is not bool or type(report['truncated']) is not bool or type(report['dropped']) is not int or not 0<=report['dropped']<=POSTGRESQL_LINES:
        raise ValueError('Invalid PostgreSQL statements')
    items=report['statements']
    if not isinstance(items,list) or len(items)>POSTGRESQL_STATEMENTS or (not report['parsed'] and (items or report['truncated'] or report['dropped'])):
        raise ValueError('Invalid PostgreSQL statements')
    last=0;errors=0
    for item in items:
        op=item.get('op') if isinstance(item,dict) else None
        expected=POSTGRESQL_STATEMENT_KEYS.get(op)
        if expected is None or set(item)!=(expected|{'listing'} if op=='include' and item.get('directive')=='include_dir' else expected):
            raise ValueError('Invalid PostgreSQL statement')
        # guc-file.l accepts at most one statement per line.
        if type(item['line']) is not int or not last<item['line']<=POSTGRESQL_LINES:raise ValueError('Invalid PostgreSQL statement')
        last=item['line']
        if op=='error':
            errors+=1
            if errors>100:raise ValueError('Invalid PostgreSQL statement')
        elif op=='include':
            if item['directive'] not in POSTGRESQL_INCLUDES or not _postgresql_value(item['value']):raise ValueError('Invalid PostgreSQL include')
            if 'listing' in item and item['listing'] is not None:
                listing=item['listing']
                if not isinstance(listing,dict) or set(listing)!={'state','entries'} or listing['state'] not in ('present','absent','unreadable'):
                    raise ValueError('Invalid PostgreSQL directory listing')
                entries=listing['entries']
                if not isinstance(entries,list) or len(entries)>POSTGRESQL_LISTING or (listing['state']!='present' and entries):
                    raise ValueError('Invalid PostgreSQL directory listing')
                names=set()
                for entry in entries:
                    if not isinstance(entry,dict) or set(entry)!={'name','kind'} or entry['kind'] not in POSTGRESQL_ENTRY_KINDS:
                        raise ValueError('Invalid PostgreSQL directory entry')
                    name=entry['name']
                    if not isinstance(name,str) or not 0<len(name)<=255 or '/' in name or '\x00' in name or name in ('.','..') or name in names:
                        raise ValueError('Invalid PostgreSQL directory entry')
                    names.add(name)
        else:
            if item['name'] not in POSTGRESQL_KEPT or not _postgresql_value(item['value']) or type(item['redacted']) is not bool:
                raise ValueError('Invalid PostgreSQL setting')
            if item['redacted'] and item['name'] not in POSTGRESQL_COMMANDS:raise ValueError('Invalid PostgreSQL setting')
    return len(items)


# ISC dhcpd (#1593): the agent reduces /etc/dhcp/dhcpd.conf to the token stream app/dhcpd_execute reads.
# Structural punctuation ({ } ; ( ) :) and keywords are kept everywhere; other values, other punctuation
# included, only inside execute(...), include, scope declarations and if/elsif/switch conditions.
# Everything else is a valueless 'dropped' token.
DHCPD_CONF='/etc/dhcp/dhcpd.conf'
# /etc/ltsp/dhcpd.conf (#1593 increment 6): the Debian-family unit passes it with -cf when it exists; same reduction.
DHCPD_LTSP_CONF='/etc/ltsp/dhcpd.conf'
DHCPD_CONFS=(DHCPD_CONF,DHCPD_LTSP_CONF)
DHCPD_KEYS={'parsed','tokens','lex_gaps','truncated','redacted'}
DHCPD_TOKENS=20000
DHCPD_VALUE=2048
DHCPD_LINES=262145
DHCPD_LEX_GAPS=('unusual_escape','unterminated_string','token_over_buffer','retention_bounded')
DHCPD_EVENTS=('commit','release','expiry','transmission')
DHCPD_SCOPES=('shared-network','subnet','subnet6','pool','pool6','group','host','class','subclass')
DHCPD_DATA_BLOCKS=('failover','key','zone','option','authoritative','range6','prefix6','fixed-prefix6')
DHCPD_KEYWORDS=frozenset(('include','execute','on','or','if','elsif','else','switch','case','default')+DHCPD_EVENTS+DHCPD_SCOPES+DHCPD_DATA_BLOCKS)
DHCPD_RETAIN=frozenset(('include','execute','if','elsif','switch')+DHCPD_SCOPES)
DHCPD_STRUCTURE=frozenset('{}();:')
_DHCPD_WORD=re.compile(r'[A-Za-z0-9-][A-Za-z0-9_-]*')


# The Debian-family dhcpd command-line defaults (#1593 increment 5): variable names, the two interface
# values the packaged unit appends to dhcpd's argv, and whether the LTSP configurations exist. No other value.
DHCPD_DEFAULTS='/etc/default/isc-dhcp-server'
DHCPD_DEFAULTS_KEYS={'parsed','names','interfaces','ltsp'}
DHCPD_INTERFACE_VARIABLES=('INTERFACESv4','INTERFACESv6')
DHCPD_LTSP_STATES=('regular','absent','not_regular','unknown')
_DHCPD_NAME=re.compile(r'[A-Za-z_][A-Za-z0-9_]{0,127}')


def validate_dhcpd_defaults(report,path):
    """Strictly validate the reduced /etc/default/isc-dhcp-server; only names and interface values are accepted."""
    if path!=DHCPD_DEFAULTS:raise ValueError('dhcpd defaults outside /etc/default/isc-dhcp-server')
    if not isinstance(report,dict) or set(report)!=DHCPD_DEFAULTS_KEYS or type(report['parsed']) is not bool:raise ValueError('Invalid dhcpd defaults')
    names,interfaces,ltsp=report['names'],report['interfaces'],report['ltsp']
    if not isinstance(names,list) or len(names)>64 or any(type(n) is not str or not _DHCPD_NAME.fullmatch(n) for n in names) or names!=sorted(set(names)):
        raise ValueError('Invalid dhcpd defaults names')
    if not isinstance(interfaces,dict) or set(interfaces)!=set(DHCPD_INTERFACE_VARIABLES):raise ValueError('Invalid dhcpd defaults interfaces')
    for name,value in interfaces.items():
        if value is None:continue
        if type(value) is not str or name not in names or len(value.encode('utf-8','surrogatepass'))>4096 or any(c in value for c in '\n\x00"\'\\$') or any(0xd800<=ord(c)<=0xdfff for c in value):
            raise ValueError('Invalid dhcpd defaults interfaces')
    if any(n in names and interfaces[n] is None for n in DHCPD_INTERFACE_VARIABLES):raise ValueError('Invalid dhcpd defaults interfaces')
    if not isinstance(ltsp,dict) or set(ltsp)!={'4','6'} or any(v not in DHCPD_LTSP_STATES for v in ltsp.values()):raise ValueError('Invalid dhcpd defaults LTSP state')
    if not report['parsed'] and (names or any(v is not None for v in interfaces.values())):raise ValueError('Invalid dhcpd defaults')


# syslog-ng option files (#1570 increment 4): agents read /etc/default/syslog-ng and /etc/sysconfig/syslog-ng with
# systemd's environment-file grammar and keep only the SYSLOGNG_OPTS values, in file order, plus how many other
# assignments they dropped. Values are bounded by the file the agent read; no other value is accepted.
SYSLOG_NG_OPTION_FILES=('/etc/default/syslog-ng','/etc/sysconfig/syslog-ng')
SYSLOG_NG_OPTIONS_ERRORS=('over_limit','binary','not_utf8')


def validate_syslog_ng_options(report,path):
    """Strictly validate a reduced syslog-ng option file (#1570 increment 4)."""
    if path not in SYSLOG_NG_OPTION_FILES:raise ValueError('syslog-ng options outside the option files')
    if not isinstance(report,dict) or set(report)!={'values','dropped','error'}:raise ValueError('Invalid syslog-ng options')
    values,dropped,error=report['values'],report['dropped'],report['error']
    if type(dropped) is not int or not 0<=dropped<=65536:raise ValueError('Invalid syslog-ng options')
    if error is not None:
        if error not in SYSLOG_NG_OPTIONS_ERRORS or values is not None or dropped:raise ValueError('Invalid syslog-ng options')
        return
    if not isinstance(values,list) or len(values)>64:raise ValueError('Invalid syslog-ng options')
    total=0
    for value in values:
        if type(value) is not str or '\x00' in value or any(0xd800<=ord(c)<=0xdfff for c in value):raise ValueError('Invalid syslog-ng option value')
        total+=len(value.encode('utf-8'))
    if total>65536:raise ValueError('Invalid syslog-ng option value')



SYSLOG_NG_CONFIG_DIR='/etc/syslog-ng/'


def validate_syslog_context(context,entries):
    """Validate only the unit fragment, related drop-ins and the fixed SCL tree."""
    import json
    from . import syslog_ng_unit, systemd_units
    def require(test):
        if not test:raise ValueError('Invalid syslog-ng service evidence')
    require(any(e['path']=='/etc/syslog-ng/syslog-ng.conf' and 'syslog_ng' in e for e in entries))
    require(isinstance(context,dict) and set(context)=={'units','roots','library','listings'})
    roots,units=context['roots'],context['units']
    require(isinstance(roots,list) and len(roots)<=len(systemd_units.SEARCH_PATHS)
            and all(isinstance(r,str) for r in roots) and len(set(roots))==len(roots)
            and set(roots)<={p for p,_ in systemd_units.SEARCH_PATHS})
    require(isinstance(units,list) and len(units)<=1024)
    allowed=syslog_ng_unit.observation_paths()
    seen=set()
    for item in units:
        require(isinstance(item,dict))
        path=item.get('path')
        require(isinstance(path,str) and path_ok(path) and path not in seen)
        directory,_,name=path.rpartition('/')
        require(path in allowed['units'] or (directory in allowed['dropin_dirs']
                and not name.startswith('.') and len(name)<=255 and re.fullmatch(r'[A-Za-z0-9_.@+-]+\.conf',name)))
        seen.add(path)
        if item.get('kind')=='file':
            require(set(item)=={'kind','path','text'} and syslog_ng_unit.is_reduced(item['text'])
                    and '\x00' not in item['text'] and not syslog_ng_programs._SECRET_DEFINE.search(item['text']))
        else:
            require(item=={'kind':'symlink','path':path,'target':'/dev/null'})
    library,listings=context['library'],context['listings']
    base='/usr/share/syslog-ng/include'
    require(isinstance(library,dict) and len(library)<=128 and isinstance(listings,dict) and len(listings)<=1024)
    for directory,names in listings.items():
        require(isinstance(directory,str) and path_ok(directory) and directory.count('/')<=base.count('/')+6)
        parent,_,leaf=directory.rpartition('/')
        require(directory==base or (directory.startswith(base+'/') and isinstance(listings.get(parent),list)
                                    and leaf in listings[parent]))
        require(isinstance(names,list) and len(names)<=1024 and all(isinstance(n,str) and n not in ('.','..')
                and re.fullmatch(r'[A-Za-z0-9_.+-]{1,200}',n) for n in names) and names==sorted(set(names)))
    for path,report in library.items():
        require(isinstance(path,str) and path_ok(path) and path.endswith(('.conf','.inc')))
        parent,_,name=path.rpartition('/')
        require(name in listings.get(parent,[]) and path not in listings)
        validate_syslog_ng_config(report,SYSLOG_NG_CONFIG_DIR+name)
        require(report['error'] is None)
    require(len(json.dumps(context).encode())<=280000)


def validate_syslog_ng_config(report,path):
    """Strictly validate a reduced syslog-ng configuration file (#1570 increment 5). The reduced text must be a
    fixed point of app/syslog_ng_programs.reduce_text, so it can hold only what the command contract reads."""
    if not path.startswith(SYSLOG_NG_CONFIG_DIR):raise ValueError('syslog-ng configuration outside /etc/syslog-ng')
    if not isinstance(report,dict) or set(report)!={'version','text','error'}:raise ValueError('Invalid syslog-ng configuration')
    if report['version']!=syslog_ng_programs.REDUCTION_VERSION or type(report['version']) is not int:
        raise ValueError('Invalid syslog-ng configuration')
    text,error=report['text'],report['error']
    if error is not None:
        if error not in SYSLOG_NG_OPTIONS_ERRORS or text is not None:raise ValueError('Invalid syslog-ng configuration')
        return
    if type(text) is not str or '\x00' in text or any(0xd800<=ord(c)<=0xdfff for c in text):
        raise ValueError('Invalid syslog-ng configuration')
    if len(text.encode('utf-8'))>syslog_ng_programs.MAX_REDUCED:raise ValueError('Invalid syslog-ng configuration')
    if syslog_ng_programs.reduce_text(text)!=text:raise ValueError('syslog-ng configuration is not reduced')

def dhcpd_retained(tokens):
    """Indexes that may keep a value, the same rule as the agent: from a retaining keyword where a statement can
    start (file start, after a depth-0 ';', after a brace, after a depth-0 case/default label ':' and after a
    statement-start 'else') to ';' at parenthesis depth 0 or the next brace. A keyword inside a dropped value,
    such as an unquoted key secret, never starts retention (#1713 review)."""
    keep=[False]*len(tokens);active=False;depth=0
    start=True;first=None;outer=0
    for index,(_,kind,value) in enumerate(tokens):
        punct=kind=='punct'
        if active:
            if punct and value in '{}':active=False
            elif punct and value==';' and not depth:active=False
            else:
                keep[index]=True
                if punct and value=='(':depth+=1
                elif punct and value==')':depth=max(0,depth-1)
                continue
            outer=0
        if punct and value in '{}':start=True;first=None;outer=0;continue
        if punct and value==';' and not outer:start=True;first=None;continue
        if punct and value==':' and not outer and first in ('case','default'):start=True;first=None;continue
        word=value.lower() if kind=='name' else None
        if start and word in DHCPD_RETAIN:active=True;depth=0;start=False;continue
        if punct and value=='(':outer+=1
        elif punct and value==')':outer=max(0,outer-1)
        if start:first=word;start=word=='else'
    return keep


# Included files (#1593 increment 8): beside /etc/dhcp/dhcpd.conf and /etc/ltsp/dhcpd.conf, agents report the files
# their retained `include "path";` statements name, when the kept target is an already normalised absolute path below
# /etc. They follow includes inside included files the same way, depth first in dhcpd's reading order, to the
# contract's nesting depth and at most 32 files, reading each path once and never following a symlink. Each file is
# reduced like dhcpd.conf, so only the values the contract reads are kept.
DHCPD_INCLUDES=32
DHCPD_INCLUDE_DEPTH=dhcpd_execute.MAX_INCLUDE_DEPTH
DHCPD_INCLUDE_ROOT='/etc/'
DHCPD_INCLUDE_STATES=('regular','absent','not_regular','unknown')
# All included files together keep at most this many tokens; agents report later files as unknown past it.
DHCPD_INCLUDE_TOKENS=40000


def dhcpd_include_target(value):
    """The include target agents open, or None."""
    if not isinstance(value,str) or not value.startswith(DHCPD_INCLUDE_ROOT) or '\x00' in value or len(value)>4096:return None
    parts=value.split('/')[1:]
    if len(parts)<2 or any(p in ('','.','..') for p in parts):return None
    return value


def dhcpd_include_values(report):
    """The kept include targets of one reduced report, in file order."""
    if not report or not report.get('parsed'):return
    tokens=report['tokens'];keep=dhcpd_retained(tokens)
    for index,(_,kind,value) in enumerate(tokens[:-1]):
        nxt=tokens[index+1]
        if kind=='name' and value.lower()=='include' and nxt[1]=='string' and keep[index+1]:yield nxt[2]


def dhcpd_include_paths(report,path,reports):
    """The include paths agents read for a main report, given the reports already read (path -> report or None)."""
    out=[];seen={path}
    def walk(current,depth):
        if depth>DHCPD_INCLUDE_DEPTH:return
        for value in dhcpd_include_values(current):
            target=dhcpd_include_target(value)
            if target is None or target in seen:continue
            if len(out)>=DHCPD_INCLUDES:return
            seen.add(target);out.append(target)
            if reports.get(target) is not None:walk(reports[target],depth+1)
    walk(report,1)
    return out


def validate_dhcpd_includes(includes,report,path):
    """Strictly validate the included files agents report beside a dhcpd configuration (#1593 increment 8)."""
    if path not in DHCPD_CONFS or not isinstance(includes,list) or len(includes)>DHCPD_INCLUDES:raise ValueError('Invalid dhcpd includes')
    reports={}
    for item in includes:
        if not isinstance(item,dict) or set(item)!={'path','state','dhcpd'} or item['state'] not in DHCPD_INCLUDE_STATES:
            raise ValueError('Invalid dhcpd include')
        if not isinstance(item['path'],str) or item['path'] in reports:raise ValueError('Invalid dhcpd include')
        if item['state']=='regular':
            if not isinstance(item['dhcpd'],dict):raise ValueError('Invalid dhcpd include')
            validate_dhcpd(item['dhcpd'],item['path'],included=True)
        elif item['dhcpd'] is not None:raise ValueError('Invalid dhcpd include')
        reports[item['path']]=item['dhcpd']
    if sum(len(r['tokens']) for r in reports.values() if r is not None)>DHCPD_INCLUDE_TOKENS:raise ValueError('dhcpd includes over the token budget')
    if [i['path'] for i in includes]!=dhcpd_include_paths(report,path,reports):
        raise ValueError('dhcpd includes do not match the include statements')


def validate_dhcpd(report,path,included=False):
    """Strictly validate the dhcpd.conf token stream; no value outside the reported statements is accepted. With
    ``included`` the path is one a dhcpd configuration includes (increment 8)."""
    if path not in DHCPD_CONFS and not (included and dhcpd_include_target(path)==path):
        raise ValueError('dhcpd tokens outside /etc/dhcp/dhcpd.conf and /etc/ltsp/dhcpd.conf')
    if not isinstance(report,dict) or set(report)!=DHCPD_KEYS:raise ValueError('Invalid dhcpd tokens')
    if any(type(report[k]) is not bool for k in ('parsed','truncated','redacted')):raise ValueError('Invalid dhcpd tokens')
    tokens,gaps=report['tokens'],report['lex_gaps']
    if not isinstance(tokens,list) or len(tokens)>DHCPD_TOKENS or not isinstance(gaps,list) or len(gaps)>64:raise ValueError('Invalid dhcpd tokens')
    if not report['parsed'] and (tokens or gaps or report['truncated'] or report['redacted']):raise ValueError('Invalid dhcpd tokens')
    for gap in gaps:
        if not isinstance(gap,dict) or set(gap)!={'code','line'} or gap['code'] not in DHCPD_LEX_GAPS or type(gap['line']) is not int or not 1<=gap['line']<=DHCPD_LINES:
            raise ValueError('Invalid dhcpd lexer gap')
    last=1
    for item in tokens:
        if not isinstance(item,list) or len(item)!=3 or type(item[0]) is not int or not last<=item[0]<=DHCPD_LINES or not isinstance(item[2],str):
            raise ValueError('Invalid dhcpd token')
        last,kind,value=item
        if kind=='dropped':
            if value:raise ValueError('dhcpd value not retained by agents')
        elif kind=='string':
            if len(value)>DHCPD_VALUE or any(0xd800<=ord(c)<=0xdfff for c in value):raise ValueError('Invalid dhcpd string')
        elif kind in ('name','number'):
            if len(value)>DHCPD_VALUE or not _DHCPD_WORD.fullmatch(value) or value=='-' or (kind=='name')!=value[0].isalpha():raise ValueError('Invalid dhcpd word')
        elif kind=='punct':
            if len(value)!=1 or value in '"#' or (value!='-' and value.isascii() and (value.isalnum() or value.isspace())) or 0xd800<=ord(value)<=0xdfff:
                raise ValueError('Invalid dhcpd punctuation')
        else:raise ValueError('Invalid dhcpd token')
    keep=dhcpd_retained(tokens)
    for index,(_,kind,value) in enumerate(tokens):
        if keep[index] or kind=='dropped':continue
        if kind=='punct' and value not in DHCPD_STRUCTURE:raise ValueError('dhcpd value not retained by agents')
        if kind in ('string','number','name') and not (kind=='name' and value.lower() in DHCPD_KEYWORDS):
            raise ValueError('dhcpd value not retained by agents')
    return len(tokens)


# Samba (#1580): the agent reduces every regular file under /etc/samba to the logical lines
# app/samba_commands reads: section headers, tracked parameters and the line Samba rejects the file at.
SAMBA_DIR='/etc/samba'
SAMBA_KEYS={'parsed','error','lines','dropped','truncated'}
SAMBA_FORMAT=3
# Format 2 (#1580 increment 6) keeps printing lines; format 3 (increment 7) adds the force user uids.
SAMBA_PRINTING_FORMATS=(2,3)
SAMBA_ACCOUNTS=32
SAMBA_ACCOUNT_NAME=256
SAMBA_UID_MAX=2**32-1
SAMBA_LINE_KEYS={'section':{'line','op','name'},'set':{'line','op','name','value','redacted'},'reject':{'line','op','reason'}}
SAMBA_REJECTS=('section_without_bracket','empty_parameter_name')
SAMBA_ERRORS=('nul_byte','invalid_utf8')
SAMBA_LINES=4000
SAMBA_LINE_NUMBER=1024*1024+1
SAMBA_VALUE=4096
SAMBA_NAME=1024


def _samba_text(value,limit):
    return isinstance(value,str) and len(value)<=limit and '\x00' not in value and '\n' not in value


def validate_samba(report,path):
    """Strictly validate one file's reduced Samba logical lines (#1580)."""
    if not path.startswith(SAMBA_DIR+'/'):raise ValueError('Samba lines outside /etc/samba')
    if not isinstance(report,dict) or set(report)-{'format','accounts'}!=SAMBA_KEYS or type(report['parsed']) is not bool or type(report['truncated']) is not bool:
        raise ValueError('Invalid Samba lines')
    # Format 2 agents (#1580 increment 6) also keep printing/printable lines; older reports have no format key.
    # Format 3 agents (increment 7) also report 'accounts', and only they do.
    if 'format' in report and (type(report['format']) is not int or report['format'] not in SAMBA_PRINTING_FORMATS):raise ValueError('Invalid Samba format')
    if ('accounts' in report)!=(report.get('format')==SAMBA_FORMAT):raise ValueError('Invalid Samba accounts')
    accounts=report.get('accounts',{})
    if not isinstance(accounts,dict) or len(accounts)>SAMBA_ACCOUNTS or (accounts and not report['parsed']):raise ValueError('Invalid Samba accounts')
    if type(report['dropped']) is not int or not 0<=report['dropped']<=SAMBA_LINE_NUMBER:raise ValueError('Invalid Samba lines')
    items=report['lines']
    if not isinstance(items,list) or len(items)>SAMBA_LINES:raise ValueError('Invalid Samba lines')
    if not report['parsed']:
        if report['error'] not in SAMBA_ERRORS or items or report['dropped'] or report['truncated']:raise ValueError('Invalid Samba error')
        return 0
    if report['error'] is not None:raise ValueError('Invalid Samba error')
    last=0
    for index,item in enumerate(items):
        op=item.get('op') if isinstance(item,dict) else None
        if op not in SAMBA_LINE_KEYS or set(item)!=SAMBA_LINE_KEYS[op]:raise ValueError('Invalid Samba line')
        if type(item['line']) is not int or not last<item['line']<=SAMBA_LINE_NUMBER:raise ValueError('Invalid Samba line')
        last=item['line']
        if op=='reject':
            if item['reason'] not in SAMBA_REJECTS or index!=len(items)-1:raise ValueError('Invalid Samba rejection')
        elif op=='section':
            if not _samba_text(item['name'],SAMBA_NAME) or ']' in item['name']:raise ValueError('Invalid Samba section')
        else:
            name=item['name']
            if not _samba_text(name,SAMBA_NAME) or not name or '=' in name or not samba_commands.tracked(name) or name[0] in '[#;':
                raise ValueError('Samba parameter not retained by agents')
            if name[0] in ' \t\v\f\r' or name[-1] in ' \t\v\f\r':raise ValueError('Invalid Samba parameter')
            if not _samba_text(item['value'],SAMBA_VALUE) or type(item['redacted']) is not bool:raise ValueError('Invalid Samba value')
            if item['redacted'] and not samba_commands.command_parameter(name):raise ValueError('Invalid Samba value')
    forced={i['value'] for i in items if i['op']=='set' and samba_commands.force_user_parameter(i['name'])}
    for name,uid in accounts.items():
        # Only a force user value from this file, in the form agents look up, with a uid_t value.
        if (not isinstance(name,str) or name not in forced or not samba_account_name(name)
                or type(uid) is not int or not 0<=uid<=SAMBA_UID_MAX):raise ValueError('Invalid Samba accounts')
    return len(items)


def samba_account_name(name):
    """A force user name agents look up (target/agent.py samba_account_name): printable ASCII, no % macro or ':'."""
    return 0<len(name)<=SAMBA_ACCOUNT_NAME and name.isascii() and name.isprintable() and '%' not in name and ':' not in name


# CUPS (#1532): the agent reduces /etc/cups/printers.conf and cups-files.conf to the directive rows
# app/cups_backends reads (target/agent.py parse_cups_conf). DeviceURI values arrive as argv[0], without the
# user:password@ part; backend stat() metadata and the account ids the contract names come with them.
CUPS_FILES={'/etc/cups/printers.conf':'printers','/etc/cups/cups-files.conf':'cups_files'}
CUPS_KEYS={'parsed','error','lines','long_lines','dropped','truncated','credentials_removed','inexact','observed','accounts'}
CUPS_KEPT={'printers':frozenset(('<printer','<defaultprinter','</printer>','</defaultprinter>','deviceuri','state')),
           'cups_files':frozenset(('user','group','serverroot','serverbin'))}
CUPS_BUFFERS={'printers':4096,'cups_files':2048}
CUPS_ERRORS=('nul_byte','invalid_utf8')
CUPS_LINES=4000
CUPS_LONG_LINES=64
CUPS_OBSERVED=256
CUPS_ACCOUNTS=32
CUPS_LINE_NUMBER=1024*1024+1
_CUPS_SPACE=' \t\n\v\f\r'
# The query option names target/agent.py CUPS_URI_QUERY_KEYS lets agents send; any other DeviceURI is withheld.
CUPS_URI_QUERY_KEYS=frozenset(('banner','compression','contimeout','device','encryption','format','hostname',
                               'interface','ip','mode','order','port','reserve','sanitize_title','serial','snmp',
                               'timeout','uuid','version','waiteof','waitjob','waitprinter','zc'))


def cups_uri_disclosable(value):
    """A DeviceURI value agents send: no '@' anywhere, no fragment and only known query option names."""
    if '@' in value or '#' in value:return False
    query=value.find('?')
    return query<0 or all(part.split('=',1)[0].lower() in CUPS_URI_QUERY_KEYS for part in re.split(r'[&+]',value[query+1:]))


CUPS_SCHEME=re.compile(r'[A-Za-z][A-Za-z0-9+.-]{0,63}:')


def cups_scheme_only(value):
    """Whether a DeviceURI value is only '<scheme>:', the form agents send for a withheld (inexact) URI."""
    return isinstance(value,str) and CUPS_SCHEME.fullmatch(value) is not None and value.lower()!='file:'


def _cups_lines_ok(numbers,limit):
    return isinstance(numbers,list) and len(numbers)<=limit and all(type(n) is int and 1<=n<=CUPS_LINE_NUMBER for n in numbers) and numbers==sorted(set(numbers))


def validate_cups(report,path):
    """Strictly validate one reduced CUPS file (#1532)."""
    role=CUPS_FILES.get(path)
    if role is None:raise ValueError('CUPS rows outside printers.conf and cups-files.conf')
    if not isinstance(report,dict) or set(report)!=CUPS_KEYS or type(report['parsed']) is not bool or type(report['truncated']) is not bool:
        raise ValueError('Invalid CUPS rows')
    if type(report['dropped']) is not int or not 0<=report['dropped']<=CUPS_LINE_NUMBER:raise ValueError('Invalid CUPS rows')
    items=report['lines']
    if not isinstance(items,list) or len(items)>CUPS_LINES:raise ValueError('Invalid CUPS rows')
    for key in ('long_lines','credentials_removed','inexact'):
        if not _cups_lines_ok(report[key],CUPS_LONG_LINES if key=='long_lines' else CUPS_LINES):raise ValueError('Invalid CUPS line list')
    observed=report['observed'];accounts=report['accounts']
    if not isinstance(observed,dict) or len(observed)>CUPS_OBSERVED:raise ValueError('Invalid CUPS metadata')
    if not isinstance(accounts,dict) or set(accounts)!={'passwd','group'}:raise ValueError('Invalid CUPS accounts')
    if not report['parsed']:
        if report['error'] not in CUPS_ERRORS or items or report['dropped'] or report['truncated'] or report['long_lines'] \
                or report['credentials_removed'] or report['inexact'] or observed or any(accounts.values()):
            raise ValueError('Invalid CUPS error')
        return
    if report['error'] is not None:raise ValueError('Invalid CUPS error')
    for meta_path,entry in observed.items():
        if not path_ok(meta_path):raise ValueError('Invalid CUPS metadata path')
        if entry is None:continue
        if not isinstance(entry,dict) or set(entry)!={'mode','uid'} or any(type(entry[k]) is not int or not 0<=entry[k]<=0xFFFFFFFF for k in entry):
            raise ValueError('Invalid CUPS metadata')
    for table in accounts.values():
        if not isinstance(table,dict) or len(table)>CUPS_ACCOUNTS:raise ValueError('Invalid CUPS accounts')
        for name,number in table.items():
            if not isinstance(name,str) or not 1<=len(name)<=256 or any(c in name for c in ':\n\r\x00') or type(number) is not int or not 0<=number<=0xFFFFFFFF:
                raise ValueError('Invalid CUPS account')
    limit=CUPS_BUFFERS[role]-1;last=0;numbers=set()
    for item in items:
        if not isinstance(item,dict) or set(item)!={'line','directive','value'}:raise ValueError('Invalid CUPS row')
        if type(item['line']) is not int or not last<item['line']<=CUPS_LINE_NUMBER:raise ValueError('Invalid CUPS row line')
        last=item['line'];numbers.add(last)
        directive,value=item['directive'],item['value']
        if not isinstance(directive,str) or directive.lower() not in CUPS_KEPT[role]:raise ValueError('CUPS directive not retained by agents')
        if any(c in directive for c in _CUPS_SPACE+'#\x00') or not directive.isascii():raise ValueError('Invalid CUPS directive')
        if value is not None:
            if not isinstance(value,str) or any(c in value for c in '\n\r\x00'):raise ValueError('Invalid CUPS value')
            if value[:1] in tuple(_CUPS_SPACE) or value[-1:] in tuple(_CUPS_SPACE):raise ValueError('Invalid CUPS value')
            if not value and not directive.startswith('<'):raise ValueError('Invalid CUPS value')
            if len(cups_line(item).encode('utf-8'))>limit:raise ValueError('Invalid CUPS value')
            if directive.lower()=='deviceuri' and not cups_uri_disclosable(value):raise ValueError('CUPS DeviceURI not withheld by agents')
    if set(report['long_lines'])&numbers:raise ValueError('Invalid CUPS long lines')
    uris={i['line'] for i in items if i['directive'].lower()=='deviceuri' and i['value'] is not None}
    # Agents withhold an inexact DeviceURI value: an inexact line arrives without text, or (newer agents) with only
    # the '<scheme>:' of a backend that exists under the packaged ServerBin.
    withheld={i['line'] for i in items if i['directive'].lower()=='deviceuri' and (i['value'] is None or cups_scheme_only(i['value']))}
    if not set(report['credentials_removed'])<=uris or not set(report['inexact'])<=withheld:raise ValueError('Invalid CUPS URI lines')


def cups_line(item):
    """One rebuilt line that app/cups_backends.parse_conf_line reads back to the same directive and value."""
    value=item['value']
    if value is None:return item['directive']
    hash_at=value.find('#')
    if hash_at>=0:value=value[:hash_at]+'\\'+value[hash_at:]
    return item['directive']+' '+value+('>' if item['directive'].startswith('<') else '')
# pam_namespace (#1564): agents reduce /etc/security/namespace.conf and each non-hidden namespace.d/*.conf
# drop-in to the lines app/pam_namespace_init reads (target/agent.py parse_pam_namespace): leading isspace
# skipped, cut at the first '#', empty lines dropped. Over-long lines are withheld by number.
PAM_NAMESPACE_CONF='/etc/security/namespace.conf'
PAM_NAMESPACE_D='/etc/security/namespace.d'
PAM_NAMESPACE_INIT='/etc/security/namespace.init'
PAM_NAMESPACE_KEYS={'parsed','error','lines','withheld','truncated'}
PAM_NAMESPACE_ERRORS=('nul_byte','invalid_utf8')
PAM_NAMESPACE_LINES=1024
PAM_NAMESPACE_TEXT=8192
PAM_NAMESPACE_LINE_NUMBER=1024*1024+1
PAM_NAMESPACE_SPACE=' \t\n\v\f\r'


def pam_namespace_reads(path):
    if path==PAM_NAMESPACE_CONF:return True
    name=path[len(PAM_NAMESPACE_D)+1:]
    return path.startswith(PAM_NAMESPACE_D+'/') and '/' not in name and name.endswith('.conf') and not name.startswith('.')


def validate_pam_namespace(report,path):
    """Strictly validate the namespace.conf/namespace.d lines reported by newer agents (#1564)."""
    if not pam_namespace_reads(path):raise ValueError('pam_namespace lines outside namespace.conf and namespace.d/*.conf')
    if not isinstance(report,dict) or set(report)!=PAM_NAMESPACE_KEYS or type(report['parsed']) is not bool or type(report['truncated']) is not bool:
        raise ValueError('Invalid pam_namespace lines')
    lines,withheld=report['lines'],report['withheld']
    if not isinstance(lines,list) or not isinstance(withheld,list) or len(lines)+len(withheld)>PAM_NAMESPACE_LINES:raise ValueError('Invalid pam_namespace lines')
    if not report['parsed']:
        if report['error'] not in PAM_NAMESPACE_ERRORS or lines or withheld or report['truncated']:raise ValueError('Invalid pam_namespace error')
        return
    if report['error'] is not None:raise ValueError('Invalid pam_namespace error')
    if report['truncated'] and len(lines)+len(withheld)!=PAM_NAMESPACE_LINES:raise ValueError('Invalid pam_namespace truncation')
    previous=0
    for item in lines:
        if not isinstance(item,dict) or set(item)!={'line','text'}:raise ValueError('Invalid pam_namespace line')
        number,text=item['line'],item['text']
        if type(number) is not int or not previous<number<=PAM_NAMESPACE_LINE_NUMBER:raise ValueError('Invalid pam_namespace line number')
        if not isinstance(text,str) or not 1<=len(text)<=PAM_NAMESPACE_TEXT or any(c in text for c in '\n\x00#') or text[0] in PAM_NAMESPACE_SPACE:
            raise ValueError('Invalid pam_namespace line text')
        previous=number
    numbers={item['line'] for item in lines}
    if any(type(n) is not int or not 1<=n<=PAM_NAMESPACE_LINE_NUMBER or n in numbers for n in withheld) or withheld!=sorted(set(withheld)):
        raise ValueError('Invalid pam_namespace withheld lines')


# DKMS (#1524): agents reduce /etc/dkms/framework.conf, each non-hidden framework.conf.d/*.conf drop-in and each
# top-level /etc/dkms/*.conf override to the lines app/dkms_hooks reads (target/agent.py parse_dkms_conf): lines
# that are empty or '#' comments after leading spaces and tabs are dropped; every other line keeps its exact text.
# Lines the credential redaction would change or over the text limit are withheld by number.
DKMS_DIR='/etc/dkms'
DKMS_FRAMEWORK='/etc/dkms/framework.conf'
DKMS_FRAMEWORK_D='/etc/dkms/framework.conf.d'
DKMS_KEYS={'parsed','error','lines','withheld','truncated'}
DKMS_ERRORS=('nul_byte','invalid_utf8')
DKMS_LINES=1024
DKMS_TEXT=4096
DKMS_LINE_NUMBER=1024*1024+1
# Mirrors target/agent.py DKMS_SIGNING_SECRET: agents withhold lines carrying a module-signing PIN
# (KBUILD_SIGN_PIN and other 'pin' name components), so a reported line that still carries one is rejected.
DKMS_SIGNING_SECRET=re.compile(r'(?i)(?<![a-z0-9])pin(?:code)?(?![a-z])')


# Module dkms.conf files (#1524 increment 4): mirrors target/agent.py dkms_module_conf. Agents capture only
# /usr/src/<module>-<version>/dkms.conf from one /usr/src listing.
DKMS_SOURCE_ROOT='/usr/src'
_DKMS_MODULE_CONF=re.compile(re.escape(DKMS_SOURCE_ROOT)+r'/[A-Za-z0-9][A-Za-z0-9_.+:~-]{0,199}/dkms\.conf')


def dkms_module_conf(path):
    return isinstance(path,str) and _DKMS_MODULE_CONF.fullmatch(path) is not None


# D-Bus system service directories (#1874 increment 2), in dbus order. The built-in listing captures only their
# top-level *.service files; this mirrors target/agent.py dbus_service_file so a saved custom walk over one of
# these directories labels its other files as additional scope.
DBUS_SERVICE_DIRS=('/usr/local/share/dbus-1/system-services','/usr/share/dbus-1/system-services',
                   '/lib/dbus-1/system-services')


def dbus_service_root(path):
    if not isinstance(path,str):return None
    return next((root for root in DBUS_SERVICE_DIRS if path==root or path.startswith(root+'/')),None)


def dbus_service_file(path):
    root=dbus_service_root(path)
    name=path[len(root)+1:] if root else ''
    return name.endswith('.service') and len(name)>len('.service') and '/' not in name


DBUS_SERVICE_KEYS={'loaded','error','keys','truncated','redacted'}
DBUS_REDUCED_KEYS=('Name','Exec','User','SystemdService','AssumedAppArmorLabel')
DBUS_LOAD_ERRORS=('too_large','invalid_utf8','invalid_section_header','invalid_section_name','key_before_section',
                  'empty_key','invalid_key','no_equals','escape_at_end','invalid_escape')
DBUS_VALUE_LIMIT=4096
DBUS_LISTING_LIMIT=128


def validate_dbus_service(report,path):
    """Strictly validate a reduced D-Bus system *.service file reported by newer agents (#1874 increment 3)."""
    if not dbus_service_file(path):raise ValueError('D-Bus service keys outside D-Bus service files')
    if not isinstance(report,dict) or set(report)!=DBUS_SERVICE_KEYS:raise ValueError('Invalid D-Bus service keys')
    if any(type(report[k]) is not bool for k in ('loaded','truncated','redacted')):raise ValueError('Invalid D-Bus service keys')
    if not report['loaded']:
        if report['error'] not in DBUS_LOAD_ERRORS or report['keys'] is not None or report['truncated'] or report['redacted']:
            raise ValueError('Invalid D-Bus service keys')
        return
    keys=report['keys']
    if report['error'] is not None or not isinstance(keys,dict) or set(keys)!=set(DBUS_REDUCED_KEYS):raise ValueError('Invalid D-Bus service keys')
    for key,value in keys.items():
        if value is None:continue
        if not isinstance(value,str) or len(value)>DBUS_VALUE_LIMIT or '\x00' in value:raise ValueError('Invalid D-Bus service keys')
    if report['truncated'] and not any(isinstance(v,str) and len(v)==DBUS_VALUE_LIMIT for v in keys.values()):
        raise ValueError('Invalid D-Bus service keys')
    if report['redacted'] and keys['Exec'] is None:raise ValueError('Invalid D-Bus service keys')


def validate_dbus_service_order(order,entries,missing,scope):
    """Newer agents report each fully listed D-Bus service directory's captured *.service names in readdir() order.

    A listed directory must name every captured top-level *.service entry under it exactly once, and nothing else;
    a missing directory has an empty listing, and every captured regular file in a listed directory is reduced.
    Only complete directory walks can report order, including a walk from a saved ancestor."""
    if not isinstance(order,dict) or any(d not in DBUS_SERVICE_DIRS or not any(
            d==root or d.startswith(root+'/') for root in scope) for d in order):
        raise ValueError('Invalid D-Bus service order')
    for directory,names in order.items():
        if not isinstance(names,list) or len(names)>DBUS_LISTING_LIMIT or not all(isinstance(n,str) for n in names) or len(set(names))!=len(names):
            raise ValueError('Invalid D-Bus service order')
        if not all(dbus_service_file(directory+'/'+n) for n in names):raise ValueError('Invalid D-Bus service order')
        captured={e['path']:e for e in entries if dbus_service_file(e['path']) and dbus_service_root(e['path'])==directory}
        if {directory+'/'+n for n in names}!=set(captured):raise ValueError('Invalid D-Bus service order')
        if directory in missing and names:raise ValueError('Invalid D-Bus service order')
        if any(e['kind']=='regular' and 'dbus_service' not in e for e in captured.values()):raise ValueError('Unreduced D-Bus service file')


def dkms_reads(path):
    if path==DKMS_FRAMEWORK or dkms_module_conf(path):return True
    for root in (DKMS_FRAMEWORK_D,DKMS_DIR):
        name=path[len(root)+1:]
        if path.startswith(root+'/') and name and '/' not in name:
            return name.endswith('.conf') and not (root==DKMS_FRAMEWORK_D and name.startswith('.'))
    return False


# Hook program bits (#1524 increment 5): mirrors target/agent.py dkms_hook_paths/dkms_hook_bits. Only a parsed
# module dkms.conf may carry them: the relative paths its literal hook assignments name, sorted and unique, with
# the lstat kind and, for a regular file only, whether an execute bit is set.
DKMS_HOOK_PATH=re.compile(r'[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+){0,15}')
DKMS_HOOK_KINDS=('regular','symlink','directory','other','absent','unreadable')
DKMS_HOOK_LIMIT=16


def validate_dkms_hook_programs(items):
    if not isinstance(items,list) or len(items)>DKMS_HOOK_LIMIT:raise ValueError('Invalid DKMS hook programs')
    previous=None
    for item in items:
        if not isinstance(item,dict) or set(item)!={'path','kind','executable'}:raise ValueError('Invalid DKMS hook program')
        rel,kind,executable=item['path'],item['kind'],item['executable']
        if not isinstance(rel,str) or len(rel)>1024 or not DKMS_HOOK_PATH.fullmatch(rel) or any(p in ('.','..') for p in rel.split('/')):
            raise ValueError('Invalid DKMS hook program path')
        if previous is not None and rel<=previous:raise ValueError('Unsorted DKMS hook programs')
        if kind not in DKMS_HOOK_KINDS or (type(executable) is not bool if kind=='regular' else executable is not None):
            raise ValueError('Invalid DKMS hook program kind')
        previous=rel


# dkms tree registrations (#1524 increment 6): mirrors target/agent.py dkms_tree_registrations. Reported only
# alongside the built-in /usr/src listing; metadata from lstat/readlink of the default /var/lib/dkms tree.
DKMS_TREE='/var/lib/dkms'
DKMS_TREE_NAME=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.+:~-]{0,199}')
DKMS_TREE_KERNEL=re.compile(r'[0-9]+\.[A-Za-z0-9_.+~-]{0,199}')
DKMS_TREE_ARCH=re.compile(r'[A-Za-z0-9_-]{1,32}')
DKMS_TREE_TARGET=re.compile(r'/[A-Za-z0-9_.+:~/-]{1,1023}')
DKMS_TREE_STATES=('listed','absent','unreadable')
DKMS_TREE_SOURCES=('link','directory','other','absent')
DKMS_TREE_LIMIT=64
DKMS_TREE_KERNELS=16


def validate_dkms_tree(tree,scope):
    if DKMS_SOURCE_ROOT not in scope:raise ValueError('DKMS tree report without the /usr/src listing')
    if not isinstance(tree,dict) or set(tree)!={'state','truncated','skipped','modules'} or tree['state'] not in DKMS_TREE_STATES:
        raise ValueError('Invalid DKMS tree')
    modules=tree['modules']
    if type(tree['truncated']) is not bool or type(tree['skipped']) is not int or not 0<=tree['skipped']<=1_000_000 or not isinstance(modules,list) or len(modules)>DKMS_TREE_LIMIT:
        raise ValueError('Invalid DKMS tree')
    if tree['state']!='listed' and (modules or tree['truncated'] or tree['skipped']):raise ValueError('Invalid DKMS tree state')
    previous=None
    for item in modules:
        if not isinstance(item,dict) or set(item)!={'module','version','source','target','kernels'}:raise ValueError('Invalid DKMS registration')
        module,version,target,kernels=item['module'],item['version'],item['target'],item['kernels']
        if not all(isinstance(v,str) and DKMS_TREE_NAME.fullmatch(v) for v in (module,version)) or version.startswith('kernel-'):
            raise ValueError('Invalid DKMS registration name')
        key=(module.encode(),version.encode())
        if previous is not None and key<=previous:raise ValueError('Unsorted DKMS registrations')
        previous=key
        if item['source'] not in DKMS_TREE_SOURCES:raise ValueError('Invalid DKMS registration source')
        if target is not None and (item['source']!='link' or not isinstance(target,str) or not DKMS_TREE_TARGET.fullmatch(target)
                                   or any(p in ('.','..') for p in target.split('/'))):
            raise ValueError('Invalid DKMS registration target')
        if not isinstance(kernels,list) or len(kernels)>DKMS_TREE_KERNELS:raise ValueError('Invalid DKMS registration kernels')
        last=None
        for k in kernels:
            if not isinstance(k,dict) or set(k)!={'kernel','arch','built','installed'}:raise ValueError('Invalid DKMS kernel')
            if not isinstance(k['kernel'],str) or not DKMS_TREE_KERNEL.fullmatch(k['kernel']) or not isinstance(k['arch'],str) or not DKMS_TREE_ARCH.fullmatch(k['arch']):
                raise ValueError('Invalid DKMS kernel name')
            if type(k['built']) is not bool or k['installed'] not in (True,False,None):raise ValueError('Invalid DKMS kernel state')
            pair=(k['kernel'].encode(),k['arch'].encode())
            if last is not None and pair<=last:raise ValueError('Unsorted DKMS kernels')
            last=pair


def validate_dkms(report,path):
    """Strictly validate the /etc/dkms lines reported by newer agents (#1524)."""
    if not dkms_reads(path):raise ValueError('DKMS lines outside the /etc/dkms and module dkms.conf files dkms sources')
    if isinstance(report,dict) and 'hook_programs' in report:
        if not dkms_module_conf(path) or report.get('parsed') is not True:raise ValueError('DKMS hook programs outside a parsed module dkms.conf')
        validate_dkms_hook_programs(report['hook_programs'])
        report={k:v for k,v in report.items() if k!='hook_programs'}
    if not isinstance(report,dict) or set(report)!=DKMS_KEYS or type(report['parsed']) is not bool or type(report['truncated']) is not bool:
        raise ValueError('Invalid DKMS lines')
    lines,withheld=report['lines'],report['withheld']
    if not isinstance(lines,list) or not isinstance(withheld,list) or len(lines)+len(withheld)>DKMS_LINES:raise ValueError('Invalid DKMS lines')
    if not report['parsed']:
        if report['error'] not in DKMS_ERRORS or lines or withheld or report['truncated']:raise ValueError('Invalid DKMS error')
        return
    if report['error'] is not None:raise ValueError('Invalid DKMS error')
    if report['truncated'] and len(lines)+len(withheld)!=DKMS_LINES:raise ValueError('Invalid DKMS truncation')
    previous=0
    for item in lines:
        if not isinstance(item,dict) or set(item)!={'line','text'}:raise ValueError('Invalid DKMS line')
        number,text=item['line'],item['text']
        if type(number) is not int or not previous<number<=DKMS_LINE_NUMBER:raise ValueError('Invalid DKMS line number')
        stripped=text.lstrip(' \t') if isinstance(text,str) else ''
        if not isinstance(text,str) or len(text)>DKMS_TEXT or not stripped or stripped.startswith('#') or any(c in text for c in '\n\x00') or DKMS_SIGNING_SECRET.search(text):
            raise ValueError('Invalid DKMS line text')
        previous=number
    numbers={item['line'] for item in lines}
    if any(type(n) is not int or not 1<=n<=DKMS_LINE_NUMBER or n in numbers for n in withheld) or withheld!=sorted(set(withheld)):
        raise ValueError('Invalid DKMS withheld lines')


# rsnapshot (#1530): the agent splits /etc/rsnapshot.conf into rsnapshot's logical lines (target/agent.py
# parse_rsnapshot_conf). Directives that run programs, snapshot_root and backup keep their tab-separated fields;
# every other directive keeps only its name and whether it had a value (values None).
RSNAPSHOT_CONF='/etc/rsnapshot.conf'
RSNAPSHOT_KEYS={'parsed','error','statements','inexact','truncated'}
RSNAPSHOT_KEPT=frozenset(('include_conf','cmd_preexec','cmd_postexec','backup_script','backup_exec','cmd_rsync','cmd_ssh',
                          'cmd_cp','cmd_rm','cmd_logger','cmd_du','cmd_rsnapshot_diff','linux_lvm_cmd_lvcreate',
                          'linux_lvm_cmd_lvremove','linux_lvm_cmd_mount','linux_lvm_cmd_umount','snapshot_root','backup',
                          'retain','interval','sync_first'))
# Level lines agents keep since #1530 increment 5; agents before it withheld their values (reported as None).
RSNAPSHOT_LEVEL_KEPT=frozenset(('retain','interval','sync_first'))
RSNAPSHOT_ERRORS=('nul_byte','invalid_utf8')
RSNAPSHOT_STATEMENTS=1024
RSNAPSHOT_NAME_LIMIT=120
RSNAPSHOT_LINES=1024*1024+1
RSNAPSHOT_CONTINUATION=re.compile(r'[\t ]+\S')


# include_conf files (#1530 increment 6): agents read, one level deep, up to 16 files that /etc/rsnapshot.conf names
# with an exact, normalised absolute include_conf path below /etc, without following symlinks. In those files every
# directive rsnapshot 1.4.5 does not know, and every line with no tab, is masked as "unknown_directive" (inexact).
RSNAPSHOT_INCLUDES=16
RSNAPSHOT_INCLUDE_ROOT='/etc/'
RSNAPSHOT_INCLUDE_STATES=('regular','absent','not_regular','unknown')
RSNAPSHOT_MASKED='unknown_directive'
RSNAPSHOT_KNOWN=RSNAPSHOT_KEPT|frozenset(('config_version','no_create_root','link_dest','verbose','loglevel','logfile',
                                          'lockfile','stop_on_stale_lockfile','rsync_short_args','rsync_long_args',
                                          'ssh_args','du_args','one_fs','include','exclude','include_file',
                                          'exclude_file','use_lazy_deletes','rsync_numtries','linux_lvm_snapshotsize',
                                          'linux_lvm_snapshotname','linux_lvm_vgpath','linux_lvm_mountpath'))


def rsnapshot_include_path(value):
    """The include_conf value as a path agents open, or None when it is outside the collected scope."""
    if not isinstance(value,str) or not value.startswith(RSNAPSHOT_INCLUDE_ROOT) or len(value)>4096 or '\x00' in value:return None
    parts=value.split('/')[1:]
    if len(parts)<2 or any(p in ('','.','..') for p in parts):return None
    return value


def validate_rsnapshot_timers(inventory):
    timers=inventory['rsnapshot_timers']
    bad=ValueError('Invalid rsnapshot timer evidence')
    if (not isinstance(timers,list) or len(timers)>16
            or not any(e['path']==RSNAPSHOT_CONF and e['kind']=='regular' for e in inventory['entries'])):
        raise bad
    seen=set()
    for row in timers:
        if not isinstance(row,dict) or set(row)!={'timer','service','active','account','level'}:raise bad
        if row['active'] is not None and type(row['active']) is not bool:raise bad
        for key,pattern in (('timer',r'[a-zA-Z0-9_@.:-]{1,181}\.timer'),
                            ('service',r'rsnapshot[A-Za-z0-9_@.:-]{0,180}\.service'),
                            ('level',r'[A-Za-z0-9_]{1,32}'),('account',r'[a-zA-Z_][a-zA-Z0-9_-]{0,31}')):
            if key in ('level','account') and row[key] is None:continue
            if not isinstance(row[key],str) or not re.fullmatch(pattern,row[key]):raise bad
        if row['timer'] in seen or (row['level'] is None and row['account'] is not None):raise bad
        seen.add(row['timer'])


def rsnapshot_alternate_paths(entries):
    """Only direct absolute invocations using conventional rsnapshot configuration names."""
    found=set()
    pattern=re.compile(r'(?:/usr/bin/rsnapshot|/usr/local/bin/rsnapshot)[ \t]+'
                       r'-[vtxqVD]*c[ \t]*(/etc/(?:rsnapshot(?:[.-][A-Za-z0-9_-]+)?|'
                       r'rsnapshot(?:\.d)?/[A-Za-z0-9_-]+)\.conf)'
                       r'[ \t]+[A-Za-z0-9_]+[ \t]*')
    for entry in entries:
        for kind in ('cron','anacron'):
            for job in (entry.get(kind) or {}).get('jobs',()):
                if kind=='cron' and job.get('account')!='root':continue
                if job.get('redacted') or job.get('command_truncated') or job.get('shell_truncated'):continue
                if job.get('shell') not in (None,'/bin/sh','/bin/bash','/bin/dash'):continue
                match=pattern.fullmatch(job['command']) if isinstance(job.get('command'),str) else None
                if match and match[1]!=RSNAPSHOT_CONF:found.add(match[1])
    return sorted(found)[:4]


def rsnapshot_include_paths(report,*,bounded=True):
    """The include_conf paths agents open for a parsed main report, in first-use order and bounded."""
    out=[]
    if not report.get('parsed'):return out
    for item in report['statements']:
        if item['directive']!='include_conf' or not item['values'] or item['line'] in report['inexact']:continue
        path=rsnapshot_include_path(item['values'][0])
        if path is not None and path not in out:out.append(path)
    return out[:RSNAPSHOT_INCLUDES] if bounded else out


def validate_rsnapshot_includes(includes,report,path):
    """Strictly validate the include_conf files agents report beside /etc/rsnapshot.conf (#1530 increment 6)."""
    if path!=RSNAPSHOT_CONF or not isinstance(includes,list):raise ValueError('Invalid rsnapshot includes')
    if [i.get('path') if isinstance(i,dict) else None for i in includes]!=rsnapshot_include_paths(report):
        raise ValueError('rsnapshot includes do not match the include_conf lines')
    _validate_rsnapshot_files(includes)


def validate_rsnapshot_nested(direct,nested,*,root=RSNAPSHOT_CONF,limit=RSNAPSHOT_INCLUDES):
    bad=ValueError('Invalid nested rsnapshot includes')
    if not isinstance(nested,list) or not nested or len(direct)+len(nested)>limit:
        raise bad
    queue=list(direct)
    seen={root,*(item['path'] for item in direct)}
    for parent in queue:
        if not parent['rsnapshot']:continue
        for path in rsnapshot_include_paths(parent['rsnapshot'],bounded=False):
            if len(queue)>=limit:break
            if path in seen:continue
            index=len(queue)-len(direct)
            if index>=len(nested) or not isinstance(nested[index],dict) or nested[index].get('path')!=path:
                raise bad
            child=nested[index]
            _validate_rsnapshot_files([child])
            queue.append(child)
            seen.add(path)
    if len(queue)!=len(direct)+len(nested):raise bad


def _validate_rsnapshot_files(includes):
    for item in includes:
        if set(item)!={'path','state','rsnapshot'} or item['state'] not in RSNAPSHOT_INCLUDE_STATES:raise ValueError('Invalid rsnapshot include')
        if item['state']!='regular':
            if item['rsnapshot'] is not None:raise ValueError('Invalid rsnapshot include')
            continue
        if not isinstance(item['rsnapshot'],dict) or item['rsnapshot'].get('parsed') is not True:raise ValueError('Invalid rsnapshot include')
        validate_rsnapshot(item['rsnapshot'],item['path'],included=True)


def rsnapshot_line(statement):
    """The single configuration line a reported statement stands for (app/startup_inventory rebuilds text with it)."""
    values=statement['values']
    if values is None:return statement['directive']+'\t-'
    return '\t'.join([statement['directive'],*values])


def validate_rsnapshot(report,path,included=False):
    """Strictly validate the logical rsnapshot.conf lines reported by newer agents (#1530), or with ``included`` the
    lines of one include_conf file (increment 6), whose unknown directive names agents mask."""
    if path!=RSNAPSHOT_CONF and not included:raise ValueError('rsnapshot statements outside /etc/rsnapshot.conf')
    if not isinstance(report,dict) or set(report)!=RSNAPSHOT_KEYS or type(report['parsed']) is not bool or type(report['truncated']) is not bool:
        raise ValueError('Invalid rsnapshot statements')
    statements=report['statements'];inexact=report['inexact']
    if not isinstance(statements,list) or len(statements)>RSNAPSHOT_STATEMENTS:raise ValueError('Invalid rsnapshot statements')
    if not isinstance(inexact,list) or len(inexact)>RSNAPSHOT_STATEMENTS or len(set(inexact))!=len(inexact):raise ValueError('Invalid rsnapshot inexact lines')
    if not report['parsed']:
        if report['error'] not in RSNAPSHOT_ERRORS or statements or inexact or report['truncated']:raise ValueError('Invalid rsnapshot error')
        return 0
    if report['error'] is not None:raise ValueError('Invalid rsnapshot error')
    previous=0;starts=set()
    for item in statements:
        if not isinstance(item,dict) or set(item)!={'line','end','directive','values'}:raise ValueError('Invalid rsnapshot statement')
        line,end,directive,values=item['line'],item['end'],item['directive'],item['values']
        if type(line) is not int or type(end) is not int or not previous<line<=end<=RSNAPSHOT_LINES:raise ValueError('Invalid rsnapshot statement lines')
        if not isinstance(directive,str) or len(directive)>RSNAPSHOT_NAME_LIMIT or any(c in directive for c in '\t\n\x00'):
            raise ValueError('Invalid rsnapshot directive')
        if values is None and directive in RSNAPSHOT_KEPT and directive not in RSNAPSHOT_LEVEL_KEPT:raise ValueError('rsnapshot values withheld for a retained directive')
        if values is not None:
            if values!=[] and directive not in RSNAPSHOT_KEPT:raise ValueError('rsnapshot value not retained by agents')
            if not isinstance(values,list) or len(values)>(2 if directive=='backup' else 3):raise ValueError('Invalid rsnapshot values')
            for index,value in enumerate(values):
                last=index==len(values)-1
                if not isinstance(value,str) or len(value)>CRON_COMMAND_LIMIT or any(c in value for c in '\n\x00'):raise ValueError('Invalid rsnapshot value')
                # Only the fourth field can hold tabs (split at most three times), and only the last field can be empty.
                if ('\t' in value and not (index==2 and value[:1]!='\t')) or (not value and not last):raise ValueError('Invalid rsnapshot value')
        if included and directive not in RSNAPSHOT_KNOWN and (directive!=RSNAPSHOT_MASKED or line not in inexact):raise ValueError('rsnapshot directive not masked by agents')
        text=rsnapshot_line(item)
        if text.startswith('#') or not re.search(r'\S',text):raise ValueError('Invalid rsnapshot statement')
        # A line led by whitespace right after a statement would be a continuation of it.
        if RSNAPSHOT_CONTINUATION.match(text) and previous and line==previous+1:raise ValueError('Invalid rsnapshot continuation')
        starts.add(line);previous=end
    if not all(type(i) is int and i in starts for i in inexact):raise ValueError('Invalid rsnapshot inexact lines')
    return len(statements)


# System git configuration (#1535): the agent parses /etc/gitconfig with git 2.43's config.c rules (target/agent.py
# parse_git_system_config) and reports only the entries app/git_system_config reads; every other entry is counted.
GIT_SYSTEM_CONFIG=git_system_config.SYSTEM_PATH
GIT_CONFIG_KEYS={'parsed','error','syntax_error','entries','withheld','inexact','whitespace_dependent','truncated'}
GIT_CONFIG_ERRORS=('over_limit','nul_byte','invalid_utf8')
GIT_CONFIG_SYNTAX=('unterminated_quote','invalid_escape','unterminated_section','invalid_section','invalid_subsection',
                   'invalid_key','invalid_key_line','too_many_entries')
GIT_CONFIG_REPORTED=1024
GIT_CONFIG_LINES=git_system_config.MAX_TEXT+1
GIT_CONFIG_SECTION=re.compile(r'[a-z0-9.-]+')
GIT_CONFIG_KEY=re.compile(r'[a-z][a-z0-9-]*')


# Included files (#1535 increment 4): beside /etc/gitconfig, agents report the files its include.path and known
# includeIf.<condition>.path entries name, when the exact value resolves (relative to the including file) to an
# already normalised absolute path below /etc. They follow includes inside included files the same way, depth first
# in git's reading order, to git's nesting depth and at most 16 files, reading each path once and never following a
# symlink. Each file is reduced like /etc/gitconfig, so only entries the contract reads keep their values.
GIT_CONFIG_INCLUDES=16
GIT_CONFIG_INCLUDE_DEPTH=git_system_config.MAX_INCLUDE_DEPTH
GIT_CONFIG_INCLUDE_ROOT='/etc/'
GIT_CONFIG_INCLUDE_STATES=('regular','absent','not_regular','unknown')
GIT_CONFIG_INCLUDE_CONDITIONS=('gitdir:','gitdir/i:','onbranch:','hasconfig:remote.*.url:')


def git_config_include_target(value,base):
    """The include path git would open from ``base``, when agents open it; otherwise None."""
    if not isinstance(value,str) or not value or '\x00' in value or len(value)>4096:return None
    if value.startswith('~') or value.startswith('%(prefix)/'):return None
    path=value if value.startswith('/') else base.rsplit('/',1)[0]+'/'+value
    if not path.startswith(GIT_CONFIG_INCLUDE_ROOT):return None
    parts=path.split('/')[1:]
    if len(parts)<2 or any(p in ('','.','..') for p in parts):return None
    return path


def git_config_include_values(report):
    """The include values of one parsed report that agents follow, in file order."""
    if not report or not report.get('parsed') or report.get('syntax_error') is not None:return
    skip=set(report['inexact'])|set(report['whitespace_dependent'])
    for item in report['entries']:
        if item['key']!='path' or item['value'] is None or item['line'] in skip:continue
        if item['section']=='include' and item['subsection'] is None:yield item['value']
        elif item['section']=='includeif' and item['subsection'] is not None and item['subsection'].startswith(GIT_CONFIG_INCLUDE_CONDITIONS):
            yield item['value']


def git_config_include_paths(report,reports):
    """The include paths agents read for a main report, given the reports already read (path -> report or None)."""
    out=[];seen={GIT_SYSTEM_CONFIG}
    def walk(current,base,depth):
        if depth>=GIT_CONFIG_INCLUDE_DEPTH:return
        for value in git_config_include_values(current):
            path=git_config_include_target(value,base)
            if path is None or path in seen:continue
            if len(out)>=GIT_CONFIG_INCLUDES:return
            seen.add(path);out.append(path)
            if reports.get(path) is not None:walk(reports[path],path,depth+1)
    walk(report,GIT_SYSTEM_CONFIG,0)
    return out


def validate_git_config_includes(includes,report,path):
    """Strictly validate the included files agents report beside /etc/gitconfig (#1535 increment 4)."""
    if path!=GIT_SYSTEM_CONFIG or not isinstance(includes,list) or len(includes)>GIT_CONFIG_INCLUDES:raise ValueError('Invalid git configuration includes')
    reports={}
    for item in includes:
        if not isinstance(item,dict) or set(item)!={'path','state','git_config'} or item['state'] not in GIT_CONFIG_INCLUDE_STATES:
            raise ValueError('Invalid git configuration include')
        if not isinstance(item['path'],str) or item['path'] in reports:raise ValueError('Invalid git configuration include')
        if item['state']=='regular':
            if not isinstance(item['git_config'],dict):raise ValueError('Invalid git configuration include')
            validate_git_config(item['git_config'],item['path'],included=True)
        elif item['git_config'] is not None:raise ValueError('Invalid git configuration include')
        reports[item['path']]=item['git_config']
    if [i['path'] for i in includes]!=git_config_include_paths(report,reports):
        raise ValueError('git configuration includes do not match the include entries')


def validate_git_config(report,path,included=False):
    """Strictly validate the /etc/gitconfig entries reported by newer agents (#1535), or with ``included`` those of
    one file it includes (increment 4)."""
    if path!=GIT_SYSTEM_CONFIG and not (included and git_config_include_target(path,GIT_SYSTEM_CONFIG)==path):
        raise ValueError('git configuration entries outside /etc/gitconfig')
    if not isinstance(report,dict) or set(report)!=GIT_CONFIG_KEYS or any(type(report[k]) is not bool for k in ('parsed','truncated')):
        raise ValueError('Invalid git configuration report')
    entries,inexact,spaced,withheld,syntax=report['entries'],report['inexact'],report['whitespace_dependent'],report['withheld'],report['syntax_error']
    if not isinstance(entries,list) or len(entries)>GIT_CONFIG_REPORTED:raise ValueError('Invalid git configuration entries')
    for lines in (inexact,spaced):
        if not isinstance(lines,list) or len(lines)>GIT_CONFIG_REPORTED or len(set(lines))!=len(lines):raise ValueError('Invalid git configuration lines')
    if type(withheld) is not int or not 0<=withheld<=git_system_config.MAX_ENTRIES:raise ValueError('Invalid git configuration withheld count')
    empty=not entries and not inexact and not spaced and not withheld and not report['truncated']
    if not report['parsed']:
        if report['error'] not in GIT_CONFIG_ERRORS or syntax is not None or not empty:raise ValueError('Invalid git configuration error')
        return 0
    if report['error'] is not None:raise ValueError('Invalid git configuration error')
    if syntax is not None:
        if not isinstance(syntax,dict) or set(syntax)!={'line','reason'} or type(syntax['line']) is not int or not 1<=syntax['line']<=GIT_CONFIG_LINES or syntax['reason'] not in GIT_CONFIG_SYNTAX or not empty:
            raise ValueError('Invalid git configuration syntax error')
        return 0
    previous=1;lines=set()
    for item in entries:
        if not isinstance(item,dict) or set(item)!={'line','section','subsection','key','value'}:raise ValueError('Invalid git configuration entry')
        line,section,sub,key,value=(item[k] for k in ('line','section','subsection','key','value'))
        if type(line) is not int or not previous<=line<=GIT_CONFIG_LINES:raise ValueError('Invalid git configuration entry line')
        if not isinstance(section,str) or not GIT_CONFIG_SECTION.fullmatch(section) or (sub is None and '.' in section):raise ValueError('Invalid git configuration section')
        if sub is not None and (not isinstance(sub,str) or len(sub)>CRON_COMMAND_LIMIT or any(c in sub for c in '\n\x00')):raise ValueError('Invalid git configuration subsection')
        if not isinstance(key,str) or not GIT_CONFIG_KEY.fullmatch(key):raise ValueError('Invalid git configuration key')
        if value is not None and (not isinstance(value,str) or len(value)>CRON_COMMAND_LIMIT or '\x00' in value):raise ValueError('Invalid git configuration value')
        if not git_system_config.retained(section,sub,key):raise ValueError('git configuration entry not retained by agents')
        lines.add(line);previous=line
    if not all(type(i) is int and i in lines for i in inexact+spaced):raise ValueError('Invalid git configuration lines')
    return len(entries)


# collectd (#1551): agents reduce each file under /etc/collectd, /etc/collectd.conf and /etc/collectd.d to the
# items app/collectd_exec reads (target/agent.py parse_collectd). Only top-level Include (with Filter),
# LoadPlugin, AutoLoadPlugin and PluginDir items and <Plugin exec> blocks keep values; other <Plugin exec>
# options keep only their key (values None) and every other item is dropped and counted.
COLLECTD_FILE='/etc/collectd.conf'
COLLECTD_DIRS=('/etc/collectd','/etc/collectd.d')
COLLECTD_KEYS={'parsed','error','syntax_error','items','dropped','truncated','redacted'}
COLLECTD_ERRORS=('nul_byte','invalid_utf8','too_deep')
COLLECTD_ITEM_LIMIT=2000
COLLECTD_VALUE_LIMIT=4096
COLLECTD_VALUES=64
COLLECTD_ACCOUNTS=128
COLLECTD_ID_MAX=2**32-2
COLLECTD_LINES=1024*1024+1
COLLECTD_TOP=('include','loadplugin','autoloadplugin','plugindir','plugin')
COLLECTD_SYNTAX=('option_without_value','expecting_eol','unexpected_block_end','block_name_expected',
                 'expecting_close_bracket','block_not_closed','unexpected_token')
COLLECTD_NUMBER=re.compile(r'[+-]?[0-9]*\.[0-9]+(?:[eE][+-][0-9]+)?|0[xX][0-9a-fA-F]+|0[0-7]+|[+-]?[0-9]+')
COLLECTD_KEY=re.compile(r'[0-9A-Za-z_]+')


def validate_gdm_settings(settings):
    from .gdm_config import KEYS
    if settings is None:
        return
    if not isinstance(settings,dict) or set(settings)-KEYS.keys():
        raise ValueError('Invalid GDM settings')
    for name,value in settings.items():
        allowed=('wayland','legacy-xorg','xorg','none') if KEYS[name][0]=='s' else ('true','false','0','1')
        if value!='invalid' and value not in allowed:
            raise ValueError('Invalid GDM setting')


def collectd_extra(path, scope):
    """Recognize separately selected collectd configuration without following an Include."""
    parts = path.split('/')
    return (path.endswith('.conf') and ('collectd' in parts or 'collectd.d' in parts
            or parts[-1]=='collectd.conf') and any(path==root or path.startswith(root+'/') for root in scope))


def collectd_reads(path):
    return path==COLLECTD_FILE or any(path.startswith(d+'/') for d in COLLECTD_DIRS)


def _collectd_values(values,block):
    # Only a block can have no values (liboconfig rejects a value-less simple option).
    if not isinstance(values,list) or (not values and not block) or len(values)>COLLECTD_VALUES:raise ValueError('Invalid collectd values')
    for value in values:
        if not isinstance(value,list) or len(value)!=2:raise ValueError('Invalid collectd value')
        kind,raw=value
        if kind=='boolean':
            if type(raw) is not bool:raise ValueError('Invalid collectd value')
        elif kind=='number':
            if not isinstance(raw,str) or not COLLECTD_NUMBER.fullmatch(raw):raise ValueError('Invalid collectd number')
        elif kind=='string':
            if not isinstance(raw,str) or len(raw)>COLLECTD_VALUE_LIMIT or '\x00' in raw:raise ValueError('Invalid collectd string')
        else:raise ValueError('Invalid collectd value')


def _collectd_item(item,kept):
    if not isinstance(item,dict) or set(item)!={'key','line','values','children','block'}:raise ValueError('Invalid collectd item')
    if not isinstance(item['key'],str) or not COLLECTD_KEY.fullmatch(item['key']) or len(item['key'])>256:raise ValueError('Invalid collectd key')
    if type(item['line']) is not int or not 0<item['line']<=COLLECTD_LINES or type(item['block']) is not bool:raise ValueError('Invalid collectd item')
    if kept:_collectd_values(item['values'],item['block'])
    elif item['values'] is not None:raise ValueError('collectd value not retained by agents')


COLLECTD_OPTION_BLOCKS=('loadplugin','autoloadplugin','plugindir')


def validate_collectd(report,path,scope=()):
    """Strictly validate the collectd configuration items reported by newer agents (#1551)."""
    if not collectd_reads(path) and not collectd_extra(path,scope):raise ValueError('collectd items outside the collectd configuration')
    # Agents from increment 4 also report the NSS lookups of the Exec account names; older agents do not.
    if not isinstance(report,dict) or set(report)-{'accounts'}!=COLLECTD_KEYS:raise ValueError('Invalid collectd items')
    for key in ('parsed','truncated','redacted'):
        if type(report[key]) is not bool:raise ValueError('Invalid collectd items')
    items=report['items']
    if type(report['dropped']) is not int or not 0<=report['dropped']<=COLLECTD_LINES or not isinstance(items,list) or len(items)>COLLECTD_ITEM_LIMIT:
        raise ValueError('Invalid collectd items')
    if not report['parsed']:
        if report['error'] not in COLLECTD_ERRORS or items or report['syntax_error'] is not None or report['dropped'] or report['truncated'] or report['redacted']:
            raise ValueError('Invalid collectd error')
        _collectd_accounts(report,set(),set())
        return 0
    if report['error'] is not None:raise ValueError('Invalid collectd error')
    error=report['syntax_error']
    if error is not None:
        if (not isinstance(error,dict) or set(error)!={'line','reason'} or error['reason'] not in COLLECTD_SYNTAX
                or type(error['line']) is not int or not 0<error['line']<=COLLECTD_LINES or items or report['dropped'] or report['truncated'] or report['redacted']):
            raise ValueError('Invalid collectd syntax error')
        _collectd_accounts(report,set(),set())
        return 0
    total=0;previous=0
    for item in items:
        _collectd_item(item,True)
        low=item['key'].lower();children=item['children']
        if low not in COLLECTD_TOP or not isinstance(children,list):raise ValueError('Invalid collectd item')
        # Items arrive in file order; a block's children follow its opening line.
        if item['line']<previous:raise ValueError('Invalid collectd item order')
        previous=item['line']
        if low=='plugin' and not (item['values'] and item['values'][0][0]=='string' and item['values'][0][1].lower()=='exec'):raise ValueError('collectd plugin block not retained by agents')
        # LoadPlugin, AutoLoadPlugin and PluginDir may be written as blocks (<LoadPlugin python> Globals true
        # </LoadPlugin>); agents keep the item and count its options as dropped, so children stay empty (#1729 review).
        if low not in ('include','plugin') and (children or (item['block'] and low not in COLLECTD_OPTION_BLOCKS)):raise ValueError('Invalid collectd item')
        if children and not item['block']:raise ValueError('Invalid collectd block')
        for child in children:
            if not isinstance(child,dict):raise ValueError('Invalid collectd item')
            child_key=child.get('key').lower() if isinstance(child.get('key'),str) else None
            kept=(child_key=='filter') if low=='include' else child_key in ('exec','notificationexec')
            _collectd_item(child,kept)
            if child['children']!=[] or not item['line']<child['line']:raise ValueError('Invalid collectd child')
        total+=1+len(children)
    if total>COLLECTD_ITEM_LIMIT:raise ValueError('Too many collectd items')
    users=set();groups=set()
    for item in items:
        if item['key'].lower()!='plugin':continue
        for child in item['children']:
            values=child['values']
            if child['key'].lower() in ('exec','notificationexec') and values and values[0][0]=='string':
                user,sep,group=values[0][1].partition(':');users.add(user)
                if sep and group:groups.add(group)
    # A truncated report is not evaluated, so it carries no lookups.
    _collectd_accounts(report,set() if report['truncated'] else users,set() if report['truncated'] else groups)
    return len(items)


def _collectd_accounts(report,users,groups):
    """Only the user and group names the file's Exec lines name may be looked up (no other passwd/group entry leaves the host)."""
    if 'accounts' not in report:return
    accounts=report['accounts']
    if not isinstance(accounts,dict) or set(accounts)!={'passwd','group','complete'} or type(accounts['complete']) is not bool:raise ValueError('Invalid collectd accounts')
    passwd,table=accounts['passwd'],accounts['group']
    # Lookups cut short by the inventory deadline report nothing, so no name is mistaken for a missing account.
    if not accounts['complete'] and (passwd or table):raise ValueError('Invalid collectd accounts')
    if not isinstance(passwd,dict) or not isinstance(table,dict) or len(passwd)>COLLECTD_ACCOUNTS or len(table)>COLLECTD_ACCOUNTS:raise ValueError('Invalid collectd accounts')
    if not set(passwd)<=users or not set(table)<=groups:raise ValueError('collectd account not named by an Exec line')
    def number(value):return type(value) is int and 0<=value<=COLLECTD_ID_MAX
    for entry in passwd.values():
        if not isinstance(entry,list) or len(entry)!=2 or not all(number(v) for v in entry):raise ValueError('Invalid collectd accounts')
    if not all(number(v) for v in table.values()):raise ValueError('Invalid collectd accounts')


# Squid (#1519): the agent splits /etc/squid/squid.conf and every other regular file under /etc/squid into the logical lines Squid 6.10 reads (target/agent.py
# parse_squid_conf) and keeps text only for the lines app/squid_helpers acts on. A statement without text is a
# dropped line that used a per-process macro.
SQUID_CONF='/etc/squid/squid.conf'
SQUID_DIR='/etc/squid'
SQUID_KEYS={'parsed','error','statements','long_lines','inexact','truncated'}
SQUID_ERRORS=('nul_byte','invalid_utf8')
SQUID_STATEMENTS=1024
SQUID_LONG_LINES=64
SQUID_LINES=1024*1024+1
SQUID_C_SPACE=' \t\n\v\f\r'
SQUID_W_SPACE=' \t\n\r'
SQUID_HELPERS=frozenset(('url_rewrite_program','redirect_program','store_id_program','storeurl_rewrite_program',
                         'auth_param','external_acl_type'))
SQUID_SETTINGS=frozenset(('cache_effective_user','cache_effective_group','configuration_includes_quoted_values'))
SQUID_MACROS=('${service_name}','${process_name}','${process_number}')
SQUID_UNMODELLED=frozenset(('sslcrtd_program','sslcrtvalidator_program','logfile_daemon','unlinkd_program',
                            'diskd_program','pinger_program','sslpassword_program','cache_dns_program'))


def squid_statement_kind(text):
    """The app/squid_helpers statement a logical line is, in the contract's order (same rule as the agent), or None."""
    rest=text.lstrip(SQUID_C_SPACE)
    for word in ('if','endif','else'):
        if rest.startswith(word) and (rest==word or rest[len(word)] in SQUID_C_SPACE):return 'control'
    if len(text)>=9 and text.startswith('include') and text[7] in SQUID_C_SPACE:return 'include'
    name=text[:next((i for i,ch in enumerate(text) if ch in SQUID_W_SPACE),len(text))]
    if name in SQUID_HELPERS:return 'helper'
    if name in SQUID_SETTINGS:return 'setting'
    if name in SQUID_UNMODELLED:return 'unmodelled'
    return None


def _squid_lines(values,limit):
    if not isinstance(values,list) or len(values)>limit or any(type(v) is not int or not 0<v<=SQUID_LINES for v in values) \
            or values!=sorted(set(values)):raise ValueError('Invalid Squid line numbers')


def validate_squid(report,path):
    """Strictly validate the logical squid.conf (or /etc/squid include candidate) lines reported by newer agents (#1519)."""
    if not path.startswith(SQUID_DIR+'/') or len(path)==len(SQUID_DIR)+1:raise ValueError('Squid statements outside /etc/squid')
    if not isinstance(report,dict) or set(report)!=SQUID_KEYS or type(report['parsed']) is not bool or type(report['truncated']) is not bool:
        raise ValueError('Invalid Squid statements')
    statements=report['statements']
    if not isinstance(statements,list) or len(statements)>SQUID_STATEMENTS:raise ValueError('Invalid Squid statements')
    _squid_lines(report['long_lines'],SQUID_LONG_LINES);_squid_lines(report['inexact'],SQUID_STATEMENTS)
    if not report['parsed']:
        if report['error'] not in SQUID_ERRORS or statements or report['long_lines'] or report['inexact'] or report['truncated']:
            raise ValueError('Invalid Squid error')
        return 0
    if report['error'] is not None:raise ValueError('Invalid Squid error')
    previous=0;starts=set();inexact=set(report['inexact'])
    for item in statements:
        if not isinstance(item,dict) or set(item)!={'line','end','text'}:raise ValueError('Invalid Squid statement')
        line,end,text=item['line'],item['end'],item['text']
        if type(line) is not int or type(end) is not int or not previous<line<=end<=SQUID_LINES:raise ValueError('Invalid Squid statement lines')
        if text is not None:
            # The rebuilt line must read back as this one logical line: no comment, no leading or trailing white
            # space and no trailing backslash that would continue it.
            if not isinstance(text,str) or not 0<len(text)<=CRON_COMMAND_LIMIT or any(c in text for c in '\n\r\x00') \
                    or text[0] in SQUID_C_SPACE+'#' or text[-1] in SQUID_C_SPACE+'\\':raise ValueError('Invalid Squid statement text')
            kind=squid_statement_kind(text)
            if kind is None and line not in inexact:raise ValueError('Squid text not retained by agents')
            if kind=='unmodelled':
                # Only the name, then the per-process macros the line used, in contract order and single-spaced.
                name,*macros=text.split(' ')
                if any(c in name for c in SQUID_W_SPACE) or macros!=[m for m in SQUID_MACROS if m in macros]:
                    raise ValueError('Squid value not retained by agents')
        elif line in inexact:raise ValueError('Invalid Squid inexact lines')
        starts.add(line);previous=end
    if not inexact<=starts:raise ValueError('Invalid Squid inexact lines')
    return len(statements)


# HAProxy (#1555): the agent tokenizes /etc/haproxy/haproxy.cfg with the parse_line() rules (target/agent.py
# parse_haproxy_conf) and re-serializes each statement with only the words app/haproxy_programs acts on. A
# statement without text is a line that did not tokenize, reported with its error code.
HAPROXY_CONF='/etc/haproxy/haproxy.cfg'
HAPROXY_CONF_DIR='/etc/haproxy/conf.d'
HAPROXY_KEYS={'parsed','error','statements','lines','final_lf','nul_line','inexact','truncated'}
HAPROXY_ERRORS=('invalid_utf8','too_many_lines')
HAPROXY_STATEMENTS=2048
HAPROXY_LINES=1024*1024
HAPROXY_LINE_ERRORS=frozenset(('environment_variable','quote_unmatched','brace_unmatched','variable_name_invalid',
                               'hex_escape_invalid','word_expand_invalid','too_many_words','agent_line_withheld'))


def haproxy_kept_words(words):
    """The words of one statement agents keep (same rule as target/agent.py haproxy_kept_words)."""
    prefix=words[:1] if words[0] in ('no','default') else []
    rest=words[len(prefix):]
    if not rest:return prefix
    head,args=rest[0],rest[1:]
    if head.startswith('.') or head in haproxy_programs.SECTIONS or head in ('external-check','master-worker','insecure-fork-wanted','lua-prepend-path','default-path','lua-load','lua-load-per-thread','command'):
        return prefix+rest
    if head=='option':
        if args and args[0] in ('external-check','start-on-reload'):return prefix+rest
        return prefix+[head]+(args[:1] if args and args[0] in haproxy_programs.CHECK_TYPE_OPTIONS else [])
    if head in ('server','server-template','chroot'):return prefix+[head]+args[:1]
    if head in ('user','uid','group','gid'):return prefix+[head]+args[:1]+(['-'] if len(args)>1 else [])
    return prefix+[head]


def haproxy_loads(path):
    """A /etc/haproxy/conf.d entry the RPM-family unit's "-f /etc/haproxy/conf.d" loads (HAProxy 2.8 haproxy.c):
    a direct child whose name does not start with "." and whose first ".cfg" ends the name. HAProxy stat()s it,
    so a symlink is followed and a directory or other non-regular file is skipped."""
    if not isinstance(path,str) or not path.startswith(HAPROXY_CONF_DIR+'/'):return False
    name=path[len(HAPROXY_CONF_DIR)+1:]
    if not name or '/' in name or name.startswith('.'):return False
    cut=name.find('.cfg')
    return cut>=0 and cut+4==len(name)


def validate_haproxy(report,path):
    """Strictly validate the haproxy.cfg and conf.d statements reported by newer agents (#1555)."""
    if path!=HAPROXY_CONF and not haproxy_loads(path):raise ValueError('HAProxy statements outside haproxy.cfg and loaded conf.d files')
    if not isinstance(report,dict) or set(report)!=HAPROXY_KEYS or any(type(report[k]) is not bool for k in ('parsed','final_lf','truncated')):
        raise ValueError('Invalid HAProxy statements')
    statements,inexact,lines=report['statements'],report['inexact'],report['lines']
    if not isinstance(statements,list) or len(statements)>HAPROXY_STATEMENTS or type(lines) is not int or not 0<=lines<=HAPROXY_LINES:
        raise ValueError('Invalid HAProxy statements')
    if not isinstance(inexact,list) or any(type(v) is not int for v in inexact) or inexact!=sorted(set(inexact)):raise ValueError('Invalid HAProxy inexact lines')
    nul=report['nul_line']
    if nul is not None and (type(nul) is not int or not 0<nul<=lines):raise ValueError('Invalid HAProxy NUL line')
    if not report['parsed']:
        if report['error'] not in HAPROXY_ERRORS or statements or inexact or lines or nul is not None or report['truncated'] or not report['final_lf']:
            raise ValueError('Invalid HAProxy error')
        return 0
    if report['error'] is not None or (not lines and not report['final_lf']):raise ValueError('Invalid HAProxy error')
    previous=0;texts=set()
    for item in statements:
        if not isinstance(item,dict) or set(item)!={'line','text','error'}:raise ValueError('Invalid HAProxy statement')
        line,text,error=item['line'],item['text'],item['error']
        if type(line) is not int or not previous<line<=lines or (nul is not None and line>=nul):raise ValueError('Invalid HAProxy statement lines')
        previous=line
        if text is None:
            if not isinstance(error,str) or error not in HAPROXY_LINE_ERRORS:raise ValueError('Invalid HAProxy line error')
            continue
        if error is not None or not isinstance(text,str) or not 0<len(text)<=CRON_COMMAND_LIMIT or any(c in text for c in '\n\r\x00') \
                or text[0] in haproxy_programs.C_SPACE+'#':raise ValueError('Invalid HAProxy statement text')
        texts.add(line)
        if line in inexact or text=='[':continue
        # The text must read back as the same statement and hold no value agents do not keep.
        try:words=haproxy_programs.parse_line(text,{'.LINE':str(line),'.FILE':path,'.SECTION':None})
        except haproxy_programs._TokenError:raise ValueError('Invalid HAProxy statement text') from None
        if not words or haproxy_kept_words(words)!=words:raise ValueError('HAProxy value not retained by agents')
    if not set(inexact)<=texts:raise ValueError('Invalid HAProxy inexact lines')
    return len(statements)


# fail2ban (#1263 increment 3): agents parse each jail-family file under /etc/fail2ban (target/agent.py
# parse_fail2ban_ini) and, across all of them, report only the keys app/fail2ban_jails reads and the keys their
# values interpolate. Every other key is withheld and counted; a reported secret-named key has its value None.
FAIL2BAN_DIR='/etc/fail2ban'
FAIL2BAN_JAIL_D=FAIL2BAN_DIR+'/jail.d'
FAIL2BAN_KEYS={'parsed','error','sections','withheld'}
FAIL2BAN_ERRORS=('nul_byte','invalid_utf8','parse_error','too_large','unsupported_section','unsupported_key')
FAIL2BAN_SECTION_LIMIT=512
FAIL2BAN_VALUE_LIMIT=8192
FAIL2BAN_REPORTED_LIMIT=4096
FAIL2BAN_KEY=re.compile(r'[^\s=:\[\]#;A-Z]+')
FAIL2BAN_SECTION=re.compile(r'[^\x00-\x1f\x7f\[\]]+')
FAIL2BAN_SECRET=re.compile(r'pass|secret|token|api[_.-]?key|credential|private',re.I)


def fail2ban_reads(path):
    directory,_,name=path.rpartition('/')
    return directory in (FAIL2BAN_DIR,FAIL2BAN_JAIL_D) and name.endswith(('.conf','.local'))


def fail2ban_value_ok(value):
    """A value the standard parser can produce and that round-trips through key = line1\n\tline2 serialization."""
    if not isinstance(value,str) or len(value)>FAIL2BAN_VALUE_LIMIT or any(c in value for c in '\x00\r') or value!=value.rstrip():return False
    lines=value.split('\n')
    if any(line!=line.strip() or re.search(r'\s;',line) for line in lines):return False
    return not any(line.startswith(('#',';')) for line in lines[1:])


def validate_alternate_fail2ban(inventory):
    import json
    group = inventory['fail2ban_alternate']
    if not isinstance(group, dict) or set(group) != {'root','jails','actions','support'} or len(json.dumps(group)) > 196608:
        raise ValueError('Invalid alternate fail2ban configuration')
    root = group['root']
    if not path_ok(root) or root not in inventory['scope'] or root == FAIL2BAN_DIR or not group['jails']:
        raise ValueError('Alternate fail2ban directory outside scope')
    regular = {e['path'] for e in inventory['entries'] if e['kind']=='regular' and e['path'].startswith(root+'/')}
    for key in ('jails','actions','support'):
        items = group[key]
        if not isinstance(items, dict) or set(items)-regular:
            raise ValueError('Unbound alternate fail2ban files')
        projected = {FAIL2BAN_DIR+p[len(root):]:v for p,v in items.items()}
        if key == 'jails':
            for path, report in projected.items():
                validate_fail2ban(report, path)
        elif projected:
            name = 'fail2ban_'+key
            validate_fail2ban_actions({name:projected, 'entries':[{'path':p,'kind':'regular'} for p in projected]},
                                      support=key=='support')
    if set(group['jails']) & set(group['support']):
        raise ValueError('Duplicate alternate fail2ban configuration')


def validate_fail2ban_host(inventory):
    from .fail2ban_provenance import fail2ban_path
    paths = {e['path'] for e in inventory['entries'] if e['kind'] == 'regular' and fail2ban_path(e['path'])}
    data = inventory['fail2ban_host']
    if (not paths or not isinstance(data, dict) or set(data) not in ({'process'}, {'process', 'rpm'})
            or data['process'] not in ('standard', 'alternate', 'mixed', 'not_seen', 'unknown')):
        raise ValueError('Invalid fail2ban process observation')
    if 'rpm' in data and 'startup_dpkg' in inventory:
        raise ValueError('Contradictory package evidence')
    records = data.get('rpm')
    if records is not None and (not isinstance(records, dict) or len(records)>512 or set(records)-paths or any(
            v is not None and (not isinstance(v, str) or not re.fullmatch('[a-f0-9]{64}', v)) for v in records.values())):
        raise ValueError('Invalid fail2ban RPM ownership')


def validate_fail2ban_actions(inventory, *, support=False):
    import json
    reports = inventory['fail2ban_support' if support else 'fail2ban_actions']
    pattern = (r'/etc/fail2ban/(?:filter\.d/(?:[^/]+\.d/)?[^/]+|fail2ban(?:\.d/[^/]+)?)\.(?:conf|local)'
               if support else r'/etc/fail2ban/action\.d/(?:[^/]+\.d/)?[^/]+\.(?:conf|local)')
    extra = ('Thread', 'lt_journal', 'lt_file', 'lt_short', 'lt_rfc5424', 'L_catalina', 'L_webapp') if support else ()
    paths = {e['path'] for e in inventory['entries'] if e['kind'] == 'regular'}
    if not isinstance(reports, dict) or not reports or len(reports) > len(paths) or len(json.dumps(reports)) > 196608:
        raise ValueError('Invalid fail2ban actions')
    for path, report in reports.items():
        if path not in paths or not re.fullmatch(pattern, path):
            raise ValueError('Unexpected fail2ban action path')
        count = validate_fail2ban(report, path, action=True)
        if report['withheld'] or (count or 0) > 256:
            raise ValueError('Invalid fail2ban action size')
        for section, keys in report['sections']:
            if section not in extra and section not in ('Definition', 'Init', 'INCLUDES', 'DEFAULT', 'ipt_oneport', 'ipt_multiport',
                         'ipt_allports', 'ipstype_ipset', 'ipstype_firewalld') and not re.fullmatch(
                    r'(?:Definition|Init)\?family=inet6?', section):
                raise ValueError('Unexpected fail2ban action section')
            if any(v is None for k, v in keys):
                raise ValueError('Partial fail2ban action')


def validate_fail2ban(report,path,*,action=False):
    """Strictly validate the fail2ban jail-family reduction reported by newer agents (#1263)."""
    if not action and not fail2ban_reads(path):raise ValueError('fail2ban keys outside the jail-family files')
    if not isinstance(report,dict) or set(report)!=FAIL2BAN_KEYS or type(report['parsed']) is not bool:raise ValueError('Invalid fail2ban report')
    sections,withheld=report['sections'],report['withheld']
    if not isinstance(sections,list) or len(sections)>FAIL2BAN_SECTION_LIMIT or type(withheld) is not int or not 0<=withheld<=10**6:
        raise ValueError('Invalid fail2ban report')
    if not report['parsed']:
        if (report['error'] not in FAIL2BAN_ERRORS and not (action and report['error']=='value_redacted')) or sections or withheld:raise ValueError('Invalid fail2ban error')
        return 0
    if report['error'] is not None:raise ValueError('Invalid fail2ban error')
    names=set();count=0
    for item in sections:
        if not isinstance(item,list) or len(item)!=2 or not isinstance(item[1],list):raise ValueError('Invalid fail2ban section')
        name,keys=item
        if (not isinstance(name,str) or not FAIL2BAN_SECTION.fullmatch(name) or name!=name.strip() or re.search(r'\s;',name)
                or name in names or (name=='DEFAULT' and names)):
            raise ValueError('Invalid fail2ban section name')
        names.add(name);seen=set()
        for pair in keys:
            if not isinstance(pair,list) or len(pair)!=2:raise ValueError('Invalid fail2ban key')
            key,value=pair
            if not isinstance(key,str) or not FAIL2BAN_KEY.fullmatch(key) or key in seen:raise ValueError('Invalid fail2ban key')
            if value is None:
                if not FAIL2BAN_SECRET.search(key):raise ValueError('fail2ban value withheld without a secret name')
            elif FAIL2BAN_SECRET.search(key) or not fail2ban_value_ok(value):raise ValueError('Invalid fail2ban value')
            seen.add(key);count+=1
    if count>FAIL2BAN_REPORTED_LIMIT:raise ValueError('Too many fail2ban keys')
    return count


def metadata(row):
    """Entry metadata without parsed cron/at/anacron/TCP wrappers/kdump/request-key/autofs/autofs configuration/ClamAV/Dovecot/strongSwan/lighttpd/LVM/PostgreSQL/dhcpd/dhcpd defaults/rsnapshot/Samba/collectd/CUPS/pam_namespace/Squid/HAProxy/DKMS/git/D-Bus service/fail2ban and syslog-ng option detail, for comparisons and incident evidence."""
    return {k:v for k,v in row.items() if k not in ('cron','at','anacron','tcp_wrappers','kdump','request_key','autofs','autofs_config','autofs_nss','ifplugd_defaults','clamav','dovecot','strongswan','ipsec_conf','lighttpd','lvm','postgresql','dhcpd','dhcpd_includes','dhcpd_defaults','rsnapshot','rsnapshot_includes','rsnapshot_nested','samba','collectd','cups','pam_namespace','squid','haproxy','dkms','git_config','git_config_includes','dbus_service','fail2ban','syslog_ng_options','syslog_ng')} if row is not None else None


def validate_systemctl_release(report):
    if not isinstance(report, dict):
        raise ValueError('Invalid systemctl release report')
    state = report.get('state')
    if state == 'observed':
        release = report.get('release')
        if set(report) == {'state', 'release'} and type(release) is int and 1 <= release <= 9999:
            return
    elif state in ('unavailable', 'unrecognized') and set(report) == {'state'}:
        return
    raise ValueError('Invalid systemctl release report')


def validate_systemd_manager(report):
    """Running PID 1 manager release (#702); the same normalized shape as the installed release."""
    if not isinstance(report, dict):
        raise ValueError('Invalid systemd manager report')
    state = report.get('state')
    if state == 'observed':
        release = report.get('release')
        if set(report) == {'state', 'release'} and type(release) is int and 1 <= release <= 9999:
            return
    elif state in ('not_booted', 'unavailable', 'unrecognized') and set(report) == {'state'}:
        return
    raise ValueError('Invalid systemd manager report')


# Installed Linux-PAM build (#1564 increment 4): target/agent.py inspect_linux_pam_release queries the package
# that ships pam_namespace.so (libpam-modules with dpkg, pam with rpm) only when namespace.conf is in scope.
LINUX_PAM_PACKAGES=('libpam-modules','pam')
LINUX_PAM_VERSION=re.compile(r'[0-9A-Za-z][0-9A-Za-z.+~^:_-]{0,127}')


def validate_linux_pam_release(report):
    if not isinstance(report,dict):raise ValueError('Invalid Linux-PAM release report')
    state=report.get('state')
    if state=='observed':
        if (set(report)=={'state','package','version'} and report['package'] in LINUX_PAM_PACKAGES
                and isinstance(report['version'],str) and LINUX_PAM_VERSION.fullmatch(report['version'])):return
    elif state=='not_installed':
        if set(report)=={'state','package'} and report['package'] in LINUX_PAM_PACKAGES:return
    elif state in ('unavailable','unrecognized') and set(report)=={'state'}:return
    raise ValueError('Invalid Linux-PAM release report')


# 50 built-in paths plus 16 custom paths exceeded 64 when pam_namespace joined built-in scope (#1564).
MAX_SCOPE=128
STARTUP_UNIT_VALUES = {
    'load': ('loaded', 'not-found', 'masked', 'error', 'bad-setting', 'merged', 'stub'),
    'active': ('active', 'reloading', 'inactive', 'failed', 'activating', 'deactivating', 'maintenance', 'refreshing'),
    'enabled': ('enabled', 'enabled-runtime', 'linked', 'linked-runtime', 'alias', 'masked', 'masked-runtime',
                'static', 'disabled', 'indirect', 'generated', 'transient', 'bad', 'unknown'),
    'origin': ('vendor', 'local', 'runtime', 'unknown'),
}
RUNIT_PROGRAM = re.compile(r'/etc/sv/[A-Za-z0-9_+@-][A-Za-z0-9_.+@-]{0,254}/(?:run|finish|log/run|control/[udxtkpcahiq12])')
RUNIT_DIRECTORY_ROOTS = ('/etc/service', '/etc/runit', '/etc/sv')
RUNIT_DIRECTORY_LIMIT = 256


def validate_runit_directories(report, scope, missing, files):
    if (not isinstance(report, dict) or set(report) != {'entries', 'truncated'}
            or type(report['truncated']) is not bool or not isinstance(report['entries'], list)
            or len(report['entries']) > RUNIT_DIRECTORY_LIMIT):
        raise ValueError('Invalid runit directory report')
    roots = set(RUNIT_DIRECTORY_ROOTS).intersection(scope).difference(missing)
    seen = set(files)
    for row in report['entries']:
        if not isinstance(row, dict) or set(row) != {'path', 'mode'}:
            raise ValueError('Invalid runit directory record')
        path, mode = row['path'], row['mode']
        if (not path_ok(path) or path in seen or type(mode) is not int or not 0 <= mode <= 0o7777
                or not any(path == root or path.startswith(root + '/') for root in roots)
                or any(str(parent) in files for parent in PurePosixPath(path).parents)):
            raise ValueError('Invalid runit directory record')
        seen.add(path)


CLOUD_INIT_SCRIPTS_ROOT = '/var/lib/cloud/scripts'
CLOUD_INIT_SCRIPT_DIRS = ('per-boot', 'per-instance', 'per-once')
CLOUD_INIT_ENTRY_LIMIT = 256


def _cloud_init_mode(value):
    return type(value) is int and 0 <= value <= 0o7777


def _cloud_init_noexec(value):
    return value is None or type(value) is bool


def _cloud_init_text(value, limit):
    return (isinstance(value, str) and 1 <= len(value) <= limit and value.isprintable()
            and len(value.encode('utf-8', 'surrogatepass')) <= limit)


def validate_cloud_init_host(inventory):
    from .cloud_init_provenance import script_path
    data = inventory['cloud_init_host']
    keys = {'disabled', 'finished', 'instance', 'once'}
    required = keys | {'package'}
    if (CLOUD_INIT_SCRIPTS_ROOT not in inventory['scope'] or not isinstance(data, dict)
            or set(data) not in (required, required | {'rpm'})
            or data['package'] not in ('installed', 'not_installed', 'unknown')
            or any(data[k] not in ('present', 'absent', 'unknown') for k in keys)):
        raise ValueError('Invalid cloud-init context')
    if 'rpm' in data and 'startup_dpkg' in inventory:
        raise ValueError('Contradictory cloud-init package evidence')
    owners = data.get('rpm')
    if owners is None:
        return
    paths = {e['path'] for e in inventory['entries'] if e['kind']=='regular' and script_path(e['path'])}
    if (not isinstance(owners, dict) or data['package']!='installed' or len(owners)>512 or set(owners)-paths
            or any(v is not None and (not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)) for v in owners.values())):
        raise ValueError('Invalid cloud-init RPM evidence')


def validate_cloud_init_scripts(report, scope):
    """The agent's metadata-only listing of the cloud-init script directories (#1271 increment 3).

    Exact shapes only, bounded, so app/cloud_init_scripts.assess can evaluate it. A directory the
    agent did not reach is simply absent and the contract reports it as not observed."""
    if CLOUD_INIT_SCRIPTS_ROOT not in scope:
        raise ValueError('Unscoped cloud-init script listing')
    if not isinstance(report, dict) or not set(report) <= set(CLOUD_INIT_SCRIPT_DIRS):
        raise ValueError('Invalid cloud-init script listing')
    for observed in report.values():
        if not isinstance(observed, dict) or observed.get('state') not in ('listed', 'absent', 'not_directory', 'unreadable'):
            raise ValueError('Invalid cloud-init script directory')
        if observed['state'] != 'listed':
            if set(observed) != {'state'}:
                raise ValueError('Invalid cloud-init script directory')
            continue
        entries = observed.get('entries')
        if (set(observed) != {'state', 'complete', 'noexec', 'entries'} or type(observed['complete']) is not bool
                or not _cloud_init_noexec(observed['noexec']) or not isinstance(entries, list)
                or len(entries) > CLOUD_INIT_ENTRY_LIMIT):
            raise ValueError('Invalid cloud-init script directory')
        names = set()
        for entry in entries:
            if not isinstance(entry, dict):
                raise ValueError('Invalid cloud-init script entry')
            name, kind = entry.get('name'), entry.get('type')
            if (not _cloud_init_text(name, 255) or name in ('.', '..') or '/' in name or name in names):
                raise ValueError('Invalid cloud-init script entry')
            names.add(name)
            if kind == 'file':
                ok = set(entry) == {'name', 'type', 'mode'} and _cloud_init_mode(entry['mode'])
            elif kind in ('directory', 'other'):
                ok = set(entry) == {'name', 'type'}
            elif kind == 'symlink':
                ok = set(entry) <= {'name', 'type', 'link_target', 'target'}
                if ok and 'link_target' in entry:
                    ok = _cloud_init_text(entry['link_target'], 4096)
                target = entry.get('target')
                if ok and target is not None:
                    ok = (isinstance(target, dict) and set(target) == {'type', 'mode', 'noexec'}
                          and target['type'] in ('file', 'directory', 'other') and _cloud_init_mode(target['mode'])
                          and _cloud_init_noexec(target['noexec']))
            else:
                ok = False
            if not ok:
                raise ValueError('Invalid cloud-init script entry')


# ifplugd host observation (#1377 increment 6): the agent's read-only /sys/class/net listing and the
# /usr/sbin/ifplugd [ -x ] result, sent only alongside a reduced /etc/default/ifplugd. Names must satisfy both
# app/ifplugd_init and app/ifplugd_hotplug, and type text is the decimal sysfs ARPHRD value only.
IFPLUGD_HOST_ERRORS=('unavailable','unreadable','over_limit','unexpected_name','budget_exhausted')
_IFPLUGD_IFNAME=re.compile(r'[^\x00-\x20/:\x7f]{1,15}')
_IFPLUGD_TYPE=re.compile(r'[0-9]{1,6}\n?')


def validate_ifplugd_evidence(inventory):
    from . import ifplugd_provenance as origin
    status = inventory.get('ifplugd_status')
    if not isinstance(status, dict):
        raise ValueError('Invalid ifplugd observation')
    keys = {'package', 'process', 'udev'}
    expected = {e['path'] for e in inventory['entries'] if e['kind'] == 'regular'
                and e['path'] != origin.UDEV and origin.ifplugd_path(e['path'])}
    if not expected and '/etc/ifplugd' not in inventory['scope']:
        raise ValueError('Unexpected ifplugd observation')
    if status.get('udev') == 'observed':
        keys.add('udev_sha256')
        expected.add(origin.UDEV)
        sha = status.get('udev_sha256')
        if not isinstance(sha, str) or not re.fullmatch('[0-9a-f]{64}', sha):
            raise ValueError('Invalid ifplugd udev digest')
    if (set(status) != keys or status['package'] not in ('installed', 'not_installed', 'unknown')
            or status['process'] not in ('observed', 'not_seen', 'unknown')
            or status['udev'] not in ('observed', 'not_found', 'unknown')):
        raise ValueError('Invalid ifplugd observation')
    if 'ifplugd_dpkg' in inventory:
        _validate_dpkg(inventory['ifplugd_dpkg'], expected, origin.MAX_FILES, 'ifplugd')


def validate_ifplugd_host(report,entries):
    """Strictly validate the ifplugd host observation and bind it to a reduced /etc/default/ifplugd."""
    if not any(isinstance(row,dict) and row.get('path')==IFPLUGD_DEFAULTS and 'ifplugd_defaults' in row for row in entries):
        raise ValueError('ifplugd host observation without reduced defaults')
    if not isinstance(report,dict) or set(report)!={'interfaces','interfaces_error','daemon_executable'}:
        raise ValueError('Invalid ifplugd host observation')
    if not isinstance(report['daemon_executable'],bool):raise ValueError('Invalid ifplugd daemon observation')
    interfaces,error=report['interfaces'],report['interfaces_error']
    if interfaces is None:
        if error not in IFPLUGD_HOST_ERRORS:raise ValueError('Invalid ifplugd host observation')
        return
    if error is not None or not isinstance(interfaces,list) or len(interfaces)>ifplugd_init.MAX_ENTRIES:
        raise ValueError('Invalid ifplugd host observation')
    seen=set()
    for item in interfaces:
        if not isinstance(item,dict):raise ValueError('Invalid ifplugd interface')
        name=item.get('name');state=item.get('type_state')
        keys={'name','device','type_state'}|({'type_text'} if state=='regular' else set())
        if set(item)!=keys or not isinstance(name,str) or not _IFPLUGD_IFNAME.fullmatch(name) or name in ('.','..') \
                or len(name.encode('utf-8','replace'))>15 or any('\ud800'<=c<='\udfff' for c in name) or name in seen or not isinstance(item['device'],bool) \
                or state not in ifplugd_init.TYPE_STATES or (state=='regular' and not (isinstance(item['type_text'],str) and _IFPLUGD_TYPE.fullmatch(item['type_text']))):
            raise ValueError('Invalid ifplugd interface')
        seen.add(name)


PERSISTENCE_ENTRY_LIMIT = 1024


def validate(inventory,*,entry_limit=None):
    if not isinstance(inventory,dict) or inventory.get('state') not in ('collected','incomplete'):
        raise ValueError('Invalid persistence inventory')
    scope=inventory.get('scope');entries=inventory.get('entries');gaps=inventory.get('gaps');missing=inventory.get('missing_roots')
    # Built-in scope grows with each additive startup mechanism, and agents add up to 16 custom paths
    # (target/agent.py validate_custom_paths), so the bound leaves room for both (#1666).
    if not isinstance(scope,list) or not 1<=len(scope)<=MAX_SCOPE or not all(path_ok(p) for p in scope) or len(set(scope))!=len(scope):
        raise ValueError('Invalid persistence scope')
    if 'systemctl_release' in inventory:
        if '/etc/systemd/system' not in scope:
            raise ValueError('Unscoped systemctl release report')
        validate_systemctl_release(inventory['systemctl_release'])
    if 'linux_pam_release' in inventory:
        if PAM_NAMESPACE_CONF not in scope:
            raise ValueError('Unscoped Linux-PAM release report')
        validate_linux_pam_release(inventory['linux_pam_release'])
    if 'systemd_manager' in inventory:
        if '/etc/systemd/system' not in scope:
            raise ValueError('Unscoped systemd manager report')
        validate_systemd_manager(inventory['systemd_manager'])
    limit=inventory.get('entry_limit',256)
    if type(limit) is not int or not 1<=limit<=PERSISTENCE_ENTRY_LIMIT:
        raise ValueError('Invalid persistence entry budget')
    if entry_limit is not None and (type(entry_limit) is not int or not 1<=entry_limit<=PERSISTENCE_ENTRY_LIMIT or limit>entry_limit):
        raise ValueError('Unrequested persistence entry budget')
    unwalked=inventory.get('unwalked_roots',[])
    if (not isinstance(unwalked,list) or any(p not in scope for p in unwalked)
            or len(unwalked)!=len(set(unwalked)) or (unwalked and inventory['state']!='incomplete')):
        raise ValueError('Invalid unwalked persistence roots')
    if not isinstance(entries,list) or len(entries)>limit or not isinstance(gaps,list) or len(gaps)>50 or not all(isinstance(g,str) and len(g)<=8192 for g in gaps):
        raise ValueError('Invalid persistence coverage')
    if not isinstance(missing,list) or any(p not in scope for p in missing):raise ValueError('Invalid missing persistence roots')
    if type(inventory.get('skipped')) is not int or inventory['skipped']<0:raise ValueError('Invalid persistence skipped count')
    seen=set();jobs=0
    for row in entries:
        if not isinstance(row,dict) or not path_ok(row.get('path')):raise ValueError('Invalid persistence path')
        path=row['path']
        if path in seen or not any(path==root or path.startswith(root+'/') for root in scope):raise ValueError('Duplicate or out-of-scope persistence entry')
        if any(path==root or path.startswith(root+'/') for root in missing):raise ValueError('Entry under missing persistence root')
        seen.add(path)
        if any(type(row.get(k)) is not int or row[k]<0 for k in ('uid','gid','mode','size','mtime_ns')) or row['mode']>0o7777:
            raise ValueError('Invalid persistence metadata')
        if row.get('kind')=='regular':
            if not isinstance(row.get('sha256'),str) or not re.fullmatch('[a-f0-9]{64}',row['sha256']):raise ValueError('Invalid persistence hash')
        elif row.get('kind')=='symlink':
            if not isinstance(row.get('target'),str) or not 1<=len(row['target'])<=4096 or '\x00' in row['target']:raise ValueError('Invalid persistence link')
        else:raise ValueError('Invalid persistence entry type')
        if 'runit_noexec' in row and (row['kind'] != 'regular' or type(row['runit_noexec']) is not bool
                or not any(root in scope and path.startswith(root + '/') for root in RUNIT_DIRECTORY_ROOTS)):
            raise ValueError('Invalid runit mount evidence')
        if 'cron' in row:
            if row['kind']!='regular':raise ValueError('Cron jobs require a regular file')
            jobs+=validate_cron(row['cron'])
        if 'at' in row:
            if row['kind']!='regular':raise ValueError('At jobs require a regular file')
            validate_at(row['at'],path)
        if 'anacron' in row:
            if row['kind']!='regular':raise ValueError('Anacron jobs require a regular file')
            validate_anacron(row['anacron'],path)
        if 'tcp_wrappers' in row:
            if row['kind']!='regular':raise ValueError('TCP wrappers commands require a regular file')
            validate_tcp_wrappers(row['tcp_wrappers'],path)
        if 'kdump' in row:
            if row['kind']!='regular':raise ValueError('kdump hooks require a regular file')
            validate_kdump(row['kdump'],path)
        if 'request_key' in row:
            if row['kind']!='regular':raise ValueError('request-key rules require a regular file')
            validate_request_key(row['request_key'],path)
        if 'autofs' in row:
            if row['kind']!='regular':raise ValueError('autofs master map requires a regular file')
            validate_autofs(row['autofs'],path)
        if 'autofs_nss' in row:
            if row['kind']!='regular':raise ValueError('Automount sources require a regular file')
            validate_autofs_nss(row['autofs_nss'],path)
        if 'autofs_config' in row:
            if row['kind']!='regular':raise ValueError('autofs configuration requires a regular file')
            validate_autofs_config(row['autofs_config'],path)
        if 'ifplugd_defaults' in row:
            if row['kind']!='regular':raise ValueError('ifplugd defaults require a regular file')
            validate_ifplugd_defaults(row['ifplugd_defaults'],path)
        for field in ('clamav_unit', 'clamav_once_unit'):
            if field not in row:
                continue
            if field == 'clamav_once_unit' and (path != '/etc/freshclam.conf' or 'clamav_unit' not in row):
                raise ValueError('Invalid ClamAV unit evidence')
            unit = row[field]
            if ('clamav' not in row or not clamav_unit_name(path) or not isinstance(unit, dict)
                    or set(unit) != {'load', 'active', 'enabled', 'account'}
                    or any(unit[k] not in STARTUP_UNIT_VALUES[k] for k in ('load', 'active', 'enabled'))
                    or (unit['account'] is not None and (unit['load'] != 'loaded'
                        or not isinstance(unit['account'], str)
                        or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]{0,63}', unit['account'])))):
                raise ValueError('Invalid ClamAV unit evidence')
        if 'clamav' in row:
            if row['kind']!='regular':raise ValueError('ClamAV options require a regular file')
            validate_clamav(row['clamav'],path)
        if 'lvm' in row:
            if row['kind']!='regular':raise ValueError('LVM settings require a regular file')
            validate_lvm(row['lvm'],path)
        if 'dovecot' in row:
            if row['kind']!='regular':raise ValueError('Dovecot statements require a regular file')
            validate_dovecot(row['dovecot'],path)
        if 'strongswan' in row:
            if row['kind']!='regular':raise ValueError('strongSwan statements require a regular file')
            validate_swanctl(row['strongswan'],path)
        if 'ipsec_conf' in row:
            if row['kind']!='regular':raise ValueError('ipsec.conf statements require a regular file')
            validate_ipsec_conf(row['ipsec_conf'],path)
        if 'lighttpd' in row:
            if row['kind']!='regular':raise ValueError('lighttpd tokens require a regular file')
            validate_lighttpd(row['lighttpd'],path)
        if 'postgresql' in row:
            if row['kind']!='regular':raise ValueError('PostgreSQL statements require a regular file')
            validate_postgresql(row['postgresql'],path)
        if 'dhcpd' in row:
            if row['kind']!='regular':raise ValueError('dhcpd tokens require a regular file')
            validate_dhcpd(row['dhcpd'],path)
        if 'dhcpd_includes' in row:
            if 'dhcpd' not in row:raise ValueError('dhcpd includes require reduced dhcpd tokens')
            validate_dhcpd_includes(row['dhcpd_includes'],row['dhcpd'],path)
        if 'dhcpd_defaults' in row:
            if row['kind']!='regular':raise ValueError('dhcpd defaults require a regular file')
            validate_dhcpd_defaults(row['dhcpd_defaults'],path)
        if 'samba' in row:
            if row['kind']!='regular':raise ValueError('Samba lines require a regular file')
            validate_samba(row['samba'],path)
        if 'rsnapshot' in row:
            if row['kind']!='regular':raise ValueError('rsnapshot statements require a regular file')
            validate_rsnapshot(row['rsnapshot'],path)
        if 'rsnapshot_includes' in row:
            if 'rsnapshot' not in row:raise ValueError('rsnapshot includes require parsed rsnapshot statements')
            validate_rsnapshot_includes(row['rsnapshot_includes'],row['rsnapshot'],path)
        if 'rsnapshot_nested' in row:
            if 'rsnapshot_includes' not in row:raise ValueError('Nested rsnapshot includes require direct evidence')
            validate_rsnapshot_nested(row['rsnapshot_includes'],row['rsnapshot_nested'])
        if 'git_config' in row:
            if row['kind']!='regular':raise ValueError('git configuration entries require a regular file')
            validate_git_config(row['git_config'],path)
        if 'syslog_ng_options' in row:
            if row['kind']!='regular':raise ValueError('syslog-ng options require a regular file')
            validate_syslog_ng_options(row['syslog_ng_options'],path)
        if 'syslog_ng' in row:
            if row['kind']!='regular':raise ValueError('syslog-ng configuration requires a regular file')
            validate_syslog_ng_config(row['syslog_ng'],path)
        if 'git_config_includes' in row:
            if 'git_config' not in row:raise ValueError('git configuration includes require parsed git configuration entries')
            validate_git_config_includes(row['git_config_includes'],row['git_config'],path)
        if 'cups_classes' in row:
            data=row['cups_classes']
            if path!='/etc/cups/classes.conf' or row['kind']!='regular' or (data is not None and (
                    not isinstance(data,dict) or set(data)!={'classes','memberships'}
                    or type(data['classes']) is not int or not 0<=data['classes']<=256
                    or type(data['memberships']) is not int or not 0<=data['memberships']<=4096
                    or (not data['classes'] and data['memberships']))):
                raise ValueError('Invalid CUPS classes')
        if 'gdm_settings' in row:
            if row['kind']!='regular' or path not in ('/etc/gdm/custom.conf','/etc/gdm3/custom.conf','/etc/gdm3/daemon.conf'):
                raise ValueError('Unbound GDM settings')
            validate_gdm_settings(row['gdm_settings'])
        if 'collectd' in row:
            if row['kind']!='regular':raise ValueError('collectd items require a regular file')
            validate_collectd(row['collectd'],path,scope)
        if 'cups' in row:
            if row['kind']!='regular':raise ValueError('CUPS rows require a regular file')
            validate_cups(row['cups'],path)
        if 'pam_namespace' in row:
            if row['kind']!='regular':raise ValueError('pam_namespace lines require a regular file')
            validate_pam_namespace(row['pam_namespace'],path)
        if 'squid' in row:
            if row['kind']!='regular':raise ValueError('Squid statements require a regular file')
            validate_squid(row['squid'],path)
        if 'haproxy' in row:
            if row['kind']!='regular':raise ValueError('HAProxy statements require a regular file')
            validate_haproxy(row['haproxy'],path)
        if 'dkms' in row:
            if row['kind']!='regular':raise ValueError('DKMS lines require a regular file')
            validate_dkms(row['dkms'],path)
        if 'fail2ban' in row:
            if row['kind']!='regular':raise ValueError('fail2ban keys require a regular file')
            validate_fail2ban(row['fail2ban'],path)
        if 'dbus_service' in row:
            if row['kind']!='regular':raise ValueError('D-Bus service keys require a regular file')
            validate_dbus_service(row['dbus_service'],path)
    if 'runit_runtime' in inventory:
        runtime = inventory['runit_runtime']
        if ('/etc/service' not in scope or not isinstance(runtime, dict) or not runtime
                or runtime.keys() - {'pid1', 'service_uid', 'initial_environment'}
                or ('initial_environment' in runtime and ('service_uid' not in runtime
                    or runtime['initial_environment'] not in ('path_only', 'empty', 'other')))
                or ('pid1' in runtime and runtime['pid1'] not in ('runit', 'systemd'))
                or ('service_uid' in runtime and (type(runtime['service_uid']) is not int
                                                 or not 0 <= runtime['service_uid'] < 4294967295))):
            raise ValueError('Invalid runit runtime evidence')
    if 'runit_unit' in inventory:
        unit = inventory['runit_unit']
        if (inventory.get('runit_runtime', {}).get('pid1') != 'systemd' or not isinstance(unit, dict)
                or unit.keys() != STARTUP_UNIT_VALUES.keys()
                or any(value not in STARTUP_UNIT_VALUES[key] for key, value in unit.items())):
            raise ValueError('Invalid runit systemd evidence')
    if 'runit_dpkg' in inventory:
        programs = {e['path'] for e in entries if e['kind'] == 'regular' and RUNIT_PROGRAM.fullmatch(e['path'])}
        _validate_dpkg(inventory['runit_dpkg'], programs, 128, 'runit')
    if 'runit_directories' in inventory:
        validate_runit_directories(inventory['runit_directories'], scope, missing, seen)
    if 'ipsec_host' in inventory:validate_ipsec_host(inventory)
    if 'cloud_init_host' in inventory:validate_cloud_init_host(inventory)
    if 'cloud_init_scripts' in inventory:
        validate_cloud_init_scripts(inventory['cloud_init_scripts'], scope)
    if jobs>CRON_TOTAL_JOBS:raise ValueError('Too many cron jobs')
    if 'dkms_tree' in inventory:validate_dkms_tree(inventory['dkms_tree'],scope)
    if 'rsnapshot_timers' in inventory:validate_rsnapshot_timers(inventory)
    if 'rsnapshot_alternates' in inventory:
        alternates=inventory['rsnapshot_alternates']
        if (not isinstance(alternates,list) or not 1<=len(alternates)<=4
                or [a.get('path') if isinstance(a,dict) else None for a in alternates]!=rsnapshot_alternate_paths(inventory['entries'])):
            raise ValueError('Unbound rsnapshot alternate configuration')
        _validate_rsnapshot_files(alternates)
    if 'rsnapshot_alternate_includes' in inventory:
        graphs=inventory['rsnapshot_alternate_includes']
        parents=inventory.get('rsnapshot_alternates',())
        if not isinstance(graphs,dict) or not graphs or not graphs.keys()<={p['path'] for p in parents}:
            raise ValueError('Unbound rsnapshot alternate includes')
        remaining=RSNAPSHOT_INCLUDES
        for parent in parents:
            path=parent['path']
            if path in graphs:
                children=graphs[path]
                validate_rsnapshot_nested([parent],children,root=path,limit=remaining+1)
                remaining-=len(children)
    if 'rsnapshot_package' in inventory:
        from . import rsnapshot_review
        rsnapshot_review.validate(inventory)
    if 'daemon_rpm' in inventory:
        from . import daemon_provenance
        daemon_provenance.validate_rpm(inventory,_validate_file_rpm)
    if 'git_package' in inventory:
        from . import config_origin
        config_origin.validate(inventory,'git',GIT_SYSTEM_CONFIG,'git_config')
    if 'pam_stack' in inventory:
        from . import pam_inventory
        pam_inventory.validate(inventory)
    if 'haproxy_host' in inventory:
        from . import haproxy_inventory
        haproxy_inventory.validate(inventory)
    if 'exim_host' in inventory:
        from . import exim_inventory
        exim_inventory.validate(inventory)
    if 'tuned' in inventory:
        from . import tuned_inventory
        tuned_inventory.validate(inventory)
    if 'mercurial' in inventory:
        from . import mercurial_inventory
        mercurial_inventory.validate(inventory)
    if 'request_key_order' in inventory:validate_request_key_order(inventory['request_key_order'],entries)
    if 'fail2ban_actions' in inventory:validate_fail2ban_actions(inventory)
    if 'fail2ban_host' in inventory:validate_fail2ban_host(inventory)
    if 'fail2ban_alternate' in inventory:validate_alternate_fail2ban(inventory)
    if 'fail2ban_support' in inventory:validate_fail2ban_actions(inventory,support=True)
    if 'tcp_wrapper_host' in inventory:validate_tcp_wrapper_host(inventory)
    if 'startup_dpkg' in inventory:
        from . import startup_packages
        startup_packages.validate(inventory['startup_dpkg'],entries,_validate_dpkg)
    if 'request_key_rpm' in inventory:
        if 'request_key_dpkg' in inventory:raise ValueError('Mixed request-key package evidence')
        validate_request_key_rpm(inventory['request_key_rpm'],entries)
    if 'request_key_dpkg' in inventory:validate_request_key_dpkg(inventory['request_key_dpkg'],entries)
    if 'lvm_rpm' in inventory:
        if 'lvm_dpkg' in inventory:raise ValueError('Conflicting LVM package evidence')
        _validate_file_rpm(inventory['lvm_rpm'],{e['path'] for e in entries if 'lvm' in e},LVM_DPKG_FILES,'LVM RPM')
    if 'lvm_dpkg' in inventory:validate_lvm_dpkg(inventory['lvm_dpkg'],entries)
    if 'autofs_dpkg' in inventory:validate_autofs_dpkg(inventory['autofs_dpkg'],entries)


    if 'syslog_ng_dpkg' in inventory:validate_syslog_ng_dpkg(inventory['syslog_ng_dpkg'],entries)
    if 'ifplugd_status' in inventory or 'ifplugd_dpkg' in inventory:validate_ifplugd_evidence(inventory)
    if 'ifplugd_host' in inventory:validate_ifplugd_host(inventory['ifplugd_host'],entries)


    if 'syslog_context' in inventory:validate_syslog_context(inventory['syslog_context'],entries)
    if 'lighttpd_rpm' in inventory:
        owners=inventory['lighttpd_rpm']
        paths={e['path'] for e in entries if 'lighttpd' in e}
        if not paths or 'lighttpd_dpkg' in inventory or (owners is not None and (
                not isinstance(owners,dict) or len(owners)>LIGHTTPD_DPKG_FILES or set(owners)-paths or any(
                    v is not None and (not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)) for v in owners.values()))):
            raise ValueError('Invalid lighttpd package evidence')
    if 'lighttpd_dpkg' in inventory:validate_lighttpd_dpkg(inventory['lighttpd_dpkg'],entries)
    if 'cups_host' in inventory:
        from .cups_provenance import config_path
        host=inventory['cups_host']
        paths={e['path'] for e in entries if e['kind']=='regular' and config_path(e['path'])}
        if (not isinstance(host,dict) or set(host)-{'rpm'}!={'state','uid'}
                or not (paths or any('cups' in e for e in entries))
                or host['state'] not in ('observed','not_seen','unknown','multiple')
                or (host['state']=='observed' and (type(host['uid']) is not int or not 0<=host['uid']<=0xffffffff))
                or (host['state']!='observed' and host['uid'] is not None)):
            raise ValueError('Invalid CUPS scheduler evidence')
        records=host.get('rpm')
        if ('rpm' in host and ('startup_dpkg' in inventory or not paths)) or (records is not None and (
                not isinstance(records,dict) or set(records)-paths or any(
                    v is not None and (not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)) for v in records.values()))):
            raise ValueError('Invalid CUPS package evidence')
    if 'gdm_host' in inventory:
        host=inventory['gdm_host']
        paths={e['path'] for e in entries if e['kind']=='regular' and e['path'].startswith(('/etc/gdm/','/etc/gdm3/'))}
        if not paths or not isinstance(host,dict) or set(host)-{'rpm'}!={'runtime'}:
            raise ValueError('Invalid GDM host evidence')
        validate_gdm_settings(host['runtime'])
        records=host.get('rpm')
        if ('rpm' in host and 'startup_dpkg' in inventory) or (records is not None and (
                not isinstance(records,dict) or len(records)>512 or set(records)-paths or any(
                    v is not None and (not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)) for v in records.values()))):
            raise ValueError('Invalid GDM package evidence')
    if 'collectd_host' in inventory:
        host=inventory['collectd_host']
        configs={e['path'] for e in entries if 'collectd' in e}
        if (not configs or not isinstance(host,dict) or set(host)-{'rpm'}!={'config','selection'}
                or host['selection'] not in ('not_seen','unknown','multiple','default','explicit','uncaptured')
                or (host['selection']=='explicit' and (not isinstance(host['config'],str) or host['config'] not in configs))
                or (host['selection']!='explicit' and host['config'] is not None)):
            raise ValueError('Invalid collectd selection')
        records=host.get('rpm')
        if ('rpm' in host and 'startup_dpkg' in inventory) or (records is not None and (
                not isinstance(records,dict) or len(records)>512 or set(records)-configs or any(
                    v is not None and (not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)) for v in records.values()))):
            raise ValueError('Invalid collectd package evidence')
    if 'dbus_host' in inventory:
        from .dbus_provenance import service_path
        host=inventory['dbus_host']
        records=host.get('rpm') if isinstance(host,dict) else None
        paths={e['path'] for e in entries if e['kind']=='regular' and service_path(e['path'])}
        if ('startup_dpkg' in inventory or not paths or not isinstance(records,dict)
                or set(host)!={'rpm'} or len(records)>32 or set(records)-paths or any(
                    v is not None and (not isinstance(v,str) or not re.fullmatch('[a-f0-9]{64}',v)) for v in records.values())):
            raise ValueError('Invalid D-Bus package evidence')
    if 'dbus_service_order' in inventory:validate_dbus_service_order(inventory['dbus_service_order'],entries,missing,scope)
    if inventory['state']=='collected' and (gaps or inventory['skipped']):raise ValueError('Persistence coverage contradicts collected state')


# Paths later agents added to built-in startup scope. Keep this list explicit and
# reviewed: only these additions compare against an earlier inventory's scope.
# TCP wrappers access files (#1390): spawn/twist/aclexec run commands when libwrap daemons accept connections.
# rsnapshot configuration (#1530): cmd_preexec/cmd_postexec, backup_script/backup_exec and backtick
# include_conf commands run as the invoking user, root from the packaged cron entry.
# System git configuration (#1535): aliases, pagers, editors, helpers, hooks and drivers run on
# git invocations by every account, including root cron jobs and package hooks.
# kdump configuration (#1538): kdump_pre, kdump_post, kdump_emergency and core_collector run as
# root in the crash-capture environment after a kernel crash.
# autofs master map (#1375): automount runs program maps it names as root on every key lookup.
# autofs configuration (#1375 increment 4): automount reads master_map_name and the other [autofs] settings
# from /etc/autofs.conf, and the packaged unit passes OPTIONS from /etc/default/autofs (Debian family) or
# /etc/sysconfig/autofs (RPM family), which automount also reads for settings such as MASTER_MAP_NAME.
# These three files only (not autofs_ldap_auth.conf or the map files), metadata and SHA-256.
# keyutils request-key configuration (#1632): the kernel's key upcall runs /sbin/request-key as
# root, which runs the program the best-matching rule names with requester-chosen arguments.
# ClamAV configuration (#1607): clamd runs VirusEvent on every detection and freshclam runs its
# On*Execute commands on update events; /etc/clamav on Debian, /etc/clamd.d and /etc/freshclam.conf on RPM.
# Dovecot configuration (#1620): the master process runs as root and execs every service executable
# its configuration names, as root unless drop_priv_before_exec is set; /etc/dovecot on both families.
# strongSwan swanctl configuration (#1624): charon runs each child's updown command as root through /bin/sh
# on CHILD_SA up/down; /etc/swanctl on Debian, /etc/strongswan (swanctl/ and strongswan.conf) on RPM.
# The Debian-family /etc/strongswan.conf and /etc/strongswan.d decide whether charon loads the updown plugin.
# Legacy /etc/ipsec.conf and /etc/ipsec.d (#1624 increment 7): strongSwan starter (Debian family) sends each
# conn's leftupdown/leftfirewall command to charon; Libreswan reads the same paths. Hashed only, not parsed.
# runit service directories (#1628): runsvdir (as root) makes runsv exec each service's run, finish,
# log/run and control programs; /etc/service (a symlink on Debian), /etc/runit and /etc/sv.
# lighttpd configuration (#1603): include_shell commands run as root while the configuration is parsed,
# piped loggers and FastCGI/SCGI bin-path backends as server.username; /etc/lighttpd on both families.
# LVM2 configuration cascade (#1599): lvm commands run thin/cache check, dump and repair executables
# and dmeventd loads plugins and runs thin/vdo commands as root; /etc/lvm/lvm.conf and lvmlocal.conf
# only. A custom /etc/lvm saved earlier already observed them, so they keep comparing. The /etc/lvm
# listing for host-tag lvm_<tag>.conf files (#1599 increment 4) captures only those names.
# PostgreSQL configuration (#1597): the server runs archive, restore, recovery and passphrase commands
# through /bin/sh and loads preload libraries as postgres; /etc/postgresql/<version>/<cluster> on Debian.
# ISC dhcpd configuration (#1593): dhcpd runs execute() programs on lease commit, release and expiry
# as its process user, and global-scope ones as root at every start; /etc/dhcp/dhcpd.conf and
# dhcpd6.conf, and the Debian-family /etc/default/isc-dhcp-server command-line defaults, only; and
# /etc/ltsp/dhcpd.conf, which that unit prefers when present (increment 6).
# syslog-ng configuration (#1570): syslog-ng runs program() sources and destinations, hook-commands()
# and confgen exec() commands as its user (root unless --user is passed); /etc/syslog-ng on both
# families, and the /etc/default/syslog-ng (Debian) or /etc/sysconfig/syslog-ng (RPM) option files only.
# collectd configuration (#1551): the exec plugin starts Exec programs at every daemon start and
# NotificationExec programs on every notification, as the user[:group] each line names; /etc/collectd
# (collectd.conf and collectd.conf.d) on Debian, /etc/collectd.conf and /etc/collectd.d on RPM.
# Samba configuration (#1580): smbd runs root preexec/postexec as root, preexec/postexec as the
# connecting user and global scripts from smb.conf; /etc/samba on both families, and the RPM-family
# /etc/sysconfig/samba options file only.
# CUPS configuration (#1532): cupsd runs the <ServerBin>/backend/<scheme> program named by each
# printers.conf DeviceURI for every print job, as root when the backend has no world-execute bit;
# /etc/cups (printers.conf, cups-files.conf, cupsd.conf and the rest) on both families.
# Squid configuration (#1519): squid starts the url_rewrite, store_id, auth_param and external_acl_type
# helper programs named in squid.conf and its includes, as cache_effective_user; /etc/squid on both families.
# The RPM-family /etc/sysconfig/squid unit environment file (increment 5) supplies SQUID_OPTS and SQUID_CONF
# (squid -f) to squid.service, and its ExecStartPre cache_swap.sh sources it as root. Metadata and SHA-256 only.
# HAProxy configuration (#1555): the master forks program sections and runs lua-load files while it parses
# haproxy.cfg, as root under the packaged unit, and workers fork external-check commands; /etc/haproxy on
# both families, and the /etc/default/haproxy (Debian) or /etc/sysconfig/haproxy (RPM) unit environment files only.
# ifplugd (#1377 increment 4): ifplugd runs /etc/ifplugd/ifplugd.action and the action.d programs through run-parts
# as root on link up/down; the init script and udev agent source /etc/default/ifplugd as root shell. Metadata/SHA-256 only.
# DKMS (#1524): dkms sources /etc/dkms/framework.conf, framework.conf.d/*.conf and per-module overrides
# such as /etc/dkms/<module>.conf with bash as root on every add, build, install and status; /etc/dkms only.
# The /usr/src listing (#1524 increment 4) captures only each /usr/src/<module>-<version>/dkms.conf, which dkms
# sources the same way.
# PostgreSQL data directories (#1597): /var/lib/postgresql/<version>/<cluster>/postgresql.auto.conf only,
# written by ALTER SYSTEM and read last by the server; and the RPM-family /var/lib/pgsql/data and
# /var/lib/pgsql/<version>/data postgresql.conf and postgresql.auto.conf only (increment 5).
# cloud-init script directories (#1271 increment 2): the final-stage scripts_per_boot, scripts_per_instance,
# scripts_per_once and scripts_vendor modules run every executable regular file in per-boot, per-instance,
# per-once and vendor as root; /var/lib/cloud/scripts only, listed only while no saved custom path overlaps it.
# pam_namespace (#1564): every login session that polyinstantiates a directory runs namespace.init or a
# per-directory iscript= as root; /etc/security/namespace.conf, namespace.d and namespace.init only.
# D-Bus system service directories (#1874 increment 2): on demand, dbus-daemon --system asks systemd to start a
# *.service file's SystemdService= unit or has the setuid-root launch helper run its Exec= as User=;
# /usr/local/share, /usr/share and the pre-usrmerge /lib dbus-1/system-services, top-level *.service files only,
# each listed only while no saved custom path overlaps it.
# Exim (#1887 increment 2): the Debian-family /etc/exim4 (conf.d, exim4.conf.template, update-exim4.conf.conf),
# the generated /var/lib/exim4 (config.autogenerated, the file exim4 actually reads there) and the RPM-family
# /etc/exim; pipe transports, queryprogram routers and ${run} expansions in them run commands while Exim
# handles mail. Metadata and SHA-256 only.
# GDM (#1405 increment 2): the Debian-family /etc/gdm3 and the upstream/RPM-family /etc/gdm; gdm runs the
# Init, PostLogin, PreSession and PostSession scripts there as root, and a failing PostLogin or PreSession
# script blocks the login. custom.conf/daemon.conf selects Wayland and XDMCP. Metadata and SHA-256 only.
ADDITIVE_BUILTIN_SCOPE=('/etc/anacrontab','/etc/hosts.allow','/etc/hosts.deny','/etc/rsnapshot.conf','/etc/gitconfig',
                        # System Mercurial configuration (#1932 increment 2): hgrc and hgrc.d/*.rc; every hg invocation
                        # runs its [hooks] shell commands, loads its [extensions] and offers its ! shell aliases.
                        # Metadata and SHA-256 only.
                        '/etc/mercurial','/etc/tuned','/usr/lib/tuned',
                        # kdump hook directories (#1538 increment 4): /etc/kdump/pre.d, post.d and emergency.d; the
                        # kdump-utils capture environment runs their executable entries as root after a kernel
                        # crash. Metadata and SHA-256 only.
                        '/etc/kdump',
                        # PAM service stacks (#1564 increment 5): /etc/pam.d, which every PAM-using program reads
                        # to choose the modules (pam_exec.so, pam_namespace.so) it loads and runs on each
                        # authentication and session. Metadata and SHA-256 only.
                        '/etc/pam.d','/usr/lib/pam.d',
                        # Mercurial prefix configuration (#1932 increment 3): <prefix>/etc/mercurial beside an hg
                        # in /usr/local/bin or /usr/bin, read before /etc/mercurial. Metadata and SHA-256 only.
                        '/usr/local/etc/mercurial','/usr/etc/mercurial',
                        '/etc/kdump.conf','/etc/auto.master','/etc/request-key.conf','/etc/request-key.d',
                        '/etc/clamav','/etc/clamd.d','/etc/freshclam.conf','/etc/dovecot',
                        # Dovecot's packaged protocol includes (#1620 increment 4). Metadata and SHA-256 only.
                        '/usr/share/dovecot/protocols.d',
                        '/etc/swanctl','/etc/strongswan','/etc/strongswan.conf','/etc/strongswan.d','/etc/ipsec.conf','/etc/ipsec.d','/etc/service','/etc/runit','/etc/sv','/etc/lighttpd',
                        '/etc/lvm/lvm.conf','/etc/lvm/lvmlocal.conf','/etc/lvm',
                        '/etc/autofs.conf','/etc/default/autofs','/etc/sysconfig/autofs','/etc/nsswitch.conf',
                        '/etc/postgresql','/var/lib/postgresql','/var/lib/pgsql','/var/lib/cloud/scripts',
                        '/etc/dhcp/dhcpd.conf','/etc/dhcp/dhcpd6.conf','/etc/default/isc-dhcp-server','/etc/ltsp/dhcpd.conf',
                        '/etc/syslog-ng','/etc/default/syslog-ng','/etc/sysconfig/syslog-ng',
                        '/etc/collectd','/etc/collectd.conf','/etc/collectd.d',
                        '/etc/samba','/etc/sysconfig/samba',
                        '/etc/cups',
                        # fail2ban (#1263 increment 2): hash all configuration as metadata and SHA-256 only.
                        '/etc/fail2ban',
                        '/etc/squid','/etc/sysconfig/squid',
                        '/etc/haproxy','/etc/default/haproxy','/etc/sysconfig/haproxy',
                        '/etc/ifplugd','/etc/default/ifplugd',
                        '/etc/dkms','/usr/src',
                        '/etc/exim4','/var/lib/exim4','/etc/exim',
                        '/etc/gdm3','/etc/gdm',
                        '/etc/security/namespace.conf','/etc/security/namespace.d','/etc/security/namespace.init')+DBUS_SERVICE_DIRS
NEWLY_IN_SCOPE_NOTE=(' Newly covered built-in paths are not in the earlier inventory, so they are listed separately '
                     'and not reported as added; collect a new baseline to include them in future comparisons.')


def compare(before,after):
    result={'state':'unavailable','changes':[], 'note':'No comparable complete prior inventory; absence is not evidence of removal.'}
    try:validate(before);validate(after)
    except ValueError:return result
    if before['state']!='collected' or after['state']!='collected':return result
    added=set(after['scope'])-set(before['scope'])
    def within(path,roots):return any(path==root or path.startswith(root+'/') for root in roots)
    # A custom path inside a directory that built-in scope added later is covered by it,
    # so a later agent stops listing it separately; that is not a narrower scope.
    removed=set(before['scope'])-set(after['scope'])
    if not added<=set(ADDITIVE_BUILTIN_SCOPE) or not all(within(path,added) for path in removed):
        return {**result,'note':'Inventory scope changed; collect another complete inventory with the same scope.'}
    # Paths a later agent added to built-in scope were never observed by the earlier
    # inventory, so their files are newly covered rather than added on the host.
    # A built-in file inside an earlier custom directory (#1599) was observed by that directory.
    def previously_scoped(path):return within(path,before['scope'])
    # Parsed cron detail is administrator-view data; change evidence stays metadata-only.
    old={r['path']:metadata(r) for r in before['entries']};new={r['path']:metadata(r) for r in after['entries'] if previously_scoped(r['path'])}
    changes=[]
    fields=('kind','sha256','target','uid','gid','mode','size')
    for path in sorted(old.keys()|new.keys()):
        previous=old.get(path);current=new.get(path)
        changed=[key for key in fields if (previous or {}).get(key)!=(current or {}).get(key)]
        if previous is None or current is None or changed:
            changes.append({'path':path,'kind':'added' if previous is None else 'removed' if current is None else 'changed',
                            'fields':changed,'before':previous,'after':current})
    compared={'state':'compared','changes':changes,'note':'Observed changes between complete inventories, not an approved baseline or a malware verdict. Modification time alone is ignored.'}
    newly=sorted(path for path in added if not within(path,before['scope']))
    if newly:compared['newly_in_scope']=newly
    # Earlier custom paths now inside new built-in scope were compared, not newly covered.
    if removed:compared['previously_custom']=sorted(removed)
    return compared


MAX_AGE=86400


def latest(s,host_id):
    from sqlalchemy import select
    from .incidents import Inspection
    return s.scalar(select(Inspection).where(Inspection.host_id==host_id,
        Inspection.report['persistence']['state'].as_string().is_not(None))
        .order_by(Inspection.created.desc(),Inspection.id.desc()).limit(1))


def status(s,host_id):
    import time
    from .db import Setting
    from .incidents import PersistenceBaseline,Inspection,digest
    active=s.get(Setting,'persistence-baseline:'+host_id)
    baseline=s.get(PersistenceBaseline,active.value['id']) if active else None
    row=latest(s,host_id)
    inv=row.report.get('persistence') if row else None
    eligible=False
    try:
        validate(inv)
        eligible=inv['state']=='collected' and 0<=time.time()-row.created<=MAX_AGE
    except ValueError:pass
    before=s.get(Inspection,baseline.inspection_id) if baseline else None
    trusted=bool(baseline and baseline.host_id==host_id and before and before.host_id==host_id and digest(before.report.get('persistence'))==baseline.evidence_digest)
    comparison=compare(before.report.get('persistence') if trusted else None,inv)
    if comparison['state']=='compared':
        comparison['note']='Compared with the administrator-reviewed startup baseline; matches are not a clean-host verdict.'
        if comparison.get('newly_in_scope'):comparison['note']+=NEWLY_IN_SCOPE_NOTE
    if active and not trusted:state='unavailable'
    elif not baseline:state='not_configured'
    elif not row or not 0<=time.time()-row.created<=MAX_AGE:state='stale'
    elif comparison['state']!='compared':state='unavailable'
    else:state='drifted' if comparison['changes'] else 'matches'
    return {'state':state,'baseline':({'id':baseline.id,'inspection_id':baseline.inspection_id,'actor':baseline.actor,
        'created':baseline.created,'reason':baseline.reason} if baseline else None),
        'latest':({'id':row.id,'created':row.created,'digest':digest(inv),'inventory':inv} if row else None),
        'eligible':eligible,'max_age_seconds':MAX_AGE,'comparison':comparison}


def review(s, host_id):
    """Read-only evidence review; file authenticity never grants approval."""
    current = status(s, host_id)
    latest_row = current['latest']
    current['file_review'] = assess_inventory(
        s, host_id, latest_row['inventory'] if latest_row else None)
    from .incidents import digest
    current['review_digest'] = digest(current['file_review'])
    return current


def assess_inventory(s, host_id, inventory):
    from . import file_status, known_good, ai_assessments
    from .db import config
    # Resolve authenticated bytes before checking the strict reuse contract.
    proofs = file_status.repositories(s, host_id)
    result = {'order': file_status.ORDER, 'items': [], 'coverage': 'unavailable',
        'note': 'Authentic file bytes do not establish safe startup behavior. '
                'Startup metadata lacks the complete process context required by the '
                'known-good database. Unresolved changes may be investigated with an '
                'explicitly requested AI plan; baseline approval remains manual.'}
    try:
        validate(inventory)
    except ValueError:
        return result
    result['coverage'] = inventory['state']
    result['gaps'] = inventory['gaps']
    result['skipped'] = inventory['skipped']
    result['missing_roots'] = inventory['missing_roots']
    cfg = config(s)
    policy = ai_assessments.digest(['startup-metadata-review-v1'])
    for entry in inventory['entries']:
        assessment = file_status.resolve(entry['path'], entry.get('sha256'), proofs)
        # Construct only the observed startup fields. Never accept a target's
        # identity_verified or known_good_context claim, or borrow a process's
        # verdict for an unbound startup entry with merely the same hash/path.
        snapshot = {'executable': entry['path'], 'sha256': entry.get('sha256')}
        hit = known_good.lookup(s, snapshot, cfg['ai_model'], [policy],
                               bypass=assessment['status'] == 'changed')
        # The current metadata-only inventory cannot satisfy the strict cache
        # contract. A future richer collector must separately bind startup context.
        result['items'].append({'path': entry['path'], 'sha256': entry.get('sha256'),
            **assessment, 'known_good': {'status': 'bypassed' if assessment['status'] == 'changed' else 'miss',
                'reason': 'Authenticated artifact mismatch.' if assessment['status'] == 'changed' else
                          'Complete verified startup/process context is unavailable.',
                'reusable_for_startup': False},
            'behavior_status': 'unresolved'})
        if hit:
            raise ValueError('Unexpected known-good match without verified startup context')
    return result


def approve(s,host_id,inspection_id,evidence_digest,expected,reason,actor,review_digest=None):
    import uuid
    from .db import Setting,audit
    from .incidents import PersistenceBaseline
    current=review(s,host_id)
    if review_digest is not None and review_digest != current['review_digest']:
        raise ValueError('File provenance changed; refresh and review again')
    actual=current['baseline']['id'] if current['baseline'] else ''
    if actual!=expected:raise ValueError('Baseline changed; refresh and review again')
    row=current['latest']
    if not current['eligible'] or not row or row['id']!=inspection_id or row['digest']!=evidence_digest:
        raise ValueError('Inspection changed, expired or incomplete; collect and review a fresh complete inventory')
    if current['baseline'] and current['baseline']['inspection_id']==inspection_id:raise ValueError('This inventory is already approved')
    reason=reason.strip()
    if not 10<=len(reason)<=4000:raise ValueError('Provide a review reason of 10–4000 characters')
    baseline=PersistenceBaseline(id=str(uuid.uuid4()),host_id=host_id,inspection_id=inspection_id,
        evidence_digest=evidence_digest,actor=actor,reason=reason)
    s.add(baseline);s.flush()
    s.merge(Setting(key='persistence-baseline:'+host_id,value={'id':baseline.id}))
    audit(s,'persistence baseline approved',host_id+' '+baseline.id+' '+inspection_id+' '+actor)
    return baseline.id


DEFAULT_MONITOR={'custom_paths':[],'enabled':False,'interval_hours':12,'link_incidents':False,'revision':''}


def monitor_policy(s,host_id):
    from .db import Setting
    row=s.get(Setting,'persistence-monitor:'+host_id)
    return {**DEFAULT_MONITOR,**(row.value if row else {})}


def schedule_tick(now=None):
    import time
    from sqlalchemy import select
    from .coordination import Lock
    from .db import Session,Setting,Host,Job
    from .worker import enqueue
    now=time.time() if now is None else now
    # The manual inspection endpoint uses this same queue lock.
    with Lock('security-inspection-queue'),Session() as s:
        for setting in s.scalars(select(Setting).where(Setting.key.like('persistence-monitor:%'))):
            policy=setting.value;host_id=setting.key.split(':',1)[1];host=s.get(Host,host_id)
            if not policy.get('enabled') or not host_lifecycle.active(host) or host.state=='enrolling' or not host.fingerprint:continue
            from .operations import host_quarantined
            if host_quarantined(s,host_id):continue
            if s.scalar(select(Job.id).where(Job.host_id==host_id,Job.state.in_(['queued','running','recovery_required'])).limit(1)):continue
            last=s.scalar(select(Job).where(Job.host_id==host_id,Job.action=='security-inspect').order_by(Job.created.desc()).limit(1))
            if last and now-last.created<policy['interval_hours']*3600:continue
            payload={'packages':[],'persistence':True,'_persistence_policy':policy['revision']}
            if policy.get('custom_paths'):payload['custom_paths']=policy['custom_paths']
            enqueue(s,host_id,'security-inspect',payload)


# In-app notification for the startup-change incident lifecycle. Reasons are fixed
# text: endpoint-supplied paths, hashes and link targets never reach the bell.
NOTIFICATION_SOURCE='file-integrity'
NOTIFICATION_KIND='startup-change'
NOTIFICATION_SUBJECT='startup-incident'
CLOSED_STATES=('resolved','false_positive')
NOTIFICATION_REASONS={
    'opened':'A startup inspection on this server differs from the approved startup baseline. Review the changed startup entries; a change is not a malware verdict.',
    'reopened':'A previously closed startup change on this server was observed again. Review the changed startup entries; a change is not a malware verdict.',
    'review-reopened':'An administrator reopened a startup change on this server. Review the changed startup entries; a change is not a malware verdict.',
    'resolved':'This startup change was closed by administrator review.',
    'server-deleted':'The server was deleted; its startup change no longer needs attention here.',
}


def _notification_link(host_id):
    return '#servers/'+host_id+'/integrity'


def notify(s,row,change,revision):
    """Publish one durable, admin-only notification revision for a startup incident.

    Advisory only: it never acknowledges, transitions, approves plans, changes a
    baseline or remediates. Closing an incident that never published (legacy
    history) adds nothing. The caller owns the surrounding transaction.
    """
    from . import notifications
    closing=change=='resolved'
    if closing and not s.get(notifications.NotificationEvent,notifications._event_id(
            NOTIFICATION_SOURCE,NOTIFICATION_KIND,NOTIFICATION_SUBJECT,row.id,row.host_id)):return
    notifications.publish(s,source=NOTIFICATION_SOURCE,kind=NOTIFICATION_KIND,
        subject_type=NOTIFICATION_SUBJECT,subject_id=row.id,host_id=row.host_id,
        subject_revision=change+':'+revision,severity='info' if closing else 'medium',
        reason=NOTIFICATION_REASONS[change],deep_link=_notification_link(row.host_id),
        minimum_role='admin',lifecycle='resolved' if closing else 'active')


def notify_review(s,row,previous):
    """Notify review transitions across the closed boundary; acknowledgement is silent."""
    revision=repr(row.updated)
    if row.state in CLOSED_STATES and previous not in CLOSED_STATES:notify(s,row,'resolved',revision)
    elif row.state not in CLOSED_STATES and previous in CLOSED_STATES:notify(s,row,'review-reopened',revision)


def resolve_host_notifications(s,host_id):
    """Resolve still-active startup-change notifications for a deleted server."""
    from sqlalchemy import select
    from . import notifications
    N=notifications.NotificationEvent;R=notifications.NotificationRevision
    rows=s.execute(select(N.subject_id).join(R,(R.event_id==N.id)&(R.revision==N.revision)).where(
        N.source==NOTIFICATION_SOURCE,N.kind==NOTIFICATION_KIND,N.host_id==host_id,R.lifecycle=='active')).scalars().all()
    for incident_id in rows:
        notifications.publish(s,source=NOTIFICATION_SOURCE,kind=NOTIFICATION_KIND,
            subject_type=NOTIFICATION_SUBJECT,subject_id=incident_id,host_id=host_id,
            subject_revision='server-deleted',severity='info',reason=NOTIFICATION_REASONS['server-deleted'],
            deep_link=_notification_link(host_id),minimum_role='admin',lifecycle='resolved')


def record_changes(s,host_id,inspection_id):
    import time
    from .incidents import PersistenceIncident,PersistenceDetection,digest
    if not monitor_policy(s,host_id)['link_incidents']:return
    assessment=status(s,host_id)
    if assessment['state']!='drifted' or assessment['latest']['id']!=inspection_id:return
    changes=assessment['comparison']['changes'];baseline_id=assessment['baseline']['id']
    # Modification times do not define change identity; they can vary on repeats.
    stable=[{**c,**{side:({k:v for k,v in c[side].items() if k!='mtime_ns'} if c[side] else None) for side in ('before','after')}} for c in changes]
    identifier=digest({'host':host_id,'baseline':baseline_id,'changes':stable})
    row=s.get(PersistenceIncident,identifier)
    previous=row.state if row else None
    if row:
        row.updated=max(time.time(),row.updated+.000001);row.state='open'
    else:
        row=PersistenceIncident(id=identifier,host_id=host_id,baseline_id=baseline_id,evidence={'changes':changes,'classification':'startup_change_not_malware_verdict'})
        s.add(row)
    # Repeat detections of an open/acknowledged incident are unchanged observations.
    if previous is None:notify(s,row,'opened',inspection_id)
    elif previous in CLOSED_STATES:notify(s,row,'reopened',inspection_id)
    s.add(PersistenceDetection(inspection_id=inspection_id,incident_id=identifier))
