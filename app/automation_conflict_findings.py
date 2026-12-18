"""Read-only automation conflict findings for one server (#1965, part of #405).

Derives behavior tags from the *stored* startup inventory (parsed cron and anacron jobs, plus
local systemd timer files), combines them with stored job evidence and returns the findings of
the pure ``automation_conflicts.classify`` contract. Nothing runs on the host, no AI is used and
no disable plan or action is produced or offered.

Tags come only from the resolved commands of known tools in a job's command line, never from
a file or job name. A systemd timer file is inventoried without its unit contents, so it has
no tags and is reported as ``insufficient_evidence`` rather than omitted.

Evidence is linked to one entry only when the stored job output names the process that held
the package-manager lock (apt and zypper print it) and exactly one tagged entry runs that tool.
Everything else (interrupted jobs, locks without a named holder, ambiguous holders) is counted
as unlinked evidence; a schedule overlap alone is never treated as proof.
"""
import posixpath
import re
import shlex
import time

from sqlalchemy import select

from . import automation_conflicts, persistence
from .db import Job
from .incidents import digest

EVIDENCE_WINDOW=30*86400
EVIDENCE_JOBS=200
# Stored job actions that correspond to the contract's affected operations.
OPERATION_ACTIONS={'patch':'patch','release-upgrade':'release','reboot':'reboot'}
TIMER_ROOTS=('/etc/systemd/system',)

PACKAGE_TOOLS={'apt','apt-get','aptitude','dnf','dnf-automatic','yum','yum-cron','microdnf','zypper','unattended-upgrade','unattended-upgrades'}
PACKAGE_READ_ONLY={'list','show','search','info','policy','help','--help','-h','--version','-v','repolist','history','changelog','depends','rdepends'}
DPKG_WRITE={'-i','--install','-r','--remove','-P','--purge','--configure','-a','--unpack'}
RPM_WRITE={'-i','-U','-F','-e','--install','--upgrade','--freshen','--erase','-ivh','-Uvh','-Fvh'}
FIRMWARE_TOOLS={'fwupdmgr','fwupdtool'}
FIRMWARE_WRITE={'update','upgrade','install','refresh','reinstall','downgrade','activate','local-install'}
SYSTEMCTL_STOP={'stop','kill','disable','mask','restart'}
NETWORK_UNITS={'ssh','sshd','networking','NetworkManager','systemd-networkd','network'}
FIREWALL_TOOLS={'iptables','ip6tables','iptables-restore','ip6tables-restore','nft','ufw','firewall-cmd','ifdown'}
FIREWALL_READ_ONLY={'-L','--list','-S','--list-rules','status','list','--state','--list-all','-n'}
# Transparent wrappers -> options that take a separate argument; a positional count is skipped after options.
WRAPPERS={'sudo':({'-u','-g','-C','-h','-p','-U','-r','-t','-D'},0),'nice':({'-n'},0),'ionice':({'-c','-n','-p'},0),'nohup':(set(),0),
    'env':({'-u','-C','-S'},0),'timeout':({'-s','-k','--signal','--kill-after'},1),'flock':({'-w','-E','--timeout','--conflict-exit-code'},1),
    'chronic':(set(),0),'setsid':(set(),0),'systemd-cat':({'-t','-p'},0),'run-one':(set(),0),'cronic':(set(),0)}
SHELLS={'sh','bash','dash'}
MANAGED_CONFIG=re.compile(r'(/etc/apt/sources\.list(\.d)?|/etc/apt/apt\.conf\.d|/etc/yum\.repos\.d|/etc/dnf/dnf\.conf|/etc/zypp/repos\.d)(?:/|$)')
COPY_TOOLS={'cp','ln','install','rsync'}
WRITE_TOOLS={'mv','rm','tee','truncate','curl','wget'}
LOCK_PATTERNS=(
    re.compile(r'Could not get lock|Unable to acquire the dpkg frontend lock|Waiting for cache lock'),
    re.compile(r'Waiting for process with pid \d+ to finish|Another app is currently holding the yum lock|Existing lock /var/run/yum\.pid'),
    re.compile(r'System management is locked by the application'),
)
HOLDER=re.compile(r'held by process \d+ \(([^()\s]{1,32})\)|locked by the application with pid \d+ \(([^()\s]{1,32})\)')
GAPS=[
    'Tags come from resolved commands of known tools in parsed cron and anacron jobs; scripts those commands run are not read, and run-parts directories are not expanded.',
    'Local systemd timer files are inventoried without their unit or service contents, so every timer is reported as insufficient evidence.',
    'Evidence is linked only when a stored job names the process holding the package lock and exactly one tagged entry runs that tool; other evidence is counted as unlinked.',
    'Upcoming maintenance windows are not evaluated, so no finding is classified as likely by schedule here.',
    'This view never offers a disable plan or action; disabling or restoring automation is out of scope.',
]


def _segments(command):
    """Split one shell command line into simple-command word lists (best effort, never executed)."""
    try:
        lexer=shlex.shlex(command,posix=True,punctuation_chars=';&|()<>');lexer.whitespace_split=True;words=list(lexer)
    except ValueError:words=command.split()
    out=[];current=[];redirect=False
    for word in words:
        if word and set(word)<=set(';&|()<>'):
            # A redirection's target is a file name, not a command or an argument.
            if set(word)&set('<>'):
                if current and current[-1] in ('0', '1', '2'):
                    current.pop()
                redirect=True
                continue
            if current:out.append(current)
            current=[];continue
        if redirect:redirect=False;continue
        current.append(word)
    if current:out.append(current)
    return out


def _resolve(words):
    """Drop environment assignments and transparent wrappers; return (tool basename, arguments)."""
    i=0
    while i<len(words):
        word=words[i];base=posixpath.basename(word)
        if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*=.*',word):i+=1;continue
        if base in WRAPPERS:
            takes,positional=WRAPPERS[base];i+=1
            while i<len(words) and words[i].startswith('-') and words[i]!='-':
                i+=2 if words[i] in takes else 1
            i+=positional
            continue
        return base,words[i+1:]
    return None,[]


def _copy_writes_config(tool, args):
    """Identify literal destinations of common local copy and backup commands."""
    operands = []
    target = None
    directories = remove_source = False
    options = True
    words = iter(args)
    for word in words:
        if options and word == '--':
            options = False
        elif not options or not word.startswith('-') or word == '-':
            operands.append(word)
        elif word in ('--help', '--version'):
            return False
        elif tool == 'rsync':
            if word == '--dry-run' or (re.fullmatch(r'-[avzrhPLHAXqctpulgoDSn]+', word) and 'n' in word):
                return False
            if word == '--remove-source-files':
                remove_source = True
            if word in ('-e', '--rsh', '--exclude', '--include', '--files-from', '--exclude-from', '--include-from'):
                next(words, None)
        elif word == '--target-directory':
            target = next(words, None)
        elif word.startswith('--target-directory='):
            target = word.partition('=')[2]
        elif word == '--directory' and tool == 'install':
            directories = True
        elif word in ('--suffix', '--mode', '--group', '--owner', '--context'):
            next(words, None)
        elif not word.startswith('--'):
            for index, flag in enumerate(word[1:], 2):
                if flag == 't':
                    target = word[index:] or next(words, None)
                    break
                if flag == 'S' or (tool == 'install' and flag in 'mgo'):
                    if not word[index:]:
                        next(words, None)
                    break
                if tool == 'install' and flag == 'd':
                    directories = True
    if directories or remove_source:
        return any(MANAGED_CONFIG.match(path) for path in operands)
    if target is not None:
        return bool(operands and MANAGED_CONFIG.match(target))
    return len(operands) >= 2 and bool(MANAGED_CONFIG.match(operands[-1]))


def behaviors(command):
    """Return the sorted contract behavior tags a command line's known tools establish."""
    tags=set()
    for output in re.finditer(r'''>>?\s*["']?([^\s;&|<>"']+)''', command):
        if MANAGED_CONFIG.match(output.group(1)):
            tags.add('rewrites_managed_config')
    for words in _segments(command):
        tool,args=_resolve(words)
        if tool is None or tool in ('test','['):continue
        if tool in SHELLS and '-c' in args[:-1]:
            tags.update(behaviors(args[args.index('-c')+1]));continue
        first=next((a for a in args if not a.startswith('-')),None)
        if tool in PACKAGE_TOOLS and not (first in PACKAGE_READ_ONLY or set(args)&{'--help','--version'}):tags.add('runs_package_manager')
        if tool=='dpkg' and set(args)&DPKG_WRITE:tags.add('runs_package_manager')
        if tool=='rpm' and set(args)&RPM_WRITE:tags.add('runs_package_manager')
        if tool in FIRMWARE_TOOLS and first in FIRMWARE_WRITE:tags.add('runs_firmware_updater')
        if tool=='rpi-eeprom-update' and set(args)&{'-a','-d'}:tags.add('runs_firmware_updater')
        if tool=='reboot' or (tool=='shutdown' and any(a=='-r' or a=='--reboot' or (a.startswith('-') and not a.startswith('--') and 'r' in a) for a in args)) or (tool=='init' and args[:1]==['6']):
            tags.add('reboots_host')
        if tool=='systemctl' and first in ('reboot','kexec'):tags.add('reboots_host')
        units=[a for a in args if not a.startswith('-')][1:] if tool=='systemctl' else []
        if tool=='systemctl' and first in SYSTEMCTL_STOP and any('mrpatchy' in u.lower() for u in units):tags.add('stops_managed_helper')
        if tool in ('pkill','killall') and any('mrpatchy' in a.lower() for a in args):tags.add('stops_managed_helper')
        if tool=='systemctl' and first in SYSTEMCTL_STOP and any(u.removesuffix('.service') in NETWORK_UNITS for u in units):tags.add('changes_access_network')
        if tool in FIREWALL_TOOLS and not (set(args)&FIREWALL_READ_ONLY):tags.add('changes_access_network')
        if tool=='ip' and 'link' in args and 'down' in args:tags.add('changes_access_network')
        if tool=='nmcli' and set(args)&{'down','off'}:tags.add('changes_access_network')
        if tool in COPY_TOOLS and _copy_writes_config(tool, args):
            tags.add('rewrites_managed_config')
        if (tool in WRITE_TOOLS or (tool=='sed' and any(a.startswith('-i') or a=='--in-place' for a in args))) and any(MANAGED_CONFIG.match(a) for a in args):
            tags.add('rewrites_managed_config')
    return sorted(tags)


def tools(command):
    found=set()
    for words in _segments(command):
        tool,args=_resolve(words)
        if tool in SHELLS and '-c' in args[:-1]:found|=tools(args[args.index('-c')+1])
        elif tool:found.add(tool)
    return found


def entries(inventory):
    """Normalize stored inventory into contract entries plus the tool names each one runs."""
    out=[];ran={}
    for entry in inventory.get('entries',()):
        path=entry['path']
        jobs=[(str(j['line']),j['command'],j.get('command_truncated',False)) for j in entry.get('cron',{}).get('jobs',())]
        mech='cron_entry'
        if 'anacron' in entry:
            # Keyed by line: anacron identifiers can repeat (duplicate_of_line).
            jobs=[(str(j['line']),j['command'],j.get('command_truncated',False)) for j in entry['anacron'].get('jobs',())];mech='anacron_job'
        for key,command,truncated in jobs:
            entry_id=path+'#'+key
            out.append({'entry_id':entry_id,'mechanism':mech,'path':path,'command':command,'command_truncated':bool(truncated),
                'digest':digest({'path':path,'job':key,'command':command,'sha256':entry.get('sha256')}),'behaviors':behaviors(command),'enabled':True,'next_run':None})
            ran[entry_id]=tools(command)
        if entry.get('kind')=='regular' and path.endswith('.timer') and any(path.startswith(root+'/') for root in TIMER_ROOTS):
            sha=entry.get('sha256')
            out.append({'entry_id':path,'mechanism':'systemd_timer','path':path,'command':None,'command_truncated':False,
                'digest':sha if isinstance(sha,str) and re.fullmatch('[0-9a-f]{64}',sha) else digest({'path':path,'entry':entry}),
                'behaviors':[],'enabled':True,'next_run':None})
            ran[path]=set()
    return out,ran


def job_evidence(s,host_id,now=None):
    """Lock contention and interrupted-job evidence from stored jobs; nothing is collected."""
    now=time.time() if now is None else now
    rows=s.scalars(select(Job).where(Job.host_id==host_id,Job.action.in_(tuple(OPERATION_ACTIONS)),Job.state.in_(('failed','recovery_required')),
        Job.created>=now-EVIDENCE_WINDOW).order_by(Job.created.desc(),Job.id).limit(EVIDENCE_JOBS))
    out=[]
    for job in rows:
        text=job.output or ''
        if any(p.search(text) for p in LOCK_PATTERNS):
            holder=HOLDER.search(text)
            out.append({'kind':'lock_contention','operation':OPERATION_ACTIONS[job.action],'observed_at':float(job.created),'job_id':job.id,
                'holder':(holder.group(1) or holder.group(2)) if holder else None})
        elif job.state=='recovery_required':
            out.append({'kind':'interrupted_job','operation':OPERATION_ACTIONS[job.action],'observed_at':float(job.created),'job_id':job.id,'holder':None})
    return out


def link(evidence,normalized,ran):
    """Attach an entry only when the named lock holder matches exactly one tagged entry's tool."""
    linked=[]
    for item in evidence:
        item=dict(item);holder=item.pop('holder')
        if holder:
            # Linux truncates process names to 15 characters (e.g. unattended-upgr).
            matches=[e['entry_id'] for e in normalized if 'runs_package_manager' in e['behaviors'] and any(t[:15]==holder for t in ran[e['entry_id']])]
            if len(matches)==1:item['entry_id']=matches[0]
        linked.append(item)
    return linked


def findings(s,host_id,now=None):
    row=persistence.latest(s,host_id)
    inventory=row.report.get('persistence') if row else None
    try:persistence.validate(inventory)
    except ValueError:inventory=None
    if inventory is None:
        return {'state':'unavailable','inspection_id':None,'collected':None,'rules_version':automation_conflicts.RULES_VERSION,'findings':[],
            'unlinked_evidence':0,'evidence_jobs':0,'gaps':GAPS+automation_conflicts.GAPS,'execution':'none'}
    normalized,ran=entries(inventory);gaps=list(GAPS)
    if len(normalized)>automation_conflicts.MAX_ENTRIES:
        gaps.append('Only the first '+str(automation_conflicts.MAX_ENTRIES)+' of '+str(len(normalized))+' scheduled entries were classified.')
        normalized=normalized[:automation_conflicts.MAX_ENTRIES]
    evidence=link(job_evidence(s,host_id,now),normalized,ran)[:automation_conflicts.MAX_EVIDENCE]
    by_id={e['entry_id']:e for e in normalized}
    result=automation_conflicts.classify(normalized,evidence)
    items=[]
    for f in result['findings']:
        e=by_id[f['entry_id']]
        f['path']=e['path'];f['command']=e['command'];f['command_truncated']=e['command_truncated']
        if not f['behaviors']:f['reason']='No known tool behavior was found in the stored configuration; this entry cannot be classified.'
        items.append(f)
    return {'state':'available','inspection_id':row.id,'collected':row.created,'rules_version':result['rules_version'],'findings':items,
        'unlinked_evidence':result['unlinked_evidence'],'evidence_jobs':len(evidence),'gaps':gaps+result['gaps'],'execution':'none'}
