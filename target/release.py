#!/usr/bin/python3
"""Durable release runner. Only fixed commands and reviewed configuration writes."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time

ROOT=Path('/opt/drpatch')
LIB=Path('/usr/local/lib/mrpatchy')
OS_RELEASE=Path('/etc/os-release')
SERVICE_POLICY_PATH=Path('/usr/sbin/policy-rc.d')
STATUS_PATH=Path('/var/lib/dpkg/status')
EXTENDED_STATES_PATH=Path('/var/lib/apt/extended_states')
PATHS=('/etc/nginx/','/etc/apache2/','/etc/postfix/','/etc/dovecot/','/etc/chrony/')
FORBIDDEN=('/etc/apt/','/etc/sudoers','/etc/pam.d/','/etc/systemd/','/etc/init','/etc/cron','/etc/mrpatchy/','/etc/ld.so','/etc/profile','/etc/bash','/etc/ssh/ssh_host_')
TRANSITIONS={
    'debian':{'11':('12','bullseye','bookworm'),'12':('13','bookworm','trixie')},
    # The same allowlist drives inventory, planning and target-side validation.
    # Never change Prompt or use development releases to force an offer.
    'ubuntu':{
        '20.04':('22.04','focal','jammy'),
        '22.04':('24.04','jammy','noble'),
        '24.04':('26.04','noble','resolute'),
        '25.10':('26.04','questing','resolute'),
        '26.04':('26.10','resolute','stonking'),
    },
}

def _bridge_module():
    # Imported as the target package (controller, tests): never widen sys.path.
    if __package__=='target':
        from target import bridge as module
        return module
    if str(LIB) not in sys.path:sys.path.insert(0,str(LIB))
    try:import bridge as module
    except ImportError:from target import bridge as module
    return module

def bridge():return _bridge_module()

def digest(value):return hashlib.sha256(value).hexdigest()
def canonical(value):return json.dumps(value,sort_keys=True,separators=(',',':')).encode()
# Parsing is pure, so it never goes through the bridge() seam that tests replace with stubs.
def os_info(text):return _bridge_module().os_release(text)
def is_raspberry_pi(inv,kind):
    # 64-bit Pi OS also reports ID=debian. Detect its vendor packages/sources.
    return kind=='raspbian' or any(x in inv.get('status','') for x in ('Package: raspberrypi-sys-mods\n','Package: raspi-config\n')) or any('raspberrypi.' in x or 'raspbian.' in x for x in inv.get('files',{}).values())

def transition(inv):
    info=os_info(inv['os']);kind=info.get('ID');version=info.get('VERSION_ID','')
    if is_raspberry_pi(inv,kind):
        raise ValueError('Raspberry Pi OS major upgrades require a new-image migration; in-place upgrades are not supported')
    pair=TRANSITIONS.get(kind,{}).get(version)
    if not pair:raise ValueError('No supported adjacent stable release path for '+str(kind)+' '+version)
    return {'distribution':kind,'from_version':version,'version':pair[0],'from_suite':pair[1],'suite':pair[2]}
def conffiles(status_text):
    result={};package='';active=False
    for line in status_text.splitlines():
        if line.startswith('Package: '):package=line[9:].strip()
        if line=='Conffiles:':active=True;continue
        if active and line.startswith(' '):
            fields=line.split()
            if len(fields)==2 and re.fullmatch('[a-f0-9]{32}',fields[1]):result[fields[0]]={'package':package,'md5':fields[1]}
        else:active=False
    return result

def allowed_config(name):
    p=Path(name)
    return (name.startswith('/etc/') and str(p)==name and '..' not in p.parts and not name.startswith(FORBIDDEN)
            and name not in ('/etc/passwd','/etc/shadow','/etc/group','/etc/gshadow','/etc/environment','/etc/fstab','/etc/crypttab','/etc/rc.local')
            and not name.endswith(('.sh','.py','.pl','.rb','.lua','.js','.key','.pem')))
def safe_file(name):
    p=Path(name)
    if any(parent.is_symlink() for parent in [p,*p.parents]):raise ValueError('Symlink configuration is not supported: '+name)
    for parent in p.parents:
        parent_info=parent.stat()
        if parent_info.st_uid!=0 or parent_info.st_mode & 0o022:raise ValueError('Configuration parent is writable by non-root: '+str(parent))
    info=p.stat()
    # The deployed bridge exceeds 128 KiB. Keep configuration and local hook limits unchanged.
    limit=1_000_000 if p==LIB/'bridge.py' else 131072
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode & 0o022 or info.st_size>limit:
        raise ValueError('Expected a root-owned regular file within its size limit: '+name)
    return p,info

def validator(name):
    if name=='/etc/ssh/sshd_config' or name.startswith('/etc/ssh/sshd_config.d/'):return ['/usr/sbin/sshd','-t']
    if name.startswith('/etc/nginx/'):return ['/usr/sbin/nginx','-t']
    if name.startswith('/etc/apache2/'):return ['/usr/sbin/apache2ctl','configtest']
    if name.startswith('/etc/postfix/'):return ['/usr/sbin/postfix','check']
    if name.startswith('/etc/dovecot/'):return ['/usr/bin/doveconf','-n']
    if name.startswith('/etc/chrony/'):return ['/usr/sbin/chronyd','-p','-f','/etc/chrony/chrony.conf']
    return None

def custom_validator():
    hook=Path('/etc/mrpatchy/release-validate')
    try:
        p,info=safe_file(str(hook))
        return bool(info.st_mode & 0o100)
    except (OSError,ValueError):return False

def execution_files():
    paths=[str(LIB/'bridge.py'),'/etc/mrpatchy/rollback']
    if custom_validator():paths.append('/etc/mrpatchy/release-validate')
    result={}
    for name in paths:
        path,info=safe_file(name)
        result[name]={'sha256':digest(path.read_bytes()),'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
    return result

def check_execution_files(plan):
    if plan.get('execution_files')!=execution_files():raise ValueError('Release helper or recovery/validation hook changed; prepare a new plan')

def fingerprint(inv):
    return digest(canonical({k:inv[k] for k in ('os','architecture','foreign_architectures','status','files','keys','machine_id')}))
def required_services(run):
    """Use the same conservative restart contract for patch and release recovery."""
    output = run(['systemctl','list-units','--type=service','--state=running','--no-legend','--plain'],timeout=30)
    units = service_inventory(output)
    if not units:
        return []
    fields = ('Id','UnitFileState','RequiredBy','WantedBy','BoundBy','UpheldBy','TriggeredBy','BusName')
    try:
        metadata = run(['systemctl','show','--no-pager','--all','--property='+','.join(fields),'--',*units],timeout=10)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return units
    # run() retains a bounded tail. Missing or ambiguous records stay required.
    rows = {}
    for block in metadata.strip().split('\n\n'):
        row = {}
        for line in block.splitlines():
            key, sep, value = line.partition('=')
            if not sep or key not in fields or key in row:
                return units
            row[key] = value
        unit = row.get('Id')
        if not unit or unit in rows or unit not in units:
            return units
        rows[unit] = row

    candidates = {unit: row for unit, row in rows.items()
                  if row.keys() == set(fields) and row['UnitFileState'] in ('static','disabled')
                  and not any(row[key] for key in ('RequiredBy','WantedBy','BoundBy','UpheldBy'))}
    activatable = set()
    if any(row['BusName'] for row in candidates.values()):
        try:
            # Ask the bus for registered activation names without contacting a provider.
            reply = json.loads(run(['busctl','--system','--no-pager','--json=short','call',
                                    'org.freedesktop.DBus','/org/freedesktop/DBus',
                                    'org.freedesktop.DBus','ListActivatableNames'],timeout=5))
            if isinstance(reply,dict) and reply.get('type') == 'as':
                data = reply.get('data')
                if (isinstance(data,list) and len(data)==1 and isinstance(data[0],list)
                        and all(isinstance(name,str) and name for name in data[0])):
                    activatable = set(data[0])
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            pass
    optional = {unit for unit, row in candidates.items()
                if row['BusName'] in activatable or any(
                    trigger.endswith(('.socket','.path','.timer')) for trigger in row['TriggeredBy'].split())}
    return [unit for unit in units if unit not in optional]


def service_inventory(output):
    units=[line.split()[0] for line in output.splitlines() if line.strip()]
    # Login-session services legitimately disappear at reboot; do not mistake
    # a logged-out administrator or old SSH connection for a failed workload.
    units=[unit for unit in units if not unit.startswith(('user@','ssh@','sshd@','mrpatchy-release-'))]
    if len(units)>256 or any(not re.fullmatch(r'[A-Za-z0-9_.@:\\-]+\.service',unit) for unit in units):raise ValueError('Unsupported service inventory')
    return sorted(set(units))

PACKAGE_NAME=r'[a-z0-9][a-z0-9+.-]{1,100}'
UNIT_NAME=r'[A-Za-z0-9_.@:\\-]+\.service'
UNIT_ROOTS=('/lib/systemd/system/','/usr/lib/systemd/system/','/etc/systemd/system/')

def service_packages(units):
    """The package that ships each running unit ('' when none does).

    A planning hint only (#3200): it decides what the plan explains, never what may run."""
    if not units:return {}
    b=bridge();paths={}
    out=b.bounded(['systemctl','show','-p','Id','-p','FragmentPath','--',*units],env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},timeout=60)[0]
    for block in out.split('\n\n'):
        fields=dict(line.split('=',1) for line in block.splitlines() if '=' in line)
        if fields.get('Id') in units and fields.get('FragmentPath','').startswith(UNIT_ROOTS):paths[fields['Id']]=fields['FragmentPath']
    owners=b.package_owners(sorted(set(paths.values())))['owners'] if paths else {}
    result={}
    for unit in units:
        owner=owners.get(paths.get(unit,'')) or {}
        package=owner.get('package','') if isinstance(owner,dict) else ''
        result[unit]=package if isinstance(package,str) and re.fullmatch(PACKAGE_NAME,package) else ''
    return result

def automatic_packages():
    """Packages APT installed only as dependencies; everything else was installed on purpose."""
    text=EXTENDED_STATES_PATH.read_text() if EXTENDED_STATES_PATH.exists() else ''
    names={p['Package'] for p in records(text) if p.get('Auto-Installed')=='1' and re.fullmatch(PACKAGE_NAME,p.get('Package',''))}
    if len(names)>50000:raise ValueError('Unsupported automatic package inventory')
    return sorted(names)

FEDORA_TRANSITIONS={'43':'44','44':'45'}
# Explicit standard releases only. No inferred derivative, EUS, SAP or RHUI
# eligibility. See docs/checkpoints/305.md for sources and refresh limits.
LEAPP_PATHS={'rhel':{'8.10':'9.8','9.8':'10.2'},'almalinux':{'8.10':'9','9.8':'10','9.9':'10'}}
# Editions and spins that upgrade with dnf system-upgrade. rpm-ostree variants
# (Silverblue, Kinoite, CoreOS, IoT, atomic desktops), containers and unknown
# variants are never asserted to have that path.
FEDORA_DNF_VARIANTS=frozenset({'','server','workstation','cloud','kde','xfce','lxqt','cinnamon','i3','budgie','sway','matecompiz','soas','lxde'})

MIGRATION_HOOK='/etc/mrpatchy/release-migrate'
NATIVE_ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}


def rpm_route(info):
    """Only explicit, mutable RPM releases qualify for native execution."""
    kind=info.get('ID')
    version=info.get('VERSION_ID','')
    variant=info.get('VARIANT_ID','')
    if info.get('IMAGE_ID') or info.get('OSTREE_VERSION'):
        return None
    if kind=='fedora' and variant in FEDORA_DNF_VARIANTS:
        dest=FEDORA_TRANSITIONS.get(version)
    elif kind in LEAPP_PATHS and not variant:
        dest=LEAPP_PATHS[kind].get(version)
    else:
        return None
    if dest:
        return {'distribution':kind,'from_version':version,'version':dest,
                'executor':'dnf5' if kind=='fedora' else 'leapp'}


def migration_route(inv):
    """Local policy supplies the image or vendor workflow, never a command from the API."""
    info=os_info(inv['os'])
    if inv.get('package_manager')=='rpm' and not Path('/run/ostree-booted').exists():
        route=rpm_route(info)
        if route:
            return route
    hook,mode=safe_file(MIGRATION_HOOK)
    if not mode.st_mode & stat.S_IXUSR:
        raise ValueError('Migration adapter is not executable')
    output,_=bridge().bounded([str(hook),'probe'],env=NATIVE_ENV,limit=4096,timeout=60,stdin=subprocess.DEVNULL)
    data=json.loads(output)
    if not isinstance(data,dict) or data.get('ready') is not True:
        raise ValueError('Migration adapter is not ready')
    source=info.get('VERSION_ID','')
    dest=data.get('version')
    kind=info.get('ID','')
    if (not re.fullmatch(r'[a-z0-9_.-]{1,40}',kind) or not isinstance(dest,str)
            or not all(re.fullmatch(r'[0-9]{1,4}(?:\.[0-9]{1,4}){0,3}',v) for v in (source,dest))
            or tuple(map(int,dest.split('.')))<=tuple(map(int,source.split('.')))
            or not isinstance(data.get('artifact'),str) or not re.fullmatch('[0-9a-f]{64}',data['artifact'])):
        raise ValueError('Invalid migration adapter destination or artifact')
    return {'distribution':kind,'from_version':source,'version':dest,'executor':'adapter',
            'artifact':data['artifact'],'adapter_sha256':digest(hook.read_bytes())}


def audit_packages(inv):
    if inv.get('package_manager')=='rpm':
        bridge().run(['rpm','--verifydb'],timeout=60)
    elif bridge().run(['dpkg','--audit'],timeout=60).strip():
        raise ValueError('dpkg audit failed')


def native_preflight(inv,target):
    if not inv.get('machine_id'):
        raise ValueError('Missing machine identity')
    audit_packages(inv)
    if target['executor']=='adapter':
        return
    if inv.get('architecture') not in ('x86_64','aarch64'):
        raise ValueError('Unreviewed RPM architecture')
    if any(row.get('held') for row in inv['rpm_packages']):
        raise ValueError('Resolve RPM version locks before upgrading')
    if any(p.is_symlink() or p.exists() for p in (Path('/system-update'),Path('/etc/system-update'))):
        raise ValueError('An offline transaction is already scheduled')
    if target['executor']=='dnf5':
        if Path('/usr/lib/sysimage/libdnf5/offline/transaction.json').exists():
            raise ValueError('Review the existing staged DNF transaction first')
        bridge().run(['dnf5','system-upgrade','--help'],timeout=20)
        check=['dnf5','--refresh','check-upgrade']
    else:
        bridge().run(['leapp','preupgrade','--help'],timeout=20)
        check=['dnf','--refresh','check-update']
    # Exit 100 means there is work on the current release. Never install it implicitly.
    _,_,code=bridge().bounded(check,timeout=120,env=NATIVE_ENV,allowed_codes=(0,100),
                              return_status=True,stdin=subprocess.DEVNULL)
    if code:
        raise ValueError('Install pending RPM updates and reboot before planning')


def native_upgrade(plan,folder,state):
    target=plan['target']
    executor=target['executor']
    state['state']='upgrading'
    save(folder,state)
    if executor=='dnf5':
        command(['dnf5','-y','system-upgrade','download','--releasever',target['version']],folder)
        # DNF owns this reboot. Persist the receipt before it can drop SSH.
        state.update(state='reboot_pending',boot_before=bridge().boot_id())
        save(folder,state)
        command(['dnf5','-y','system-upgrade','reboot'],folder,120)
        return
    if executor=='leapp':
        args=['--target',target['version']] if target['distribution']=='rhel' else []
        command(['leapp','preupgrade',*args],folder,3600)
        command(['leapp','upgrade',*args],folder)
    elif executor=='adapter':
        command([MIGRATION_HOOK,'stage',target['version'],target['artifact']],folder)
    else:
        raise ValueError('Unsupported native release executor')
    schedule(folder,state)


def matches_destination(target,info):
    if target['distribution']!=info.get('ID'):
        return False
    actual=info.get('VERSION_ID','')
    if target.get('executor')=='leapp' and target['distribution']=='almalinux':
        return bool(re.fullmatch(re.escape(target['version'])+r'(?:\.[0-9]+)?',actual))
    return actual==target['version']


OFFER_OUTPUT_LIMIT=4096   # the bridge returns at most this tail of the check's output
OFFERED_VERSION=re.compile(r"^New release '(\d{2}\.\d{2}(?:\.\d{1,3})?)(?: LTS)?' available\.$",re.M)
# ubuntu-release-upgrader-core 1:26.04.27 emits this even without -d
# when Prompt=lts and no new distribution is selected.
LTS_NO_OFFER=(
    'Checking for a new Ubuntu release',
    'There is no development version of an LTS available.',
    'To upgrade to the latest non-LTS development release',
    'set Prompt=normal in /etc/update-manager/release-upgrades.',
)
NOT_OFFERED=re.compile(r'^No new release found\.?$',re.M)

def classify_offer(raw,now):
    """Classify the bridge's raw ``upgrade-offer`` outcome; endpoint text is never stored."""
    def unknown(reason):return {'state':'unknown','reason':reason,'probed_at':now}
    if not isinstance(raw,dict):return unknown('malformed_output')
    result=raw.get('result')
    if result in ('missing_tool','timeout','output_limit','failed','unsupported','probe_failed'):return unknown(result)
    code=raw.get('exit');output=raw.get('output')
    if result!='completed' or type(code) is not int or not isinstance(output,str) or len(output)>=OFFER_OUTPUT_LIMIT:
        return unknown('malformed_output')
    # Keep every match: duplicate identical lines are malformed, not one offer (#1940).
    if LTS_NO_OFFER[1] in output:
        if code==1 and tuple(line.rstrip(' ') for line in output.splitlines())==LTS_NO_OFFER:
            return {'state':'not_offered','probed_at':now}
        return unknown('malformed_output')
    # Legacy helpers return only the last 4096 characters. At the limit,
    # an earlier contradictory line could be missing.
    offered=OFFERED_VERSION.findall(output)
    if len(offered)!=sum(line.startswith('New release ') for line in output.splitlines()):
        return unknown('malformed_output')
    if offered and NOT_OFFERED.search(output):
        return unknown('malformed_output')
    if code==0:
        return {'state':'available','version':offered[0],'probed_at':now} if len(offered)==1 else unknown('malformed_output')
    if code==1:
        return {'state':'not_offered','probed_at':now} if not offered and NOT_OFFERED.search(output) else unknown('malformed_output')
    return unknown('non_zero_exit')


def ubuntu_offered(raw, destination):
    offer=classify_offer(raw,time.time())
    return offer['state']=='available' and (offer['version']==destination or offer['version'].startswith(destination+'.'))


def inspection():
    b=bridge();inv=b.handle({'action':'inventory'});blockers=[]
    try:
        if inv.get('package_manager')=='rpm':raise ValueError('No native RPM path for this release or edition')
        destination=transition(inv)
    except ValueError as e:
        destination={}
        try:destination=migration_route(inv)
        except Exception:blockers.append(str(e)+'; install a verified local release-migrate adapter for this migration')
    native=bool(destination.get('executor')) or inv.get('package_manager')=='rpm'
    if not native and (Path('/usr/sbin/policy-rc.d').exists() or Path('/usr/sbin/policy-rc.d').is_symlink()):blockers.append('An existing policy-rc.d needs a dedicated release adapter')
    if not Path('/run/systemd/system').is_dir():blockers.append('A systemd host is required')
    if shutil.disk_usage('/').free<8*1024**3:blockers.append('At least 8 GiB free on / is required')
    if shutil.disk_usage('/boot').free<512*1024**2:blockers.append('At least 512 MiB free on /boot is required')
    services=[];reboot_required=False
    try:
        services=required_services(b.run)
        if not native and b.run(['dpkg','--audit'],timeout=30).strip():blockers.append('dpkg reports unfinished package configuration')
        health=b.handle({'action':'health'})
        if health['failed_units'] or not health['collector_active']:blockers.append('Resolve failed services before a release upgrade')
        # A pending reboot is not a blocker: the plan carries it as a reviewed prerequisite step (#3197).
        reboot_required=bool(health.get('reboot_required'))
    except Exception:blockers.append('Unable to verify package/service health')
    try:
        recovery=b.recovery_hook('probe','release-upgrade')
        if recovery.get('ready') is not True or recovery.get('release_upgrade_ready') is not True:blockers.append('Rollback adapter must attest release_upgrade_ready with tested boot and data recovery')
    except Exception:recovery={};blockers.append('A tested release-capable snapshot/rollback adapter is required')
    if destination.get('distribution')=='ubuntu':
        try:
            if not ubuntu_offered(b.upgrade_offer(),destination['version']):
                blockers.append('Ubuntu has not offered the expected stable upgrade')
        except Exception:blockers.append('Install update-manager-core and enable the supported stable upgrade before planning')
    try:files=execution_files()
    except (OSError,ValueError) as error:files={};blockers.append('Unable to bind release helpers: '+str(error)[:300])
    # Coverage hints (#3200). A host that cannot answer still gets a plan; the plan says what is unknown.
    if native:
        if reboot_required:blockers.append('Complete the pending reboot before planning a release upgrade')
        if destination:
            try:native_preflight(inv,destination)
            except ValueError as error:blockers.append(str(error)[:240])
            except Exception:blockers.append('Check native upgrade tooling, package database and repository access')
        return {'inventory':inv,'target':destination,'fingerprint':fingerprint(inv),'blockers':blockers,
                'execution_files':files,'services':services,'runner_sha256':digest(Path(__file__).read_bytes()),
                'custom_validator':custom_validator(),'reboot_required':reboot_required}
    try:owners=service_packages(services)
    except Exception:owners=None
    try:automatic=automatic_packages()
    except Exception:automatic=None
    return {'service_packages':owners,'automatic':automatic,'inventory':inv,'fingerprint':fingerprint(inv),'target':destination,'blockers':blockers,'custom_validator':custom_validator(),'services':services,'execution_files':files,'boot_id':b.boot_id(),'runner_sha256':digest(Path(__file__).read_bytes()),'reboot_required':reboot_required}

def package_md5(data=b''):
    # Local package format only. Try the explicit flag first on vendor backports.
    try:
        return hashlib.md5(data,usedforsecurity=False)
    except TypeError:
        if sys.version_info >= (3,9):raise
        return hashlib.md5(data)  # nosec B324 - Python 3.8 dpkg compatibility


def configurations(names):
    known=conffiles(Path('/var/lib/dpkg/status').read_text());result={}
    if not isinstance(names,list) or len(names)>256:raise ValueError('Configuration review limit is 256 files')
    for name in names:
        if name not in known:raise ValueError('Only installed package conffiles may be read')
        try:
            path,info=safe_file(name)
            raw=path.read_bytes()
            if not allowed_config(name):
                if package_md5(raw).hexdigest()!=known[name]['md5']:raise ValueError('Locally modified protected configuration requires manual migration')
                result[name]={'vendor_managed':True,'sha256':digest(raw),'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid,**known[name]}
                continue
            content=raw.decode()
            result[name]={'content':content,'sha256':digest(content.encode()),'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid,**known[name]}
        except (OSError,ValueError,UnicodeError) as e:result[name]={'error':str(e)[:300]}
    if len(canonical(result))>2_000_000:raise ValueError('Configuration review exceeds 2 MiB')
    return {'configs':result}

def directory(identifier):
    if not isinstance(identifier,str) or not re.fullmatch(r'[a-f0-9-]{36}',identifier):raise ValueError('Invalid release job ID')
    p=ROOT/'releases'/identifier;p.mkdir(parents=True,exist_ok=True,mode=0o700);return p

def read_state(identifier):
    p=directory(identifier)/'state.json'
    if not p.exists():return {'state':'absent'}
    return json.loads(p.read_text())

def save(folder,state):
    state['updated']=time.time();bridge().atomic(folder/'state.json',canonical(state))

PACKAGE_NAME=re.compile(r'[a-z0-9][a-z0-9+.-]{1,127}')
PACKAGE_VERSION=re.compile(r'[A-Za-z0-9.+:~-]{1,200}')

def prerequisites(plan):
    """Reviewed steps that run on the installed release before the transition (#3197).

    Only two shapes exist: a reboot, or pending updates followed by a reboot.
    Updates are an exact install-only transaction pinned to reviewed versions.
    Returns ``(updates, reboot)``; anything else is refused before any change.
    """
    steps=plan.get('prerequisites',[])
    if not isinstance(steps,list) or any(not isinstance(step,dict) for step in steps):raise ValueError('Unsupported release prerequisites')
    names=[step.get('step') for step in steps]
    if names not in ([],['reboot'],['updates','reboot']):raise ValueError('Unsupported release prerequisites')
    if any(set(step)!=({'step','packages'} if step['step']=='updates' else {'step'}) for step in steps):raise ValueError('Unsupported release prerequisites')
    updates=steps[0]['packages'] if names[:1]==['updates'] else []
    if names[:1]==['updates']:
        if (not isinstance(updates,list) or not 0<len(updates)<=500 or any(
                not isinstance(row,dict) or set(row)!={'action','package','version'} or row['action']!='install'
                or not isinstance(row['package'],str) or not PACKAGE_NAME.fullmatch(row['package'])
                or not isinstance(row['version'],str) or not PACKAGE_VERSION.fullmatch(row['version']) for row in updates)
                or updates!=sorted(updates,key=lambda x:(x['package'],x['action'],x['version']))
                or len({row['package'] for row in updates})!=len(updates)):
            raise ValueError('Unsupported release prerequisites')
    return updates,bool(names)

def validate_plan(plan,expiry=True):
    # Expiry gates the start. A plan whose reviewed prerequisite reboot has already run continues without it.
    if plan.get('format')!=1 or (expiry and plan.get('expires',0)<time.time()):raise ValueError('Release plan expired or unsupported')
    if len(canonical(plan))>3_000_000:raise ValueError('Release plan too large')
    if plan.get('blockers'):raise ValueError('Blocked release plan')
    if plan.get('runner_sha256')!=digest(Path(__file__).read_bytes()):raise ValueError('Release runner changed since planning')
    check_execution_files(plan)
    target=plan['target']
    if target.get('executor'):
        if (target['executor'] not in ('dnf5','leapp','adapter')
                or any(plan.get(k) for k in ('sources','edits','configs','transaction','additions','prerequisites'))
                or 'services_after' in plan):
            raise ValueError('Unexpected native release plan fields')
    elif TRANSITIONS.get(target['distribution'],{}).get(target['from_version'])!=(target['version'],target['from_suite'],target['suite']):raise ValueError('Unsupported release transition')
    for edit in plan['edits']:
        if not allowed_config(edit['path']) or len(edit['after'].encode())>131072:raise ValueError('Invalid configuration edit')
    for name in plan['sources']:bridge().repo_path(name)
    prerequisites(plan)
    addition_names(plan)
    expected=plan.get('services_after',[])
    if not isinstance(expected,list) or len(expected)>256 or any(not isinstance(unit,str) or not re.fullmatch(UNIT_NAME,unit) for unit in expected):
        raise ValueError('Invalid service expectations')

def addition_names(plan):
    """Reviewed successor packages (#3200). Each one must be an install row of the approved transaction."""
    additions=plan.get('additions',[])
    if not isinstance(additions,list) or len(additions)>64:raise ValueError('Invalid package additions')
    names=[]
    for item in additions:
        name=item.get('package') if isinstance(item,dict) else None
        if not isinstance(name,str) or not re.fullmatch(PACKAGE_NAME,name) or name in names:raise ValueError('Invalid package additions')
        if not any(row['action']=='install' and row['package']==name for row in plan['transaction']):
            raise ValueError('Package addition is not part of the approved transaction: '+name)
        names.append(name)
    return names

def check_drift(plan,expected=None):
    inv=bridge().handle({'action':'inventory'})
    if fingerprint(inv)!=(expected or plan['inventory_hash']):raise ValueError('Target inventory/repository/trust changed; regenerate and approve a new plan')
    if plan.get('target',{}).get('executor'):
        if inv.get('package_manager','apt')!=plan.get('package_manager'):raise ValueError('Package backend changed')
        if migration_route(inv)!=plan['target'] or inv.get('machine_id')!=plan.get('machine_id'):
            raise ValueError('Native release path or identity changed')
    for entry in plan['configs']:
        path,info=safe_file(entry['path'])
        if digest(path.read_bytes())!=entry['sha256'] or [info.st_uid,info.st_gid,stat.S_IMODE(info.st_mode)]!=[entry['uid'],entry['gid'],entry['mode']]:raise ValueError('Configuration changed: '+entry['path'])

def start(req):
    folder=directory(req['job_id']);plan=req['plan'];expected=req['digest']
    if digest(canonical(plan))!=expected:raise ValueError('Release plan digest mismatch')
    state=read_state(req['job_id'])
    if state['state']!='absent':
        if state['digest']!=expected:raise ValueError('Existing job has a different approved plan')
        return state # Never submit an already accepted job twice.
    validate_plan(plan);check_drift(plan)
    bridge().atomic(folder/'plan.json',canonical(plan))
    state={'state':'accepted','job':req['job_id'],'digest':expected,'boot_before':bridge().boot_id()};save(folder,state)
    # A detached service survives loss of the SSH session and central worker.
    try:bridge().run(['systemd-run','--unit=mrpatchy-release-'+req['job_id'],'--property=Type=exec','--property=TimeoutStartSec=infinity','/usr/bin/python3','-I',str(LIB/'release.py'),req['job_id']],timeout=30)
    except Exception:
        state['state']='recovery_required';state['error']='Service submission uncertain; inspect the target before reconciliation';save(folder,state);raise
    return state

def proceed(req):
    """Continue an accepted job after its reviewed prerequisite reboot (#3197).

    Only the observed new boot moves the receipt on, and only once: a repeated
    or early call returns the current receipt and starts nothing.
    """
    identifier=req.get('job_id');folder=directory(identifier);state=read_state(identifier)
    if state['state']!='prepare_reboot_pending' or state.get('boot_before')==bridge().boot_id():return state
    state.update(state='prepared',boot_after=bridge().boot_id());save(folder,state)
    try:bridge().run(['systemd-run','--unit=mrpatchy-release-continue-'+identifier,'--property=Type=exec','--property=TimeoutStartSec=infinity','/usr/bin/python3','-I',str(LIB/'release.py'),identifier],timeout=30)
    except Exception:
        state['state']='recovery_required';state['error']='Service submission uncertain after the prerequisite reboot; inspect the target before reconciliation';save(folder,state);raise
    return state

def command(args,folder,timeout=10800):
    # stdin is closed: an unsupported interactive prompt must fail, never hang forever.
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive','NEEDRESTART_MODE':'a','UCF_FORCE_CONFFOLD':'1','RELEASE_UPGRADER_NO_REBOOT':'1'}
    with (folder/'runner.log').open('ab') as log:
        os.chmod(folder/'runner.log',0o600)
        child=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=log,stderr=log,env=env,start_new_session=True)
        try:
            deadline=time.monotonic()+timeout
            while child.poll() is None:
                if time.monotonic()>deadline or log.tell()>64_000_000:raise RuntimeError('Upgrade command exceeded time/output budget')
                time.sleep(1)
            if child.returncode:raise RuntimeError('Upgrade command failed; inspect protected runner.log on target')
        finally:
            if child.poll() is None:
                import signal
                os.killpg(child.pid,signal.SIGKILL);child.wait()

def validate_configs(plan,folder):
    check_execution_files(plan)
    commands={tuple(validator(x['path'])) for x in plan['edits'] if validator(x['path'])}
    for cmd in sorted(commands):command(list(cmd),folder,120)
    if plan.get('custom_validation'):
        if not custom_validator():raise ValueError('Custom validation hook changed or unavailable')
        command(['/etc/mrpatchy/release-validate','validate',str(folder/'plan.json')],folder,300)

REBOOT_TIMERS={'reboot_pending':'mrpatchy-release-reboot-','prepare_reboot_pending':'mrpatchy-release-prepare-reboot-',
               'rollback_reboot_pending':'mrpatchy-release-rollback-reboot-'}

def schedule(folder,state,rollback=False,prepare=False):
    phase='rollback_reboot_pending' if rollback else 'prepare_reboot_pending' if prepare else 'reboot_pending'
    state.update(state=phase,boot_before=bridge().boot_id());save(folder,state)
    prefix=REBOOT_TIMERS[phase]
    bridge().run(['systemd-run','--unit='+prefix+state['job'],'--on-active=15s','/usr/bin/systemctl','reboot'],timeout=30)
    return state

def rollback(identifier):
    folder=directory(identifier);state=read_state(identifier)
    if state['state'] in ('rolled_back','rollback_reboot_pending'):return state
    if not state.get('snapshot') or state.get('rollback_attempted'):raise ValueError('Rollback unavailable or already attempted; reconcile target')
    plan=json.loads((folder/'plan.json').read_text());check_execution_files(plan)
    # Cancel an outstanding normal reboot before touching the snapshot. A new,
    # distinct timer is used if the rollback adapter requires a reboot.
    if state['state'] in ('reboot_pending','prepare_reboot_pending') and state.get('boot_before')==bridge().boot_id():
        unit=REBOOT_TIMERS[state['state']]+identifier+'.timer'
        timers=bridge().run(['systemctl','list-timers','--all','--no-legend','--plain',unit],timeout=30)
        if unit in timers.split():bridge().run(['systemctl','stop',unit],timeout=30)
    state.update(state='rolling_back',rollback_attempted=True);save(folder,state)
    result=bridge().recovery_hook('rollback',state['snapshot'])
    state['rollback']=result
    if result.get('reboot_required'):return schedule(folder,state,True)
    restored(plan)
    state['state']='rolled_back';save(folder,state);return state

SERVICE_POLICY=b'#!/bin/sh\n# Mr Patchy temporary release service-start guard\nexit 101\n'

def remove_service_guard():
    policy=SERVICE_POLICY_PATH
    if not policy.exists() and not policy.is_symlink():return
    if policy.is_symlink() or not policy.is_file() or policy.read_bytes()!=SERVICE_POLICY:
        raise ValueError('Service-start guard changed; console recovery is required')
    policy.unlink()
    fd=os.open(str(policy.parent),os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def install_updates(rows,folder):
    """Install exactly the reviewed pending updates of the installed release (#3197).

    The pinned transaction is simulated first and must equal the approval: no
    removal, no other version and no unreviewed addition. Nothing else changes.
    """
    before=installed_versions()
    automatic={p['Package'] for p in records(EXTENDED_STATES_PATH.read_text() if EXTENDED_STATES_PATH.exists() else '')
               if p.get('Auto-Installed')=='1' and p.get('Package')}
    command(['apt-get','-o','APT::Update::Error-Mode=any','update'],folder,1800)
    args=['--no-remove','install','--',*[row['package']+'='+row['version'] for row in rows]]
    simulated=parse_transaction(bridge().bounded(['apt-get','-s',*args],env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},timeout=300)[0])
    if simulated!=rows:raise ValueError('Pending updates differ from the reviewed list; prepare a new plan')
    command(['apt-get','-y','-o','Dpkg::Options::=--force-confold',*args],folder,3600)
    after=installed_versions();approved={row['package']:row['version'] for row in rows}
    if (any(after.get(name)!=version for name,version in approved.items())
            or any(after.get(name)!=version for name,version in before.items() if name not in approved)
            or any(name not in approved for name in after.keys()-before.keys())):
        raise ValueError('Installed packages do not match the reviewed pending updates')
    # Pinned installs would otherwise mark upgraded dependencies as manually installed.
    auto=sorted((automatic | (after.keys()-before.keys())) & after.keys())
    if auto:command(['apt-mark','auto','--',*auto],folder,120)

def run_upgrade(identifier):
    folder=directory(identifier);state=read_state(identifier);plan=json.loads((folder/'plan.json').read_text())
    if state['state'] not in ('accepted','prepared'):raise RuntimeError('Refusing to replay a release upgrade')
    guarded=False
    try:
        if plan.get('target',{}).get('executor') and (
                state['state']!='accepted' or digest(canonical(plan))!=state.get('digest')):
            raise ValueError('Invalid native release receipt or changed plan')
        if state['state']=='accepted':
            validate_plan(plan);check_drift(plan)
            updates,reboot=prerequisites(plan)
            check=inspection()
            if check['blockers']:raise ValueError('; '.join(check['blockers']))
            if check.get('reboot_required') and not reboot:raise ValueError('A reboot became pending after planning; prepare a new plan')
            native=plan['target'].get('executor')
            if native and (check['target']!=plan['target'] or check['fingerprint']!=plan['inventory_hash']
                           or check['services']!=plan['services']):
                raise ValueError('Native upgrade scope changed since approval')
            state['state']='snapshotting';save(folder,state)
            snapshot=bridge().recovery_hook('snapshot',identifier).get('snapshot')
            if not isinstance(snapshot,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,100}',snapshot):raise ValueError('Invalid recovery snapshot')
            state['snapshot']=snapshot
            if native:
                save(folder,state)
                check_drift(plan)
                return native_upgrade(plan,folder,state)
            if reboot:
                # Reviewed prerequisites (#3197) run after the snapshot, so the one rollback restores the original system.
                state['state']='preparing';save(folder,state)
                if updates:install_updates(updates,folder)
                if bridge().run(['dpkg','--audit'],timeout=60).strip():raise ValueError('dpkg audit failed after the pending updates')
                health=bridge().handle({'action':'health'})
                if health['failed_units'] or not health['collector_active']:raise ValueError('Services not healthy after the pending updates')
                # Bind the prepared system: the transition continues only from exactly this inventory.
                state['prepared_hash']=fingerprint(bridge().handle({'action':'inventory'}))
                schedule(folder,state,prepare=True)
                return
        else:
            # Second start, after the reviewed prerequisite reboot was observed by proceed().
            validate_plan(plan,expiry=False)
            if not isinstance(state.get('prepared_hash'),str) or not state.get('snapshot'):raise ValueError('Prerequisite receipt is incomplete')
            check_drift(plan,state['prepared_hash'])
            check=inspection()
            if check['blockers']:raise ValueError('; '.join(check['blockers']))
            if check.get('reboot_required'):raise ValueError('A reboot is still pending after the prerequisite reboot')
        state['state']='upgrading';save(folder,state)
        # Defer maintainer-script service starts until the reviewed configuration is installed.
        policy=SERVICE_POLICY_PATH
        with policy.open('xb') as stream:
            guarded=True
            stream.write(SERVICE_POLICY);stream.flush();os.fsync(stream.fileno());os.fchmod(stream.fileno(),0o755)
        additions=addition_names(plan)
        if plan['target']['distribution']=='ubuntu':
            command(['do-release-upgrade','-f','DistUpgradeViewNonInteractive'],folder)
            install_additions(additions,folder)
        else:
            for name,content in plan['sources'].items():bridge().atomic(name,content.encode(),0o644)
            command(['apt-get','-o','APT::Update::Error-Mode=any','update'],folder)
            # Verify the native resolver still produces the reviewed package transaction.
            raw=bridge().bounded(['apt-get','-s','dist-upgrade',*additions],env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},timeout=300)[0]
            if parse_transaction(raw)!=plan['transaction']:raise ValueError('Repository candidates changed; rolling back rather than expanding approval')
            debian_transaction(plan['transaction'],folder,additions)
        info=os_info(OS_RELEASE.read_text())
        if info.get('ID')!=plan['target']['distribution'] or info.get('VERSION_ID')!=plan['target']['version']:raise ValueError('Expected release was not installed')
        state['state']='configuring';save(folder,state)
        for edit in plan['edits']:
            path,info=safe_file(edit['path'])
            # Conffile machinery may have replaced a file. Never overwrite an unexpected result.
            # A successor package's new file (#3200) did not exist before: only its reviewed default is expected.
            accepted=(edit['vendor_sha256'],) if edit.get('created') else (edit['before_sha256'],edit['vendor_sha256'])
            if digest(path.read_bytes()) not in accepted:raise ValueError('Unexpected post-upgrade configuration: '+edit['path'])
            bridge().atomic(path,edit['after'].encode(),edit['mode']);os.chown(path,edit['uid'],edit['gid'])
        validate_configs(plan,folder)
        if bridge().run(['dpkg','--audit'],timeout=60).strip():raise ValueError('dpkg audit failed before reboot')
        remove_service_guard();guarded=False
        schedule(folder,state)
    except Exception as error:
        state=read_state(identifier);state['error']=str(error)[:1000];save(folder,state)
        if guarded:
            try:remove_service_guard();guarded=False
            except Exception as cleanup_error:
                state.update(state='recovery_required',error='Service-start guard cleanup failed: '+str(cleanup_error)[:500]);save(folder,state);return
        if state.get('snapshot'):
            try:rollback(identifier);return
            except Exception as rollback_error:state=read_state(identifier);state['rollback_error']=str(rollback_error)[:500]
        # Still 'accepted' on disk: the failure came from revalidation, before the snapshot step or any change.
        state['state']='refused' if state['state']=='accepted' else 'recovery_required';save(folder,state)

def parse_transaction(output):
    rows=[]
    for line in output.splitlines():
        if line.startswith('Inst '):
            match=re.match(r'Inst (\S+)(?: \[([^\]]+)\])? \((\S+)',line)
            if not match:raise ValueError('Unrecognized APT transaction')
            rows.append({'action':'install','package':match[1].split(':')[0],'version':match[3]})
        elif line.startswith('Remv '):rows.append({'action':'remove','package':line.split()[1].split(':')[0],'version':''})
    return sorted(rows,key=lambda x:(x['package'],x['action'],x['version']))

def records(text):
    for paragraph in text.split('\n\n'):
        yield dict(line.split(': ',1) for line in paragraph.splitlines() if ': ' in line and not line.startswith(' '))

def installed_versions():
    return {p['Package']:p['Version'] for p in records(STATUS_PATH.read_text())
            if p.get('Status','').endswith(' ok installed')}

def install_additions(names,folder):
    """Ubuntu: install the reviewed successor packages after the vendor upgrader. Never removes a package."""
    missing=[name for name in names if name not in installed_versions()]
    if not missing:return
    args=['install','--no-remove','--',*missing]
    rows=parse_transaction(bridge().bounded(['apt-get','-s',*args],env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},timeout=300)[0])
    if any(row['action']!='install' for row in rows) or not all(any(row['package']==name for row in rows) for name in missing):
        raise ValueError('Reviewed package additions cannot be installed as approved')
    command(['apt-get','-y','-o','Dpkg::Options::=--force-confold',*args],folder)
    after=installed_versions()
    if any(name not in after for name in names):raise ValueError('Reviewed package additions were not installed')

def debian_transaction(transaction,folder,manual=()):
    """Pin both upgrade stages and preserve APT's dependency bookkeeping."""
    before=installed_versions()
    automatic={p['Package'] for p in records(EXTENDED_STATES_PATH.read_text() if EXTENDED_STATES_PATH.exists() else '')
               if p.get('Auto-Installed')=='1' and p.get('Package')}
    opts=['apt-get','-y','-o','Dpkg::Options::=--force-confold']
    def simulate(args):
        return parse_transaction(bridge().bounded(['apt-get','-s',*args],env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},timeout=300)[0])
    def apply(rows,expected,minimal=False):
        if not rows:return
        specs=[x['package']+'='+x['version'] if x['action']=='install' else x['package']+'-' for x in rows]
        args=[*(['--no-remove'] if minimal else []),'install','--',*specs]
        if simulate(args)!=expected:raise ValueError('Pinned package transaction differs from approval')
        command([*opts,*args],folder)
    minimal=simulate(['upgrade'])
    if any(row['action']!='install' or row not in transaction for row in minimal):
        raise ValueError('Minimal upgrade exceeds the approved transaction')
    apply(minimal,minimal,True)
    current=installed_versions()
    remaining=[row for row in transaction if (current.get(row['package'])!=row['version'] if row['action']=='install' else row['package'] in current)]
    apply(transaction,remaining)
    after=installed_versions()
    if any((after.get(row['package'])!=row['version'] if row['action']=='install' else row['package'] in after) for row in transaction):
        raise ValueError('Installed packages do not match the approved transaction')
    # Explicit version-pinned installs otherwise turn dependencies into manual
    # packages, preventing future autoremove. Keep existing manual packages so.
    # Reviewed successor packages (#3200) were chosen on purpose: they stay manual.
    auto=sorted(((automatic | (after.keys()-before.keys())) - set(manual)) & after.keys())
    if auto:command(['apt-mark','auto','--',*auto],folder,120)

def service_active(unit):
    # is-active exits non-zero for every state but active, which run() reports as an error.
    try:return bridge().run(['systemctl','is-active','--',unit],timeout=15).strip()=='active'
    except RuntimeError:return False

def verify(identifier):
    folder=directory(identifier);state=read_state(identifier);plan=json.loads((folder/'plan.json').read_text())
    if state['state']=='complete':return state
    if state['state']!='reboot_pending' or state['boot_before']==bridge().boot_id():raise ValueError('Release reboot has not been observed')
    inv=bridge().handle({'action':'inventory'});info=os_info(inv['os'])
    if plan['target'].get('executor') and digest(canonical(plan))!=state.get('digest'):
        raise ValueError('Native release receipt mismatch')
    if not matches_destination(plan['target'],info):raise ValueError('Post-reboot release mismatch')
    validate_configs(plan,folder)
    if plan['target'].get('executor'):
        if inv.get('machine_id')!=plan['machine_id'] or inv.get('package_manager','apt')!=plan['package_manager']:
            raise ValueError('Post-upgrade host identity or backend mismatch')
        audit_packages(inv)
    elif bridge().run(['dpkg','--audit'],timeout=60).strip():raise ValueError('dpkg audit failed after reboot')
    health=bridge().handle({'action':'health'})
    if health['failed_units'] or not health['collector_active']:raise ValueError('Services not healthy after reboot')
    # services_after (#3200) replaces units retired with a removed package by their successor's unit.
    for unit in plan.get('services_after',plan.get('services',[])):
        if not service_active(unit):raise ValueError('Previously running service did not recover: '+unit)
    for edit in plan['edits']:
        if digest(Path(edit['path']).read_bytes())!=digest(edit['after'].encode()):raise ValueError('Applied configuration changed after reboot')
    state.update(state='complete',health=health,boot_after=bridge().boot_id());save(folder,state);return state

def restored(plan):
    """Verify the original system even when snapshot restore reverted our journal.

    Recovery must work after approval expiry; no mutation or AI call happens here.
    """
    check_execution_files(plan);check_drift(plan)
    if plan.get('target',{}).get('executor'):audit_packages(plan)
    elif bridge().run(['dpkg','--audit'],timeout=60).strip():raise ValueError('Restored package state is not clean')
    health=bridge().handle({'action':'health'})
    if health.get('failed_units') or not health.get('collector_active'):raise ValueError('Restored service health failed')
    for unit in plan.get('services',[]):
        if not service_active(unit):raise ValueError('Restored service is not active: '+unit)
    return {'state':'rolled_back','health':health,'boot_after':bridge().boot_id()}

if __name__=='__main__':
    os.umask(0o077)
    with (ROOT/'bridge.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        run_upgrade(sys.argv[1])
