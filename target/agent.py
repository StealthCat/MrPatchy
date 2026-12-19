#!/usr/bin/python3
"""Root-owned, outbound-network-free collector. RPM inventory uses the system RPM bindings."""
import base64
import errno
import glob
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import stat
import subprocess
import time
import sqlite3
import tempfile
import threading
from contextlib import contextmanager
from types import SimpleNamespace
import uuid
import re

# Deployment guard (#425): bridges compile this file before replacing any managed
# helper. The assignment expression is Python 3.8+ syntax, so even an older
# forced-command bridge on Python <3.8 rejects the deployment before any write.
PYTHON_MINIMUM = (_python_minimum := (3, 8))

ROOT = Path('/opt/drpatch')
SERVICE_PROPERTIES = ('Id','LoadState','ActiveState','SubState','Result','ExecMainCode','ExecMainStatus','MainPID','NRestarts','InvocationID','FragmentPath','UnitFileState')
DEFAULT_SPOOL_BATCH_BYTES = 256*1024
MIN_SPOOL_BATCH_BYTES = 16*1024
MAX_SPOOL_BATCH_BYTES = 1024*1024
SPOOL_CAPACITY_BYTES = 48_000_000  # Default logical queue capacity (#1937).
MIN_SPOOL_CAPACITY_BYTES = 8_000_000
MAX_SPOOL_CAPACITY_BYTES = 1_000_000_000
DEFAULT_SPOOL_RESERVE_BYTES = 0  # 0 keeps the pre-#1937 behaviour: no free-space reserve.
MAX_SPOOL_RESERVE_BYTES = 64_000_000_000
EVENT_RESPONSE_BUDGET_BYTES = 2*1024*1024
SPOOL_CONFIG_CACHE = {'identity':object(),'batch_limit_bytes':DEFAULT_SPOOL_BATCH_BYTES}
SPOOL_CONFIG_LOCK = threading.Lock()
SPOOL_CONFIG_V1_KEYS = {'version', 'batch_limit_bytes'}
SPOOL_CONFIG_V2_KEYS = {'version', 'batch_limit_bytes', 'capacity_bytes', 'reserve_bytes'}

def validate_spool_settings(batch_limit_bytes, capacity_bytes, reserve_bytes):
    """Raise ValueError unless every spool setting is an integer within its bounds."""
    if type(batch_limit_bytes) is not int or not MIN_SPOOL_BATCH_BYTES <= batch_limit_bytes <= MAX_SPOOL_BATCH_BYTES:
        raise ValueError('Invalid agent spool batch limit')
    if type(capacity_bytes) is not int or not MIN_SPOOL_CAPACITY_BYTES <= capacity_bytes <= MAX_SPOOL_CAPACITY_BYTES:
        raise ValueError('Invalid agent spool capacity')
    if type(reserve_bytes) is not int or not 0 <= reserve_bytes <= MAX_SPOOL_RESERVE_BYTES:
        raise ValueError('Invalid agent spool free-space reserve')

def spool_config_document(batch_limit_bytes, capacity_bytes=None, reserve_bytes=None):
    """Canonical spool.json content. Default capacity and reserve keep the version 1
    layout, so an agent from before #1937 can still read the file after a rollback."""
    capacity_bytes = SPOOL_CAPACITY_BYTES if capacity_bytes is None else capacity_bytes
    reserve_bytes = DEFAULT_SPOOL_RESERVE_BYTES if reserve_bytes is None else reserve_bytes
    validate_spool_settings(batch_limit_bytes, capacity_bytes, reserve_bytes)
    if capacity_bytes == SPOOL_CAPACITY_BYTES and reserve_bytes == DEFAULT_SPOOL_RESERVE_BYTES:
        return {'version': 1, 'batch_limit_bytes': batch_limit_bytes}
    return {'version': 2, 'batch_limit_bytes': batch_limit_bytes,
            'capacity_bytes': capacity_bytes, 'reserve_bytes': reserve_bytes}

def read_spool_settings(path, info):
    """Return verified configuration bytes and effective settings from a bounded file read."""
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & 0o077 or info.st_size > 1024):
        raise ValueError('Unsafe agent spool configuration')
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        data = os.read(fd, 1025)
        after = os.fstat(fd)
    finally:
        os.close(fd)
    expected = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
    opened = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    finished = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    if len(data) > 1024 or expected != opened or opened != finished:
        raise ValueError('Agent spool configuration changed while reading')
    try:
        config = json.loads(data)
    except (UnicodeDecodeError, ValueError):
        raise ValueError('Invalid agent spool configuration') from None
    if not isinstance(config, dict) or type(config.get('version')) is not int:
        raise ValueError('Invalid agent spool configuration')
    if not ((config['version'] == 1 and set(config) == SPOOL_CONFIG_V1_KEYS)
            or (config['version'] == 2 and set(config) == SPOOL_CONFIG_V2_KEYS)):
        raise ValueError('Invalid agent spool configuration')
    settings = {'batch_limit_bytes': config['batch_limit_bytes'],
                'capacity_bytes': config.get('capacity_bytes', SPOOL_CAPACITY_BYTES),
                'reserve_bytes': config.get('reserve_bytes', DEFAULT_SPOOL_RESERVE_BYTES)}
    validate_spool_settings(**settings)
    return data, settings

def read_spool_config(path, info):
    """Return verified configuration bytes and batch cap (pre-#1937 interface)."""
    data, settings = read_spool_settings(path, info)
    return data, settings['batch_limit_bytes']

def spool_settings():
    """Read the root-owned, bridge-written spool settings without per-event file reads.

    An absent file means the defaults. A file that is unsafe or invalid raises, so a
    bad configuration is never silently replaced by defaults."""
    path=ROOT/'spool.json'
    try:info=path.lstat();identity=(str(path),info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)
    except FileNotFoundError:identity=(str(path),None)
    with SPOOL_CONFIG_LOCK:
        if SPOOL_CONFIG_CACHE['identity']==identity and 'capacity_bytes' in SPOOL_CONFIG_CACHE:
            return {key:SPOOL_CONFIG_CACHE[key] for key in ('batch_limit_bytes','capacity_bytes','reserve_bytes')}
        if identity[1] is None:
            settings={'batch_limit_bytes':DEFAULT_SPOOL_BATCH_BYTES,'capacity_bytes':SPOOL_CAPACITY_BYTES,
                      'reserve_bytes':DEFAULT_SPOOL_RESERVE_BYTES}
        else:
            _, settings = read_spool_settings(path, info)
        SPOOL_CONFIG_CACHE.clear();SPOOL_CONFIG_CACHE.update(identity=identity,**settings)
        return dict(settings)

def spool_batch_limit():
    return spool_settings()['batch_limit_bytes']

def response_service_units(units):
    if (not isinstance(units,list) or not 1<=len(units)<=16 or
        any(not isinstance(unit,str) or len(unit)>128 or not unit.endswith('.service') or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.@:\-]*',unit[:-len('.service')]) for unit in units) or len(set(units))!=len(units)):
        raise ValueError('Select 1–16 unique explicit .service unit names without paths, patterns or options')
    return units

def response_service_properties(value):
    if not isinstance(value,dict) or set(value)!=set(SERVICE_PROPERTIES):raise ValueError('Incomplete service properties')
    for key,item in value.items():
        if key in ('ExecMainCode','ExecMainStatus','MainPID','NRestarts'):
            if type(item) is not int or not 0<=item<=2**64-1:raise ValueError('Invalid service counter')
        elif not isinstance(item,str) or len(item)>(4096 if key=='FragmentPath' else 128) or any(ord(c)<32 or ord(c)==127 for c in item):raise ValueError('Invalid service property')
    response_service_units([value['Id']])
    if value['InvocationID'] and not re.fullmatch('[a-f0-9]{32}',value['InvocationID']):raise ValueError('Invalid service invocation identity')
    return value

def response_service_state(value):
    return 'healthy' if (value['LoadState']=='loaded' and value['ActiveState']=='active' and value['SubState'] in ('running','exited') and value['Result']=='success' and value['ExecMainCode'] in (0,1) and value['ExecMainStatus']==0 and (value['SubState']!='running' or value['MainPID']>0)) else 'problem'

AGENT_LIB='/usr/local/lib/mrpatchy'


def _bridge():
    """The deployed bridge module. The collector runs as python3 -I, which leaves the
    script directory off sys.path, so add the managed library directory first."""
    import sys
    if AGENT_LIB not in sys.path:sys.path.insert(0,AGENT_LIB)
    try:import bridge as module
    except ImportError:from target import bridge as module
    return module


def response_service_boot():
    return _bridge().boot_id()

def response_service_query(unit,timeout):
    bounded=_bridge().bounded
    output,errors,status=bounded(['/usr/bin/systemctl','show','--no-pager','--no-ask-password','--property='+','.join(SERVICE_PROPERTIES),'--',unit],timeout=timeout,limit=8192,allowed_codes=tuple(range(256)),return_status=True,
        env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TZ':'UTC','SYSTEMD_COLORS':'0'})
    if status!=0 or errors.strip():raise RuntimeError('Service query failed')
    values={}
    for line in output.splitlines():
        key,separator,value=line.partition('=')
        if not separator or key not in SERVICE_PROPERTIES or key in values:raise ValueError('Unexpected service properties')
        if key in ('ExecMainCode','ExecMainStatus','MainPID','NRestarts'):
            if not re.fullmatch(r'[0-9]{1,20}',value):raise ValueError('Invalid service counter')
            value=int(value)
        values[key]=value
    return response_service_properties(values)

def response_service_health(identifier,plan_digest,units):
    # Read-only D-Bus properties only. Never ask systemd to start/reload/restart,
    # reset failures, execute unit commands or signal the observed services.
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid response ID')
    if not isinstance(plan_digest,str) or not re.fullmatch('[a-f0-9]{64}',plan_digest):raise ValueError('Invalid response plan digest')
    response_service_units(units);deadline=time.monotonic()+90
    gaps=[];boot=None;rechecked=False;services=[]
    try:boot=response_service_boot()
    except (OSError,ValueError):gaps.append('boot_unavailable')
    for unit in units:
        observations=[];failure=None
        for _ in range(2):
            remaining=deadline-time.monotonic()
            if remaining<=0:failure='time_limit';gaps.append('time_limit');break
            try:observations.append(response_service_query(unit,min(3,remaining)))
            except ValueError:failure='invalid_properties';break
            except Exception:failure='query_failed';break
        before=observations[0] if observations else None;after=observations[1] if len(observations)==2 else None
        state='unavailable' if failure else ('changing' if before!=after else response_service_state(after))
        if state=='unavailable':gaps.append('unit_unavailable')
        if state=='changing':gaps.append('unit_changing')
        services.append({'unit':unit,'before':before,'after':after,'state':state,'failure':failure})
    try:
        current=response_service_boot();rechecked=bool(boot and current==boot)
        if boot and not rechecked:gaps.append('boot_changed')
    except (OSError,ValueError):gaps.append('boot_unavailable')
    state='unavailable' if gaps or not rechecked else ('problem' if any(row['state']=='problem' for row in services) else 'healthy')
    return {'version':1,'id':identifier,'plan_digest':plan_digest,'units':units,'boot_id':boot,'boot_rechecked':rechecked,'services':services,'gaps':sorted(set(gaps)),'state':state}

def digest(path):
    return hash_artifact(path,{})
def read(path):
    return Path(path).read_text(errors='replace')
REBOOT_PACKAGE_LIMIT = 50


def reboot_state(flag=Path('/var/run/reboot-required'),packages=Path('/var/run/reboot-required.pkgs'),
                 marker=Path('/opt/drpatch/rpm-reboot-required'),boot=Path('/proc/sys/kernel/random/boot_id')):
    """Read-only pending-reboot report. Mirrors the bridge health check: the Debian flag file,
    or the RPM marker only when it names the current boot. Package names are bounded and
    validated; nothing is executed."""
    required=flag.is_file();names=[];truncated=False
    if not required:
        # One bounded, no-follow marker read compared with the validated boot identity.
        try:required=_bridge().rpm_reboot_marker_current(marker,boot)
        except (OSError,ValueError):required=False
    if required:
        try:
            if packages.is_file() and packages.stat().st_size<64_000:
                for line in packages.read_text(errors='replace').splitlines():
                    name=line.strip()
                    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9+_.:-]{0,199}',name) or name in names:continue
                    if len(names)>=REBOOT_PACKAGE_LIMIT:truncated=True;break
                    names.append(name)
        except OSError:pass
    return {'required':required,'packages':names,'packages_truncated':truncated}


def inventory_posture(bridge):
    try:return bridge.ssh_posture()
    except Exception:return {'version':1,'collected_at':time.time(),'source':'sshd -T','settings':{},'error':'helper_unavailable'}


def inventory_mac_posture(bridge):
    # An older bridge has no mac_posture(); report that, never an empty (compliant-looking) status.
    collect=getattr(bridge,'mac_posture',None)
    if collect is None:return {'version':1,'collected_at':time.time(),'error':'helper_unavailable'}
    try:return collect()
    except Exception:return {'version':1,'collected_at':time.time(),'error':'collection_failed'}


def inventory_posture_checks(bridge):
    """Keep local names, principals, paths and error text off the wire."""
    checks = {}
    for family, helper in (('accounts', 'account_posture'), ('sudo', 'sudo_posture'), ('audit', 'audit_posture'), ('firewall', 'firewall_posture')):
        try:
            raw = getattr(bridge, helper)()
            if 'error' in raw:
                raise ValueError
            raw.pop('source', None)
            if family == 'accounts':
                raw.pop('key_files_checked', None)
                raw.pop('key_settings_scope', None)
                aliases = {'root': 'root'}
                for rows, key in (('accounts', 'name'), ('key_files', 'account')):
                    for row in raw[rows]:
                        row[key] = aliases.setdefault(row[key], 'local-' + str(len(aliases)))
            elif family == 'sudo':
                for rule in raw['rules']:
                    rule['principal'] = 'local'
                for default in raw['defaults']:
                    default['value'] = 'configured' if (default.get('value') or '').strip() else None
            if len(json.dumps(raw)) > 512 * 1024:
                raise ValueError
            checks[family] = raw
        except Exception:
            checks[family] = {'version': 1, 'collected_at': time.time(), 'error': 'collection_failed'}
    return checks


def inventory_boot(bridge):
    try:
        value=bridge.boot_id()
        if bridge.valid_boot_id(value) and value.replace('-','')!='0'*32:
            return hashlib.sha256(value.encode('ascii')).hexdigest()
    except (OSError,ValueError,AttributeError):
        pass
    return None


def inventory_kernel_release():
    """Compare kernel image names without sending custom kernel release strings."""
    try:
        release = os.uname().release
    except (AttributeError, OSError):
        return None
    if isinstance(release, str) and re.fullmatch(r'[0-9][a-zA-Z0-9.+_-]{0,63}', release):
        return hashlib.sha256(release.encode('ascii')).hexdigest()
    return None


def inventory_microcode():
    """Project only the x86 revisions that Linux reports for visible logical CPUs."""
    try:
        if os.uname().machine not in ('x86_64','i386','i486','i586','i686'):
            return {}
        limit = 2 * 1024 * 1024
        with open('/proc/cpuinfo', 'rb') as stream:
            data = stream.read(limit + 1)
        if len(data) > limit or not data.endswith(b'\n\n'):
            return {}
        seen, vendors, revisions = set(), set(), set()
        for section in data.rstrip(b'\n').split(b'\n\n'):
            fields = {}
            for line in section.split(b'\n'):
                key, _, value = line.partition(b':')
                key = key.strip()
                if key in (b'processor', b'vendor_id', b'microcode'):
                    if key in fields:
                        return {}
                    fields[key] = value.strip()
            cpu = fields[b'processor']
            version = fields[b'microcode']
            if (not re.fullmatch(rb'[0-9]{1,6}', cpu) or int(cpu) in seen or len(seen) >= 4096
                    or not re.fullmatch(rb'0x[0-9a-fA-F]{1,8}', version) or not int(version, 16)):
                return {}
            seen.add(int(cpu))
            vendors.add({b'GenuineIntel':'Intel', b'AuthenticAMD':'AMD'}[fields[b'vendor_id']])
            revisions.add(hex(int(version, 16)))
        if len(vendors) != 1:
            return {}
        return {'cpu_microcode':{'vendor':vendors.pop(), 'logical_cpus':len(seen),
                                 'revision':revisions.pop() if len(revisions) == 1 else 'mixed'}}
    except (AttributeError, OSError, KeyError):
        return {}


def inventory():
    # The bridge holds the one rpm/dpkg detection and rpm_support loader (#190).
    bridge=_bridge()
    if bridge.rpm_backend():
        return {**bridge.rpm_module().local_inventory(),**inventory_microcode(),'reboot':reboot_state(),'ssh_posture':inventory_posture(bridge),'mac_posture':inventory_mac_posture(bridge),'posture_checks':inventory_posture_checks(bridge)}
    files = {}
    for pattern in ['/etc/apt/sources.list', '/etc/apt/sources.list.d/*', '/etc/apt/preferences', '/etc/apt/preferences.d/*']:
        for name in glob.glob(pattern):
            p = Path(name)
            if p.is_file() and p.stat().st_size < 2_000_000: files[name] = read(name)
    keys = {}
    for pattern in ['/etc/apt/trusted.gpg', '/etc/apt/trusted.gpg.d/*', '/etc/apt/keyrings/*', '/usr/share/keyrings/*']:
        for name in glob.glob(pattern):
            p = Path(name)
            if p.is_file() and p.stat().st_size < 2_000_000:
                keys[name] = base64.b64encode(p.read_bytes()).decode()
    # Capture explicitly referenced public-key files outside the conventional directories.
    for content in files.values():
        for name in re.findall(r'/[A-Za-z0-9_./+\-]+\.(?:asc|gpg)',content):
            p=Path(name)
            if '..' not in p.parts and p.is_file() and p.stat().st_size<2_000_000:
                keys[name]=base64.b64encode(p.read_bytes()).decode()
    arch = subprocess.check_output(['dpkg', '--print-architecture'], text=True).strip()
    foreign = subprocess.check_output(['dpkg', '--print-foreign-architectures'], text=True).split()
    return {**inventory_microcode(), 'os': read('/etc/os-release'), 'architecture': arch, 'foreign_architectures': foreign, 'status': read('/var/lib/dpkg/status'), 'boot_digest': inventory_boot(bridge), 'kernel_release_digest': inventory_kernel_release(), 'files': files, 'keys': keys, 'machine_id': read('/etc/machine-id').strip(), 'reboot': reboot_state(), 'collected': time.time(), 'ssh_posture':inventory_posture(bridge), 'mac_posture':inventory_mac_posture(bridge),'posture_checks':inventory_posture_checks(bridge)}
def address(value, ipv6):
    ip, port = value.split(':')
    raw = bytes.fromhex(ip)
    if ipv6: raw = b''.join(raw[i:i+4][::-1] for i in range(0,16,4))
    else: raw = raw[::-1]
    return socket.inet_ntop(socket.AF_INET6 if ipv6 else socket.AF_INET, raw), int(port,16)
def sockets(base=Path('/proc/net')):
    result = {}; errors = []
    for proto in ['tcp','tcp6','udp','udp6']:
        try:
            for line in read(base/proto).splitlines()[1:]:
                fields = line.split()
                local, lp = address(fields[1], proto.endswith('6'))
                remote, rp = address(fields[2], proto.endswith('6'))
                result[fields[9]] = {'protocol':proto, 'local':local, 'local_port':lp, 'remote':remote, 'remote_port':rp, 'state':fields[3]}
        except FileNotFoundError: pass
        except OSError as e: errors.append({'path':str(base/proto),'error':str(e)})
    return result, errors

def executable_hash_failure(error):
    # Report our own validation reasons. OS exceptions may carry endpoint paths.
    if isinstance(error,PermissionError):
        return 'Permission denied while reading the executable'
    if isinstance(error,(FileNotFoundError,ProcessLookupError)):
        return 'Executable became unavailable before it could be verified'
    if isinstance(error,TimeoutError):
        return 'Reading the executable timed out'
    if isinstance(error,OSError):
        suffix=f' (errno {error.errno})' if type(error.errno) is int else ''
        return f'Operating system could not read the executable{suffix}'
    return {
        'Not a regular file':'Executable is not a regular file',
        'File exceeds the 128 MiB hash limit':'Executable exceeds the 128 MiB hash limit',
        'Hash time budget exceeded':'Executable hash time budget was exceeded',
        'File grew beyond the hash limit':'Executable grew beyond the 128 MiB hash limit',
        'File changed during hashing':'Executable changed during hashing',
    }.get(str(error),'Executable file validation failed')


def collect(hash_cache):
    errors=[]; processes=[]; namespaces={};deadline=time.monotonic()+10
    try:boot=response_service_boot()
    except (OSError,ValueError):boot=None
    for p in Path('/proc').iterdir():
        if not p.name.isdigit(): continue
        try:
            namespace=(p/'ns/net').stat().st_ino
            if namespace not in namespaces:
                net,net_errors=sockets(p/'net');namespaces[namespace]=net;errors.extend(net_errors)
            net=namespaces[namespace]
            exe = os.readlink(p/'exe')
            sha='unavailable';verified=False
            try:
                sha=hash_artifact(p/'exe',hash_cache,deadline=deadline);verified=True
            except (OSError,ValueError) as error:
                name=exe.rsplit('/',1)[-1][:255]
                name=''.join(char if char.isprintable() else '\ufffd' for char in name)
                errors.append({'kind':'executable_identity_unverified','pid':p.name,
                               'executable_name':name,'error':executable_hash_failure(error)})
            connections = []
            for fd in (p/'fd').iterdir():
                try:
                    link = os.readlink(fd)
                    if link.startswith('socket:[') and link[8:-1] in net: connections.append(net[link[8:-1]])
                except FileNotFoundError: pass
                except OSError as e: errors.append({'pid':p.name,'error':str(e)})
            uid = next(x.split()[2] for x in read(p/'status').splitlines() if x.startswith('Uid:'))
            process={'pid':int(p.name),'executable':exe,'sha256':sha,'identity_verified':verified,'uid':uid,'network_namespace':namespace,'connections':connections,'provenance':provenance(p,hash_cache,deadline=deadline)}
            try:process['process_identity']=triage_observation_identity(observe_process_identity(p,int(p.name),boot))
            except (OSError,ValueError) as error:errors.append({'pid':p.name,'error':'Process identity unverified: '+process_identity_diagnostic(error)})
            processes.append(process)
        except FileNotFoundError: pass # short-lived process / kernel thread
        except (OSError, StopIteration) as e: errors.append({'pid':p.name,'error':str(e)})
    return processes, errors

def root_filesystem_health(statvfs=os.statvfs,collected=None):
    """Collect one cheap root-filesystem capacity observation without enumerating files."""
    observed=time.time() if collected is None else collected
    base={'version':1,'collected':observed,'source':'statvfs','scope':{'kind':'filesystem','path':'/'},'gaps':[]}
    return {**base,**_filesystem_capacity('/',statvfs)}

def _filesystem_capacity(path,statvfs):
    """One statvfs capacity reading for path: applicability, bytes, inodes and gaps. Never enumerates files."""
    unknown={'state':'unknown','unit':'bytes'}
    unknown_inodes={'state':'unknown','unit':'inodes'}
    try:
        value=statvfs(path)
        fields={name:getattr(value,name) for name in ('f_frsize','f_bsize','f_blocks','f_bfree','f_bavail','f_files','f_ffree','f_favail')}
        if any(type(item) is not int for item in fields.values()):raise ValueError('non-integer capacity value')
        block_size=fields['f_frsize'] or fields['f_bsize']
        if block_size<=0 or any(fields[name]<0 for name in ('f_blocks','f_bfree','f_bavail','f_files','f_ffree','f_favail')):raise ValueError('invalid capacity value')
        total=fields['f_blocks']*block_size
        free=min(fields['f_bfree']*block_size,total)
        available=min(fields['f_bavail']*block_size,total)
        if total>2**63-1:raise ValueError('capacity exceeds supported range')
        result={'applicability':'supported','gaps':[],'bytes':{'state':'collected','unit':'bytes','total':total,'available':available,'used':total-free}}
        if 0<fields['f_files']<=2**63-1:
            inode_total=fields['f_files'];inode_free=min(fields['f_ffree'],inode_total);inode_available=min(fields['f_favail'],inode_total)
            result['inodes']={'state':'collected','unit':'inodes','total':inode_total,'available':inode_available,'used':inode_total-inode_free}
        else:
            result['applicability']='partial'
            result['inodes']=unknown_inodes
            result['gaps'].append({'signal':'inodes','reason':'unsupported' if fields['f_files']==0 else 'unavailable-or-malformed'})
        return result
    except PermissionError:
        reason='permission-denied'
    except (OSError,AttributeError,TypeError,ValueError,OverflowError):
        reason='unavailable-or-malformed'
    return {'applicability':'unknown','bytes':unknown,'inodes':unknown_inodes,'gaps':[{'signal':'filesystem-capacity','reason':reason}]}

# Fixed mount points whose separate capacity matters to package installation (#2089): kernels and
# initramfs images go to /boot (and the EFI loader to /boot/efi); downloads and package databases to /var.
SEPARATE_MOUNTS=(('/boot','/'),('/boot/efi','/boot'),('/var','/'))

def separate_mounts_health(statvfs=os.statvfs,stat=os.lstat,collected=None):
    """Report capacity for /boot, /boot/efi and /var only when each is a separate mount point.

    Read-only and bounded to the fixed paths above. A path is separate only when its own lstat()
    device differs from its parent's (the device-change rule of os.path.ismount). A symlink is never
    a mount point, so it is 'not-separate' (its target's file system is not measured twice); absent
    paths and paths on the parent's device are 'not-separate' too. An unreadable path or parent stays
    'unknown' with a reason."""
    import stat as stat_mode
    observed=time.time() if collected is None else collected
    result={'version':1,'collected':observed,'source':'statvfs','paths':[]}
    def unknown(entry,error):
        entry.update({'mount':'unknown','gaps':[{'signal':'mount-point','reason':'permission-denied' if isinstance(error,PermissionError) else 'unavailable-or-malformed'}]})
    for path,parent in SEPARATE_MOUNTS:
        entry={'path':path}
        result['paths'].append(entry)
        try:
            own=stat(path)
            if type(getattr(own,'st_mode',None)) is not int:raise ValueError('invalid stat result')
        except FileNotFoundError:
            entry['mount']='not-separate';continue
        except (OSError,ValueError,TypeError) as error:
            unknown(entry,error);continue
        if stat_mode.S_ISLNK(own.st_mode):
            entry['mount']='not-separate';continue
        try:
            up=stat(parent)
            if any(type(getattr(item,'st_dev',None)) is not int for item in (own,up)):raise ValueError('invalid stat result')
        except (OSError,ValueError,TypeError) as error:
            unknown(entry,error);continue
        if own.st_dev==up.st_dev:
            entry['mount']='not-separate'
        else:
            entry.update({'mount':'separate',**_filesystem_capacity(path,statvfs)})
    return result

PRESSURE_FILES={'cpu':'/proc/pressure/cpu','memory':'/proc/pressure/memory'}
_PSI_VALUE=re.compile(r'[0-9]+(?:\.[0-9]+)?')
_PSI_TOTAL=re.compile(r'[0-9]+')
class MissingPressureLine(ValueError):
    """The requested PSI record is absent (distinct from a present but malformed one)."""
def _pressure_line(text,kind):
    found=None
    for line in text.splitlines():
        parts=line.split()
        if parts and parts[0]==kind:
            if found is not None:raise ValueError('duplicate pressure line')
            values={}
            for item in parts[1:]:
                key,sep,raw=item.partition('=')
                if not sep or key in values:raise ValueError('malformed pressure line')
                if (key in ('avg10','avg60','avg300') and not _PSI_VALUE.fullmatch(raw)) or (key=='total' and not _PSI_TOTAL.fullmatch(raw)):raise ValueError('malformed pressure line')
                values[key]=raw
            found={k:float(values[k]) for k in ('avg10','avg60','avg300') if k in values}
            if set(found)!={'avg10','avg60','avg300'} or any(not 0<=v<=100 for v in found.values()):raise ValueError('malformed pressure line')
    if found is None:raise MissingPressureLine('missing pressure line')
    return found

PSI_LIMIT=4096
MEMINFO_LIMIT=65536


def _read_pressure_source(path):
    limit=MEMINFO_LIMIT if path=='/proc/meminfo' else PSI_LIMIT
    with Path(path).open('rb') as source:
        return source.read(limit+1).decode('ascii')


def resource_pressure(read=_read_pressure_source,collected=None):
    """Collect bounded CPU/memory pressure (PSI) and memory availability; absent sources stay unknown."""
    observed=time.time() if collected is None else collected
    result={'version':1,'collected':observed,'source':'procfs','scope':{'kind':'host'},'gaps':[]}
    def failure(error):return 'permission-denied' if isinstance(error,PermissionError) else 'unsupported' if isinstance(error,FileNotFoundError) else 'unavailable-or-malformed'
    for name,path in PRESSURE_FILES.items():
        try:
            text=read(path)
            if not isinstance(text,str) or len(text)>PSI_LIMIT:raise ValueError('invalid pressure data')
            entry={'state':'collected','unit':'percent-stalled','some':_pressure_line(text,'some')}
            try:entry['full']=_pressure_line(text,'full')
            except MissingPressureLine:
                if name!='cpu':raise # only a missing CPU "full" record is tolerated (older kernels); a malformed one is not
            result[name]=entry
        except (OSError,ValueError,TypeError) as error:
            result[name]={'state':'unknown','unit':'percent-stalled'}
            result['gaps'].append({'signal':name+'-pressure','reason':failure(error)})
    try:
        text=read('/proc/meminfo')
        if not isinstance(text,str) or len(text)>MEMINFO_LIMIT:raise ValueError('invalid meminfo')
        info={}
        for line in text.splitlines():
            key,_,rest=line.partition(':');fields=rest.split()
            if key in ('MemTotal','MemAvailable'):
                if key in info or len(fields)!=2 or fields[1]!='kB' or not (fields[0].isascii() and fields[0].isdigit()):raise ValueError('malformed memory field')
                info[key]=int(fields[0])*1024
        if set(info)!={'MemTotal','MemAvailable'} or info['MemTotal']<=0 or info['MemTotal']>2**63-1:raise ValueError('missing memory fields')
        result['memory_capacity']={'state':'collected','unit':'bytes','total':info['MemTotal'],'available':min(info['MemAvailable'],info['MemTotal'])}
    except (OSError,ValueError,TypeError) as error:
        result['memory_capacity']={'state':'unknown','unit':'bytes'}
        result['gaps'].append({'signal':'memory-capacity','reason':failure(error)})
    states=[result[k]['state'] for k in ('cpu','memory','memory_capacity')]
    result['applicability']='supported' if all(x=='collected' for x in states) else 'unknown' if not any(x=='collected' for x in states) else 'partial'
    return result

STA_UNSYNC=0x0040
STA_NANO=0x2000
NTP_PHASE_LIMIT_US=16000000 # kernel: maxerror at/above this means the clock is no longer disciplined
_TIME_STATES={0:'ok',1:'insert-leap',2:'delete-leap',3:'leap-in-progress',4:'leap-wait',5:'error'}
_TIMEX_LIMIT=10**12

def _read_adjtimex():
    """Read the kernel clock discipline with adjtimex(modes=0). Read-only: no field is set, no privilege is needed."""
    import ctypes
    class Timeval(ctypes.Structure):
        _fields_=[('tv_sec',ctypes.c_long),('tv_usec',ctypes.c_long)]
    class Timex(ctypes.Structure):
        _fields_=[('modes',ctypes.c_uint),('offset',ctypes.c_long),('freq',ctypes.c_long),('maxerror',ctypes.c_long),
                  ('esterror',ctypes.c_long),('status',ctypes.c_int),('constant',ctypes.c_long),('precision',ctypes.c_long),
                  ('tolerance',ctypes.c_long),('time',Timeval),('tick',ctypes.c_long),('ppsfreq',ctypes.c_long),
                  ('jitter',ctypes.c_long),('shift',ctypes.c_int),('stabil',ctypes.c_long),('jitcnt',ctypes.c_long),
                  ('calcnt',ctypes.c_long),('errcnt',ctypes.c_long),('stbcnt',ctypes.c_long),('tai',ctypes.c_int),
                  ('reserved',ctypes.c_int*11)]
    libc=ctypes.CDLL(None,use_errno=True)
    call=libc.adjtimex;call.argtypes=[ctypes.POINTER(Timex)];call.restype=ctypes.c_int
    value=Timex();value.modes=0
    state=call(ctypes.byref(value))
    if state<0:
        code=ctypes.get_errno();raise OSError(code,os.strerror(code))
    return {'state':state,'status':value.status,'maxerror':value.maxerror,'esterror':value.esterror,'offset':value.offset}

def clock_sync(read=_read_adjtimex,collected=None):
    """Report whether the kernel clock is NTP-disciplined. Never changes the clock.

    Uses systemd timedated's ntp_synced() rule (NTPSynchronized): synchronized when maxerror is below the
    16 s phase limit. STA_UNSYNC is reported but not used, because chrony/ntpd keep it set while disciplining
    the clock when RTC sync is off (it stops the kernel's 11-minute RTC writes)."""
    observed=time.time() if collected is None else collected
    result={'version':1,'collected':observed,'source':'adjtimex','scope':{'kind':'host'},'gaps':[]}
    try:
        raw=read()
        if not isinstance(raw,dict):raise ValueError('invalid adjtimex result')
        fields={}
        for key in ('state','status','maxerror','esterror','offset'):
            value=raw.get(key)
            if isinstance(value,bool) or not isinstance(value,int) or abs(value)>_TIMEX_LIMIT:raise ValueError('invalid adjtimex field')
            fields[key]=value
        if fields['state'] not in _TIME_STATES or fields['status']<0 or fields['maxerror']<0 or fields['esterror']<0:raise ValueError('invalid adjtimex field')
        status=fields['status']
        unsync=bool(status&STA_UNSYNC)
        offset_us=fields['offset']/1000 if status&STA_NANO else float(fields['offset'])
        result.update({'applicability':'supported','state':'unsynchronized' if fields['maxerror']>=NTP_PHASE_LIMIT_US else 'synchronized',
                       'kernel_unsync':unsync,'time_state':_TIME_STATES[fields['state']],'unit':'microseconds',
                       'max_error':fields['maxerror'],'estimated_error':fields['esterror'],'offset':offset_us})
        return result
    except PermissionError:
        reason='permission-denied'
    except (OSError,AttributeError,TypeError,ValueError,OverflowError):
        reason='unavailable-or-malformed'
    result.update({'applicability':'unknown','state':'unknown'})
    result['gaps'].append({'signal':'clock-sync','reason':reason})
    return result

def telemetry_snapshot(hashed_at,hashes,metadata,processes,errors,clock=time.time,statvfs=os.statvfs,pressure=resource_pressure,sync=clock_sync,mounts=separate_mounts_health):
    collected=clock()
    return {'collected':collected,'hashed_at':hashed_at,'managed':hashes,'managed_metadata':metadata,
            'processes':processes,'errors':errors,'device_health':root_filesystem_health(statvfs,collected),'resource_pressure':pressure(collected=collected),
            'clock_sync':sync(collected=collected),'mount_capacity':mounts(statvfs=statvfs,collected=collected)}

def atomic(path, value):
    """Write value as private JSON through the bridge's one atomic writer (#190).
    That writer refuses symlink destinations, sets the mode before the file fsync,
    replaces atomically and fsyncs the parent directory."""
    _bridge().atomic(path,json.dumps(value).encode(),0o600)

SPOOL_READY=set()
SPOOL_READY_LOCK=threading.Lock()

@contextmanager
def spool_db():
    path=ROOT/'events.db'
    # Opening a read-only WAL database can create mode 0400 sidecars.
    # The shared memory file can then block writes even after recovery.
    # Never widen existing permissions or delete a potentially live WAL.
    try:
        info=path.stat()
    except FileNotFoundError:
        info=None
    if info is not None and (not info.st_mode & stat.S_IWUSR or not os.access(path,os.W_OK)):
        raise PermissionError(errno.EACCES,'Event spool is not writable')
    fresh=str(path) not in SPOOL_READY or info is None
    db=sqlite3.connect(path,timeout=5)
    try:
        # FULL is connection-local. Do not depend on the distribution's WAL defaults.
        db.execute('PRAGMA synchronous=FULL')
        # WAL mode is persistent; schema and the running totals are prepared once per process.
        if fresh:
            with SPOOL_READY_LOCK:
                db.execute('PRAGMA journal_mode=WAL')
                db.execute('CREATE TABLE IF NOT EXISTS events (id TEXT PRIMARY KEY, observed REAL, payload TEXT)')
                db.execute('CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER)')
                db.execute('CREATE TABLE IF NOT EXISTS spool_identity (singleton INTEGER PRIMARY KEY CHECK (singleton=1), epoch TEXT NOT NULL)')
                # Initialized spools only need reads here. Seed missing metadata
                # with guarded inserts so another process's work is preserved.
                totals = db.execute("SELECT count(*) FROM counters WHERE name IN ('queued_bytes','queued_count')").fetchone()[0]
                has_epoch = db.execute('SELECT 1 FROM spool_identity WHERE singleton=1').fetchone() is not None
                if totals != 2 or not has_epoch:
                    with db:
                        if not has_epoch:
                            db.execute('INSERT OR IGNORE INTO spool_identity VALUES (1,?)', (uuid.uuid4().hex,))
                        if totals != 2:
                            db.execute("INSERT OR IGNORE INTO counters SELECT 'queued_bytes',COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM events")
                            db.execute("INSERT OR IGNORE INTO counters SELECT 'queued_count',count(*) FROM events")
                try:
                    db.execute('CREATE INDEX IF NOT EXISTS events_observed_idx ON events(observed)')
                except sqlite3.OperationalError as error:
                    # A full spool can still report its backlog using the original table scan.
                    # Python 3.8's sqlite3 exceptions expose the message only.
                    if str(error) != 'database or disk is full':
                        raise
                SPOOL_READY.add(str(path))
        with db: yield db
    finally: db.close()

def spool_total(db,name):
    row=db.execute('SELECT value FROM counters WHERE name=?',(name,)).fetchone()
    return row[0] if row else 0

def spool_counter(db,name,value=1):
    if value:
        db.execute('INSERT INTO counters VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=value+excluded.value',(name,value))

def spool_drop(db,reason,batches,observations):
    spool_counter(db,'dropped',batches) # Backward-compatible cumulative batch counter.
    spool_counter(db,'dropped_'+reason+'_batches',batches)
    spool_counter(db,'dropped_'+reason+'_observations',observations)

def spool_reduced(process,room):
    """Encode an oversized record with fewer connections, or None when that cannot make it fit.

    A process with thousands of sockets must not lose its whole record. Listening sockets are
    kept first, and connections_omitted states how many entries were left out."""
    connections=process.get('connections') if isinstance(process,dict) else None
    if not isinstance(connections,list) or not connections:return None
    listening=lambda c:isinstance(c,dict) and (c.get('state')=='0A' or c.get('remote_port')==0)
    ordered=sorted(connections,key=lambda c:not listening(c));keep=len(ordered)
    while keep:
        keep//=2
        encoded=json.dumps({**process,'connections':ordered[:keep],'connections_omitted':len(ordered)-keep},separators=(',',':'))
        if len(encoded.encode())<=room:return encoded
    return None

def spool_payloads(processes,batch_limit_bytes=None):
    """Split one observation snapshot without splitting or silently losing records."""
    if not isinstance(processes,list):raise ValueError('Invalid spool process batch')
    batch_limit_bytes=spool_batch_limit() if batch_limit_bytes is None else batch_limit_bytes
    if type(batch_limit_bytes) is not int or not MIN_SPOOL_BATCH_BYTES<=batch_limit_bytes<=MAX_SPOOL_BATCH_BYTES:raise ValueError('Invalid agent spool batch limit')
    prefix='{"processes":[';suffix=']}'
    batches=[];current=[];size=len(prefix.encode())+len(suffix.encode())
    oversize=0
    for process in processes:
        encoded=json.dumps(process,separators=(',',':'))
        encoded_size=len(encoded.encode())
        if len(prefix.encode())+encoded_size+len(suffix.encode())>batch_limit_bytes:
            encoded=spool_reduced(process,batch_limit_bytes-len(prefix.encode())-len(suffix.encode()))
            if encoded is None:
                oversize+=1
                continue
            encoded_size=len(encoded.encode())
        separator=1 if current else 0
        if current and size+separator+encoded_size>batch_limit_bytes:
            batches.append(prefix+','.join(current)+suffix);current=[];size=len(prefix.encode())+len(suffix.encode());separator=0
        current.append(encoded);size+=separator+encoded_size
    if current or not processes:batches.append(prefix+','.join(current)+suffix)
    return batches,oversize

def spool_free_bytes(statvfs=None):
    """Free bytes available to the agent on the spool filesystem, or None when unmeasurable."""
    try:
        value=(statvfs or os.statvfs)(str(ROOT))
        free=value.f_bavail*value.f_frsize
    except (OSError,AttributeError,TypeError,ValueError):
        return None
    return free if type(free) is int and free>=0 else None

def spool_reusable_bytes(db):
    """Bytes of free database pages SQLite reuses before growing the spool file."""
    try:
        pages=db.execute('PRAGMA freelist_count').fetchone()[0]
        size=db.execute('PRAGMA page_size').fetchone()[0]
    except (sqlite3.Error,TypeError,IndexError):
        return 0
    return pages*size if type(pages) is int and type(size) is int and pages>0 and size>0 else 0

def spool_storage(db):
    """Sample allocated blocks while the connection still holds its WAL snapshot."""
    result={}
    for suffix,key in (('', 'database'),('-wal','wal'),('-shm','shared_memory'),('-journal','journal')):
        try:
            info=(ROOT/('events.db'+suffix)).lstat()
        except FileNotFoundError:
            if not suffix:return None
            result[key+'_bytes']=0
            continue
        except OSError:
            return None
        blocks=getattr(info,'st_blocks',None)
        if not stat.S_ISREG(info.st_mode) or type(blocks) is not int or blocks<0:return None
        result[key+'_bytes']=blocks*512
    result['reusable_bytes']=spool_reusable_bytes(db)
    return result

def stored_processes(payload):
    """Decode only the envelope written by spool_payloads. Never accept an ID from JSON."""
    def unique(pairs):
        obj=dict(pairs)
        if len(obj)!=len(pairs):raise ValueError
        return obj
    def number(text):
        value=float(text)
        if not -float('inf')<value<float('inf'):raise ValueError
        return value
    try:
        if not isinstance(payload,bytes):raise ValueError
        body=json.loads(payload.decode('utf-8'),object_pairs_hook=unique,parse_float=number,parse_constant=number)
        if not isinstance(body,dict) or set(body)!={'processes'}:raise ValueError
        processes=body['processes']
        if not isinstance(processes,list) or not all(isinstance(p,dict) for p in processes):raise ValueError
        return processes
    except (TypeError,ValueError,RecursionError,OverflowError):
        raise ValueError('Invalid stored event payload') from None


def spool_kind(items):
    return 'exec' if items and all(p.get('capture')=='ebpf' for p in items) else 'snapshot'


def spool_victim(db):
    # Bound lookahead independently of backlog. Keep only metadata between rows.
    window=[]
    for identifier,payload in db.execute('SELECT id,CAST(payload AS BLOB) FROM events ORDER BY rowid LIMIT 4'):
        try:
            items=stored_processes(payload)
        except ValueError:
            return identifier,len(payload or b''),'invalid',None
        kind=spool_kind(items)
        window.append((identifier,len(payload),kind,len(items)))
    if not window:return None
    # Preserve one snapshot alongside transient execs when at least two slots survive.
    snapshots=sum(row[2]=='snapshot' for row in window)
    if snapshots in (0,len(window)):return window[0]
    victim='exec' if snapshots==1 and len(window)>=3 else 'snapshot'
    return next(row for row in window if row[2]==victim)


def spool_evict(db,cause):
    row=spool_victim(db)
    if row is None:return None
    identifier,size,kind,lost=row
    db.execute('DELETE FROM events WHERE id=?',(identifier,))
    spool_counter(db,'evicted_'+kind)
    if cause=='reserve':spool_counter(db,'dropped_reserve_batches')
    if lost is None:
        lost=0
        db.execute("DELETE FROM counters WHERE name='pending_observations'")
    spool_drop(db,'capacity',1,lost)
    if cause=='reserve':spool_counter(db,'dropped_reserve_observations',lost)
    db.execute("UPDATE counters SET value=MAX(0,value-?) WHERE name='pending_observations'",(lost,))
    return size

def spool(processes, observed):
    # Bounded durable batches. Individual records stay atomic; overflow is explicit.
    settings=spool_settings()
    capacity,reserve=settings['capacity_bytes'],settings['reserve_bytes']
    with spool_db() as db:
        payloads,oversize=spool_payloads(processes,settings['batch_limit_bytes'])
        # Both producers and the ACK bridge share this database. Reserve the writer
        # before reading totals, otherwise a concurrent ACK can be overwritten.
        db.execute('BEGIN IMMEDIATE')
        if oversize:spool_drop(db,'oversize',oversize,oversize)
        incoming=sum(len(x.encode()) for x in payloads)
        size=spool_total(db,'queued_bytes')
        count=spool_total(db,'queued_count')
        # Never scan an old queue to backfill the observation count. Start at an empty boundary.
        if count==0:
            db.execute("INSERT OR REPLACE INTO counters VALUES ('pending_observations',0)")
        # Free-space reserve (#1937): evict only to stop the spool's own
        # growth into the reserve. SQLite keeps deleted rows' pages in its freelist
        # rather than returning them to the filesystem, so the append's projected
        # growth is what the free pages cannot absorb. Evicting before the append
        # lets it reuse those pages, and an external deficit that eviction cannot
        # relieve does not drain the queue on every tick.
        if reserve:
            free=spool_free_bytes()
            if free is None:spool_counter(db,'reserve_unmeasured')
            else:
                def reserve_shortfall():
                    growth=max(0,incoming-spool_reusable_bytes(db))
                    return min(growth,max(0,reserve-(free-growth)))
                if reserve_shortfall():
                    # Trial evictions must not destroy the backlog if even the
                    # freed pages cannot admit this append. Bound writer work.
                    db.execute('SAVEPOINT reserve_trial')
                    fits=False
                    for _ in range(64):
                        evicted=spool_evict(db,'reserve')
                        if evicted is None:break
                        size-=evicted;count-=1
                        if not reserve_shortfall():
                            fits=True
                            break
                    if not fits:
                        db.execute('ROLLBACK TO reserve_trial')
                        db.execute('RELEASE reserve_trial')
                        # Same loss and ingest accounting as immediate eviction,
                        # without writing the rejected payloads to a tight disk.
                        rejected=len(processes)-oversize
                        spool_counter(db,'enqueued_observations',rejected)
                        spool_drop(db,'capacity',len(payloads),rejected)
                        spool_counter(db,'dropped_reserve_batches',len(payloads))
                        spool_counter(db,'dropped_reserve_observations',rejected)
                        for payload in payloads:
                            spool_counter(db,'evicted_'+spool_kind(json.loads(payload)['processes']))
                        return
                    db.execute('RELEASE reserve_trial')
        db.executemany('INSERT INTO events VALUES (?,?,?)',[(str(uuid.uuid4()),observed,payload) for payload in payloads])
        size+=incoming;count+=len(payloads)
        admitted=len(processes)-oversize
        spool_counter(db,'enqueued_observations',admitted)
        db.execute("UPDATE counters SET value=value+? WHERE name='pending_observations'",(admitted,))
        while size>capacity:
            evicted=spool_evict(db,'capacity')
            if evicted is None:break
            size-=evicted;count-=1
        db.executemany('INSERT INTO counters VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value',
                       [('queued_bytes',max(0,size)),('queued_count',max(0,count))])

def pending_events():
    settings=spool_settings()
    batch_limit_bytes=settings['batch_limit_bytes']
    with spool_db() as db:
        # Keep rows, counters and backlog age in one WAL read snapshot while ACKs proceed.
        db.execute('BEGIN')
        # Never mutate a damaged row during a read. Bound extra work on a bad prefix.
        rows=[];invalid=0;invalid_bytes=0
        cursor=db.execute('SELECT id,observed,CAST(payload AS BLOB) FROM events ORDER BY rowid LIMIT 64')
        for identifier,observed,payload in cursor:
            try:
                processes=stored_processes(payload)
            except ValueError:
                invalid+=1
                invalid_bytes+=len(payload or b'')
                if invalid_bytes>=8*MAX_SPOOL_BATCH_BYTES:break
                continue
            rows.append({'id':identifier,'observed':observed,'processes':processes})
            if len(rows)==8:break
        cursor.close()
        storage=spool_storage(db)
        oldest=db.execute('SELECT MIN(observed) FROM events').fetchone()[0]
        counter_epoch = db.execute('SELECT epoch FROM spool_identity WHERE singleton=1').fetchone()[0]
        counters=dict(db.execute('SELECT name,value FROM counters').fetchall())
        count=counters.get('queued_count',0);queued_bytes=counters.get('queued_bytes',0)
    oversize_batches=counters.get('dropped_oversize_batches',0);capacity_batches=counters.get('dropped_capacity_batches',0)
    dropped=counters.get('dropped',0)
    report = {'events':[],
            'spool':{'response_bytes':0,'response_budget_bytes':EVENT_RESPONSE_BUDGET_BYTES,
                     'evictions':{k:counters.get('evicted_'+k,0) for k in ('exec','snapshot','invalid')},
                     'invalid_batches':invalid,'storage':storage,'oldest_observed':oldest,'reported_at':time.time(),
                     'acknowledged_batches':counters.get('acknowledged_batches',0),
                     'enqueued_observations':counters.get('enqueued_observations',0),
                     'acknowledged_observations':counters.get('acknowledged_observations',0),
                     'pending_observations':counters.get('pending_observations') if count else 0,
                     'reserve_lost_observations':counters.get('dropped_reserve_observations',0),
                     'last_acknowledged_at':counters.get('last_acknowledged_at'),
                     'last_acknowledged_oldest_delay_ms':counters.get('last_acknowledged_oldest_delay_ms'),
                     'pending':count,'queued_bytes':queued_bytes,'capacity_bytes':settings['capacity_bytes'],
                     'batch_limit_bytes':batch_limit_bytes,'dropped':dropped,
                     'counter_epoch':counter_epoch,
                     'dropped_observations':counters.get('dropped_oversize_observations',0)+counters.get('dropped_capacity_observations',0),
                     'reserve':{'reserve_bytes':settings['reserve_bytes'],
                                'free_bytes':spool_free_bytes() if settings['reserve_bytes'] else None,
                                'evicted_batches':counters.get('dropped_reserve_batches',0),
                                'unmeasured':counters.get('reserve_unmeasured',0)},
                     'drop_reasons':{'oversize':{'batches':oversize_batches,'observations':counters.get('dropped_oversize_observations',0)},
                                     'capacity':{'batches':capacity_batches,'observations':counters.get('dropped_capacity_observations',0)},
                                     'unclassified_batches':max(0,dropped-oversize_batches-capacity_batches)}}}
    def response_size():
        # Match bridge.main's default JSON encoding, including escaping, spaces
        # and the envelope. Account for the byte counter's own decimal digits.
        while True:
            size=len(json.dumps(report).encode())
            if report['spool']['response_bytes']==size:return size
            report['spool']['response_bytes']=size
    for row in rows:
        report['events'].append(row)
        if response_size()>EVENT_RESPONSE_BUDGET_BYTES and len(report['events'])>1:
            report['events'].pop()
            break
    # Always send the first whole batch, including an oversized legacy batch,
    # so a retained observation cannot permanently block delivery.
    response_size()
    return report

def acknowledge(ids):
    if not isinstance(ids,list) or len(ids)>8 or any(not isinstance(x,str) or len(x)!=36 for x in ids):
        raise ValueError('Invalid event acknowledgement')
    with spool_db() as db:
        observed = []
        for x in ids:
            row=db.execute('SELECT length(CAST(payload AS BLOB)), observed, CAST(payload AS BLOB) FROM events WHERE id=?',(x,)).fetchone()
            if row:
                processes=stored_processes(row[2])
                # A concurrent duplicate acknowledgement may already have deleted the row:
                # only the call whose DELETE removed it may decrement the counters.
                if db.execute('DELETE FROM events WHERE id=?',(x,)).rowcount==1:
                    db.execute("UPDATE counters SET value=MAX(0,value-?) WHERE name='queued_bytes'",(row[0],))
                    db.execute("UPDATE counters SET value=MAX(0,value-1) WHERE name='queued_count'")
                    observed.append(row[1])
                    spool_counter(db,'acknowledged_observations',len(processes))
                    db.execute("UPDATE counters SET value=MAX(0,value-?) WHERE name='pending_observations'",(len(processes),))
        if observed:
            acknowledged_at = time.time()
            oldest_delay_ms = None
            if all(type(stamp) in (int, float) and 0 <= stamp <= acknowledged_at for stamp in observed):
                delay_ms = (acknowledged_at - min(observed)) * 1000
                if delay_ms <= 2**53:
                    oldest_delay_ms = round(delay_ms)
            spool_counter(db, 'acknowledged_batches', len(observed))
            db.executemany('INSERT INTO counters VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value',
                           [('last_acknowledged_at', int(acknowledged_at)),
                            ('last_acknowledged_oldest_delay_ms', oldest_delay_ms)])
    return {'acknowledged':len(ids)}

def hash_artifact(path,cache,expected=None,deadline=None,metadata=None):
    # Read through one descriptor: pathname replacement cannot change the inode
    # between validation and hashing. O_NONBLOCK prevents FIFO substitution hangs.
    deadline=min(deadline if deadline is not None else float('inf'),time.monotonic()+2)
    # The budget applies only when a cache miss needs the file read (checked per chunk).
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise ValueError('Not a regular file')
        if info.st_size>128*1024*1024:
            raise ValueError('File exceeds the 128 MiB hash limit')
        if expected and (info.st_dev,info.st_ino)!=expected:
            raise ValueError('On-disk inode differs from the running mapping')
        identity=(info.st_dev,info.st_ino,info.st_mtime_ns,info.st_ctime_ns,info.st_size)
        if identity not in cache:
            # Expired budget: reject a miss before any read (also covers empty files).
            if time.monotonic()>deadline:raise ValueError('Hash time budget exceeded')
            checksum,_=bounded_fd_sha256(stream.fileno(),128*1024*1024,ValueError,'File grew beyond the hash limit',
                                         deadline=deadline,budget=(ValueError,'Hash time budget exceeded'))
            after=os.fstat(stream.fileno())
            if (after.st_mtime_ns,after.st_ctime_ns,after.st_size)!=(info.st_mtime_ns,info.st_ctime_ns,info.st_size):
                raise ValueError('File changed during hashing')
            cache[identity]=checksum
        if metadata is not None:
            metadata.update(uid=info.st_uid,gid=info.st_gid,mode=stat.S_IMODE(info.st_mode),size=info.st_size)
        return cache[identity]


def interpreter_family(executable):
    for name,pattern in (('python',r'python(?:[0-9]+(?:\.[0-9]+)*)?'),('bash',r'bash'),
                         ('sh',r'(?:sh|dash)'),('node',r'node(?:js)?'),
                         ('ruby',r'ruby(?:[0-9]+(?:\.[0-9]+)*)?'),('perl',r'perl(?:[0-9]+(?:\.[0-9]+)*)?')):
        if re.fullmatch(pattern,executable):return name
    return None


def script_operand(executable,args):
    """Conservative interpreter parsing. Never export raw options or arguments."""
    family=interpreter_family(executable)
    if family is None:return None
    flags={'python':set('bBdEhiIOPqRsSuvVx'), 'bash':set('abefhkmnptuvxBCEHPT'),
           'sh':set('abefhkmnptuvx'), 'node':set(), 'ruby':set('dw'), 'perl':set('wW')}
    index=1
    while index<len(args):
        arg=os.fsdecode(args[index]);index+=1
        if arg=='--':
            if index<len(args) and args[index] not in (b'',b'-'):return os.fsdecode(args[index])
            break
        if arg=='-' or not arg:break
        if not arg.startswith(('-', '+')):return arg
        if family=='python' and (arg.startswith('-W') or arg.startswith('-X')):
            if len(arg)==2:
                if index>=len(args):break
                index+=1
            continue
        if family in ('bash','sh') and arg in ('--noprofile','--norc'):continue
        if family=='node' and arg in ('--no-warnings','--trace-warnings','--use-strict'):continue
        if arg.startswith('-') and len(arg)>1 and set(arg[1:])<=flags[family]:continue
        # Inline code, modules, preloads and unknown options cannot be attested
        # as one script. Do not mistake an option's value for the entry point.
        raise ValueError('Interpreter entry point or options cannot be verified')
    raise ValueError('Interpreter has no verifiable script entry point')


def provenance(proc,cache,deadline=None,maps=None,include_metadata=False):
    """Mapped file identities and script files; never claim memory attestation."""
    result=[];candidates={}
    try:
        for line in (read(proc/'maps') if maps is None else maps).splitlines():
            fields=line.split(maxsplit=5)
            if len(fields)!=6 or 'x' not in fields[1] or not fields[5].startswith('/'):
                continue
            name=fields[5]
            major,minor=(int(x,16) for x in fields[3].split(':'))
            expected=(os.makedev(major,minor),int(fields[4]))
            candidates[('library',name,expected)]=(proc/'map_files'/fields[0],expected)
        executable=os.path.basename(os.readlink(proc/'exe'))
        try:
            raw=b''
            if interpreter_family(executable):
                with (proc/'cmdline').open('rb') as stream:raw=stream.read(65537)
            if len(raw)>65536:raise ValueError('Interpreter command line exceeds capture limit')
            operand=script_operand(executable,raw.rstrip(b'\0').split(b'\0'))
            if operand:
                absolute=os.path.normpath(operand if operand.startswith('/') else os.readlink(proc/'cwd')+'/'+operand)
                candidates[('script',absolute,None)]=(proc/'root'/absolute.lstrip('/'),None)
        except (OSError,ValueError) as error:
            result.append({'kind':'script','identity_verified':False,'error':type(error).__name__ if isinstance(error,OSError) else str(error)})
        for (kind,name,_),(path,expected) in sorted(candidates.items())[:128]:
            entry={'kind':kind,'path':name,'identity_verified':False}
            try:
                metadata={} if include_metadata else None
                try:sha=hash_artifact(path,cache,expected,deadline=deadline,metadata=metadata)
                except (OSError,ValueError):
                    if kind!='library' or name.endswith(' (deleted)'):raise
                    # map_files may require an extra kernel capability. A pathname
                    # fallback is safe only when it still refers to the mapped inode.
                    sha=hash_artifact(proc/'root'/name.lstrip('/'),cache,expected,deadline=deadline,metadata=metadata)
                entry.update(sha256=sha,identity_verified=True,source='mapped-file' if kind=='library' else 'script-file')
                if include_metadata:entry['metadata']=metadata
            except (OSError,ValueError) as e:
                entry['error']=type(e).__name__ if isinstance(e,OSError) else str(e)[:300]
            result.append(entry)
        if len(candidates)>128:result.append({'identity_verified':False,'error':'Provenance file limit exceeded','omitted':len(candidates)-128})
    except (OSError,ValueError) as e:result.append({'identity_verified':False,'error':type(e).__name__ if isinstance(e,OSError) else str(e)[:300]})
    return result

def decode_bpf_events(pending,chunk):
    """Frame pipe reads without losing buffered events or splitting UTF-8 characters."""
    lines=(pending+chunk).split(b'\n')
    if any(len(line)>65536 for line in lines):raise ValueError('Oversized bpftrace event')
    events=[];bad=0
    for line in lines[:-1]:
        if not line:continue
        try:
            # surrogateescape matches os.readlink(), so non-UTF-8 paths still compare equal.
            event=json.loads(line.decode('utf-8','surrogateescape'))
        except ValueError:bad+=1;continue
        if isinstance(event,dict):events.append(event)
        else:bad+=1
    if bad:events.append({'type':'malformed','count':bad})
    return events,lines[-1]

EBPF_HASH_CACHE_LIMIT=4096

def ebpf_process(data,proc_root=Path('/proc'),cache=None):
    """Convert one bpftrace exec record to the canonical collector protocol."""
    pid_text,uid_text,filename=data.rstrip('\n').split('\t',2)
    if (not re.fullmatch(r'(?:0|[1-9][0-9]{0,9})',pid_text) or not 0<int(pid_text)<=2**31-1
        or not re.fullmatch(r'(?:0|[1-9][0-9]{0,9})',uid_text) or not 0<=int(uid_text)<=2**32-1):
        raise ValueError('Invalid bpftrace process identity')
    pid=int(pid_text);uid=int(uid_text);proc=proc_root/str(pid);sha=None
    try:
        if os.readlink(proc/'exe')==filename:
            # The cache key includes inode, mtime, ctime and size; identity is re-checked on every hit.
            if cache is None:cache={}
            elif len(cache)>=EBPF_HASH_CACHE_LIMIT:cache.clear()
            sha=hash_artifact(proc/'exe',cache)
    except (OSError,ValueError):pass
    event_process={'pid':pid,'uid':uid,'executable':filename,'sha256':sha or 'unavailable',
                   'connections':[],'capture':'ebpf','identity_verified':sha is not None}
    try:event_process['process_identity']=triage_observation_identity(observe_process_identity(proc,pid))
    except (OSError,ValueError):pass
    return event_process

EBPF_DIAGNOSTIC_LOCK=threading.RLock()

def record_ebpf_diagnostic(instance,line):
    """Record one bpftrace stderr warning as current for the collector run that emitted it."""
    with EBPF_DIAGNOSTIC_LOCK:
        atomic(ROOT/'ebpf-diagnostic.json',{'state':'warning','error':line[-2000:].decode(errors='replace'),
                                            'at':time.time(),'instance':instance})

def retire_ebpf_diagnostic(reason,instance=None):
    """Keep a superseded diagnostic as history instead of reporting it as a current failure."""
    path=ROOT/'ebpf-diagnostic.json'
    with EBPF_DIAGNOSTIC_LOCK:
        try:current=json.loads(path.read_text())
        except (OSError,ValueError):return
        if not isinstance(current,dict) or current.get('state')=='historical':return
        atomic(path,{**current,'state':'historical','retired_at':time.time(),'retired_reason':reason,
                     **({'retired_by':instance} if instance else {})})

class EbpfStatus:
    """Write collector status with the time of its last state transition."""
    def __init__(self):self.current=None;self.since=0
    def __call__(self,state,instance=None,**extra):
        if self.current!=(state,instance):self.current=(state,instance);self.since=time.time()
        atomic(ROOT/'ebpf-status.json',{'state':state,**({'instance':instance} if instance else {}),'since':self.since,**extra})

class CollectorStop:
    requested=False

    def request(self,signum,frame):
        # Signal handlers may interrupt locks, SQLite or a file write.
        self.requested=True

    def pause(self,seconds):
        deadline=time.monotonic()+seconds
        while not self.requested:
            remaining=deadline-time.monotonic()
            if remaining<=0:return
            time.sleep(min(.25,remaining))


def ebpf_loop(stop=None):
    """Optional kernel exec events. BPF attachment failures are visible, not silently ignored."""
    import shutil
    program='tracepoint:sched:sched_process_exec { printf("%d\\t%d\\t%s\\n", pid, uid, str(args->filename)); }'
    # A restarted collector supersedes the previous process's warnings; a
    # persisting fault is re-reported by the new run.
    retire_ebpf_diagnostic('collector-restart')
    status=EbpfStatus()
    pause=stop.pause if stop else time.sleep
    while not (stop and stop.requested):
        config_path=ROOT/'observability.json'
        config=json.loads(config_path.read_text()) if config_path.exists() else {}
        if not config.get('ebpf'):
            retire_ebpf_diagnostic('disabled');status('disabled');pause(5);continue
        if not shutil.which('bpftrace'):
            status('unavailable',error='Install bpftrace and kernel BPF support');pause(30);continue
        instance=uuid.uuid4().hex
        selector=process=None
        try:
            process=subprocess.Popen(['bpftrace','-q','-f','json','-B','line','-e',program],stdout=subprocess.PIPE,stderr=subprocess.PIPE,bufsize=0)
            def diagnostics(stream=process.stderr,run=instance):
                for line in stream:record_ebpf_diagnostic(run,line)
            # Name the run before its first warning can be attributed to it.
            status('starting',instance)
            threading.Thread(target=diagnostics,daemon=True).start()
            import selectors
            selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
            pending=b'';ended=False;hash_cache={};last_status=0.0
            deadline=None
            while not ended:
                if stop and stop.requested:
                    if deadline is None:
                        deadline=time.monotonic()+5
                        if process.poll() is None:process.terminate()
                    if time.monotonic()>=deadline:
                        record_ebpf_diagnostic(instance,b'Shutdown drain timed out. Unread events may be lost.')
                        if process.poll() is None:process.kill()
                        pending=b''  # Keep the timeout diagnostic even for a partial frame.
                        break
                else:
                    current=json.loads(config_path.read_text()) if config_path.exists() else {}
                    if not current.get('ebpf'):process.terminate();break
                for key,_ in selector.select(1):
                    chunk=os.read(key.fd,65536)
                    if not chunk:ended=True;break
                    events,pending=decode_bpf_events(pending,chunk)
                    for event in events:
                        if event.get('type')=='malformed':
                            record_ebpf_diagnostic(instance,('Skipped %d malformed bpftrace line(s)'%event['count']).encode());continue
                        if event.get('type')!='printf':continue
                        try:
                            event_process=ebpf_process(event['data'],cache=hash_cache)
                            spool([event_process],time.time())
                        except Exception as error:
                            # One bad record must not discard its siblings or restart the collector.
                            record_ebpf_diagnostic(instance,('Skipped bpftrace event: '+type(error).__name__).encode());continue
                        with EBPF_DIAGNOSTIC_LOCK:
                            # The first delivered event proves this run recovered; earlier
                            # warnings become history, later ones remain current.
                            if status.current!=('active',instance):retire_ebpf_diagnostic('recovered',instance)
                            # Rewrite the fsynced status file about once a second, not per event.
                            if status.current!=('active',instance) or time.monotonic()-last_status>=1:
                                status('active',instance,last_event=time.time());last_status=time.monotonic()
            if pending:
                record_ebpf_diagnostic(instance,b'Incomplete trailing bpftrace record discarded.')
            try:process.wait(timeout=5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
            if process.returncode and deadline is None:status('unavailable',instance,error='bpftrace exited '+str(process.returncode))
        except Exception as e:
            if process is not None and process.poll() is None:process.kill();process.wait()
            status('error',instance,error=str(e)[:2000])
        finally:
            if selector is not None:selector.close()
            if process is not None:process.stdout.close()
        pause(5)

def main():
    # Load the bridge once, before any thread starts. atomic() writes through it,
    # including the collector-error.json and eBPF status reports, and the cached
    # module keeps those error paths free of a later import failure (#2017 review).
    try:_bridge()
    except Exception as error:
        raise SystemExit('Mr Patchy collector cannot load the bridge module: %s: %s'%(type(error).__name__,error))
    ROOT.mkdir(exist_ok=True)
    import signal
    stop=CollectorStop()
    collector=threading.Thread(target=ebpf_loop,args=(stop,),daemon=True)
    previous={}
    try:
        for sig in (signal.SIGTERM,signal.SIGINT):
            previous[sig]=signal.signal(sig,stop.request)
        collector.start()
        collect_until_stopped(stop)
    finally:
        stop.requested=True
        try:
            if collector.is_alive():
                collector.join(timeout=12)
                if collector.is_alive():
                    atomic(ROOT/'collector-error.json',{'error':'Shutdown timed out. Uncommitted events may be lost.','at':time.time()})
                    raise SystemExit(1)
        finally:
            for sig,handler in previous.items():signal.signal(sig,handler)


def collect_until_stopped(stop):
    cache = {}; hashes = {}; metadata = {}; next_hash = 0; next_inventory = 0
    while not stop.requested:
        started = time.monotonic()
        try:
            if started >= next_hash:
                cache = {}; hashes = {}; metadata = {}
                bridge=_bridge()  # the one managed-file list (#190)
                for p in (*bridge.AGENT_FILES,*([bridge.AGENT_DROPIN] if Path(bridge.AGENT_DROPIN).exists() else [])):
                    try:
                        # One descriptor yields hash and ownership, so a swap cannot split them.
                        found={};hashes[p] = hash_artifact(p,{},metadata=found)
                        metadata[p]={key:found[key] for key in ('uid','gid','mode')}
                    except (OSError,ValueError) as e: hashes[p] = 'ERROR: '+str(e)
                hashed_at = time.time(); next_hash = started+300
            if stop.requested:break
            procs, errors = collect(cache)
            spool(procs,time.time())
            if stop.requested:break
            atomic(ROOT/'telemetry.json', telemetry_snapshot(hashed_at,hashes,metadata,procs,errors))
            if not stop.requested and started >= next_inventory:
                atomic(ROOT/'inventory.json', inventory()); next_inventory = started+300
            (ROOT/'collector-error.json').unlink(missing_ok=True)
        except Exception as e:
            try:
                atomic(ROOT/'collector-error.json', {'error':str(e),'at':time.time()})
            except OSError:
                # A full or read-only spool can also prevent the diagnostic
                # write. Keep the normal retry cadence and avoid logging data.
                try:
                    os.write(2,b'Mr Patchy: collection failed and the error report could not be saved. '
                               b'Uncommitted observations may be lost. Retrying.\n')
                except OSError:
                    pass
        stop.pause(max(0.1, 30-(time.monotonic()-started)))

SCAN_EXCLUDED = ('/proc','/sys','/dev','/run','/var/lib/mrpatchy-quarantine','/var/lib/mrpatchy-evidence','/var/lib/mrpatchy-process-response','/var/lib/mrpatchy-repair-staging')
SCAN_MAX_ENTRIES = 10000
SCAN_MAX_DEPTH = 32
CLAMAV_BATCH_FILES = 32
CLAMAV_BATCH_BYTES = 128*1024*1024
SIGNATURE_MAX_AGE = 7*86400


def signature_status(version, now):
    """Assess the advertised daily database build time, not vendor authenticity."""
    from datetime import datetime, timezone
    result={'state':'unknown','max_age_seconds':SIGNATURE_MAX_AGE,'checked_at':now}
    match=re.fullmatch(r'ClamAV ([^/\n]+)/([0-9]+)/[A-Za-z]{3} ([A-Za-z]{3}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ([0-9]{4})',version.strip())
    if not match:return result
    engine,revision,month,day,hour,minute,second,year=match.groups()
    try:
        month_number=['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'].index(month)+1
        built=datetime(int(year),month_number,int(day),int(hour),int(minute),int(second),tzinfo=timezone.utc).timestamp()
    except (ValueError,OverflowError):return result
    age=now-built
    result.update(database_version=revision,built_at=built,age_seconds=age,
                  state='future' if age < -300 else 'stale' if age>SIGNATURE_MAX_AGE else 'recent')
    return result


def scan_excluded(path):
    return any(str(path)==item or str(path).startswith(item+'/') for item in SCAN_EXCLUDED)


@contextmanager
def scan_root(path):
    """Open every ancestor with O_NOFOLLOW; never resolve a parent symlink."""
    with _bridge().nofollow_directory(path.parts[1:]) as fd:
        yield fd


def scan_entries(fd,path,report,deadline,gap,depth=0,anchors=(),skip=(),record_directory=None):
    # Keep directory handles while descending, with an explicit depth/entry budget.
    # ``anchors`` are saved custom paths that a built-in root now covers (#1645): the walk
    # always descends towards them and restarts the depth budget at each one, so each keeps
    # the depth it had when it was traversed as its own root. Past the limit, only the saved
    # paths and their ancestors are followed; anything else there is disclosed as a gap.
    # ``skip`` names paths another traversal already covers (#1564): they are neither yielded
    # nor descended into, so a covered directory does not spend the shared entry budget twice.
    limited=depth>SCAN_MAX_DEPTH
    if limited and not any(anchor.startswith(str(path)+'/') for anchor in anchors):
        gap(path,'Directory depth limit reached');return
    skipped=False
    # A saved parent directory can replace a built-in listing. Preserve the order
    # from that same walk without reopening the directory or extending its scope.
    ordered = ('dbus_service_order' in report and str(path) in DBUS_SERVICE_DIRS and not limited)
    names = []
    try:
        if record_directory is not None:
            record_directory(path, fd)
        with os.scandir(fd) as entries:
            for entry in entries:
                report['entries_examined']+=1
                if report['entries_examined']>SCAN_MAX_ENTRIES or time.monotonic()>deadline:
                    raise TimeoutError('Traversal budget exhausted')
                child=path/entry.name
                candidate=ordered and dbus_service_file(str(child))
                if candidate and len(names)<=DBUS_SERVICE_LIMIT:names.append(entry.name)
                elif candidate:candidate=False
                if str(child) in skip:continue
                if scan_excluded(child):
                    gap(child,'Directory excluded from scan');continue
                try:
                    info=entry.stat(follow_symlinks=False)
                    if candidate and not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                        names.pop()
                    if limited and str(child) not in anchors and not any(anchor.startswith(str(child)+'/') for anchor in anchors):
                        skipped=True;continue
                    if stat.S_ISDIR(info.st_mode):
                        child_fd=os.open(entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                        try:
                            opened=os.fstat(child_fd)
                            if (opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino):
                                gap(child,'Directory changed during traversal');continue
                            yield from scan_entries(child_fd,child,report,deadline,gap,0 if str(child) in anchors else depth+1,
                                                    anchors,skip,record_directory)
                        finally:os.close(child_fd)
                    else:yield fd,path,entry.name
                except TimeoutError:raise
                except OSError:gap(child,'Entry inaccessible or changed during traversal')
        if ordered and len(names)<=DBUS_SERVICE_LIMIT:
            captured={row['path'] for row in report['entries'] if row['kind']=='symlink' or 'dbus_service' in row}
            if all(str(path/name) in captured for name in names):
                report['dbus_service_order'][str(path)]=names
    except TimeoutError:raise
    except OSError:gap(path,'Directory inaccessible')
    if skipped:gap(path,'Directory depth limit reached')


def validate_yara_rules(rules):
    if not isinstance(rules,dict) or not isinstance(rules.get('source'),str):raise ValueError('Invalid YARA source packet')
    source=rules['source']
    if not 1<=len(source.encode())<=128*1024 or '\x00' in source or re.search(r'\b(?:include|import)\b',source,re.I):raise ValueError('YARA source must be bounded text without include/import words')
    if hashlib.sha256(source.encode()).hexdigest()!=rules.get('sha256'):raise ValueError('YARA source digest mismatch')
    issued=rules.get('issued');expires=rules.get('expires');now=time.time()
    if type(issued) not in (int,float) or type(expires) not in (int,float) or not (0<=issued<=now+300 and now<expires<=issued+30*86400):raise ValueError('YARA rule validity expired, future dated or exceeds 30 days')


def security_scan(paths,yara_rules=None):
    if yara_rules is not None:validate_yara_rules(yara_rules)
    """Bounded read-only scanning, anchored to open directories and file handles."""
    import shutil
    from contextlib import ExitStack
    if not isinstance(paths,list) or not 1<=len(paths)<=16:
        raise ValueError('Select 1–16 absolute directories')
    roots=[]
    for value in paths:
        if not isinstance(value,str) or not value.startswith('/') or value.startswith('//') or '..' in Path(value).parts or len(value)>4096:
            raise ValueError('Invalid scan directory')
        path=Path(value)
        if scan_excluded(path):raise ValueError('Scan root is in an excluded filesystem or quarantine directory')
        roots.append(path)
    report={'version':2,'started':time.time(),'roots':paths,'engine':'YARA' if yara_rules is not None else 'ClamAV','available':False,
            'scanned':0,'examined':0,'entries_examined':0,'skipped':0,'findings':[],'gaps':[], 'state':'incomplete',
            'signatures':{'state':'unknown','max_age_seconds':SIGNATURE_MAX_AGE}}
    if yara_rules is not None:report['signatures']={'state':'recent','database_version':yara_rules['sha256'],'built_at':yara_rules['issued'],'expires':yara_rules['expires'],'basis':'signed_rule_validity_not_vendor_freshness'}
    def gap(path,reason):
        report['skipped']+=1
        if len(report['gaps'])<100:report['gaps'].append(str(path)+': '+reason)
    version_text=None
    def finish():
        if version_text is not None:
            try:
                final_version=subprocess.run([engine,'--version'],capture_output=True,text=True,timeout=15,env={**os.environ,'LC_ALL':'C','TZ':'UTC'})
                if final_version.returncode:raise ValueError('Engine version check failed')
                if final_version.stdout[:500]!=version_text:
                    report['signatures']['state']='changed'
                    report['engine_version_after']=final_version.stdout[:500]
                    report['gaps'].append('Scanner/database version changed during scan; per-file signature provenance is uncertain')
            except (OSError,ValueError,subprocess.TimeoutExpired):
                report['signatures']['state']='unknown'
                report['gaps'].append('Final scanner health check failed')
        if yara_rules is not None:
            try:validate_yara_rules(yara_rules)
            except ValueError:
                report['signatures']['state']='stale'
                report['gaps'].append('YARA rule validity expired during scanning')
        report['finished']=time.time()
        if not report['gaps']:
            report['state']='completed_with_findings' if report['findings'] else 'no_detections'
        return report
    with ExitStack() as stack:
        handles=[]
        try:
            for root in roots:
                fd=stack.enter_context(scan_root(root));handles.append((root,fd))
        except OSError as error:raise ValueError('Scan roots and ancestors must be accessible real directories, without symlinks') from error
        rules_file=None
        if yara_rules is not None:
            rules_file=stack.enter_context(tempfile.TemporaryFile())
            rules_file.write(yara_rules['source'].encode());rules_file.flush()
        engine=shutil.which('yara' if yara_rules is not None else 'clamscan');report['available']=bool(engine)
        if not engine:
            report['gaps'].append(report['engine']+' is not installed; no malware scanning performed');return finish()
        try:
            version=subprocess.run([engine,'--version'],capture_output=True,text=True,timeout=15,env={**os.environ,'LC_ALL':'C','TZ':'UTC'})
            if version.returncode:raise ValueError('Engine version check failed')
            version_text=version.stdout[:500]
            if yara_rules is not None:
                bounded=_bridge().bounded
                empty=stack.enter_context(tempfile.TemporaryFile())
                os.lseek(rules_file.fileno(),0,0)
                _,errors,_=bounded([engine,'-a','10',f'/proc/self/fd/{rules_file.fileno()}',f'/proc/self/fd/{empty.fileno()}'],pass_fds=(rules_file.fileno(),empty.fileno()),timeout=15,limit=64000,return_status=True,memory_limit=512*1024*1024)
                if errors:raise ValueError('YARA rule compilation produced diagnostics')
            report['engine_version']=version_text
            report['signatures']=({'state':'recent','database_version':yara_rules['sha256'],'built_at':yara_rules['issued'],'expires':yara_rules['expires'],'basis':'signed_rule_validity_not_vendor_freshness'} if yara_rules is not None else signature_status(version.stdout[:500],time.time()))
            if report['signatures']['state']!='recent':
                report['gaps'].append('Signature freshness is '+report['signatures']['state']+'; update databases or verify scanner configuration and system clock')
        except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):
            report['gaps'].append('Scanner health check failed');return finish()
        deadline=time.monotonic()+240
        def entries():
            for root,fd in handles:
                yield from scan_entries(fd,root,report,deadline,gap)
        iterator=entries()
        clam_options=[engine,'--stdout','--no-summary','--alert-exceeds-max=yes','--alert-encrypted=yes',
                      '--follow-file-symlinks=2','--max-filesize=32M','--max-scansize=64M','--max-recursion=16']

        def accept_result(record,result,identifiers=None):
            """Verify the same opened object is still named, then retain its result."""
            path=record['path'];fd=record['fd'];before=record['before']
            try:
                after=os.fstat(fd)
                with scan_root(record['directory']) as current_dir:
                    current_info=os.fstat(current_dir);original_info=os.fstat(record['directory_fd'])
                    if (current_info.st_dev,current_info.st_ino)!=(original_info.st_dev,original_info.st_ino):
                        gap(path,'Parent directory changed during scanning');return False
                named=os.stat(record['name'],dir_fd=record['directory_fd'],follow_symlinks=False)
                if (named.st_dev,named.st_ino)!=(before.st_dev,before.st_ino):
                    gap(path,'File path replaced during scanning');return False
                if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                    gap(path,'File changed during scanning');return False
                if result.returncode not in (0,1):gap(path,'Scanner failed');return False
                if 'Heuristics.Limits.Exceeded' in result.stdout or 'Heuristics.Encrypted' in result.stdout:
                    gap(path,'Scanner inspection limit or encrypted content prevented complete inspection')
                report['scanned']+=1
                if result.returncode==1:
                    finding={'path':str(path),'sha256':record['digest'],'device':before.st_dev,
                             'inode':before.st_ino,'size':before.st_size,'uid':before.st_uid,
                             'mode':stat.S_IMODE(before.st_mode),'evidence':result.stdout[-2000:]}
                    if identifiers is not None:finding['rule_ids']=identifiers
                    report['findings'].append(finding)
                    if len(report['findings'])>=100:
                        gap(path,'Finding limit reached; scan stopped');return True
                return False
            except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired) as error:
                gap(path,type(error).__name__);return False
            finally:
                os.close(fd);os.close(record['directory_fd'])

        def parse_clam_batch(records,result):
            if result.returncode not in (0,1):return None
            lines=[line for line in result.stdout.splitlines() if line]
            if len(lines)!=len(records):return None
            parsed={}
            for record in records:
                target=f"/proc/self/fd/{record['fd']}"
                matches=[line for line in lines if line.startswith(target+': ')]
                if len(matches)!=1:return None
                evidence=matches[0]
                if evidence.endswith(': OK'):code=0
                elif evidence.endswith(' FOUND'):code=1
                else:return None
                parsed[record['fd']]=SimpleNamespace(returncode=code,stdout=evidence)
            if result.returncode!=int(any(item.returncode for item in parsed.values())):return None
            return parsed

        def flush_clam_batch(records):
            """Scan open descriptors together; ambiguous batch output safely retries per file."""
            if not records:return False
            parsed=None
            try:
                remaining=deadline-time.monotonic()
                if remaining<=0:raise TimeoutError()
                fds=tuple(record['fd'] for record in records)
                result=subprocess.run(clam_options+[f'/proc/self/fd/{fd}' for fd in fds],pass_fds=fds,
                                      capture_output=True,text=True,timeout=min(120,max(1,remaining)))
                parsed=parse_clam_batch(records,result)
            except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):
                parsed=None
            stop=False
            for record in records:
                if stop:
                    os.close(record['fd']);os.close(record['directory_fd']);continue
                result=parsed.get(record['fd']) if parsed is not None else None
                if result is None:
                    try:
                        remaining=deadline-time.monotonic()
                        if remaining<=0:raise TimeoutError()
                        os.lseek(record['fd'],0,0)
                        result=subprocess.run(clam_options+[f"/proc/self/fd/{record['fd']}"],
                                              pass_fds=(record['fd'],),capture_output=True,text=True,
                                              timeout=min(30,max(1,remaining)))
                    except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired) as error:
                        gap(record['path'],type(error).__name__)
                        os.close(record['fd']);os.close(record['directory_fd']);continue
                stop=accept_result(record,result) or stop
            records.clear()
            return stop

        try:
            pending=[];pending_bytes=0;stop_scan=False
            for directory_fd,directory,name in iterator:
                path=directory/name;report['examined']+=1
                if report['examined']>2000 or time.monotonic()>deadline:
                    stop_scan=flush_clam_batch(pending) or stop_scan
                    gap(path,'Scan budget exhausted; remaining files not examined');return finish()
                fd=None
                record=None
                try:
                    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory_fd)
                    before=os.fstat(fd)
                    if not stat.S_ISREG(before.st_mode) or before.st_size>32*1024*1024:
                        gap(path,'Not a regular file within the 32 MiB limit');continue
                    digest,_=bounded_fd_sha256(fd,32*1024*1024,ValueError,'File grew beyond scan limit',
                                               deadline=deadline,budget=(TimeoutError,'Scan budget exhausted'))
                    os.lseek(fd,0,0)
                    record={'path':path,'directory':directory,'name':name,'fd':fd,
                            'directory_fd':os.dup(directory_fd),'before':before,'digest':digest}
                    fd=None
                    if yara_rules is not None:
                        bounded=_bridge().bounded
                        os.lseek(rules_file.fileno(),0,0)
                        output,errors,status=bounded([engine,'-a','10',f'/proc/self/fd/{rules_file.fileno()}',f"/proc/self/fd/{record['fd']}"],pass_fds=(rules_file.fileno(),record['fd']),timeout=min(15,max(1,deadline-time.monotonic())),limit=64000,return_status=True,memory_limit=512*1024*1024,env={'PATH':'/usr/bin:/bin','LC_ALL':'C','TZ':'UTC'})
                        if errors:raise ValueError('YARA diagnostics prevented complete inspection')
                        identifiers=[]
                        for line in output.splitlines():
                            match=re.fullmatch(r'([A-Za-z_][A-Za-z0-9_]{0,127}) '+re.escape(f"/proc/self/fd/{record['fd']}"),line)
                            if not match or len(identifiers)>=100:raise ValueError('Unexpected or excessive YARA matches')
                            identifiers.append(match[1])
                        result=SimpleNamespace(returncode=1 if identifiers else 0,stdout='YARA rules: '+', '.join(identifiers))
                        stop_scan=accept_result(record,result,identifiers)
                        record=None
                    else:
                        if pending and (len(pending)>=CLAMAV_BATCH_FILES or pending_bytes+before.st_size>CLAMAV_BATCH_BYTES):
                            stop_scan=flush_clam_batch(pending) or stop_scan;pending_bytes=0
                        pending.append(record);pending_bytes+=before.st_size
                        record=None
                        if len(pending)>=CLAMAV_BATCH_FILES:
                            stop_scan=flush_clam_batch(pending) or stop_scan;pending_bytes=0
                    if stop_scan:return finish()

                except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired) as error:gap(path,type(error).__name__)
                finally:
                    if fd is not None:os.close(fd)
                    if record is not None:
                        os.close(record['fd']);os.close(record['directory_fd'])
            flush_clam_batch(pending)
        except TimeoutError:
            flush_clam_batch(pending)
            gap('Traversal','Scan budget exhausted; remaining entries not examined')
        finally:
            iterator.close()
            for record in pending:
                os.close(record['fd']);os.close(record['directory_fd'])
            pending.clear()
    return finish()


# D-Bus system service directories (#1874 increment 2): dbus-daemon --system reads every *.service file in
# these directories, in this order, and on demand either asks systemd to start the file's SystemdService= unit
# or has the setuid-root dbus-daemon-launch-helper run Exec= as User=. Each directory is listed once (names and
# lstat kinds, read-only) and only its top-level *.service names are captured, as metadata and SHA-256; nothing
# else under /usr or /lib is read. The /lib directory is the pre-usrmerge path: when /lib is the merged-usr
# symlink to usr/lib it is never followed. If /usr/lib/dbus-1/system-services is also absent, dbus finds
# nothing there and the root is reported missing; otherwise it stays an explicit coverage gap.
DBUS_SERVICE_DIRS = ('/usr/local/share/dbus-1/system-services','/usr/share/dbus-1/system-services',
                     '/lib/dbus-1/system-services')
DBUS_LIB_DIR = '/lib/dbus-1/system-services'
DBUS_LIB_ALIAS = ('/lib','/usr/lib')
DBUS_SERVICE_LIMIT = 128


def dbus_service_file(path):
    for root in DBUS_SERVICE_DIRS:
        name=path[len(root)+1:]
        if path.startswith(root+'/') and name.endswith('.service') and len(name)>len('.service') and '/' not in name:return True
    return False


# D-Bus service file reduction (#1874 increment 3): each captured top-level *.service regular file is reduced, from
# the exact hashed bytes, to what app/dbus_system_activation reads: whether bus_desktop_file_load accepts it (and
# the refusal code), plus the first [D-BUS Service] section's first value of each key below. Nothing is executed.
# Exec is best-effort redacted (flagged); a value longer than DBUS_VALUE_LIMIT is cut and flagged truncated, and
# the controller then treats the file as unobserved. Ports dbus 1.14.10 bus/desktop-file.c like the contract.
DBUS_KEYS = ('Name','Exec','User','SystemdService','AssumedAppArmorLabel')
DBUS_VALUE_LIMIT = 4096
DBUS_FILE_LIMIT = 128*1024
_DBUS_LINE_END = re.compile(r'\r\n|\r|\n')
_DBUS_NOT_BLANK = re.compile(r'[^ \t\r\f]')
_DBUS_KEY = re.compile(r'[A-Za-z0-9-]+')
_DBUS_ESCAPES = {'s':' ','t':'\t','n':'\n','r':'\r','\\':'\\'}


def _dbus_load(data):
    """Return the ordered (section, [(key, value)]) list, or the refusal code as a string."""
    if len(data)>DBUS_FILE_LIMIT:return 'too_large'
    if b'\x00' in data:return 'invalid_utf8'
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return 'invalid_utf8'
    sections=[];stop=-1;pos=0;n=len(text);bounds=[]
    for m in _DBUS_LINE_END.finditer(text):bounds.append((pos,m.start()));pos=m.end()
    if pos<n:bounds.append((pos,n))
    for start,end in bounds:
        if text.startswith('[',start):
            if end-start<=2 or text[end-1]!=']':return 'invalid_section_header'
            name=text[start+1:end-1]
            if any(ord(c)<=0x1f or ord(c)>=0x7f or c in '[]' for c in name):return 'invalid_section_name'
            sections.append((name,[]));continue
        # is_blank_line scans to the next LF, not CR (cached so CR-only files stay linear).
        if stop<start:
            found=_DBUS_NOT_BLANK.search(text,start);stop=found.start() if found else n
        if stop>=n or text[stop]=='\n' or text.startswith('#',start):continue
        if not sections:return 'key_before_section'
        m=_DBUS_KEY.match(text,start,end)
        if not m:return 'empty_key'
        p=m.end()
        if p<end and text[p]=='[':continue
        while p<end and text[p]==' ':p+=1
        if p<end and text[p]!='=':return 'invalid_key'
        if p==end:return 'no_equals'
        p+=1
        while p<end and text[p]==' ':p+=1
        out=[];i=p
        while i<end:
            c=text[i]
            if c=='\\':
                i+=1
                if i>=end:return 'escape_at_end'
                if text[i] not in _DBUS_ESCAPES:return 'invalid_escape'
                out.append(_DBUS_ESCAPES[text[i]])
            else:out.append(c)
            i+=1
        sections[-1][1].append((m.group(0),''.join(out)))
    return sections


def parse_dbus_service(data):
    """Reduce one D-Bus system *.service file to its load outcome and the contract's keys, as data."""
    result={'loaded':False,'error':None,'keys':None,'truncated':False,'redacted':False}
    sections=_dbus_load(data)
    if isinstance(sections,str):result['error']=sections;return result
    keys=dict.fromkeys(DBUS_KEYS)
    lines=next((lines for name,lines in sections if name=='D-BUS Service'),[])
    for key,value in lines:
        if key in keys and keys[key] is None:
            if key=='Exec':
                value,redacted=redact_cron_command(value)
                result['redacted']=redacted
            if len(value)>DBUS_VALUE_LIMIT:result['truncated']=True;value=value[:DBUS_VALUE_LIMIT]
            keys[key]=value
    result.update(loaded=True,keys=keys)
    return result


# Mercurial prefix configuration (#1932 increment 3): Mercurial 6.7 scmposix.systemrcpath reads
# <prefix>/etc/mercurial (hgrc and hgrc.d/*.rc) before /etc/mercurial, where <prefix> is the parent of
# the directory of argv[0] as invoked (never the symlink-resolved binary). The standard PATH directories
# give /usr/local (hg in /usr/local/bin or /usr/local/sbin) and /usr (hg in /usr/bin or /usr/sbin); /bin
# and /sbin give / and are skipped. Metadata and SHA-256 only. Built-in only while no saved custom path
# overlaps them, so a saved custom /usr, /usr/local or /usr/local/etc keeps its own walk.
PAM_VENDOR_ROOTS=('/usr/lib/pam.d',)
TUNED_ROOTS=('/etc/tuned','/usr/lib/tuned')
MERCURIAL_PREFIX_ROOTS = ('/usr/local/etc/mercurial','/usr/etc/mercurial')
# Explicit scope only: this inventory is not a complete enumeration of persistence.
PERSISTENCE_ROOTS = ('/etc/systemd/system','/etc/cron.d','/etc/cron.daily',
                     '/etc/cron.hourly','/etc/cron.weekly','/etc/cron.monthly',
                     '/var/spool/cron','/etc/init.d','/etc/profile.d','/etc/request-key.d','/etc/mercurial',
                     *MERCURIAL_PREFIX_ROOTS,
                     '/etc/clamav','/etc/clamd.d','/etc/dovecot','/usr/share/dovecot/protocols.d',
                     '/etc/swanctl','/etc/strongswan',
                     '/etc/strongswan.d','/etc/ipsec.d',
                     '/etc/sv','/etc/runit','/etc/service','/etc/lighttpd','/etc/postgresql',
                     '/var/lib/postgresql','/var/lib/pgsql','/var/lib/cloud/scripts',
                     '/etc/syslog-ng',
                     '/etc/collectd','/etc/collectd.d',
                     '/etc/samba',
                     '/etc/cups',
                     '/etc/fail2ban',
                     '/etc/kdump',
                     '/etc/squid',
                     '/etc/haproxy',
                     '/etc/ifplugd',
                     '/etc/dkms',
                     '/etc/exim4','/var/lib/exim4','/etc/exim',
                     '/etc/gdm3','/etc/gdm',
                     '/etc/pam.d',
                     '/etc/security/namespace.d')+DBUS_SERVICE_DIRS+TUNED_ROOTS+PAM_VENDOR_ROOTS
PERSISTENCE_FILES = ('/etc/crontab','/etc/rc.local','/etc/ld.so.preload','/etc/anacrontab',
                     '/etc/hosts.allow','/etc/hosts.deny','/etc/rsnapshot.conf','/etc/gitconfig',
                     '/etc/kdump.conf','/etc/auto.master','/etc/request-key.conf','/etc/freshclam.conf',
                     '/etc/lvm/lvm.conf','/etc/lvm/lvmlocal.conf',
                     '/etc/autofs.conf','/etc/default/autofs','/etc/sysconfig/autofs','/etc/nsswitch.conf',
                     '/etc/dhcp/dhcpd.conf','/etc/dhcp/dhcpd6.conf','/etc/default/isc-dhcp-server','/etc/ltsp/dhcpd.conf',
                     '/etc/default/syslog-ng','/etc/sysconfig/syslog-ng',
                     '/etc/collectd.conf',
                     '/etc/sysconfig/samba',
                     '/etc/sysconfig/squid',
                     '/etc/default/haproxy','/etc/sysconfig/haproxy',
                     '/etc/default/ifplugd',
                     '/etc/security/namespace.conf','/etc/security/namespace.init',
                     '/etc/strongswan.conf','/etc/ipsec.conf')
# Built-in files inside a directory an administrator could previously select as a custom path
# (#1599). Only these two LVM cascade files are built-in: the rest of /etc/lvm (archive/, backup/,
# cache/) holds metadata backups that would consume the entry budget. A saved custom ancestor such
# as /etc/lvm stays valid, and its traversal leaves these files to built-in scope so each is
# inventoried once.
# The ISC dhcpd configuration files and the Debian-family command-line defaults file (#1593) are
# built-in the same way: /etc/dhcp also holds dhclient hooks and leases, and /etc/default holds
# every package's defaults, so neither directory is built-in and a saved custom one stays valid.
# /etc/ltsp/dhcpd.conf (#1593 increment 6), which the Debian-family unit passes with -cf when it exists,
# is built-in the same way: /etc/ltsp holds the rest of the LTSP configuration.
# The syslog-ng command-line defaults files (#1570) are built-in the same way: /etc/default and
# /etc/sysconfig hold every package's defaults.
# The autofs service environment files (#1375 increment 4) are built-in the same way: the packaged unit
# passes their OPTIONS to automount, and automount reads settings such as MASTER_MAP_NAME from them.
# /etc/autofs.conf sits directly under /etc, like /etc/auto.master, so it is a promoted file, not a nested one.
# The RPM-family Samba options file (#1580) is built-in the same way: /etc/sysconfig holds every
# package's options.
# The RPM-family Squid unit environment file (#1519 increment 5) is built-in the same way: squid.service reads
# SQUID_OPTS and SQUID_CONF from it and passes them to squid as options and -f, and the ExecStartPre
# cache_swap.sh sources it as root shell code.
# The HAProxy unit environment files (#1555) are built-in the same way: the packaged units read
# CONFIG and EXTRAOPTS (Debian family) or OPTIONS (RPM family) from them and pass those to haproxy.
# The ifplugd defaults file (#1377 increment 4) is sourced by its init and udev agents as root shell code.
NESTED_PERSISTENCE_FILES = ('/etc/lvm/lvm.conf','/etc/lvm/lvmlocal.conf',
                            '/etc/default/autofs','/etc/sysconfig/autofs',
                            '/etc/dhcp/dhcpd.conf','/etc/dhcp/dhcpd6.conf','/etc/default/isc-dhcp-server','/etc/ltsp/dhcpd.conf',
                            '/etc/default/syslog-ng','/etc/sysconfig/syslog-ng',
                            '/etc/sysconfig/samba',
                            '/etc/sysconfig/squid',
                            '/etc/default/haproxy','/etc/sysconfig/haproxy',
                            '/etc/default/ifplugd',
                            '/etc/security/namespace.conf','/etc/security/namespace.init')
# pam_namespace (#1564) reads /etc/security/namespace.conf, the namespace.d/*.conf drop-ins and runs
# namespace.init. /etc/security also holds limits.conf, access.conf and every other PAM module's
# configuration, so only these three paths are built-in: the two files above and the drop-in
# directory below. A saved custom /etc/security stays valid, and its traversal leaves all three to
# built-in scope so each file is inventoried once.
NESTED_PERSISTENCE_ROOTS = ('/etc/security/namespace.d',)
# Built-in files that administrators could previously select as custom paths. A stored
# custom path equal to one of them is already covered by built-in scope, so it is
# accepted and inventoried once instead of failing saved policies after an upgrade.
PROMOTED_PERSISTENCE_FILES = ('/etc/anacrontab','/etc/hosts.allow','/etc/hosts.deny','/etc/rsnapshot.conf',
                              '/etc/gitconfig','/etc/kdump.conf','/etc/auto.master','/etc/request-key.conf',
                              '/etc/freshclam.conf','/etc/lvm/lvm.conf','/etc/lvm/lvmlocal.conf',
                              '/etc/autofs.conf','/etc/default/autofs','/etc/sysconfig/autofs','/etc/nsswitch.conf',
                              '/etc/dhcp/dhcpd.conf','/etc/dhcp/dhcpd6.conf','/etc/default/isc-dhcp-server','/etc/ltsp/dhcpd.conf',
                              '/etc/default/syslog-ng','/etc/sysconfig/syslog-ng',
                              '/etc/collectd.conf',
                              '/etc/sysconfig/samba',
                              '/etc/sysconfig/squid',
                              '/etc/default/haproxy','/etc/sysconfig/haproxy',
                              '/etc/default/ifplugd',
                              '/etc/security/namespace.conf','/etc/security/namespace.init',
                              '/etc/strongswan.conf','/etc/ipsec.conf')
# Built-in directories that administrators could previously select, or select files inside,
# as custom paths. Such a stored path is covered by the built-in directory, so it is
# accepted and inventoried once instead of failing saved policies after an upgrade.
# The system Mercurial configuration directory (#1932 increment 2): hgrc and hgrc.d/*.rc, whose
# [hooks], [extensions] and ! aliases every hg invocation runs or loads.
PROMOTED_PERSISTENCE_ROOTS = ('/etc/request-key.d','/etc/mercurial','/etc/clamav','/etc/clamd.d','/etc/dovecot','/etc/swanctl',
                              '/etc/strongswan','/etc/strongswan.d','/etc/ipsec.d','/etc/sv','/etc/runit','/etc/service','/etc/lighttpd','/etc/postgresql',
                              '/etc/syslog-ng',
                              '/etc/collectd','/etc/collectd.d',
                              '/etc/samba',
                              '/etc/cups',
                              # fail2ban paths remain valid custom scope when overlapping the promoted root.
                              '/etc/fail2ban',
                              # kdump hook directories (#1538 increment 4): pre.d, post.d and emergency.d, whose
                              # executable entries the kdump-utils capture environment runs as root after a crash.
                              '/etc/kdump',
                              '/etc/squid',
                              '/etc/haproxy',
                              # ifplugd (#1377 increment 4): ifplugd.action and action.d, which ifplugd runs as
                              # root through run-parts on every link up and down.
                              '/etc/ifplugd',
                              '/etc/dkms',
                              '/etc/exim4','/etc/exim',
                              # GDM (#1405 increment 2): the Init, PostLogin, PreSession and PostSession script
                              # directories and custom.conf/daemon.conf; gdm runs those scripts as root.
                              '/etc/gdm3','/etc/gdm',
                              # PAM service stacks (#1564 increment 5): every PAM-using program (login, sshd,
                              # sudo, su, cron, gdm) reads its stack here and loads the modules it names,
                              # including pam_exec.so and pam_namespace.so, which run programs as root.
                              '/etc/pam.d',
                              '/etc/security/namespace.d')
# Built-in roots that may themselves be a symlink by design. runit's /etc/service is a directory
# on some layouts and, on Debian and Ubuntu, the symlink runit/runsvdir/current (#1628). A
# symlinked one is recorded as a symlink entry, never followed; a directory is walked as usual.
SYMLINK_RECORDED_ROOTS = ('/etc/service',)
RUNIT_PROGRAM = re.compile(r'/etc/sv/[A-Za-z0-9_+@-][A-Za-z0-9_.+@-]{0,254}/(?:run|finish|log/run|control/[udxtkpcahiq12])')
RUNIT_DIRECTORY_ROOTS = ('/etc/service', '/etc/runit', '/etc/sv')
RUNIT_DIRECTORY_LIMIT = 256
PACKAGE_ID = r'[A-Za-z0-9][A-Za-z0-9+_.:-]{0,199}'


# Exim's generated configuration directory (#1887 increment 2): config.autogenerated, which the
# Debian-family exim4 daemon reads. Built-in only while no saved custom path overlaps it.
EXIM_GENERATED_ROOT = '/var/lib/exim4'


def promoted_custom_path(value):
    """A stored custom path that built-in scope added later now covers."""
    if not isinstance(value,str):return False
    if value in PROMOTED_PERSISTENCE_FILES:return True
    # Only canonical paths inside a promoted directory; anything else is validated normally.
    canonical=len(value)<=4096 and str(Path(value))==value and '..' not in Path(value).parts and not any(ord(c)<32 for c in value)
    return canonical and any(value==root or value.startswith(root+'/') for root in PROMOTED_PERSISTENCE_ROOTS)


def validate_custom_paths(paths):
    if not isinstance(paths,list) or len(paths)>16:raise ValueError('Select up to 16 custom file or directory paths')
    # The PostgreSQL data root (#1597) is built-in only while no custom path overlaps it: a saved custom
    # /var/lib/postgresql, a path inside it or an ancestor such as /var/lib is walked as before (its
    # postgresql.auto.conf files are parsed there), so stored policies stay valid and nothing is listed twice.
    # The RPM-family /var/lib/pgsql (increment 5) steps aside the same way, so a saved custom
    # /var/lib/pgsql/data or /var/lib/pgsql/data/postgresql.conf keeps its own walk.
    # The D-Bus system service directories (#1874 increment 2) step aside the same way, so a saved custom
    # /usr, /usr/share or /usr/local keeps its own walk.
    # The cloud-init script directories (#1271 increment 2) step aside the same way, so a saved custom
    # /var/lib or /var/lib/cloud keeps its own walk.
    step_aside=(POSTGRESQL_DATA_ROOT,POSTGRESQL_RPM_ROOT,EXIM_GENERATED_ROOT)+DBUS_SERVICE_DIRS
    step_aside+=(CLOUD_INIT_SCRIPTS_ROOT,)
    # Dovecot's packaged protocol includes (#1620 increment 4) step aside the same way, so a saved custom
    # /usr, /usr/share or /usr/share/dovecot keeps its own walk.
    step_aside+=(DOVECOT_PROTOCOLS_DIR,)
    # The Mercurial prefix directories (#1932 increment 3) step aside the same way, so a saved custom
    # /usr, /usr/local or /usr/local/etc keeps its own walk.
    step_aside+=MERCURIAL_PREFIX_ROOTS+TUNED_ROOTS+PAM_VENDOR_ROOTS
    selected=[p for p in PERSISTENCE_ROOTS if p not in step_aside]+list(PERSISTENCE_FILES)
    for value in paths:
        if promoted_custom_path(value):
            if paths.count(value)>1:raise ValueError('Custom paths must not overlap each other or built-in startup scope')
            continue
        if not isinstance(value,str) or not 1<len(value)<=4096 or not value.startswith('/') or value.startswith('//') or str(Path(value))!=value or '..' in Path(value).parts or any(ord(c)<32 for c in value):raise ValueError('Custom paths must be canonical absolute paths without control characters')
        if scan_excluded(Path(value)):raise ValueError('Custom path is in an excluded filesystem or quarantine directory')
        if any(value==root or value.startswith(root+'/') or (root.startswith(value+'/') and root not in NESTED_PERSISTENCE_FILES and root not in NESTED_PERSISTENCE_ROOTS) for root in selected):raise ValueError('Custom paths must not overlap each other or built-in startup scope')
        selected.append(value)
    for root in step_aside:
        if root in PERSISTENCE_ROOTS and not any(v==root or v.startswith(root+'/') or root.startswith(v+'/') for v in paths if not promoted_custom_path(v)):
            after=[p for p in PERSISTENCE_ROOTS[:PERSISTENCE_ROOTS.index(root)] if p in selected]
            selected.insert(selected.index(after[-1])+1 if after else 0,root)
    # The LVM host-tag listing (#1599) joins scope the same way, right after the two cascade files.
    if lvm_tag_listing(paths):
        selected.insert(selected.index(LVM_FILES[-1])+1,LVM_TAG_ROOT)
    # The /usr/src listing for module dkms.conf files (#1524 increment 4) joins right after /etc/dkms.
    if dkms_source_listing(paths) and DKMS_DIR in selected:
        selected.insert(selected.index(DKMS_DIR)+1,DKMS_SOURCE_ROOT)
    return selected


def validate_inspection(packages,persistence,custom_paths=None):
    paths=[] if custom_paths is None else custom_paths
    validate_custom_paths(paths)
    if paths and persistence is not True:raise ValueError('Custom paths require the integrity inventory option')
    if not isinstance(packages,list) or len(packages)>16 or type(persistence) is not bool:
        raise ValueError('Select up to 16 packages and a persistence inventory option')
    if any(not isinstance(name,str) or not re.fullmatch(PACKAGE_ID,name) for name in packages):
        raise ValueError('Invalid package identifier; wildcards and options are not allowed')
    if len(set(packages))!=len(packages):raise ValueError('Duplicate package identifiers')
    if not packages and not persistence:raise ValueError('Select packages or persistence inventory')


def parse_package_verification(output):
    findings=[];gaps=[]
    for line in output.splitlines():
        if not line.strip():continue
        match=re.fullmatch(r'(missing|[SM5DLUGTP?.]{9})\s+(?:([c dglrmasn])\s+)?(/.*)',line)
        if not match:
            gaps.append('Unrecognized package verification output');continue
        flags,kind,path=match.groups()
        if len(path)>4096 or '..' in Path(path).parts or any(ord(c)<32 for c in path):
            gaps.append('Unrepresentable verification path');continue
        findings.append({'path':path,'checks':flags,'configuration_file':kind=='c',
                         'status':'missing' if flags=='missing' else 'metadata_or_content_changed'})
        if len(findings)>=200:
            gaps.append('Verification finding limit reached');break
    return findings,gaps[:20]


# Crontab-format files whose individual jobs are parsed from the hashed bytes. Run-parts
# directories (cron.daily etc.), anacron and at queues are not crontab format.
CRON_SYSTEM_FILES = ('/etc/crontab',)
CRON_SYSTEM_DIRS = ('/etc/cron.d',)
CRON_USER_DIRS = ('/var/spool/cron/crontabs','/var/spool/cron')
CRON_SPECIALS = ('@reboot','@yearly','@annually','@monthly','@weekly','@daily','@midnight','@hourly')
CRON_FILE_JOBS = 64
CRON_TOTAL_JOBS = 256
CRON_COMMAND_LIMIT = 512
CRON_ACCOUNT = r'[A-Za-z0-9_.][A-Za-z0-9_.-]{0,31}\$?'
_CRON_SECRET_WORDS = r'(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|auth(?:orization)?|credentials?)'
_CRON_VALUE = r'("[^"]*"|\'[^\']*\'|[^\s;&|\'"]+)'
_CRON_REDACTIONS = (
    (re.compile(r'(?<=://)[^/\s:@]+:[^/\s@]+@'),'[REDACTED]@'),
    (re.compile(r'(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]+'),r'\1[REDACTED]'),
    (re.compile(r'(?i)([?&](?:[\w.-]*'+_CRON_SECRET_WORDS+r'[\w.-]*|key|sig|signature)=)[^&\s\'"#;|]+'),r'\1[REDACTED]'),
    # Authorization headers: the credential follows the scheme word (Basic, Digest, ...).
    (re.compile(r'(?i)(\b(?:proxy-)?authorization\s*:\s*)(?:(?:basic|digest|bearer|token|negotiate|ntlm|hoba|mutual|vapid|aws4-hmac-sha256|scram-sha-\d+)\s+)?(?:\[REDACTED\]|[^\s\'"]+)'),r'\1[REDACTED]'),
    (re.compile(r'(?i)(\b[\w.-]*'+_CRON_SECRET_WORDS+r'[\w.-]*\s*[=:]\s*)'+_CRON_VALUE),r'\1[REDACTED]'),
    (re.compile(r'(?i)((?<!\S)--?[\w.-]*'+_CRON_SECRET_WORDS+r'[\w.-]*\s+)("[^"]*"|\'[^\']*\'|[^\s;&|\'"-][^\s;&|\'"]*)'),r'\1[REDACTED]'),
    # user:password and user%password credential arguments (curl/wget -u/--user, smbclient -U).
    # A quoted value is consumed up to its closing quote so a password with spaces is not split.
    (re.compile(r'((?<!\S)(?:-u|-U|--user|--proxy-user)(?:\s+|=)?(["\'])[^\s:%\'"]*(?::|\\?%))(?:(?!\2).)+(?=\2)'),r'\1[REDACTED]'),
    (re.compile(r'((?<!\S)(?:-u|-U|--user|--proxy-user)(?:\s+|=)?["\']?[^\s:%\'"]*(?::|\\?%))[^\s\'"]+'),r'\1[REDACTED]'),
    (re.compile(r'(\bsshpass\b[^;&|]*?(?<!\S)-p\s*)("[^"]*"|\'[^\']*\'|\S+)'),r'\1[REDACTED]'),
    (re.compile(r'(?i)(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^;&|]*?(?<!\S)-p)(?=\S)("[^"]*"|\'[^\']*\'|\S+)'),r'\1[REDACTED]'),
)
# cron reads lines up to \n and separates fields with spaces and tabs only. Other control
# characters are shown escaped so the displayed command is the text cron passes to the shell.
_CRON_CONTROL = re.compile(r'[\x00-\x08\x0a-\x1f\x7f-\x9f]')


def cron_format(path):
    """Return 'system' or 'user' for crontab-format files in built-in scope, else None."""
    value=str(path);parent=str(Path(value).parent)
    if value in CRON_SYSTEM_FILES or parent in CRON_SYSTEM_DIRS:return 'system'
    if parent in CRON_USER_DIRS:return 'user'
    return None


def redact_cron_command(command):
    redacted=command
    for pattern,replacement in _CRON_REDACTIONS:redacted=pattern.sub(replacement,redacted)
    return redacted,redacted!=command


def cron_command(text):
    """Split a crontab command field at cron's first unescaped percent sign. The remainder
    is the job's standard input, which is data rather than command text, so it is only flagged."""
    # Like cronie's do_command, each backslash escapes the next character, so an even run of
    # backslashes before a percent sign leaves that percent sign unescaped.
    split=None;escaped=False
    for index,char in enumerate(text):
        if escaped:escaped=False
        elif char=='\\':escaped=True
        elif char=='%':split=index;break
    command=(text if split is None else text[:split]).rstrip(' \t')
    return _CRON_CONTROL.sub(lambda m:'\\x%02x'%ord(m.group()),command),split is not None


# Only these assignments change which program a job runs. Every other value stays unexported.
CRON_DISCLOSED_ENVIRONMENT = ('SHELL','PATH')


_CRON_SPACE = ' \t\n\v\f\r'


def cron_assignment(text):
    """Return (name, value) when cron's load_env would take the line as NAME=value, else None.
    This follows load_env's state machine: the name and the value may each be wrapped in one
    pair of single or double quotes, C isspace blanks may surround the equals sign, and an
    unquoted value loses its trailing blanks. A line load_env refuses (an unclosed quote,
    text after a closing quote) is not an assignment; cron then reads it as a job entry.
    NAME= with nothing after it is kept as an empty value, as cronie does; Debian cron
    refuses that line and with it the whole file."""
    fields=([],[]);state=0;quote='';index=0  # 0 NAMEI 1 NAME 2 EQ1 3 EQ2 4 VALUEI 5 VALUE 6 FINI 7 ERROR
    while state<7 and index<len(text):
        char=text[index]
        if state in (0,4):
            if char in '"\'':
                quote=char;index+=1
                if index>=len(text):return None
                char=text[index]
            state+=1
        if state in (1,5):
            if quote and char==quote:state+=1;index+=1
            elif quote and state==1 and char=='=':state=7
            elif not quote and state==1 and char in _CRON_SPACE:state+=1;index+=1
            elif not quote and state==1 and char=='=':state+=1
            else:fields[state==5].append(char);index+=1
        elif state==2:
            if char=='=':state+=1;quote=''
            elif char not in _CRON_SPACE:state=7
            index+=1
        elif char in _CRON_SPACE:index+=1
        else:state+=1
    if state not in (3,6) and not (state==5 and not quote):return None
    name,value=''.join(fields[0]),''.join(fields[1])
    return name,(value if quote else value.rstrip(_CRON_SPACE))


def cron_environment_value(value):
    """Bound and escape a disclosed SHELL/PATH value; return (text, truncated)."""
    if value is None:return None,False
    value,_=redact_cron_command(value)
    shown=_CRON_CONTROL.sub(lambda m:'\\x%02x'%ord(m.group()),value[:CRON_COMMAND_LIMIT])
    return shown[:CRON_COMMAND_LIMIT],len(value)>CRON_COMMAND_LIMIT or len(shown)>CRON_COMMAND_LIMIT


def parse_cron(data,form,account=None,budget=CRON_FILE_JOBS):
    """Parse crontab text as data. Nothing is executed or sourced; environment values are
    counted but never exported, and malformed lines are counted rather than guessed. The
    SHELL and PATH a file assigns above a job are reported with that job, because cron
    applies an assignment only to the entries that follow it."""
    result={'format':form,'jobs':[],'unparsed':0,'environment':0,'truncated':False}
    limit=max(0,min(CRON_FILE_JOBS,budget));assigned={}
    for number,line in enumerate(data.decode('utf-8','replace').split('\n'),1):
        text=line.rstrip('\r').strip(' \t')
        if not text or text.startswith('#'):continue
        if '\x00' in text:result['unparsed']+=1;continue
        assignment=cron_assignment(text)
        if assignment:
            result['environment']+=1
            if assignment[0] in CRON_DISCLOSED_ENVIRONMENT:assigned[assignment[0]]=assignment[1]
            continue
        special=re.split(r'[ \t]+',text,maxsplit=1)[0]
        count=(1 if special.startswith('@') else 5)+(1 if form=='system' else 0)
        parts=re.split(r'[ \t]+',text,maxsplit=count)
        if len(parts)!=count+1:result['unparsed']+=1;continue
        if special.startswith('@'):
            if special not in CRON_SPECIALS:result['unparsed']+=1;continue
            schedule=special
        else:
            if not all(re.fullmatch(r'[0-9A-Za-z*/,-]{1,64}',f) for f in parts[:5]):result['unparsed']+=1;continue
            schedule=' '.join(parts[:5])
        user=parts[count-1] if form=='system' else account
        if form=='system' and not re.fullmatch(CRON_ACCOUNT,user):result['unparsed']+=1;continue
        command,stdin=cron_command(parts[-1])
        if not command:result['unparsed']+=1;continue
        if len(result['jobs'])>=limit:result['truncated']=True;continue
        command,redacted=redact_cron_command(command)
        shell,shell_truncated=cron_environment_value(assigned.get('SHELL'))
        path,path_truncated=cron_environment_value(assigned.get('PATH'))
        result['jobs'].append({'line':number,'schedule':schedule,'account':user,'command':command[:CRON_COMMAND_LIMIT],
                               'redacted':redacted,'command_truncated':len(command)>CRON_COMMAND_LIMIT,'stdin':stdin,
                               'shell':shell,'shell_truncated':shell_truncated,'path':path,'path_truncated':path_truncated})
    return result


# Debian-family at spool (inside the built-in /var/spool/cron root). Job file names are
# <queue letter><5 hex job number><8 hex minutes since the epoch>. atd renames a job it is
# executing to the reserved '=' queue; an uppercase letter is a batch-style queue, not a
# running job (at(1)). RHEL-family /var/spool/at is not in scope.
AT_SPOOL_DIR = '/var/spool/cron/atjobs'
AT_JOB_NAME = re.compile(r'([a-zA-Z=])([0-9a-f]{5})([0-9a-f]{8})')
AT_COMMAND_LINES = 32
_AT_HEADER = re.compile(r'# atrun uid=(\d{1,10}) gid=(\d{1,10})')
_AT_MAIL = re.compile(r'# mail +(\S{1,64}) +\d+')
_AT_EXPORT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*=.*; export [A-Za-z_][A-Za-z0-9_]*')
_AT_HEREDOC = re.compile(r"\$\{SHELL:-/bin/sh\} << '(marcinDELIMITER[0-9a-f]{1,16})'")


def at_job_name(path):
    """Decoded (queue, job, scheduled epoch seconds) for a job file name in the at spool, else None."""
    value=str(path)
    if str(Path(value).parent)!=AT_SPOOL_DIR:return None
    match=AT_JOB_NAME.fullmatch(Path(value).name)
    if not match:return None
    queue,job,minutes=match.groups()
    return queue,int(job,16),int(minutes,16)*60


def parse_at_job(data,name):
    """Parse an at job script as data. Nothing is executed or sourced; exported environment
    values are counted but never stored, and an unrecognized layout is reported, not guessed."""
    queue,job,scheduled=name
    result={'queue':queue,'job':job,'scheduled_at':scheduled,'running':queue=='=','uid':None,'gid':None,
            'account':None,'commands':[],'environment':0,'parsed':False,'truncated':False,'redacted':False}
    lines=data.decode('utf-8','replace').split('\n')
    header=_AT_HEADER.fullmatch(lines[1].rstrip('\r')) if len(lines)>1 and lines[0].rstrip('\r')=='#!/bin/sh' else None
    if not header:return result
    result['uid'],result['gid']=int(header.group(1)),int(header.group(2))
    index=2
    if index<len(lines):
        mail=_AT_MAIL.fullmatch(lines[index].rstrip('\r'))
        if mail:
            if re.fullmatch(CRON_ACCOUNT,mail.group(1)):result['account']=mail.group(1)
            index+=1
    # preamble (umask, exports) -> working-directory block -> commands (heredoc or plain)
    body=[];state='preamble';delimiter=None
    for line in lines[index:]:
        text=line.rstrip('\r');stripped=text.strip()
        if state=='preamble':
            if not stripped or re.fullmatch(r'umask [0-7]{1,4}',stripped):continue
            if _AT_EXPORT.fullmatch(stripped):result['environment']+=1;continue
            if stripped.startswith('cd ') and stripped.endswith('|| {'):state='directory';continue
            return result
        if state=='directory':
            if stripped=='}':state='after'
            continue
        if state=='after':
            if not stripped:continue
            heredoc=_AT_HEREDOC.fullmatch(stripped)
            if heredoc:delimiter=heredoc.group(1);state='heredoc';continue
            state='plain'
        if state=='heredoc' and text==delimiter:state='done';continue
        if state=='done':
            if stripped:return result
            continue
        body.append(text)
    if state in ('preamble','directory','heredoc'):return result
    commands=[]
    for text in body:
        if not text.strip() or text.lstrip().startswith('#'):continue
        if len(commands)>=AT_COMMAND_LINES:result['truncated']=True;break
        command=_CRON_CONTROL.sub(lambda m:'\\x%02x'%ord(m.group()),text.strip(' \t'))
        command,redacted=redact_cron_command(command)
        result['redacted']=result['redacted'] or redacted
        if len(command)>CRON_COMMAND_LIMIT:result['truncated']=True
        commands.append(command[:CRON_COMMAND_LIMIT])
    result.update(commands=commands,parsed=True)
    return result


# anacrontab(5): VAR=value assignments and "period delay job-identifier command" lines. Only
# the START_HOURS_RANGE and RANDOM_DELAY values are disclosed; other values can hold credentials.
ANACRONTAB = '/etc/anacrontab'
ANACRON_TEXT_LIMIT = 65536
ANACRON_PERIODS = {'daily':1,'weekly':7,'monthly':30,'yearly':365,'annually':365}
_ANACRON_ASSIGN = re.compile(r'\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)')
_ANACRON_IDENT = re.compile(r'[^\s/]{1,255}')
_ANACRON_HOURS = re.compile(r'([0-9]{1,2})-([0-9]{1,2})')


def _anacron_setting(name,value):
    value=value.strip()
    if name=='RANDOM_DELAY':return int(value) if value.isascii() and value.isdigit() and len(value)<=6 else None
    match=_ANACRON_HOURS.fullmatch(value)
    if not match or not (0<=int(match.group(1))<=24 and 0<=int(match.group(2))<=24):return None
    return {'start':int(match.group(1)),'end':int(match.group(2))}


def parse_anacrontab(data):
    """Parse /etc/anacrontab as data, mirroring app/scheduled_jobs.parse_anacrontab. Nothing is
    executed; environment values other than the two scheduling settings are counted, never stored.
    Text the format does not allow is counted as unparsed, and unreadable text yields no jobs."""
    result={'parsed':False,'jobs':[],'environment':0,'settings':{'start_hours_range':None,'random_delay':None},
            'unparsed':0,'truncated':False,'redacted':False}
    if len(data)>ANACRON_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    seen={}
    for number,line in enumerate(text.split('\n'),1):
        stripped=line.strip()
        if not stripped or stripped.startswith('#'):continue
        assign=_ANACRON_ASSIGN.fullmatch(line)
        if assign:
            result['environment']+=1;name=assign.group(1)
            if name=='START_HOURS_RANGE':result['settings']['start_hours_range']=_anacron_setting(name,assign.group(2))
            elif name=='RANDOM_DELAY':result['settings']['random_delay']=_anacron_setting(name,assign.group(2))
            continue
        fields=stripped.split(None,3)
        if len(fields)<4:result['unparsed']+=1;continue
        period,delay,ident,command=fields
        if period.startswith('@'):days=ANACRON_PERIODS.get(period[1:]);name=period[1:]
        else:
            days=int(period) if period.isascii() and period.isdigit() and len(period)<=5 and int(period)>0 else None;name=None
        if days is None or not (delay.isascii() and delay.isdigit() and len(delay)<=6) or not _ANACRON_IDENT.fullmatch(ident):
            result['unparsed']+=1;continue
        if len(result['jobs'])>=CRON_FILE_JOBS:result['truncated']=True;break
        shown=_CRON_CONTROL.sub(lambda m:'\\x%02x'%ord(m.group()),command)
        shown,redacted=redact_cron_command(shown)
        result['redacted']=result['redacted'] or redacted
        result['jobs'].append({'line':number,'period_days':days,'period_name':name,'delay_minutes':int(delay),
                               'identifier':_CRON_CONTROL.sub(lambda m:'\\x%02x'%ord(m.group()),ident)[:255],
                               'command':shown[:CRON_COMMAND_LIMIT],'command_truncated':len(shown)>CRON_COMMAND_LIMIT,
                               'redacted':redacted,'duplicate_of_line':seen.get(ident)})
        seen.setdefault(ident,number)
    result['parsed']=True
    return result


# TCP wrappers (#1390): hosts.allow/hosts.deny spawn, twist and aclexec commands, parsed as data
# exactly as app/tcp_wrappers.resolve() does (libwrap 7.6.q with the Debian patches). Nothing is run.
TCP_WRAPPERS_FILES = ('/etc/hosts.allow','/etc/hosts.deny')
TCPW_BUFLEN = 2048
TCPW_TEXT_LIMIT = 1024*1024
TCPW_LIST_TOKENS = 32
TCPW_TOKEN_LIMIT = 255
_TCPW_SEP = ', \t\r\n'
_TCPW_SPACE = ' \t\n\v\f\r'
# keyword -> (needs value, value optional, must be last)
_TCPW_OPTIONS = {'user':(1,0,0),'group':(1,0,0),'umask':(1,0,0),'linger':(1,0,0),'keepalive':(0,0,0),
                 'aclexec':(1,0,0),'spawn':(1,0,0),'twist':(1,0,1),'rfc931':(0,1,0),'setenv':(1,0,0),
                 'nice':(0,1,0),'severity':(1,0,0),'allow':(0,0,1),'deny':(0,0,1),'banners':(1,0,0)}
_TCPW_COMMANDS = ('spawn','twist','aclexec')
_TCPW_RUNTIME = frozenset({'user','group','umask','linger','keepalive','nice','severity','setenv','rfc931','banners','aclexec'})


def _tcpw_lines(text):
    """xgets(): (first line, logical line), or (first line, None) for the line-length/newline error."""
    physical=text.split('\n');last=physical.pop()
    physical=[line+'\n' for line in physical]+([last] if last else [])
    number=0;index=0
    while index<len(physical):
        kept='';first=number+1
        while index<len(physical):
            line=physical[index];index+=1
            if not line.endswith('\n') or len(kept.encode())+len(line.encode())>TCPW_BUFLEN-1:
                yield first,None;return
            number+=1
            if len(line)>=2 and line[-2]=='\\':kept+=line[:-2];continue
            yield first,kept+line;break
        else:
            if kept:yield first,None
            return


def _tcpw_split(value):
    depth=0
    for position,char in enumerate(value):
        if char=='[':depth+=1
        elif char==']':depth-=1
        elif depth==0 and char==':':return value[:position],value[position+1:]
    return value,None


def _tcpw_tokens(value):
    out=[];word=''
    for char in value:
        if char in _TCPW_SEP:
            if word:out.append(word)
            word=''
        else:word+=char
    if word:out.append(word)
    return out


def _tcpw_lower(value):
    return ''.join(chr(ord(c)+32) if 'A'<=c<='Z' else c for c in value)


def _tcpw_unconditional(tokens):
    lower=[_tcpw_lower(t) for t in tokens]
    return 'all' in lower and 'except' not in lower


def _tcpw_options(text):
    """process_options(): the options that run, and the error that stops the rest (or None)."""
    if text is None:return [],None
    fields=[];index=0
    while index<len(text):
        field=''
        while index<len(text):
            char=text[index]
            if char==':':index+=1;break
            if char=='\\' and index+1<len(text) and text[index+1]==':':index+=1
            field+=text[index];index+=1
        fields.append(field)
    done=[]
    for index,field in enumerate(fields):
        current=field.strip(_TCPW_SPACE);cut=len(current)
        for position,char in enumerate(current):
            if char in '= \t\r\n':cut=position;break
        key,value=current[:cut],None
        if cut<len(current):
            rest=current[cut:]
            if rest[0]!='=':rest=rest[1:].lstrip(' \t\r\n')
            if rest.startswith('='):rest=rest[1:].lstrip(' \t\r\n')
            value=rest or None
        name=_tcpw_lower(key);spec=_TCPW_OPTIONS.get(name)
        if not key or spec is None or (value is None and spec[0]) or (value is not None and not (spec[0] or spec[1])) or (index<len(fields)-1 and spec[2]):
            return done,key
        if value is not None and name in _TCPW_COMMANDS:value=value.strip(_TCPW_SPACE)
        done.append((name,value))
    return done,None


def _tcpw_escape(value):
    return _CRON_CONTROL.sub(lambda m:'\\x%02x'%ord(m.group()),value)


def parse_tcp_wrappers(data):
    """Parse hosts.allow or hosts.deny as data, mirroring app/tcp_wrappers.resolve(). Nothing is
    executed. Only spawn/twist/aclexec commands (with best-effort redaction), their daemon and client
    lists and the facts needed for reachability are stored; other option values are never stored.
    Text that is too large, not UTF-8 or contains NUL bytes yields no commands."""
    result={'parsed':False,'entries':0,'skipped':0,'option_errors':0,'error_line':None,'unconditional_line':None,
            'aclexec_through_unconditional':False,'commands':[],'truncated':False,'redacted':False}
    if len(data)>TCPW_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    aclexec=False
    for line,logical in _tcpw_lines(text):
        if logical is None:result['error_line']=line;break
        if logical[0]=='#' or not logical.strip(' \t\r\n'):continue
        daemons_text,rest=_tcpw_split(logical)
        if rest is None:result['skipped']+=1;continue
        clients_text,options_text=_tcpw_split(rest)
        daemons,clients=_tcpw_tokens(daemons_text),_tcpw_tokens(clients_text)
        options,failed=_tcpw_options(options_text)
        result['entries']+=1;result['option_errors']+=failed is not None
        unconditional=_tcpw_unconditional(daemons) and _tcpw_unconditional(clients)
        if result['unconditional_line'] is None:
            aclexec=aclexec or any(name=='aclexec' for name,_ in options) or (failed is not None and _tcpw_lower(failed)=='aclexec')
            if unconditional:result['unconditional_line']=line;result['aclexec_through_unconditional']=aclexec
        before=[];identity=[]
        for name,value in options:
            if name in _TCPW_COMMANDS:
                if len(result['commands'])>=CRON_FILE_JOBS:result['truncated']=True
                else:
                    shown,redacted=redact_cron_command(_tcpw_escape(value))
                    result['redacted']=result['redacted'] or redacted
                    lists={}
                    for key,tokens in (('daemons',daemons),('clients',clients)):
                        if len(tokens)>TCPW_LIST_TOKENS or any(len(t)>TCPW_TOKEN_LIMIT for t in tokens):result['truncated']=True
                        lists[key]=[_tcpw_escape(t)[:TCPW_TOKEN_LIMIT] for t in tokens[:TCPW_LIST_TOKENS]]
                    result['commands'].append({'line':line,'option':name,'command':shown[:CRON_COMMAND_LIMIT],
                        'command_truncated':len(shown)>CRON_COMMAND_LIMIT,'redacted':redacted,**lists,
                        'matches_every_request':unconditional,'identity_options_ignored':list(identity),
                        'after_runtime_checks':list(before)})
            if name in ('user','group') and name not in identity:identity.append(name)
            if name in _TCPW_RUNTIME and name not in before:before.append(name)
    result['parsed']=True
    return result


# kdump (#1538): kdump_pre, kdump_post, kdump_emergency and core_collector in /etc/kdump.conf,
# parsed as data exactly as app/kdump_hooks.assess() does (kdump-utils 7bf4714). Nothing is run.
KDUMP_CONF = '/etc/kdump.conf'
KDUMP_TEXT_LIMIT = 65536
KDUMP_LINE_LIMIT = 2048
KDUMP_ARGS = 32
KDUMP_DEFAULT_COLLECTOR = 'makedumpfile -l --message-level 7 -d 31'
_KDUMP_SPACE = ' \t\n\r\v\f'
_KDUMP_TARGETS = frozenset({'raw','ext2','ext3','ext4','minix','btrfs','xfs','nfs','ssh','virtiofs'})
_KDUMP_ACCEPTED = frozenset({'path','core_collector','kdump_post','kdump_pre','kdump_emergency','extra_bins','extra_modules',
    'failure_action','final_action','force_rebuild','force_no_rebuild','fence_kdump_args','fence_kdump_nodes',
    'auto_reset_crashkernel','sshkey','default','dracut_args'})|_KDUMP_TARGETS
_KDUMP_DEPRECATED = frozenset({'net','options','link_delay','disk_timeout','debug_mem_level','blacklist'})


def _kdump_lines(text):
    for number,line in enumerate(text.split('\n'),1):
        stripped=line.lstrip(_KDUMP_SPACE)
        if not stripped.strip(_KDUMP_SPACE) or stripped.startswith('#'):continue
        body=line.strip(' \t')
        cut=min((i for i in (body.find(' '),body.find('\t')) if i>=0),default=len(body))
        opt,val=body[:cut],body[cut:].lstrip(' \t')
        if '#' in val:val=val.split('#',1)[0].rstrip(_KDUMP_SPACE)
        if len(val)>=2 and val.startswith('"') and val.endswith('"'):val=val[1:-1]
        yield number,opt,val.strip(' \t')


def parse_kdump_conf(data):
    """Parse /etc/kdump.conf as data, mirroring app/kdump_hooks.assess() for the configuration alone.
    Nothing is executed. Only the kdump_pre/kdump_post/kdump_emergency programs and the core_collector
    argv are stored (best-effort redaction); other option values are never stored. Refusals record the
    line, option name and reason only. Text that is over 64 KiB, has 2048 or more lines, is not UTF-8 or
    contains NUL bytes yields parsed false and nothing else."""
    result={'parsed':False,'starts':None,'refusals':[],'hooks':[],'extra_bins':0,'truncated':False,'redacted':False}
    if len(data)>KDUMP_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    # An unterminated final line is a line too, so every reported line number stays below the limit.
    if text.count('\n')+(not text.endswith('\n') and text!='')>=KDUMP_LINE_LIMIT:return result
    options={};targets=0
    for number,opt,val in _kdump_lines(text):
        if opt in _KDUMP_DEPRECATED:code='deprecated_option'
        elif opt not in _KDUMP_ACCEPTED:code='unknown_option'
        elif not val:code='empty_value'
        else:
            code=None;key='failure_action' if opt=='default' else opt
            if opt=='dracut_args' and val.count('--mount')>1:code='multiple_mount_targets'
            elif opt in _KDUMP_TARGETS or (opt=='dracut_args' and '--mount' in val):
                targets+=1
                if targets>1:code='multiple_targets'
            if code is None and key in options and opt not in _KDUMP_TARGETS:code='duplicate_option'
            if code is None:options[key]=(number,val)
        if code:
            if len(result['refusals'])>=CRON_FILE_JOBS:result['truncated']=True
            else:
                name=_tcpw_escape(opt)
                result['truncated']=result['truncated'] or len(name)>64
                result['refusals'].append({'line':number,'option':name[:64],'code':code})
    result['parsed']=True
    if result['refusals']:result['starts']=False;return result
    result['starts']=True

    def shown(value):
        text,redacted=redact_cron_command(_tcpw_escape(value))
        result['redacted']=result['redacted'] or redacted
        return text,redacted

    def hook(source,stage,args,on_failure,extra):
        if source not in options:return
        line,value=options[source];program,redacted=shown(value)
        observations=(['value_has_whitespace'] if any(c in value for c in ' \t') else [])+([] if value.startswith('/') else ['relative_path'])+extra
        result['hooks'].append({'line':line,'source':source,'stage':stage,'program':program[:CRON_COMMAND_LIMIT],'args':args,
            'program_truncated':len(program)>CRON_COMMAND_LIMIT,'redacted':redacted,'on_failure':on_failure,'observations':observations})

    hook('kdump_pre','pre',[],'skip_dump_and_run_final_action',['pre_failure_skips_dump'])
    line,value=options.get('core_collector',(None,KDUMP_DEFAULT_COLLECTOR))
    text,redacted=shown(value)
    # The capture shell word-splits on the default IFS (space, tab, newline) only.
    words=[w for w in re.split('[ \t\n]+',text) if w] or [text]
    truncated=len(words)>KDUMP_ARGS+1 or any(len(w)>CRON_COMMAND_LIMIT for w in words)
    result['hooks'].append({'line':line,'source':'core_collector','stage':'dump','program':words[0][:CRON_COMMAND_LIMIT],
        'args':[w[:CRON_COMMAND_LIMIT] for w in words[1:KDUMP_ARGS+1]],'program_truncated':truncated,'redacted':redacted,
        'on_failure':'dump_failed','observations':['args_rewritten_at_capture'] if 'makedumpfile' in value else []})
    hook('kdump_post','post',['<dump status>'],'warn',[])
    hook('kdump_emergency','emergency',[],'warn',['runs_on_capture_failure'])
    if 'extra_bins' in options:result['extra_bins']=len(options['extra_bins'][1].split())
    return result


# keyutils request-key (#1632): /etc/request-key.conf and the /etc/request-key.d/*.conf drop-ins
# /sbin/request-key reads, parsed per file as data exactly as app/request_key_callouts does
# (keyutils 1.6.3). Nothing is run. Only rule patterns, the command (best-effort redaction) and
# the facts needed to explain which requests reach it are stored.
REQUEST_KEY_CONF = '/etc/request-key.conf'
REQUEST_KEY_DIR = '/etc/request-key.d'
REQUEST_KEY_TEXT_LIMIT = 65536
REQUEST_KEY_LINE_ABORT = 4096
REQUEST_KEY_PATTERN_LIMIT = 256
REQUEST_KEY_MAX_ARGC = 253
_RK_SPACE = ' \t\n\v\f\r'
_RK_MACROS = frozenset('oktdcugTPS')
_RK_CONTROLLED = {'d':'description','c':'callout_info'}
# Package-database evidence for the request-key files the walk hashed (#1632 increment 6). Only on
# dpkg hosts: dpkg-query -S names each file's owners, dpkg-query -W their versions and recorded
# conffile md5s. The raw output is reported; app/request_key_provenance classifies it. Nothing is
# authenticated here: the md5s come from the target's own database.
REQUEST_KEY_DPKG_FILES = 65
REQUEST_KEY_DPKG_OUTPUT = 256*1024
REQUEST_KEY_DPKG_FORMAT = '-f=${binary:Package}\t${Version}\n${Conffiles}\n'
_RK_PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]*(:[a-z0-9-]+)?')


def request_key_reads(path):
    """Whether /sbin/request-key reads this path (the name rules only; the caller checks the kind)."""
    if path==REQUEST_KEY_CONF:return True
    parent,_,name=path.rpartition('/')
    return parent==REQUEST_KEY_DIR and not name.startswith('.') and len(name)>=5 and name.endswith('.conf')


def _rk_match(pattern,datum):
    pat,dat=pattern.encode('utf-8'),datum.encode('utf-8');star=pat.find(b'*')
    if star<0:return pat==dat
    if len(dat)<len(pat)-1:return False
    if star==0:return not pat[1:] or dat[len(dat)-len(pat)+1:]==pat[1:]
    if dat[:star]!=pat[:star]:return False
    rest=len(pat)-star-1
    return not rest or dat[len(dat)-rest:]==pat[:rest]


def _rk_universal(pattern,index):
    return _rk_match(pattern,'create') if index==0 else pattern=='*'


def _rk_scan_line(s):
    i,n,pats=0,len(s),[]
    for field in range(4):
        if field:
            while i<n and s[i] in _RK_SPACE:i+=1
            if i==n:return pats,None
        start=i
        while i<n and s[i] not in _RK_SPACE:i+=1
        if i==n:return pats,None
        pats.append(s[start:i]);i+=1
    while i<n and s[i] in _RK_SPACE:i+=1
    return (pats,None) if i==n else (pats,s[i:])


def _rk_command(command):
    pipe=command.startswith('|')
    if pipe:command=command[1:]
    i=0
    while i<len(command) and command[i] not in _RK_SPACE:i+=1
    program=command[:i];words=[w for w in re.split('[ \t\n\v\f\r]+',command[i:]) if w]
    failure=None if '/' in program else 'program_without_slash';controlled=set()
    for count,word in enumerate(words):
        if count>=REQUEST_KEY_MAX_ARGC:failure=failure or 'too_many_arguments';break
        if not word.startswith('%'):continue
        q=word[1:]
        if not q:failure=failure or 'missing_macro_name'
        elif q[0]=='%':continue
        elif len(q)==1:
            if q in _RK_MACROS:
                if q in _RK_CONTROLLED:controlled.add(_RK_CONTROLLED[q])
            else:failure=failure or 'unsupported_macro'
        elif q[0]=='{':
            body=q[1:];colon=body.find(':');end=body.find('}',colon+1) if colon>=0 else -1
            if colon<0 or end<0 or end!=len(body)-1 or not body[:colon] or colon+1==end:failure=failure or 'malformed_keysub'
            else:controlled.add('keysub_payload')
    if pipe:controlled.add('stdin_callout_info')
    return program,pipe,words,failure,sorted(controlled)


def request_key_owners(stdout):
    """Owner names from dpkg-query -S output, skipping diversion lines. The controller re-parses the
    same output strictly, so this only chooses what to ask dpkg-query -W for."""
    owners=set()
    for line in stdout.splitlines():
        if line.startswith(('diversion by ','local diversion ')):continue
        names,separator,_=line.partition(': ')
        if not separator:continue
        for name in names.split(', '):
            if _RK_PACKAGE.fullmatch(name):owners.add(name)
    return sorted(owners)


DAEMON_CONFIGS = (
    '/etc/kdump.conf', '/etc/squid/squid.conf', '/etc/samba/smb.conf',
    '/etc/dhcp/dhcpd.conf', '/etc/ltsp/dhcpd.conf', '/etc/dovecot/dovecot.conf',
    '/etc/clamav/clamd.conf', '/etc/clamav/freshclam.conf', '/etc/freshclam.conf',
)
STARTUP_DPKG_LIMITS = {'daemon': len(DAEMON_CONFIGS), 'strongswan': 512, 'cloud_init': 512, 'fail2ban': 512, 'tcp_wrappers': 2, 'dbus': 384, 'cups': 2, 'gdm': 256, 'collectd': 514, 'exim': 512}


def package_md5(data=b''):
    # Local package format only. Try the explicit flag first on vendor backports.
    try:
        return hashlib.md5(data,usedforsecurity=False)
    except TypeError:
        if sys.version_info >= (3,9):raise
        return hashlib.md5(data)  # nosec B324 - Python 3.8 dpkg compatibility


def tcp_wrapper_consumers(deadline):
    """Report only basenames of visible processes mapping libwrap, never memory maps."""
    stop = min(deadline, time.monotonic() + .3)
    names = set()
    limited = False
    budget = 8 * 1024 * 1024
    try:
        with os.scandir('/proc') as items:
            for index, item in enumerate(items):
                if index >= 2048 or time.monotonic() >= stop or budget <= 0 or len(names) >= 32:
                    limited = True
                    break
                if not item.name.isdecimal():
                    continue
                root = '/proc/' + item.name
                try:
                    exe = os.readlink(root + '/exe')
                    size = min(budget, 131072)
                    with open(root + '/maps', 'rb') as stream:
                        data = stream.read(size)
                    budget -= len(data)
                    if len(data) == size:
                        limited = True
                    if not re.search(rb'/libwrap\.so(?:\.[0-9]+)*(?: \(deleted\))?\n', data):
                        continue
                    name = (exe[:-10] if exe.endswith(' (deleted)') else exe).rsplit('/', 1)[-1]
                    if os.readlink(root + '/exe') == exe and re.fullmatch(r'[A-Za-z0-9_.+@-]{1,80}', name):
                        names.add(name)
                    else:
                        limited = True
                except FileNotFoundError:
                    continue
                except OSError:
                    limited = True
    except OSError:
        limited = True
    return {'executables': sorted(names), 'limited': limited}


def tcp_wrapper_host(paths, deadline, rpm):
    result = tcp_wrapper_consumers(deadline)
    if rpm:
        # Query the fixed setup package. Never pass a target-controlled filename to rpm.
        result['setup'] = None
        try:
            remaining = deadline - time.monotonic()
            if remaining >= 1:
                out, err, code = _bridge().bounded(
                    ['rpm', '--noplugins', '-q', '--qf', '%{NAME}\n[%{FILENAMES}\n]', '--', 'setup'],
                    timeout=min(remaining, 3), limit=65536, allowed_codes=(0, 1), return_status=True)
                lines = out.splitlines()
                if (code == 0 and not err and lines[:1] == ['setup'] and len(lines) > 1
                        and out.endswith('\n') and all(line.startswith('/') for line in lines[1:])):
                    result['setup'] = sorted(set(paths).intersection(lines[1:]))
        except Exception:
            # Optional package metadata must not discard the inspection on a query failure.
            pass
    return result


def startup_package_group(path):
    """Only regular files captured in the existing inventory are eligible."""
    if len(path) > 4096 or re.search(r'[\x00-\x1f\x7f-\x9f\u2028\u2029]', path):
        return None
    if any(part in ('', '.', '..') for part in path.split('/')[1:]):
        return None
    if re.fullmatch(r'/var/lib/cloud/scripts/(?:per-boot|per-instance|per-once|vendor)/[^/]{1,255}', path):
        return 'cloud_init'
    if '/private/' not in path and (swanctl_reads(path) or ipsec_conf_reads(path)):
        return 'strongswan'
    if (path.rpartition('/')[0] in ('/usr/local/share/dbus-1/system-services',
            '/usr/share/dbus-1/system-services','/lib/dbus-1/system-services')
            and dbus_service_file(path) and len(path.rpartition('/')[2])<=255):
        return 'dbus'
    if path.startswith('/etc/fail2ban/'):
        return 'fail2ban'
    if path in DAEMON_CONFIGS:return 'daemon'
    if path in ('/etc/cups/cups-files.conf','/etc/cups/cupsd.conf'):
        return 'cups'
    if path in ('/etc/hosts.allow', '/etc/hosts.deny'):
        return 'tcp_wrappers'
    if path == '/etc/gdm3/custom.conf' or re.fullmatch(
            r'/etc/gdm3/(Init|PostLogin|PreSession|PostSession)(/[^/]{1,255})?', path):
        return 'gdm'
    if path in ('/etc/default/collectd', '/etc/init.d/collectd') or (
            path.startswith('/etc/collectd/') and all(len(p) <= 255 for p in path.split('/'))):
        return 'collectd'
    if path == '/var/lib/exim4/config.autogenerated' or (
            path.startswith('/etc/exim4/') and not any(c in path for c in '*?[]\\')):
        return 'exim'
    return None


def startup_package_queries(groups, deadline):
    # Share one time budget across all additional package queries.
    stop = min(deadline, time.monotonic() + 5)
    evidence = {}
    for name, files in sorted(groups.items()):
        limit = STARTUP_DPKG_LIMITS[name]
        if len(files) <= limit and any(any(c in path for c in '*?[]\\') for path in files):
            evidence[name] = {'files': [{'path': p, 'md5': d} for p, d in sorted(files.items())],
                              'error': 'query_failed', 'search': None, 'packages': None}
        else:
            evidence[name] = dpkg_evidence(files, stop, limit)
    return evidence


def trim_startup_packages(report):
    """Optional package observations must never displace the file inventory."""
    inventory = report['persistence']
    for entry in inventory.get('entries',()):
        if 'rsnapshot_nested' in entry and len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
            del entry['rsnapshot_nested']
    for key in ('rsnapshot_timers', 'rsnapshot_alternate_includes', 'rsnapshot_alternates', 'daemon_rpm', 'git_package', 'rsnapshot_package', 'pam_stack', 'haproxy_host', 'exim_host', 'tuned', 'mercurial', 'lvm_rpm', 'request_key_rpm', 'syslog_context', 'lighttpd_rpm', 'cups_host', 'gdm_host', 'collectd_host', 'dbus_host', 'ipsec_host', 'cloud_init_host', 'fail2ban_alternate', 'fail2ban_host', 'fail2ban_support', 'fail2ban_actions', 'tcp_wrapper_host', 'startup_dpkg', 'ifplugd_dpkg', 'ifplugd_status'):
        if key in inventory and len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
            del inventory[key]


REQUEST_RPM_OWNER_FORMAT = '%{NAME}\\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\\n'
REQUEST_RPM_PACKAGE_FORMAT = ('[%{=NAME}\\t%{=EPOCHNUM}:%{=VERSION}-%{=RELEASE}.%{=ARCH}\\t%{=FILEDIGESTALGO}\\t'
                  '%{FILEDIGESTS}\\t%{FILESTATES:fstate}\\t%{FILEFLAGS:fflags}\\t%{FILENAMES}\\n]')

_REQUEST_RPM_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9+._-]*\t[0-9]+:[A-Za-z0-9+._~]+-[A-Za-z0-9+._~]+\.[A-Za-z0-9_]+')


def request_key_rpm(digests, deadline):
    return startup_file_rpm(digests,deadline,request_key_reads,REQUEST_KEY_DPKG_FILES)


def startup_file_rpm(digests,deadline,accepts,limit):
    """Retain only ownership and digest rows for the hashed files in this scope."""
    files = [{'path': path, 'md5': digests[path]} for path in sorted(digests)]
    failure = {'files': files, 'search': None, 'packages': None, 'error': 'query_failed'}
    if len(files) > limit:
        return {**failure, 'error': 'too_many_files'}
    stop = min(deadline, time.monotonic() + 3)

    def query(mode, fmt, args):
        remaining = stop - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        out, err, code = _bridge().bounded(
            ['rpm', '--noplugins', mode, '--qf', fmt, '--', *args],
            timeout=remaining, limit=262144 if mode == '-q' else 4096,
            return_status=True, allowed_codes=(0, 1))
        if err or type(code) is not int or code not in (0, 1) or not out.endswith('\n') or '\0' in out:
            raise ValueError
        return out, code

    owners = set()
    searches = []
    packages = None
    try:
        for path in sorted(digests):
            if not accepts(path) or any(c in path for c in '\r\n\t'):
                return failure
            out, code = query('-qf', REQUEST_RPM_OWNER_FORMAT, [path])
            if code:
                if out != f'file {path} is not owned by any package\n':
                    return failure
            else:
                lines = out[:-1].split('\n')
                if len(lines) != len(set(lines)):
                    return failure
                for line in lines:
                    if not _REQUEST_RPM_ID.fullmatch(line):
                        return failure
                    owners.add(line.replace('\t', '-'))
            searches.append({'path': path, 'stdout': out, 'stderr': '', 'returncode': code})
        if owners:
            if len(owners) > 128:
                return failure
            out, code = query('-q', REQUEST_RPM_PACKAGE_FORMAT, sorted(owners))
            if code:
                return failure
            kept = []
            for row in out[:-1].split('\n'):
                fields = row.split('\t')
                if len(fields) != 7 or not fields[-1].startswith('/') or '-'.join(fields[:2]) not in owners:
                    return failure
                if fields[-1] in digests:
                    kept.append(row + '\n')
            packages = {'stdout': ''.join(kept), 'returncode': 0}
        return {'files': files, 'search': searches, 'packages': packages, 'error': None}
    except Exception:
        return failure


def request_key_dpkg(digests,deadline):
    """dpkg-query evidence for the request-key files in ``digests`` (path -> md5 of the hashed bytes)."""
    return dpkg_evidence(digests,deadline,REQUEST_KEY_DPKG_FILES)


def dpkg_evidence(digests,deadline,max_files):
    """Bounded dpkg-query -S/-W evidence for ``digests`` (path -> md5 of the hashed bytes). Shared by the
    request-key (#1632), LVM cascade (#1599), lighttpd (#1603), syslog-ng (#1570) and autofs (#1375) collectors; the controller classifies the raw output."""
    files=[{'path':path,'md5':digests[path]} for path in sorted(digests)]
    result={'files':files,'search':None,'packages':None,'error':None}
    if len(files)>max_files:
        result['error']='too_many_files';return result
    bounded=_bridge().bounded
    try:
        remaining=deadline-time.monotonic()
        if remaining<1:raise TimeoutError('Persistence inventory budget exhausted')
        out,err,code=bounded(['dpkg-query','-S','--',*(f['path'] for f in files)],timeout=min(10,remaining),
                             limit=REQUEST_KEY_DPKG_OUTPUT,allowed_codes=(0,1),return_status=True)
        search={'stdout':out,'stderr':err,'returncode':code}
        owners=request_key_owners(out);packages=None
        if owners:
            remaining=deadline-time.monotonic()
            if remaining<1:raise TimeoutError('Persistence inventory budget exhausted')
            out,_,code=bounded(['dpkg-query','-W',REQUEST_KEY_DPKG_FORMAT,'--',*owners],timeout=min(10,remaining),
                               limit=REQUEST_KEY_DPKG_OUTPUT,allowed_codes=(0,1),return_status=True)
            packages={'stdout':out,'returncode':code}
        result.update(search=search,packages=packages)
    except (OSError,RuntimeError,TimeoutError,subprocess.SubprocessError):
        # bridge.bounded's final wait raises subprocess.TimeoutExpired when dpkg-query closes its
        # pipes but does not exit; that must degrade to a gap, not abort the whole inventory.
        result['error']='query_failed'
    return result


def parse_request_key(data):
    """Parse one request-key configuration file as data, mirroring app/request_key_callouts for that
    file. Nothing is executed. Lines that abort lookups record their line, reason and the patterns a
    request must match first. Text that is over 64 KiB, not UTF-8 or contains NUL bytes yields
    parsed false and nothing else."""
    result={'parsed':False,'rules':[],'aborts':[],'universal_abort_line':None,'last_byte_dropped':False,'truncated':False,'redacted':False}
    if len(data)>REQUEST_KEY_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    result['parsed']=True
    lines=text.split('\n');newline_last=bool(lines) and lines[-1]==''
    if newline_last:lines.pop()

    def pattern(value):
        value=_tcpw_escape(value)
        result['truncated']=result['truncated'] or len(value)>REQUEST_KEY_PATTERN_LIMIT
        return value[:REQUEST_KEY_PATTERN_LIMIT]

    def abort(number,reason,pats,universal):
        if universal and result['universal_abort_line'] is None:result['universal_abort_line']=number
        if len(result['aborts'])>=CRON_FILE_JOBS:result['truncated']=True;return
        result['aborts'].append({'line':number,'reason':reason,'scope':[pattern(p) for p in pats],'universal':universal})

    for number,line in enumerate(lines,1):
        newline=number<len(lines) or newline_last
        size=len(line.encode('utf-8'))+(1 if newline else 0)
        if size>=REQUEST_KEY_LINE_ABORT:abort(number,'line_too_long',[],True);continue
        if size==1 or line[:1]=='#' or (line[:1] and line[0] in _RK_SPACE):continue
        if not newline:
            result['last_byte_dropped']=True;line=line[:-1]
        pats,command=_rk_scan_line(line)
        if command is None:abort(number,'syntax_error',pats,all(_rk_universal(p,k) for k,p in enumerate(pats)));continue
        if len(result['rules'])>=CRON_FILE_JOBS:result['truncated']=True;continue
        program,pipe,words,failure,controlled=_rk_command(command)
        shown,redacted=redact_cron_command(_tcpw_escape(' '.join([program]+words)))
        result['redacted']=result['redacted'] or redacted
        upcall=_rk_match(pats[0],'create')
        result['rules'].append({'line':number,'op':pattern(pats[0]),'type':pattern(pats[1]),'description':pattern(pats[2]),
            'callout_info':pattern(pats[3]),'pipe':pipe,'command':shown[:CRON_COMMAND_LIMIT],'command_truncated':len(shown)>CRON_COMMAND_LIMIT,
            'redacted':redacted,'kernel_upcall':upcall,'requester_controlled':controlled,'fails_when_selected':failure,
            'code_runs':'never' if not upcall else 'fails_when_selected' if failure else 'on_matching_request'})
    return result


# ClamAV event commands (#1607): /etc/clamav/clamd.conf and /etc/clamav/freshclam.conf (Debian), and
# /etc/freshclam.conf and /etc/clamd.d/<instance>.conf (RPM) are parsed
# as data exactly as app/clamav_event_commands.parse does (ClamAV 1.5.4 optparse). Nothing is run.
# Only whether the file loads, the reject reason and line, and the VirusEvent, On*Execute (best-effort
# redaction), User, DatabaseOwner and daemon values are stored; every other value, including proxy
# passwords, is dropped.
CLAMAV_FILES = {'/etc/clamav/clamd.conf':'clamd','/etc/clamav/freshclam.conf':'freshclam','/etc/freshclam.conf':'freshclam'}
# RPM-family clamd instances: clamd@<instance> loads /etc/clamd.d/<instance>.conf (#1607 increment 4).
CLAMAV_INSTANCE_DIR = '/etc/clamd.d'


def clamav_tool(path):
    """'clamd' or 'freshclam' for a ClamAV configuration file the agent parses, else None."""
    tool=CLAMAV_FILES.get(path)
    if tool:return tool
    parent,_,name=path.rpartition('/')
    return 'clamd' if parent==CLAMAV_INSTANCE_DIR and name.endswith('.conf') and len(name)>len('.conf') else None
CLAMAV_CHUNK = 1023
CLAMAV_VALUE_LIMIT = 256
CLAMAV_COMMANDS = frozenset(('VirusEvent','OnUpdateExecute','on-update-execute','OnErrorExecute','on-error-execute',
                             'OnOutdatedExecute','on-outdated-execute'))
CLAMAV_KEPT = {'clamd':frozenset(('VirusEvent','User')),
               'freshclam':frozenset(('OnUpdateExecute','on-update-execute','OnErrorExecute','on-error-execute',
                                      'OnOutdatedExecute','on-outdated-execute','DatabaseOwner','user','daemon'))}
CLAMAV_REGEX = {'b':r'^(yes|true|1|no|false|0)(( +)?#(.*))?$','n':r'^[0-9]+((( +)?#(.*))?)$','s':r'^[0-9]+[KMG]?(( +)?#(.*))?$'}
# Option names and long command-line names per tool and value check, from ClamAV 1.5.4 clam_options[]
# ('-' none, 'd' deprecated, 'b'/'n'/'s' bool/number/size, or the option's own regular expression).
_CLAMAV_GROUPS = {
    'clamd': {
        'b': (
            'AlertBrokenExecutables AlertBrokenMedia AlertEncrypted AlertEncryptedArchive '
            'AlertEncryptedDoc AlertExceedsMax AlertOLE2Macros AlertPartitionIntersection '
            'AlertPhishingCloak AlertPhishingSSLMismatch AlgorithmicDetection AllowAllMatchScan '
            'ArchiveBlockEncrypted BlockMax Bytecode BytecodeUnsigned ConcurrentDatabaseReload '
            'CrossFilesystems Debug DetectPUA DevACOnly DevLiblog DevPerformance DisableCache '
            'DisableCertCheck EnableReloadCommand EnableShutdownCommand EnableStatsCommand '
            'EnableVersionCommand ExitOnOOM ExtendedDetectionInfo FIPSCryptoHashLimits FixStaleSocket '
            'FollowDirectorySymlinks FollowFileSymlinks ForceToDisk Foreground GenerateMetadataJson '
            'HeuristicAlerts HeuristicScanPrecedence JsonStoreExtraHashes JsonStoreHTMLURIs '
            'JsonStorePDFURIs LeaveTemporaryFiles LogClean LogFileUnlock LogRotate LogSyslog LogTime '
            'LogVerbose OLE2BlockMacros OfficialDatabaseOnly OnAccessDenyOnError OnAccessDisableDDD '
            'OnAccessExcludeRootUID OnAccessExtraScanning OnAccessPrevention PartitionIntersection '
            'PhishingAlwaysBlockCloak PhishingAlwaysBlockSSLMismatch PhishingScanURLs PhishingSignatures '
            'PreludeEnable ScanArchive ScanELF ScanHTML ScanHWP3 ScanImage ScanImageFuzzyHash ScanMail '
            'ScanOLE2 ScanOneNote ScanPDF ScanPE ScanPartialMessages ScanSWF ScanXMLDOCS StructuredCCOnly '
            'StructuredDataDetection StructuredSSNFormatNormal StructuredSSNFormatStripped alert-broken '
            'alert-broken-media alert-encrypted alert-encrypted-archive alert-encrypted-doc '
            'alert-exceeds-max alert-macros alert-partition-intersection alert-phishing-cloak '
            'alert-phishing-ssl algorithmic-detection allmatch block-encrypted block-macros block-max '
            'bytecode bytecode-unsigned cross-fs daemon debug defaultcolors detect-pua detect-structured '
            'dev-ac-only dev-liblog dev-performance disable-cache fdpass fips-limits force-to-disk '
            'foreground gen-json help heuristic-alerts heuristic-scan-precedence infected install-service '
            'json-store-extra-hashes json-store-html-uris json-store-pdf-uris kill log-rotate memory '
            'multiscan no-summary nocerts official-db-only partition-intersection phishing-cloak '
            'phishing-scan-urls phishing-sigs phishing-ssl prelude-enable quiet reload remove '
            'scan-archive scan-elf scan-html scan-hwp3 scan-image scan-image-fuzzy-hash scan-mail '
            'scan-ole2 scan-onenote scan-pdf scan-pe scan-swf scan-xmldocs service-mode stdout stream '
            'structured-cc-mode uninstall-service unload verbose version wait '
        ),
        'd': (
            'AllowSupplementaryGroups ArchiveBlockMax ArchiveLimitMemoryUsage ArchiveMaxCompressionRatio '
            'ArchiveMaxFiles ArchiveMaxRecursion ArchiveMaxScanSize DetectBrokenExecutables '
            'MailFollowURLs MailMaxRecursion ScanOnAccess detect-broken disable-summary mail-follow-urls '
        ),
        '^(Auto|ForceJIT|ForceInterpreter|Test)$': (
            'BytecodeMode bytecode-mode '
        ),
        '^(TrustSigned|Paranoid)$': (
            'BytecodeSecurity '
        ),
        'n': (
            'BytecodeTimeout CacheSize CommandReadTimeout DevACDepth FailIfCvdOlderThan IdleTimeout '
            'MaxConnectionQueueLength MaxDirectoryRecursion MaxFiles MaxIconsPE MaxPartitions MaxQueue '
            'MaxRecHWP3 MaxRecursion MaxScanTime MaxThreads OnAccessCurlTimeout OnAccessExcludeUID '
            'OnAccessMaxThreads OnAccessRetryAttempts PCREMatchLimit PCRERecMatchLimit ReadTimeout '
            'SelfCheck SendBufTimeout StreamMaxPort StreamMinPort StructuredMinCreditCardCount '
            'StructuredMinSSNCount TCPSocket bytecode-timeout cache-size dev-ac-depth '
            'fail-if-cvd-older-than max-dir-recursion max-files max-iconspe max-partitions max-rechwp3 '
            'max-recursion max-scantime pcre-match-limit pcre-recmatch-limit structured-cc-count '
            'structured-ssn-count '
        ),
        '-': (
            'CVDCertsDirectory DatabaseDirectory ExcludePUA ExcludePath IncludePUA LocalSocket '
            'LocalSocketGroup LocalSocketMode LogFacility LogFile OnAccessExcludePath '
            'OnAccessExcludeUname OnAccessIncludePath OnAccessMountPath PidFile PreludeAnalyzerName '
            'TCPAddr TemporaryDirectory User VirusEvent config-file copy cvdcertsdir datadir exclude-pua '
            'file-list include-pua log move pid ping prelude-analyzer-name tempdir '
        ),
        's': (
            'LogFileMaxSize MaxEmbeddedPE MaxFileSize MaxHTMLNoTags MaxHTMLNormalize MaxScanSize '
            'MaxScriptNormalize MaxZipTypeRcg OnAccessMaxFileSize PCREMaxFileSize StreamMaxLength '
            'max-embeddedpe max-filesize max-htmlnormalize max-htmlnotags max-scansize '
            'max-scriptnormalize max-ziptypercg pcre-max-filesize '
        ),
    },
    'freshclam': {
        'd': (
            'AllowSupplementaryGroups SafeBrowsing http-proxy log-verbose proxy-user '
        ),
        'b': (
            'Bytecode CompressLocalDatabase Debug FIPSCryptoHashLimits Foreground LogRotate LogSyslog '
            'LogTime LogVerbose ScriptedUpdates TestDatabases daemon debug fips-limits foreground help '
            'install-service list-mirrors log-rotate no-dns no-warnings quiet service-mode show-progress '
            'stdout uninstall-service verbose version '
        ),
        '-': (
            'CVDCertsDirectory DNSDatabaseInfo DatabaseCustomURL DatabaseDirectory DatabaseMirror '
            'DatabaseOwner ExcludeDatabase ExtraDatabase HTTPProxyPassword HTTPProxyServer '
            'HTTPProxyUsername HTTPUserAgent LocalIPAddress LogFacility NotifyClamd OnErrorExecute '
            'OnOutdatedExecute OnUpdateExecute PidFile PrivateMirror UpdateLogFile config-file '
            'cvdcertsdir daemon-notify datadir local-address log on-error-execute on-outdated-execute '
            'on-update-execute pid update-db user '
        ),
        'n': (
            'Checks ConnectTimeout HTTPProxyPort MaxAttempts ReceiveTimeout checks '
        ),
        's': (
            'LogFileMaxSize '
        ),
    },
}
CLAMAV_OPTIONS = {tool:{name:kind for kind,names in groups.items() for name in ''.join(names).split()}
                  for tool,groups in _CLAMAV_GROUPS.items()}


def _clamav_lstrip(raw):
    i=0
    while i<len(raw)-1 and raw[i] in b' \t':i+=1
    return raw[i:]


def parse_clamav_conf(data,tool):
    """Parse one clamd.conf or freshclam.conf as data, mirroring app/clamav_event_commands.parse.
    Nothing is executed. Text with NUL bytes yields parsed false and nothing else."""
    result={'parsed':False,'accepted':False,'error':None,'values':{},'redacted':False}
    if len(data)>1024*1024 or b'\x00' in data:return result
    result.update(parsed=True,accepted=True)
    known=CLAMAV_OPTIONS[tool];pos=0;line=0
    while pos<len(data):
        end=data.find(b'\n',pos,pos+CLAMAV_CHUNK);stop=end+1 if end!=-1 else min(pos+CLAMAV_CHUNK,len(data))
        buff=_clamav_lstrip(data[pos:stop]);pos=stop;line+=1
        if len(buff)<=2 or buff[:1]==b'#':continue
        reason=None
        if buff.startswith(b'Example'):reason='example_config'
        else:
            cut=re.search(rb'[ \t]',buff)
            arg=_clamav_lstrip(buff[cut.start()+1:]).rstrip(b' \t\n') if cut else b''
            if not arg:reason='missing_argument'
            elif arg[:1]==b'"':
                close=arg.rfind(b'"',1)
                if close==-1:reason='missing_closing_quote'
                else:
                    arg=arg[1:close]
                    if not arg:reason='empty_argument'
        if reason is None:
            name=buff[:cut.start()].decode('utf-8','backslashreplace');kind=known.get(name)
            if kind is None:reason='unknown_option'
            elif kind=='d':continue
            elif kind!='-' and not re.search(CLAMAV_REGEX.get(kind,kind),arg.decode('utf-8','backslashreplace'),re.IGNORECASE):
                reason='incorrect_argument_format'
            elif b'#' in arg:
                token=arg.lstrip(b'#').split(b'#',1)[0]
                if not token:reason='parser_crash'
                else:arg=token.rstrip(b' \t')
        if reason:
            result.update(accepted=False,error={'line':line,'reason':reason});return result
        if name in result['values'] or name not in CLAMAV_KEPT[tool]:continue
        value=_tcpw_escape(arg.decode('utf-8','backslashreplace'));redacted=False
        if name in CLAMAV_COMMANDS:
            value,redacted=redact_cron_command(value)
            result['redacted']=result['redacted'] or redacted
        result['values'][name]={'line':line,'value':value[:CLAMAV_VALUE_LIMIT if name not in CLAMAV_COMMANDS else CRON_COMMAND_LIMIT],
                                'truncated':len(value)>(CLAMAV_VALUE_LIMIT if name not in CLAMAV_COMMANDS else CRON_COMMAND_LIMIT),'redacted':redacted}
    return result


# LVM2 program settings (#1599): /etc/lvm/lvm.conf and /etc/lvm/lvmlocal.conf are parsed as data from
# the hashed bytes, exactly as app/lvm_commands.parse does (lvm2 2.03.16 libdm-config). Nothing is run.
# Only a reduced tree is stored: the global/* and dmeventd/* program settings, each top-level section's
# tags filter and the tags section (hosttags, tag subsections and their host_list/host_filter). Every
# other value is dropped. Command settings get best-effort redaction, and values over 512 characters are
# cut; both are flagged as inexact so the controller view is not complete.
LVM_FILES = ('/etc/lvm/lvm.conf','/etc/lvm/lvmlocal.conf')
LVM_SETTINGS = {'global':frozenset(('thin_check_executable','thin_dump_executable','thin_repair_executable',
                                    'cache_check_executable','cache_dump_executable','cache_repair_executable',
                                    'vdo_format_executable','fsadm_executable','lvmlockctl_kill_command','tags')),
                'dmeventd':frozenset(('executable','mirror_library','raid_library','snapshot_library','thin_library',
                                      'vdo_library','thin_command','vdo_command','tags'))}
LVM_COMMANDS = frozenset(('global/lvmlockctl_kill_command','dmeventd/thin_command','dmeventd/vdo_command'))
LVM_DEPTH = 64
LVM_VALUES = 64
LVM_TAGS = 64
LVM_SPACE = ' \t\n\v\f\r'
# Host-tag files (#1599 increment 4): toolcontext.c then reads /etc/lvm/lvm_<tag>.conf for each host tag.
# /etc/lvm is listed one level deep and only these names are captured; archive/, backup/, cache/,
# devices/ and profile/ are never walked. The root is built-in only while no custom path overlaps it,
# exactly like the PostgreSQL data root, so a saved custom /etc/lvm (or a path inside it) keeps its walk.
LVM_TAG_ROOT = '/etc/lvm'
# Package-database evidence for the LVM cascade files the walk hashed (#1599 increment 7): the same bounded
# dpkg-query -S/-W collection as request-key, classified by app/lvm_provenance. lvm.conf, lvmlocal.conf
# and at most 64 host-tag files (app/lvm_provenance.MAX_FILES).
LVM_DPKG_FILES = 66
# autofs (#1375 increment 10): /etc/auto.master, /etc/autofs.conf and /etc/default/autofs, the files
# app/autofs_provenance classifies. /etc/sysconfig/autofs is RPM-family and never queried.
AUTOFS_DPKG_PATHS = ('/etc/auto.master', '/etc/autofs.conf', '/etc/default/autofs')
AUTOFS_DPKG_FILES = len(AUTOFS_DPKG_PATHS)
# syslog-ng files (#1570 increment 11): every reduced file below /etc/syslog-ng and the two option files, with
# the same dpkg-query -S/-W collection, classified by app/syslog_ng_provenance (its MAX_FILES).
SYSLOG_NG_DPKG_FILES = 256
LVM_TAG_NAME = re.compile(r'lvm_([A-Za-z0-9._+-]+)\.conf')
LVM_TAG_FILES = 64


def lvm_tag_file(path):
    match=LVM_TAG_NAME.fullmatch(path[len(LVM_TAG_ROOT)+1:]) if path.startswith(LVM_TAG_ROOT+'/') else None
    return match is not None and not match.group(1).startswith('-') and match.group(1) not in ('.','..')


def lvm_package_evidence(digests,deadline):
    if _bridge().rpm_backend():
        return {'lvm_rpm':startup_file_rpm(digests,deadline,lvm_reads,LVM_DPKG_FILES)}
    return {'lvm_dpkg':dpkg_evidence(digests,deadline,LVM_DPKG_FILES)}


def lvm_reads(path):
    return path in LVM_FILES or lvm_tag_file(path)


def lvm_tag_listing(paths):
    """Whether built-in scope lists /etc/lvm: only alongside the built-in cascade files, and only while no
    saved custom path equals, contains or is inside it."""
    root=LVM_TAG_ROOT
    if not all(p in PERSISTENCE_FILES for p in LVM_FILES):return False
    return not any(v==root or v.startswith(root+'/') or root.startswith(v+'/') for v in paths if not promoted_custom_path(v))


class LvmParseError(Exception):
    def __init__(self,reason,line):
        super().__init__(reason);self.reason=reason;self.line=line


def _lvm_unescape(text):
    out=[];i=0
    while i<len(text):
        if text[i]=='\\' and i+1<len(text) and text[i+1] in '"\\':i+=1
        out.append(text[i]);i+=1
    return ''.join(out)


def _lvm_tokens(text):
    pos=0;line=1;end=len(text);prev=None
    simple={'{':'section_b','}':'section_e','[':'array_b',']':'array_e',',':'comma','=':'eq'}
    while True:
        while pos<end:
            ch=text[pos]
            if ch=='#':
                while pos<end and text[pos]!='\n':pos+=1
            elif ch in LVM_SPACE:
                if ch=='\n':line+=1
                pos+=1
            else:break
        if pos>=end:
            yield ('eof','',line);return
        values=prev in ('eq','array_b','comma');start=pos;ch=text[pos]
        if ch in simple:kind=simple[ch];pos+=1
        elif ch in '"\'':
            kind='escaped' if ch=='"' else 'string';pos+=1
            while pos<end and text[pos]!=ch:
                if ch=='"' and text[pos]=='\\' and pos+1<end:pos+=1
                pos+=1
            if pos>=end:raise LvmParseError('unterminated_string',line)
            pos+=1
        elif values and (ch.isdigit() or ch in '.+-') and ch.isascii():
            kind='float' if ch=='.' else 'int';pos+=1
            while pos<end:
                c=text[pos]
                if not (c.isascii() and c.isdigit()):
                    if c=='.' and kind!='float':kind='float';pos+=1;continue
                    break
                pos+=1
        else:
            kind='bare' if values else 'identifier'
            while pos<end and text[pos] not in LVM_SPACE and text[pos] not in '#={}':pos+=1
        raw=text[start:pos]
        yield (kind,raw,line)
        line+=raw.count('\n');prev=kind


def _lvm_node(key):
    return {'key':key,'value':None,'children':[]}


def _lvm_find(node,key):
    for child in node['children']:
        if child['key']==key:return child
    return None


def parse_lvm_tree(text):
    """Parse one LVM configuration file into a tree like app/lvm_commands.parse; raise LvmParseError."""
    tokens=_lvm_tokens(text);tok=[next(tokens)]
    def advance():tok[0]=next(tokens)
    def scalar():
        kind,raw,line=tok[0]
        if kind=='int':
            body=raw.lstrip('+-')
            try:value=int(raw,0) if body[:1]!='0' or len(body)==1 else int(raw,8)
            except ValueError:value=0
            advance();return ['int',value]
        if kind=='float':advance();return ['float',raw]
        if kind in ('string','escaped'):
            advance();body=raw[1:-1]
            return ['string',_lvm_unescape(body) if kind=='escaped' else body]
        if kind=='bare':advance();return ['string',raw]
        raise LvmParseError('expected_value',line)
    def find_or_make(parent,path):
        while True:
            path=path.lstrip('/');cut=path.find('/');seg=path if cut<0 else path[:cut]
            node=_lvm_find(parent,seg)
            if node is None:node=_lvm_node(seg);parent['children'].append(node)
            if cut<0:return node
            parent=node;path=path[cut:]
    def section(parent,depth):
        if depth>LVM_DEPTH:raise LvmParseError('nesting_limit',tok[0][2])
        kind,raw,line=tok[0]
        if kind=='escaped':key=_lvm_unescape(raw[1:-1])
        elif kind=='string':key=raw[1:-1]
        elif kind=='identifier':key=raw
        else:raise LvmParseError('unexpected_token',line)
        advance()
        if not key:raise LvmParseError('empty_section_identifier',line)
        node=find_or_make(parent,key)
        if tok[0][0]=='section_b':
            advance()
            while tok[0][0]!='section_e':section(node,depth+1)
            advance();return
        if tok[0][0]!='eq':raise LvmParseError('unexpected_token',tok[0][2])
        advance()
        if tok[0][0]=='array_b':
            advance();values=[]
            while tok[0][0]!='array_e':
                values.append(scalar())
                if tok[0][0]=='comma':advance()
            advance();node['value']=values or [['empty_array',None]]
        else:node['value']=[scalar()]
    root=_lvm_node('<root>')
    while tok[0][0]!='eof':section(root,0)
    return root


def parse_lvm_conf(data):
    """Reduce one hashed lvm.conf or lvmlocal.conf to the settings app/lvm_commands evaluates."""
    result={'parsed':False,'error':None,'sections':[],'inexact':[],'nodename':None}
    try:result['nodename']=os.uname().nodename[:255] or None
    except (AttributeError,OSError):pass
    if b'\x00' in data:result['error']={'reason':'nul_byte','line':None};return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']={'reason':'invalid_utf8','line':None};return result
    try:root=parse_lvm_tree(text)
    except LvmParseError as exc:result['error']={'reason':exc.reason,'line':exc.line};return result
    result['parsed']=True
    def kept(values,name):
        out=[]
        for kind,value in values[:LVM_VALUES]:
            # The contract reads only a number's type and whether it is zero, so bounding keeps every outcome:
            # integers clamp to signed 64 bits (sign and non-zero kept), and decimal text is cut to 64 characters.
            if kind=='int':value=max(-(1<<63),min((1<<63)-1,value))
            elif kind=='float':value=value[:64]
            elif kind=='string':
                if name in LVM_COMMANDS:
                    value,redacted=redact_cron_command(value)
                    if redacted and name not in result['inexact']:result['inexact'].append(name)
                if len(value)>CRON_COMMAND_LIMIT:
                    value=value[:CRON_COMMAND_LIMIT]
                    if name not in result['inexact']:result['inexact'].append(name)
            out.append([kind,value])
        if len(values)>LVM_VALUES and name not in result['inexact']:result['inexact'].append(name)
        return out
    for top in root['children']:
        # A node can hold both a value and children ("global = 1" then "global/x = ..."); merge reads the children.
        if top['key'] in LVM_SETTINGS:
            # A tags subsection (no value) still makes merge_config_tree skip the whole section.
            children=[{'key':c['key'],'values':kept(c['value'],top['key']+'/'+c['key']) if c['value'] is not None else None}
                      for c in top['children'] if c['key'] in LVM_SETTINGS[top['key']] and (c['value'] is not None or c['key']=='tags')]
            result['sections'].append({'key':top['key'],'values':children})
        elif top['key']=='tags':
            values=[{'key':c['key'],'values':kept(c['value'],'tags/'+c['key'])}
                    for c in top['children'] if c['value'] is not None and c['key']=='hosttags']
            tags=[];cut=set()
            for c in top['children']:
                if c['value'] is not None:continue
                key=c['key']
                if len(key)>255:
                    # A cut name is no longer the tag LVM uses; it is flagged, and dropped below if it collides.
                    key=key[:255]
                    if 'tags' not in result['inexact']:result['inexact'].append('tags')
                    cut.add(len(tags))
                tags.append({'key':key,'values':[{'key':s['key'],'values':kept(s['value'],'tags/'+key+'/'+s['key'])}
                                                 for s in c['children'] if s['value'] is not None and s['key'] in ('host_list','host_filter')]})
            exact={t['key'] for i,t in enumerate(tags) if i not in cut};seen=set();unique=[]
            for i,tag in enumerate(tags):
                if i in cut and (tag['key'] in exact or tag['key'] in seen):continue
                seen.add(tag['key']);unique.append(tag)
            tags=unique
            if len(tags)>LVM_TAGS:
                tags=tags[:LVM_TAGS]
                if 'tags' not in result['inexact']:result['inexact'].append('tags')
            result['sections'].append({'key':'tags','values':values,'tags':tags})
    result['inexact']=result['inexact'][:LVM_VALUES]
    return result

# rsnapshot configuration (#1530): /etc/rsnapshot.conf is split, from the hashed bytes, into the logical lines
# rsnapshot 1.4.5 parse_config_file() reads (comments, blank lines, continuation joining, tab-separated fields and
# the final-"0" stop), exactly as app/rsnapshot_commands does. Nothing is run and no include_conf file is opened.
# Only the directives that make rsnapshot run programs, plus snapshot_root and backup sources the contract checks and
# the retain/interval/sync_first lines that decide which level a cron job runs, keep their values; every other directive keeps its name and whether it had a value. Command fields get the cron
# best-effort redaction and fields are cut to 512 characters; both are flagged as inexact by line number.
RSNAPSHOT_CONF = '/etc/rsnapshot.conf'
RSNAPSHOT_COMMANDS = frozenset(('include_conf','cmd_preexec','cmd_postexec','backup_script','backup_exec'))
RSNAPSHOT_KEPT = RSNAPSHOT_COMMANDS|frozenset(('cmd_rsync','cmd_ssh','cmd_cp','cmd_rm','cmd_logger','cmd_du',
                                              'cmd_rsnapshot_diff','linux_lvm_cmd_lvcreate','linux_lvm_cmd_lvremove',
                                              'linux_lvm_cmd_mount','linux_lvm_cmd_umount','snapshot_root','backup',
                                              'retain','interval','sync_first'))
RSNAPSHOT_STATEMENTS = 1024
RSNAPSHOT_NAME_LIMIT = 120
RSNAPSHOT_SPACE = ' \t\n\r\f\v'


def parse_rsnapshot_conf(data,known=None):
    """Reduce the hashed /etc/rsnapshot.conf to the logical lines app/rsnapshot_commands evaluates. With ``known``
    (included files), a directive name outside it, or a line with no tab, is masked as RSNAPSHOT_MASKED."""
    result={'parsed':False,'error':None,'statements':[],'inexact':[],'truncated':False}
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    result['parsed']=True
    parts=text.split('\n');configs=[p+'\n' for p in parts[:-1]]
    if parts[-1]:configs.append(parts[-1])
    def field(value,line,command):
        out=value
        if command:out,redacted=redact_cron_command(out)
        else:redacted=False
        if len(out)>CRON_COMMAND_LIMIT:out=out[:CRON_COMMAND_LIMIT];redacted=True
        if redacted and line not in result['inexact']:result['inexact'].append(line)
        return out
    i=0
    while i<len(configs) and configs[i] and configs[i]!='0':
        line=configs[i][:-1] if configs[i].endswith('\n') else configs[i];i+=1;first=i
        if line.startswith('#') or not re.search(r'\S',line):continue
        while i<len(configs) and re.match(r'[\t ]+\S',configs[i]):
            line=line+'\t'+configs[i].strip(RSNAPSHOT_SPACE);i+=1
        if len(result['statements'])>=RSNAPSHOT_STATEMENTS:result['truncated']=True;break
        fields=re.split(r'\t+',line,maxsplit=3);var=fields[0]
        if known is not None and (len(fields)==1 or var not in known):
            values=[] if len(fields)==1 else None;var=RSNAPSHOT_MASKED
            if first not in result['inexact']:result['inexact'].append(first)
        elif len(fields)==1:
            # No tab: rsnapshot rejects the line. Keep the (redacted, bounded) text it names in its error.
            values=[];var=field(var,first,True)
        elif var in RSNAPSHOT_KEPT:
            values=[field(v,first,var in RSNAPSHOT_COMMANDS) for v in fields[1:]]
            if var=='backup':values=values[:2]
        else:
            values=None
        if len(var)>RSNAPSHOT_NAME_LIMIT:
            var=var[:RSNAPSHOT_NAME_LIMIT]
            if first not in result['inexact']:result['inexact'].append(first)
        result['statements'].append({'line':first,'end':i,'directive':var,'values':values})
    return result

# fail2ban jails (#1263 increment 3): each jail-family file (/etc/fail2ban/*.conf|*.local and jail.d/*.conf|*.local)
# is parsed, from the hashed bytes, with the standard library parser and the options fail2ban 1.0.2 uses (inline ';'
# comments, strict, no interpolation). Nothing is run and no include is followed. After the walk only the keys
# app/fail2ban_jails reads (FAIL2BAN_READ) and every key their values interpolate (%(name)s, %(section/name)s) are
# reported, across all files; every other key is withheld and counted. A reported key whose name looks like a
# secret has its value replaced with None, so passwords and tokens never leave the server.
FAIL2BAN_DIR = '/etc/fail2ban'
FAIL2BAN_JAIL_D = FAIL2BAN_DIR + '/jail.d'
FAIL2BAN_READ = frozenset(('before', 'after', 'enabled', 'backend', 'maxretry', 'maxmatches', 'findtime', 'bantime',
                           'bantime.increment', 'bantime.factor', 'bantime.formula', 'bantime.multipliers',
                           'bantime.maxtime', 'bantime.rndtime', 'bantime.overalljails', 'ignorecommand', 'ignoreself',
                           'ignoreip', 'ignorecache', 'filter', 'logtimezone', 'logencoding', 'logpath', 'action',
                           'usedns', 'prefregex', 'ignoreregex', 'failregex', 'maxlines', 'datepattern', 'journalmatch'))
FAIL2BAN_SECRET = re.compile(r'pass|secret|token|api[_.-]?key|credential|private', re.I)
FAIL2BAN_REFERENCE = re.compile(r'%\(([^)]*)\)s')
FAIL2BAN_KEY = re.compile(r'[^\s=:\[\]#;]+')
FAIL2BAN_SECTION = re.compile(r'[^\x00-\x1f\x7f\[\]]+')
FAIL2BAN_SECTION_LIMIT = 512
FAIL2BAN_VALUE_LIMIT = 8192
FAIL2BAN_REPORTED_LIMIT = 4096


def fail2ban_reads(path):
    directory, _, name = path.rpartition('/')
    return directory in (FAIL2BAN_DIR, FAIL2BAN_JAIL_D) and name.endswith(('.conf', '.local'))


def parse_fail2ban_ini(data):
    """Parse one jail-family file as fail2ban's ConfigParser reads it; keys are reduced later (fail2ban_finalize)."""
    import configparser
    def failed(error):return {'parsed': False, 'error': error, 'sections': [], 'withheld': 0}
    if b'\0' in data:return failed('nul_byte')
    try:text = data.decode('utf-8')
    except UnicodeDecodeError:return failed('invalid_utf8')
    parser = configparser.RawConfigParser(inline_comment_prefixes=(';',))
    try:parser.read_string(text.replace('\r\n', '\n').replace('\r', '\n'))
    except configparser.Error:return failed('parse_error')
    sections = [('DEFAULT', parser.defaults())] if parser.defaults() else []
    sections += [(name, parser._sections[name]) for name in parser.sections()]
    if len(sections) > FAIL2BAN_SECTION_LIMIT:return failed('too_large')
    for name, keys in sections:
        if not FAIL2BAN_SECTION.fullmatch(name) or name != name.strip() or re.search(r'\s;', name):
            return failed('unsupported_section')
        if any(not isinstance(v, str) or len(v) > FAIL2BAN_VALUE_LIMIT for v in keys.values()):return failed('too_large')
    return {'parsed': True, 'error': None, 'sections': [[name, [[k, v] for k, v in keys.items()]] for name, keys in sections],
            'withheld': 0}


def fail2ban_config_mode(argv, roots=None):
    """Never expose command lines or trust them to add filesystem roots."""
    for index in (0, 1):
        if index < len(argv) and argv[index] in (b'/usr/bin/fail2ban-server', b'/usr/local/bin/fail2ban-server',
                                                 b'/usr/sbin/fail2ban-server', b'fail2ban-server'):
            args = argv[index+1:]
            break
    else:
        return 'unknown'
    options = []
    for i, arg in enumerate(args):
        if arg == b'-c':
            if i+1 >= len(args) or not args[i+1] or args[i+1].startswith(b'-'):
                return 'unknown'
            options.append(args[i+1])
        elif arg.startswith(b'-c'):
            options.append(arg[2:])
        elif arg.startswith(b'--conf') or re.match(rb'^-[a-zA-Z]+c', arg):
            return 'unknown'
    if len(options) > 1:
        return 'unknown'
    if options and options[0].rstrip(b'/') != b'/etc/fail2ban':
        if roots is not None:
            roots.add(os.fsdecode(options[0].rstrip(b'/')))
        return 'alternate'
    return 'standard'


def fail2ban_process(deadline, roots=None):
    stop = min(deadline, time.monotonic() + .25)
    modes = set()
    limited = False
    try:
        with os.scandir('/proc') as entries:
            for index, item in enumerate(entries):
                if index >= 2048 or time.monotonic() >= stop:
                    limited = True
                    break
                if not item.name.isdecimal():
                    continue
                root = '/proc/' + item.name
                try:
                    with open(root + '/comm', 'rb') as stream:
                        if stream.read(32).rstrip(b'\n') != b'fail2ban-server':
                            continue
                    with open(root + '/cmdline', 'rb') as stream:
                        data = stream.read(8193)
                    if len(data) > 8192 or not data.endswith(b'\0'):
                        limited = True
                        continue
                    modes.add(fail2ban_config_mode(data[:-1].split(b'\0'), roots))
                except FileNotFoundError:
                    continue
                except OSError:
                    limited = True
    except OSError:
        limited = True
    if 'alternate' in modes:
        return 'mixed' if 'standard' in modes else 'alternate'
    if 'unknown' in modes or limited:
        return 'unknown'
    return 'standard' if modes else 'not_seen'


def dbus_rpm(paths, deadline):
    # Restrict RPM file selection to simple, captured service paths. Never forward
    # glob expressions, macro syntax, arbitrary query formats or package scripts.
    stop = min(deadline,time.monotonic()+4)
    owners = {}
    for path in sorted(paths)[:32]:
        if stop-time.monotonic()<1:
            break
        if startup_package_group(path)!='dbus' or not re.fullmatch(r'[a-zA-Z0-9_./+-]+',path):
            continue
        try:
            out, err, code = _bridge().bounded(
                ['rpm','--noplugins','-qf','--qf','[%{FILENAMES}\t%{=FILEDIGESTALGO}\t%{FILEDIGESTS}\n]',
                 '--',path], timeout=min(2,stop-time.monotonic()),limit=131072,
                allowed_codes=(0,1),return_status=True)
            if err or code or not out.endswith('\n'):
                continue
            matches = [line.split('\t') for line in out.splitlines() if line.startswith(path+'\t')]
            if len(matches)==1 and len(matches[0])==3:
                _, algo, digest = matches[0]
                owners[path]=digest if algo=='8' and re.fullmatch('[0-9a-f]{64}',digest) else None
        except Exception:
            break
    return owners


def fail2ban_rpm(paths, deadline):
    return startup_rpm_package('fail2ban-server', paths, deadline)


def startup_rpm_package(name, paths, deadline):
    """Only return local package evidence for already hashed configuration files."""
    remaining = deadline-time.monotonic()
    if remaining < 1 or len(paths) > 512:
        return None
    try:
        out, err, code = _bridge().bounded(
            ['rpm', '--noplugins', '-q', '--qf', '%{NAME}\t%{FILEDIGESTALGO}\n[%{FILENAMES}\t%{FILEDIGESTS}\n]',
             '--', name], timeout=min(3, remaining), limit=262144,
            allowed_codes=(0, 1), return_status=True)
        lines = out.splitlines()
        if code or err or not lines or not out.endswith('\n'):
            return None
        package, sep, algo = lines[0].partition('\t')
        if package != name or not sep:
            return None
        records = {}
        for line in lines[1:]:
            path, sep, digest = line.partition('\t')
            if not sep or not path.startswith('/') or path in records:
                return None
            if path in paths:
                records[path] = digest if algo == '8' and re.fullmatch('[0-9a-f]{64}', digest) else None
        return records
    except Exception:
        return None


def fail2ban_action_path(path):
    return bool(re.fullmatch(r'/etc/fail2ban/action\.d/(?:[^/]+\.d/)?[^/]+\.(?:conf|local)', path))


def fail2ban_support_path(path):
    return bool(re.fullmatch(r'/etc/fail2ban/(?:filter\.d/(?:[^/]+\.d/)?[^/]+|fail2ban(?:\.d/[^/]+)?)\.(?:conf|local)', path))


def reduce_fail2ban_action(data, *, support=False):
    """Keep action configuration only. Refuse a sensitive definition as a unit."""
    report = parse_fail2ban_ini(data)
    if not report['parsed']:
        return report
    def refuse(error):
        return {'parsed': False, 'error': error, 'sections': [], 'withheld': 0}
    count = 0
    extra = ('Thread', 'lt_journal', 'lt_file', 'lt_short', 'lt_rfc5424', 'L_catalina', 'L_webapp') if support else ()
    for name, keys in report['sections']:
        if name not in extra and name not in ('Definition', 'Init', 'INCLUDES', 'DEFAULT', 'ipt_oneport', 'ipt_multiport',
                         'ipt_allports', 'ipstype_ipset', 'ipstype_firewalld') and not re.fullmatch(
                r'(?:Definition|Init)\?family=inet6?', name):
            return refuse('unsupported_section')
        for k, value in keys:
            count += 1
            if count > 256:
                return refuse('too_large')
            if not FAIL2BAN_KEY.fullmatch(k):
                return refuse('unsupported_key')
            if (FAIL2BAN_SECRET.search(k) or redact_cron_command(value)[1]
                    or re.search(r'(?i)(?:password|token|secret|api[_.-]?key|authorization)\s*[:=]|://[^/\s]*@', value)):
                return refuse('value_redacted')
    return report


def fail2ban_references(value):
    """Option names a value interpolates, as BasicInterpolation and fail2ban's %(section/option)s mapping read them."""
    names = set()
    for ref in FAIL2BAN_REFERENCE.findall(value):
        names.add(ref.lower())
        if '/' in ref:names.add(ref.split('/', 1)[1].lower())
    return names


def fail2ban_finalize(reports):
    """Keep FAIL2BAN_READ and their interpolation closure across all reduced files; withhold and count the rest."""
    parsed = [r for r in reports if r['parsed']]
    values = [(k, v) for r in parsed for _, keys in r['sections'] for k, v in keys]
    needed = set(FAIL2BAN_READ);pending = list(needed)
    by_name = {}
    for k, v in values:by_name.setdefault(k, []).append(v)
    while pending:
        for v in by_name.get(pending.pop(), ()):
            for name in fail2ban_references(v) - needed:
                needed.add(name);pending.append(name)
    total = 0
    for report in parsed:
        sections = []
        for name, keys in report['sections']:
            kept = []
            for k, v in keys:
                if k not in needed:report['withheld'] += 1;continue
                kept.append([k, None if FAIL2BAN_SECRET.search(k) else v])
            sections.append([name, kept])
        total += sum(len(keys) for _, keys in sections)
        if any(not FAIL2BAN_KEY.fullmatch(k) for _, keys in sections for k, _ in keys):
            report.update(parsed=False, error='unsupported_key', sections=[], withheld=0);continue
        report['sections'] = sections
    if total > FAIL2BAN_REPORTED_LIMIT:
        for report in parsed:report.update(parsed=False, error='too_large', sections=[], withheld=0)


# rsnapshot include_conf files (#1530 increment 6). For each include_conf line of /etc/rsnapshot.conf whose value
# is an exact (not redacted or cut), normalised absolute path below /etc, the agent opens that one file read-only
# (every ancestor and the file itself with O_NOFOLLOW, identity re-checked, 1 MiB limit) and reduces it with
# parse_rsnapshot_conf. Included files are read one level deep only: an include_conf inside an included file is
# reported but not opened. Nothing is run, so backtick includes stay commands. Because an include can name any file
# below /etc, every directive name rsnapshot 1.4.5 does not know, and the whole text of a line with no tab, is
# replaced by the fixed marker "unknown_directive" and flagged as inexact. rsnapshot rejects such a line either way,
# so the verdict is unchanged, and a file such as /etc/shadow named by mistake never leaves the server.
RSNAPSHOT_INCLUDES = 16
RSNAPSHOT_INCLUDE_ROOT = '/etc/'
RSNAPSHOT_MASKED = 'unknown_directive'
RSNAPSHOT_KNOWN = RSNAPSHOT_KEPT|frozenset(('config_version','no_create_root','link_dest','verbose','loglevel','logfile',
                                            'lockfile','stop_on_stale_lockfile','rsync_short_args','rsync_long_args',
                                            'ssh_args','du_args','one_fs','include','exclude','include_file',
                                            'exclude_file','use_lazy_deletes','rsync_numtries',
                                            'linux_lvm_snapshotsize','linux_lvm_snapshotname','linux_lvm_vgpath',
                                            'linux_lvm_mountpath'))
RSNAPSHOT_INCLUDE_STATES = ('regular','absent','not_regular','unknown')


def rsnapshot_timers(deadline):
    """Only loaded timers and rsnapshot-named services. No raw property values in failures."""
    left=deadline-time.monotonic()
    if left<1:return None
    keys='Id,Triggers,ActiveState,LoadState,ExecStart,User,RootDirectory,RootImage,DynamicUser'
    try:
        out,err,code=_bridge().bounded(['/usr/bin/systemctl','show','--no-pager','--all',
            '--property='+keys,'--','*.timer','rsnapshot*.service'],timeout=min(2,left),limit=65536,
            stdin=subprocess.DEVNULL,return_status=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        if code or err or not out.strip() or len(out)>65536:return None
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired):return None
    units={}
    for block in out.strip().split('\n\n'):
        props={}
        for line in block.splitlines():
            key,sep,value=line.partition('=')
            if not sep or key not in keys.split(',') or key in props:return None
            props[key]=value
        name=props.get('Id')
        if not name or name in units:return None
        units[name]=props
    rows=[]
    for name,timer in sorted(units.items()):
        if not re.fullmatch(r'[a-zA-Z0-9_@.:-][a-zA-Z0-9_@.:-]{0,180}\.timer',name):continue
        service=timer.get('Triggers','')
        if not re.fullmatch(r'rsnapshot[A-Za-z0-9_@.:-]{0,180}\.service',service):continue
        if len(rows)>=16:return None
        target=units.get(service,{})
        row={'timer':name,'service':service,'active':None,'level':None,'account':None}
        rows.append(row)
        if timer.get('LoadState')!='loaded':continue
        row['active']={'active':True,'inactive':False,'failed':False}.get(timer.get('ActiveState'))
        if (target.get('LoadState')!='loaded' or target.get('RootDirectory') not in ('','/')
                or target.get('RootImage')!='' or target.get('DynamicUser')!='no'):continue
        command=re.fullmatch(r'\{ path=(/usr/(?:local/)?bin/rsnapshot) ; argv\[\]=\1 ([A-Za-z0-9_]{1,32}) ; '
                             r'ignore_errors=no ; [^{}]+\}',target.get('ExecStart',''))
        if not command:continue
        row['level']=command[2]
        user=target.get('User')
        if user in ('','root','0'):row['account']='root'
        elif user and re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,31}',user):row['account']=user
    return rows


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


def rsnapshot_alternates(report,deadline):
    observed=[]
    graphs={}
    remaining=RSNAPSHOT_INCLUDES
    for path in rsnapshot_alternate_paths(report['entries']):
        state,parsed=read_rsnapshot_include(path,deadline)
        item={'path':path,'state':state,'rsnapshot':parsed}
        observed.append(item)
        if parsed and remaining:
            children=rsnapshot_nested([item],deadline,root=path,limit=remaining+1)
            if children:
                graphs[path]=children
                remaining-=len(children)
    if observed:report['rsnapshot_alternates']=observed
    if graphs:report['rsnapshot_alternate_includes']=graphs


def rsnapshot_package(report,digest,deadline):
    startup_config_package(report,'rsnapshot',RSNAPSHOT_CONF,digest,deadline)


def startup_config_package(report,name,path,digest,deadline):
    if not digest or time.monotonic()>=deadline:return
    rpm=_bridge().rpm_backend()
    files={path:digest}
    evidence=startup_file_rpm(files,deadline,files.__contains__,1) if rpm else dpkg_evidence(files,deadline,1)
    report[name+'_package']={'backend':'rpm' if rpm else 'dpkg','packages':evidence}


def rsnapshot_include_path(value):
    """The include_conf value as a path the agent may open, or None when it is outside the collected scope."""
    if not isinstance(value,str) or not value.startswith(RSNAPSHOT_INCLUDE_ROOT) or len(value)>4096 or '\x00' in value:return None
    parts=value.split('/')[1:]
    if len(parts)<2 or any(p in ('','.','..') for p in parts):return None
    return value


def read_rsnapshot_include(value,deadline):
    """Read one include_conf file without following any symlink: (state, reduced report or None)."""
    path=Path(value);fd=None
    if time.monotonic()>deadline:return 'unknown',None
    try:
        with scan_root(path.parent) as parent:
            before=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if stat.S_ISLNK(before.st_mode):return 'unknown',None
            if not stat.S_ISREG(before.st_mode):return 'not_regular',None
            if before.st_size>1024*1024:return 'unknown',None
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            opened=os.fstat(fd)
            if (before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino):return 'unknown',None
            content=bytearray()
            bounded_fd_sha256(fd,1024*1024,TimeoutError,'rsnapshot include read budget exhausted',deadline=deadline,sink=content.extend)
            after=os.fstat(fd)
            if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):return 'unknown',None
    except FileNotFoundError:return 'absent',None
    except (OSError,ValueError,TimeoutError):return 'unknown',None
    finally:
        if fd is not None:os.close(fd)
    report=parse_rsnapshot_conf(bytes(content),known=RSNAPSHOT_KNOWN)
    if not report['parsed']:return 'unknown',None
    return 'regular',report


def rsnapshot_includes(report,deadline):
    """The include_conf files of a parsed /etc/rsnapshot.conf report, read one level deep, in first-use order."""
    out=[];seen=set()
    if not report.get('parsed'):return out
    for item in report['statements']:
        if item['directive']!='include_conf' or not item['values'] or item['line'] in report['inexact']:continue
        path=rsnapshot_include_path(item['values'][0])
        if path is None or path in seen:continue
        seen.add(path)
        if len(out)>=RSNAPSHOT_INCLUDES:break
        state,included=read_rsnapshot_include(path,deadline)
        out.append({'path':path,'state':state,'rsnapshot':included})
    return out

def rsnapshot_nested(direct,deadline,*,root=RSNAPSHOT_CONF,limit=RSNAPSHOT_INCLUDES):
    """Collect only exact references, breadth first, within the original shared file budget."""
    queue=list(direct)
    seen={root,*(item['path'] for item in direct)}
    for item in queue:
        report=item['rsnapshot']
        if not report:continue
        inexact=set(report['inexact'])
        for statement in report['statements']:
            if len(queue)>=limit:return queue[len(direct):]
            if statement['directive']!='include_conf' or statement['line'] in inexact or not statement['values']:continue
            path=rsnapshot_include_path(statement['values'][0])
            if path is None or path in seen:continue
            seen.add(path)
            state,child=read_rsnapshot_include(path,deadline)
            queue.append({'path':path,'state':state,'rsnapshot':child})
    return queue[len(direct):]


# System git configuration (#1535): /etc/gitconfig is parsed, from the hashed bytes, with a copy of the git 2.43
# config.c rules app/git_system_config.parse_config follows. Nothing is run, no include is opened and no command
# is looked up. Only entries whose values app/git_system_config reads (aliases, pagers, editors, helpers, hooks,
# drivers, gpg programs, include paths and protocol.allow) are reported; every other entry is only counted, so
# values such as http.extraHeader never leave the server. Values and subsections get the cron best-effort
# redaction plus URL userinfo removal and are cut to 512 characters; both are flagged as inexact by line.
GIT_SYSTEM_CONFIG = '/etc/gitconfig'
GIT_CONFIG_TEXT_LIMIT = 262144
GIT_CONFIG_ENTRY_LIMIT = 8192
GIT_CONFIG_REPORTED = 1024
GIT_CONFIG_SPACE = ' \t\n\r'
GIT_CONFIG_SIMPLE = frozenset(('core.pager','core.editor','sequence.editor','core.sshcommand','core.askpass',
                               'core.gitproxy','core.fsmonitor','diff.external','interactive.difffilter',
                               'gpg.program','gpg.openpgp.program','gpg.x509.program','gpg.ssh.program',
                               'gpg.ssh.defaultkeycommand','uploadpack.packobjectshook','web.browser',
                               'core.hookspath','include.path','protocol.allow','protocol.ext.allow'))
GIT_CONFIG_DRIVERS = frozenset((('diff','command'),('diff','textconv'),('filter','clean'),('filter','smudge'),
                                ('filter','process'),('merge','driver'),('difftool','cmd'),('mergetool','cmd'),
                                ('browser','cmd')))
# Everything from :// to the last @ in the value is withheld, even when '/' or white space means git would not
# read it as userinfo: an administrator may still have typed a real password there (#1795 review).
def git_config_mask_userinfo(value):
    """Withhold value[first '://' + 3 : last '@'], in linear time; unchanged when no '@' follows a '://'."""
    start=value.find('://');end=value.rfind('@')
    if start<0 or end<start+3:return value
    return value[:start+3]+'[REDACTED]'+value[end:]


class _GitConfigError(Exception):
    pass


def _git_config_entries(text,verbatim):
    """git 2.43 config.c over one file: [(line, section, subsection, key, value)], or _GitConfigError(line, reason)."""
    text=text[1:] if text.startswith('﻿') else text
    state={'pos':0,'line':1,'eof':False}
    def nxt():
        if state['pos']>=len(text):state['eof']=True;return '\n'
        c=text[state['pos']];state['pos']+=1
        if c=='\r' and text[state['pos']:state['pos']+1]=='\n':c='\n';state['pos']+=1
        if c=='\n':state['line']+=1
        return c
    def value():
        out=[];space=[];quote=comment=False;start=state['line']
        while True:
            c=nxt()
            if c=='\n':
                if quote:raise _GitConfigError(start,'unterminated_quote')
                return ''.join(out)
            if comment:continue
            if c in GIT_CONFIG_SPACE and not quote:
                if out:space.append(c if verbatim else ' ')
                continue
            if not quote and c in ';#':comment=True;continue
            out.extend(space);space=[]
            if c=='\\':
                c=nxt()
                if c=='\n':continue
                mapped={'t':'\t','b':'\b','n':'\n','\\':'\\','"':'"'}.get(c)
                if mapped is None:raise _GitConfigError(state['line'],'invalid_escape')
                out.append(mapped);continue
            if c=='"':quote=not quote;continue
            out.append(c)
    def header():
        name=[]
        while True:
            c=nxt()
            if state['eof']:raise _GitConfigError(state['line'],'unterminated_section')
            if c in GIT_CONFIG_SPACE:break
            if c==']':return ''.join(name),None
            if not (c.isascii() and (c.isalnum() or c in '-.')):raise _GitConfigError(state['line'],'invalid_section')
            name.append(c.lower())
        c=nxt()
        while c in ' \t':c=nxt()
        if c!='"':raise _GitConfigError(state['line'],'invalid_section')
        sub=[]
        while True:
            c=nxt()
            if c=='\n':raise _GitConfigError(state['line']-1,'invalid_subsection')
            if c=='"':break
            if c=='\\':
                c=nxt()
                if c=='\n':raise _GitConfigError(state['line']-1,'invalid_subsection')
            sub.append(c)
        if nxt()!=']':raise _GitConfigError(state['line'],'invalid_section')
        return ''.join(name),''.join(sub)
    entries=[];section=subsection=None;comment=False
    while True:
        c=nxt()
        if c=='\n':
            if state['eof']:return entries
            comment=False;continue
        if comment or c in GIT_CONFIG_SPACE:continue
        if c in '#;':comment=True;continue
        if c=='[':
            section,subsection=header()
            if not section:raise _GitConfigError(state['line'],'invalid_section')
            if subsection is None and '.' in section:section,_,subsection=section.partition('.')
            continue
        if not (c.isascii() and c.isalpha()):raise _GitConfigError(state['line'],'invalid_key')
        line=state['line'];key=[c.lower()]
        while True:
            c=nxt()
            if state['eof'] or not (c.isascii() and (c.isalnum() or c=='-')):break
            key.append(c.lower())
        while c in ' \t':c=nxt()
        found=None
        if c!='\n':
            if c!='=':raise _GitConfigError(line,'invalid_key_line')
            found=value()
        entries.append((line,section,subsection,''.join(key),found))
        if len(entries)>GIT_CONFIG_ENTRY_LIMIT:raise _GitConfigError(line,'too_many_entries')


def git_config_retained(section,subsection,key):
    """Mirror of app/git_system_config.retained: whether the contract reads this entry."""
    if '.'.join(p for p in (section,subsection,key) if p is not None) in GIT_CONFIG_SIMPLE:return True
    if section=='includeif':return key=='path' and subsection is not None
    if section in ('alias','credential'):return section=='alias' or key=='helper'
    if section=='pager':return subsection is None
    if section=='hook':return key=='command'
    return (section,key) in GIT_CONFIG_DRIVERS and subsection is not None


def parse_git_system_config(data):
    """Reduce the hashed /etc/gitconfig to the entries app/git_system_config evaluates."""
    result={'parsed':False,'error':None,'syntax_error':None,'entries':[],'withheld':0,'inexact':[],
            'whitespace_dependent':[],'truncated':False}
    if len(data)>GIT_CONFIG_TEXT_LIMIT:result['error']='over_limit';return result
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    result['parsed']=True
    try:
        entries=_git_config_entries(text,False);verbatim=_git_config_entries(text,True)
    except _GitConfigError as exc:
        result['syntax_error']={'line':exc.args[0],'reason':exc.args[1]};return result
    def bounded(value,line,command):
        if value is None:return None
        out=git_config_mask_userinfo(value)
        if command:out=redact_cron_command(out)[0]
        if len(out)>CRON_COMMAND_LIMIT:out=out[:CRON_COMMAND_LIMIT]
        if out!=value and line not in result['inexact']:result['inexact'].append(line)
        return out
    for (line,section,subsection,key,value),other in zip(entries,verbatim):
        if not git_config_retained(section,subsection,key):result['withheld']+=1;continue
        if len(result['entries'])>=GIT_CONFIG_REPORTED:result['truncated']=True;break
        if other[4]!=value and line not in result['whitespace_dependent']:result['whitespace_dependent'].append(line)
        path_value=key=='path' or section=='protocol'
        result['entries'].append({'line':line,'section':section,'subsection':bounded(subsection,line,False),'key':key,
                                  'value':bounded(value,line,not path_value)})
    result['inexact']=result['inexact'][:GIT_CONFIG_REPORTED]
    result['whitespace_dependent']=result['whitespace_dependent'][:GIT_CONFIG_REPORTED]
    return result

# Files /etc/gitconfig includes (#1535 increment 4). For each include.path entry, and each includeIf.<condition>.path
# entry whose condition git knows, whose value is exact (not redacted, cut or whitespace dependent) and resolves,
# relative to the including file, to an already normalised absolute path below /etc, the agent opens that one file
# read-only (every ancestor and the file itself with O_NOFOLLOW, identity re-checked, 1 MiB limit) and reduces it
# with parse_git_system_config, so only the entries app/git_system_config reads leave the server. Includes inside
# included files are followed the same way, depth first in the order git reads them, up to git's nesting depth of
# 10 and GIT_CONFIG_INCLUDES files in all; each path is read once. ~/ and %(prefix)/ paths, paths outside /etc or
# with . or .. parts, and symlinks are never opened. Nothing is run and no condition is evaluated.
GIT_CONFIG_INCLUDES = 16
GIT_CONFIG_INCLUDE_DEPTH = 10
GIT_CONFIG_INCLUDE_ROOT = '/etc/'
GIT_CONFIG_INCLUDE_CONDITIONS = ('gitdir:','gitdir/i:','onbranch:','hasconfig:remote.*.url:')


def git_config_include_target(value,base):
    """The include path git would open from ``base``, when the agent may open it; otherwise None."""
    if not isinstance(value,str) or not value or '\x00' in value or len(value)>4096:return None
    if value.startswith('~') or value.startswith('%(prefix)/'):return None
    path=value if value.startswith('/') else base.rsplit('/',1)[0]+'/'+value
    if not path.startswith(GIT_CONFIG_INCLUDE_ROOT):return None
    parts=path.split('/')[1:]
    if len(parts)<2 or any(p in ('','.','..') for p in parts):return None
    return path


def git_config_include_values(report):
    """The include values of one parsed report that the agent may follow, in file order."""
    if not report or not report.get('parsed') or report.get('syntax_error') is not None:return
    skip=set(report['inexact'])|set(report['whitespace_dependent'])
    for item in report['entries']:
        if item['key']!='path' or item['value'] is None or item['line'] in skip:continue
        if item['section']=='include' and item['subsection'] is None:yield item['value']
        elif item['section']=='includeif' and item['subsection'] is not None and item['subsection'].startswith(GIT_CONFIG_INCLUDE_CONDITIONS):
            yield item['value']


def read_git_config_include(value,deadline):
    """Read one included git configuration file without following any symlink: (state, reduced report or None)."""
    path=Path(value);fd=None
    if time.monotonic()>deadline:return 'unknown',None
    try:
        with scan_root(path.parent) as parent:
            before=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if stat.S_ISLNK(before.st_mode):return 'unknown',None
            if not stat.S_ISREG(before.st_mode):return 'not_regular',None
            if before.st_size>1024*1024:return 'unknown',None
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            opened=os.fstat(fd)
            if (before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino):return 'unknown',None
            content=bytearray()
            bounded_fd_sha256(fd,1024*1024,TimeoutError,'git include read budget exhausted',deadline=deadline,sink=content.extend)
            after=os.fstat(fd)
            if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):return 'unknown',None
    except FileNotFoundError:return 'absent',None
    except (OSError,ValueError,TimeoutError):return 'unknown',None
    finally:
        if fd is not None:os.close(fd)
    return 'regular',parse_git_system_config(bytes(content))


def git_config_includes(report,deadline,read=read_git_config_include):
    """The files a parsed /etc/gitconfig report includes, depth first in git's reading order and bounded."""
    out=[];seen={GIT_SYSTEM_CONFIG}
    def walk(current,base,depth):
        if depth>=GIT_CONFIG_INCLUDE_DEPTH:return
        for value in git_config_include_values(current):
            path=git_config_include_target(value,base)
            if path is None or path in seen:continue
            if len(out)>=GIT_CONFIG_INCLUDES:return
            seen.add(path)
            state,included=read(path,deadline)
            out.append({'path':path,'state':state,'git_config':included})
            if included is not None:walk(included,path,depth+1)
    walk(report,GIT_SYSTEM_CONFIG,0)
    return out

# Squid configuration (#1519): /etc/squid/squid.conf and every other regular file under /etc/squid (which squid
# reads when an include names it) is split, from the hashed bytes, into the logical lines Squid 6.10
# parseOneConfigFile() reads (first-CR cut, leading white space, # comments, trailing-backslash continuation,
# trailing white space and the 8 KiB fgets line), exactly as app/squid_helpers does. Nothing is run, no glob is
# expanded and no file outside the inventory walk is opened; the controller resolves includes from the inventory. Only the lines app/squid_helpers acts on keep their text: if/else/endif, include,
# the url_rewrite/store_id/auth_param/external_acl_type helper lines, cache_effective_user/group and
# configuration_includes_quoted_values. Helper directives outside the contract keep only their name (and the macros
# they use). Any other
# line is dropped, except that a dropped line using a per-process macro is reported without text, because squid
# substitutes macros on every line. Helper lines get the cron best-effort redaction and every kept text is cut to
# 512 characters with trailing white space and backslashes removed; each of those is flagged as inexact.
SQUID_CONF = '/etc/squid/squid.conf'
SQUID_DIR = '/etc/squid'
SQUID_STATEMENTS = 1024
SQUID_LONG_LINES = 64
SQUID_BUFSIZ = 8192
SQUID_C_SPACE = ' \t\n\v\f\r'
SQUID_W_SPACE = ' \t\n\r'
SQUID_HELPERS = frozenset(('url_rewrite_program','redirect_program','store_id_program','storeurl_rewrite_program',
                           'auth_param','external_acl_type'))
SQUID_SETTINGS = frozenset(('cache_effective_user','cache_effective_group','configuration_includes_quoted_values'))
SQUID_UNMODELLED = frozenset(('sslcrtd_program','sslcrtvalidator_program','logfile_daemon','unlinkd_program',
                              'diskd_program','pinger_program','sslpassword_program','cache_dns_program'))
SQUID_MACROS = ('${service_name}','${process_name}','${process_number}')
# Squid's bundled LDAP and RADIUS helpers (basic_ldap_auth, digest_ldap_auth, ext_ldap_group_acl,
# ext_edirectory_userip_acl, basic_radius_auth) take the bind password or shared secret as "-w <secret>", which the
# cron patterns do not recognise. Its value, quoted or not, is redacted on helper lines.
_SQUID_REDACTIONS = (
    (re.compile(r'((?<!\S)-w)(\s*)("[^"]*"?|\'[^\']*\'?|[^\s"\'][^\s]*)'),r'\1\2[REDACTED]'),
)


def redact_squid_helper(text):
    redacted,changed=redact_cron_command(text)
    for pattern,replacement in _SQUID_REDACTIONS:redacted=pattern.sub(replacement,redacted)
    return redacted,changed or redacted!=text


def squid_statement_kind(text):
    """Which app/squid_helpers statement a logical line is, in the contract's own order, or None when it ignores it."""
    for word in ('if','endif','else'):
        rest=text.lstrip(SQUID_C_SPACE)
        if rest.startswith(word) and (rest==word or rest[len(word)] in SQUID_C_SPACE):return 'control'
    if len(text)>=9 and text.startswith('include') and text[7] in SQUID_C_SPACE:return 'include'
    cut=next((i for i,ch in enumerate(text) if ch in SQUID_W_SPACE),len(text));name=text[:cut]
    if name in SQUID_HELPERS:return 'helper'
    if name in SQUID_SETTINGS:return 'setting'
    if name in SQUID_UNMODELLED:return 'unmodelled'
    return None


def parse_squid_conf(data):
    """Reduce the hashed squid.conf to the logical lines app/squid_helpers evaluates."""
    result={'parsed':False,'error':None,'statements':[],'long_lines':[],'inexact':[],'truncated':False}
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    result['parsed']=True
    physical=text.split('\n')
    if physical and physical[-1]=='':physical.pop()
    pending='';start=0;end=0
    for number,raw in enumerate(physical,start=1):
        if len(raw.encode('utf-8'))+1>=SQUID_BUFSIZ:
            # fgets would split this line; the controller reports it as the contract's line_too_long gap.
            if len(result['long_lines'])>=SQUID_LONG_LINES:result['truncated']=True;break
            result['long_lines'].append(number);continue
        line=raw.split('\r',1)[0].lstrip(SQUID_C_SPACE)
        if not line or line[0]=='#':continue
        if not pending:start=number;pending=line
        else:pending+=line.lstrip(SQUID_C_SPACE)
        end=number
        if pending.endswith('\\'):pending=pending[:-1];continue
        logical=pending.rstrip(SQUID_C_SPACE);pending=''
        kind=squid_statement_kind(logical)
        if kind is None:
            if not any(m in logical for m in SQUID_MACROS):continue
            kept=None
        elif kind=='unmodelled':
            # The name alone, plus any per-process macro the line uses so the controller sees the same macro gap.
            kept=' '.join([logical[:next((i for i,ch in enumerate(logical) if ch in SQUID_W_SPACE),len(logical))]]+[m for m in SQUID_MACROS if m in logical])
        else:
            kept,changed=redact_squid_helper(logical) if kind=='helper' else (logical,False)
            if len(kept)>CRON_COMMAND_LIMIT:kept=kept[:CRON_COMMAND_LIMIT];changed=True
            trimmed=kept.rstrip(SQUID_C_SPACE+'\\')
            if trimmed!=kept:kept=trimmed;changed=True
            if changed:result['inexact'].append(start)
        if len(result['statements'])>=SQUID_STATEMENTS:
            result['truncated']=True
            if start in result['inexact']:result['inexact'].remove(start)
            break
        result['statements'].append({'line':start,'end':end,'text':kept})
    return result

# HAProxy configuration (#1555): /etc/haproxy/haproxy.cfg, and each .cfg file the RPM-family unit loads from
# /etc/haproxy/conf.d, is split, from the hashed bytes, into the physical
# lines HAProxy 2.8 readcfgfile() reads, and each line is tokenized with the parse_line() rules
# app/haproxy_programs uses (quotes, backslash escapes, # comments, "$VAR" expansion inside double quotes and the
# 64-word limit). Nothing is run and no other file is opened. Each statement is re-serialized from its words with
# only the words app/haproxy_programs acts on: every directive keeps its keyword (and any no/default prefix), so
# section, program-section and out-of-section handling are unchanged, but only section headers, dot directives,
# check-type options, external-check, master-worker, insecure-fork-wanted, chroot, lua-load, lua-prepend-path,
# default-path and program "command" lines keep their values. server and user/group lines keep their first value
# only (userlist password hashes stay on the host). A line that would not tokenize is reported with its error
# code and no text. "command" and lua-load values get the cron best-effort redaction; that, a kept text over 512
# characters, a word that cannot be quoted back and a line using $.SECTION are flagged and make the view incomplete.
HAPROXY_CONF = '/etc/haproxy/haproxy.cfg'
HAPROXY_STATEMENTS = 2048
HAPROXY_LINES = 1024*1024+1
HAPROXY_C_SPACE = ' \t\n\v\f\r'
HAPROXY_HEX = '0123456789abcdefABCDEF'
HAPROXY_MAX_WORDS = 64
HAPROXY_SECTIONS = frozenset(('cache','listen','frontend','backend','defaults','global','userlist','peers','mailers',
                              'namespace_list','fcgi-app','http-errors','log-forward','program','resolvers','ring'))
HAPROXY_CHECK_TYPES = frozenset(('httpchk','ssl-hello-chk','smtpchk','pgsql-check','redis-check','mysql-check',
                                 'ldap-check','spop-check','tcp-check','external-check'))
HAPROXY_ALL_WORDS = frozenset(('external-check','master-worker','insecure-fork-wanted','lua-prepend-path',
                               'default-path','lua-load','lua-load-per-thread','command'))
HAPROXY_FIRST_WORD = frozenset(('server','server-template','chroot'))
HAPROXY_IDENTITY = frozenset(('user','uid','group','gid'))
_HAPROXY_PLAIN = re.compile(r'[A-Za-z0-9_./:@%+=,-]+')


class HaproxyTokenError(Exception):
    pass


HAPROXY_ENV=('/etc/default/haproxy','/etc/sysconfig/haproxy')
HAPROXY_VARIABLES=('CONFIG','PIDFILE','EXTRAOPTS','OPTIONS','CFGDIR')


def haproxy_setting(key,value):
    if key not in HAPROXY_VARIABLES or not re.fullmatch(r'[A-Za-z0-9_./ +:@,-]{0,1024}',value):
        return False
    return all(re.fullmatch(r'(?:/[A-Za-z0-9_./+:@,-]*|-[a-zA-Z]+|[0-9]+)',word)
               for word in value.split())


def haproxy_environment(data):
    """Only plain, fixed-name HAProxy service settings. Never source these files."""
    if len(data)>65536 or b'\0' in data:return None
    try:text=data.decode('utf8')
    except UnicodeError:return None
    values={}
    for line in text.split('\n'):
        line=line.strip()
        if not line or line.startswith(('#',';')):continue
        key,sep,value=line.partition('=')
        if not sep:return None
        value=value.strip()
        if len(value)>=2 and value[0]==value[-1] and value[0] in ('"',"'"):value=value[1:-1]
        if not haproxy_setting(key,value):return None
        values[key]=value
    return values


def haproxy_manager(deadline):
    """Read merged manager properties. Never load a config or run HAProxy."""
    import shlex
    left=deadline-time.monotonic()
    if left<1:return None
    keys='LoadState,DropInPaths,ExecStart,Environment,EnvironmentFiles,User,Group,WorkingDirectory,RootDirectory,UnsetEnvironment,PassEnvironment'
    try:
        out,err,code=_bridge().bounded(['/usr/bin/systemctl','show','--no-pager','--all',
            '--property='+keys,'haproxy.service'],timeout=min(2,left),limit=32768,
            stdin=subprocess.DEVNULL,return_status=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        if code or err:return None
        fields={};files=[]
        for line in out.splitlines():
            key,sep,value=line.partition('=')
            if not sep or key not in keys.split(','):return None
            if key=='EnvironmentFiles':
                if value:
                    path,sep,mode=value.partition(' ')
                    if path not in HAPROXY_ENV or mode!='(ignore_errors=yes)' or path in files:return None
                    files.append(path)
            elif key in fields:return None
            fields[key]=value
        if set(fields)!=set(keys.split(',')) or fields['LoadState']!='loaded':return None
        if any(fields[k] for k in ('UnsetEnvironment','PassEnvironment')):return None
        if any(fields[k] not in ('','/') for k in ('WorkingDirectory','RootDirectory')):return None
        drops=fields['DropInPaths'].split()
        if len(drops)>32 or any(not re.fullmatch(r'/[a-zA-Z0-9._/@+-]{1,255}\.conf',p) for p in drops):return None
        env={}
        if '\\' in fields['Environment']:return None
        for item in shlex.split(fields['Environment']):
            name,sep,value=item.partition('=')
            if not sep or not haproxy_setting(name,value):return None
            env[name]=value
        command=fields['ExecStart']
        match=re.fullmatch(r'\{ path=/usr/sbin/haproxy ; argv\[\]=(/usr/sbin/haproxy [^;]+) ; ignore_errors=no ; [^{}]+\}',command)
        if not match:return None
        argv=match[1].split()
        if len(argv)>64 or any(len(a)>1024 or not (a.startswith('$') and a[1:] in HAPROXY_VARIABLES)
                                and not haproxy_setting('OPTIONS',a) for a in argv):return None
        if any(not re.fullmatch('[A-Za-z0-9_.-]{0,64}',fields[k]) for k in ('User','Group')):return None
        return {'argv':argv,'environment':env,'files':files,'dropins':drops,
                'user':fields['User'] or 'root','group':fields['Group'] or None}
    except (OSError,RuntimeError,ValueError,subprocess.SubprocessError):return None


def haproxy_capture(report,env,md5,deadline):
    if not md5 or len(md5)>64 or time.monotonic()>deadline:return
    rpm=_bridge().rpm_backend()
    packages=None
    if all(re.fullmatch(r'/[A-Za-z0-9_./+-]+',p) for p in md5):
        packages=startup_file_rpm(md5,deadline,md5.__contains__,64) if rpm else dpkg_evidence(md5,deadline,64)
    report['haproxy_host']={'environment':env,'unit':haproxy_manager(deadline),
                            'backend':'rpm' if rpm else 'dpkg','packages':packages}


def haproxy_reads(path):
    """haproxy.cfg, or a file the RPM-family unit's "-f /etc/haproxy/conf.d" loads: HAProxy 2.8 takes a directory
    entry whose name does not start with "." and whose first ".cfg" ends the name (so "a.cfg.cfg" is skipped)."""
    if path==HAPROXY_CONF:return True
    directory,_,name=path.rpartition('/')
    if directory!=HAPROXY_CONF.rpartition('/')[0]+'/conf.d' or not name or name.startswith('.'):return False
    cut=name.find('.cfg')
    return cut>=0 and cut+4==len(name)


def haproxy_words(line,number,path=None):
    """parse_line() for one readcfgfile line, as app/haproxy_programs.parse_line. Returns the words and whether
    $.SECTION was used (its value depends on condition evaluation, which the agent does not perform)."""
    out=[[]];squote=dquote=quote=False;section_used=False;i=0;n=len(line)
    at=lambda k:line[k] if k<n else '\0'
    def separate():
        out.append([])
        if len(out)-1>=HAPROXY_MAX_WORDS:raise HaproxyTokenError('too_many_words')
    while True:
        c=at(i)
        if c>='-' and c!='\\':out[-1].append(c);i+=1
        elif c in '\0\n\r' or (c=='#' and not squote and not dquote):break
        elif c=='"' and not squote:dquote=not dquote;quote=dquote;i+=1
        elif c=="'" and not dquote:squote=not squote;quote=squote;i+=1
        elif c=='\\' and not squote:
            nxt=at(i+1);send=c
            if nxt in ' \\':send,i=nxt,i+1
            elif nxt in 'tnr':send,i={'t':'\t','n':'\n','r':'\r'}[nxt],i+1
            elif nxt in '#\'"' or (nxt=='$' and dquote):send,i=nxt,i+1
            elif nxt=='x':
                if at(i+2) not in HAPROXY_HEX or at(i+3) not in HAPROXY_HEX:raise HaproxyTokenError('hex_escape_invalid')
                send,i=chr(int(line[i+2:i+4],16)),i+3
            i+=1;out[-1].append(send)
        elif c in HAPROXY_C_SPACE and not squote and not dquote:
            while at(i) in HAPROXY_C_SPACE and at(i)!='\0':i+=1
            separate()
        elif c=='$' and dquote:
            i+=1;brace=at(i)=='{'
            if brace:i+=1
            if not (at(i).isascii() and (at(i).isalpha() or at(i) in '_.')) or at(i)=='\0':raise HaproxyTokenError('variable_name_invalid')
            start=i
            if at(i)=='.':i+=1
            while at(i)!='\0' and at(i).isascii() and (at(i).isalnum() or at(i)=='_'):i+=1
            name=line[start:i]
            if not name.startswith('.'):raise HaproxyTokenError('environment_variable')
            if name not in ('.LINE','.FILE','.SECTION'):raise HaproxyTokenError('variable_name_invalid')
            if name=='.SECTION':section_used=True
            value={'.LINE':str(number),'.FILE':path or HAPROXY_CONF,'.SECTION':None}[name];expand=False
            if at(i)=='[' and brace:
                if at(i+1)!='*' or at(i+2)!=']':raise HaproxyTokenError('word_expand_invalid')
                expand,i=True,i+3
            if brace:
                if at(i)=='-':
                    end=line.find('}',i)
                    if end<0:raise HaproxyTokenError('brace_unmatched')
                    if value is None:value=line[i+1:end]
                    i=end
                elif at(i)!='}':raise HaproxyTokenError('brace_unmatched')
                i+=1
            k=0;text=value or ''
            while k<len(text):
                if expand and text[k] in HAPROXY_C_SPACE:
                    separate();k+=1
                    while k<len(text) and text[k] in HAPROXY_C_SPACE:k+=1
                else:out[-1].append(text[k]);k+=1
        else:out[-1].append(c);i+=1
    if quote:raise HaproxyTokenError('quote_unmatched')
    words=[''.join(w).split('\0',1)[0] for w in out]
    if words and words[-1]=='':words.pop()
    return words,section_used


def haproxy_quote(word):
    """A word that parse_line reads back unchanged, or None when it cannot be written that way."""
    if _HAPROXY_PLAIN.fullmatch(word) and not word.startswith('#'):return word
    if "'" in word or any(c in word for c in '\0\n\r'):return None
    return "'"+word+"'"


def haproxy_kept_words(words):
    """The words app/haproxy_programs needs from one statement, with any no/default prefix, and whether its values
    get the cron redaction."""
    prefix=words[:1] if words[0] in ('no','default') else []
    rest=words[len(prefix):]
    if not rest:return prefix,False
    head,args=rest[0],rest[1:]
    if head.startswith('.') or head in HAPROXY_SECTIONS or head in HAPROXY_ALL_WORDS:
        return prefix+rest,head in ('command','lua-load','lua-load-per-thread')
    if head=='option':
        if args and (args[0] in ('external-check','start-on-reload')):return prefix+rest,False
        return prefix+[head]+(args[:1] if args and args[0] in HAPROXY_CHECK_TYPES else []),False
    if head in HAPROXY_FIRST_WORD:return prefix+[head]+args[:1],False
    if head in HAPROXY_IDENTITY:
        # The first value, and a marker when more follow: a program section rejects a second value.
        return prefix+[head]+args[:1]+(['-'] if len(args)>1 else []),False
    return prefix+[head],False


def parse_haproxy_conf(data,path=None):
    """Reduce a hashed haproxy.cfg or conf.d file to the statements app/haproxy_programs evaluates."""
    result={'parsed':False,'error':None,'statements':[],'lines':0,'final_lf':True,'nul_line':None,'inexact':[],'truncated':False}
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    result['parsed']=True
    physical=text.split('\n')
    if physical and physical[-1]=='':physical.pop()
    elif physical:result['final_lf']=False
    if len(physical)>=HAPROXY_LINES:result.update(parsed=False,error='too_many_lines',final_lf=True);return result
    result['lines']=len(physical)
    for number,raw in enumerate(physical,start=1):
        if '\0' in raw:result['nul_line']=number;break
        line=raw.lstrip(HAPROXY_C_SPACE)
        if line.startswith('['):item={'line':number,'text':'[','error':None}
        else:
            try:words,section_used=haproxy_words(line,number,path)
            except HaproxyTokenError as error:item={'line':number,'text':None,'error':str(error)}
            else:
                if not words:continue
                kept,redact=haproxy_kept_words(words)
                quoted=[haproxy_quote(w) for w in kept]
                if section_used or None in quoted:item={'line':number,'text':None,'error':'agent_line_withheld'}
                else:
                    kept_text=' '.join(quoted);changed=False
                    if redact:kept_text,changed=redact_cron_command(kept_text)
                    if len(kept_text)>CRON_COMMAND_LIMIT:kept_text=kept_text[:CRON_COMMAND_LIMIT].rstrip(HAPROXY_C_SPACE+'\\');changed=True
                    if changed:result['inexact'].append(number)
                    item={'line':number,'text':kept_text,'error':None}
        if len(result['statements'])>=HAPROXY_STATEMENTS:
            result['truncated']=True
            if number in result['inexact']:result['inexact'].remove(number)
            break
        result['statements'].append(item)
    return result

# autofs master map (#1375): the hashed /etc/auto.master bytes are reported as bounded latin-1 text and
# nothing else. No map path the text names is stat-ed, opened or run: the agent cannot establish a
# non-triggering lookup boundary (symlinks, nested automount points and the live mount topology), and a
# lookup at or below an automount point can make automount mount a map or run a program map. Every map
# path therefore stays unobserved and is a blocking gap in the controller view (app/autofs_program_maps).
AUTOFS_NSS='/etc/nsswitch.conf'
AUTOFS_NSS_NAMES=('files','yp','nis','ldap','nisplus','hesiod','sss')


def reduce_autofs_nss(data):
    """Report only a plain automount source order. Never transmit unrelated lines."""
    if len(data)>65536:return {'state':'over_limit'}
    if b'\0' in data:return {'state':'binary'}
    lines=[line for line in data.split(b'\n') if line[:10].lower()==b'automount:']
    if not lines:return {'state':'default'}
    if len(lines)!=1 or not data.endswith(b'\n'):return {'state':'unsupported'}
    line=lines[0][10:]
    if not line.isascii() or any(c!=9 and c<32 for c in line):return {'state':'unsupported'}
    names=line.decode('ascii').split()
    if not 1<=len(names)<=16 or any(n not in AUTOFS_NSS_NAMES for n in names):return {'state':'unsupported'}
    return {'state':'reported','sources':names}


AUTOFS_MASTER='/etc/auto.master'
AUTOFS_TEXT_LIMIT=65536


def parse_autofs_master(data):
    """Report /etc/auto.master as bounded latin-1 text. Only the already-read bytes are used; no path is looked up."""
    result={'text':None,'error':None}
    if len(data)>AUTOFS_TEXT_LIMIT:result['error']='over_limit';return result
    if b'\x00' in data:result['error']='binary';return result
    result['text']=data.decode('latin-1')
    return result


# autofs master-map selection (#1375 increment 6): /etc/autofs.conf and the service environment file
# (/etc/default/autofs or /etc/sysconfig/autofs) are reduced, from the exact hashed bytes, to only what
# app/autofs_program_maps.select_master_map reads. Line numbers are kept. Plain section headers and plainly
# written master_map_name / MASTER_MAP_NAME assignments keep their text. A line the contract would report as
# a gap becomes a fixed placeholder that produces the same gap. Every other line (other settings, comments
# and any secret they hold) becomes empty. No line has more characters than it had bytes, so the reduced text
# fits the same bound.
# Nothing is sourced or run, and the master map that is named is not read.
AUTOFS_CONF='/etc/autofs.conf'
AUTOFS_ENVIRONMENT_FILES=('/etc/default/autofs','/etc/sysconfig/autofs')
AUTOFS_CONFIG_TEXT_LIMIT=65536
AUTOFS_CONFIG_LINE_MAX=256  # automount's MAX_LINE_LEN; a line of 255 bytes or more is a gap
AUTOFS_OVER_LIMIT_LINE='#'*(AUTOFS_CONFIG_LINE_MAX-1)
_AF_SETTING=re.compile(r'master_map_name',re.IGNORECASE)
_AF_OPTIONS=re.compile(r'\bOPTIONS\b')
_AF_EMPTY_OPTIONS=re.compile(r'OPTIONS[ \t]*=[ \t]*(?:""|\'\')?[ \t]*')
_AF_SECTION=re.compile(r'\[[ \t]*([A-Za-z0-9_./-]+)[ \t]*\][ \t]*')
_AF_PLAIN=r'[^\s"\'#\\$`]+'
_AF_ASSIGN=re.compile(r'(?P<key>[A-Za-z][A-Za-z0-9_]*)[ \t]*=[ \t]*(?:"(?P<quoted>'+_AF_PLAIN+r')"|(?P<plain>'
                      +_AF_PLAIN+r')|(?P<empty>""|))[ \t]*')


def autofs_config_reads(path):
    return path==AUTOFS_CONF or path in AUTOFS_ENVIRONMENT_FILES


def _autofs_config_line(raw,setting,environment):
    if len(raw.encode('utf-8'))>=AUTOFS_CONFIG_LINE_MAX-1:return AUTOFS_OVER_LIMIT_LINE
    if not raw or raw[0]=='#' or not raw.strip():return ''
    if raw[0]=='[':return raw if _AF_SECTION.fullmatch(raw) else '['
    if environment and _AF_OPTIONS.search(raw):return 'OPTIONS=' if _AF_EMPTY_OPTIONS.fullmatch(raw) else 'OPTIONS'
    if not _AF_SETTING.search(raw):return ''
    match=_AF_ASSIGN.fullmatch(raw) if raw[0].isalpha() and '\r' not in raw else None
    if match is None or match.group('key').lower()!=setting.lower():return setting
    value=match.group('quoted') or match.group('plain')
    return match.group('key')+'='+value if value else setting+'='


def reduce_autofs_config(data,environment):
    """Reduce autofs.conf or the autofs environment file to the master-map selection inputs. Nothing is sourced."""
    result={'text':None,'error':None}
    if len(data)>AUTOFS_CONFIG_TEXT_LIMIT:result['error']='over_limit';return result
    if b'\x00' in data:result['error']='binary';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='not_utf8';return result
    setting='MASTER_MAP_NAME' if environment else 'master_map_name'
    result['text']='\n'.join(_autofs_config_line(raw,setting,environment) for raw in text.split('\n'))
    return result


# ifplugd defaults (#1377 increment 5): /etc/default/ifplugd is sourced as root shell code by the init script and
# the udev hotplug agent. It is reduced, from the exact hashed bytes, with the simple-assignment rules of
# app/ifplugd_init.parse_config, keeping line numbers. Assignments the two contracts read (INTERFACES,
# HOTPLUG_INTERFACES, ARGS, ARGS_*, IFPLUGD, DAEMON) keep their parsed value, re-quoted canonically. Variables
# whose presence alone matters (IFS, PATH, ENV, CDPATH, INTERFACE, ACTION) keep only "NAME=". A line the
# contract would report as not a simple assignment becomes "!", which gives the same gap. Every other line
# (comments and other variables, with any value they hold) becomes empty. Nothing is sourced or run.
IFPLUGD_DEFAULTS='/etc/default/ifplugd'
IFPLUGD_DEFAULTS_LIMIT=65536
IFPLUGD_DEFAULTS_LINES=4096
IFPLUGD_VALUE_NAMES=frozenset(('INTERFACES','HOTPLUG_INTERFACES','ARGS','IFPLUGD','DAEMON'))
IFPLUGD_PRESENCE_NAMES=frozenset(('IFS','PATH','ENV','CDPATH','INTERFACE','ACTION'))
_IFP_ASSIGN=re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=')
_IFP_PLAIN=re.compile(r'[A-Za-z0-9_./,:+=@%^-]+')
_IFP_SINGLE=re.compile(r"'([^']*)'")
_IFP_DOUBLE=re.compile(r'"([^"$`\\]*)"')
_IFP_COMMENT=re.compile(r'[ \t]+(#.*)?')


def _ifplugd_value(text):
    out=[];position=0
    while position<len(text):
        for pattern,group in ((_IFP_PLAIN,0),(_IFP_SINGLE,1),(_IFP_DOUBLE,1)):
            match=pattern.match(text,position)
            if match:out.append(match.group(group));position=match.end();break
        else:break
    return ''.join(out),text[position:]


def ifplugd_quote(value):
    """Shell text that app/ifplugd_init parses back to exactly value: plain bare, else single-quoted, a ' as "'"."""
    if _IFP_PLAIN.fullmatch(value):return value
    if "'" not in value:return "'"+value+"'"
    out=[];position=0
    while position<len(value):
        match=_IFP_PLAIN.match(value,position)
        if match:out.append(match.group(0));position=match.end();continue
        end=position
        while end<len(value) and value[end]!="'" and not _IFP_PLAIN.match(value,end):end+=1
        if end==position:out.append('"\'"');position+=1
        else:out.append("'"+value[position:end]+"'");position=end
    return ''.join(out)


def _ifplugd_line(line):
    body=line.lstrip(' \t')
    if not body or body.startswith('#'):return ''
    match=_IFP_ASSIGN.match(body)
    if not match:return '!'
    value,rest=_ifplugd_value(body[match.end():])
    if rest and not _IFP_COMMENT.fullmatch(rest):return '!'
    name=match.group(1)
    if name in IFPLUGD_VALUE_NAMES or name.startswith('ARGS_'):return name+'='+ifplugd_quote(value)
    if name in IFPLUGD_PRESENCE_NAMES:return name+'='
    return ''


def reduce_ifplugd_defaults(data):
    """Reduce /etc/default/ifplugd to the assignments app/ifplugd_init and app/ifplugd_hotplug read. Nothing is sourced."""
    result={'text':None,'error':None}
    if len(data)>IFPLUGD_DEFAULTS_LIMIT:result['error']='over_limit';return result
    if b'\x00' in data:result['error']='binary';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='not_utf8';return result
    lines=text.split('\n')
    if len(lines)>IFPLUGD_DEFAULTS_LINES:result['error']='over_limit';return result
    reduced='\n'.join(_ifplugd_line(line) for line in lines)
    if len(reduced.encode('utf-8','surrogatepass'))>IFPLUGD_DEFAULTS_LIMIT:result['error']='over_limit';return result
    result['text']=reduced
    return result


# ifplugd host observation (#1377 increment 6). Only on hosts whose /etc/default/ifplugd was reduced, the agent
# lists /sys/class/net, read-only, as the init script's all_interfaces and the udev agent see it: each name,
# whether "$IF/device" exists ([ -e ] follows the sysfs symlink) and the state and text of the "type" file. It also
# reports whether /usr/sbin/ifplugd passes the udev agent's [ -x ] test. Nothing is run, written or followed
# outside sysfs, and a name, count or type text outside the contracts' bounds withholds the whole listing.
IFPLUGD_SYS_NET='/sys/class/net'
IFPLUGD_DAEMON='/usr/sbin/ifplugd'
IFPLUGD_INTERFACE_LIMIT=1024
IFPLUGD_TYPE_LIMIT=64
_IFP_IFNAME=re.compile(r'[^\x00-\x20/:\x7f]{1,15}')
_IFP_TYPE=re.compile(r'[0-9]{1,6}\n?')


def _ifplugd_type(directory):
    path=os.path.join(directory,'type')
    try:before=os.stat(path)
    except FileNotFoundError:return {'type_state':'absent'}
    except OSError:return {'type_state':'unknown'}
    if not stat.S_ISREG(before.st_mode):return {'type_state':'other'}
    try:
        with open(path,'rb') as handle:data=handle.read(IFPLUGD_TYPE_LIMIT+1)
        text=data.decode('ascii')
    except (OSError,UnicodeDecodeError):return {'type_state':'unknown'}
    if not _IFP_TYPE.fullmatch(text):return {'type_state':'unknown'}
    return {'type_state':'regular','type_text':text}


def _ifplugd_name_ok(name):
    try:size=len(name.encode('utf-8'))
    except UnicodeEncodeError:return False
    return bool(_IFP_IFNAME.fullmatch(name)) and size<=15 and name not in ('.','..')


IFPLUGD_UDEV = '/lib/udev/ifplugd.agent'


def ifplugd_package_path(path):
    return path in ('/etc/default/ifplugd', '/etc/ifplugd/ifplugd.action',
                    '/etc/ifplugd/ifplugd.conf', '/etc/init.d/ifplugd') or bool(re.fullmatch(
        r'/etc/ifplugd/action\.d/(?!\.\.?$)[^/\x00-\x1f\x7f-\x9f\u2028\u2029]{1,255}', path))


def ifplugd_udev(deadline):
    """Observe only the fixed helper, including the standard merged /usr layout."""
    path = Path(IFPLUGD_UDEV)
    fd = None
    try:
        if time.monotonic() >= deadline:
            return {'state': 'unknown'}
        if os.path.islink('/lib'):
            if os.readlink('/lib') not in ('usr/lib', '/usr/lib'):
                return {'state': 'unknown'}
            path = Path('/usr/lib/udev/ifplugd.agent')
        with scan_root(path.parent) as parent:
            before = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_size > 1024*1024:
                return {'state': 'unknown'}
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            if evidence_identity(os.fstat(fd)) != evidence_identity(before):
                return {'state': 'unknown'}
            md5 = package_md5()
            sha, _ = bounded_fd_sha256(fd, 1024*1024, TimeoutError, 'udev budget',
                                       deadline=deadline, sink=md5.update)
            if any(evidence_identity(check) != evidence_identity(before) for check in (
                    os.fstat(fd), os.stat(path.name, dir_fd=parent, follow_symlinks=False))):
                return {'state': 'unknown'}
            with scan_root(path.parent) as current:
                if not os.path.samestat(os.fstat(parent), os.fstat(current)):
                    return {'state': 'unknown'}
            return {'state': 'observed', 'sha256': sha, 'md5': md5.hexdigest()}
    except FileNotFoundError:
        return {'state': 'unknown' if fd is not None else 'not_found'}
    except (OSError, ValueError, RuntimeError):
        return {'state': 'unknown'}
    finally:
        if fd is not None:
            os.close(fd)


def ifplugd_running(deadline):
    """Disclose only whether the standard executable was visible in procfs."""
    stop = min(deadline, time.monotonic() + .25)
    state = 'not_seen'
    try:
        with os.scandir('/proc') as entries:
            for count, item in enumerate(entries):
                if count >= 4096 or time.monotonic() >= stop:
                    return 'unknown'
                if not item.name.isdecimal():
                    continue
                try:
                    exe = os.readlink('/proc/' + item.name + '/exe')
                except FileNotFoundError:
                    continue
                except OSError:
                    state = 'unknown'
                    continue
                if exe in ('/usr/sbin/ifplugd', '/usr/sbin/ifplugd (deleted)'):
                    return 'observed'
    except OSError:
        return 'unknown'
    return state


def ifplugd_evidence(report, digests, deadline):
    status = {'package': 'unknown', 'process': ifplugd_running(deadline)}
    report['ifplugd_status'] = status
    helper = ifplugd_udev(deadline)
    status['udev'] = helper['state']
    if status['udev'] == 'observed':
        status['udev_sha256'] = helper['sha256']
        digests[IFPLUGD_UDEV] = helper['md5']
    if _bridge().rpm_backend():
        return
    remaining = deadline - time.monotonic()
    if remaining > 0:
        try:
            out, err, code = _bridge().bounded(
                ['dpkg-query', '-W', '-f=${db:Status-Status}', '--', 'ifplugd'],
                timeout=min(2, remaining), limit=512, allowed_codes=(0, 1), return_status=True)
            if code == 0 and not err and out.strip() in ('installed', 'config-files', 'not-installed'):
                status['package'] = 'installed' if out.strip() == 'installed' else 'not_installed'
            elif code == 1 and not out and err.strip() == 'dpkg-query: no packages found matching ifplugd':
                status['package'] = 'not_installed'
        except (OSError, RuntimeError, subprocess.SubprocessError):
            pass
    if digests:
        # dpkg-query -S treats wildcard characters in filenames as patterns.
        if any(re.search(r'[*?\[\\]', p) for p in digests) and len(digests) <= 256:
            report['ifplugd_dpkg'] = {'files': [{'path': p, 'md5': d} for p, d in sorted(digests.items())],
                                      'error': 'query_failed', 'search': None, 'packages': None}
        else:
            report['ifplugd_dpkg'] = dpkg_evidence(digests, deadline, 256)


def ifplugd_host_observation(deadline):
    """The /sys/class/net listing and daemon [ -x ] result app/ifplugd_init and app/ifplugd_hotplug read."""
    result={'interfaces':None,'interfaces_error':None,'daemon_executable':os.access(IFPLUGD_DAEMON,os.X_OK)}
    try:
        with os.scandir(IFPLUGD_SYS_NET) as listing:
            names=[]
            for item in listing:
                if len(names)>=IFPLUGD_INTERFACE_LIMIT:result['interfaces_error']='over_limit';return result
                names.append(item.name)
    except FileNotFoundError:result['interfaces_error']='unavailable';return result
    except OSError:result['interfaces_error']='unreadable';return result
    if not all(_ifplugd_name_ok(name) for name in names):
        result['interfaces_error']='unexpected_name';return result
    interfaces=[]
    for name in sorted(names,key=lambda item:item.encode('utf-8')):
        if time.monotonic()>deadline:result['interfaces_error']='budget_exhausted';return result
        directory=os.path.join(IFPLUGD_SYS_NET,name)
        interfaces.append({'name':name,'device':os.path.exists(os.path.join(directory,'device')),**_ifplugd_type(directory)})
    result['interfaces']=interfaces
    return result


# Dovecot (#1620): every regular file under /etc/dovecot is reduced, from the exact hashed bytes, to
# the statement stream app/dovecot_services reads (Dovecot 2.3.21 lexing). Nothing is run. Section
# headers, includes and the service/global keys the contract evaluates keep their values; every other
# value (passwords, SQL connect strings, key material) is dropped and only its key and line are kept.
# Executables get the best-effort credential redaction used for cron commands.
DOVECOT_DIR = '/etc/dovecot'
# The stock Debian/Ubuntu dovecot.conf ends with `!include_try /usr/share/dovecot/protocols.d/*.protocol`,
# where each installed dovecot-imapd/-pop3d/-lmtpd/... package adds its protocol (#1620 increment 4). The
# directory is built-in scope and its regular files are reduced the same way.
DOVECOT_PROTOCOLS_DIR = '/usr/share/dovecot/protocols.d'
DOVECOT_TEXT_LIMIT = 1024*1024
DOVECOT_STATEMENT_LIMIT = 2000
DOVECOT_VALUE_LIMIT = 1024
DOVECOT_KEPT_KEYS = frozenset(('protocols','default_internal_user','default_login_user','libexec_dir','executable',
                               'user','group','drop_priv_before_exec','process_min_avail','protocol','chroot'))
_DC_SECTION = re.compile(r'([A-Za-z0-9_-]+)(?:\s+("(?:[^"\\]|\\.)*"|[^\s{]+))?\s*\{(.*)$')
_DC_ASSIGN = re.compile(r'([A-Za-z0-9_/-]+)\s*=(.*)$')


def dovecot_reads(path):
    return path.startswith(DOVECOT_DIR+'/') or path.startswith(DOVECOT_PROTOCOLS_DIR+'/')


def _dc_strip_comment(line):
    quote=None;i=0
    while i<len(line):
        c=line[i]
        if quote:
            if c=='\\' and quote=='"':i+=2;continue
            if c==quote:quote=None
        elif c in '"\'':quote=c
        elif c=='#':return line[:i]
        i+=1
    return line


def _dc_unquote(value):
    value=value.strip()
    if len(value)>=2 and value[0]==value[-1] and value[0] in '"\'':
        inner=value[1:-1]
        return re.sub(r'\\(.)',r'\1',inner) if value[0]=='"' else inner
    return value


def parse_dovecot(data):
    """Reduce one Dovecot configuration file to app/dovecot_services statements. Nothing is executed."""
    result={'parsed':False,'statements':[],'truncated':False,'dropped':0}
    if len(data)>DOVECOT_TEXT_LIMIT or b'\x00' in data:return result
    statements=result['statements']
    def bounded(value):
        if len(value)>DOVECOT_VALUE_LIMIT:result['truncated']=True;return None
        return value
    def add(item):
        if len(statements)>=DOVECOT_STATEMENT_LIMIT:result['truncated']=True;return
        statements.append(item)
    def statement(line,number):
        if line.startswith('!include'):
            word,_,rest=line.partition(' ')
            if word not in ('!include','!include_try') or not rest.strip():add({'line':number,'op':'error'});return
            pattern=bounded(_dc_unquote(rest))
            if pattern is None:add({'line':number,'op':'error'});return
            add({'line':number,'op':'include','optional':word=='!include_try','pattern':pattern});return
        if line=='}':add({'line':number,'op':'close'});return
        match=_DC_ASSIGN.match(line)
        if match and not match.group(2).rstrip().endswith('{'):
            key,raw=match.group(1),match.group(2).strip()
            kept=key in DOVECOT_KEPT_KEYS and not raw.startswith('<')
            value=bounded(_dc_unquote(raw)) if kept else None
            if kept and value is None:kept=False
            if not kept and raw and not raw.startswith('<'):result['dropped']+=1
            redacted=False
            if kept and key=='executable':value,redacted=redact_cron_command(value)
            add({'line':number,'op':'set','key':key[:128],'value':value,'file':raw.startswith('<'),'redacted':redacted});return
        match=_DC_SECTION.match(line)
        if not match or match.group(3).strip():add({'line':number,'op':'error'});return
        name=_dc_unquote(match.group(2)) if match.group(2) is not None else None
        if name is not None:name=bounded(name)
        if name is None and match.group(2) is not None:add({'line':number,'op':'error'});return
        add({'line':number,'op':'open','kind':match.group(1)[:128],'name':name})
    pending,first='',0
    for number,raw in enumerate(data.decode('utf-8','replace').splitlines(),1):
        line=_dc_strip_comment(raw.strip()).strip()
        if not line:pending='';continue
        if not pending:first=number
        if line.endswith('\\'):pending+=line[:-1].rstrip()+' ';continue
        line=(pending+line).strip();pending=''
        statement(line,first)
    if pending:statement(pending.strip(),first)
    result['parsed']=True
    return result


# PostgreSQL (#1597): every regular file under /etc/postgresql is reduced, from the exact hashed bytes, to
# the statement stream app/postgresql_commands reads, with a port of its guc-file.l lexer (PostgreSQL 16).
# Nothing is run. Only include directives and the settings the contract evaluates keep their values;
# every other assignment is dropped and counted, and syntax errors keep only their line. Command values
# get the best-effort credential redaction used for cron commands. An include_dir directory under
# /etc/postgresql is listed (names and stat kinds only, read-only) so an empty conf.d is observed.
POSTGRESQL_DIR = '/etc/postgresql'
POSTGRESQL_STATEMENT_LIMIT = 2000
POSTGRESQL_VALUE_LIMIT = 4096
POSTGRESQL_LISTING_LIMIT = 256
POSTGRESQL_SYNTAX_ERRORS = 100
POSTGRESQL_COMMANDS = frozenset(('archive_command','restore_command','recovery_end_command','archive_cleanup_command',
                                 'ssl_passphrase_command'))
POSTGRESQL_KEPT = frozenset(POSTGRESQL_COMMANDS|{'shared_preload_libraries','session_preload_libraries','local_preload_libraries',
                                                 'archive_mode','wal_level','ssl','ssl_passphrase_command_supports_reload',
                                                 'archive_library','data_directory','dynamic_library_path'})
POSTGRESQL_INCLUDES = ('include','include_if_exists','include_dir')
_PG_DIGITS = frozenset(b'0123456789');_PG_HEX = frozenset(b'0123456789abcdefABCDEF')
_PG_ALPHA = frozenset(b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')
_PG_LETTER = frozenset(_PG_ALPHA|{ord('_')}|set(range(0x80,0x100)));_PG_LETTER_DIGIT = frozenset(_PG_LETTER|_PG_DIGITS)
_PG_USTRING = frozenset(_PG_LETTER_DIGIT|set(b'-._:/'))


# postgresql.auto.conf (#1597 increment 4): ALTER SYSTEM writes it in the data directory and the server
# reads it last, so a database superuser can set archive_command or preload libraries without shell
# access. Only the Debian-family cluster layout /var/lib/postgresql/<version>/<cluster> is collected:
# each version and cluster directory is opened without following links and only postgresql.auto.conf
# is read from it, never the rest of the data directory. Dot-named entries (the postgres account's
# home files) and names outside POSTGRESQL_DATA_NAME are not clusters and are ignored; a symlinked
# version or cluster directory is disclosed as a gap and not followed.
POSTGRESQL_DATA_ROOT = '/var/lib/postgresql'
POSTGRESQL_AUTO_CONF = 'postgresql.auto.conf'
POSTGRESQL_DATA_NAME = r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}'
POSTGRESQL_DATA_LIMIT = 32


def postgresql_auto_conf(path):
    return re.fullmatch(re.escape(POSTGRESQL_DATA_ROOT)+'/'+POSTGRESQL_DATA_NAME+'/'+POSTGRESQL_DATA_NAME+'/'+re.escape(POSTGRESQL_AUTO_CONF),path) is not None


# RPM-family data directories (#1597 increment 5): distribution packages use /var/lib/pgsql/data and
# PGDG packages /var/lib/pgsql/<version>/data. There the data directory also holds postgresql.conf
# (the unit passes -D, and config_file defaults to <data>/postgresql.conf), so exactly two files are
# read from it: postgresql.conf and postgresql.auto.conf. The rest of the cluster (base, pg_wal,
# pg_hba.conf and the postgres account's home files beside it) is never opened or listed beyond the
# names needed to find the data directory; symlinked version or data directories are gaps.
POSTGRESQL_RPM_ROOT = '/var/lib/pgsql'
POSTGRESQL_RPM_DATA = 'data'
POSTGRESQL_RPM_VERSION = r'[0-9]{1,3}(?:\.[0-9]{1,2})?'
POSTGRESQL_RPM_FILES = ('postgresql.conf',POSTGRESQL_AUTO_CONF)


# cloud-init script directories (#1271 increment 2): the scripts_per_boot, scripts_per_instance and
# scripts_per_once final-stage modules run every executable regular file in per-boot, per-instance and
# per-once as root, and scripts_vendor runs vendor; /var/lib/cloud/scripts only, as metadata and
# SHA-256, never the rest of /var/lib/cloud (instance user-data and semaphores). Built-in only while no
# saved custom path overlaps it, so a saved custom /var/lib or /var/lib/cloud keeps its own walk.
CLOUD_INIT_SCRIPTS_ROOT = '/var/lib/cloud/scripts'
# The directories app/cloud_init_scripts.assess evaluates (#1271 increment 3) and the per-directory bound.
CLOUD_INIT_SCRIPT_DIRS = ('per-boot','per-instance','per-once')
CLOUD_INIT_ENTRY_LIMIT = 256


def _cloud_init_noexec(path):
    """The ST_NOEXEC flag of the mount holding path (following symlinks), or None when not observed."""
    try:return bool(os.statvfs(path).f_flag & os.ST_NOEXEC)
    except (OSError,AttributeError):return None


def _cloud_init_followed(path):
    """What os.path.isfile/os.access see through a symlink: the followed stat, None when it does not resolve,
    or False when the stat failed for another reason (unobserved)."""
    try:info=os.stat(path)
    except (FileNotFoundError,NotADirectoryError):return None
    except OSError as error:
        return None if error.errno==errno.ELOOP else False
    kind='file' if stat.S_ISREG(info.st_mode) else 'directory' if stat.S_ISDIR(info.st_mode) else 'other'
    return {'type':kind,'mode':stat.S_IMODE(info.st_mode),'noexec':_cloud_init_noexec(path)}


def cloud_init_context(deadline, rpm, paths):
    """Report fixed marker observations and local package state without reading cloud data."""
    result = {'package': 'unknown'}
    for key, path in (
            ('disabled', '/etc/cloud/cloud-init.disabled'),
            ('finished', '/var/lib/cloud/instance/boot-finished'),
            ('once', '/var/lib/cloud/sem/config_scripts_per_once.once'),
            ('instance', '/var/lib/cloud/instance/sem/config_scripts_per_instance')):
        try:
            result[key] = 'unknown'
            if time.monotonic() < deadline and stat.S_ISREG(os.lstat(path).st_mode):
                result[key] = 'present'
        except (FileNotFoundError, NotADirectoryError):
            result[key] = 'absent'
        except OSError:
            pass
    stop = min(deadline, time.monotonic()+3)
    if rpm:
        if paths:
            result['rpm'] = startup_rpm_package('cloud-init', paths, stop)
            if result['rpm'] is not None:
                result['package'] = 'installed'
                return result
        args = ['rpm', '--noplugins', '-q', '--qf', '%{NAME}\n', '--', 'cloud-init']
    else:
        args = ['dpkg-query', '-W', '-f=${Status}\n', '--', 'cloud-init']
    try:
        remaining = stop-time.monotonic()
        if remaining >= 1:
            out, err, code = _bridge().bounded(args, timeout=remaining, limit=2048,
                                                allowed_codes=(0,1), return_status=True)
            if not code and not err and out.strip() == ('cloud-init' if rpm else 'install ok installed'):
                result['package'] = 'installed'
            elif code == 1 and (out.strip() == 'package cloud-init is not installed' if rpm else
                                err.strip() == 'dpkg-query: no packages found matching cloud-init'):
                result['package'] = 'not_installed'
    except Exception:
        pass
    return result


def cloud_init_script_listing(deadline):
    """Observe per-boot, per-instance and per-once as cloud-init's runparts() would see them (#1271 increment 3).

    Metadata only: the followed directory state, its noexec mount flag, the sorted entry names with their lstat
    type and mode, and for a symlink its text and followed stat. No file is opened, read or run, and nothing
    outside the three directories is listed. More than CLOUD_INIT_ENTRY_LIMIT entries, a name that is not
    printable UTF-8 or an entry that changes during the listing leaves the listing incomplete, and the controller's
    contract reports that as a blocking gap."""
    result={}
    for name in CLOUD_INIT_SCRIPT_DIRS:
        if time.monotonic()>deadline:break
        base=CLOUD_INIT_SCRIPTS_ROOT+'/'+name
        try:info=os.stat(base)
        except (FileNotFoundError,NotADirectoryError):result[name]={'state':'absent'};continue
        except OSError as error:
            result[name]={'state':'absent'} if error.errno==errno.ELOOP else {'state':'unreadable'};continue
        if not stat.S_ISDIR(info.st_mode):result[name]={'state':'not_directory'};continue
        try:names=sorted(os.listdir(base))
        except OSError:result[name]={'state':'unreadable'};continue
        complete=len(names)<=CLOUD_INIT_ENTRY_LIMIT;entries=[]
        for item in names[:CLOUD_INIT_ENTRY_LIMIT]:
            if time.monotonic()>deadline:complete=False;break
            # Unprintable or non-UTF-8 names are withheld, which leaves the listing incomplete.
            if not item.isprintable():complete=False;continue
            path=base+'/'+item
            try:own=os.lstat(path)
            except OSError:complete=False;continue
            mode=own.st_mode
            if stat.S_ISLNK(mode):
                entry={'name':item,'type':'symlink'}
                try:
                    link=os.readlink(path)
                    if 1<=len(link)<=4096 and link.isprintable():entry['link_target']=link
                except (OSError,ValueError):pass
                target=_cloud_init_followed(path)
                if target is not False:entry['target']=target
            elif stat.S_ISREG(mode):entry={'name':item,'type':'file','mode':stat.S_IMODE(mode)}
            elif stat.S_ISDIR(mode):entry={'name':item,'type':'directory'}
            else:entry={'name':item,'type':'other'}
            entries.append(entry)
        result[name]={'state':'listed','complete':complete,'noexec':_cloud_init_noexec(base),'entries':entries}
    return result


def postgresql_rpm_file(path):
    return re.fullmatch(re.escape(POSTGRESQL_RPM_ROOT)+'/(?:'+POSTGRESQL_RPM_VERSION+'/)?'+POSTGRESQL_RPM_DATA
                        +'/(?:postgresql\\.conf|postgresql\\.auto\\.conf)',path) is not None


def postgresql_reads(path):
    return path.startswith(POSTGRESQL_DIR+'/') or postgresql_auto_conf(path) or postgresql_rpm_file(path)


def _pg_run(buf,i,allowed):
    while i<len(buf) and buf[i] in allowed:i+=1
    return i


def _pg_tokens(buf):
    """Yield (kind,raw,line) exactly like app/postgresql_commands._tokens, then (None,b'',line)."""
    i=0;line=1;n=len(buf)
    def ident(i):return _pg_run(buf,i+1,_PG_LETTER_DIGIT) if i<n and buf[i] in _PG_LETTER else i
    def integer(i):
        j=i+1 if i<n and buf[i] in b'+-' else i
        if buf[j:j+2]==b'0x' and j+2<n and buf[j+2] in _PG_HEX:k=_pg_run(buf,j+2,_PG_HEX)
        else:
            k=_pg_run(buf,j,_PG_DIGITS)
            if k==j:return i
        return _pg_run(buf,k,_PG_ALPHA)
    def real(i):
        j=i+1 if i<n and buf[i] in b'+-' else i
        k=_pg_run(buf,j,_PG_DIGITS)
        if k>=n or buf[k]!=0x2E:return i
        k=_pg_run(buf,k+1,_PG_DIGITS)
        if k<n and buf[k] in b'Ee':
            m=k+1+(1 if k+1<n and buf[k+1] in b'+-' else 0);e=_pg_run(buf,m,_PG_DIGITS)
            if e>m:k=e
        return k
    def string(i):
        if i>=n or buf[i]!=0x27:return i
        j=i+1
        while j<n:
            c=buf[j]
            if c==0x27:
                if buf[j+1:j+2]==b"'":j+=2;continue
                return j+1
            if c==0x0A:return i
            if c==0x5C:
                if j+1>=n or buf[j+1]==0x0A:return i
                j+=2;continue
            j+=1
        return i
    while i<n:
        c=buf[i]
        if c==0x0A:yield 'eol',b'\n',line;line+=1;i+=1;continue
        if c in b' \t\r':i+=1;continue
        if c==0x23:
            nl=buf.find(b'\n',i);i=n if nl<0 else nl;continue
        end=ident(i);qual=end
        if end>i and buf[end:end+1]==b'.':
            second=ident(end+1);qual=second if second>end+1 else end
        length,kind=0,'err'
        for size,token in ((end-i,'id'),(qual-i if qual>end else 0,'qid'),(string(i)-i,'string'),
                           (_pg_run(buf,i+1,_PG_USTRING)-i if c in _PG_LETTER else 0,'ustring'),
                           (integer(i)-i,'int'),(real(i)-i,'real'),(1 if c==0x3D else 0,'eq')):
            if size>length:length,kind=size,token
        if length==0:length=1
        yield kind,buf[i:i+length],line;i+=length
    yield None,b'',line


def _pg_deescape(raw):
    body=raw[1:-1];out=bytearray();i=0
    simple={ord('b'):8,ord('f'):12,ord('n'):10,ord('r'):13,ord('t'):9}
    while i<len(body):
        c=body[i]
        if c==0x5C and i+1<len(body):
            nxt=body[i+1]
            if nxt in simple:out.append(simple[nxt]);i+=2
            elif 0x30<=nxt<=0x37:
                j=i+1;value=0
                while j<len(body) and j<i+4 and 0x30<=body[j]<=0x37:value=value*8+body[j]-0x30;j+=1
                out.append(value&0xFF);i=j
            else:out.append(nxt);i+=2
        elif c==0x27 and body[i+1:i+2]==b"'":out.append(0x27);i+=2
        else:out.append(c);i+=1
    return bytes(out)


def _pg_listing(path):
    """Names and lstat kinds of one include_dir directory, opened under POSTGRESQL_DIR without following links.

    Every component is opened with O_NOFOLLOW relative to its parent descriptor, so the directory listed
    and every entry inspected are inside the permitted root. A path that is not lexically normal, leaves
    the root, passes through a symlink or contains a symlinked entry is not observed (None); PostgreSQL
    would follow those links, so the controller reports the directory as unobserved instead of guessing."""
    if not path.startswith(POSTGRESQL_DIR+'/') or os.path.normpath(path)!=path:return None
    parts=path.split('/')[1:]
    if any(part in ('','.','..') for part in parts):return None
    try:fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    except OSError:return None
    try:
        for part in parts:
            try:child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            except FileNotFoundError:return {'state':'absent','entries':[]}
            except PermissionError:return {'state':'unreadable','entries':[]}
            except OSError:return None
            os.close(fd);fd=child
        found=[]
        try:
            with os.scandir(fd) as listing:
                for entry in listing:
                    if len(found)>=POSTGRESQL_LISTING_LIMIT or len(entry.name)>255:return None
                    try:mode=os.stat(entry.name,dir_fd=fd,follow_symlinks=False).st_mode
                    except OSError:mode=None
                    if mode is not None and stat.S_ISLNK(mode):return None
                    kind='unstatable' if mode is None else 'file' if stat.S_ISREG(mode) else 'dir' if stat.S_ISDIR(mode) else 'other'
                    found.append({'name':entry.name,'kind':kind})
        except PermissionError:return {'state':'unreadable','entries':[]}
        except OSError:return None
        return {'state':'present','entries':sorted(found,key=lambda e:e['name'])}
    finally:os.close(fd)


def parse_postgresql(data,path):
    """Reduce one file to app/postgresql_commands statements (PostgreSQL 16 guc-file.l). Nothing is executed."""
    result={'parsed':False,'statements':[],'truncated':False,'dropped':0}
    if b'\x00' in data:return result
    try:data.decode('utf-8')
    except UnicodeDecodeError:return result
    statements=result['statements'];stream=_pg_tokens(data);errors=0
    def add(item):
        if len(statements)>=POSTGRESQL_STATEMENT_LIMIT:result['truncated']=True;return False
        statements.append(item);return True
    while True:
        token,raw,line=next(stream)
        if token is None:break
        if token=='eol':continue
        failed=token not in ('id','qid')
        if not failed:
            name=raw.decode('utf-8','backslashreplace');token,raw,_=next(stream)
            if token=='eq':token,raw,_=next(stream)
            if token not in ('id','string','int','real','ustring'):failed=True
        if not failed:
            value=(_pg_deescape(raw) if token=='string' else raw).decode('utf-8','backslashreplace')
            token,raw,_=next(stream)
            if token not in ('eol',None):failed=True
        if failed:
            if not add({'line':line,'op':'error'}):break
            errors+=1
            if errors>=POSTGRESQL_SYNTAX_ERRORS:break
            while token not in ('eol',None):token,raw,_=next(stream)
            if token is None:break
            continue
        low=name.lower()
        if low in POSTGRESQL_INCLUDES:
            if len(value)>POSTGRESQL_VALUE_LIMIT:result['truncated']=True;break
            item={'line':line,'op':'include','directive':low,'value':value}
            if low=='include_dir':
                target=value if value.startswith('/') else os.path.normpath(os.path.join(os.path.dirname(path),value))
                item['listing']=_pg_listing(target) if value.strip(' \t\r\n') else None
            if not add(item):break
        elif low in POSTGRESQL_KEPT:
            redacted=False
            if low in POSTGRESQL_COMMANDS:value,redacted=redact_cron_command(value)
            if len(value)>POSTGRESQL_VALUE_LIMIT:result['truncated']=True;break
            if not add({'line':line,'op':'set','name':low,'value':value,'redacted':redacted}):break
        else:result['dropped']+=1
        if token is None:break
    result['parsed']=True
    return result


# pam_namespace (#1564): /etc/security/namespace.conf and every non-hidden namespace.d/*.conf drop-in are
# reduced, from the exact hashed bytes, to the lines app/pam_namespace_init reads: getline() splits on '\n',
# leading isspace is skipped, the first '#' ends the line (even inside quotes) and empty lines are dropped.
# Each remaining line keeps its number and text, because every field (polydir, instance prefix, method
# flags with iscript=, uids) decides which init script root runs on session open. A line longer than the
# text limit is withheld by number and the line limit truncates; both leave the view incomplete. Nothing
# is run.
PAM_NAMESPACE_CONF = '/etc/security/namespace.conf'
PAM_NAMESPACE_D = '/etc/security/namespace.d'
PAM_NAMESPACE_LINE_LIMIT = 1024
PAM_NAMESPACE_TEXT_LIMIT = 8192
PAM_NAMESPACE_SPACE = ' \t\n\v\f\r'


PAM_STACK_ROOTS=('/etc/pam.d','/usr/lib/pam.d')
PAM_STACK_FLAGS=('debug','unmnt_remnt','unmnt_only','require_selinux','use_current_context',
                 'use_default_context','mount_private','ignore_config_error','ignore_instance_parent_mode',
                 'iscript','no_unmount_on_close','unmount_on_close','use_cwd')


def pam_stack_path(path):
    return path.rpartition('/')[0] in PAM_STACK_ROOTS


def pam_evidence_path(path):
    return pam_stack_path(path) or path in (PAM_NAMESPACE_CONF,'/etc/security/namespace.init') or path.startswith(PAM_NAMESPACE_D+'/')


def pam_session_projection(data):
    """Keep session dispatch and namespace flags. No authentication options or other module arguments."""
    if len(data)>262144 or re.search(rb'[\x00-\x08\x0b-\x1f\x7f]',data):return None
    try:lines=data.decode('utf8').split('\n')
    except UnicodeError:return None
    if len(lines)>4096:return None
    reduced=['']*len(lines)
    first=None;pending=''
    for number,raw in enumerate(lines):
        if len(raw.encode())>1000:return None
        stripped=raw.lstrip(' \t')
        if not stripped or stripped.startswith('#'):continue
        if first is None:first=number
        if '#' not in raw and raw.rstrip(' \t').endswith('\\'):
            pending+=raw.rstrip(' \t')[:-1]+' '
            if len(pending.encode())>1000:return None
            continue
        line=pending+raw.partition('#')[0]
        start=first;first=None;pending=''
        if len(line.encode())>999:return None
        line=line.strip(' \t')
        if re.match(r'-?(?:auth|account|password)[ \t]',line,re.I):
            continue
        include=re.fullmatch(r'@include[ \t]+([A-Za-z0-9_./+-]{1,240})',line,re.I)
        if include:
            reduced[start]='@include '+include[1]
            continue
        parsed=re.fullmatch(r'(-?session)[ \t]+(\[[a-zA-Z0-9_= \t-]+\]|[A-Za-z]+)[ \t]+([A-Za-z0-9_./+-]{1,240})(?:[ \t]+(.*))?',line,re.I)
        if not parsed:return None
        kind,control,module,args=parsed.groups()
        prefix=kind.lower()+' '+control.lower()+' '
        if control.lower() in ('include','substack'):
            reduced[start]=prefix+module
        elif module.rsplit('/',1)[-1]=='pam_namespace.so':
            flags=(args or '').split()
            if len(flags)>32 or any(flag not in PAM_STACK_FLAGS for flag in flags):return None
            reduced[start]=prefix+module+(' '+' '.join(flags) if flags else '')
        else:
            reduced[start]='session optional other.so'
    return None if first is not None else '\n'.join(reduced)


def pam_stack_capture(report,stacks,md5,deadline):
    if not md5 or len(md5)>128 or len(json.dumps(stacks))>196608 or time.monotonic()>deadline:return
    rpm=_bridge().rpm_backend()
    packages=None
    if all(re.fullmatch(r'/[A-Za-z0-9_./+-]+',p) for p in md5):
        packages=startup_file_rpm(md5,deadline,md5.__contains__,128) if rpm else dpkg_evidence(md5,deadline,128)
    report['pam_stack']={'stacks':stacks,'backend':'rpm' if rpm else 'dpkg','packages':packages}


def pam_namespace_reads(path):
    if path==PAM_NAMESPACE_CONF:return True
    name=path[len(PAM_NAMESPACE_D)+1:]
    return path.startswith(PAM_NAMESPACE_D+'/') and '/' not in name and name.endswith('.conf') and not name.startswith('.')


def parse_pam_namespace(data):
    """Reduce namespace.conf or one namespace.d drop-in to the lines app/pam_namespace_init evaluates."""
    result={'parsed':False,'error':None,'lines':[],'withheld':[],'truncated':False}
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    raw=text.split('\n')
    if raw and raw[-1]=='':raw.pop()
    for number,line in enumerate(raw,1):
        line=line.lstrip(PAM_NAMESPACE_SPACE).split('#',1)[0]
        if not line:continue
        if len(result['lines'])+len(result['withheld'])>=PAM_NAMESPACE_LINE_LIMIT:result['truncated']=True;break
        if len(line)>PAM_NAMESPACE_TEXT_LIMIT:result['withheld'].append(number);continue
        result['lines'].append({'line':number,'text':line})
    result['parsed']=True
    return result


# DKMS (#1524): dkms sources /etc/dkms/framework.conf, framework.conf.d/*.conf and per-module overrides
# /etc/dkms/<module>[-<version>[-<kernel>[-<arch>]]].conf with bash as root, so every line of them is root
# shell code. Each is reduced, from the exact hashed bytes, to the lines app/dkms_hooks.parse_assignments
# reads: lines split on '\n'; a line that is empty or a '#' comment after leading spaces and tabs is dropped.
# Every other line keeps its number and exact text, because any of them can run a command or set a hook.
# A line the best-effort credential redaction would change, or one longer than the text limit, is withheld
# by number (the controller treats it as not understood) and the line limit truncates. Nothing is sourced.
DKMS_DIR = '/etc/dkms'
DKMS_FRAMEWORK = '/etc/dkms/framework.conf'
DKMS_FRAMEWORK_D = '/etc/dkms/framework.conf.d'
DKMS_LINE_LIMIT = 1024
DKMS_TEXT_LIMIT = 4096
# Module-signing secrets: scripts/sign-file reads KBUILD_SIGN_PIN as the private-key passphrase or PKCS#11
# PIN, and these files are sourced as the shell that signs modules. The shared cron redaction has no 'pin'
# word, so any line with a 'pin' name component (KBUILD_SIGN_PIN, SIGN_PIN, mok_key_pin, pin-value=, --pin)
# is withheld too. persistence.DKMS_SIGNING_SECRET mirrors this rule.
DKMS_SIGNING_SECRET = re.compile(r'(?i)(?<![a-z0-9])pin(?:code)?(?![a-z])')


# Module dkms.conf files (#1524 increment 4): dkms add -m <module> -v <version> uses /usr/src/<module>-<version>
# as the source tree, and dkms sources its dkms.conf with bash as root on every add, build, install, status and
# remove. Only that one file per top-level /usr/src directory is captured: /usr/src is listed once (names and
# lstat kinds, read-only), each non-symlinked directory is opened with O_NOFOLLOW and checked against its lstat
# identity, and nothing else in the source trees is read. The listing is built-in only while no saved custom
# path equals, contains or is inside /usr/src, so stored policies keep their own traversal.
DKMS_SOURCE_ROOT = '/usr/src'
DKMS_MODULE_CONF = 'dkms.conf'
DKMS_SOURCE_NAME = r'[A-Za-z0-9][A-Za-z0-9_.+:~-]{0,199}'
DKMS_SOURCE_LIMIT = 64


def dkms_module_conf(path):
    return re.fullmatch(re.escape(DKMS_SOURCE_ROOT)+'/'+DKMS_SOURCE_NAME+'/'+re.escape(DKMS_MODULE_CONF),path) is not None


def dkms_source_listing(paths):
    root=DKMS_SOURCE_ROOT
    return not any(v==root or v.startswith(root+'/') or root.startswith(v+'/') for v in paths if not promoted_custom_path(v))


def dkms_reads(path):
    if path==DKMS_FRAMEWORK or dkms_module_conf(path):return True
    for root in (DKMS_FRAMEWORK_D,DKMS_DIR):
        name=path[len(root)+1:]
        if path.startswith(root+'/') and name and '/' not in name:
            return name.endswith('.conf') and not (root==DKMS_FRAMEWORK_D and name.startswith('.'))
    return False


def parse_dkms_conf(data):
    """Reduce one /etc/dkms file dkms sources to the lines app/dkms_hooks evaluates."""
    result={'parsed':False,'error':None,'lines':[],'withheld':[],'truncated':False}
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    for number,line in enumerate(text.split('\n'),1):
        stripped=line.lstrip(' \t')
        if not stripped or stripped.startswith('#'):continue
        if len(result['lines'])+len(result['withheld'])>=DKMS_LINE_LIMIT:result['truncated']=True;break
        if len(line)>DKMS_TEXT_LIMIT or redact_cron_command(line)[1] or DKMS_SIGNING_SECRET.search(line):result['withheld'].append(number);continue
        result['lines'].append({'line':number,'text':line})
    result['parsed']=True
    return result


# Samba (#1580): every regular file under /etc/samba is reduced, from the exact hashed bytes, to the
# logical lines app/samba_commands reads (lib/util/tini.c line handling, Samba 4.19). Section headers, the
# parameters the contract tracks and the line Samba rejects a file at are kept; every other line, including
# passwords and smbpasswd entries, is dropped and counted. Command values use the best-effort credential
# redaction used for cron commands. Nothing is run.
SAMBA_DIR = '/etc/samba'
SAMBA_LINE_LIMIT = 4000
SAMBA_VALUE_LIMIT = 4096
SAMBA_NAME_LIMIT = 1024
SAMBA_SPACE = ' \t\n\v\f\r'
SAMBA_COMMANDS = frozenset((
    'root preexec','preexec','exec','root postexec','postexec',
    'add user script','delete user script','rename user script','add machine script','add group script',
    'delete group script','add user to group script','delete user from group script','set primary group script',
    'check password script','passwd program','username map script','add share command','change share command',
    'delete share command','addprinter command','deleteprinter command','addport command','enumports command',
    'shutdown script','abort shutdown script','get quota command','set quota command','panic action',
    'message command','wins hook','log nt token command',
    'print command','lpq command','lprm command','lppause command','lpresume command','queuepause command',
    'queueresume command','dfree command','magic script','dns update command','nsupdate command',
    'samba kcc command','spn update command','gpo update command','mit kdc command'))
SAMBA_KEPT = frozenset(SAMBA_COMMANDS|{'root preexec close','preexec close','available','include','copy','config file',
                                       'config backend','enable asu support','force user','admin users',
                                       'printing','printable','print ok'})
# Format 2 (#1580 increment 6) also keeps the printing, printable and print ok lines. Format 3 (increment 7)
# adds 'accounts': the uid of each force user name in the file, looked up read-only through NSS the way smbd's
# Get_Pwnam does (lowercase, then as given, then uppercase; username level 0). Names that do not resolve, names
# with a % macro, ':' or non-ASCII text, and names past the limit are left out, so the controller keeps them
# unresolved.
SAMBA_FORMAT = 3
SAMBA_ACCOUNTS = 32
SAMBA_ACCOUNT_NAME = 256


def _samba_key(name):
    return ''.join(ch for ch in name if ch not in SAMBA_SPACE).lower()


SAMBA_KEYS = {_samba_key(n):n for n in SAMBA_KEPT}
SAMBA_COMMAND_KEYS = frozenset(_samba_key(n) for n in SAMBA_COMMANDS)


def samba_reads(path):
    return path.startswith(SAMBA_DIR+'/')


def _samba_logical_lines(text):
    """Yield (first_line_number, line) exactly like app/samba_commands._logical_lines (tini.c get_line)."""
    i,n,lineno=0,len(text),1
    while True:
        while i<n and text[i] in SAMBA_SPACE and text[i]!='\n':i+=1
        if i>=n:return
        start=lineno
        if text[i]=='\n':i+=1;lineno+=1;continue
        if text[i] in '#;':
            nl=text.find('\n',i)
            if nl<0:return
            i=nl+1;lineno+=1;continue
        buf=[]
        while i<n:
            c=text[i];i+=1
            if c=='\n':
                lineno+=1
                if buf and buf[-1]=='\\':buf.pop();continue
                if len(buf)>1 and buf[-2]=='\\' and buf[-1] in SAMBA_SPACE:del buf[-2:];continue
                break
            if buf and buf[-1] in SAMBA_SPACE and c in SAMBA_SPACE:continue
            buf.append(c)
        yield start,''.join(buf)


def _samba_trim(value):
    if value[:1] and value[0] in SAMBA_SPACE:value=value[1:]
    if value and value[-1] in SAMBA_SPACE:value=value[:-1]
    return value


def samba_account_name(name):
    """Whether a force user value is looked up: printable ASCII without a % macro or ':', within the limit."""
    return 0<len(name)<=SAMBA_ACCOUNT_NAME and name.isascii() and name.isprintable() and '%' not in name and ':' not in name


def samba_accounts(lines):
    """uid of each force user name in the kept lines, resolved like smbd Get_Pwnam_internals. Nothing is run."""
    import pwd
    names=[]
    for item in lines:
        if item['op']=='set' and _samba_key(item['name'])=='forceuser' and samba_account_name(item['value']) and item['value'] not in names:
            names.append(item['value'])
    found={}
    for name in names[:SAMBA_ACCOUNTS]:
        for candidate in dict.fromkeys((name.lower(),name,name.upper())):
            try:found[name]=pwd.getpwnam(candidate).pw_uid;break
            except (KeyError,UnicodeError,ValueError,OverflowError):continue
    return found


def parse_smb_conf(data):
    """Reduce one /etc/samba file to the logical lines app/samba_commands evaluates. Nothing is executed."""
    result={'parsed':False,'error':None,'lines':[],'dropped':0,'truncated':False,'format':SAMBA_FORMAT,'accounts':{}}
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    lines=result['lines']
    def add(item):
        if len(lines)>=SAMBA_LINE_LIMIT:result['truncated']=True;return False
        lines.append(item);return True
    for lineno,line in _samba_logical_lines(text):
        if line.startswith('['):
            end=line.find(']',1)
            if end<0:add({'line':lineno,'op':'reject','reason':'section_without_bracket'});break
            name=line[1:end]
            if len(name)>SAMBA_NAME_LIMIT:result['truncated']=True;break
            if not add({'line':lineno,'op':'section','name':name}):break
            continue
        if '=' not in line:result['dropped']+=1;continue
        name,value=line.split('=',1);name=_samba_trim(name)
        if not name:add({'line':lineno,'op':'reject','reason':'empty_parameter_name'});break
        key=_samba_key(name)
        if key not in SAMBA_KEYS:result['dropped']+=1;continue
        value=_samba_trim(value);redacted=False
        if key in SAMBA_COMMAND_KEYS:value,redacted=redact_cron_command(value)
        if len(name)>SAMBA_NAME_LIMIT or len(value)>SAMBA_VALUE_LIMIT:result['truncated']=True;break
        if not add({'line':lineno,'op':'set','name':name,'value':value,'redacted':redacted}):break
    result['parsed']=True
    result['accounts']=samba_accounts(lines)
    return result


# CUPS (#1532): /etc/cups/printers.conf and /etc/cups/cups-files.conf are reduced, from the exact hashed bytes,
# to the directive rows app/cups_backends reads (cupsFileGets/cupsFileGetConf, CUPS 2.4.7). Nothing is run.
# printers.conf keeps queue sections, State and DeviceURI with the user:password@ part removed exactly as
# cupsdSetDeviceURI builds argv[0]; the full URI, which can hold a password, never leaves the host.
# cups-files.conf keeps User, Group, ServerRoot and ServerBin. Every other line is dropped and counted.
# stat() (symlinks followed) of each backend <ServerBin>/backend/<scheme> under the packaged ServerBin, its
# directory and any configured ServerBin, and the passwd/group ids of the accounts the contract names,
# are observed read-only.
CUPS_DIR = '/etc/cups'
CUPS_FILES = {'/etc/cups/printers.conf':'printers','/etc/cups/cups-files.conf':'cups_files'}
CUPS_SERVER_BIN = '/usr/lib/cups'
CUPS_BUFFERS = {'printers':4096,'cups_files':2048}
CUPS_KEPT = {'printers':frozenset(('<printer','<defaultprinter','</printer>','</defaultprinter>','deviceuri','state')),
             'cups_files':frozenset(('user','group','serverroot','serverbin'))}
CUPS_SPACE = ' \t\n\v\f\r'
CUPS_LINE_LIMIT = 4000
CUPS_LONG_LINES = 64
CUPS_OBSERVED_LIMIT = 256
CUPS_URI_BUFFER = 1024
# Query option names the CUPS 2.4 ipp, lpd, socket, usb and dnssd backends and HPLIP's hp backend read (options are
# separated by '&' or '+'). None of them carries a credential, so a DeviceURI whose query uses only these names is
# sent unchanged. Any other name is unknown and may hold a secret, so that URI is withheld.
CUPS_URI_QUERY_KEYS = frozenset(('banner','compression','contimeout','device','encryption','format','hostname',
                                 'interface','ip','mode','order','port','reserve','sanitize_title','serial','snmp',
                                 'timeout','uuid','version','waiteof','waitjob','waitprinter','zc'))


def _cups_line(raw):
    """cupsFileGetConf on one line, exactly as app/cups_backends.parse_conf_line."""
    buf=raw;hash_at=buf.find('#')
    if hash_at>=0:
        if hash_at>0 and buf[hash_at-1]=='\\':buf=buf[:hash_at-1]+buf[hash_at:]
        else:
            end=hash_at
            while end>0 and buf[end-1] in CUPS_SPACE:end-=1
            buf=buf[:end]
    buf=buf.lstrip(CUPS_SPACE)
    if not buf:return None
    split=0
    while split<len(buf) and buf[split] not in CUPS_SPACE:split+=1
    directive=buf[:split];value=buf[split:].lstrip(CUPS_SPACE)
    if not value:return directive,None
    if directive.startswith('<'):
        if not value.endswith('>'):return directive,None
        value=value[:-1]
    return directive,value.rstrip(CUPS_SPACE)


def cups_device_argv0(uri):
    """argv[0] as cupsdSetDeviceURI builds it: at most 1023 bytes, without the user:password@ part."""
    buffer=uri.encode('utf-8')[:CUPS_URI_BUFFER-1].decode('utf-8','ignore')
    colon=buffer.find(':')
    if colon<0:return buffer
    start=colon+1
    while start<len(buffer) and buffer[start]=='/':start+=1
    slash=buffer.find('/',start)
    if slash<0:slash=len(buffer)
    at=buffer.find('@',start)
    if 0<=at<slash:buffer=buffer[:start]+buffer[at+1:]
    return buffer


def cups_uri_disclosable(argv0):
    """Whether an argv[0] can leave the host: no '@' (smbspool takes credentials after the last '@' anywhere in
    the URI, such as smb://workgroup/user:password@server/share), no fragment and only known query option names."""
    if '@' in argv0 or '#' in argv0:return False
    query=argv0.find('?')
    if query<0:return True
    return all(part.split('=',1)[0].lower() in CUPS_URI_QUERY_KEYS for part in re.split(r'[&+]',argv0[query+1:]))


CUPS_SCHEME = re.compile(r'[A-Za-z][A-Za-z0-9+.-]{0,63}')


def cups_withheld_scheme(uri):
    """'<scheme>:' for a withheld DeviceURI when the scheme cupsd reads (sscanf %254[^:]) is a plain URI scheme with
    an existing backend under the packaged ServerBin; otherwise None, and the whole value stays on the host."""
    colon=uri.find(':')
    if colon<1:return None
    scheme=uri[:colon]
    if not CUPS_SCHEME.fullmatch(scheme) or scheme.lower()=='file':return None
    return scheme+':' if _cups_stat(CUPS_SERVER_BIN+'/backend/'+scheme) is not None else None


def cups_scheduler(deadline):
    """Read real UID only from a stable packaged cupsd executable."""
    stop=min(deadline,time.monotonic()+.3)
    unknown={'state':'unknown','uid':None}
    seen=[]
    try:
        with os.scandir('/proc') as items:
            for i,item in enumerate(items):
                if i>=2048 or time.monotonic()>=stop:return unknown
                if not item.name.isdecimal():continue
                root='/proc/'+item.name
                try:
                    exe=os.readlink(root+'/exe')
                    if exe not in ('/usr/sbin/cupsd','/usr/bin/cupsd'):continue
                    with open(root+'/status','rb') as f:
                        uid=re.search(rb'^Uid:\s*([0-9]{1,10})\s',f.read(8192),re.M)
                    if not uid or int(uid[1])>0xffffffff or os.readlink(root+'/exe')!=exe:return unknown
                    seen.append(int(uid[1]))
                except FileNotFoundError:
                    continue
    except OSError:
        return unknown
    if len(seen)>1:return {'state':'multiple','uid':None}
    return {'state':'observed','uid':seen[0]} if seen else {'state':'not_seen','uid':None}


def cups_classes(data):
    """Count class membership declarations without collecting names, URIs or access rules."""
    if b'\0' in data or len(data)>262144:return None
    try:lines=data.decode('utf8').splitlines()
    except UnicodeError:return None
    classes=set()
    members=0
    current=None
    for raw in lines:
        if len(raw.encode())>1023:return None
        parsed=_cups_line(raw)
        if not parsed:continue
        key,value=parsed
        key=key.lower()
        if key in ('<class','<defaultclass'):
            if current is not None or not value or value.lower() in classes or len(classes)>=256:return None
            classes.add(value.lower())
            current=set()
        elif key=='</class>':
            if current is None or value is not None:return None
            current=None
        elif key=='printer':
            if current is None or not value or value.lower() in current or members>=4096:return None
            current.add(value.lower())
            members+=1
        elif key.startswith('<') or current is None:return None
    return {'classes':len(classes),'memberships':members} if current is None else None


def cups_alternate(entries, paths, deadline):
    """Observe backend metadata only under a selected custom root or a standard RPM location."""
    reports={e['path']:e['cups'] for e in entries if 'cups' in e}
    printers=reports.get('/etc/cups/printers.conf')
    settings=reports.get('/etc/cups/cups-files.conf')
    if not printers or not settings:return
    bins=[i['value'] for i in settings['lines'] if i['directive'].lower()=='serverbin' and i['value']]
    if not bins:return
    root=bins[-1]
    if not root.startswith('/'):root=CUPS_DIR+'/'+root
    if (root==CUPS_SERVER_BIN or root not in settings['observed'] or not settings['observed'][root]
            or len(root)>3800 or not (root=='/usr/libexec/cups' or any(
                root==p or root.startswith(p+'/') or p==root+'/backend' for p in paths))):
        return
    backend=root+'/backend'
    observed=printers['observed']
    schemes={i['value'].partition(':')[0] for i in printers['lines']
             if i['directive'].lower()=='deviceuri' and i['value'] and ':' in i['value']}
    try:
        with scan_root(Path(backend)) as fd:
            info=os.fstat(fd)
            if len(observed)>=CUPS_OBSERVED_LIMIT:return
            observed[backend]={'mode':info.st_mode,'uid':info.st_uid}
            for scheme in sorted(schemes):
                if len(observed)>=CUPS_OBSERVED_LIMIT or time.monotonic()>=deadline:return
                if not CUPS_SCHEME.fullmatch(scheme) or scheme.lower()=='file':continue
                try:
                    info=os.stat(scheme,dir_fd=fd,follow_symlinks=False)
                    if not stat.S_ISLNK(info.st_mode):
                        observed[backend+'/'+scheme]={'mode':info.st_mode,'uid':info.st_uid}
                except FileNotFoundError:
                    observed[backend+'/'+scheme]=None
    except OSError:
        return


def _cups_stat(path):
    try:info=os.stat(path)
    except FileNotFoundError:return None
    except NotADirectoryError:return None
    return {'mode':info.st_mode,'uid':info.st_uid}


def _cups_accounts(names,ids):
    import grp,pwd
    passwd={};groups={}
    for name in names:
        try:passwd[name]=pwd.getpwnam(name).pw_uid
        except (KeyError,UnicodeError,ValueError):pass
        try:groups[name]=grp.getgrnam(name).gr_gid
        except (KeyError,UnicodeError,ValueError):pass
    for kind,number in ids:
        try:
            if kind=='uid':entry=pwd.getpwuid(number);passwd.setdefault(entry.pw_name,entry.pw_uid)
            else:entry=grp.getgrgid(number);groups.setdefault(entry.gr_name,entry.gr_gid)
        except (KeyError,OverflowError,ValueError):pass
    return {'passwd':passwd,'group':groups}


def parse_cups_conf(data,role):
    """Reduce printers.conf or cups-files.conf to the directive rows app/cups_backends evaluates."""
    result={'parsed':False,'error':None,'lines':[],'long_lines':[],'dropped':0,'truncated':False,
            'credentials_removed':[],'inexact':[],'observed':{},'accounts':{'passwd':{},'group':{}}}
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    physical=re.split(r'\r\n|\r|\n',text)
    if physical and physical[-1]=='':physical.pop()
    limit=CUPS_BUFFERS[role]-1;kept=CUPS_KEPT[role];lines=result['lines']
    for number,raw in enumerate(physical,start=1):
        if len(raw.encode('utf-8'))>limit:
            if len(result['long_lines'])>=CUPS_LONG_LINES:result['truncated']=True;break
            result['long_lines'].append(number);continue
        parsed=_cups_line(raw)
        if parsed is None:continue
        directive,value=parsed
        if directive.lower() not in kept:result['dropped']+=1;continue
        if len(lines)>=CUPS_LINE_LIMIT:result['truncated']=True;break
        if directive.lower()=='deviceuri' and value is not None:
            argv0=cups_device_argv0(value);oversized=len(value.encode('utf-8'))>CUPS_URI_BUFFER-1
            # Only a value the controller re-reads to the same argv[0] is exact. An inexact (oversized or
            # ambiguous, such as a@b@host) URI is withheld entirely: truncation or a second '@' can leave part
            # of a credential in the bounded argv[0], so only the line number leaves the host.
            # A remaining '@', a fragment or an unknown query option can still carry a credential that a backend
            # honours outside the stripped user:password@ part, so that value is withheld the same way.
            # Only the scheme of a withheld value may still leave the host (as '<scheme>:'), and only when it is
            # a URI scheme whose backend exists under the packaged ServerBin, so the queue's backend program and
            # run-as account stay visible without its argv[0].
            if oversized or cups_device_argv0(argv0)!=argv0 or not cups_uri_disclosable(argv0):
                result['inexact'].append(number);value=cups_withheld_scheme(value)
            else:
                if argv0!=value:result['credentials_removed'].append(number)
                value=argv0
        lines.append({'line':number,'directive':directive,'value':value})
    observed=result['observed'];names=['lp','nobody'];ids=[]
    def look(path):
        # Only normalized absolute paths, the form the controller accepts; anything else stays unobserved.
        normal=len(path)<=4096 and path.startswith('/') and not path.startswith('//') and '\x00' not in path \
            and os.path.normpath(path)==path and '..' not in path.split('/')
        if normal and path not in observed and len(observed)<CUPS_OBSERVED_LIMIT:observed[path]=_cups_stat(path)
    if role=='printers':
        look(CUPS_SERVER_BIN);look(CUPS_SERVER_BIN+'/backend')
        for item in lines:
            uri=item['value']
            if item['directive'].lower()!='deviceuri' or uri is None or uri.startswith('file:') or ':' not in uri:continue
            scheme=uri.split(':',1)[0]
            if scheme and '/' not in scheme and scheme not in ('.','..') and len(scheme.encode('utf-8'))<=254:look(CUPS_SERVER_BIN+'/backend/'+scheme)
    else:
        for item in lines:
            name=item['directive'].lower();value=item['value']
            if value is None:continue
            if name=='serverbin':
                look(value if value.startswith('/') else CUPS_DIR+'/'+value)
            elif name in ('user','group'):
                if value[:1].isascii() and value[:1].isdigit():
                    if value.isascii() and value.isdigit() and int(value)<=0xFFFFFFFF:ids.append(('uid' if name=='user' else 'gid',int(value)))
                elif value not in names:names.append(value)
    if len(observed)>=CUPS_OBSERVED_LIMIT:result['truncated']=True
    result['accounts']=_cups_accounts(names[:16],ids[:16])
    result['parsed']=True
    return result


# strongSwan swanctl (#1624): every regular *.conf file under the Debian-family /etc/swanctl and the
# RPM-family /etc/strongswan/swanctl is reduced, from the exact hashed bytes, to the statement stream
# app/strongswan_updown reads (strongSwan 5.9.13 settings lexing). Nothing is run. Section names, include
# patterns and setting keys are kept; only updown values keep their text (with the best-effort credential
# redaction used for cron commands). Every other value, including secrets{} PSKs, is dropped.
SWANCTL_DIRS = ('/etc/swanctl','/etc/strongswan/swanctl')
# strongswan.conf (#1624 increment 5): the Debian-family /etc/strongswan.conf and /etc/strongswan.d, and the
# RPM-family /etc/strongswan/strongswan.conf and /etc/strongswan/strongswan.d, are reduced the same way so the
# controller can decide whether charon loads the updown plugin. Only load and load_modular values keep their text.
STRONGSWAN_CONF_FILES = ('/etc/strongswan.conf','/etc/strongswan/strongswan.conf')
STRONGSWAN_CONF_DIRS = ('/etc/strongswan.d','/etc/strongswan/strongswan.d')
SWANCTL_KEPT = ('updown',)
STRONGSWAN_CONF_KEPT = ('load','load_modular')
SWANCTL_TEXT_LIMIT = 1024*1024
SWANCTL_STATEMENT_LIMIT = 2000
SWANCTL_NAME_LIMIT = 1024
SWANCTL_ESCAPES = {'"':'"','\\':'\\','n':'\n','t':'\t','r':'\r'}


def strongswan_conf_reads(path):
    return path in STRONGSWAN_CONF_FILES or (path.endswith('.conf') and any(path.startswith(d+'/') for d in STRONGSWAN_CONF_DIRS))


def swanctl_reads(path):
    return strongswan_conf_reads(path) or (path.endswith('.conf') and any(path.startswith(d+'/') for d in SWANCTL_DIRS))


def _swanctl_tokens(text):
    """Tokens exactly as app/strongswan_updown.tokenize, or ('error', code, line) on a lexing gap."""
    out=[];i=0;line=1;n=len(text)
    while i<n:
        ch=text[i]
        if ch=='\n':out.append(('nl',None,line));line+=1;i+=1
        elif ch in ' \t\r':i+=1
        elif ch=='#':
            while i<n and text[i]!='\n':i+=1
        elif ch in '{}=':out.append((ch,None,line));i+=1
        elif ch=='"':
            start=line;i+=1;buf=[]
            while True:
                if i>=n:return ('error','unterminated_quote',start)
                ch=text[i]
                if ch=='"':i+=1;break
                if ch=='\\':
                    if i+1>=n or text[i+1] not in SWANCTL_ESCAPES:return ('error','escape_sequence',line)
                    buf.append(SWANCTL_ESCAPES[text[i+1]]);i+=2;continue
                if ch=='\n':line+=1
                buf.append(ch);i+=1
            out.append(('string',''.join(buf),start))
        else:
            start=i
            while i<n and text[i] not in '\n#{}=" \t\r':i+=1
            out.append(('word',text[start:i],line))
    return out


def parse_swanctl(data,kept_keys=SWANCTL_KEPT):
    """Reduce one swanctl or strongswan.conf file to app/strongswan_updown statements. Nothing is executed."""
    result={'parsed':False,'statements':[],'truncated':False,'dropped':0}
    if len(data)>SWANCTL_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    result['parsed']=True
    statements=result['statements']
    tokens=_swanctl_tokens(text)
    if isinstance(tokens,tuple):
        statements.append({'line':tokens[2],'op':'error','code':tokens[1]});return result
    def bounded(value,limit=SWANCTL_NAME_LIMIT):
        if len(value)>limit:result['truncated']=True;return None
        return value
    def add(item):
        if len(statements)>=SWANCTL_STATEMENT_LIMIT:result['truncated']=True;return False
        statements.append(item);return True
    i=0;n=len(tokens)
    while i<n and not result['truncated']:
        kind,value,line=tokens[i]
        if kind=='nl':i+=1;continue
        if kind=='}':add({'line':line,'op':'close'});i+=1;continue
        if kind not in ('word','string'):add({'line':line,'op':'error','code':'syntax'});break
        nxt=tokens[i+1][0] if i+1<n else None
        if kind=='word' and value=='include' and nxt in ('word','string'):
            j=i+1;parts=[]
            while j<n and tokens[j][0] in ('word','string'):parts.append(tokens[j][1]);j+=1
            pattern=bounded(' '.join(parts))
            if pattern is not None:add({'line':line,'op':'include','pattern':pattern})
            i=j;continue
        if nxt=='{':
            name=bounded(value)
            if name is not None:add({'line':line,'op':'open','name':name})
            i+=2;continue
        if nxt=='=':
            j=i+2;parts=[]
            while j<n and tokens[j][0] in ('word','string'):parts.append(tokens[j][1]);j+=1
            key=bounded(value)
            if key is None:break
            joined=' '.join(parts);kept=None;redacted=False
            if key in kept_keys:
                kept,redacted=redact_cron_command(joined)
                if bounded(kept,CRON_COMMAND_LIMIT) is None:break
            # A following '=' or '{' starts the next statement, which reports the syntax gap on its own line.
            if not add({'line':line,'op':'set','key':key,'value':kept,'redacted':redacted}):break
            # Counted only once the setting is emitted: a setting past the statement cap is not a dropped value (#1680).
            if key not in kept_keys and joined:result['dropped']+=1
            i=j;continue
        add({'line':line,'op':'error','code':'syntax'});break
    return result


def reduce_strongswan(path,data):
    """Reduce a swanctl file (updown values kept) or a strongswan.conf file (load and load_modular kept)."""
    return parse_swanctl(data,STRONGSWAN_CONF_KEPT if strongswan_conf_reads(path) else SWANCTL_KEPT)


# Legacy strongSwan ipsec.conf (#1624 increment 8): /etc/ipsec.conf, the RPM-family /etc/strongswan/ipsec.conf
# and every regular *.conf file under /etc/ipsec.d and /etc/strongswan/ipsec.d (never private/) are reduced,
# from the exact hashed bytes, to the statement stream app/strongswan_ipsec_conf reads (strongSwan 5.9.13
# starter lexing). Nothing is run. Section keywords and names, include patterns and setting keys are kept;
# only the values that decide which updown command charon runs keep their text (leftupdown/rightupdown with
# the best-effort credential redaction used for cron commands). Every other value is dropped.
IPSEC_CONF_FILES = ('/etc/ipsec.conf','/etc/strongswan/ipsec.conf')
IPSEC_CONF_DIRS = ('/etc/ipsec.d','/etc/strongswan/ipsec.d')
IPSEC_CONF_KEPT = ('auto','also','left','right','leftfirewall','rightfirewall')
IPSEC_CONF_COMMANDS = ('leftupdown','rightupdown')
IPSEC_CONF_SECTIONS = ('include','conn','ca','config')
IPSEC_CONF_SPACE = ' \t\r'
IPSEC_CONF_ESCAPES = {'n':'\n','t':'\t'}


def ipsec_literals(entries):
    import ipaddress
    addresses = set()
    for row in entries:
        for item in row.get('ipsec_conf', {}).get('statements', []):
            if item.get('op') != 'set' or item.get('key') not in ('left', 'right'):
                continue
            for word in (item.get('value') or '').split(','):
                try:
                    addresses.add(str(ipaddress.ip_address(word.strip())))
                except ValueError:
                    continue
    return addresses


def ipsec_local_matches(entries, deadline):
    """Only disclose which IP literals already in the receipt are present locally."""
    import ipaddress
    candidates = ipsec_literals(entries)
    if not candidates or len(candidates) > 256 or deadline-time.monotonic() < 1:
        return None
    try:
        text, err, status = _bridge().bounded(['ip', '-j', 'address', 'show'],
            timeout=min(2, deadline-time.monotonic()), limit=262144, return_status=True)
        if status or err:
            return None
        devices = json.loads(text)
        if not isinstance(devices, list) or not devices:
            return None
        local = set()
        for device in devices:
            if not isinstance(device['addr_info'], list):
                return None
            for info in device['addr_info']:
                local.add(str(ipaddress.ip_address(info['local'])))
        return sorted(candidates & local) if local else None
    except Exception:
        return None


def ipsec_daemons(deadline):
    """Observe packaged executables and effective user IDs, without reading arguments."""
    stop = min(deadline, time.monotonic()+.3)
    uids, daemons = set(), set()
    limited = False
    try:
        with os.scandir('/proc') as items:
            for index, item in enumerate(items):
                if index >= 2048 or time.monotonic() >= stop:
                    limited = True
                    break
                if not item.name.isdecimal():
                    continue
                root = '/proc/'+item.name
                try:
                    exe = os.readlink(root+'/exe')
                    match = re.fullmatch(r'/usr/(?:lib(?:64|exec)?/(?:ipsec|strongswan)|sbin)/(charon|charon-systemd|starter|pluto)', exe)
                    if not match:
                        continue
                    name = match[1]
                    if name.startswith('charon'):
                        with open(root+'/status','rb') as stream:
                            uid = re.search(rb'^Uid:\s*[0-9]+\s+([0-9]{1,10})\s', stream.read(8192), re.M)
                        if not uid or int(uid[1]) > 0xffffffff:
                            limited = True
                            continue
                    if os.readlink(root+'/exe') != exe:
                        limited = True
                        continue
                    daemons.add(name)
                    if name.startswith('charon'):
                        uids.add(int(uid[1]))
                except FileNotFoundError:
                    continue
                except OSError:
                    limited = True
    except OSError:
        limited = True
    return {'daemons':sorted(daemons), 'limited':limited,
            'uid':next(iter(uids)) if len(uids)==1 else None}


def ipsec_conf_reads(path):
    if path in IPSEC_CONF_FILES:return True
    for d in IPSEC_CONF_DIRS:
        if path.startswith(d+'/') and path.endswith('.conf') and not path.startswith(d+'/private/'):return True
    return False


def _ipsec_conf_tokens(text):
    """Tokens exactly as app/strongswan_ipsec_conf.tokenize, or ('error', code, line) on a lexing gap."""
    out=[];i=0;line=1;n=len(text);bol=True
    while i<n:
        ch=text[i]
        if ch=='\n':out.append(('nl',None,line));line+=1;i+=1;bol=True;continue
        if ch in IPSEC_CONF_SPACE:
            if bol:out.append(('indent',None,line))
            while i<n and text[i] in IPSEC_CONF_SPACE:i+=1
            bol=False;continue
        bol=False
        if ch=='#':
            while i<n and text[i]!='\n':i+=1
        elif ch=='=':out.append(('=',None,line));i+=1
        elif ch=='"':
            start=line;i+=1;buf=[]
            while True:
                if i>=n:return ('error','unterminated_quote',start)
                ch=text[i]
                if ch=='"':i+=1;break
                if ch=='\\' and i+1<n:
                    nxt=text[i+1];buf.append(IPSEC_CONF_ESCAPES.get(nxt,nxt));line+=nxt=='\n';i+=2;continue
                if ch=='\n':line+=1
                buf.append(ch);i+=1
            out.append(('string',''.join(buf),start))
        else:
            start=i
            while i<n and text[i] not in '\n#="' and text[i] not in IPSEC_CONF_SPACE:i+=1
            out.append(('word',text[start:i],line))
    return out


def parse_ipsec_conf(data):
    """Reduce one ipsec.conf file to app/strongswan_ipsec_conf statements. Nothing is executed."""
    result={'parsed':False,'statements':[],'truncated':False,'dropped':0}
    if len(data)>SWANCTL_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    result['parsed']=True
    statements=result['statements']
    tokens=_ipsec_conf_tokens(text)
    if isinstance(tokens,tuple):
        statements.append({'line':tokens[2],'op':'error','code':tokens[1],'indented':False,'at':tokens[2]});return result
    def add(item):
        if len(statements)>=SWANCTL_STATEMENT_LIMIT:result['truncated']=True;return False
        statements.append(item);return True
    def error(line,indented,at):
        # starter reports a stray '=' in a value at its own line, after any multi-line string before it.
        add({'line':line,'op':'error','code':'syntax','indented':indented,'at':at})
    i=0;n=len(tokens)
    while i<n:
        if tokens[i][0]=='nl':i+=1;continue
        j=i
        while j<n and tokens[j][0]!='nl':j+=1
        stmt=tokens[i:j];i=j;line=stmt[0][2]
        if stmt[0][0]=='indent':
            stmt=stmt[1:]
            if not stmt:continue
            # starter rejects the whole configuration at the first syntax error, so it ends the stream.
            if len(stmt)<2 or stmt[0][0]!='word' or stmt[1][0]!='=':error(line,True,line);break
            values=stmt[2:]
            bad=[t for t in values if t[0] not in ('word','string')]
            if bad:error(line,True,bad[0][2]);break
            key=stmt[0][1]
            if len(key)>SWANCTL_NAME_LIMIT:result['truncated']=True;break
            joined=' '.join(t[1] for t in values);value=None;redacted=False
            if key in IPSEC_CONF_COMMANDS:
                value,redacted=redact_cron_command(joined)
                if len(value)>CRON_COMMAND_LIMIT:result['truncated']=True;break
            elif key in IPSEC_CONF_KEPT:
                value=joined
                if len(value)>SWANCTL_NAME_LIMIT:result['truncated']=True;break
            if not add({'line':line,'op':'set','key':key,'value':value,'redacted':redacted}):break
            if value is None and joined:result['dropped']+=1
            continue
        if any(t[0] not in ('word','string') for t in stmt) or stmt[0][0]!='word':error(line,False,line);break
        keyword=stmt[0][1];args=[t[1] for t in stmt[1:]]
        valid=(keyword=='include' and args) or (keyword in ('conn','ca') and len(args)==1) or (keyword=='config' and args==['setup'])
        if not valid:error(line,False,line);break
        if any(len(a)>SWANCTL_NAME_LIMIT for a in args):result['truncated']=True;break
        if not add({'line':line,'op':keyword,'args':args}):break
    return result


# collectd (#1551): every regular file under the Debian-family /etc/collectd, the RPM-family /etc/collectd.conf
# and /etc/collectd.d is reduced, from the exact hashed bytes, to the configuration items app/collectd_exec
# reads, with a port of its liboconfig scanner and parser (collectd 5.12.0). Nothing is run and no Include is
# opened. Only top-level Include (with Filter), LoadPlugin, AutoLoadPlugin and PluginDir items and <Plugin exec>
# blocks keep their values; Exec/NotificationExec arguments after the program get the best-effort credential
# redaction used for cron commands. Every other item, including network plugin passwords, is dropped and counted.
COLLECTD_FILE = '/etc/collectd.conf'
COLLECTD_DIRS = ('/etc/collectd','/etc/collectd.d')
COLLECTD_ITEM_LIMIT = 2000
COLLECTD_VALUE_LIMIT = 4096
COLLECTD_VALUES = 64
COLLECTD_ACCOUNTS = 128
_CD_IP_BYTE = r'(?:2(?:5[0-5]|[0-4][0-9])|1[0-9][0-9]|[1-9]?[0-9])'
_CD_PORT = (r'(?:6(?:5(?:5(?:3[0-5]|[0-2][0-9])|[0-4][0-9][0-9])|[0-4][0-9][0-9][0-9])'
            r'|[1-5][0-9][0-9][0-9][0-9]|[1-9][0-9]?[0-9]?[0-9]?)')
_CD_IPV4 = _CD_IP_BYTE+r'\.'+_CD_IP_BYTE+r'\.'+_CD_IP_BYTE+r'\.'+_CD_IP_BYTE+r'(?::'+_CD_PORT+')?'
_CD_V6P = r'(?:[0-9A-Fa-f]{1,4}:[0-9A-Fa-f]{1,4}|'+_CD_IPV4+')'
_CD_IPV6 = ('(?:(?:H:){6}P|::(?:H:){5}P|(?:H)?::(?:H:){4}P|(?:(?:H:){0,1}H)?::(?:H:){3}P'
            '|(?:(?:H:){0,2}H)?::(?:H:){2}P|(?:(?:H:){0,3}H)?::H:P|(?:(?:H:){0,4}H)?::P'
            '|(?:(?:H:){0,5}H)?::H|(?:(?:H:){0,6}H)?::)').replace('H','[0-9A-Fa-f]{1,4}').replace('P',_CD_V6P)
_CD_IP_RULES = (re.compile(_CD_IPV4),re.compile(_CD_IPV6+r'|\['+_CD_IPV6+r'\](?::'+_CD_PORT+')?'))
_CD_IP_CHARS = re.compile(r'[0-9A-Fa-f:.\[\]]{1,80}')
_CD_NUMBERS = (re.compile(r'[+-]?[0-9]*\.[0-9]+(?:[eE][+-][0-9]+)?'),re.compile(r'0[xX][0-9a-fA-F]+'),
               re.compile(r'0[0-7]+'),re.compile(r'[+-]?[0-9]+'))
_CD_UNQUOTED = re.compile(r'[0-9A-Za-z_]+')
_CD_BOOLS = (('true',True),('yes',True),('on',True),('false',False),('no',False),('off',False))
_CD_BLANK = ' \t\b'


GDM_CONFIGS=('/etc/gdm/custom.conf','/etc/gdm3/custom.conf','/etc/gdm3/daemon.conf')
GDM_KEYS={'daemon/WaylandEnable','daemon/XorgEnable','daemon/PreferredDisplayServer',
          'daemon/RemoteLoginEnable','xdmcp/Enable','xdmcp/ShowLocalGreeter'}


def gdm_settings(data):
    """Strict GKeyFile subset matching the controller. Never return free-form values."""
    if len(data)>262144:
        return None
    try:
        lines=data.decode('utf8').split('\n')
    except UnicodeError:
        return None
    if len(lines)>4096:
        return None
    result={}
    group=None
    for line in lines:
        if any(ord(c)<32 and c!='\t' for c in line):
            return None
        body=line.strip(' \t')
        if not body or body.startswith('#'):
            continue
        if body.startswith('['):
            match=re.fullmatch(r'\[([^\[\]\x00-\x1f\x7f]+)\]',body)
            if not match:
                return None
            group=match[1]
            continue
        key,sep,value=line.lstrip(' \t').partition('=')
        key=key.rstrip(' \t')
        value=value.lstrip(' \t')
        if (group is None or not sep or not re.fullmatch(r'[A-Za-z0-9-]+(?:\[[A-Za-z0-9_.@-]+\])?',key)
                or value!=value.rstrip(' \t') or '\\' in value):
            return None
        name=group+'/'+key
        if name not in GDM_KEYS:
            continue
        if key=='PreferredDisplayServer':
            result[name]=value if value in ('wayland','legacy-xorg','xorg','none') else 'invalid'
        else:
            result[name]=value.lower() if value.lower() in ('true','false','1','0') else 'invalid'
    return result


def gdm_runtime(deadline):
    """Read the fixed runtime override only. Never traverse a symlink or open a device."""
    if time.monotonic()>=deadline:
        return None
    before=None
    try:
        with scan_root(Path('/run/gdm')) as parent:
            before=os.stat('custom.conf',dir_fd=parent,follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_size>262144:
                return None
            fd=os.open('custom.conf',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            try:
                def stamp(s):
                    return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
                if stamp(os.fstat(fd))!=stamp(before):
                    return None
                data=os.read(fd,262145)
                after=os.stat('custom.conf',dir_fd=parent,follow_symlinks=False)
                if len(data)==before.st_size and stamp(after)==stamp(before)==stamp(os.fstat(fd)):
                    return gdm_settings(data)
            finally:
                os.close(fd)
    except FileNotFoundError:
        return {} if before is None else None
    except OSError:
        return None
    return None


def collectd_extra(path, scope):
    """Recognize separately selected collectd configuration without following an Include."""
    parts = path.split('/')
    return (path.endswith('.conf') and ('collectd' in parts or 'collectd.d' in parts
            or parts[-1]=='collectd.conf') and any(path==root or path.startswith(root+'/') for root in scope))


def collectd_command(args):
    """Read only an absolute -C argument, never transmit command lines."""
    config = None
    i = 1
    while i < len(args):
        word = args[i]
        if word.startswith(b'-C'):
            if config is not None:
                return 'unknown', None
            if word == b'-C':
                i += 1
                if i >= len(args):
                    return 'unknown', None
                word = args[i]
            else:
                word = word[2:]
            try:
                config = word.decode('utf8')
            except UnicodeError:
                return 'unknown', None
            if (not config.startswith('/') or len(config)>4096 or any(
                    p in ('','.','..') for p in config.split('/')[1:])):
                return 'unknown', None
        elif word == b'-P':
            i += 1
            if i >= len(args):
                return 'unknown', None
        elif word not in (b'-B',b'-f') and not word.startswith(b'-P'):
            return 'unknown', None
        i += 1
    return ('explicit',config) if config else ('default',None)


def collectd_process(paths, deadline):
    stop = min(deadline,time.monotonic()+.25)
    observed = set()
    unknown = {'selection':'unknown','config':None}
    try:
        with os.scandir('/proc') as entries:
            for index, item in enumerate(entries):
                if index>=2048 or time.monotonic()>=stop:
                    return unknown
                if not item.name.isdecimal():
                    continue
                root='/proc/'+item.name
                try:
                    with open(root+'/comm','rb') as stream:
                        if stream.read(32).strip()!=b'collectd':
                            continue
                    with open(root+'/cmdline','rb') as stream:
                        data=stream.read(8193)
                    if not data.endswith(b'\0') or len(data)>8192:
                        return unknown
                    observed.add(collectd_command(data[:-1].split(b'\0')))
                except FileNotFoundError:
                    continue
    except OSError:
        return unknown
    if len(observed)>1:
        return {'selection':'multiple','config':None}
    selection, config = next(iter(observed),('not_seen',None))
    if config and config not in paths:
        return {'selection':'uncaptured','config':None}
    return {'selection':selection,'config':config}


def collectd_reads(path):
    return path==COLLECTD_FILE or any(path.startswith(d+'/') for d in COLLECTD_DIRS)


class CollectdSyntax(Exception):
    def __init__(self,line,reason):
        Exception.__init__(self,reason);self.line=line;self.reason=reason


def _cd_quoted_scan(text,start):
    i=start;n=len(text);cont=None
    while i<n:
        ch=text[i]
        if ch=='"':return i+1,cont
        if ch=='\\':
            if text.startswith('\n',i+1):return None,i+2
            if text.startswith('\r\n',i+1):cont=i+3
            if i+1>=n:return None,cont
            i+=2;continue
        i+=1
    return None,cont


def _cd_unquote(raw):
    if len(raw)<2 or raw[0]!='"' or raw[-1]!='"':return raw
    body=raw[1:-1];out=[];i=0
    while i<len(body):
        if body[i]=='\\':
            i+=1
            if i>=len(body):break
        out.append(body[i]);i+=1
    return ''.join(out)


def _cd_words(text,pos):
    found=[]
    for word,value in _CD_BOOLS:
        if text.startswith(word,pos):found.append((len(word),7,'BOOL',value));break
    run=_CD_IP_CHARS.match(text,pos)
    if run and ('.' in run.group() or ':' in run.group()):
        for priority,rule in enumerate(_CD_IP_RULES):
            for end in range(run.end(),pos,-1):
                if rule.fullmatch(text,pos,end):found.append((end-pos,9+priority,'UNQUOTED',text[pos:end]));break
    longest=None
    for rule in _CD_NUMBERS:
        m=rule.match(text,pos)
        if m and (longest is None or m.end()>longest.end()):longest=m
    # Numbers keep their literal; the controller reads it with strtod rules.
    if longest:found.append((longest.end()-pos,11,'NUMBER',longest.group()))
    m=_CD_UNQUOTED.match(text,pos)
    if m:found.append((m.end()-pos,13,'UNQUOTED',m.group()))
    return found


def _cd_tokens(text):
    """(kind,value,line) exactly as app/collectd_exec.tokenize, with number literals unconverted."""
    tokens=[];state={'pos':0,'line':1};n=len(text);multiline=None;ml_line=0
    def advance(end):
        state['line']+=text.count('\n',state['pos'],end);state['pos']=end
    while state['pos']<n:
        pos=state['pos'];line=state['line']
        if multiline is not None:
            best=None
            if pos==0 or text[pos-1]=='\n':
                end=pos
                while end<n and text[end] in _CD_BLANK:end+=1
                if end>pos:best=(end,0,'blank')
            if text[pos] not in _CD_BLANK:
                close,cont=_cd_quoted_scan(text,pos+1)
                for end,priority,kind in ((cont,1,'more'),(close,2,'close')):
                    if end is not None and (best is None or end>best[0]):best=(end,priority,kind)
            if best is None:advance(pos+1);continue
            end,_,kind=best;piece=text[pos:end]
            if kind=='more':multiline.append(piece[:-3] if piece.endswith('\r\n') else piece[:-2])
            elif kind=='close':
                multiline.append(piece);tokens.append(('QUOTED',_cd_unquote(''.join(multiline)),ml_line));multiline=None
            advance(end);continue
        ch=text[pos]
        if ch in _CD_BLANK:advance(pos+1)
        elif ch=='#':
            end=text.find('\n',pos);advance(n if end<0 else end)
        elif ch=='\\' and (text.startswith('\n',pos+1) or text.startswith('\r\n',pos+1)):
            advance(pos+(2 if text[pos+1]=='\n' else 3))
        elif ch=='\n' or text.startswith('\r\n',pos):
            tokens.append(('EOL',None,line));advance(pos+(1 if ch=='\n' else 2))
        elif ch in '/<>':
            tokens.append(({'/':'SLASH','<':'OPEN','>':'CLOSE'}[ch],ch,line));advance(pos+1)
        elif ch=='"':
            close,cont=_cd_quoted_scan(text,pos+1)
            if close is not None and (cont is None or close>=cont):
                tokens.append(('QUOTED',_cd_unquote(text[pos:close]),line));advance(close)
            elif cont is not None:
                piece=text[pos:cont];multiline=[piece[:-3] if piece.endswith('\r\n') else piece[:-2]];ml_line=line;advance(cont)
            else:advance(pos+1)
        else:
            candidates=_cd_words(text,pos)
            if not candidates:advance(pos+1);continue
            length,_,kind,value=max(candidates,key=lambda c:(c[0],-c[1]))
            tokens.append((kind,value,line));advance(pos+length)
    return tokens


def _cd_parse(text):
    """Top-level items as app/collectd_exec.parse returns them; raises CollectdSyntax like yyparse."""
    tokens=_cd_tokens(text);last_line=text.count('\n')+1;state={'pos':0}
    def peek(offset=0):
        i=state['pos']+offset
        return tokens[i] if i<len(tokens) else None
    def expect(kind,reason):
        tok=peek()
        if tok is None or tok[0]!=kind:raise CollectdSyntax(tok[2] if tok else last_line,reason)
        state['pos']+=1;return tok
    def arguments():
        values=[]
        while True:
            tok=peek()
            if tok is None or tok[0] not in ('NUMBER','BOOL','QUOTED','UNQUOTED'):return values
            values.append(['number' if tok[0]=='NUMBER' else 'boolean' if tok[0]=='BOOL' else 'string',tok[1]]);state['pos']+=1
    def statements(inside):
        items=[]
        while True:
            tok=peek()
            if tok is None:break
            if tok[0]=='EOL':state['pos']+=1
            elif tok[0]=='UNQUOTED':
                state['pos']+=1;values=arguments()
                if not values:raise CollectdSyntax(tok[2],'option_without_value')
                expect('EOL','expecting_eol');items.append({'key':tok[1],'values':values,'children':[],'line':tok[2]})
            elif tok[0]=='OPEN':
                following=peek(1)
                if following is not None and following[0]=='SLASH':
                    if inside:return items
                    raise CollectdSyntax(tok[2],'unexpected_block_end')
                state['pos']+=1;name=expect('UNQUOTED','block_name_expected');values=arguments()
                expect('CLOSE','expecting_close_bracket');expect('EOL','expecting_eol')
                children=statements(True)
                expect('OPEN','block_not_closed');expect('SLASH','block_not_closed')
                end_name=expect('UNQUOTED','block_not_closed');expect('CLOSE','block_not_closed');expect('EOL','expecting_eol')
                if end_name[1]!=name[1]:raise CollectdSyntax(end_name[2],'block_not_closed')
                if values or children:items.append({'key':name[1],'values':values,'children':children,'line':tok[2]})
            else:raise CollectdSyntax(tok[2],'unexpected_token')
        if inside:raise CollectdSyntax(last_line,'block_not_closed')
        return items
    return statements(False)


def parse_collectd(data,deadline=None):
    """Reduce one collectd configuration file to the items app/collectd_exec evaluates. Nothing is executed.
    ``deadline`` (time.monotonic()) bounds the account lookups; past it the accounts are reported incomplete."""
    result={'parsed':False,'error':None,'syntax_error':None,'items':[],'dropped':0,'truncated':False,'redacted':False,
            'accounts':{'passwd':{},'group':{},'complete':True}}
    if b'\x00' in data:result['error']='nul_byte';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='invalid_utf8';return result
    result['parsed']=True
    try:items=_cd_parse(text)
    except CollectdSyntax as error:
        result['syntax_error']={'line':error.line,'reason':error.reason};return result
    except RecursionError:
        result['parsed']=False;result['error']='too_deep';return result
    count=[0]
    def bounded(values):
        if len(values)>COLLECTD_VALUES:return None
        for kind,value in values:
            if kind!='boolean' and len(value)>COLLECTD_VALUE_LIMIT:return None
        return values
    def keep(item,values,children):
        if count[0]>=COLLECTD_ITEM_LIMIT or (values is not None and bounded(values) is None):result['truncated']=True;return None
        count[0]+=1
        return {'key':item['key'],'line':item['line'],'values':values,'children':children,'block':bool(item['children'])}
    for item in items:
        low=item['key'].lower();values=item['values']
        if low=='include':
            children=[]
            for child in item['children']:
                kept=keep(child,child['values'] if child['key'].lower()=='filter' else None,[])
                if kept is None:break
                children.append(kept)
            kept=None if result['truncated'] else keep(item,values,children)
        elif low in ('loadplugin','autoloadplugin','plugindir'):
            kept=keep(item,values,[]);result['dropped']+=len(item['children'])
        elif low=='plugin' and values and values[0][0]=='string' and values[0][1].lower()=='exec':
            children=[]
            for child in item['children']:
                if child['key'].lower() in ('exec','notificationexec'):
                    args=[]
                    for index,(kind,value) in enumerate(child['values']):
                        if index>=2 and kind=='string':
                            value,redacted=redact_cron_command(value);result['redacted']=result['redacted'] or redacted
                        args.append([kind,value])
                    kept=keep(child,args,[])
                else:kept=keep(child,None,[]);result['dropped']+=1
                if kept is None:break
                children.append(kept)
            kept=None if result['truncated'] else keep(item,values,children)
        else:result['dropped']+=1;continue
        if kept is None:break
        result['items'].append(kept)
    if not result['truncated']:collectd_accounts(result,deadline)
    return result


def collectd_accounts(result,deadline=None):
    """NSS lookups, bounded by the inventory deadline, of the user[:group] each kept Exec/NotificationExec line names, as the exec plugin resolves them
    with getpwnam_r/getgrnam_r (#1551). Only those names are looked up; a name without an entry is left out."""
    import grp,pwd
    users=[];groups=[]
    for item in result['items']:
        if item['key'].lower()!='plugin':continue
        for child in item['children']:
            values=child['values'] or []
            if child['key'].lower() not in ('exec','notificationexec') or not values or values[0][0]!='string':continue
            user,sep,group=values[0][1].partition(':')
            if user not in users:users.append(user)
            if sep and group and group not in groups:groups.append(group)
    if len(users)>COLLECTD_ACCOUNTS or len(groups)>COLLECTD_ACCOUNTS:result['truncated']=True;return
    passwd={};table={};state={'done':False,'stop':False}
    def expired():return deadline is not None and (state['stop'] or time.monotonic()>deadline)
    def work():
        for name in users:
            if expired():return
            try:entry=pwd.getpwnam(name);passwd[name]=[entry.pw_uid,entry.pw_gid]
            except (KeyError,UnicodeError,ValueError,OverflowError):pass
        for name in groups:
            if expired():return
            try:table[name]=grp.getgrnam(name).gr_gid
            except (KeyError,UnicodeError,ValueError,OverflowError):pass
        state['done']=not expired()
    if deadline is None:work()
    elif users or groups:
        # A slow NSS backend (LDAP, SSSD) cannot be interrupted, so the lookups run on a daemon thread and the
        # capture waits only until the inventory deadline. Past it nothing is reported as found or missing.
        worker=threading.Thread(target=work,name='collectd-nss',daemon=True);worker.start()
        worker.join(max(0.0,deadline-time.monotonic()));state['stop']=True
    else:state['done']=True
    if state['done']:result['accounts']={'passwd':dict(passwd),'group':dict(table),'complete':True}
    else:result['accounts']={'passwd':{},'group':{},'complete':False}


# ISC dhcpd (#1593): /etc/dhcp/dhcpd.conf is reduced, from the exact hashed bytes, to the token stream
# app/dhcpd_execute reads (a port of its conflex.c tokenizer, dhcpd 4.4.3-P1). Nothing is run. Structural
# punctuation ({ } ; ( ) :) and the contract's keywords are kept everywhere. Other values, including other
# punctuation, are kept only inside the statements the contract reports: execute(...) arguments, include
# targets, scope declarations and if/elsif/switch conditions. Every other value, including key secrets and
# the punctuation of unquoted ones, becomes a 'dropped' token, and kept strings get the best-effort
# credential redaction used for cron commands.
DHCPD_CONF = '/etc/dhcp/dhcpd.conf'
DHCPD_TEXT_LIMIT = 262144
DHCPD_TOKEN_LIMIT = 20000
DHCPD_VALUE_LIMIT = 2048
DHCPD_TOKBUF = 1500
DHCPD_EVENTS = ('commit','release','expiry','transmission')
DHCPD_SCOPES = ('shared-network','subnet','subnet6','pool','pool6','group','host','class','subclass')
DHCPD_DATA_BLOCKS = ('failover','key','zone','option','authoritative','range6','prefix6','fixed-prefix6')
DHCPD_KEYWORDS = frozenset(('include','execute','on','or','if','elsif','else','switch','case','default')
                           +DHCPD_EVENTS+DHCPD_SCOPES+DHCPD_DATA_BLOCKS)
DHCPD_RETAIN = frozenset(('include','execute','if','elsif','switch')+DHCPD_SCOPES)
DHCPD_STRUCTURE = frozenset('{}();:')  # the only punctuation app/dhcpd_execute reads outside kept statements


def _dhcpd_lex(text):
    """(kind,value,line) tokens and lexer gaps exactly as app/dhcpd_execute.tokenize."""
    toks=[];gaps=[];i=0;line=1;n=len(text)
    while i<n:
        c=text[i]
        if c=='\n':line+=1;i+=1;continue
        if c.isascii() and c.isspace():i+=1;continue
        if c=='#':
            while i<n and text[i]!='\n':i+=1
            continue
        if c=='"':
            start=line;i+=1;out=[];closed=False
            while i<n:
                ch=text[i]
                if ch=='"':closed=True;i+=1;break
                if ch=='\n':line+=1
                if ch=='\\':
                    if i+1>=n:break
                    nxt=text[i+1]
                    if nxt in 'trnb':out.append({'t':'\t','r':'\r','n':'\n','b':'\b'}[nxt]);i+=2
                    elif nxt in '0123':
                        digits=text[i+1:i+4]
                        if len(digits)==3 and all(d in '01234567' for d in digits):out.append(chr(int(digits,8)));i+=4
                        else:gaps.append({'code':'unusual_escape','line':line});out.append('�');i+=2
                    elif nxt=='x':
                        digits=text[i+2:i+4]
                        if len(digits)==2 and all(d in '0123456789abcdefABCDEF' for d in digits):out.append(chr(int(digits,16)));i+=4
                        else:gaps.append({'code':'unusual_escape','line':line});out.append('�');i+=2
                    else:
                        if nxt=='\n':line+=1
                        out.append(nxt);i+=2
                    continue
                out.append(ch);i+=1
            if not closed:gaps.append({'code':'unterminated_string','line':line})
            value=''.join(out)
            if len(value.encode('utf-8','surrogateescape'))>=DHCPD_TOKBUF:gaps.append({'code':'token_over_buffer','line':line,'token':len(toks)})
            toks.append(('string',value,start));continue
        if c.isascii() and (c.isalnum() or c=='-'):
            j=i+1
            while j<n and text[j].isascii() and (text[j].isalnum() or text[j] in '-_'):j+=1
            value=text[i:j]
            if len(value)>=DHCPD_TOKBUF:gaps.append({'code':'token_over_buffer','line':line,'token':len(toks)})
            toks.append(('punct' if value=='-' else 'name' if c.isalpha() else 'number',value,line));i=j;continue
        toks.append(('punct',c,line));i+=1
    return toks,gaps


def dhcpd_retained(tokens):
    """Which token indexes keep their value: from a retaining keyword to ';' at parenthesis depth 0, or to
    the next brace. A brace inside open parentheses ends retention early and is reported with the line of the
    first such brace (None when retention was never cut). A retaining keyword counts only where a statement
    can start (file start, after a depth-0 ';', after a brace, after a depth-0 case/default label ':' and
    after a statement-start 'else'), so a fragment of an unquoted value, such as 'if' or 'subnet' inside a
    base64 key secret, never turns retention on (#1713 review). app/persistence.validate_dhcpd applies the
    same rule."""
    keep=[False]*len(tokens);active=False;depth=0;bounded=None
    start=True;first=None;outer=0
    for index,(kind,value,line) in enumerate(tokens):
        punct=kind=='punct'
        if active:
            if punct and value in '{}':
                if depth and bounded is None:bounded=line
                active=False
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
    return keep,bounded


def parse_dhcpd(data):
    """Reduce /etc/dhcp/dhcpd.conf or /etc/ltsp/dhcpd.conf (#1593 increment 6) to app/dhcpd_execute tokens without other values. Nothing is executed."""
    result={'parsed':False,'tokens':[],'lex_gaps':[],'truncated':False,'redacted':False}
    if len(data)>DHCPD_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    result['parsed']=True
    toks,gaps=_dhcpd_lex(text)
    keep,bounded=dhcpd_retained(toks)
    if bounded is not None:gaps.append({'code':'retention_bounded','line':bounded})
    # A kept over-long token is re-detected from the rebuilt text, unless redaction shortened it below the
    # buffer; that one and every dropped one keep the agent's gap so the blocking disclosure survives.
    lex_gaps=[{'code':g['code'],'line':g['line']} for g in gaps if 'token' not in g or not keep[g['token']]]
    over={g['token']:g['line'] for g in gaps if 'token' in g and keep[g['token']]}
    out=result['tokens']
    for index,(kind,value,line) in enumerate(toks):
        if keep[index] or (kind=='punct' and value in DHCPD_STRUCTURE) or (kind=='name' and value.lower() in DHCPD_KEYWORDS):
            if kind=='string':
                value,redacted=redact_cron_command(value)
                result['redacted']=result['redacted'] or redacted
                if index in over and len(value.encode('utf-8','surrogateescape'))<DHCPD_TOKBUF:
                    lex_gaps.append({'code':'token_over_buffer','line':over[index]})
            if len(value)>DHCPD_VALUE_LIMIT:result['truncated']=True;break
            item=[line,kind,value]
        elif out and out[-1][1]=='dropped' and out[-1][0]==line:continue
        else:item=[line,'dropped','']
        if len(out)>=DHCPD_TOKEN_LIMIT:result['truncated']=True;break
        out.append(item)
    result['lex_gaps']=lex_gaps[:64]
    return result


# Files dhcpd.conf includes (#1593 increment 8). For each retained `include "path";` statement in a reduced
# /etc/dhcp/dhcpd.conf or /etc/ltsp/dhcpd.conf whose kept target is an already normalised absolute path below
# /etc (dhcpd does not resolve relative targets, so app/dhcpd_execute reports those as gaps), the agent opens
# that one file read-only (every ancestor and the file itself with O_NOFOLLOW, identity re-checked, the
# DHCPD_TEXT_LIMIT size limit) and reduces it with parse_dhcpd, so only the values the contract reads leave
# the server. Includes inside included files are followed the same way, depth first in the order dhcpd reads
# them, to app/dhcpd_execute.MAX_INCLUDE_DEPTH levels and DHCPD_INCLUDES files in all; each path is read once.
# Other paths and symlinks are never opened, and nothing is run. app/persistence.dhcpd_include_paths recomputes
# the same sequence from the reported tokens.
DHCPD_INCLUDES = 32
DHCPD_INCLUDE_DEPTH = 8
DHCPD_INCLUDE_ROOT = '/etc/'
DHCPD_INCLUDE_TOKENS = 40000  # all included files together; a later file past it is reported as unknown


def dhcpd_include_target(value):
    """The include target the agent may open, or None."""
    if not isinstance(value,str) or not value.startswith(DHCPD_INCLUDE_ROOT) or '\x00' in value or len(value)>4096:return None
    parts=value.split('/')[1:]
    if len(parts)<2 or any(p in ('','.','..') for p in parts):return None
    return value


def dhcpd_include_values(report):
    """The kept include targets of one reduced report, in file order."""
    if not report or not report.get('parsed'):return
    tokens=report['tokens'];keep=dhcpd_retained([(kind,value,line) for line,kind,value in tokens])[0]
    for index,(_,kind,value) in enumerate(tokens[:-1]):
        nxt=tokens[index+1]
        if kind=='name' and value.lower()=='include' and nxt[1]=='string' and keep[index+1]:yield nxt[2]


def read_dhcpd_include(value,deadline):
    """Read one included dhcpd configuration file without following any symlink: (state, reduced report or None)."""
    path=Path(value);fd=None
    if time.monotonic()>deadline:return 'unknown',None
    try:
        with scan_root(path.parent) as parent:
            before=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if stat.S_ISLNK(before.st_mode):return 'unknown',None
            if not stat.S_ISREG(before.st_mode):return 'not_regular',None
            if before.st_size>DHCPD_TEXT_LIMIT:return 'regular',parse_dhcpd(b'\x00')
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            opened=os.fstat(fd)
            if (before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino):return 'unknown',None
            content=bytearray()
            bounded_fd_sha256(fd,DHCPD_TEXT_LIMIT,TimeoutError,'dhcpd include read budget exhausted',deadline=deadline,sink=content.extend)
            after=os.fstat(fd)
            if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):return 'unknown',None
    except FileNotFoundError:return 'absent',None
    except (OSError,ValueError,TimeoutError):return 'unknown',None
    finally:
        if fd is not None:os.close(fd)
    return 'regular',parse_dhcpd(bytes(content))


def dhcpd_includes(report,path,deadline,read=read_dhcpd_include):
    """The files a reduced dhcpd configuration includes, depth first in dhcpd's reading order and bounded."""
    out=[];seen={path};budget=[DHCPD_INCLUDE_TOKENS]
    def walk(current,depth):
        if depth>DHCPD_INCLUDE_DEPTH:return
        for value in dhcpd_include_values(current):
            target=dhcpd_include_target(value)
            if target is None or target in seen:continue
            if len(out)>=DHCPD_INCLUDES:return
            seen.add(target)
            state,included=read(target,deadline)
            if included is not None:
                if len(included['tokens'])>budget[0]:state,included='unknown',None
                else:budget[0]-=len(included['tokens'])
            out.append({'path':target,'state':state,'dhcpd':included})
            if included is not None:walk(included,depth+1)
    walk(report,1)
    return out


# ISC dhcpd command line (#1593 increment 5): /etc/default/isc-dhcp-server is reduced, from the exact
# hashed bytes, with the plain NAME=value rules of app/dhcpd_command_line.parse_defaults. Only the variable
# names and the INTERFACESv4/INTERFACESv6 values (the words the packaged unit appends to dhcpd's argv) are
# kept; every other value is dropped. Whether /etc/ltsp/dhcpd.conf and dhcpd6.conf pass the unit's [ -f ]
# test is recorded by stat. Nothing is run or sourced.
DHCPD_DEFAULTS = '/etc/default/isc-dhcp-server'
DHCPD_LTSP = {'4':'/etc/ltsp/dhcpd.conf','6':'/etc/ltsp/dhcpd6.conf'}
DHCPD_DEFAULTS_TEXT_LIMIT = 65536
DHCPD_DEFAULTS_NAMES = 64
DHCPD_DEFAULTS_NAME_LIMIT = 128
DHCPD_INTERFACE_LIMIT = 4096
DHCPD_INTERFACE_VARIABLES = ('INTERFACESv4','INTERFACESv6')
_DHCPD_ASSIGN = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=(.*)')


def _dhcpd_defaults_value(raw):
    # Match EnvironmentFile and app/dhcpd_command_line.py. Unicode spaces are data.
    value=raw.strip(' \t\r')
    if '\\' in value or '$' in value:return None
    if len(value)>=2 and value[0]==value[-1] and value[0] in '"\'':
        inner=value[1:-1]
        return None if '"' in inner or "'" in inner else inner
    return None if '"' in value or "'" in value else value


def dhcpd_ltsp_state(path):
    """The unit's [ -f path ] test as a state: regular, absent, not_regular or unknown."""
    try:info=os.stat(path)
    except (FileNotFoundError,NotADirectoryError):return 'absent'
    except OSError:return 'unknown'
    return 'regular' if stat.S_ISREG(info.st_mode) else 'not_regular'


# syslog-ng option files (#1570 increment 4): /etc/default/syslog-ng and /etc/sysconfig/syslog-ng are read, from
# the exact hashed bytes, with systemd 255's environment-file grammar (a port of app/syslog_ng_service
# parse_environment_file) and reduced to their SYSLOGNG_OPTS values in file order. Every other variable, and its
# value, is dropped; only how many were dropped is kept. Nothing is sourced or run.
SYSLOG_NG_OPTION_FILES=('/etc/default/syslog-ng','/etc/sysconfig/syslog-ng')
SYSLOG_NG_OPTIONS_LIMIT=65536
SYSLOG_NG_OPTIONS_VALUES=64


def systemd_environment_assignments(text):
    """(key,value) pairs in file order, with systemd 255's environment-file grammar (load_env_file)."""
    out=[];state='pre_key';key=[];value=[];key_ws=-1;value_ws=-1;newline='\n\r';white=' \t\n\r'
    for c in text:
        if state=='pre_key':
            if c in '#;':state='comment'
            elif c not in white:state,key,key_ws='key',[c],-1
        elif state=='key':
            if c in newline:state='pre_key'
            elif c=='=':
                if key_ws>=0:del key[key_ws:]
                state,value,value_ws='pre_value',[],-1
            else:
                if c in white:
                    if key_ws<0:key_ws=len(key)
                else:key_ws=-1
                key.append(c)
        elif state=='pre_value':
            if c in newline:state='pre_key';out.append((''.join(key),''.join(value)))
            elif c=="'":state='single'
            elif c=='"':state='double'
            elif c=='\\':state='value_escape'
            elif c not in white:state,value_ws='value',-1;value.append(c)
        elif state=='value':
            if c in newline:
                state='pre_key'
                if value_ws>=0:del value[value_ws:]
                out.append((''.join(key),''.join(value)))
            elif c=='\\':state,value_ws='value_escape',-1
            else:
                if c in white:
                    if value_ws<0:value_ws=len(value)
                else:value_ws=-1
                value.append(c)
        elif state=='value_escape':
            state='value'
            if c not in newline:value.append(c)
        elif state=='single':
            if c=="'":state='pre_value'
            else:value.append(c)
        elif state=='double':
            if c=='"':state='pre_value'
            elif c=='\\':state='double_escape'
            else:value.append(c)
        elif state=='double_escape':
            state='double'
            if c in '"\\`$':value.append(c)
            elif c!='\n':value.append('\\');value.append(c)
        elif state=='comment':
            if c=='\\':state='comment_escape'
            elif c in newline:state='pre_key'
        elif state=='comment_escape':
            # Since systemd 254 an escaped newline ends the comment instead of continuing it.
            state='pre_key' if c in newline else 'comment'
    if state in ('pre_value','value','value_escape','single','double','double_escape'):
        if state=='value' and value_ws>=0:del value[value_ws:]
        out.append((''.join(key),''.join(value)))
    return out


def parse_syslog_ng_options(data):
    """Reduce a syslog-ng option file to its SYSLOGNG_OPTS values (#1570). Other variables are dropped unread."""
    result={'values':None,'dropped':0,'error':None}
    if len(data)>SYSLOG_NG_OPTIONS_LIMIT:result['error']='over_limit';return result
    if b'\x00' in data:result['error']='binary';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='not_utf8';return result
    pairs=systemd_environment_assignments(text)
    values=[v for k,v in pairs if k=='SYSLOGNG_OPTS']
    if len(values)>SYSLOG_NG_OPTIONS_VALUES:result['error']='over_limit';return result
    result['values']=values;result['dropped']=len(pairs)-len(values)
    return result



# syslog-ng configuration (#1570 increment 5): every regular file below /etc/syslog-ng is reduced, from the exact
# hashed bytes, with a port of app/syslog_ng_programs.reduce_text (syslog-ng 4.3.1 lexing). The result is a
# line-preserving text that keeps only what the command contract reads: pragma lines (redacted, and a @define
# whose name looks like a secret keeps only its name), statement keywords and names, option names,
# source()/destination() references (parentheses are counted within one brace body, as the contract does), and the strings of a body-level program() and of hook-commands() hooks
# (redacted). Every other string becomes "", every other value word inside parentheses becomes _, other
# punctuation inside parentheses and comments are dropped. Nothing is run.
SYSLOG_NG_DIR='/etc/syslog-ng/'
SYSLOG_NG_TEXT_LIMIT=262144
SYSLOG_NG_REDUCED_LIMIT=65536  # app/syslog_ng_programs.MAX_REDUCED; the inventory's entry byte budget is shared
SYSLOG_NG_HOOKS=('setup','startup','teardown','shutdown')
_SYSLOG_NG_WORD=re.compile(r'[A-Za-z0-9_.@:/*+\-]+')
_SYSLOG_NG_DEFINE_NAME=re.compile(r'[A-Za-z0-9_-]+')
_SYSLOG_NG_SECRET=re.compile(r'(?i)'+_CRON_SECRET_WORDS)
_SYSLOG_NG_ESCAPES={'t':'\t','n':'\n','r':'\r','a':'\a','b':'\b','f':'\f','v':'\v'}


def syslog_ng_reads(path):
    return path.startswith(SYSLOG_NG_DIR)


def _syslog_ng_decode(body):
    out=[];i=0
    while i<len(body):
        c=body[i]
        if c!='\\' or i+1>=len(body):out.append(c);i+=1;continue
        nxt=body[i+1]
        if nxt=='x' and re.fullmatch(r'[0-9A-Fa-f]{2}',body[i+2:i+4]):out.append(chr(int(body[i+2:i+4],16)));i+=4;continue
        out.append(_SYSLOG_NG_ESCAPES.get(nxt,nxt));i+=2
    return ''.join(out)


def _syslog_ng_encode(value,newlines):
    esc={'\\':'\\\\','"':'\\"','\n':'\\n','\t':'\\t','\r':'\\r'}
    body=''.join(esc.get(c) or ('\\x%02x'%ord(c) if ord(c)<0x20 or c=='\x7f' else c) for c in value)
    return '"'+body+'\n'*newlines+'"'


def _syslog_ng_lex(text):
    items=[];i=0;start=True;n=len(text)
    while i<n:
        c=text[i]
        if c=='\n':items.append(('nl','\n',''));i+=1;start=True;continue
        if c in ' \t\r':i+=1;continue
        if c=='#':
            end=text.find('\n',i);i=n if end<0 else end;continue
        if c=='@' and start:
            end=text.find('\n',i);end=n if end<0 else end
            items.append(('pragma',text[i:end].rstrip('\r'),''));i=end;continue
        start=False
        if c in '"\'':
            end=i+1
            while True:
                if end>=n:items.append(('open',c,''));return items
                if c=='"' and text[end]=='\\':end+=2;continue
                if text[end]==c:break
                end+=1
            body=text[i+1:end]
            items.append(('string',text[i:end+1],_syslog_ng_decode(body) if c=='"' else body));i=end+1;continue
        if c in '{}();':items.append((c,c,c));i+=1;continue
        if c=='`':
            end=text.find('`',i+1)
            if end<0:items.append(('open','`',''));return items
            items.append(('backtick',text[i:end+1],text[i+1:end]));i=end+1;continue
        m=_SYSLOG_NG_WORD.match(text,i)
        if not m:items.append(('other',c,c));i+=1;continue
        items.append(('word',m.group(0),m.group(0)));i=m.end()
    return items


def syslog_ng_reduce(text):
    # Backtick references are kept whole, so redaction can never hide an unresolved name.
    redact=lambda value:''.join(p if k%2 else redact_cron_command(p)[0] for k,p in enumerate(re.split(r'(`[^`]*`)',value)))
    items=_syslog_ng_lex(text)
    sig=[k for k,item in enumerate(items) if item[0]!='nl']
    inline = {pos for i, pos in enumerate(sig) if i and items[pos][0] == '{'
              and (i == 1 or items[sig[i-2]][0] in (';', '}', 'pragma'))
              and items[sig[i-1]][0] == 'word' and items[sig[i-1]][2].lower() in ('python', 'java')}
    following={sig[k]:items[sig[k+1]][0] for k in range(len(sig)-1)}
    out=[];stack=[];outer=[];previous=None;last=None
    for position,(kind,raw,value) in enumerate(items):
        if kind=='nl':out.append('\n');last=None;continue
        # Foreign code has its own string and brace grammar. Suppress the suffix
        # instead of guessing where evaluation of the host language resumes.
        if position in inline:
            out.append('{};')
            break
        emitted=raw
        if kind=='pragma':
            parts=raw.split(None,2)
            if parts[0].rstrip(':')=='@define' and len(parts)>=2 and _SYSLOG_NG_SECRET.search(parts[1]):
                emitted=parts[0]+' '+parts[1]+' "[REDACTED]"'
            else:emitted=redact(raw)
        elif kind=='{':outer.append(stack);stack=[]
        elif kind=='}':
            stack=outer.pop() if outer else []
            if not outer:stack=[]
        elif kind==';' and not outer:stack=[]
        elif kind=='(':
            stack.append(previous[1].replace('_','-').lower() if previous and previous[0]=='word' else None)
        elif kind==')':
            if stack:stack.pop()
        elif stack and kind in ('string','word','backtick','other'):
            reference=stack[-1] in ('source','destination')
            command=(len(stack)==1 and stack[0]=='program') or (len(stack)>=2 and stack[-2]=='hook-commands' and stack[-1] in SYSLOG_NG_HOOKS)
            if kind=='string':
                if command:
                    redacted=redact(value)
                    if redacted!=value:emitted=_syslog_ng_encode(redacted,raw.count('\n'))
                elif not reference:emitted='"'+'\n'*raw.count('\n')+'"'
            elif kind=='word':
                if not reference and following.get(position)!='(':emitted='_'
            elif kind=='other':emitted=''
        if kind=='backtick' and not _SYSLOG_NG_DEFINE_NAME.fullmatch(value):emitted='`?`'
        if emitted:
            if last=='word' and kind=='word':out.append(' ')
            out.append(emitted);last=kind
        previous=(kind,value)
    return ''.join(out)


SYSLOG_UNIT_ROOTS=('/etc/systemd/system.control','/run/systemd/system.control','/run/systemd/transient',
                   '/run/systemd/generator.early','/etc/systemd/system','/run/systemd/system',
                   '/run/systemd/generator','/usr/local/lib/systemd/system','/usr/lib/systemd/system',
                   '/lib/systemd/system','/run/systemd/generator.late')
SYSLOG_DROPINS=('syslog-ng.service.d','syslog-.service.d','service.d')
SYSLOG_INCLUDE='/usr/share/syslog-ng/include'


def syslog_ng_unit_text(text):
    """Agent copy of app.syslog_ng_unit. The standalone agent cannot import the controller."""
    VARIABLE = 'SYSLOGNG_OPTS'
    MAX_TEXT = 65536
    KEPT_SECTIONS = ('Unit', 'Service', 'Install')
    KEPT_SERVICE_KEYS = frozenset({'ExecStart', 'EnvironmentFile', 'Type', 'User', 'Group',
                                   'DynamicUser', 'RootDirectory'})
    # The resolver's enablement state (static versus disabled) reads these unit names.
    KEPT_INSTALL_KEYS = frozenset({'WantedBy', 'RequiredBy', 'Alias'})
    WITHHELD_ENVIRONMENT = '"SYSLOGNG_OPTS=withheld"'
    # Marker lines that reproduce systemd_units.parse_unit_text problems without the original text.
    _MALFORMED = 'malformed'
    _OVERLONG_KEY = 'Overlong'
    _MARKER_SECTION = '[X-Reduced-Problems]'  # never a kept section, so markers survive re-reduction once
    _NON_EMPTY = '[Unit]'


    def _logical_lines(text):
        """Lines as systemd_units.parse_unit_text joins them, and whether a continuation dangles."""
        out: list[str] = []
        pending = ''
        for raw in text.splitlines():
            line = pending + raw.strip() if pending else raw.strip()
            pending = ''
            if line.endswith('\\'):
                pending = line[:-1].rstrip() + ' '
                continue
            out.append(line)
        return out, bool(pending)


    def _reduce_environment(value):
        """The kept form of one Environment= value, or None to drop it."""
        if value == '':
            return ''
        if VARIABLE not in value.replace('"', '').replace("'", ''):
            return None
        if any(ch in value for ch in '\'"\\%$'):
            return WITHHELD_ENVIRONMENT
        words = [w for w in value.split() if w.partition('=')[0] == VARIABLE and '=' in w]
        return ' '.join(words) if words else None


    def reduce_unit_text(text):
        """Reduce one unit fragment or drop-in; None when the text is over ``MAX_TEXT`` characters."""
        if not isinstance(text, str):
            raise TypeError('unit text must be a string')
        if len(text) > MAX_TEXT:
            return None
        if text.strip() == '':
            return ''
        lines, dangling = _logical_lines(text)
        out: list[str] = []
        problems: set[str] = set()
        current: str | None = None
        for line in lines:
            if not line or line[0] in '#;':
                continue
            if line.startswith('[') and line.endswith(']'):
                current = line[1:-1].strip()
                if current in KEPT_SECTIONS:
                    out.append(f'[{current}]')
                continue
            if '=' not in line or current is None:
                problems.add('malformed_line')
                continue
            key, value = (part.strip() for part in line.split('=', 1))
            if not key:
                problems.add('malformed_line')
                continue
            if len(value) > 4096:
                problems.add('overlong_value')
                continue
            if current == 'Install' and key in KEPT_INSTALL_KEYS:
                out.append(f'{key}={value}')
            if current != 'Service':
                continue
            if key in KEPT_SERVICE_KEYS:
                out.append(f'{key}={value}')
            elif key == 'Environment':
                kept = _reduce_environment(value)
                if kept is not None:
                    out.append(f'Environment={kept}')
        # Markers go first (before any section) or into a trailing section that is never kept, so
        # they never change which section a kept setting belongs to.
        head = [_MALFORMED] if 'malformed_line' in problems else []
        tail: list[str] = []
        if 'overlong_value' in problems:
            tail += [_MARKER_SECTION, f'{_OVERLONG_KEY}=' + 'x' * (4096 + 1)]
        if dangling:
            tail += [_MARKER_SECTION, _OVERLONG_KEY + '=\\']
        reduced = head + out + tail
        if not reduced:
            reduced = [_NON_EMPTY]
        return '\n'.join(reduced) + '\n'
    return reduce_unit_text(text)


def syslog_ng_context(deadline):
    """Only named unit paths and the standard SCL tree. No service manager calls or command execution."""
    stop=min(deadline,time.monotonic()+2)
    result={'roots':[],'units':[],'library':{},'listings':{}}
    remaining=262144
    examined=0

    def budget():
        nonlocal examined
        examined+=1
        if examined>1024 or time.monotonic()>=stop:raise TimeoutError

    def read(parent,name,limit):
        nonlocal remaining
        budget()
        info=os.stat(name,dir_fd=parent,follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_size>limit:raise ValueError
        fd=os.open(name,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=parent)
        try:
            def stamp(s):return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
            if stamp(info)!=stamp(os.fstat(fd)):raise ValueError
            raw=os.read(fd,limit+1)
            if len(raw)!=info.st_size or stamp(info)!=stamp(os.fstat(fd)):raise ValueError
            return raw
        finally:
            os.close(fd)

    def retain(value):
        nonlocal remaining
        remaining-=len(json.dumps(value).encode())
        if remaining<0:raise TimeoutError

    def unit(parent,directory,name):
        path=directory+'/'+name
        info=os.stat(name,dir_fd=parent,follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode) and os.readlink(name,dir_fd=parent)=='/dev/null':
            item={'path':path,'kind':'symlink','target':'/dev/null'}
        else:
            text=syslog_ng_unit_text(read(parent,name,65536).decode('utf8'))
            if text is None or len(text)>65536 or '\x00' in text or _SYSLOG_NG_SECRET.search(text):raise ValueError
            item={'path':path,'kind':'file','text':text}
        retain(item)
        result['units'].append(item)

    def library(directory,depth):
        if depth>6:raise ValueError
        with scan_root(Path(directory)) as parent:
            names=[]
            with os.scandir(parent) as stream:
                for row in stream:
                    budget()
                    if not re.fullmatch(r'[A-Za-z0-9_.+-]{1,200}',row.name):raise ValueError
                    names.append(row.name)
                    path=directory+'/'+row.name
                    if row.is_dir(follow_symlinks=False):
                        library(path,depth+1)
                    elif row.name.endswith(('.conf','.inc')):
                        if len(result['library'])>=128:raise ValueError
                        item=parse_syslog_ng_config(read(parent,row.name,SYSLOG_NG_TEXT_LIMIT))
                        if item['error']:raise ValueError
                        retain([path,item])
                        result['library'][path]=item
            retain([directory,names])
            result['listings'][directory]=sorted(names)

    for root in SYSLOG_UNIT_ROOTS:
        try:
            budget()
            # Canonical /usr/lib is inspected separately on merged-usr hosts.
            if root=='/lib/systemd/system' and os.path.islink('/lib'):
                if os.readlink('/lib') not in ('usr/lib','/usr/lib'):continue
                if '/usr/lib/systemd/system' in result['roots']:result['roots'].append(root)
                continue
            try:
                with scan_root(Path(root)) as parent:
                    try:unit(parent,root,'syslog-ng.service')
                    except FileNotFoundError:pass
            except FileNotFoundError:
                result['roots'].append(root)
                continue
            for suffix in SYSLOG_DROPINS:
                directory=root+'/'+suffix
                try:
                    with scan_root(Path(directory)) as parent, os.scandir(parent) as entries:
                        for entry in entries:
                            budget()
                            if entry.name.endswith('.conf') and not entry.name.startswith('.'):
                                if not re.fullmatch(r'[A-Za-z0-9_.@+-]{1,255}',entry.name):raise ValueError
                                try:unit(parent,directory,entry.name)
                                except FileNotFoundError:raise ValueError from None
                except FileNotFoundError:pass
            result['roots'].append(root)
        except (OSError,ValueError):
            continue
    try:
        library(SYSLOG_INCLUDE,0)
    except (OSError,ValueError):
        result['library'].clear()
        result['listings'].clear()
    return result


def parse_syslog_ng_config(data):
    """Reduce a syslog-ng configuration file to app/syslog_ng_programs.reduce_text output (#1570). Nothing is run."""
    result={'version':1,'text':None,'error':None}
    if len(data)>SYSLOG_NG_TEXT_LIMIT:result['error']='over_limit';return result
    if b'\x00' in data:result['error']='binary';return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:result['error']='not_utf8';return result
    reduced=syslog_ng_reduce(text)
    if len(reduced.encode('utf-8','surrogatepass'))>SYSLOG_NG_REDUCED_LIMIT:result['error']='over_limit';return result
    result['text']=reduced
    return result

def parse_dhcpd_defaults(data):
    """Reduce /etc/default/isc-dhcp-server to variable names and the interface values. Nothing is sourced."""
    result={'parsed':False,'names':[],'interfaces':{v:None for v in DHCPD_INTERFACE_VARIABLES},
            'ltsp':{k:dhcpd_ltsp_state(v) for k,v in DHCPD_LTSP.items()}}
    if len(data)>DHCPD_DEFAULTS_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    values={}
    for line in text.split('\n'):
        stripped=line.strip(' \t\r')
        if not stripped or stripped[0] in '#;':continue
        if stripped.endswith('\\'):return result
        match=_DHCPD_ASSIGN.fullmatch(stripped)
        if match is None:return result
        value=_dhcpd_defaults_value(match.group(2))
        if value is None:return result
        values[match.group(1)]=value
    if len(values)>DHCPD_DEFAULTS_NAMES or any(len(n)>DHCPD_DEFAULTS_NAME_LIMIT for n in values):return result
    if any(len(values.get(v,'').encode('utf-8','surrogatepass'))>DHCPD_INTERFACE_LIMIT for v in DHCPD_INTERFACE_VARIABLES):return result
    result.update(parsed=True,names=sorted(values),interfaces={v:values.get(v) for v in DHCPD_INTERFACE_VARIABLES})
    return result


# lighttpd (#1603): every regular *.conf file under /etc/lighttpd is reduced, from the exact hashed bytes,
# to the token stream app/lighttpd_commands reads (lighttpd 1.4.74 configuration lexing). Nothing is run.
# Keys, references, operators, conditionals and integers are kept. Strings are kept only where the contract
# reads them: include/include_shell targets, conditional selector fields and patterns, var.* values (a key
# without a '.' is a var.* key, as lighttpd reads it),
# server.username and server.groupname, the piped-logger and syslog keys, keys this file references, and
# FastCGI/SCGI extension, host and option names with their bin-path and max-procs values. A bare string
# anywhere else (including in a file lighttpd would reject) is dropped. Every other string, including socket paths,
# bin-environment values and credentials, is replaced by a dropped marker. Kept strings use the
# best-effort credential redaction used for cron commands.
LIGHTTPD_DIR = '/etc/lighttpd'
# Reduced /etc/lighttpd files whose dpkg-query evidence is reported (#1603 increment 6); app/lighttpd_provenance.MAX_FILES.
LIGHTTPD_DPKG_FILES = 128
LIGHTTPD_TEXT_LIMIT = 1024*1024
LIGHTTPD_TOKEN_LIMIT = 4000
LIGHTTPD_STRING_LIMIT = 1024
LIGHTTPD_WORD_LIMIT = 256
LIGHTTPD_INT_LIMIT = 10**18
LIGHTTPD_COND_LIMIT = 64  # '$' and at most 63 name characters
LIGHTTPD_KEPT_KEYS = ('server.username','server.groupname','server.errorlog','server.breakagelog',
                      'accesslog.filename','server.errorlog-use-syslog')
LIGHTTPD_BACKEND_KEYS = ('fastcgi.server','scgi.server')
# Keys whose values can carry credentials (auth.backend.*.bind-pw/pass, mysql-vhost.pass, secdownload.secret,
# ssl.* key material, or a var.* named like a secret). Their values are dropped even when the same file
# references them, so a command built from one shows a blocking value_not_retained gap instead of the value.
LIGHTTPD_CREDENTIAL_KEY = re.compile(r'(?i)pass|pw|secret|token|cred|key|^auth\.|^secdownload\.|^mysql-vhost\.|^ssl\.')
LIGHTTPD_BACKEND_VALUES = ('bin-path','max-procs')
LIGHTTPD_BACKEND_OPTION_DEPTH = 3
LIGHTTPD_CONDITION_OPS = ('==','!=','=~','!~','=^','=$')
LIGHTTPD_ASSIGN = ('=','+=',':=')
# A word right after one of these is a reference inside an expression, never a statement's key.
LIGHTTPD_EXPRESSION = ('=','+=',':=','+','(',',','=>','==','!=','=~','!~','=^','=$')
# server.username/server.groupname literals looked up through NSS per file (#1603 increment 5).
LIGHTTPD_ACCOUNT_KEYS = ('server.username','server.groupname')
LIGHTTPD_ACCOUNTS = 16
LIGHTTPD_ACCOUNT_NAME = 256
_LIGHTTPD_KEY = re.compile(r'[A-Za-z_][A-Za-z0-9_.\-]*')
_LIGHTTPD_COND = re.compile(r'\$[A-Z_]+')
_LIGHTTPD_OPS = ('=>','+=',':=','==','!=','=~','!~','=^','=$')


def _lighttpd_name(word):
    """lighttpd prefixes var. to a key without a '.', as app/lighttpd_commands.key_name does."""
    return word if '.' in word else 'var.'+word


def lighttpd_reads(path):
    return path.startswith(LIGHTTPD_DIR+'/') and path.endswith('.conf')


def _lighttpd_tokens(text):
    """Tokens exactly as app/lighttpd_commands.tokenize, or ('error'|'char', value, line) on a lexing gap."""
    out=[];i=0;line=1;n=len(text)
    while i<n:
        c=text[i]
        if c=='\n':line+=1;i+=1
        elif c in ' \t\r':i+=1
        elif c=='#':
            while i<n and text[i]!='\n':i+=1
        elif c=='"':
            j=i+1;buf=[]
            while j<n and text[j]!='"':
                if text[j]=='\\' and j+1<n and text[j+1]=='"':buf.append('"');j+=2;continue
                if text[j]=='\n':line+=1
                buf.append(text[j]);j+=1
            if j>=n:return ('error','unterminated_string',line)
            out.append(['str',''.join(buf),line]);i=j+1
        elif c.isdigit():
            j=i
            while j<n and text[j].isdigit():j+=1
            try:value=int(text[i:j])
            except ValueError:return ('char','�',line)
            # The controller accepts integers below LIGHTTPD_INT_LIMIT only; a larger one is reported as the
            # same whole-file lexing gap as an integer too long to convert, so it cannot void the inventory.
            if value>=LIGHTTPD_INT_LIMIT:return ('char','�',line)
            out.append(['int',value,line]);i=j
        elif c=='$':
            m=_LIGHTTPD_COND.match(text,i)
            # No lighttpd conditional is longer than the controller's bound, so a longer one is a lexing gap.
            if not m or len(m.group(0))>LIGHTTPD_COND_LIMIT:return ('error','bad_conditional',line)
            out.append(['cond',m.group(0),line]);i=m.end()
        else:
            for op in _LIGHTTPD_OPS:
                if text.startswith(op,i):out.append(['op',op,line]);i+=len(op);break
            else:
                if c in '=+(){}[],':out.append(['op',c,line]);i+=1;continue
                m=_LIGHTTPD_KEY.match(text,i)
                if not m:return ('char',c if c.isprintable() and not c.isspace() else '�',line)
                out.append(['word',m.group(0),line]);i=m.end()
    return out


def lighttpd_account_names(tokens):
    """The literal user and group names a file assigns to server.username/server.groupname with = or :=, as
    app/persistence.lighttpd_account_names reads them. A value continued by '+' is built at evaluation time and is
    not a candidate. Names lighttpd's getpwnam/getgrnam could not take, or the contract's passwd text could not
    hold, are left out."""
    users=[];groups=[]
    for index in range(len(tokens)-2):
        (k0,v0,_),(k1,v1,_),(k2,v2,_)=tokens[index][:3],tokens[index+1][:3],tokens[index+2][:3]
        if k0!='word' or v0 not in LIGHTTPD_ACCOUNT_KEYS or k1!='op' or v1 not in ('=',':=') or k2!='str':continue
        if index and tokens[index-1][0]=='op' and tokens[index-1][1] in LIGHTTPD_EXPRESSION:continue
        if index+3<len(tokens) and tokens[index+3][:2]==['op','+']:continue
        if not 0<len(v2)<=LIGHTTPD_ACCOUNT_NAME or ':' in v2 or not v2.isprintable():continue
        names=users if v0=='server.username' else groups
        if v2 not in names:names.append(v2)
    return users,groups


def lighttpd_accounts(result,redacted_names,deadline=None):
    """NSS lookups, bounded by the inventory deadline, of the literal server.username/server.groupname values this
    file assigns, as lighttpd resolves them with getpwnam/getgrnam when it drops privileges (#1603). Only those
    names are looked up and only uid/gid leave the host; a name without an entry is left out. A redacted candidate
    cannot be looked up by its real name, so the lookups are then reported incomplete."""
    import grp,pwd
    users,groups=lighttpd_account_names(result['tokens'])
    if len(users)>LIGHTTPD_ACCOUNTS or len(groups)>LIGHTTPD_ACCOUNTS or redacted_names:
        result['accounts']={'passwd':{},'group':{},'complete':False};return
    passwd={};table={};state={'done':False,'stop':False}
    def expired():return deadline is not None and (state['stop'] or time.monotonic()>deadline)
    def work():
        for name in users:
            if expired():return
            try:entry=pwd.getpwnam(name);passwd[name]=[entry.pw_uid,entry.pw_gid]
            except (KeyError,UnicodeError,ValueError,OverflowError):pass
        for name in groups:
            if expired():return
            try:table[name]=grp.getgrnam(name).gr_gid
            except (KeyError,UnicodeError,ValueError,OverflowError):pass
        state['done']=not expired()
    if deadline is None:work()
    elif users or groups:
        # A slow NSS backend (LDAP, SSSD) cannot be interrupted, so the lookups run on a daemon thread and the
        # capture waits only until the inventory deadline. Past it nothing is reported as found or missing.
        worker=threading.Thread(target=work,name='lighttpd-nss',daemon=True);worker.start()
        worker.join(max(0.0,deadline-time.monotonic()));state['stop']=True
    else:state['done']=True
    if state['done']:result['accounts']={'passwd':dict(passwd),'group':dict(table),'complete':True}
    else:result['accounts']={'passwd':{},'group':{},'complete':False}


def parse_lighttpd(data,deadline=None):
    """Reduce one lighttpd configuration file to app/lighttpd_commands tokens. Nothing is executed.
    ``deadline`` (time.monotonic()) bounds the server.username/server.groupname lookups."""
    result={'parsed':False,'tokens':[],'truncated':False,'dropped':0,'redacted':False}
    if len(data)>LIGHTTPD_TEXT_LIMIT or b'\x00' in data:return result
    try:text=data.decode('utf-8')
    except UnicodeDecodeError:return result
    result['parsed']=True
    tokens=_lighttpd_tokens(text)
    if isinstance(tokens,tuple):
        result['tokens'].append(list(tokens));return result
    if len(tokens)>LIGHTTPD_TOKEN_LIMIT:result['truncated']=True;tokens=tokens[:LIGHTTPD_TOKEN_LIMIT]
    referenced={_lighttpd_name(value) for index,(kind,value,_) in enumerate(tokens) if kind=='word' and index and
                (tokens[index-1][0]=='op' and tokens[index-1][1] in LIGHTTPD_EXPRESSION or
                 tokens[index-1][:2] in (['word','include'],['word','include_shell']))}
    # Names a credential-named key's value is built from (bind-pw = var.x, pass = "a" + server.tag) carry that
    # credential, so they are dropped too, closed transitively over the assignments of those names.
    sources={}
    def assigned(at):
        return tokens[at][0]=='word' and at+1<len(tokens) and tokens[at+1][0]=='op' and tokens[at+1][1] in LIGHTTPD_ASSIGN
    for index in range(len(tokens)):
        if not assigned(index):continue
        names=sources.setdefault(_lighttpd_name(tokens[index][1]),set())
        for at in range(index+2,len(tokens)):
            kind,value,_=tokens[at]
            if assigned(at) or kind=='op' and value not in LIGHTTPD_EXPRESSION and value!=')':break
            if kind=='word':names.add(_lighttpd_name(value))
    tainted=set();pending=[name for name in sources if LIGHTTPD_CREDENTIAL_KEY.search(name)]
    while pending:
        for name in sources.get(pending.pop(),()):
            if name not in tainted:tainted.add(name);pending.append(name)
    out=result['tokens'];redacted_at=set()
    def keep(token):
        kept,redacted=redact_cron_command(token[1])
        # lighttpd strings cannot end in a backslash, so a redacted one that does is not representable.
        if len(kept)>LIGHTTPD_STRING_LIMIT or kept.endswith('\\'):result['truncated']=True;return False
        result['redacted']=result['redacted'] or redacted
        if redacted:redacted_at.add(len(out))
        out.append(['str',kept,token[2]]);return True
    def drop(token):
        result['dropped']+=1;out.append(['drop',None,token[2]])
    # rhs: the value of one assignment. mode keep|backend|drop; expect None (operator next), True (a value
    # next) or False (after a value); bin is the array depth whose bin-path/max-procs value is being read.
    rhs=None
    # stmt tracks where a bare string sits outside an assignment. Only an include/include_shell target or a
    # conditional pattern ('expr', continued by '+' after each 'value') and a conditional selector's field
    # ('bracket', for a $COND that starts a statement) are kept; every other bare string is dropped.
    stmt=None
    for index,token in enumerate(tokens):
        kind,value,line=token
        nxt=tokens[index+1][:2] if index+1<len(tokens) else None
        prev=tokens[index-1][:2] if index else None
        if kind=='word' and len(value)>LIGHTTPD_WORD_LIMIT:result['truncated']=True;break
        if rhs is not None and rhs['expect'] is None:
            rhs['expect']=True;out.append(token);continue
        if rhs is not None and rhs['expect']:
            if kind=='op' and value=='(':rhs['depth']+=1;out.append(token);continue
            if kind=='op' and value==')' and rhs['depth']:
                rhs['depth']-=1;rhs['expect']=False
                if rhs['bin'] is not None and rhs['bin']>rhs['depth']:rhs['bin']=None
                out.append(token);continue
            if kind=='str':
                rhs['expect']=False
                # Backend extension and host names sit at depths 1-2 and options at depth 3; deeper keys,
                # such as bin-environment names, are values the contract does not read.
                is_key=nxt==['op','=>'] and rhs['depth']<=LIGHTTPD_BACKEND_OPTION_DEPTH
                if rhs['mode']=='keep' or (rhs['mode']=='backend' and (is_key or rhs['bin']==rhs['depth'])):
                    if not keep(token):break
                    if (rhs['mode']=='backend' and is_key and rhs['depth']==LIGHTTPD_BACKEND_OPTION_DEPTH
                            and value in LIGHTTPD_BACKEND_VALUES):rhs['bin']=rhs['depth']
                else:drop(token)
                continue
            if kind in ('int','word'):rhs['expect']=False;out.append(token);continue
            rhs=None
        elif rhs is not None:
            if kind=='op' and value=='+':rhs['expect']=True;out.append(token);continue
            if rhs['depth'] and kind=='op' and value in (',','=>'):
                if value==',' and rhs['bin']==rhs['depth']:rhs['bin']=None
                rhs['expect']=True;out.append(token);continue
            if rhs['depth'] and kind=='op' and value==')':
                if rhs['bin'] is not None and rhs['bin']>=rhs['depth']:rhs['bin']=None
                rhs['depth']-=1;out.append(token);continue
            rhs=None
        if kind=='word' and nxt is not None and nxt[0]=='op' and nxt[1] in LIGHTTPD_ASSIGN:
            name=_lighttpd_name(value)
            mode=('drop' if name in tainted else
                  'keep' if name in LIGHTTPD_KEPT_KEYS or ((name.startswith('var.') or name in referenced) and not LIGHTTPD_CREDENTIAL_KEY.search(name))
                  else 'backend' if value in LIGHTTPD_BACKEND_KEYS else 'drop')
            rhs={'mode':mode,'depth':0,'expect':None,'bin':None};stmt=None;out.append(token);continue
        if kind=='str':
            if stmt in ('expr','bracket'):
                if not keep(token):break
            else:drop(token)
            stmt='value' if stmt=='expr' else 'field' if stmt=='bracket' else None
            continue
        if kind=='word' and value in ('include','include_shell'):stmt='expr'
        elif kind=='cond':stmt='cond' if not (prev and prev[0]=='op' and prev[1] in LIGHTTPD_EXPRESSION) else None
        elif stmt=='cond' and [kind,value]==['op','[']:stmt='bracket'
        elif stmt=='field' and [kind,value]==['op',']']:stmt='close'
        elif stmt=='close' and kind=='op' and value in LIGHTTPD_CONDITION_OPS:stmt='expr'
        elif stmt=='expr' and kind in ('int','word'):stmt='value'
        elif stmt=='value' and [kind,value]==['op','+']:stmt='expr'
        else:stmt=None
        out.append(token)
    if not result['truncated']:
        # A redacted literal assigned to server.username/server.groupname is not looked up under its kept text.
        redacted_names=[at for at in redacted_at if at>=2 and out[at-2][0]=='word' and out[at-2][1] in LIGHTTPD_ACCOUNT_KEYS]
        lighttpd_accounts(result,redacted_names,deadline)
    return result


def postgresql_clusters(report,deadline,gap,capture):
    """Capture /var/lib/postgresql/<version>/<cluster>/postgresql.auto.conf only (#1597). Read-only;
    every directory is opened with O_NOFOLLOW and verified against its lstat identity."""
    root=Path(POSTGRESQL_DATA_ROOT)
    def directories(fd,path):
        found=[]
        with os.scandir(fd) as entries:
            for entry in entries:
                report['entries_examined']+=1
                if report['entries_examined']>SCAN_MAX_ENTRIES or time.monotonic()>deadline:raise TimeoutError('Traversal budget exhausted')
                if entry.name.startswith('.') or not re.fullmatch(POSTGRESQL_DATA_NAME,entry.name):continue
                info=entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):gap(path/entry.name,'Symlinked PostgreSQL directory not followed');continue
                if not stat.S_ISDIR(info.st_mode):continue
                if len(found)>=POSTGRESQL_DATA_LIMIT:gap(path,'PostgreSQL directory limit reached');break
                found.append((entry.name,info))
        return sorted(found)
    def opened(fd,name,info):
        child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        now=os.fstat(child)
        if (now.st_dev,now.st_ino)!=(info.st_dev,info.st_ino):os.close(child);raise ValueError('Directory changed')
        return child
    try:
        with scan_root(root) as fd:
            for version,vinfo in directories(fd,root):
                try:
                    vfd=opened(fd,version,vinfo)
                    try:
                        for cluster,cinfo in directories(vfd,root/version):
                            path=root/version/cluster
                            try:
                                cfd=opened(vfd,cluster,cinfo)
                                try:
                                    try:os.stat(POSTGRESQL_AUTO_CONF,dir_fd=cfd,follow_symlinks=False)
                                    except FileNotFoundError:continue
                                    capture(cfd,path,POSTGRESQL_AUTO_CONF)
                                finally:os.close(cfd)
                            except TimeoutError:raise
                            except (OSError,ValueError):gap(path,'PostgreSQL cluster directory inaccessible or changed')
                    finally:os.close(vfd)
                except TimeoutError:raise
                except (OSError,ValueError):gap(root/version,'PostgreSQL version directory inaccessible or changed')
    except FileNotFoundError:report['missing_roots'].append(POSTGRESQL_DATA_ROOT)
    except TimeoutError:raise
    except OSError:gap(root,'PostgreSQL data root inaccessible or symlinked')


def postgresql_rpm_clusters(report,deadline,gap,capture):
    """Capture postgresql.conf and postgresql.auto.conf from /var/lib/pgsql/data and
    /var/lib/pgsql/<version>/data only (#1597 increment 5). Read-only; every directory is opened with
    O_NOFOLLOW and verified against its lstat identity, and nothing else in a data directory is read."""
    root=Path(POSTGRESQL_RPM_ROOT)
    def opened(fd,name,info):
        child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        now=os.fstat(child)
        if (now.st_dev,now.st_ino)!=(info.st_dev,info.st_ino):os.close(child);raise ValueError('Directory changed')
        return child
    def cluster(fd,path,info):
        try:
            cfd=opened(fd,POSTGRESQL_RPM_DATA,info)
            try:
                for name in POSTGRESQL_RPM_FILES:
                    try:os.stat(name,dir_fd=cfd,follow_symlinks=False)
                    except FileNotFoundError:continue
                    capture(cfd,path,name)
            finally:os.close(cfd)
        except TimeoutError:raise
        except (OSError,ValueError):gap(path,'PostgreSQL data directory inaccessible or changed')
    def data_entry(fd,parent):
        # The data directory itself, by lstat: absent is no cluster, a symlink is disclosed and not followed.
        try:info=os.stat(POSTGRESQL_RPM_DATA,dir_fd=fd,follow_symlinks=False)
        except FileNotFoundError:return None
        if stat.S_ISLNK(info.st_mode):gap(parent/POSTGRESQL_RPM_DATA,'Symlinked PostgreSQL directory not followed');return None
        return info if stat.S_ISDIR(info.st_mode) else None
    try:
        with scan_root(root) as fd:
            versions=[]
            with os.scandir(fd) as entries:
                for entry in entries:
                    report['entries_examined']+=1
                    if report['entries_examined']>SCAN_MAX_ENTRIES or time.monotonic()>deadline:raise TimeoutError('Traversal budget exhausted')
                    if not re.fullmatch(POSTGRESQL_RPM_VERSION,entry.name):continue
                    info=entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):gap(root/entry.name,'Symlinked PostgreSQL directory not followed');continue
                    if not stat.S_ISDIR(info.st_mode):continue
                    if len(versions)>=POSTGRESQL_DATA_LIMIT:gap(root,'PostgreSQL directory limit reached');break
                    versions.append((entry.name,info))
            info=data_entry(fd,root)
            if info is not None:cluster(fd,root/POSTGRESQL_RPM_DATA,info)
            for version,vinfo in sorted(versions):
                try:
                    vfd=opened(fd,version,vinfo)
                    try:
                        info=data_entry(vfd,root/version)
                        if info is not None:cluster(vfd,root/version/POSTGRESQL_RPM_DATA,info)
                    finally:os.close(vfd)
                except TimeoutError:raise
                except (OSError,ValueError):gap(root/version,'PostgreSQL version directory inaccessible or changed')
    except FileNotFoundError:report['missing_roots'].append(POSTGRESQL_RPM_ROOT)
    except TimeoutError:raise
    except OSError:gap(root,'PostgreSQL data root inaccessible or symlinked')


def lvm_host_tag_files(report,deadline,gap,capture):
    """Capture /etc/lvm/lvm_<tag>.conf only (#1599): one directory listing, never a walk. Read-only; the
    directory is opened with O_NOFOLLOW, and capture() records a symlinked name without following it."""
    root=Path(LVM_TAG_ROOT)
    try:
        with scan_root(root) as fd:
            names=[]
            with os.scandir(fd) as entries:
                for entry in entries:
                    report['entries_examined']+=1
                    if report['entries_examined']>SCAN_MAX_ENTRIES or time.monotonic()>deadline:raise TimeoutError('Traversal budget exhausted')
                    if lvm_tag_file(LVM_TAG_ROOT+'/'+entry.name):names.append(entry.name)
            names.sort(key=lambda n:n.encode('utf-8','surrogateescape'))
            if len(names)>LVM_TAG_FILES:gap(root,'LVM host-tag file limit reached');names=names[:LVM_TAG_FILES]
            for name in names:capture(fd,root,name)
    except FileNotFoundError:report['missing_roots'].append(LVM_TAG_ROOT)
    except TimeoutError:raise
    except OSError:gap(root,'LVM configuration directory inaccessible or symlinked')


# Hook program bits (#1524 increment 5): dkms runs a POST_ADD/PRE_BUILD/POST_BUILD/PRE_INSTALL/POST_INSTALL/
# POST_REMOVE value only when [[ -x ${run%% *} ]] holds for $dkms_tree/<module>/<version>/{source|build}/<value>;
# source links to $source_tree/<module>-<version> and build is a cp -a copy of it. For each captured module
# dkms.conf, the first word of every literal hook assignment in its reported lines names a path inside that
# source tree. Each is resolved from the already-open directory one component at a time with O_NOFOLLOW; only
# its lstat kind and, for a regular file, whether any execute bit is set (root's -x) are reported. Contents are
# never read, symlinks are never followed and nothing is run. Values with expansions, quotes inside, globs,
# '.'/'..' components or other characters are skipped, so the controller leaves those hooks unknown.
DKMS_HOOK_VARIABLES = ('POST_ADD','PRE_BUILD','POST_BUILD','PRE_INSTALL','POST_INSTALL','POST_REMOVE')
DKMS_HOOK_ASSIGNMENT = re.compile(r'[ \t]*(?:'+'|'.join(DKMS_HOOK_VARIABLES)+r')(?:\[0\])?=(.*)')
DKMS_HOOK_PATH = re.compile(r'[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+){0,15}')
DKMS_HOOK_LIMIT = 16


def dkms_hook_paths(lines):
    """The relative program paths literal hook assignments in reported dkms.conf lines name, sorted and bounded."""
    found=set()
    for item in lines:
        match=DKMS_HOOK_ASSIGNMENT.fullmatch(item['text'])
        if not match:continue
        value=match.group(1).rstrip(' \t')
        if len(value)>=2 and value[0]==value[-1] and value[0] in '"\'':value=value[1:-1]
        words=value.split()
        if not words:continue
        first=words[0].lstrip('/')
        if len(first)>1024 or not DKMS_HOOK_PATH.fullmatch(first):continue
        if any(part in ('.','..') for part in first.split('/')):continue
        found.add(first)
    return sorted(found)[:DKMS_HOOK_LIMIT]


def dkms_hook_bits(directory_fd,relative):
    """lstat one hook path below an open source directory without following any symlink."""
    parts=relative.split('/')
    fds=[]
    try:
        current=directory_fd
        for index,part in enumerate(parts):
            try:info=os.stat(part,dir_fd=current,follow_symlinks=False)
            except FileNotFoundError:return {'path':relative,'kind':'absent','executable':None}
            except NotADirectoryError:return {'path':relative,'kind':'absent','executable':None}
            if stat.S_ISLNK(info.st_mode):return {'path':relative,'kind':'symlink','executable':None}
            if index==len(parts)-1:
                if stat.S_ISREG(info.st_mode):
                    return {'path':relative,'kind':'regular','executable':bool(info.st_mode&0o111)}
                return {'path':relative,'kind':'directory' if stat.S_ISDIR(info.st_mode) else 'other','executable':None}
            if not stat.S_ISDIR(info.st_mode):return {'path':relative,'kind':'absent','executable':None}
            child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=current)
            fds.append(child)
            now=os.fstat(child)
            if (now.st_dev,now.st_ino)!=(info.st_dev,info.st_ino):return {'path':relative,'kind':'unreadable','executable':None}
            current=child
    except OSError:return {'path':relative,'kind':'unreadable','executable':None}
    finally:
        for fd in fds:os.close(fd)
    return {'path':relative,'kind':'unreadable','executable':None}


def dkms_module_confs(report,deadline,gap,capture):
    """Capture /usr/src/<module>-<version>/dkms.conf only (#1524): one listing of /usr/src, never a walk of
    the source trees. Read-only; each directory is opened with O_NOFOLLOW and verified against its lstat identity,
    and capture() records a symlinked dkms.conf without following it."""
    root=Path(DKMS_SOURCE_ROOT)
    try:
        with scan_root(root) as fd:
            found=[]
            with os.scandir(fd) as entries:
                for entry in entries:
                    report['entries_examined']+=1
                    if report['entries_examined']>SCAN_MAX_ENTRIES or time.monotonic()>deadline:raise TimeoutError('Traversal budget exhausted')
                    if entry.name.startswith('.') or not re.fullmatch(DKMS_SOURCE_NAME,entry.name):continue
                    info=entry.stat(follow_symlinks=False)
                    if stat.S_ISLNK(info.st_mode):gap(root/entry.name,'Symlinked DKMS source directory not followed');continue
                    if stat.S_ISDIR(info.st_mode):found.append((entry.name,info))
            found.sort(key=lambda item:item[0].encode('utf-8','surrogateescape'))
            captured=0
            for name,info in found:
                path=root/name
                try:
                    child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                    try:
                        now=os.fstat(child)
                        if (now.st_dev,now.st_ino)!=(info.st_dev,info.st_ino):raise ValueError('Directory changed')
                        try:os.stat(DKMS_MODULE_CONF,dir_fd=child,follow_symlinks=False)
                        except FileNotFoundError:continue
                        if captured>=DKMS_SOURCE_LIMIT:gap(root,'DKMS module configuration limit reached');break
                        captured+=1
                        capture(child,path,DKMS_MODULE_CONF)
                        row=report['entries'][-1] if report['entries'] else None
                        conf=str(path/DKMS_MODULE_CONF)
                        if row and row['path']==conf and row.get('kind')=='regular' and (row.get('dkms') or {}).get('parsed'):
                            row['dkms']['hook_programs']=[dkms_hook_bits(child,rel) for rel in dkms_hook_paths(row['dkms']['lines'])]
                    finally:os.close(child)
                except TimeoutError:raise
                except (OSError,ValueError):gap(path,'DKMS source directory inaccessible or changed')
    except FileNotFoundError:report['missing_roots'].append(DKMS_SOURCE_ROOT)
    except TimeoutError:raise
    except OSError:gap(root,'DKMS source root inaccessible or symlinked')


# dkms tree registration (#1524 increment 6): dkms 3.0.11 treats <module>/<version> as added when
# $dkms_tree/<module>/<version> is a directory whose source is a symlink or directory (is_module_added); add_module
# links source to $source_tree/<module>-<version>. module_status_built treats <kernel>/<arch> (kernel matching
# +([0-9]).*) as built when it holds a module directory, and _is_module_installed requires the
# $dkms_tree/<module>/kernel-<kernel>-<arch> symlink to resolve to that directory; dkms_install creates it as
# <version>/<kernel>/<arch>. Only the default tree is listed, with lstat and readlink: no file is read, no link is
# followed and nothing is run. Names outside the bounded patterns are counted in 'skipped', never reported.
DKMS_TREE = '/var/lib/dkms'
DKMS_TREE_KERNEL = r'[0-9]+\.[A-Za-z0-9_.+~-]{0,199}'
DKMS_TREE_ARCH = r'[A-Za-z0-9_-]{1,32}'
DKMS_TREE_TARGET = r'/[A-Za-z0-9_.+:~/-]{1,1023}'
DKMS_TREE_LIMIT = 64
DKMS_TREE_KERNELS = 16


def dkms_tree_registrations(report,deadline,gap):
    """List the dkms tree's module/version registrations; metadata only."""
    tree={'state':'listed','truncated':False,'skipped':0,'modules':[]}
    report['dkms_tree']=tree
    def listing(fd):
        names=[]
        with os.scandir(fd) as entries:
            for entry in entries:
                report['entries_examined']+=1
                if report['entries_examined']>SCAN_MAX_ENTRIES or time.monotonic()>deadline:raise TimeoutError('Traversal budget exhausted')
                names.append((entry.name,entry.stat(follow_symlinks=False)))
        return sorted(names,key=lambda item:item[0].encode('utf-8','surrogateescape'))
    def opened(fd,name,info):
        child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
        now=os.fstat(child)
        if (now.st_dev,now.st_ino)!=(info.st_dev,info.st_ino):os.close(child);raise ValueError('Directory changed')
        return child
    walk=_dkms_tree_walk(tree,listing,opened)
    try:
        with scan_root(Path(DKMS_TREE)) as root:
            try:walk(root)
            except FileNotFoundError as exc:raise ValueError('Tree changed') from exc
    except FileNotFoundError:tree.update(state='absent',modules=[],truncated=False,skipped=0)
    except TimeoutError:
        # A walk cut short by the shared budget must never read as a complete listing.
        tree['truncated']=True
        raise
    except (OSError,ValueError):
        tree.update(state='unreadable',modules=[],truncated=False,skipped=0)
        gap(Path(DKMS_TREE),'DKMS tree inaccessible, symlinked or changed')


def dkms_installed_link(target,version,kernel,arch):
    """True when kernel-<kernel>-<arch> is the link dkms_install makes to this version's build directory, False
    when it is that form for another version, and None for any other target, which is not resolved here."""
    if target==f'{version}/{kernel}/{arch}':return True
    parts=target.split('/')
    if len(parts)==3 and parts[1:]==[kernel,arch] and re.fullmatch(DKMS_SOURCE_NAME,parts[0]):return False
    return None


def _dkms_tree_walk(tree,listing,opened):
    def walk(root):
            for module,minfo in listing(root):
                if not stat.S_ISDIR(minfo.st_mode):continue
                if not re.fullmatch(DKMS_SOURCE_NAME,module):tree['skipped']+=1;continue
                mfd=opened(root,module,minfo)
                try:
                    children=listing(mfd)
                    links={name:info for name,info in children if name.startswith('kernel-') and stat.S_ISLNK(info.st_mode)}
                    for version,vinfo in children:
                        if not stat.S_ISDIR(vinfo.st_mode) or version.startswith('kernel-'):continue
                        if not re.fullmatch(DKMS_SOURCE_NAME,version):tree['skipped']+=1;continue
                        if len(tree['modules'])>=DKMS_TREE_LIMIT:tree['truncated']=True;return
                        vfd=opened(mfd,version,vinfo)
                        try:
                            item={'module':module,'version':version,'source':'absent','target':None,'kernels':[]}
                            for name,info in listing(vfd):
                                if name=='source':
                                    if stat.S_ISLNK(info.st_mode):
                                        item['source']='link';target=os.readlink(name,dir_fd=vfd)
                                        if re.fullmatch(DKMS_TREE_TARGET,target) and not any(p in ('.','..') for p in target.split('/')):item['target']=target
                                    else:item['source']='directory' if stat.S_ISDIR(info.st_mode) else 'other'
                                    continue
                                if not stat.S_ISDIR(info.st_mode) or not re.fullmatch(DKMS_TREE_KERNEL,name):continue
                                kfd=opened(vfd,name,info)
                                try:
                                    for arch,ainfo in listing(kfd):
                                        if not stat.S_ISDIR(ainfo.st_mode):continue
                                        if not re.fullmatch(DKMS_TREE_ARCH,arch):tree['skipped']+=1;continue
                                        afd=opened(kfd,arch,ainfo)
                                        try:
                                            try:built=stat.S_ISDIR(os.stat('module',dir_fd=afd,follow_symlinks=False).st_mode)
                                            except FileNotFoundError:built=False
                                        finally:os.close(afd)
                                        installed=False
                                        if f'kernel-{name}-{arch}' in links:
                                            target=os.readlink(f'kernel-{name}-{arch}',dir_fd=mfd)
                                            installed=dkms_installed_link(target,version,name,arch)
                                        if len(item['kernels'])>=DKMS_TREE_KERNELS:tree['truncated']=True;break
                                        item['kernels'].append({'kernel':name,'arch':arch,'built':built,'installed':installed})
                                finally:os.close(kfd)
                            tree['modules'].append(item)
                        finally:os.close(vfd)
                finally:os.close(mfd)
    return walk


def dbus_service_files(report,deadline,gap,capture,value,ordered=False):
    """Capture the top-level *.service files of one D-Bus system service directory (#1874): one listing, never a
    walk. Read-only; scan_root opens every ancestor with O_NOFOLLOW and capture() records a symlinked file
    without following it."""
    root=Path(value)
    order=report.get('dbus_service_order') if ordered else None
    def missing():
        report['missing_roots'].append(value)
        # dbus-daemon finds no files in a directory that does not exist.
        if order is not None:order[value]=[]
    if value==DBUS_LIB_DIR:
        alias,canonical=(Path(p) for p in DBUS_LIB_ALIAS)
        try:
            with scan_root(alias.parent) as top:
                info=os.stat(alias.name,dir_fd=top,follow_symlinks=False)
                link=os.readlink(alias.name,dir_fd=top) if stat.S_ISLNK(info.st_mode) else None
        except FileNotFoundError:missing();return
        except OSError:gap(root,'D-Bus service directory parent inaccessible');return
        if link is not None:
            # Never followed: the merged-usr alias is resolved lexically and its canonical directory only probed.
            if os.path.normpath(os.path.join(str(alias.parent),link))!=str(canonical):
                gap(root,'Symlinked /lib not followed');return
            try:
                with scan_root(canonical/root.relative_to(alias)):pass
            except FileNotFoundError:missing();return
            except OSError:pass
            gap(root,'Merged-usr /lib alias of /usr/lib/dbus-1/system-services not followed');return
    try:
        with scan_root(root) as fd:
            names=[]
            with os.scandir(fd) as entries:
                for entry in entries:
                    report['entries_examined']+=1
                    if report['entries_examined']>SCAN_MAX_ENTRIES or time.monotonic()>deadline:raise TimeoutError('Traversal budget exhausted')
                    if not dbus_service_file(value+'/'+entry.name):continue
                    info=entry.stat(follow_symlinks=False)
                    if stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode):names.append(entry.name)
            # Kept in readdir() order, the order dbus-daemon loads them in (the first loaded entry for a name wins).
            complete=len(names)<=DBUS_SERVICE_LIMIT
            if not complete:
                gap(root,'D-Bus service file limit reached');names=names[:DBUS_SERVICE_LIMIT]
            for name in names:capture(fd,root,name)
            # The order is reported only when every listed file was captured: a partial listing would hide entries
            # dbus-daemon loads, so the controller treats an unreported directory as unobserved.
            captured={row['path'] for row in report['entries']}
            if order is not None and complete and all(value+'/'+name in captured for name in names):order[value]=names
    except FileNotFoundError:missing()
    except TimeoutError:raise
    except OSError:gap(root,'D-Bus service directory inaccessible or symlinked')


def inspect_systemctl_release(bounded, deadline):
    """Read the local systemctl binary's release with a bounded version probe."""
    remaining = min(2, deadline - time.monotonic())
    if remaining <= 0:
        return {'state': 'unavailable'}
    try:
        output, _ = bounded(
            ['systemctl', '--version'], timeout=remaining, limit=4096,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'SYSTEMD_COLORS': '0'},
        )
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        return {'state': 'unavailable'}
    if len(output) > 4096 or '\x00' in output:
        return {'state': 'unrecognized'}
    first = output.partition('\n')[0].rstrip(' \t\r')
    match = re.fullmatch(r'systemd ([1-9][0-9]{0,3})(?: \([\x21-\x7e][\x20-\x7e]{0,127}\))?', first)
    if not match:
        return {'state': 'unrecognized'}
    return {'state': 'observed', 'release': int(match[1])}


# Linux-PAM package that ships pam_namespace.so (#1564 increment 4): the controller picks the
# pam_namespace argv model only for an exact build that was run natively, so report the build itself.
LINUX_PAM_PACKAGES = {False: 'libpam-modules', True: 'pam'}
LINUX_PAM_VERSION = re.compile(r'[0-9A-Za-z][0-9A-Za-z.+~^:_-]{0,127}')


def inspect_linux_pam_release(bounded, deadline, rpm):
    """Read the installed Linux-PAM package build with one bounded, read-only package query."""
    remaining = min(5, deadline - time.monotonic())
    if remaining <= 0:
        return {'state': 'unavailable'}
    package = LINUX_PAM_PACKAGES[bool(rpm)]
    query = (['rpm', '--noplugins', '-q', '--qf', '%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n', '--', package] if rpm else
             ['dpkg-query', '-W', '-f=${db:Status-Status} ${Version}\n', '--', package])
    try:
        output, diagnostic, status = bounded(
            query, timeout=remaining, limit=4096, allowed_codes=(0, 1), return_status=True,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'HOME': '/root'},
        )
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        return {'state': 'unavailable'}
    if len(output) > 4096 or '\x00' in output:
        return {'state': 'unrecognized'}
    lines = output.splitlines()
    if status:
        # rpm -q prints "package pam is not installed" and dpkg-query reports no such package, both with status 1.
        return {'state': 'not_installed', 'package': package}
    if diagnostic or not lines:
        return {'state': 'unrecognized'}
    versions = set()
    for line in lines:
        # Multi-arch installs list one line per architecture; they must all name the same build.
        if rpm:
            name, _, version = line.partition(' ')
            if name != package:
                return {'state': 'unrecognized'}
        else:
            installed, _, version = line.partition(' ')
            if installed != 'installed':
                return {'state': 'not_installed', 'package': package}
        if not LINUX_PAM_VERSION.fullmatch(version):
            return {'state': 'unrecognized'}
        versions.add(version)
    if len(versions) != 1:
        return {'state': 'unrecognized'}
    return {'state': 'observed', 'package': package, 'version': versions.pop()}


SYSTEMD_BOOTED_MARKER = '/run/systemd/system'


def inspect_systemd_manager(bounded, deadline):
    """Read the running systemd manager's (PID 1) release with one bounded property query.

    ``systemctl show`` without a unit reads manager properties from PID 1 and
    starts, stops or reloads nothing. Only the normalized release is kept.
    """
    # sd_booted(3): the running init is systemd only when this directory exists.
    try:
        if not stat.S_ISDIR(os.lstat(SYSTEMD_BOOTED_MARKER).st_mode):
            return {'state': 'not_booted'}
    except FileNotFoundError:
        return {'state': 'not_booted'}
    except OSError:
        return {'state': 'unavailable'}
    remaining = min(2, deadline - time.monotonic())
    if remaining <= 0:
        return {'state': 'unavailable'}
    try:
        output, _ = bounded(
            ['systemctl', 'show', '--property=Version', '--value'], timeout=remaining, limit=4096,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'SYSTEMD_COLORS': '0', 'SYSTEMD_PAGER': ''},
        )
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired):
        return {'state': 'unavailable'}
    if len(output) > 4096 or '\x00' in output:
        return {'state': 'unrecognized'}
    lines = output.rstrip('\n').split('\n')
    # The Version property is the build's version string, e.g. 255.4-1ubuntu8.12, 252-46.el9_5.2 or 219.
    match = re.fullmatch(r'([1-9][0-9]{0,3})(?:[.~+-][\x21-\x7e]{1,127})?', lines[0].rstrip(' \t\r')) if len(lines) == 1 else None
    if not match:
        return {'state': 'unrecognized'}
    return {'state': 'observed', 'release': int(match[1])}


PERSISTENCE_ENTRY_LIMIT = 1024
PERSISTENCE_ENTRY_BYTES = 1_000_000


def persistence_entry_budget(value=None):
    # Omission keeps the old controller/agent wire contract.
    if value is None:
        return 256
    if type(value) is not int or not 1 <= value <= PERSISTENCE_ENTRY_LIMIT:
        raise ValueError('Invalid persistence entry budget')
    return value


HG_ROOTS=('/etc/mercurial',)+MERCURIAL_PREFIX_ROOTS
HG_BINARIES=tuple(d+'/hg' for d in ('/usr/local/bin','/usr/local/sbin','/usr/bin','/usr/sbin','/bin','/sbin'))


EXIM_MAIN=('/etc/exim4/exim4.conf','/var/lib/exim4/config.autogenerated','/etc/exim/exim.conf')
EXIM_SETTINGS='/etc/exim4/update-exim4.conf.conf'


def exim_input(path):
    return path in EXIM_MAIN or path==EXIM_SETTINGS or re.fullmatch(
        r'/etc/exim4?/(?:conf\.d/(?:[a-z_]+/)?[A-Za-z0-9_.-]+|[A-Za-z0-9_.-]+\.conf)',path)


def exim_reduce(data):
    """Project structural lines only. Keep line numbers through continuations."""
    if b'\0' in data or len(data)>1048576:return None
    try:lines=data.decode('utf8').split('\n')
    except UnicodeError:return None
    if len(lines)>16384:return None
    output=['']*len(lines)
    i=0
    while i<len(lines):
        start=i
        line=lines[i].strip(' \t\r\v\f');i+=1
        if not line or line.startswith('#'):continue
        while line.endswith('\\'):
            line=line[:-1]
            while i<len(lines):
                part=lines[i].strip(' \t\r\v\f');i+=1
                if not part.startswith('#'):break
            else:break
            if not part:break
            if len(line)+len(part)>65536:return None
            line+=part
        if len(line)>65536:return None
        if re.fullmatch(r'(?:begin\s+[a-z_]+|[A-Za-z0-9_.-]{1,128}\s*:|\.(?:else|endif)|\.(?:ifn?def|elifn?def)\s+[A-Za-z0-9_]{1,128})',line):
            output[start]=line
            continue
        if line.startswith('.'):
            match=re.fullmatch(r'(\.include(?:_if_exists)?)\s+"?(/[A-Za-z0-9_./+-]{1,512})"?',line)
            if not match:return None
            output[start]=match[1]+' '+match[2]
            continue
        sites=' '.join('${'+kind+'{}}' for kind in re.findall(r'\$\{(run|perl)\b',line))
        macro=re.fullmatch(r'([A-Z][A-Za-z0-9_]{0,127})\s*(==?)\s*(.*)',line)
        if macro:
            # Retain only executable paths. Other replacements are opaque.
            value=macro[3]
            token=value if re.fullmatch(r'/[a-zA-Z0-9_./+-]{1,512}',value) else '$withheld'
            output[start]=macro[1]+macro[2]+token+(' '+sites if sites else '')
            continue
        option=re.fullmatch(r'(hide\s+)?([a-z][a-z0-9_]{0,127})\s*(?:=\s*(.*))?',line)
        rendered=''
        if option:
            hidden,key,value=option.groups()
            value=(value or '').strip('"')
            if key in ('driver','user','group','command_user','command_group','transport','pipe_transport',
                       'system_filter_user','system_filter_group','system_filter_pipe_transport'):
                token=value if not hidden and re.fullmatch(r'[A-Za-z0-9_.-]{1,128}',value) else '$withheld'
                rendered=key+'='+token
            elif key in ('command','system_filter'):
                first=value.split(None,1)[0] if value else ''
                token=first if not hidden and re.fullmatch(r'(?:[A-Z][A-Z0-9_]{0,127})?/[A-Za-z0-9_./+-]{1,512}|[A-Z][A-Z0-9_]{0,127}',first) else '$withheld'
                rendered=key+'='+token
            elif key=='perl_startup':rendered=key+'=$withheld'
            elif re.fullmatch(r'(?:(?:no|not)_)?(?:use_shell|force_command)',key):
                if not re.fullmatch(r'(?:true|yes|false|no)?',value.lower()):return None
                rendered=key+('='+value.lower() if value else '')
        if sites:rendered=(rendered or 'observed=')+' '+sites
        output[start]=rendered
    return '\n'.join(output)


def exim_process(deadline):
    stop=min(deadline,time.monotonic()+.25)
    modes=set()
    try:
        with os.scandir('/proc') as entries:
            for n,item in enumerate(entries):
                if n>=2048 or time.monotonic()>stop:return 'unknown'
                if not item.name.isdecimal():continue
                try:
                    root='/proc/'+item.name
                    with open(root+'/comm','rb') as stream:
                        if stream.read(32).strip() not in (b'exim',b'exim4'):continue
                    with open(root+'/cmdline','rb') as stream:data=stream.read(8193)
                    if len(data)>8192 or not data.endswith(b'\0'):return 'unknown'
                    args=data[:-1].split(b'\0')
                    modes.add('override' if any(a.startswith((b'-C',b'-D')) for a in args[1:]) else 'observed')
                except FileNotFoundError:continue
    except OSError:return 'unknown'
    return 'override' if 'override' in modes else 'observed' if modes else 'not_seen'


def exim_builtins(deadline,rpm):
    # Query compiled names against an empty configuration. Never supply a
    # captured path, configured expansion, argument or environment variable.
    left=deadline-time.monotonic()
    binary='/usr/sbin/exim' if rpm else '/usr/sbin/exim4'
    if left<1:return None
    try:
        info=os.stat(binary,follow_symlinks=False)
        if info.st_uid!=0 or not stat.S_ISREG(info.st_mode) or info.st_mode&0o022:return None
        out,err,code=_bridge().bounded([binary,'-C','/dev/null','-bP','macros'],timeout=min(left,2),
            limit=65536,return_status=True,stdin=subprocess.DEVNULL,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        if code or err:return None
        names=[]
        for line in out.splitlines():
            match=re.fullmatch(r'(_[A-Za-z0-9_]{1,127})\s*(?:=.*)?',line)
            if not match or len(names)>=512:return None
            names.append(match[1])
        return sorted(set(names)) or None
    except (OSError,ValueError,RuntimeError,subprocess.SubprocessError):return None


def exim_capture(report,captured,deadline):
    if not any(p in captured for p in EXIM_MAIN) or time.monotonic()>deadline:return
    rpm=_bridge().rpm_backend()
    settings=captured.get(EXIM_SETTINGS,b'')
    choice=re.findall(rb'''^dc_use_split_config\s*=\s*['"]?(true|false)['"]?[ \t]*$''',settings,re.M)
    files={p:exim_reduce(b) for p,b in captured.items() if p!=EXIM_SETTINGS}
    if len(json.dumps(files))>196608:return
    info={'files':files,'split':choice[0]==b'true' if len(choice)==1 else None,
          'runtime':exim_process(deadline),'macros':exim_builtins(deadline,rpm)}
    if rpm:
        paths={e['path'] for e in report['entries'] if e['kind']=='regular' and e['path'].startswith('/etc/exim/')}
        info['rpm']=startup_rpm_package('exim',paths,deadline)
    report['exim_host']=info


TUNED_STATE=('/etc/tuned/active_profile','/etc/tuned/profile_mode','/etc/tuned/post_loaded_profile')


TUNED_MAIN='/etc/tuned/tuned-main.conf'


def tuned_rules(path):
    return path=='/etc/tuned/recommend.conf' or re.fullmatch(r'/(?:etc|usr/lib)/tuned/recommend\.d/[A-Za-z0-9_.-]+',path)


def tuned_input(path):
    return path in TUNED_STATE or path==TUNED_MAIN or tuned_rules(path) or re.fullmatch(r'/(?:etc|usr/lib)/tuned/[A-Za-z0-9_.-]+/tuned\.conf',path)


def tuned_reduce(path,data):
    """Discard plugin settings and refuse dynamic values before transport."""
    import configparser
    if len(data)>65536 or b'\0' in data:return None
    try:
        text=data.decode('utf8')
        if path in TUNED_STATE:
            value=text.strip()
            return value if re.fullmatch(r'[A-Za-z0-9_. \t-]{0,1024}',value) else None
        parser=configparser.ConfigParser(delimiters=('=',),inline_comment_prefixes=('#',),strict=False)
        parser.optionxform=str
        if path==TUNED_MAIN:
            parser.read_string('[global]\n'+text)
            if parser.sections()!=['global'] or parser.defaults():return None
            auto=parser.getboolean('global','recommend_command',fallback=True)
            priority=parser.getint('global','default_instance_priority',fallback=0)
            return str(int(auto))+':'+str(priority) if abs(priority)<10**9 else None
        parser.read_string(text)
        if parser.defaults() or len(parser.sections())>128:return None
        lines=[]
        if tuned_rules(path):
            # Conditions stay unknown. Never read paths named by rules, transmit
            # their patterns or invoke programs that gather host facts.
            for section in parser.sections():
                if not re.fullmatch(r'[a-zA-Z0-9_.-]+(?:,[a-zA-Z0-9_.-]+)?',section) or len(section)>128:return None
                lines.append('['+section+']')
                for n,(key,pattern) in enumerate(parser.items(section,raw=True)):
                    if key.startswith('/'):return None
                    if key.startswith('process'):key='process'+str(n)
                    elif key not in ('virt','system','chassis_type','syspurpose_role'):continue
                    if len(pattern)>256:return None
                    flags=re.IGNORECASE if key in ('chassis_type','syspurpose_role') else 0 if key.startswith('process') else re.DOTALL
                    try:re.compile(pattern,flags)
                    except (re.error,RecursionError,OverflowError):return None
                    lines.append(key+'=unknown')
            return '\n'.join(lines)
        for section in parser.sections():
            if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,128}',section):return None
            lines.append('['+section+']')
            for key,value in parser.items(section,raw=True):
                clean=value.replace('${i:PROFILE_DIR}','')
                if '$' in clean or '{f:' in clean or '\\' in value:return None
                if key in ('cpuinfo_regex','uname_regex'):
                    if len(value)>256:return None
                    try:re.compile(value,re.MULTILINE)
                    except (re.error,RecursionError,OverflowError):return None
                    value='conditional'
                elif key in ('script','script_pre','script_post'):
                    if not re.fullmatch(r'(?:\$\{i:PROFILE_DIR\})?[a-zA-Z0-9_./+-]{1,512}',value):return None
                elif key in ('include','drop','enabled','replace','type','priority'):
                    if not re.fullmatch(r'[A-Za-z0-9_.,; +-]{0,256}',value):return None
                else:continue
                lines.append(key+'='+value)
        return '\n'.join(lines)
    except (ValueError,configparser.Error):return None


def tuned_capture(report,captured,deadline):
    if not captured or not set(TUNED_ROOTS).issubset(report['scope']):return
    if len(captured)>64 or time.monotonic()>deadline:return
    files={p:tuned_reduce(p,b) for p,b in captured.items()}
    if len(json.dumps(files))>131072:return
    md5={p:package_md5(b).hexdigest() for p,b in captured.items()}
    rpm=_bridge().rpm_backend()
    packages=(startup_file_rpm(md5,deadline,md5.__contains__,64) if rpm else dpkg_evidence(md5,deadline,64))
    report['tuned']={'files':files,'backend':'rpm' if rpm else 'dpkg','packages':packages,
                     'installed':True if os.path.isfile('/usr/sbin/tuned') else None}


def hg_reduce(data):
    """Keep structural markers for the system contract. Never send command bodies or auth settings."""
    if len(data)>65536 or b'\0' in data:return None
    try:data.decode('utf8')
    except UnicodeError:return None
    section=b'';continuation=False;lines=[]
    for n,line in enumerate(data.splitlines(True)):
        if n>=2048 or len(line)>2048:return None
        if not n and line.startswith(b'\xef\xbb\xbf'):line=line[3:]
        lines.append('')
        if line.startswith((b';',b'#')):continue
        if continuation and re.match(rb'\s+(\S|\S.*\S)\s*$',line):
            if section==b'extensions' and b'$' in line:return None
            if section in (b'hooks',b'alias',b'extensions'):lines[-1]=' more'
            continue
        continuation=False
        include=re.match(rb'%include\s+(\S|\S.*\S)\s*$',line)
        if include:
            lines[-1]='%include '+include[1].decode()
            continue
        if not line.strip():continue
        header=re.match(rb'\[([^\[]+)\]',line)
        if header:
            section=header[1]
            lines[-1]='['+(section.decode() if section in (b'hooks',b'alias',b'extensions') else 'other')+']'
            continue
        item=re.match(rb'([^=\s][^=]*?)\s*=\s*(.*\S|)',line)
        unset=re.match(rb'%unset\s+(\S+)',line)
        if not item and not unset:
            lines[-1]='invalid'
            break
        continuation=bool(item)
        if section not in (b'hooks',b'alias',b'extensions'):continue
        if not item:
            lines[-1]='%unset '+unset[1].decode()
            continue
        key,value=item.groups()
        if len(key)>256:return None
        token=''
        if section==b'hooks' and key.startswith(b'priority.'):
            if len(value)>15:return None
            try:token=str(int(value))
            except ValueError:token='invalid'
        elif value:
            if section==b'hooks':token='python:call' if value.startswith(b'python:') else 'shell'
            elif section==b'alias':token='!shell' if value.startswith(b'!') else 'alias'
            elif value.startswith(b'!'):token='!'
            elif b'$' in value or value.startswith(b'~'):token='$unknown'
            else:token='/path' if value.startswith(b'/') else 'relative'
        lines[-1]=key.decode()+'='+token
    return '\n'.join(lines)+'\n'


def hg_capture(report, captured, directories, deadline):
    import shutil
    import posixpath
    paths={e['path'] for e in report['entries'] if e['kind']=='regular'}
    queue=[p for p in paths if any(p==r+'/hgrc' or
           (posixpath.dirname(p)==r+'/hgrc.d' and p.endswith('.rc')) for r in HG_ROOTS)]
    if not queue or len(directories)>256:return
    binary=shutil.which('hg')
    info={'binary':binary if binary in HG_BINARIES else None,'directories':sorted(directories),
          'files':{},'backend':None,'packages':None}
    md5={};size=0
    while queue:
        path=queue.pop()
        if path in md5 or path not in paths:continue
        if path not in captured or len(md5)>=64 or time.monotonic()>deadline:return
        data=captured[path]
        reduced=hg_reduce(data)
        md5[path]=package_md5(data).hexdigest()
        info['files'][path]=reduced
        size+=len(json.dumps(reduced))
        if size>131072:return
        for line in (reduced or '').split('\n'):
            if line.startswith('%include '):
                target=posixpath.normpath(posixpath.join(posixpath.dirname(path),line[9:]))
                if target in captured:queue.append(target)
    if all(re.fullmatch(r'/[A-Za-z0-9_./+-]+',p) for p in md5):
        if _bridge().rpm_backend():
            info.update(backend='rpm',packages=startup_file_rpm(md5,deadline,md5.__contains__,64))
        else:
            info.update(backend='dpkg',packages=dpkg_evidence(md5,deadline,64))
    report['mercurial']=info


STARTUP_UNIT_VALUES = {
    'load': ('loaded', 'not-found', 'masked', 'error', 'bad-setting', 'merged', 'stub'),
    'active': ('active', 'reloading', 'inactive', 'failed', 'activating', 'deactivating', 'maintenance', 'refreshing'),
    'enabled': ('enabled', 'enabled-runtime', 'linked', 'linked-runtime', 'alias', 'masked', 'masked-runtime',
                'static', 'disabled', 'indirect', 'generated', 'transient', 'bad', 'unknown'),
    'origin': ('vendor', 'local', 'runtime', 'unknown'),
}


def clamav_unit_name(path):
    units = {'/etc/clamav/clamd.conf': 'clamav-daemon.service',
             '/etc/clamav/freshclam.conf': 'clamav-freshclam.service',
             '/etc/freshclam.conf': 'clamav-freshclam.service'}
    match = re.fullmatch(r'/etc/clamd\.d/([A-Za-z0-9_][A-Za-z0-9_.-]{0,127})\.conf', path)
    return 'clamd@' + match[1] + '.service' if match else units.get(path)


def clamav_units(entries, deadline):
    """Only request fixed properties of recognized, literal unit names."""
    remaining = min(2, deadline - time.monotonic())
    candidates = [(row, clamav_unit_name(row['path'])) for row in entries if 'clamav' in row]
    units = sorted({name for _, name in candidates if name})
    # EPEL ships a timer-driven service alongside the daemon. Keep the
    # existing query and unit limits even on hosts with many clamd instances.
    once = 'clamav-freshclam-once.service'
    if len(units) < 16 and any(row['path'] == '/etc/freshclam.conf' for row, _ in candidates):
        units.append(once)
        units.sort()
    if not units or len(units) > 16 or remaining <= 0:
        return
    fields = 'Id,LoadState,ActiveState,UnitFileState,User,DynamicUser'
    try:
        output, errors = _bridge().bounded(
            ['systemctl', 'show', '--no-pager', '--property=' + fields, *units],
            timeout=remaining, limit=16384, env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})
        if errors:
            return
        found = {}
        for block in output.rstrip('\n').split('\n\n'):
            lines = block.splitlines()
            data = dict(line.split('=', 1) for line in lines)
            if len(lines) != 6 or set(data) != set(fields.split(',')):
                return
            name = data['Id']
            if name not in units or name in found or data['DynamicUser'] not in ('yes', 'no'):
                return
            state = {'load': data['LoadState'], 'active': data['ActiveState'],
                     'enabled': data['UnitFileState'] or 'unknown'}
            if any(value not in STARTUP_UNIT_VALUES[key] for key, value in state.items()):
                return
            account = None
            if state['load'] == 'loaded' and data['DynamicUser'] == 'no':
                user = data['User']
                if user in ('', '0', 'root'):
                    account = 'root'
                elif re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_.-]{0,63}', user):
                    account = user
            found[name] = dict(state, account=account)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return
    if set(found) == set(units):
        for row, name in candidates:
            if name:
                row['clamav_unit'] = found[name]
                if row['path'] == '/etc/freshclam.conf' and once in found:
                    row['clamav_once_unit'] = found[once]


def runit_systemd(deadline):
    remaining = min(2, deadline - time.monotonic())
    if remaining <= 0:
        return None
    try:
        output, err = _bridge().bounded(
            ['systemctl', 'show', '--no-pager', '--property=Id,LoadState,ActiveState,UnitFileState,FragmentPath',
             'runit.service'], timeout=remaining, limit=4096,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'SYSTEMD_COLORS': '0'})
        lines = output.splitlines()
        values = dict(line.split('=', 1) for line in lines)
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        return None
    if err or len(lines) != 5 or set(values) != {'Id', 'LoadState', 'ActiveState', 'UnitFileState', 'FragmentPath'}:
        return None
    if values['Id'] != 'runit.service':
        return None
    origin = {'/usr/lib/systemd/system/runit.service': 'vendor', '/lib/systemd/system/runit.service': 'vendor',
              '/etc/systemd/system/runit.service': 'local', '/run/systemd/system/runit.service': 'runtime'}
    result = {'load': values['LoadState'], 'active': values['ActiveState'],
              'enabled': values['UnitFileState'] or 'unknown', 'origin': origin.get(values['FragmentPath'], 'unknown')}
    return result if all(value in STARTUP_UNIT_VALUES[key] for key, value in result.items()) else None


def runit_runtime(deadline, proc=Path('/proc')):
    """Positive observations only. Never return command lines or environment values."""
    result = {}
    stop = min(deadline, time.monotonic() + .25)
    if time.monotonic() >= stop:
        return result
    try:
        exe = os.readlink(proc / '1/exe')
        if exe in ('/sbin/runit', '/usr/sbin/runit', '/bin/runit', '/usr/bin/runit'):
            result['pid1'] = 'runit'
        elif exe in ('/lib/systemd/systemd', '/usr/lib/systemd/systemd'):
            result['pid1'] = 'systemd'
    except OSError:
        pass
    found = None
    try:
        with os.scandir(proc) as entries:
            for index, item in enumerate(entries):
                if index >= 4096 or time.monotonic() >= stop:
                    return result
                if not item.name.isdecimal():
                    continue
                try:
                    directory = os.open(item.path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
                    try:
                        exe = os.readlink('exe', dir_fd=directory)
                        if exe not in ('/bin/runsvdir', '/usr/bin/runsvdir', '/sbin/runsvdir', '/usr/sbin/runsvdir'):
                            continue
                        if not all(os.path.samestat(os.stat(name, dir_fd=directory), os.stat(proc / 'self' / name))
                                   for name in ('ns/mnt', 'ns/user', 'root')):
                            continue
                        argv = response_proc_read(directory, 'cmdline')
                        if not argv.endswith(b'\0'):
                            return result
                        args = argv[:-1].split(b'\0')[1:]
                        if args and args[0] == b'-P':
                            args = args[1:]
                        if not args or args[0].rstrip(b'/') != b'/etc/service':
                            continue
                        status = response_proc_read(directory, 'status', 8192)
                        uid = re.search(rb'^Uid:\s+\d+\s+(\d+)\s+', status, re.M)
                        if (found is not None or not uid or os.readlink('exe', dir_fd=directory) != exe
                                or response_proc_read(directory, 'cmdline') != argv):
                            return result
                        found = int(uid[1])
                        # Reduce the initial environment locally. No names or values enter inventory.
                        environment = None
                        try:
                            initial = response_proc_read(directory, 'environ', 8192)
                            if not initial:
                                environment = 'empty'
                            elif initial.endswith(b'\0'):
                                environment = ('path_only' if initial.startswith(b'PATH=') and initial.count(b'\0') == 1
                                               else 'other')
                            del initial
                        except (OSError, ValueError):
                            pass
                    finally:
                        os.close(directory)
                except (FileNotFoundError, ProcessLookupError):
                    continue
    except (OSError, ValueError):
        return result
    if found is not None and 0 <= found < 4294967295 and time.monotonic() < stop:
        result['service_uid'] = found
        if environment:
            result['initial_environment'] = environment
    return result


def persistence_inventory(deadline,custom_paths=None,cron_jobs=False,*,entry_limit=None):
    limit = persistence_entry_budget(entry_limit)
    paths=[] if custom_paths is None else custom_paths
    scope=validate_custom_paths(paths)
    report={'scope':scope,'entries':[],'entries_examined':0,
            'skipped':0,'gaps':[],'missing_roots':[],'state':'incomplete'}
    # The order the walk met each request-key drop-in it captured (#1632). scan_entries keeps the
    # unsorted scandir() stream, which is the readdir() order /sbin/request-key reads them in.
    if entry_limit is not None:report['entry_limit']=limit
    visited_roots=set();current_root=None
    entry_bytes=0
    if cron_jobs:report['request_key_order']=[]
    startup_md5={}
    runit_md5={}
    ifplugd_md5={}
    hg_data={};hg_dirs=set();hg_size=0
    git_digests={}
    rsnapshot_digests={}
    pam_stacks={};pam_md5={}
    haproxy_env={};haproxy_md5={}
    exim_data={};exim_size=0
    tuned_data={};tuned_size=0

    def record_hg_directory(path,fd):
        if len(hg_dirs)<=256 and any(str(path)==r or str(path).startswith(r+'/') for r in HG_ROOTS):
            hg_dirs.add(str(path))

    request_key_md5={};lvm_md5={};autofs_md5={};lighttpd_md5={};syslog_ng_md5={}
    fail2ban_reports=[]
    # An observed -c path never expands scope. Only a separately selected directory is eligible.
    observed_roots=set()
    f2b_mode=fail2ban_process(deadline,observed_roots) if cron_jobs and paths else None
    alt_root=next(iter(observed_roots)) if len(observed_roots)==1 else None
    if not alt_root or alt_root not in paths or alt_root not in scope or alt_root in PERSISTENCE_ROOTS:
        alt_root=None
    alternate={'root':alt_root,'jails':{},'actions':{},'support':{}}
    alt_size=[0]
    action_reports={}
    support_reports={}
    support_bytes=[0]
    action_bytes=[0]
    # Each fully listed D-Bus service directory's captured *.service names, in readdir() order (#1874 increment 3).
    if cron_jobs:report['dbus_service_order']={}
    def gap(path,reason):
        report['skipped']+=1
        if len(report['gaps'])<50:report['gaps'].append(str(path)+': '+reason)
    cron_total=[0]
    runit_directories = {'entries': [], 'truncated': False}
    if cron_jobs:
        report['runit_directories'] = runit_directories

    def record_runit_directory(path, fd):
        path_text = str(path)
        if len(path_text) > 4096 or len(runit_directories['entries']) >= RUNIT_DIRECTORY_LIMIT:
            runit_directories['truncated'] = True
            return
        runit_directories['entries'].append({'path': path_text, 'mode': stat.S_IMODE(os.fstat(fd).st_mode)})

    def capture(directory_fd,directory,name):
        nonlocal entry_bytes,hg_size,tuned_size,exim_size
        path=directory/name;fd=None;form=cron_format(path) if cron_jobs else None;at_name=at_job_name(path) if cron_jobs else None;anacron=cron_jobs and str(path)==ANACRONTAB;tcpw=cron_jobs and str(path) in TCP_WRAPPERS_FILES;kdump=cron_jobs and str(path)==KDUMP_CONF;request_key=cron_jobs and request_key_reads(str(path));autofs=cron_jobs and str(path)==AUTOFS_MASTER;clamav=clamav_tool(str(path)) if cron_jobs else None;lvm=cron_jobs and lvm_reads(str(path));rsnapshot=cron_jobs and str(path)==RSNAPSHOT_CONF;content=bytearray() if form or at_name or anacron or tcpw or kdump or request_key or autofs or clamav or lvm or rsnapshot else None
        hg=cron_jobs and hg_size<1048576 and (any(str(path).startswith(r+'/') for r in HG_ROOTS) or
            (str(path).endswith(('.rc','/hgrc')) and any(str(path)==p or str(path).startswith(p+'/') for p in paths)))
        tuned=cron_jobs and tuned_size<1048576 and len(tuned_data)<64 and tuned_input(str(path))
        exim=cron_jobs and exim_size<2097152 and len(exim_data)<64 and exim_input(str(path))
        if (hg or tuned or exim) and content is None:content=bytearray()
        dovecot=cron_jobs and dovecot_reads(str(path))
        if dovecot and content is None:content=bytearray()
        autofs_config=cron_jobs and autofs_config_reads(str(path))
        autofs_nss=cron_jobs and str(path)==AUTOFS_NSS
        if (autofs_config or autofs_nss) and content is None:content=bytearray()
        ifplugd_defaults=cron_jobs and str(path)==IFPLUGD_DEFAULTS
        if ifplugd_defaults and content is None:content=bytearray()
        swanctl=cron_jobs and swanctl_reads(str(path))
        if swanctl and content is None:content=bytearray()
        ipsec_conf=cron_jobs and ipsec_conf_reads(str(path))
        if ipsec_conf and content is None:content=bytearray()
        lighttpd=cron_jobs and lighttpd_reads(str(path))
        if lighttpd and content is None:content=bytearray()
        postgresql=cron_jobs and postgresql_reads(str(path))
        if postgresql and content is None:content=bytearray()
        display=cron_jobs and str(path) in GDM_CONFIGS
        if display and content is None:content=bytearray()
        collectd=cron_jobs and (collectd_reads(str(path)) or collectd_extra(str(path),paths))
        if collectd and content is None:content=bytearray()
        dhcpd=cron_jobs and str(path) in (DHCPD_CONF,DHCPD_LTSP['4'])
        if dhcpd and content is None:content=bytearray()
        dhcpd_defaults=cron_jobs and str(path)==DHCPD_DEFAULTS
        if dhcpd_defaults and content is None:content=bytearray()
        samba=cron_jobs and samba_reads(str(path))
        if samba and content is None:content=bytearray()
        classes=cron_jobs and str(path)=='/etc/cups/classes.conf'
        if classes and content is None:content=bytearray()
        cups=CUPS_FILES.get(str(path)) if cron_jobs else None
        if cups and content is None:content=bytearray()
        pam_namespace=cron_jobs and pam_namespace_reads(str(path))
        squid=cron_jobs and str(path).startswith(SQUID_DIR+'/')
        haproxy=cron_jobs and haproxy_reads(str(path))
        ha_env=cron_jobs and str(path) in HAPROXY_ENV
        if (haproxy or ha_env) and content is None:content=bytearray()
        if squid and content is None:content=bytearray()
        pam_file=cron_jobs and pam_evidence_path(str(path)) and len(pam_md5)<=128
        if (pam_namespace or pam_file) and content is None:content=bytearray()
        git_system=cron_jobs and str(path)==GIT_SYSTEM_CONFIG
        if git_system and content is None:content=bytearray()
        dkms=cron_jobs and dkms_reads(str(path))
        if dkms and content is None:content=bytearray()
        dbus=cron_jobs and dbus_service_file(str(path))
        if dbus and content is None:content=bytearray()
        fail2ban=cron_jobs and fail2ban_reads(str(path))
        action_file=cron_jobs and fail2ban_action_path(str(path))
        support_file=cron_jobs and fail2ban_support_path(str(path))
        alt_kind=None
        if alt_root and str(path).startswith(alt_root+'/') and alt_size[0] < 196608:
            logical=FAIL2BAN_DIR+str(path)[len(alt_root):]
            if fail2ban_action_path(logical):alt_kind='actions'
            elif fail2ban_support_path(logical):alt_kind='support'
            elif fail2ban_reads(logical):alt_kind='jails'
        if (fail2ban or action_file or support_file or alt_kind) and content is None:content=bytearray()
        syslog_ng_options=cron_jobs and str(path) in SYSLOG_NG_OPTION_FILES
        if syslog_ng_options and content is None:content=bytearray()
        syslog_ng=cron_jobs and syslog_ng_reads(str(path))
        if syslog_ng and content is None:content=bytearray()
        package_group=startup_package_group(str(path)) if cron_jobs else None
        if package_group and content is None:content=bytearray()
        ifplugd_file=cron_jobs and ifplugd_package_path(str(path))
        if ifplugd_file and content is None:content=bytearray()
        if len(report['entries'])>=limit or time.monotonic()>deadline:
            raise TimeoutError('Persistence inventory budget exhausted')
        try:
            before=os.stat(name,dir_fd=directory_fd,follow_symlinks=False)
            row={'path':str(path),'uid':before.st_uid,'gid':before.st_gid,
                 'mode':stat.S_IMODE(before.st_mode),'size':before.st_size,'mtime_ns':before.st_mtime_ns}
            if stat.S_ISLNK(before.st_mode):
                row.update(kind='symlink',target=os.readlink(name,dir_fd=directory_fd)[:4096])
            elif stat.S_ISREG(before.st_mode):
                if before.st_size>1024*1024:gap(path,'File exceeds 1 MiB inventory limit');return
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory_fd)
                opened=os.fstat(fd)
                if (opened.st_dev,opened.st_ino)!=(before.st_dev,before.st_ino):raise ValueError('File replaced')
                digest = package_md5() if cron_jobs and RUNIT_PROGRAM.fullmatch(str(path)) else None
                def capture(chunk):
                    if content is not None:
                        content.extend(chunk)
                    if digest is not None:
                        digest.update(chunk)
                sha256,_=bounded_fd_sha256(fd,1024*1024,TimeoutError,'Hash budget exhausted',deadline=deadline,
                                           sink=capture if content is not None or digest is not None else None)
                row.update(kind='regular',sha256=sha256)
                if cron_jobs and any(str(path).startswith(root + '/') for root in RUNIT_DIRECTORY_ROOTS):
                    # Observe the mount of the file we hashed. Never reopen a path or follow a service link.
                    try:
                        row['runit_noexec'] = bool(os.fstatvfs(fd).f_flag & os.ST_NOEXEC)
                    except (OSError, AttributeError):
                        pass  # Older reports and unreadable flags remain unknown.
                after=os.fstat(fd)
                if (before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_size,after.st_mtime_ns,after.st_ctime_ns):
                    raise ValueError('File changed')
            else:gap(path,'Non-regular entry excluded');return
            after=os.stat(name,dir_fd=directory_fd,follow_symlinks=False)
            if (before.st_dev,before.st_ino,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_ctime_ns):
                raise ValueError('Entry changed')
            with scan_root(directory) as current:
                now=os.fstat(current);old=os.fstat(directory_fd)
                if (now.st_dev,now.st_ino)!=(old.st_dev,old.st_ino):raise ValueError('Directory changed')
            if form and content is not None and row['kind']=='regular':
                # Parsed from exactly the bytes that were hashed above.
                account=name if form=='user' and re.fullmatch(CRON_ACCOUNT,name) else None
                row['cron']=parse_cron(bytes(content),form,account,CRON_TOTAL_JOBS-cron_total[0])
                cron_total[0]+=len(row['cron']['jobs'])
            if at_name is not None and row['kind']=='regular':
                row['at']=parse_at_job(bytes(content),at_name)
            if anacron and row['kind']=='regular':
                row['anacron']=parse_anacrontab(bytes(content))
            if tcpw and row['kind']=='regular':
                row['tcp_wrappers']=parse_tcp_wrappers(bytes(content))
            if kdump and row['kind']=='regular':
                row['kdump']=parse_kdump_conf(bytes(content))
            if request_key and row['kind']=='regular':
                row['request_key']=parse_request_key(bytes(content))
            if autofs and row['kind']=='regular':
                row['autofs']=parse_autofs_master(bytes(content))
            if autofs_nss and row['kind']=='regular':
                row['autofs_nss']=reduce_autofs_nss(bytes(content))
            if autofs_config and row['kind']=='regular':
                row['autofs_config']=reduce_autofs_config(bytes(content),str(path)!=AUTOFS_CONF)
            if ifplugd_defaults and row['kind']=='regular':
                row['ifplugd_defaults']=reduce_ifplugd_defaults(bytes(content))
            if clamav and row['kind']=='regular':
                row['clamav']=parse_clamav_conf(bytes(content),clamav)
            if lvm and row['kind']=='regular':
                row['lvm']=parse_lvm_conf(bytes(content))
            if rsnapshot and row['kind']=='regular':
                row['rsnapshot']=parse_rsnapshot_conf(bytes(content))
                row['rsnapshot_includes']=rsnapshot_includes(row['rsnapshot'],deadline)
                nested=rsnapshot_nested(row['rsnapshot_includes'],deadline)
                if nested:row['rsnapshot_nested']=nested
            if git_system and row['kind']=='regular':
                row['git_config']=parse_git_system_config(bytes(content))
                row['git_config_includes']=git_config_includes(row['git_config'],deadline)
            if dovecot and row['kind']=='regular':
                row['dovecot']=parse_dovecot(bytes(content))
            if swanctl and row['kind']=='regular':
                row['strongswan']=reduce_strongswan(str(path),bytes(content))
            if ipsec_conf and row['kind']=='regular':
                row['ipsec_conf']=parse_ipsec_conf(bytes(content))
            if lighttpd and row['kind']=='regular':
                row['lighttpd']=parse_lighttpd(bytes(content),deadline)
            if postgresql and row['kind']=='regular':
                row['postgresql']=parse_postgresql(bytes(content),str(path))
            if display and row['kind']=='regular':
                row['gdm_settings']=gdm_settings(bytes(content))
            if collectd and row['kind']=='regular':
                row['collectd']=parse_collectd(bytes(content),deadline)
            if dhcpd and row['kind']=='regular':
                row['dhcpd']=parse_dhcpd(bytes(content))
                row['dhcpd_includes']=dhcpd_includes(row['dhcpd'],str(path),deadline)
            if dhcpd_defaults and row['kind']=='regular':
                row['dhcpd_defaults']=parse_dhcpd_defaults(bytes(content))
            if samba and row['kind']=='regular':
                row['samba']=parse_smb_conf(bytes(content))
            if cups and row['kind']=='regular':
                row['cups']=parse_cups_conf(bytes(content),cups)
            if classes and row['kind']=='regular':
                row['cups_classes']=cups_classes(bytes(content))
            if pam_file and row['kind']=='regular':
                pam_md5[str(path)]=package_md5(bytes(content)).hexdigest()
                if pam_stack_path(str(path)):pam_stacks[str(path)]=pam_session_projection(bytes(content))
            if pam_namespace and row['kind']=='regular':
                row['pam_namespace']=parse_pam_namespace(bytes(content))
            if squid and row['kind']=='regular':
                row['squid']=parse_squid_conf(bytes(content))
            if (haproxy or ha_env) and row['kind']=='regular':
                haproxy_md5[str(path)]=package_md5(bytes(content)).hexdigest()
                if ha_env:haproxy_env[str(path)]=haproxy_environment(bytes(content))
            if haproxy and row['kind']=='regular':
                row['haproxy']=parse_haproxy_conf(bytes(content),str(path))
            if dkms and row['kind']=='regular':
                row['dkms']=parse_dkms_conf(bytes(content))
            if dbus and row['kind']=='regular':
                row['dbus_service']=parse_dbus_service(bytes(content))
            if fail2ban and row['kind']=='regular':
                row['fail2ban']=parse_fail2ban_ini(bytes(content))
            if syslog_ng_options and row['kind']=='regular':
                row['syslog_ng_options']=parse_syslog_ng_options(bytes(content))
            if syslog_ng and row['kind']=='regular':
                row['syslog_ng']=parse_syslog_ng_config(bytes(content))
            encoded_size=len(json.dumps(row).encode())
            if entry_bytes+encoded_size>PERSISTENCE_ENTRY_BYTES:
                raise TimeoutError('Persistence inventory byte budget exhausted')
            entry_bytes+=encoded_size
            report['entries'].append(row)
            if row['kind'] == 'regular' and digest is not None:
                runit_md5[str(path)] = digest.hexdigest()
            if 'git_config' in row:git_digests[str(path)]=package_md5(bytes(content)).hexdigest()
            if 'rsnapshot' in row:rsnapshot_digests[str(path)]=package_md5(bytes(content)).hexdigest()
            if fail2ban and row['kind']=='regular':fail2ban_reports.append(row['fail2ban'])
            if alt_kind and row['kind']=='regular':
                alt_size[0]+=len(content)+len(str(path))
                if alt_size[0]<=196608:
                    alternate[alt_kind][str(path)]=(parse_fail2ban_ini(bytes(content)) if alt_kind=='jails'
                                                    else reduce_fail2ban_action(bytes(content),support=alt_kind=='support'))
            if support_file and row['kind']=='regular' and support_bytes[0] < 196608:
                reduced=reduce_fail2ban_action(bytes(content),support=True)
                support_bytes[0]+=len(json.dumps({str(path):reduced}).encode())+2
                if support_bytes[0]<=196608:support_reports[str(path)]=reduced
            if action_file and row['kind']=='regular' and action_bytes[0] < 196608:
                reduced=reduce_fail2ban_action(bytes(content))
                action_bytes[0]+=len(json.dumps({str(path):reduced}).encode())+2
                if action_bytes[0]<=196608:action_reports[str(path)]=reduced
            if request_key and row['kind']=='regular' and str(directory)==REQUEST_KEY_DIR:
                report['request_key_order'].append(str(path))
            if request_key and row['kind']=='regular':
                request_key_md5[str(path)]=package_md5(bytes(content)).hexdigest()
            if exim and row['kind']=='regular' and exim_size+len(content)<=2097152:
                exim_data[str(path)]=bytes(content)
                exim_size+=len(content)
            if tuned and row['kind']=='regular' and len(content)<=65536:
                tuned_data[str(path)]=bytes(content)
                tuned_size+=len(content)
            if hg and row['kind']=='regular' and len(content)<=65536:
                hg_data[str(path)]=bytes(content)
                hg_size+=len(content)
            if lvm and row['kind']=='regular':
                lvm_md5[str(path)]=package_md5(bytes(content)).hexdigest()
            if package_group and row['kind']=='regular':
                startup_md5.setdefault(package_group,{})[str(path)]=package_md5(bytes(content)).hexdigest()
            if ifplugd_file and row['kind']=='regular':
                ifplugd_md5[str(path)]=package_md5(bytes(content)).hexdigest()
            if 'lighttpd' in row:
                lighttpd_md5[str(path)]=package_md5(bytes(content)).hexdigest()
            if (autofs or autofs_config) and row['kind']=='regular' and str(path) in AUTOFS_DPKG_PATHS:
                autofs_md5[str(path)]=package_md5(bytes(content)).hexdigest()
            if (syslog_ng or syslog_ng_options) and row['kind']=='regular':
                syslog_ng_md5[str(path)]=package_md5(bytes(content)).hexdigest()
        except TimeoutError:raise
        except (OSError,ValueError) as error:gap(path,type(error).__name__)
        finally:
            if fd is not None:os.close(fd)
    try:
        for value in PERSISTENCE_ROOTS:
            current_root=value;visited_roots.add(value)
            path=Path(value)
            # A data root is built in only when no saved custom path equals it: an exact custom root stays in
            # scope as custom and is walked once by the custom-path loop below (#1835 review).
            if value==POSTGRESQL_DATA_ROOT:
                # Only cluster postgresql.auto.conf files, never a walk of the data directories (#1597).
                if value in scope and value not in paths:postgresql_clusters(report,deadline,gap,capture)
                continue
            if value==POSTGRESQL_RPM_ROOT:
                # Only RPM-family data-directory postgresql.conf and postgresql.auto.conf (#1597 increment 5).
                if value in scope and value not in paths:postgresql_rpm_clusters(report,deadline,gap,capture)
                continue
            # A saved custom path at, inside or above it walks the cloud-init script directories instead.
            if value==CLOUD_INIT_SCRIPTS_ROOT and (value not in scope or value in paths):continue
            # The same for Dovecot's packaged protocol includes.
            if value==DOVECOT_PROTOCOLS_DIR and (value not in scope or value in paths):continue
            if value in DBUS_SERVICE_DIRS:
                # Only top-level *.service files, never a walk of /usr or /lib (#1874 increment 2).
                if value in scope and value not in paths:dbus_service_files(report,deadline,gap,capture,value,cron_jobs)
                continue
            # A saved custom path at, inside or above it walks the Mercurial prefix directory instead.
            if value in MERCURIAL_PREFIX_ROOTS+TUNED_ROOTS+PAM_VENDOR_ROOTS and (value not in scope or value in paths):continue
            # A saved custom path at, inside or above it walks the generated Exim directory instead.
            if value==EXIM_GENERATED_ROOT and (value not in scope or value in paths):continue
            # Saved custom paths this root now covers keep their own traversal depth.
            anchors=tuple(p for p in paths if promoted_custom_path(p) and p.startswith(value+'/'))
            if value in SYMLINK_RECORDED_ROOTS:
                try:
                    with scan_root(path.parent) as parent:
                        if stat.S_ISLNK(os.stat(path.name,dir_fd=parent,follow_symlinks=False).st_mode):
                            capture(parent,path.parent,path.name);continue
                except FileNotFoundError:report['missing_roots'].append(value);continue
                except TimeoutError:raise
                except OSError:gap(path,'Persistence root inaccessible');continue
            try:
                with scan_root(path) as fd:
                    record_directory = record_runit_directory if cron_jobs and value in RUNIT_DIRECTORY_ROOTS else None
                    if cron_jobs and value in HG_ROOTS:record_directory=record_hg_directory
                    iterator=scan_entries(fd,path,report,deadline,gap,anchors=anchors,record_directory=record_directory)
                    try:
                        for directory_fd,directory,name in iterator:capture(directory_fd,directory,name)
                    finally:iterator.close()
            except FileNotFoundError:report['missing_roots'].append(value)
            except TimeoutError:raise
            except OSError:gap(path,'Persistence root inaccessible or symlinked')
        for value in PERSISTENCE_FILES:
            current_root=value;visited_roots.add(value)
            path=Path(value)
            try:
                with scan_root(path.parent) as fd:
                    try:os.stat(path.name,dir_fd=fd,follow_symlinks=False)
                    except FileNotFoundError:report['missing_roots'].append(value);continue
                    capture(fd,path.parent,path.name)
            except FileNotFoundError:report['missing_roots'].append(value)
            except TimeoutError:raise
            except OSError:gap(path,'Persistence file parent inaccessible')
        if lvm_tag_listing(paths):
            current_root=LVM_TAG_ROOT;visited_roots.add(current_root)
            lvm_host_tag_files(report,deadline,gap,capture)
        # Only the built-in listing: a saved custom /usr/src keeps its own walk, which already captures the files.
        if dkms_source_listing(paths) and DKMS_SOURCE_ROOT in scope:
            current_root=DKMS_SOURCE_ROOT;visited_roots.add(current_root)
            dkms_module_confs(report,deadline,gap,capture)
            dkms_tree_registrations(report,deadline,gap)
        for value in paths:
            current_root=value;visited_roots.add(value)
            if promoted_custom_path(value):continue
            path=Path(value);selected=False
            try:
                with scan_root(path.parent) as parent:
                    try:info=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
                    except FileNotFoundError:report['missing_roots'].append(value);continue
                    selected=True
                    if stat.S_ISDIR(info.st_mode):
                        with scan_root(path) as root:
                            opened=os.fstat(root)
                            if (opened.st_dev,opened.st_ino)!=(info.st_dev,info.st_ino):raise ValueError('Custom directory replaced before traversal')
                            # Built-in scope already inventoried these nested files (#1599) and
                            # nested directories (#1564); the walk prunes them before descending.
                            iterator=scan_entries(root,path,report,deadline,gap,
                                                  record_directory=record_hg_directory if cron_jobs else None,
                                                  skip=frozenset(NESTED_PERSISTENCE_FILES+NESTED_PERSISTENCE_ROOTS))
                            try:
                                for directory_fd,directory,name in iterator:capture(directory_fd,directory,name)
                            finally:iterator.close()
                            with scan_root(path) as current:
                                after=os.fstat(current)
                                if (after.st_dev,after.st_ino)!=(opened.st_dev,opened.st_ino):raise ValueError('Custom directory replaced during traversal')
                    else:capture(parent,path.parent,path.name)
            except FileNotFoundError:
                if selected:gap(path,'Custom directory disappeared during traversal')
                else:report['missing_roots'].append(value)
            except TimeoutError:raise
            except (OSError,ValueError):gap(path,'Custom path inaccessible, symlinked ancestor or replaced directory')
    except TimeoutError:
        report['unwalked_roots']=[root for root in scope if root==current_root or root not in visited_roots]
        # Existing consumers use the Inventory: prefix to keep absent files in
        # later roots unobserved. Retain that global marker even when gaps fill.
        gap('Inventory','Persistence inventory budget exhausted')
        marker='Inventory: Persistence inventory budget exhausted'
        if marker not in report['gaps']:report['gaps'][-1]=marker
        gap(current_root or 'Inventory','This root may be partial; later scope was not walked')
    fail2ban_finalize(fail2ban_reports)
    if alt_root and alternate['jails']:
        fail2ban_finalize(list(alternate['jails'].values()))
        if len(json.dumps(alternate))<=196608:report['fail2ban_alternate']=alternate
    if support_reports:report["fail2ban_support"]=support_reports
    if action_reports:report["fail2ban_actions"]=action_reports
    if cron_jobs:rsnapshot_alternates(report,deadline)
    if cron_jobs:
        clamav_units(report['entries'], deadline)
    if git_digests:startup_config_package(report,'git',GIT_SYSTEM_CONFIG,git_digests[GIT_SYSTEM_CONFIG],deadline)
    if rsnapshot_digests:
        rsnapshot_package(report,rsnapshot_digests[RSNAPSHOT_CONF],deadline)
        timers=rsnapshot_timers(deadline)
        if timers is not None:report['rsnapshot_timers']=timers
    if pam_md5:pam_stack_capture(report,pam_stacks,pam_md5,deadline)
    if haproxy_md5:haproxy_capture(report,haproxy_env,haproxy_md5,deadline)
    if exim_data:exim_capture(report,exim_data,deadline)
    if tuned_data:tuned_capture(report,tuned_data,deadline)
    if hg_data:hg_capture(report,hg_data,hg_dirs,deadline)
    if request_key_md5:
        if _bridge().rpm_backend():
            report['request_key_rpm']=request_key_rpm(request_key_md5,deadline)
        else:
            report['request_key_dpkg']=request_key_dpkg(request_key_md5,deadline)
    if lvm_md5:report.update(lvm_package_evidence(lvm_md5,deadline))
    if autofs_md5 and not _bridge().rpm_backend():
        report['autofs_dpkg']=dpkg_evidence(autofs_md5,deadline,AUTOFS_DPKG_FILES)
    if syslog_ng_md5 and '/etc/syslog-ng/syslog-ng.conf' in syslog_ng_md5:
        report['syslog_context']=syslog_ng_context(deadline)
    if syslog_ng_md5 and not _bridge().rpm_backend():
        report['syslog_ng_dpkg']=dpkg_evidence(syslog_ng_md5,deadline,SYSLOG_NG_DPKG_FILES)
    if cron_jobs and any(row['path']==IFPLUGD_DEFAULTS and 'ifplugd_defaults' in row for row in report['entries']):
        report['ifplugd_host']=ifplugd_host_observation(deadline)
    if lighttpd_md5:
        if _bridge().rpm_backend():
            report['lighttpd_rpm']=(startup_rpm_package('lighttpd',lighttpd_md5,deadline)
                                    if len(lighttpd_md5)<=LIGHTTPD_DPKG_FILES else None)
        else:
            report['lighttpd_dpkg']=dpkg_evidence(lighttpd_md5,deadline,LIGHTTPD_DPKG_FILES)
    if cron_jobs and ('/etc/ifplugd' in scope or ifplugd_md5):
        ifplugd_evidence(report,ifplugd_md5,deadline)
    # The cloud-init script directories as runparts() sees them (#1271 increment 3); metadata only.
    if cron_jobs and CLOUD_INIT_SCRIPTS_ROOT in scope:report['cloud_init_scripts']=cloud_init_script_listing(deadline)
    if 'cloud_init_scripts' in report:
        report['cloud_init_host']=cloud_init_context(deadline,_bridge().rpm_backend(),startup_md5.get('cloud_init'))
    if cron_jobs:
        if any('cups' in e for e in report['entries']):
            cups_alternate(report['entries'],paths,deadline)
            report['cups_host']=cups_scheduler(deadline)
        gdm={e['path'] for e in report['entries'] if e['kind']=='regular'
             and e['path'].startswith(('/etc/gdm/','/etc/gdm3/'))}
        if gdm:
            info={'runtime':gdm_runtime(deadline)}
            if _bridge().rpm_backend():
                info['rpm']=startup_rpm_package('gdm',gdm,deadline)
            report['gdm_host']=info
        configs={e['path'] for e in report['entries'] if 'collectd' in e}
        if configs:
            host=collectd_process(configs, deadline)
            if _bridge().rpm_backend():
                host['rpm']=startup_rpm_package('collectd',configs,deadline)
            report['collectd_host']=host
    if cron_jobs and '/etc/service' in scope and (runit_directories['entries'] or runit_md5 or
            any(e['path'] == '/etc/service' for e in report['entries'])):
        runtime = runit_runtime(deadline)
        if runtime.get('pid1') == 'systemd':
            unit = runit_systemd(deadline)
            if unit:
                report['runit_unit'] = unit
        if runtime:
            report['runit_runtime'] = runtime
    if runit_md5 and not _bridge().rpm_backend():
        report['runit_dpkg'] = dpkg_evidence(runit_md5, deadline, 128)
    if startup_md5:
        rpm = _bridge().rpm_backend()
        if not rpm:
            report['startup_dpkg']=startup_package_queries(startup_md5,deadline)
        elif 'daemon' in startup_md5:
            report['daemon_rpm']=startup_file_rpm(startup_md5['daemon'],deadline,DAEMON_CONFIGS.__contains__,len(DAEMON_CONFIGS))
        if 'cups' in startup_md5 and rpm:
            report.setdefault('cups_host',{'state':'unknown','uid':None})['rpm']=startup_rpm_package('cups',startup_md5['cups'],deadline)
        if 'fail2ban' in startup_md5:
            host={'process':f2b_mode or fail2ban_process(deadline)}
            if rpm:host['rpm']=fail2ban_rpm(startup_md5['fail2ban'],deadline)
            report['fail2ban_host']=host
        if 'strongswan' in startup_md5:
            stop=min(deadline,time.monotonic()+4)
            host=ipsec_daemons(stop)
            host['local']=ipsec_local_matches(report['entries'],stop)
            if rpm:host['rpm']=startup_rpm_package('strongswan',startup_md5['strongswan'],stop)
            report['ipsec_host']=host
        if rpm and 'dbus' in startup_md5:
            report['dbus_host']={'rpm':dbus_rpm(startup_md5['dbus'],deadline)}
        if 'tcp_wrappers' in startup_md5:
            report['tcp_wrapper_host']=tcp_wrapper_host(startup_md5['tcp_wrappers'],deadline,rpm)
    report['state']='incomplete' if report['gaps'] else 'collected'
    return report


# The controller accepts inspection receipts up to this JSON size (app/incidents.py).
SECURITY_INSPECTION_REPORT_LIMIT = 2_000_000


def security_inspect(packages,persistence=True,custom_paths=None,cron_jobs=False,*,entry_limit=None):
    """Local database comparison and metadata-only startup inventory; no remediation."""
    validate_inspection(packages,persistence,custom_paths)
    persistence_entry_budget(entry_limit)
    bridge=_bridge();bounded,rpm_backend=bridge.bounded,bridge.rpm_backend
    report={'version':1,'started':time.time(),'state':'incomplete','trust_basis':'target_local_package_database',
            'packages':[],'gaps':[],'persistence':None,
            'limitations':['Local package metadata is not an independent trusted vendor baseline.',
                          'Differences may be legitimate configuration changes; they are not malware verdicts.',
                          'No differences does not establish complete file coverage or a clean host.']}
    rpm=rpm_backend()
    report['package_manager']='rpm' if rpm else 'dpkg'
    deadline=time.monotonic()+180
    def command(args,allowed=(0,)):
        remaining=deadline-time.monotonic()
        if remaining<=0:raise TimeoutError('Inspection deadline exhausted')
        return bounded(args,timeout=min(30,remaining),limit=512000,
                       env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','HOME':'/root'},
                       allowed_codes=allowed,return_status=True)
    remaining_findings=200
    for package in packages:
        row={'package':package,'state':'incomplete','findings':[],'gaps':[]};report['packages'].append(row)
        query_name=package.replace(':','.') if rpm else package
        query=(['rpm','-q','--qf','%{NAME} %{VERSION}-%{RELEASE} %{ARCH}\n','--',query_name] if rpm else
               ['dpkg-query','-W','-f=${db:Status-Status} ${Version}\n','--',query_name])
        verify=(['rpm','--verify','--noscripts','--nodeps','--',query_name] if rpm else
                ['dpkg','--verify-format=rpm','--verify','--',query_name])
        try:
            before,diagnostic,_=command(query)
            if diagnostic or not before.strip() or (not rpm and not before.startswith('installed ')):
                raise ValueError('Package is not installed or cannot be queried')
            if len(before)>4000:raise ValueError('Package identity exceeds limit')
            row['installed_identity']=before.strip()
            output,diagnostic,status=command(verify,(0,1))
            findings,row['gaps']=parse_package_verification(output)
            row['findings']=findings[:remaining_findings]
            remaining_findings-=len(row['findings'])
            if len(findings)>len(row['findings']):row['gaps'].append('Inspection-wide finding limit reached')
            if diagnostic:row['gaps'].append('Package manager reported diagnostics; inspection is incomplete')
            if status and not row['findings']:row['gaps'].append('Verification failed without attributable file findings')
            after,diagnostic,_=command(query)
            if diagnostic or after!=before:row['gaps'].append('Package identity changed during verification')
            row['state']='incomplete' if row['gaps'] else 'differences' if row['findings'] else 'no_reported_differences'
        except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired) as error:
            # Don't return arbitrary command diagnostics or configuration plaintext.
            row['gaps'].append(type(error).__name__+': package verification unavailable or interrupted')
        if time.monotonic()>deadline:
            report['gaps'].append('Inspection time budget exhausted; remaining packages not examined');break
    if persistence:
        options={} if entry_limit is None else {'entry_limit':entry_limit}
        report['persistence']=persistence_inventory(min(deadline,time.monotonic()+15),custom_paths,cron_jobs is True,**options)
    incomplete=report['gaps'] or any(row['state']=='incomplete' for row in report['packages']) or (persistence and report['persistence']['state']=='incomplete')
    report['state']='incomplete' if incomplete else 'collected'
    context = report['persistence']
    if context is not None:
        trim_startup_packages(report)
    if context is not None and cron_jobs is True and PAM_NAMESPACE_CONF in context['scope']:
        context['linux_pam_release'] = inspect_linux_pam_release(bounded, deadline, rpm)
        if len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
            del context['linux_pam_release']
    if context is not None and cron_jobs is True and '/etc/systemd/system' in context['scope']:
        context['systemctl_release'] = inspect_systemctl_release(bounded, deadline)
        context['systemd_manager'] = inspect_systemd_manager(bounded, deadline)
        report['finished'] = time.time()
        # Keep the same inspection receipt bound as the controller (app/incidents.py).
        if len(json.dumps(report).encode()) <= SECURITY_INSPECTION_REPORT_LIMIT:
            return report
        del context['systemctl_release'], context['systemd_manager']
    report['finished']=time.time()
    inventory = report['persistence']
    if inventory is not None:
        trim_startup_packages(report)
    if inventory is not None and 'cloud_init_scripts' in inventory and len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
        # The optional cloud-init listing (#1271) never displaces the file receipt either.
        del inventory['cloud_init_scripts']
    if inventory is not None and 'runit_dpkg' in inventory and len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
        del inventory['runit_dpkg']
    if inventory is not None and 'runit_directories' in inventory and len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
        # The optional directory report must not displace the existing file receipt.
        inventory['runit_directories'] = {'entries': [], 'truncated': True}
        if len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
            del inventory['runit_directories']
    if inventory is not None and len(json.dumps(report).encode()) > SECURITY_INSPECTION_REPORT_LIMIT:
        # Never send an oversized receipt that the controller must reject. Do
        # not retain partial derived order/provenance links without their files.
        report['persistence']={
            'scope':inventory['scope'], 'entries':[], 'entries_examined':inventory['entries_examined'],
            'skipped':max(1,inventory['skipped']), 'missing_roots':inventory['missing_roots'],
            'state':'incomplete', 'unwalked_roots':inventory['scope'],
            'gaps':['Inventory: Inspection receipt byte budget exhausted; file inventory unavailable for the named unwalked roots'],
        }
        if entry_limit is not None:report['persistence']['entry_limit']=entry_limit
        report['state']='incomplete'
    return report


def vendor_identity(manifest):
    """Compatibility evidence from the local DB; never vendor authentication."""
    manager=manifest.get('package_manager','dpkg')
    name=manifest.get('package','');version=manifest.get('version','');arch=manifest.get('architecture','')
    if manager not in ('dpkg','rpm') or not isinstance(version,str) or not 1<=len(version)<=200 or any(c.isspace() for c in version):raise ValueError('Invalid vendor package identity')
    if not isinstance(name,str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9+_.-]{0,199}' if manager=='rpm' else '[a-z0-9][a-z0-9+.-]{0,199}',name) or not isinstance(arch,str) or not re.fullmatch('[A-Za-z0-9_]{1,64}' if manager=='rpm' else '[a-z0-9][a-z0-9-]{0,63}',arch):raise ValueError('Invalid vendor package identity')
    bounded=_bridge().bounded
    if manager=='rpm':
        query=['rpm','--noplugins','-q','--qf','%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n','--',name+'.'+arch]
        expected=name+' '+version+' '+arch
    else:
        query=['dpkg-query','-W','-f=${db:Status-Status} ${Version} ${Architecture}\n','--',name+':'+arch]
        expected='installed '+version+' '+arch
    out,err,code=bounded(query,timeout=10,limit=4000,allowed_codes=(0,1),return_status=True)
    if code or err or out.strip()!=expected:raise ValueError('Installed package version/architecture is ambiguous or does not match authenticated artifact')
    return expected


def vendor_inspect(manifest):
    """Compare controller-authenticated regular-file bytes; never consult local checksums."""
    if not isinstance(manifest,dict):raise ValueError('Invalid vendor manifest')
    manager=manifest.get('package_manager','dpkg')
    if manager not in ('dpkg','rpm'):raise ValueError('Unsupported vendor package manager')
    name_pattern='[A-Za-z0-9][A-Za-z0-9+_.-]{0,199}' if manager=='rpm' else '[a-z0-9][a-z0-9+.-]{0,199}'
    arch_pattern='[A-Za-z0-9_]{1,64}' if manager=='rpm' else '[a-z0-9][a-z0-9-]{0,63}'
    if not re.fullmatch(name_pattern,manifest.get('package','')) or not re.fullmatch(arch_pattern,manifest.get('architecture','')):
        raise ValueError('Invalid vendor package identity')
    version=manifest.get('version');entries=manifest.get('entries')
    if not isinstance(version,str) or not 1<=len(version)<=200 or any(c.isspace() for c in version):raise ValueError('Invalid vendor version')
    if not isinstance(entries,list) or not 1<=len(entries)<=200:raise ValueError('Invalid vendor file scope')
    seen=set()
    for entry in entries:
        path=entry.get('path','')
        if not isinstance(path,str) or not path.startswith('/') or path.startswith('//') or str(Path(path))!=path or '..' in Path(path).parts or path in seen or len(path)>4096 or any(ord(c)<32 for c in path):raise ValueError('Invalid vendor file path')
        if not re.fullmatch('[a-f0-9]{64}',entry.get('sha256','')) or type(entry.get('size')) is not int or not 0<=entry['size']<=32*1024*1024:raise ValueError('Invalid vendor file hash or size')
        seen.add(path)
    result={'state':'incomplete','package':manifest['package'],'version':version,'architecture':manifest['architecture'],
            'scope_files':len(entries),'examined':0,'findings':[],'gaps':[],'trust_basis':'controller_authenticated_rpm_artifact' if manager=='rpm' else 'controller_authenticated_debian_artifact'}
    deadline=time.monotonic()+120;total=0
    def identity():return vendor_identity(manifest)
    try:
        identity()
        for entry in entries:
            if time.monotonic()>deadline:raise TimeoutError('Vendor comparison deadline exceeded')
            path=Path(entry['path']);fd=None
            try:
                with scan_root(path.parent) as parent:
                    before=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
                    if not stat.S_ISREG(before.st_mode):raise ValueError('Expected regular file; symlink or special file excluded')
                    fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
                    opened=os.fstat(fd)
                    if (before.st_dev,before.st_ino)!=(opened.st_dev,opened.st_ino):raise ValueError('File replaced before read')
                    # The per-file limit is also capped by what remains of the cumulative 128 MiB budget.
                    # Every byte read counts toward that budget, including a file that failed part-way.
                    try:observed,size=bounded_fd_sha256(fd,min(32*1024*1024,128*1024*1024-total),TimeoutError,'Vendor hashing limit exceeded',deadline=deadline)
                    finally:total+=os.lseek(fd,0,os.SEEK_CUR)
                    after=os.fstat(fd);named=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
                    if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or (named.st_dev,named.st_ino,named.st_ctime_ns)!=(before.st_dev,before.st_ino,before.st_ctime_ns):raise ValueError('File changed during read')
                    with scan_root(path.parent) as current:
                        a=os.fstat(current);b=os.fstat(parent)
                        if (a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino):raise ValueError('Parent replaced during read')
                result['examined']+=1
                if observed!=entry['sha256'] or size!=entry['size']:
                    result['findings'].append({'path':str(path),'status':'content_differs','expected_sha256':entry['sha256'],'observed_sha256':observed})
            except FileNotFoundError:
                result['findings'].append({'path':str(path),'status':'missing'})
                result['examined']+=1
            except (OSError,ValueError,TimeoutError) as error:
                if len(result['gaps'])<20:result['gaps'].append(str(path)+': '+type(error).__name__)
                # Keep a persistent count even after the diagnostic cap.
                result['skipped']=result.get('skipped',0)+1
            finally:
                if fd is not None:os.close(fd)
        identity()
        result['state']='incomplete' if result['gaps'] or result['examined']!=len(entries) else 'differences' if result['findings'] else 'matches_artifact_bytes'
    except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired) as error:
        result['gaps'].append(type(error).__name__+': package identity unavailable, mismatched or comparison interrupted')
    return result


EVIDENCE_ROOT=Path('/var/lib/mrpatchy-evidence')


EVIDENCE_HASH_SECONDS=30


def bounded_fd_sha256(fd,limit,error,message,chunks=None,deadline=None,sink=None,budget=None):
    """The bridge's one bounded verification read (#190), with the agent's
    default EVIDENCE_HASH_SECONDS budget. Returns (hexdigest, total bytes);
    see bridge.bounded_fd_sha256 for `chunks`, `sink` and `budget`.
    """
    if deadline is None:deadline=time.monotonic()+EVIDENCE_HASH_SECONDS
    return _bridge().bounded_fd_sha256(fd,limit,error,message,chunks=chunks,deadline=deadline,sink=sink,budget=budget)


def evidence_identity(info):
    return {k:getattr(info,'st_'+k) for k in ('dev','ino','size','uid','gid','mode','mtime_ns','ctime_ns','nlink')}


def evidence_prepare(expected):
    if not isinstance(expected,dict):raise ValueError('Invalid detection identity')
    path=expected.get('path','');sha=expected.get('sha256')
    if not isinstance(path,str) or not path.startswith('/') or path.startswith('//') or str(Path(path))!=path or '..' in Path(path).parts or len(path)>4096 or scan_excluded(Path(path)) or not re.fullmatch('[a-f0-9]{64}',sha or ''):raise ValueError('Invalid evidence scope')
    if type(expected.get('device')) is not int or type(expected.get('inode')) is not int:raise ValueError('A fresh scanner receipt with device/inode identity is required')
    path=Path(path);fd=None;deadline=time.monotonic()+30
    try:
        with scan_root(path.parent) as parent:
            before=os.stat(path.name,dir_fd=parent,follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_size>32*1024*1024 or (before.st_dev,before.st_ino)!=(expected['device'],expected['inode']):raise ValueError('Detected file changed or is outside regular-file limits')
            fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
            if evidence_identity(os.fstat(fd))!=evidence_identity(before):raise ValueError('Evidence replaced before reading')
            observed,_=bounded_fd_sha256(fd,32*1024*1024,TimeoutError,'Evidence read budget exceeded',deadline=deadline)
            if evidence_identity(os.fstat(fd))!=evidence_identity(before) or evidence_identity(os.stat(path.name,dir_fd=parent,follow_symlinks=False))!=evidence_identity(before):raise ValueError('Evidence changed while reading')
            with scan_root(path.parent) as current:
                a=os.fstat(current);b=os.fstat(parent)
                if (a.st_dev,a.st_ino)!=(b.st_dev,b.st_ino):raise ValueError('Evidence parent replaced')
            if observed!=sha:raise ValueError('Evidence hash changed since detection')
            return {'path':str(path),'sha256':sha,'identity':evidence_identity(before),'parent':{'dev':b.st_dev,'ino':b.st_ino}}
    finally:
        if fd is not None:os.close(fd)


def _evidence_ancestor(fd):
    info=os.fstat(fd)
    if info.st_uid!=0 or stat.S_IMODE(info.st_mode)&0o022:
        raise ValueError('Evidence vault ancestors must be root-owned and not group/world writable')


@contextmanager
def evidence_directory(path,create=False):
    with _bridge().nofollow_directory(path.parts[1:],check=_evidence_ancestor,create=0o700 if create else None) as fd:
        if stat.S_IMODE(os.fstat(fd).st_mode)!=0o700:raise ValueError('Evidence vault directory must be mode 0700')
        yield fd


def evidence_write(directory,name,value):
    temp='receipt-'+uuid.uuid4().hex
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
    try:
        with os.fdopen(os.dup(fd),'wb') as stream:
            stream.write(json.dumps(value,sort_keys=True).encode());stream.flush();os.fsync(stream.fileno())
    finally:os.close(fd)
    os.replace(temp,name,src_dir_fd=directory,dst_dir_fd=directory);os.fsync(directory)


def evidence_read(directory,name):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or stat.S_IMODE(info.st_mode)!=0o600 or info.st_nlink!=1 or info.st_size>32000:raise ValueError('Unsafe evidence receipt')
        return json.loads(os.read(fd,32001))
    finally:os.close(fd)


def evidence_status_open(directory,identifier):
    receipt=evidence_read(directory,'receipt.json')
    if receipt.get('id')!=identifier:raise ValueError('Evidence receipt ID mismatch')
    if receipt.get('state')!='preserved':return {**receipt,'state':'incomplete'}
    fd=os.open('content',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1 or before.st_size>32*1024*1024:raise ValueError('Unsafe vault content')
        sha256,total=bounded_fd_sha256(fd,32*1024*1024,TimeoutError,'Vault verification budget exceeded')
        if evidence_identity(before)!=evidence_identity(os.fstat(fd)) or sha256!=receipt['snapshot']['sha256'] or total!=receipt['snapshot']['identity']['size']:raise ValueError('Vault content changed or does not match receipt')
        return receipt
    finally:os.close(fd)


def evidence_preserve(identifier,snapshot=None,status_only=False):
    import fcntl
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid evidence operation ID')
    if not status_only:
        if not isinstance(snapshot,dict) or set(snapshot)!={'path','sha256','identity','parent'}:raise ValueError('Invalid evidence snapshot')
        expected={'path':snapshot['path'],'sha256':snapshot['sha256'],'device':snapshot['identity']['dev'],'inode':snapshot['identity']['ino']}
    try:
        with evidence_directory(EVIDENCE_ROOT,create=not status_only) as root:
            if not status_only:
                try:os.mkdir(identifier,0o700,dir_fd=root);os.fsync(root)
                except FileExistsError:pass
            with evidence_directory(EVIDENCE_ROOT/identifier) as directory:
                fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
                try:
                    old=evidence_status_open(directory,identifier)
                    if not status_only and old['snapshot']!=snapshot:raise ValueError('Operation ID is bound to different evidence')
                    return old
                except FileNotFoundError:
                    try:partial=evidence_read(directory,'receipt.json')
                    except FileNotFoundError:partial=None
                    if partial is not None:return {**partial,'state':'incomplete'}
                    if status_only:return {'id':identifier,'state':'incomplete'}
                if evidence_prepare(expected)!=snapshot:raise ValueError('Evidence metadata changed after preparation')
                receipt={'id':identifier,'state':'incomplete','snapshot':snapshot,'created':time.time(),'original_unchanged':True}
                evidence_write(directory,'receipt.json',receipt)
                path=Path(snapshot['path']);output=None;source=None
                try:
                    with scan_root(path.parent) as parent:
                        if {'dev':os.fstat(parent).st_dev,'ino':os.fstat(parent).st_ino}!=snapshot['parent']:raise ValueError('Evidence parent changed')
                        source=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
                        if evidence_identity(os.fstat(source))!=snapshot['identity']:raise ValueError('Evidence changed before copying')
                        output=os.open('partial',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
                        with os.fdopen(os.dup(output),'wb') as stream:
                            copied,_=bounded_fd_sha256(source,32*1024*1024,TimeoutError,'Evidence copy budget exceeded',
                                                       deadline=time.monotonic()+30,sink=stream.write)
                            stream.flush();os.fsync(stream.fileno())
                        if copied!=snapshot['sha256'] or evidence_identity(os.fstat(source))!=snapshot['identity']:raise ValueError('Evidence changed during copy')
                        if evidence_prepare(expected)!=snapshot:raise ValueError('Evidence path changed during copy')
                        os.rename('partial','content',src_dir_fd=directory,dst_dir_fd=directory);os.fsync(directory)
                        receipt['state']='preserved';receipt['finished']=time.time();evidence_write(directory,'receipt.json',receipt)
                        return evidence_status_open(directory,identifier)
                finally:
                    if output is not None:os.close(output)
                    if source is not None:os.close(source)
    except FileNotFoundError:
        if status_only:return {'id':identifier,'state':'not_found'}
        raise

def evidence_export(identifier,snapshot):
    """Export only an already preserved operation, never an arbitrary path."""
    import fcntl
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid evidence operation ID')
    with evidence_directory(EVIDENCE_ROOT/identifier) as directory:
        fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
        receipt=evidence_status_open(directory,identifier)
        if receipt.get('state')!='preserved' or receipt.get('snapshot')!=snapshot or receipt.get('original_unchanged') is not True:raise ValueError('Only the approved preserved snapshot may be acquired')
        fd=os.open('content',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        try:
            before=os.fstat(fd)
            if not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1 or before.st_size>32*1024*1024:raise ValueError('Unsafe vault content')
            chunks=[]
            sha256,total=bounded_fd_sha256(fd,32*1024*1024,ValueError,'Evidence export exceeded its budget',chunks)
            if evidence_identity(before)!=evidence_identity(os.fstat(fd)) or evidence_identity(before)!=evidence_identity(os.stat('content',dir_fd=directory,follow_symlinks=False)) or sha256!=snapshot['sha256'] or total!=snapshot['identity']['size']:raise ValueError('Preserved evidence changed during export')
            if evidence_status_open(directory,identifier)!=receipt:raise ValueError('Evidence receipt changed during export')
            return {'id':identifier,'snapshot':snapshot,'content_base64':base64.b64encode(b''.join(chunks)).decode('ascii')}
        finally:os.close(fd)


RESPONSE_ROOT=Path('/var/lib/mrpatchy-quarantine')
RESPONSE_SCOPES=('/srv/','/opt/')


@contextmanager
def response_parent(path):
    """Only root-controlled namespace entries; no symlinks or writable ancestors."""
    if len(path.parts)>32:raise ValueError('Response path is too deeply nested')
    chain=[]
    def ancestor(fd):
        info=os.fstat(fd)
        if info.st_uid!=0 or stat.S_IMODE(info.st_mode)&0o022:raise ValueError('Response ancestors must be root-owned and not group/world writable')
        chain.append({k:getattr(info,'st_'+k) for k in ('dev','ino','uid','gid','mode')})
    # The bridge's one O_NOFOLLOW walk (#190); check_root keeps '/' in the checked identity chain.
    with _bridge().nofollow_directory(path.parts[1:],check=ancestor,check_root=True) as fd:
        yield fd,chain


def response_xattrs(fd):
    names=sorted(os.listxattr(fd))
    if len(names)>32 or any(len(n)>255 or n in ('security.capability','system.posix_acl_access') for n in names):raise ValueError('File capabilities or ACLs require console response')
    result={};total=0
    for name in names:
        value=os.getxattr(fd,name);total+=len(value)
        if total>65536:raise ValueError('Response extended attributes exceed budget')
        result[name]=hashlib.sha256(value).hexdigest()
    return result


def response_scope(snapshot):
    if not isinstance(snapshot,dict):raise ValueError('Invalid response snapshot')
    path=snapshot.get('path','')
    if not isinstance(path,str) or not path.startswith(RESPONSE_SCOPES) or path.startswith('/opt/drpatch/') or path=='/opt/drpatch':raise ValueError('Quarantine supports protected files under /srv and /opt, excluding Mr Patchy')
    expected={'path':path,'sha256':snapshot['sha256'],'device':snapshot['identity']['dev'],'inode':snapshot['identity']['ino']}
    # Reuse canonical path, exclusion, descriptor identity and content checks.
    if evidence_prepare(expected)!=snapshot:raise ValueError('Response source changed since evidence acquisition')
    info=snapshot['identity']
    if info['uid']!=0 or info['nlink']!=1 or info['mode']&0o7022:raise ValueError('Response requires a root-owned single-link file without writable group/other or special mode bits')
    return Path(path)


def response_rename(source_fd,source,dest_fd,dest):
    """No overwrite fallback. Kernel/filesystem support is mandatory."""
    import ctypes
    libc=ctypes.CDLL(None,use_errno=True)
    rename=getattr(libc,'renameat2',None)
    if rename is None:raise ValueError('Atomic no-overwrite rename is unavailable')
    rename.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint];rename.restype=ctypes.c_int
    if rename(source_fd,os.fsencode(source),dest_fd,os.fsencode(dest),1):
        code=ctypes.get_errno();raise OSError(code,'Atomic no-overwrite response move failed')


def response_prepare(snapshot):
    path=response_scope(snapshot)
    with response_parent(path.parent) as (parent,ancestors):
        fd=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
        try:
            if evidence_identity(os.fstat(fd))!=snapshot['identity']:raise ValueError('Response source changed')
            attrs=response_xattrs(fd)
            if evidence_identity(os.fstat(fd))!=snapshot['identity']:raise ValueError('Response metadata changed')
        finally:os.close(fd)
    with response_parent(RESPONSE_ROOT.parent) as (parent,_):device=os.fstat(parent).st_dev
    if snapshot['identity']['dev']!=device:raise ValueError('Cross-filesystem quarantine is unsupported')
    try:
        with evidence_directory(RESPONSE_ROOT) as existing:
            if os.fstat(existing).st_dev!=device:raise ValueError('Quarantine vault filesystem differs from its protected parent')
    except FileNotFoundError:pass
    # Check the libc entry point without touching the source namespace.
    import ctypes
    if not hasattr(ctypes.CDLL(None),'renameat2'):raise ValueError('Atomic no-overwrite rename is unavailable')
    plan={'file':snapshot,'ancestors':ancestors,'xattrs':attrs,'vault_device':device}
    if len(json.dumps(plan,sort_keys=True).encode())>48000:raise ValueError('Response metadata exceeds budget')
    return plan


def response_json(directory,name,value=None):
    if value is not None:
        encoded=json.dumps(value,sort_keys=True).encode()
        if len(encoded)>128000:raise ValueError('Response journal exceeds budget')
        fd=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        with os.fdopen(fd,'wb') as stream:stream.write(encoded);stream.flush();os.fsync(stream.fileno())
        os.fsync(directory);return value
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        before=os.fstat(fd)
        if not stat.S_ISREG(before.st_mode) or before.st_uid!=0 or stat.S_IMODE(before.st_mode)!=0o600 or before.st_nlink!=1 or before.st_size>128000:raise ValueError('Unsafe response journal')
        result=json.loads(os.read(fd,128001))
        if evidence_identity(before)!=evidence_identity(os.fstat(fd)) or evidence_identity(before)!=evidence_identity(os.stat(name,dir_fd=directory,follow_symlinks=False)):raise ValueError('Response journal changed')
        return result
    finally:os.close(fd)


def response_file(directory,name,plan,modes):
    """Verify the captured inode, bytes and security metadata after namespace moves."""
    expected=plan['file']['identity'];fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        before=os.fstat(fd);actual=evidence_identity(before)
        if not stat.S_ISREG(before.st_mode) or any(actual[k]!=expected[k] for k in ('dev','ino','size','uid','gid','mtime_ns','nlink')) or stat.S_IMODE(before.st_mode) not in modes:raise ValueError('Response inode or metadata does not match approval')
        sha256,total=bounded_fd_sha256(fd,32*1024*1024,ValueError,'Response verification budget exceeded')
        if sha256!=plan['file']['sha256'] or total!=expected['size'] or response_xattrs(fd)!=plan['xattrs'] or evidence_identity(before)!=evidence_identity(os.fstat(fd)) or evidence_identity(before)!=evidence_identity(os.stat(name,dir_fd=directory,follow_symlinks=False)):raise ValueError('Response bytes or metadata changed')
        return fd
    except BaseException:os.close(fd);raise


def response_present(directory,name):
    try:os.stat(name,dir_fd=directory,follow_symlinks=False);return True
    except FileNotFoundError:return False


def response_status_open(directory,identifier,plan,facts=None):
    facts={} if facts is None else facts
    result={'id':identifier,'plan':plan,'state':'uncertain','restore_ready':False,'restore_attempted':False}
    intent=response_json(directory,'intent.json')
    if intent.get('id')!=identifier or intent.get('plan')!=plan:raise ValueError('Response ID is bound to different approval evidence')
    facts['journal_verified']=True
    restored=response_present(directory,'restore-intent.json');result['restore_attempted']=restored
    if restored:
        review=response_json(directory,'restore-intent.json')
        if review.get('id')!=identifier or review.get('plan')!=plan:raise ValueError('Restoration intent does not bind approved evidence')
    path=Path(plan['file']['path']);mode=stat.S_IMODE(plan['file']['identity']['mode'])
    from contextlib import ExitStack
    with ExitStack() as stack:
        try:parent,chain=stack.enter_context(response_parent(path.parent))
        except FileNotFoundError:
            # A removed ancestor (at this single parent open) is a changed parent, not a missing vault record; the held file stays verifiable.
            facts['parents_match']=False;held=response_present(directory,'held');facts['held_present']=held
            if held:os.close(response_file(directory,'held',plan,(0o600,mode)));facts['held_verified']=True
            return result
        facts['parents_match']=chain==plan['ancestors']
        if chain!=plan['ancestors']:return result
        held=response_present(directory,'held');source=response_present(parent,path.name)
        facts.update(held_present=held,source_present=source)
        if held:
            fd=response_file(directory,'held',plan,(0o600,mode))
            facts['held_verified']=True
            try:held_mode=stat.S_IMODE(os.fstat(fd).st_mode)
            finally:os.close(fd)
            if not source:
                result['restore_ready']=not restored
                if held_mode==0o600 and not restored:result['state']='quarantined'
        elif source:
            fd=response_file(parent,path.name,plan,(mode,));os.close(fd)
            result['state']='restored' if restored else 'not_moved'
    return result


def response_audit(identifier,plan):
    """Read-only classified observation; no journal creation or response replay."""
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid response ID')
    import fcntl
    facts={'journal_verified':False,'parents_match':None,'held_present':None,'source_present':None,'held_verified':False}
    receipt=None;state='unavailable'
    try:
        with evidence_directory(RESPONSE_ROOT/identifier) as directory:
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            receipt=response_status_open(directory,identifier,plan,facts)
            state={'quarantined':'verified','restored':'restored','not_moved':'not_quarantined','uncertain':'uncertain'}[receipt['state']]
            if facts['parents_match'] is False:state='parent_changed'
            elif facts['held_verified'] and facts['source_present']:state='path_occupied'
    except FileNotFoundError:state='missing'
    except (ValueError,OSError,KeyError,TypeError):
        state='held_unverified' if facts['held_present'] is True else 'unavailable'
    return {'version':1,'id':identifier,'plan_digest':hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'state':state,'receipt':receipt,'facts':facts}


def response_status(identifier,plan):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid response ID')
    import fcntl
    try:
        with evidence_directory(RESPONSE_ROOT/identifier) as directory:
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return response_status_open(directory,identifier,plan)
    except FileNotFoundError:return {'id':identifier,'plan':plan,'state':'not_found','restore_ready':False,'restore_attempted':False}


RESPONSE_PROC_LIMITS={'processes':4096,'entries':50000,'matches':128,'seconds':15}


def response_proc_root():
    """Only inspect the kernel procfs mounted at the helper's /proc."""
    import ctypes
    fd=os.open('/proc',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        libc=ctypes.CDLL(None,use_errno=True);buffer=ctypes.create_string_buffer(256)
        if libc.fstatfs(fd,ctypes.byref(buffer)) or ctypes.c_long.from_buffer(buffer).value!=0x9fa0:
            raise ValueError('Process inspection requires Linux procfs')
        return fd
    except BaseException:os.close(fd);raise


def response_proc_read(directory,name,limit=4096):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        value=os.read(fd,limit+1)
        if len(value)>limit:raise ValueError('Process metadata exceeds budget')
        return value
    finally:os.close(fd)


def response_proc_identity(directory,pid):
    value=response_proc_read(directory,'stat');end=value.rfind(b') ')
    try:
        if end<0 or value.split(b' ',1)[0]!=str(pid).encode():raise ValueError
        ticks=int(value[end+2:].split()[19])
    except (IndexError,ValueError):raise ValueError('Invalid process stat identity') from None
    namespace=os.stat('ns/pid',dir_fd=directory).st_ino
    # A task created within the first kernel clock tick has a legitimate zero
    # start time. PID 1 commonly exposes that identity on native Linux hosts.
    if ticks<0 or namespace<=0:raise ValueError('Invalid process stat identity')
    return {'pid':pid,'start_ticks':ticks,'pid_namespace':namespace}


def process_identity_diagnostic(error):
    """Return one bounded diagnostic code without copying procfs data."""
    if isinstance(error,PermissionError):return 'permission denied (errno '+str(error.errno)+')'
    if isinstance(error,OSError):return 'operating-system error (errno '+str(error.errno)+')'
    if str(error)=='Boot identity unavailable':return 'boot identity unavailable'
    if str(error)=='Invalid process stat identity':return 'invalid process stat identity'
    return 'invalid observed identity'


def triage_observation_identity(value):
    """Validate a stable read-only process identity supplied by the collector."""
    positive=('pid','pid_namespace','proc_device','proc_inode')
    if (not isinstance(value,dict) or set(value)!={*positive,'start_ticks','boot_id'} or
            any(type(value[key]) is not int or value[key]<=0 for key in positive) or
            type(value['start_ticks']) is not int or value['start_ticks']<0):
        raise ValueError('Invalid observed process identity')
    if not isinstance(value['boot_id'],str) or not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',value['boot_id']):
        raise ValueError('Invalid observed process identity')
    return {key:value[key] for key in ('pid','start_ticks','pid_namespace','boot_id','proc_device','proc_inode')}


def observe_process_identity(proc,pid,boot=None):
    """Pin a proc directory while recording the collector's observation identity."""
    directory=os.open(proc,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        identity=response_proc_identity(directory,pid);info=os.fstat(directory)
        identity.update(boot_id=boot or response_service_boot(),proc_device=info.st_dev,proc_inode=info.st_ino)
        return identity
    finally:os.close(directory)


TRIAGE_CONTEXT_GAPS=('original_observation_process_not_identified','package_authentication_missing',
    'configuration_not_collected','startup_not_collected','network_history_not_collected',
    'arguments_and_environment_not_collected','script_execution_not_attested','memory_not_attested')


def triage_process_facts(directory,pid):
    """Bounded kernel metadata through one pinned proc directory; no raw secrets."""
    identity=response_proc_identity(directory,pid)
    info=os.fstat(directory)
    identity.update(boot_id=response_service_boot(),proc_device=info.st_dev,proc_inode=info.st_ino)
    credentials={}
    for line in response_proc_read(directory,'status',16384).decode('ascii',errors='replace').splitlines():
        key,separator,value=line.partition(':')
        if key not in ('Uid','Gid','Groups','CapInh','CapPrm','CapEff','CapBnd','CapAmb','NoNewPrivs','Seccomp'):continue
        if not separator or key in credentials:raise ValueError('Invalid process credentials')
        values=value.split()
        if key.startswith('Cap'):
            if len(values)!=1 or not re.fullmatch('[a-fA-F0-9]{1,16}',values[0]):raise ValueError('Invalid process capabilities')
        elif any(not re.fullmatch('[0-9]{1,20}',v) for v in values):raise ValueError('Invalid process credentials')
        if key in ('Uid','Gid') and len(values)!=4:raise ValueError('Incomplete process credentials')
        credentials[key]=values
    if not {'Uid','Gid','CapEff','NoNewPrivs','Seccomp'}<=credentials.keys():raise ValueError('Incomplete process credentials')
    namespaces={name:os.stat('ns/'+name,dir_fd=directory).st_ino for name in ('pid','net','mnt','user')}
    maps=response_proc_read(directory,'maps',262144).decode('utf-8',errors='strict')
    cgroup=response_proc_read(directory,'cgroup',16384)
    executable=os.stat('exe',dir_fd=directory)
    if not stat.S_ISREG(executable.st_mode):raise ValueError('Executable is not a regular file')
    signature=[executable.st_dev,executable.st_ino,executable.st_mtime_ns,executable.st_ctime_ns,
        executable.st_size,executable.st_uid,executable.st_gid,stat.S_IMODE(executable.st_mode)]
    return {'process':identity,'credentials':credentials,'namespaces':namespaces,
        'executable_identity':signature,'executable_path':os.readlink('exe',dir_fd=directory),
        'maps':maps,'cgroup':cgroup}


def triage_process_context(directory,pid,path,expected,deadline,observed=None):
    """Recheck all sampled facts; this is not an atomic snapshot or cache approval."""
    observed=triage_observation_identity(observed) if observed is not None else None
    before=triage_process_facts(directory,pid)
    if observed is not None and before['process']!=observed:raise ValueError('Observed process identity changed')
    if before['executable_path']!=path:raise ValueError('Executable path changed')
    proc=Path('/proc/self/fd')/str(directory)
    metadata={};checksum=hash_artifact(proc/'exe',{},deadline=deadline,metadata=metadata)
    if checksum!=expected:raise ValueError('Executable bytes changed')
    artifacts=provenance(proc,{},deadline=deadline,maps=before['maps'],include_metadata=True)
    gaps=list(TRIAGE_CONTEXT_GAPS)
    if observed is not None:gaps.remove('original_observation_process_not_identified')
    if not artifacts or any(item.get('identity_verified') is not True for item in artifacts):gaps.append('artifact_coverage_incomplete')
    after=triage_process_facts(directory,pid)
    if time.monotonic()>deadline or before!=after:raise ValueError('Process context changed or collection budget expired')
    return before,{'version':1,'process':before['process'],'credentials':before['credentials'],
        'namespaces':before['namespaces'],'maps_sha256':hashlib.sha256(before['maps'].encode()).hexdigest(),
        'cgroup_sha256':hashlib.sha256(before['cgroup']).hexdigest(),'artifacts':artifacts,
        'executable':{'sha256':checksum,**metadata},
        'coverage':{'cache_eligible':False,'gaps':sorted(gaps),'scope':'recorded_process_identity' if observed is not None else 'one_current_matching_executable',
            'consistency':'matching_before_after_samples','trust':'target_kernel_and_local_files'}}


def response_proc_scan(identity):
    """Sample metadata only. Never read cmdline, environ, file bytes or memory."""
    limits=dict(RESPONSE_PROC_LIMITS);deadline=time.monotonic()+limits['seconds']
    result={'scope':'helper_visible_process_leaders','boot_id':None,'pid_namespace':None,'observer_pid':None,
            'processes_examined':0,'entries_examined':0,'matches':[],'gaps':{}}
    def gap(code):result['gaps'][code]=result['gaps'].get(code,0)+1
    class LimitReached(Exception):pass
    class DeadlineReached(Exception):pass
    def budget():
        if time.monotonic()>=deadline:gap('time_limit');raise DeadlineReached()
    def entry():
        budget()
        if result['entries_examined']>=limits['entries']:gap('entry_limit');raise LimitReached()
        result['entries_examined']+=1
    def same(info):return stat.S_ISREG(info.st_mode) and (info.st_dev,info.st_ino)==(identity['dev'],identity['ino'])
    try:
        root=response_proc_root()
        try:
            boot=response_proc_read(root,'sys/kernel/random/boot_id',64).decode('ascii').strip()
            if not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',boot):raise ValueError('Invalid boot identity')
            result['boot_id']=boot;result['pid_namespace']=os.stat('self/ns/pid',dir_fd=root).st_ino
            observer=os.readlink('self',dir_fd=root)
            if not re.fullmatch('[1-9][0-9]*',observer):raise ValueError('Invalid observer identity')
            result['observer_pid']=int(observer)
            with os.scandir(root) as processes:
                for process in processes:
                    entry()
                    if not re.fullmatch('[1-9][0-9]*',process.name) or process.name==observer:continue
                    if result['processes_examined']>=limits['processes']:gap('process_limit');break
                    result['processes_examined']+=1;directory=None
                    try:
                        directory=os.open(process.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
                        before=response_proc_identity(directory,int(process.name));references={}
                        try:
                            if same(os.stat('exe',dir_fd=directory)):references['executable']=1
                        except FileNotFoundError:pass # Kernel threads have no executable link.
                        except OSError:gap('executable_unavailable')
                        stopped=False
                        try:
                            for name,kind,pattern in (('fd','descriptor',r'[0-9]+'),('map_files','memory_map',r'[a-f0-9]+-[a-f0-9]+')):
                                links=None
                                try:
                                    links=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
                                    with os.scandir(links) as entries:
                                        for link in entries:
                                            entry()
                                            if not re.fullmatch(pattern,link.name):gap('unexpected_entry');continue
                                            try:
                                                if same(os.stat(link.name,dir_fd=links)):references[kind]=references.get(kind,0)+1
                                            except FileNotFoundError:gap('reference_disappeared')
                                            except OSError:gap(kind+'_unavailable')
                                except OSError:gap(kind+'_unavailable')
                                finally:
                                    if links is not None:os.close(links)
                        except (LimitReached,DeadlineReached):stopped=True
                        if response_proc_identity(directory,int(process.name))!=before:gap('process_changed');continue
                        if references:
                            result['matches'].append({**before,'references':references})
                            if len(result['matches'])>=limits['matches']:gap('match_limit');break
                        if stopped:break
                    except (OSError,ValueError,IndexError):gap('process_unavailable')
                    finally:
                        if directory is not None:os.close(directory)
        finally:os.close(root)
    except (LimitReached,DeadlineReached):pass
    except (OSError,ValueError,UnicodeError):gap('procfs_unavailable')
    return result


def response_processes(identifier,plan):
    """Bind a bounded process reference observation to a still-held original inode."""
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid response ID')
    import fcntl
    result={'version':1,'id':identifier,'plan_digest':hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'state':'unavailable','held_verified':False,'observation':None}
    try:
        with evidence_directory(RESPONSE_ROOT/identifier) as directory:
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            facts={};receipt=response_status_open(directory,identifier,plan,facts)
            if not facts.get('held_verified') or receipt['restore_attempted']:return result
            # Keep the captured inode open so it cannot be freed and reused while
            # comparing procfs references. Both hashes remain local to the helper.
            fd=response_file(directory,'held',plan,(0o600,stat.S_IMODE(plan['file']['identity']['mode'])))
            try:
                observation=response_proc_scan(plan['file']['identity'])
                after={};response_status_open(directory,identifier,plan,after)
                if not after.get('held_verified'):return result
                result.update(held_verified=True,observation=observation)
                if observation['boot_id'] and observation['pid_namespace'] and observation['observer_pid'] and (observation['matches'] or 'procfs_unavailable' not in observation['gaps']):
                    result['state']='references_found' if observation['matches'] else 'none_observed'
            finally:os.close(fd)
    except (OSError,ValueError,KeyError,TypeError):pass
    return result


PROCESS_RESPONSE_ROOT=Path('/var/lib/mrpatchy-process-response')


def process_environment(root):
    boot=response_proc_read(root,'sys/kernel/random/boot_id',64).decode('ascii').strip()
    if not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',boot):raise ValueError('Invalid process boot identity')
    return boot,os.stat('self/ns/pid',dir_fd=root).st_ino


def process_stat(directory):
    value=response_proc_read(directory,'stat');end=value.rfind(b') ')
    if end<0:raise ValueError('Invalid process stat')
    fields=value[end+2:].split()
    return fields[0].decode('ascii'),int(fields[1])


def process_ancestors(root):
    pid=int(os.readlink('self',dir_fd=root));ancestors={1}
    for _ in range(64):
        if not pid:return ancestors
        if pid in ancestors and pid!=1:raise ValueError('Ambiguous helper ancestry')
        ancestors.add(pid)
        directory=os.open(str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
        try:_,pid=process_stat(directory)
        finally:os.close(directory)
    raise ValueError('Helper ancestry exceeds response budget')


def process_threads(directory):
    task=os.open('task',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=directory)
    try:
        result={}
        with os.scandir(task) as entries:
            for entry in entries:
                if len(result)>=256 or not re.fullmatch('[1-9][0-9]*',entry.name):raise ValueError('Thread inspection exceeds response scope')
                thread=os.open(entry.name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=task)
                try:result[entry.name]=process_stat(thread)[0]
                finally:os.close(thread)
        if not result:raise ValueError('No process threads are observable')
        return result
    finally:os.close(task)


@contextmanager
def process_live(root,expected):
    pid=expected['pid']
    if type(pid) is not int or pid<=1 or pid in process_ancestors(root):raise ValueError('Refusing init, helper or ancestor process response')
    directory=os.open(str(pid),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
    try:
        before=response_proc_identity(directory,pid);metadata=os.fstat(directory)
        identity={**before,'proc_device':metadata.st_dev,'proc_inode':metadata.st_ino}
        if any(identity[k]!=v for k,v in expected.items()):raise ValueError('Process identity changed')
        state,_=process_stat(directory)
        if state in ('Z','X','x'):
            yield directory,identity,{'state':'exited','threads':{},'executable':None};return
        status=response_proc_read(directory,'status',32000).decode('ascii',errors='replace')
        values={line.split(':',1)[0]:line.split(':',1)[1].split() for line in status.splitlines() if ':' in line}
        if values.get('Uid')!=['0']*4 or values.get('Tgid')!=[str(pid)]:raise ValueError('Only root-owned process leaders are supported')
        if before['pid_namespace']!=os.stat('self/ns/pid',dir_fd=root).st_ino:raise ValueError('Cross-namespace process response is unsupported')
        executable=os.stat('exe',dir_fd=directory)
        if not stat.S_ISREG(executable.st_mode):raise ValueError('Process executable is unavailable')
        threads=process_threads(directory)
        if response_proc_identity(directory,pid)!=before:raise ValueError('Process changed during inspection')
        yield directory,identity,{'state':state,'threads':threads,'executable':{'dev':executable.st_dev,'ino':executable.st_ino}}
    finally:os.close(directory)


@contextmanager
def process_held(plan):
    with evidence_directory(RESPONSE_ROOT/plan['quarantine_id']) as directory:
        import fcntl
        fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
        facts={};receipt=response_status_open(directory,plan['quarantine_id'],plan['quarantine_plan'],facts)
        if not facts.get('held_verified') or receipt['restore_attempted']:raise ValueError('Verified retained original is required for process response')
        fd=response_file(directory,'held',plan['quarantine_plan'],(0o600,))
        try:yield
        finally:os.close(fd)


def process_executable(plan,info):
    identity=plan['quarantine_plan']['file']['identity']
    return info['executable']=={k:identity[k] for k in ('dev','ino')}


def process_prepare(quarantine_id,quarantine_plan,expected,boot,namespace):
    import signal
    if not hasattr(signal,'pidfd_send_signal'):raise ValueError('Kernel/Python pidfd signalling is required')
    if not isinstance(quarantine_id,str) or not re.fullmatch('[a-f0-9-]{36}',quarantine_id) or not isinstance(expected,dict) or set(expected)!={'pid','start_ticks','pid_namespace'} or type(expected['start_ticks']) is not int or expected['start_ticks']<0 or any(type(expected[k]) is not int or expected[k]<=0 for k in ('pid','pid_namespace')):raise ValueError('Invalid process preparation identity')
    plan={'version':1,'quarantine_id':quarantine_id,'quarantine_plan':quarantine_plan,'process':expected,'boot_id':boot,'pid_namespace':namespace}
    with process_held(plan):
        root=response_proc_root()
        try:
            if process_environment(root)!=(boot,namespace):raise ValueError('Process boot or namespace changed')
            with process_live(root,expected) as (directory,identity,info):
                if not process_executable(plan,info) or any(s in ('T','t','Z','X','x') for s in info['threads'].values()) or not info['threads']:raise ValueError('A running process with the retained executable is required')
                # Linux accepts a proc-directory descriptor as a stable pidfd.
                # Signal zero checks support/permission without delivering one.
                signal.pidfd_send_signal(directory,0,None,0)
                plan['process']=identity
        finally:os.close(root)
    if len(json.dumps(plan).encode())>52000:raise ValueError('Process response metadata exceeds budget')
    return plan


def process_status_open(directory,identifier,plan):
    intent=response_json(directory,'intent.json')
    if intent.get('id')!=identifier or intent.get('plan')!=plan:raise ValueError('Process response journal binding changed')
    attempted=response_present(directory,'resume-intent.json')
    if attempted:
        resume=response_json(directory,'resume-intent.json')
        if resume.get('id')!=identifier or resume.get('plan')!=plan:raise ValueError('Process recovery journal binding changed')
    result={'id':identifier,'plan_digest':hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'state':'uncertain','resume_ready':False,'resume_attempted':attempted,'threads':0}
    root=response_proc_root()
    try:
        if process_environment(root)!=(plan['boot_id'],plan['pid_namespace']):result['state']='identity_changed';return result
        try:
            with process_live(root,plan['process']) as (_,identity,info):
                if info['state']=='exited':result['state']='exited';return result
                if not process_executable(plan,info):return result
                with process_held(plan):pass
                threads=info['threads'];result['threads']=len(threads)
                if all(s=='T' for s in threads.values()) and not attempted:result.update(state='suspended',resume_ready=True)
                elif all(s not in ('T','t','Z','X','x') for s in threads.values()) and attempted:result['state']='resumed'
        except FileNotFoundError:
            # Only an absent PID directory establishes observed exit. Missing
            # executable/threads/evidence must remain uncertain.
            try:os.stat(str(plan['process']['pid']),dir_fd=root,follow_symlinks=False)
            except FileNotFoundError:result['state']='exited'
        except (OSError,ValueError,KeyError,IndexError):pass
    finally:os.close(root)
    return result


def process_response(identifier,plan,approval=None,status_only=False,resume=False):
    import signal,fcntl
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid process response ID')
    if not isinstance(plan,dict) or set(plan)!={'version','quarantine_id','quarantine_plan','process','boot_id','pid_namespace'} or type(plan['version']) is not int or plan['version']!=1 or len(json.dumps(plan).encode())>52000:raise ValueError('Invalid process response plan')
    if not isinstance(plan['quarantine_id'],str) or not re.fullmatch('[a-f0-9-]{36}',plan['quarantine_id']) or not isinstance(plan['process'],dict) or set(plan['process'])!={'pid','start_ticks','pid_namespace','proc_device','proc_inode'} or type(plan['process']['start_ticks']) is not int or plan['process']['start_ticks']<0 or any(type(plan['process'][k]) is not int or plan['process'][k]<=0 for k in ('pid','pid_namespace','proc_device','proc_inode')) or plan['process']['pid']<=1 or type(plan['pid_namespace']) is not int or plan['pid_namespace']!=plan['process']['pid_namespace']:raise ValueError('Invalid process response scope')
    digest=hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    def expires():
        if not isinstance(approval,dict) or approval.get('action')!=('resume' if resume else 'suspend') or not isinstance(approval.get('id'),str) or not re.fullmatch('[a-f0-9-]{36}',approval['id']) or type(approval.get('expires')) not in (float,int) or not time.time()<approval['expires']<=time.time()+300:raise ValueError('Process response approval expired or invalid')
    if not status_only:expires()
    opened=False
    try:
        with evidence_directory(PROCESS_RESPONSE_ROOT/identifier,create=not status_only and not resume) as directory:
            opened=True
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if status_only:return process_status_open(directory,identifier,plan)
            if response_present(directory,'intent.json') and not resume:return process_status_open(directory,identifier,plan)
            if resume:
                observed=process_status_open(directory,identifier,plan)
                if observed['resume_attempted'] or not observed['resume_ready']:return observed
            with process_held(plan):
                root=response_proc_root()
                try:
                    if process_environment(root)!=(plan['boot_id'],plan['pid_namespace']):raise ValueError('Process boot or namespace changed')
                    with process_live(root,plan['process']) as (process,identity,info):
                        if not process_executable(plan,info) or not info['threads'] or (resume and not all(s=='T' for s in info['threads'].values())) or (not resume and any(s in ('T','t','Z','X','x') for s in info['threads'].values())):raise ValueError('Process state or executable changed before signal')
                        signal.pidfd_send_signal(process,0,None,0);expires()
                        response_json(directory,'resume-intent.json' if resume else 'intent.json',{'id':identifier,'plan':plan,'approval':approval})
                        # The same open proc-directory descriptor names the task
                        # through PID reuse. No numeric kill() fallback exists.
                        expires();signal.pidfd_send_signal(process,signal.SIGCONT if resume else signal.SIGSTOP,None,0)
                finally:os.close(root)
            deadline=time.monotonic()+8
            while True:
                result=process_status_open(directory,identifier,plan)
                if result['state']==('resumed' if resume else 'suspended'):
                    response_json(directory,'resumed.json' if resume else 'suspended.json',{'id':identifier,'plan_digest':digest,'receipt':result});return result
                if result['state'] in ('exited','identity_changed') or time.monotonic()>=deadline:return result
                time.sleep(.05)
    except FileNotFoundError:
        if status_only and not opened:return {'id':identifier,'plan_digest':digest,'state':'not_started','resume_ready':False,'resume_attempted':False,'threads':0}
        raise


def vendor_owner(manifest,path):
    bounded=_bridge().bounded
    if manifest.get('package_manager','dpkg')=='rpm':
        query=['rpm','--noplugins','-q','--whatprovides','--qf','%{NAME} %{EPOCHNUM}:%{VERSION}-%{RELEASE} %{ARCH}\n','--',path]
        expected=manifest['package']+' '+manifest['version']+' '+manifest['architecture']
        out,err,code=bounded(query,timeout=10,limit=4000,allowed_codes=(0,1),return_status=True)
        if code or err or out.splitlines()!=[expected]:raise ValueError('Package ownership is ambiguous or mismatched')
    else:
        out,err,code=bounded(['dpkg-query','-S','--',path],timeout=10,limit=4000,allowed_codes=(0,1),return_status=True)
        lines=out.splitlines();owner,separator,owned=(lines[0].rpartition(': ') if len(lines)==1 else ('','',''))
        if code or err or not separator or owned!=path or owner not in (manifest['package'],manifest['package']+':'+manifest['architecture']):raise ValueError('Package ownership is ambiguous or mismatched')


def repair_manifest(identifier,plan,manifest):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier) or not isinstance(plan,dict) or not isinstance(manifest,dict):raise ValueError('Invalid repair preparation request')
    entries=manifest.get('entries')
    if not isinstance(entries,list) or len(entries)!=1 or not isinstance(entries[0],dict) or set(entries[0])!={'path','sha256','size'}:raise ValueError('One authenticated regular-file entry is required')
    entry=entries[0];path=entry['path']
    if not isinstance(path,str) or not re.fullmatch('/[A-Za-z0-9_./+-]+',path) or str(Path(path))!=path or '..' in Path(path).parts or not path.startswith(RESPONSE_SCOPES) or path.startswith('/opt/drpatch/') or path=='/opt/drpatch' or path!=plan.get('file',{}).get('path') or len(path)>4095 or not isinstance(entry['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',entry['sha256']) or type(entry['size']) is not int or not 0<=entry['size']<=32*1024*1024:raise ValueError('Unsupported repair path or authenticated file metadata')
    return entry


def repair_readiness(identifier,plan,manifest):
    """Read-only preparation. No payload, creation, chmod, move or publication."""
    entry=repair_manifest(identifier,plan,manifest);path=entry['path']
    import fcntl
    facts={'retained_verified':False,'quarantine_complete':False,'parents_match':None,'destination_empty':None,
           'metadata_supported':False,'package_matches':False,'owner_matches':False,'rechecked':False}
    result={'version':1,'quarantine_id':identifier,'response_plan_digest':hashlib.sha256(json.dumps(plan,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'manifest_digest':hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()).hexdigest(),
            'state':'blocked','facts':facts,'gaps':[],'replacement_mode':None}
    def gap(code):
        if code not in result['gaps']:result['gaps'].append(code)
    try:
        with evidence_directory(RESPONSE_ROOT/identifier) as directory:
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            observed={};receipt=response_status_open(directory,identifier,plan,observed)
            facts.update(retained_verified=observed.get('held_verified',False),quarantine_complete=receipt['state']=='quarantined' and not receipt['restore_attempted'],
                         parents_match=observed.get('parents_match'),destination_empty=not observed['source_present'] if observed.get('source_present') is not None else None)
            if not facts['retained_verified']:gap('retained_unverified')
            if not facts['quarantine_complete']:gap('quarantine_incomplete')
            if facts['parents_match'] is not True:gap('parent_changed')
            if facts['destination_empty'] is not True:gap('destination_occupied')
            identity=plan['file']['identity'];mode=stat.S_IMODE(identity['mode'])
            facts['metadata_supported']=identity['uid']==0 and identity['gid']==0 and mode in (0o600,0o640,0o644,0o700,0o750,0o755) and not plan['xattrs']
            if facts['metadata_supported']:result['replacement_mode']=mode
            else:gap('unsupported_metadata')
            try:vendor_identity(manifest);facts['package_matches']=True
            except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):gap('package_identity')
            if facts['package_matches']:
                try:vendor_owner(manifest,path);facts['owner_matches']=True
                except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):gap('package_owner')
            # Recheck both DB observations and the protected namespace after I/O.
            if facts['package_matches'] and facts['owner_matches']:
                try:vendor_identity(manifest);vendor_owner(manifest,path)
                except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):gap('package_changed')
            final={};last=response_status_open(directory,identifier,plan,final)
            facts['rechecked']=last==receipt and final==observed
            facts.update(retained_verified=final.get('held_verified',False),quarantine_complete=last['state']=='quarantined' and not last['restore_attempted'],
                         parents_match=final.get('parents_match'),destination_empty=not final['source_present'] if final.get('source_present') is not None else None)
            if not facts['rechecked']:gap('changed_during_read')
            if all(value is True for value in facts.values()) and not result['gaps']:result['state']='ready'
    except (OSError,ValueError,KeyError,TypeError,IndexError):gap('verification_unavailable')
    return result


REPAIR_STAGE_ROOT=Path('/var/lib/mrpatchy-repair-staging')
REPAIR_CHUNK_SIZE=1024*1024


def repair_digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()


def repair_stage_plan(identifier,plan):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier) or not isinstance(plan,dict) or set(plan)!={'quarantine_id','quarantine_plan','manifest','authentication_digest','replacement_mode'} or len(json.dumps(plan).encode())>96000:raise ValueError('Invalid staging plan')
    entry=repair_manifest(plan['quarantine_id'],plan['quarantine_plan'],plan['manifest'])
    original=plan['quarantine_plan'];identity=original['file']['identity']
    if not isinstance(plan['authentication_digest'],str) or not re.fullmatch('[a-f0-9]{64}',plan['authentication_digest']) or type(plan['replacement_mode']) is not int or plan['replacement_mode'] not in (0o600,0o640,0o644,0o700,0o750,0o755) or plan['replacement_mode']!=stat.S_IMODE(identity['mode']) or identity['uid']!=0 or identity['gid']!=0 or original['xattrs']:raise ValueError('Unsupported approved staging policy')
    return entry


def repair_stage_receipt(identifier,plan):
    return {'version':1,'id':identifier,'plan_digest':repair_digest(plan),'state':'incomplete','received':0,'payload':None,
            'facts':{'intent_verified':False,'payload_verified':False,'completion_recorded':False},'readiness':None}


def repair_stage_intent(directory,identifier,plan):
    intent=response_json(directory,'intent.json')
    if set(intent)!={'id','plan','approval'} or intent['id']!=identifier or intent['plan']!=plan:raise ValueError('Staging ID binds different approved evidence')
    return intent


def repair_stage_expiry(approval,identifier,plan):
    if not isinstance(approval,dict) or set(approval)!={'id','action','expires','actor','reason','plan_digest'} or approval['id']!=identifier or approval['action']!='stage' or approval['plan_digest']!=repair_digest(plan) or type(approval['expires']) not in (int,float) or not time.time()<approval['expires']<=time.time()+600 or not isinstance(approval['actor'],str) or not 1<=len(approval['actor'])<=120 or not isinstance(approval['reason'],str) or not 10<=len(approval['reason'])<=4000 or len(approval['reason'].strip())<10:raise ValueError('Staging approval expired or invalid')


def repair_payload_identity(info):return {k:v for k,v in evidence_identity(info).items() if k!='ctime_ns'}


@contextmanager
def repair_payload(directory,name,plan):
    original=response_json(directory,'file.json')
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        info=os.fstat(fd);identity=repair_payload_identity(info)
        if any(identity[k]!=original[k] for k in ('dev','ino','uid','gid','mode','nlink')) or identity['mode']!=0o100600 or identity['uid']!=0 or identity['gid']!=0 or identity['nlink']!=1 or identity['size']>plan['manifest']['entries'][0]['size'] or identity['dev']!=plan['quarantine_plan']['vault_device'] or response_xattrs(fd):raise ValueError('Staging file identity or metadata changed')
        yield fd,identity
        if repair_payload_identity(os.fstat(fd))!=identity or repair_payload_identity(os.stat(name,dir_fd=directory,follow_symlinks=False))!=identity:raise ValueError('Staging file changed during verification')
    finally:os.close(fd)


def repair_stage_status_open(directory,identifier,plan):
    result=repair_stage_receipt(identifier,plan)
    try:repair_stage_intent(directory,identifier,plan)
    except FileNotFoundError:return result
    result['facts']['intent_verified']=True;entry=plan['manifest']['entries'][0]
    if response_present(directory,'payload'):
        finish=response_json(directory,'finish-intent.json')
        if set(finish)!={'id','plan_digest','identity'} or finish['id']!=identifier or finish['plan_digest']!=repair_digest(plan):raise ValueError('Unbound staging finish intent')
        with repair_payload(directory,'payload',plan) as (fd,identity):
            sha256,_=bounded_fd_sha256(fd,entry['size'],TimeoutError,'Staging hash budget exceeded')
            if identity!=finish['identity'] or identity['size']!=entry['size'] or sha256!=entry['sha256']:raise ValueError('Staged bytes do not match approved artifact')
            result['payload']={'sha256':sha256,'size':identity['size'],'identity':identity}
        result.update(state='staged',received=entry['size']);result['facts']['payload_verified']=True
        if response_present(directory,'staged.json'):
            if response_json(directory,'staged.json')!={'id':identifier,'plan_digest':repair_digest(plan),'payload':result['payload']}:raise ValueError('Staging completion record changed')
            result['facts']['completion_recorded']=True
    elif response_present(directory,'payload.partial'):
        with repair_payload(directory,'payload.partial',plan) as (fd,identity):
            result['received']=identity['size'];result['state']='receiving';deadline=time.monotonic()+30
            # An unfinished chunk intent is never permission to append/retry it.
            for offset in range(0,entry['size'],REPAIR_CHUNK_SIZE):
                name='chunk-'+str(offset//REPAIR_CHUNK_SIZE)+'.json'
                if not response_present(directory,name):
                    if offset<identity['size']:result['state']='incomplete'
                    continue
                chunk=response_json(directory,name);length=min(REPAIR_CHUNK_SIZE,entry['size']-offset)
                if set(chunk)!={'offset','size','sha256'} or chunk['offset']!=offset or chunk['size']!=length or offset+length>identity['size'] or hashlib.sha256(os.pread(fd,length,offset)).hexdigest()!=chunk['sha256']:result['state']='incomplete'
                if time.monotonic()>deadline:raise TimeoutError('Staging chunk verification budget exceeded')
            if response_present(directory,'finish-intent.json'):result['state']='incomplete'
    return result


def repair_stage_status(identifier,plan):
    repair_stage_plan(identifier,plan)
    import fcntl
    try:
        with evidence_directory(REPAIR_STAGE_ROOT/identifier) as directory:
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            return repair_stage_status_open(directory,identifier,plan)
    except FileNotFoundError:
        # A missing child/record inside an existing operation is incomplete.
        try:
            with evidence_directory(REPAIR_STAGE_ROOT/identifier):return repair_stage_receipt(identifier,plan)
        except FileNotFoundError:
            result=repair_stage_receipt(identifier,plan);result['state']='not_found';return result


def repair_stage_begin(identifier,plan,approval):
    repair_stage_plan(identifier,plan)
    import fcntl
    try:
        with evidence_directory(REPAIR_STAGE_ROOT/identifier):return repair_stage_status(identifier,plan)
    except FileNotFoundError:pass
    repair_stage_expiry(approval,identifier,plan)
    readiness=repair_readiness(plan['quarantine_id'],plan['quarantine_plan'],plan['manifest'])
    if readiness['state']!='ready':
        result=repair_stage_receipt(identifier,plan);result.update(state='blocked',readiness=readiness);return result
    repair_stage_expiry(approval,identifier,plan)
    with evidence_directory(REPAIR_STAGE_ROOT,create=True) as root:
        fcntl.flock(root,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if response_present(root,identifier):return repair_stage_status(identifier,plan)
        # At most eight durable IDs: <=256 MiB payloads, plus bounded journals.
        with os.scandir(root) as children:
            for index,child in enumerate(children):
                if index>=7:
                    result=repair_stage_receipt(identifier,plan);result.update(state='capacity_reached',readiness=readiness);return result
                if not re.fullmatch('[a-f0-9-]{36}',child.name) or not child.is_dir(follow_symlinks=False):raise ValueError('Unexpected staging root entry')
        if os.fstat(root).st_dev!=plan['quarantine_plan']['vault_device']:raise ValueError('Staging requires the approved filesystem')
        os.mkdir(identifier,0o700,dir_fd=root);os.fsync(root)
        with evidence_directory(REPAIR_STAGE_ROOT/identifier) as directory:
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            response_json(directory,'intent.json',{'id':identifier,'plan':plan,'approval':approval})
            repair_stage_expiry(approval,identifier,plan)
            fd=os.open('payload.partial',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
            try:os.fsync(fd);identity=repair_payload_identity(os.fstat(fd))
            finally:os.close(fd)
            os.fsync(directory);response_json(directory,'file.json',identity)
            result=repair_stage_status_open(directory,identifier,plan);result['readiness']=readiness;return result


def repair_stage_chunk(identifier,plan,offset,encoded):
    entry=repair_stage_plan(identifier,plan)
    if type(offset) is not int or offset<0 or offset>=entry['size'] or offset%REPAIR_CHUNK_SIZE or not isinstance(encoded,str) or len(encoded)>4*((REPAIR_CHUNK_SIZE+2)//3):raise ValueError('Invalid staging chunk')
    data=base64.b64decode(encoded,validate=True);length=min(REPAIR_CHUNK_SIZE,entry['size']-offset)
    if len(data)!=length or base64.b64encode(data).decode('ascii')!=encoded:raise ValueError('Staging chunk size or encoding invalid')
    import fcntl
    with evidence_directory(REPAIR_STAGE_ROOT/identifier) as directory:
        fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
        intent=repair_stage_intent(directory,identifier,plan)
        if response_present(directory,'payload') or response_present(directory,'finish-intent.json'):return repair_stage_status_open(directory,identifier,plan)
        name='chunk-'+str(offset//REPAIR_CHUNK_SIZE)+'.json';chunk={'offset':offset,'size':length,'sha256':hashlib.sha256(data).hexdigest()}
        if response_present(directory,name):
            if response_json(directory,name)!=chunk:raise ValueError('Chunk ID binds different bytes')
            return repair_stage_status_open(directory,identifier,plan)
        repair_stage_expiry(intent['approval'],identifier,plan)
        with repair_payload(directory,'payload.partial',plan) as (_,identity):
            if identity['size']!=offset:raise ValueError('Staging offset changed; no append retry')
        response_json(directory,name,chunk);repair_stage_expiry(intent['approval'],identifier,plan)
        fd=os.open('payload.partial',os.O_WRONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
        try:
            if repair_payload_identity(os.fstat(fd))!=identity:raise ValueError('Staging file changed before append')
            with os.fdopen(os.dup(fd),'wb') as stream:
                stream.seek(offset);stream.write(data);stream.flush();os.fsync(stream.fileno())
        finally:os.close(fd)
        return repair_stage_status_open(directory,identifier,plan)


def repair_stage_finish(identifier,plan):
    entry=repair_stage_plan(identifier,plan)
    import fcntl
    with evidence_directory(REPAIR_STAGE_ROOT/identifier) as directory:
        fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
        intent=repair_stage_intent(directory,identifier,plan)
        if response_present(directory,'finish-intent.json'):return repair_stage_status_open(directory,identifier,plan)
        repair_stage_expiry(intent['approval'],identifier,plan)
        current=repair_stage_status_open(directory,identifier,plan)
        if current['state']!='receiving' or current['received']!=entry['size']:return current
        with repair_payload(directory,'payload.partial',plan) as (fd,identity):
            sha256,_=bounded_fd_sha256(fd,entry['size'],TimeoutError,'Staging hash budget exceeded')
            if sha256!=entry['sha256']:raise ValueError('Transferred bytes do not match approved artifact')
        readiness=repair_readiness(plan['quarantine_id'],plan['quarantine_plan'],plan['manifest'])
        if readiness['state']!='ready':
            current.update(state='blocked',readiness=readiness);return current
        repair_stage_expiry(intent['approval'],identifier,plan)
        response_json(directory,'finish-intent.json',{'id':identifier,'plan_digest':repair_digest(plan),'identity':identity})
        repair_stage_expiry(intent['approval'],identifier,plan)
        response_rename(directory,'payload.partial',directory,'payload');os.fsync(directory)
        result=repair_stage_status_open(directory,identifier,plan)
        if result['state']!='staged':raise ValueError('Staging final verification failed')
        response_json(directory,'staged.json',{'id':identifier,'plan_digest':repair_digest(plan),'payload':result['payload']})
        result=repair_stage_status_open(directory,identifier,plan);result['readiness']=readiness;return result


PUBLICATION_FACTS=('intent_verified','held_verified','parents_match','published_verified','private_present','package_matches','owner_matches','rechecked','completion_recorded')


def repair_publication_plan(identifier,plan):
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier) or not isinstance(plan,dict) or set(plan)!={'stage_id','stage_plan','payload'} or len(json.dumps(plan).encode())>100000:raise ValueError('Invalid publication plan')
    entry=repair_stage_plan(plan['stage_id'],plan['stage_plan']);payload=plan['payload']
    if not isinstance(payload,dict) or set(payload)!={'sha256','size','identity'} or payload['sha256']!=entry['sha256'] or type(payload['size']) is not int or payload['size']!=entry['size']:raise ValueError('Publication does not bind staged bytes')
    info=payload['identity']
    if not isinstance(info,dict) or set(info)!={'dev','ino','size','uid','gid','mode','mtime_ns','nlink'} or any(type(v) is not int or v<0 for v in info.values()) or info['mode']!=0o100600 or info['uid']!=0 or info['gid']!=0 or info['nlink']!=1 or info['dev']!=plan['stage_plan']['quarantine_plan']['vault_device'] or info['size']!=entry['size']:raise ValueError('Unsupported staged publication identity')
    return entry


def repair_publication_receipt(identifier,plan):
    return {'version':1,'id':identifier,'stage_id':plan['stage_id'],'quarantine_id':plan['stage_plan']['quarantine_id'],
            'response_plan_digest':repair_digest(plan['stage_plan']['quarantine_plan']),'plan_digest':repair_digest(plan),
            'state':'uncertain','payload':None,'facts':{key:False for key in PUBLICATION_FACTS},'gaps':[],'readiness':None}


def repair_published_file(parent,name,plan):
    expected={**plan['payload']['identity'],'mode':stat.S_IFREG|plan['stage_plan']['replacement_mode']}
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=parent)
    try:
        info=os.fstat(fd);before=repair_payload_identity(info)
        if before!=expected or response_xattrs(fd):raise ValueError('Published identity or metadata changed')
        sha256,_=bounded_fd_sha256(fd,expected['size'],TimeoutError,'Published hash budget exceeded')
        # ctime is deliberately excluded from the pre-move approved identity,
        # but must remain stable during each individual verification read.
        attrs=response_xattrs(fd)
        if sha256!=plan['payload']['sha256'] or attrs or evidence_identity(os.fstat(fd))!=evidence_identity(info) or evidence_identity(os.stat(name,dir_fd=parent,follow_symlinks=False))!=evidence_identity(info):raise ValueError('Published bytes or namespace changed')
        return {'sha256':sha256,'size':before['size'],'identity':before}
    finally:os.close(fd)


def repair_publication_status_open(directory,identifier,plan):
    result=repair_publication_receipt(identifier,plan);facts=result['facts'];stage=plan['stage_plan'];original=stage['quarantine_plan']
    def gap(code):
        if code not in result['gaps']:result['gaps'].append(code)
    repair_stage_intent(directory,plan['stage_id'],stage)
    if not response_present(directory,'publish-intent.json'):
        staged=repair_stage_status_open(directory,plan['stage_id'],stage)
        if staged['state']=='staged' and staged['payload']==plan['payload']:
            result['state']='not_started';facts['private_present']=True
        return result
    intent=response_json(directory,'publish-intent.json')
    if intent.get('id')!=identifier or intent.get('plan')!=plan:raise ValueError('Publication journal binds another operation')
    facts['intent_verified']=True;facts['private_present']=response_present(directory,'payload') or response_present(directory,'payload.partial')
    if facts['private_present']:gap('private_payload_present')
    import fcntl
    try:
        with evidence_directory(RESPONSE_ROOT/stage['quarantine_id']) as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            before={};receipt=response_status_open(held,stage['quarantine_id'],original,before)
            facts['held_verified']=before.get('held_verified') is True and not receipt['restore_attempted']
            facts['parents_match']=before.get('parents_match') is True
            if not facts['held_verified']:gap('retained_original')
            if not facts['parents_match']:gap('parent_changed')
            path=Path(original['file']['path'])
            with response_parent(path.parent) as (parent,chain):
                if chain!=original['ancestors']:gap('parent_changed');facts['parents_match']=False
                else:
                    try:result['payload']=repair_published_file(parent,path.name,plan);facts['published_verified']=True
                    except FileNotFoundError:gap('destination_missing')
                    except (OSError,ValueError,TimeoutError):gap('destination_changed')
            try:vendor_identity(stage['manifest']);facts['package_matches']=True
            except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):gap('package_identity')
            try:vendor_owner(stage['manifest'],str(path));facts['owner_matches']=True
            except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):gap('package_owner')
            # Reopen current parents/live inode and rehash the original after DB I/O.
            after={};last=response_status_open(held,stage['quarantine_id'],original,after)
            with response_parent(path.parent) as (parent,chain):
                if facts['published_verified'] and chain==original['ancestors'] and repair_published_file(parent,path.name,plan)==result['payload'] and after==before and last==receipt:
                    vendor_identity(stage['manifest']);vendor_owner(stage['manifest'],str(path));facts['rechecked']=True
            if not facts['rechecked']:gap('changed_during_read')
    except (OSError,ValueError,KeyError,TypeError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):gap('verification_unavailable')
    if response_present(directory,'published.json'):
        completed=response_json(directory,'published.json')
        if completed.get('id')!=identifier or completed.get('plan_digest')!=repair_digest(plan) or completed.get('payload')!={**plan['payload'],'identity':{**plan['payload']['identity'],'mode':stat.S_IFREG|stage['replacement_mode']}}:raise ValueError('Publication completion journal changed')
        facts['completion_recorded']=True
    required=('intent_verified','held_verified','parents_match','published_verified','package_matches','owner_matches','rechecked')
    if all(facts[key] for key in required) and not facts['private_present'] and not result['gaps']:result['state']='published'
    return result


def repair_publication(identifier,plan,approval=None,status_only=False):
    repair_publication_plan(identifier,plan)
    import fcntl
    with evidence_directory(REPAIR_STAGE_ROOT/plan['stage_id']) as directory:
        fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if status_only or response_present(directory,'publish-intent.json'):return repair_publication_status_open(directory,identifier,plan)
        def expires():
            if not isinstance(approval,dict) or set(approval)!={'id','action','expires','actor','reason','plan_digest'} or approval['id']!=identifier or approval['action']!='publish' or approval['plan_digest']!=repair_digest(plan) or type(approval['expires']) not in (int,float) or not time.time()<approval['expires']<=time.time()+600 or not isinstance(approval['actor'],str) or not 1<=len(approval['actor'])<=120 or not isinstance(approval['reason'],str) or not 10<=len(approval['reason'])<=4000 or len(approval['reason'].strip())<10:raise ValueError('Publication approval expired or invalid')
        expires();stage=plan['stage_plan'];original=stage['quarantine_plan']
        staged=repair_stage_status_open(directory,plan['stage_id'],stage)
        if staged['state']!='staged' or staged['payload']!=plan['payload']:raise ValueError('Fresh publication requires the approved staged inode and bytes')
        readiness=repair_readiness(stage['quarantine_id'],original,stage['manifest'])
        if readiness['state']!='ready':
            result=repair_publication_receipt(identifier,plan);result.update(state='blocked',readiness=readiness);return result
        with evidence_directory(RESPONSE_ROOT/stage['quarantine_id']) as held:
            fcntl.flock(held,fcntl.LOCK_EX|fcntl.LOCK_NB)
            current=response_status_open(held,stage['quarantine_id'],original)
            if current['state']!='quarantined' or current['restore_attempted']:raise ValueError('Original quarantine changed before publication')
            if repair_stage_status_open(directory,plan['stage_id'],stage)['payload']!=plan['payload']:raise ValueError('Staged bytes changed before publication')
            path=Path(original['file']['path'])
            with response_parent(path.parent) as (parent,chain):
                if chain!=original['ancestors'] or response_present(parent,path.name):raise ValueError('Publication requires unchanged parents and an empty destination')
                fd=os.open('payload',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
                try:
                    if repair_payload_identity(os.fstat(fd))!=plan['payload']['identity'] or response_xattrs(fd):raise ValueError('Staged inode changed before publication')
                    expires();response_json(directory,'publish-intent.json',{'id':identifier,'plan':plan,'approval':approval})
                    expires();os.fchmod(fd,stage['replacement_mode']);os.fsync(fd)
                    expected={**plan['payload']['identity'],'mode':stat.S_IFREG|stage['replacement_mode']}
                    if repair_payload_identity(os.fstat(fd))!=expected or repair_payload_identity(os.stat('payload',dir_fd=directory,follow_symlinks=False))!=expected or response_xattrs(fd):raise ValueError('Publication inode changed after permissions')
                    expires();response_rename(directory,'payload',parent,path.name);os.fsync(parent);os.fsync(directory)
                finally:os.close(fd)
        result=repair_publication_status_open(directory,identifier,plan)
        if result['state']!='published':return result
        response_json(directory,'published.json',{'id':identifier,'plan_digest':repair_digest(plan),'payload':result['payload']})
        return repair_publication_status_open(directory,identifier,plan)


def response_action(identifier,plan,approval,restore=False):
    import fcntl
    if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9-]{36}',identifier):raise ValueError('Invalid response ID')
    if not isinstance(approval,dict) or approval.get('action')!=('restore' if restore else 'quarantine') or not isinstance(approval.get('id'),str) or not re.fullmatch('[a-f0-9-]{36}',approval['id']):raise ValueError('Invalid typed response approval')
    expires=approval.get('expires')
    if type(expires) not in (int,float) or not time.time()<expires<=time.time()+300:raise ValueError('Response approval expired or invalid')
    if not isinstance(plan,dict) or set(plan)!={'file','ancestors','xattrs','vault_device'}:raise ValueError('Invalid response plan')
    if not restore:
        try:
            with evidence_directory(RESPONSE_ROOT/identifier):return response_status(identifier,plan)
        except FileNotFoundError:pass
        if response_prepare(plan['file'])!=plan:raise ValueError('Response source or scope changed after preparation')
    with evidence_directory(RESPONSE_ROOT,create=not restore) as root:
        if os.fstat(root).st_dev!=plan['vault_device']:raise ValueError('Quarantine vault filesystem changed')
        if not restore:
            try:os.mkdir(identifier,0o700,dir_fd=root);os.fsync(root)
            except FileExistsError:
                return response_status(identifier,plan) # Replays observe; never mutate again.
        with evidence_directory(RESPONSE_ROOT/identifier) as directory:
            fcntl.flock(directory,fcntl.LOCK_EX|fcntl.LOCK_NB)
            path=Path(plan['file']['path']);mode=stat.S_IMODE(plan['file']['identity']['mode'])
            if restore:
                current=response_status_open(directory,identifier,plan)
                if not current['restore_ready']:return current
                response_json(directory,'restore-intent.json',{'id':identifier,'plan':plan,'approval':approval,'created':time.time()})
            else:response_json(directory,'intent.json',{'id':identifier,'plan':plan,'approval':approval,'created':time.time()})
            with response_parent(path.parent) as (parent,chain):
                if chain!=plan['ancestors']:raise ValueError('Response parent changed before move')
                if time.time()>=expires:raise ValueError('Response approval expired before move')
                if restore:
                    if response_present(parent,path.name):raise ValueError('Restoration never overwrites an existing path')
                    source=response_file(directory,'held',plan,(0o600,mode))
                    try:
                        if time.time()>=expires:raise ValueError('Restoration approval expired after verification')
                        os.fchmod(source,mode);os.fsync(source)
                        response_rename(directory,'held',parent,path.name)
                    finally:os.close(source)
                else:
                    if response_prepare(plan['file'])!=plan:raise ValueError('Response source changed immediately before move')
                    if time.time()>=expires:raise ValueError('Quarantine approval expired after verification')
                    response_rename(parent,path.name,directory,'held')
                    source=response_file(directory,'held',plan,(mode,))
                    try:os.fchmod(source,0o600);os.fsync(source)
                    finally:os.close(source)
                os.fsync(parent);os.fsync(directory)
            observed=response_status_open(directory,identifier,plan)
            if observed['state']!=('restored' if restore else 'quarantined'):raise ValueError('Response verification is uncertain; review target console')
            response_json(directory,'restored.json' if restore else 'quarantined.json',{'id':identifier,'plan':plan,'approval':approval,'observed':observed,'finished':time.time()})
            return observed


if __name__ == '__main__': main()
