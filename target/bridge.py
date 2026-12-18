#!/usr/bin/python3
"""Fixed sudo/SSH entry point. JSON protocol, no arbitrary shell command."""
import base64
import fcntl
import hashlib
import io
import json
import os
from contextlib import ExitStack,contextmanager
from pathlib import Path
import re
import subprocess
import sys
import stat
import time
import tempfile
import zipfile

ROOT = Path('/opt/drpatch')
LIB='/usr/local/lib/mrpatchy'
# The one managed-file list (#190). The collector, patch evidence, agent status and the
# controller (worker, ssh, agent maintenance) all read these. The bridge owns them because
# agent_status must still name every file when agent.py itself is damaged or missing.
AGENT_FILES=('/usr/local/lib/mrpatchy/rpm_support.py','/usr/local/lib/mrpatchy/release.py',
             '/usr/local/lib/mrpatchy/agent.py','/usr/local/lib/mrpatchy/bridge.py',
             '/etc/systemd/system/mrpatchy-agent.service','/etc/sudoers.d/mrpatchy',
             '/opt/drpatch/.ssh/authorized_keys')
AGENT_DROPIN='/etc/systemd/system/mrpatchy-agent.service.d/observability.conf'


def managed(name):
    """Import a deployed helper module (agent, release or rpm_support). The bridge runs
    as python3 -I, which leaves the managed library directory off sys.path; add it once."""
    import importlib
    if LIB not in sys.path:sys.path.insert(0,LIB)
    try:return importlib.import_module(name)
    except ImportError:return importlib.import_module('target.'+name)


UNIT = '''[Unit]
Description=Mr Patchy telemetry collector
After=network.target
[Service]
ExecStart=/usr/bin/python3 -I /usr/local/lib/mrpatchy/agent.py
Restart=always
RestartSec=5
User=root
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/opt/drpatch
ProtectHome=read-only
PrivateTmp=yes
RestrictAddressFamilies=AF_UNIX
[Install]
WantedBy=multi-user.target
'''
APT_KEYRINGS=Path('/etc/apt/keyrings')
RPM_GPG_DIR=Path('/etc/pki/rpm-gpg')
def public_dir(path):
    # The bridge runs under umask 077; key directories must stay traversable by _apt.
    path=Path(path)
    if path.is_symlink(): raise ValueError('Refusing symlink destination')
    path.mkdir(exist_ok=True,mode=0o755)
    info=path.lstat()
    if info.st_uid!=os.geteuid(): raise ValueError('Key directory is not owned by the bridge user')
    if info.st_mode&0o7777!=0o755: path.chmod(0o755)
BOUNDED_HASH_SECONDS=30


def bounded_fd_sha256(fd,limit,error,message,chunks=None,deadline=None,sink=None,budget=None):
    """Hash fd to EOF, failing closed past `limit` bytes or the time budget.

    The target's one bounded verification read (#190): the bridge's managed-file
    status, the agent's artifact hash, malware scan, vault, evidence, response,
    repair, inventory and vendor-default checks all use it. Returns (hexdigest,
    total bytes). `deadline` is an absolute time.monotonic() value (default:
    BOUNDED_HASH_SECONDS from now). Past `limit` it raises error(message); past
    the deadline it raises the same, or budget=(error, message) when the caller
    reports an exhausted budget differently from a grown file. When `chunks` is
    a list, the bytes read are appended to it; `sink` is called with each chunk
    after both checks, so a caller never receives bytes past the limit.
    """
    digest=hashlib.sha256();total=0
    if deadline is None:deadline=time.monotonic()+BOUNDED_HASH_SECONDS
    late,late_message=budget if budget is not None else (error,message)
    while True:
        chunk=os.read(fd,65536)
        if not chunk:break
        total+=len(chunk)
        if total>limit:raise error(message)
        if time.monotonic()>deadline:raise late(late_message)
        if chunks is not None:chunks.append(chunk)
        if sink is not None:sink(chunk)
        digest.update(chunk)
    return digest.hexdigest(),total


def atomic(path, data, mode=0o600):
    path = Path(path)
    if path.is_symlink(): raise ValueError('Refusing symlink destination')
    fd, name = tempfile.mkstemp(prefix='.'+path.name+'.', dir=path.parent)
    tmp = Path(name)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            # os.open's mode is filtered by the bridge's 077 umask.
            # Public signing keys and source files must remain readable by APT.
            os.fchmod(f.fileno(), mode)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        directory_fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(directory_fd)
        finally:os.close(directory_fd)
    finally:
        tmp.unlink(missing_ok=True)

import selectors
import signal

def bounded(args,timeout=900,env=None,limit=16_000_000,allowed_codes=(0,),return_status=False,pass_fds=(),memory_limit=None,stdin=None):
    import resource
    def limits():resource.setrlimit(resource.RLIMIT_AS,(memory_limit,memory_limit))
    process=subprocess.Popen(args,stdin=stdin,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=env,start_new_session=True,pass_fds=pass_fds,preexec_fn=limits if memory_limit is not None else None)
    output=bytearray();errors=bytearray();selector=selectors.DefaultSelector()
    selector.register(process.stdout,selectors.EVENT_READ,output)
    selector.register(process.stderr,selectors.EVENT_READ,errors)
    deadline=time.monotonic()+timeout
    try:
        while selector.get_map():
            if time.monotonic()>deadline: raise TimeoutError('Operation timed out; verify target state before retrying')
            for key,_ in selector.select(min(.2,max(0,deadline-time.monotonic()))):
                chunk=os.read(key.fileobj.fileno(),65536)
                if not chunk: selector.unregister(key.fileobj);continue
                key.data.extend(chunk)
                if len(output)+len(errors)>limit: raise RuntimeError('Operation output exceeded 16 MB limit')
        process.wait(timeout=max(.1,deadline-time.monotonic()))
        if process.returncode not in allowed_codes: raise RuntimeError((output+errors)[-16000:].decode(errors='replace'))
        result=(output.decode(errors='replace'),errors.decode(errors='replace'))
        return (*result,process.returncode) if return_status else result
    except BaseException:
        # A parent may exit while its descendants keep the pipes/work alive.
        # Kill the original process group on failure even if poll() has reaped it.
        try:os.killpg(process.pid,signal.SIGKILL)
        except ProcessLookupError:pass
        raise
    finally:
        if process.poll() is None:
            os.killpg(process.pid,signal.SIGKILL);process.wait()
        selector.close();process.stdout.close();process.stderr.close()

SSH_POSTURE_KEYS=('permitrootlogin','passwordauthentication','permitemptypasswords','pubkeyauthentication','x11forwarding','maxauthtries')


def ssh_posture():
    """Fixed global-config test; discard raw stdout/stderr and every other keyword."""
    result={'version':1,'collected_at':time.time(),'source':'sshd -T','settings':{}}
    binary=next((name for name in ('/usr/sbin/sshd','/usr/local/sbin/sshd') if Path(name).is_file()),None)
    if binary is None:return dict(result,error='sshd_unavailable')
    try:
        output,errors,code=bounded([binary,'-T'],timeout=10,limit=32768,return_status=True,allowed_codes=tuple(range(256)),stdin=subprocess.DEVNULL,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
        if code!=0:return dict(result,error='collection_failed')
        settings={}
        for line in output.splitlines():
            parts=line.split()
            if not parts or parts[0] not in SSH_POSTURE_KEYS:continue
            if len(parts)!=2 or parts[0] in settings or len(parts[1])>64 or not re.fullmatch('[a-z0-9-]+',parts[1]):
                return dict(result,error='malformed_output')
            settings[parts[0]]=parts[1]
        if set(settings)!=set(SSH_POSTURE_KEYS):return dict(result,error='malformed_output')
        return dict(result,settings=settings,match=ssh_match_overrides(binary))
    except (TimeoutError,subprocess.TimeoutExpired):return dict(result,error='collection_timeout')
    except (OSError,ValueError,RuntimeError):return dict(result,error='collection_failed')


# Checked keywords set inside sshd Match blocks (#2480, part of #335). `sshd -T` reports only global
# defaults, so a Match block can override a passing value for some connections. This reads the
# configuration and its Include files the way sshd does and returns only checked keyword names,
# validated values and a block count: never paths, other keywords or file content.
SSHD_CONFIG='/etc/ssh/sshd_config'
SSHD_CONFIG_DIR='/etc/ssh'
SSHD_MATCH_MAX_FILES=64
SSHD_MATCH_MAX_DEPTH=16
SSHD_MATCH_FILE_LIMIT=262144
SSHD_MATCH_MAX_VALUES=16
SSHD_MATCH_MAX_BLOCKS=10000
SSHD_CONFIG_LINE=re.compile(r'\s*([A-Za-z][A-Za-z0-9]*)(?:\s*=\s*|\s+|$)(.*)')


def ssh_match_overrides(binary='/usr/sbin/sshd'):
    """Return {'complete','blocks','overrides':{keyword:[value,...]}} for checked keywords in Match blocks.

    A Match context lasts to the end of its file and is inherited by files it includes, as in sshd.
    Any unreadable, oversized or unparsable input, or a non-default sshd location, leaves complete False."""
    import glob
    import shlex
    state={'complete':binary=='/usr/sbin/sshd','blocks':0,'files':0,'overrides':{}}

    def incomplete():state['complete']=False

    def parse(path,in_match,depth):
        if depth>SSHD_MATCH_MAX_DEPTH or state['files']>=SSHD_MATCH_MAX_FILES:return incomplete()
        state['files']+=1
        try:
            with open(path,'rb') as handle:data=handle.read(SSHD_MATCH_FILE_LIMIT+1)
        except OSError:return incomplete()
        if len(data)>SSHD_MATCH_FILE_LIMIT:return incomplete()
        try:text=data.decode('utf-8')
        except UnicodeDecodeError:return incomplete()
        for line in text.splitlines():
            if not line.strip() or line.lstrip().startswith('#'):continue
            found=SSHD_CONFIG_LINE.fullmatch(line)
            if not found:incomplete();continue
            keyword=found.group(1).lower()
            if keyword not in ('match','include') and not (in_match and keyword in SSH_POSTURE_KEYS):continue
            try:args=shlex.split(found.group(2),comments=True)
            except ValueError:incomplete();continue
            if keyword=='match':
                in_match=True;state['blocks']+=1
                if state['blocks']>SSHD_MATCH_MAX_BLOCKS:return incomplete()
            elif keyword=='include':
                if not args:incomplete()
                for pattern in args:
                    pattern=pattern if pattern.startswith('/') else SSHD_CONFIG_DIR+'/'+pattern
                    for name in sorted(glob.glob(pattern)):parse(name,in_match,depth+1)
            else:
                value=args[0].lower() if args else ''
                values=state['overrides'].setdefault(keyword,[])
                if not re.fullmatch('[a-z0-9-]{1,64}',value):incomplete()
                elif value not in values:
                    if len(values)>=SSHD_MATCH_MAX_VALUES:incomplete()
                    else:values.append(value)
        return None

    try:parse(SSHD_CONFIG,False,0)
    except (OSError,ValueError,RecursionError):incomplete()
    overrides={key:values for key,values in sorted(state['overrides'].items()) if values}
    return {'complete':state['complete'],'blocks':min(state['blocks'],SSHD_MATCH_MAX_BLOCKS),'overrides':overrides}


# Local-account and authorized-keys posture evidence (#2447) for app/posture_accounts.py.
# Only account names, UIDs, a password-field classification, ownership/permission booleans,
# key types and RSA modulus sizes leave the target. Hashes, key blobs, comments, options and
# paths never do. Anything not positively understood makes the evidence incomplete.
ACCOUNT_FILE_LIMIT=4_000_000
ACCOUNT_KEY_FILE_LIMIT=1_000_000
ACCOUNT_MAX=10000
ACCOUNT_MAX_KEY_FILES=10000
ACCOUNT_MAX_KEYS=1000
ACCOUNT_DEADLINE=20
ACCOUNT_MAX_UID=2**32-2
ACCOUNT_KEY_FILES=('.ssh/authorized_keys','.ssh/authorized_keys2')
# Key coverage is derived from global `sshd -T` output only; connection-specific Match overrides stay unverified.
ACCOUNT_KEY_SCOPE='global_sshd_settings'
ACCOUNT_PATHS={'login_defs':'/etc/login.defs','users':'/etc/passwd','shadow':'/etc/shadow'}
ACCOUNT_KEY_PREFIXES=('ssh-','ecdsa-','sk-')
_ACCOUNT_KEY_TYPE=re.compile(r'[a-z0-9][a-z0-9@._-]{0,63}')
_ACCOUNT_CRYPT=re.compile(r'\$[A-Za-z0-9]{1,16}\$[^\s:]+|[./0-9A-Za-z]{13}')


def account_read(path,limit,dir_fd=None):
    """Bounded no-follow read of a regular file; O_NONBLOCK keeps a FIFO from blocking the open."""
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOCTTY|os.O_NONBLOCK|os.O_NOFOLLOW,dir_fd=dir_fd)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):raise ValueError('not a regular file')
        chunks=[];size=0
        while True:
            chunk=os.read(fd,min(65536,limit+1-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
            if size>limit:raise ValueError('oversized')
        return b''.join(chunks),info
    finally:os.close(fd)


def account_uid_min(data):
    """UID_MIN as shadow-utils' getdef reads login.defs: the last definition wins. Only plain decimal is accepted."""
    value=None
    for line in data.decode('utf-8','replace').split('\n'):
        parts=line.split()
        if parts and parts[0]=='UID_MIN':value=parts[1].strip('"') if len(parts)>1 else ''
    return int(value) if value is not None and re.fullmatch('[0-9]{1,6}',value) else None


def account_field_state(field):
    if field=='':return 'empty'
    if field[0] in '!*':return 'locked'
    return 'usable' if _ACCOUNT_CRYPT.fullmatch(field) else 'unreadable'


def account_rsa_bits(key_type,blob):
    """Modulus size from an ssh-rsa key or RSA certificate public blob, or None when it cannot be parsed."""
    try:
        data=base64.b64decode(blob,validate=True)
        def field(offset):
            if offset+4>len(data):raise ValueError
            size=int.from_bytes(data[offset:offset+4],'big')
            if offset+4+size>len(data):raise ValueError
            return data[offset+4:offset+4+size],offset+4+size
        name,offset=field(0)
        if name!=key_type.encode():return None
        if key_type!='ssh-rsa':_,offset=field(offset)  # certificate nonce
        _,offset=field(offset)  # e
        modulus,_=field(offset)
        bits=int.from_bytes(modulus,'big').bit_length()
        return bits if 0<bits<=65536 else None
    except (ValueError,TypeError):return None


def account_key(line):
    """{'type','bits'} for one authorized_keys line, or None for blanks and comments. Options are skipped
    as sshd does (up to the first unquoted blank). An unrecognized line reports an empty type."""
    text=line.strip()
    if not text or text.startswith('#'):return None
    def typed(tokens):
        if tokens and _ACCOUNT_KEY_TYPE.fullmatch(tokens[0]) and tokens[0].startswith(ACCOUNT_KEY_PREFIXES):
            bits=account_rsa_bits(tokens[0],tokens[1]) if tokens[0] in ('ssh-rsa','ssh-rsa-cert-v01@openssh.com') and len(tokens)>1 else None
            return {'type':tokens[0],'bits':bits}
        return None
    key=typed(text.split(None,2))
    if key:return key
    index=0;quoted=False
    while index<len(text) and (quoted or text[index] not in ' \t'):
        if text[index]=='\\' and text[index+1:index+2]=='"':index+=2;continue
        if text[index]=='"':quoted=not quoted
        index+=1
    return typed(text[index:].split(None,2)) or {'type':'','bits':None}


def account_sshd_key_files():
    """The exact supported authorized_keys files the global effective sshd settings name, in order, or None
    when that cannot be established, a file outside the defaults is named or AuthorizedKeysCommand is set.
    Connection-specific Match-block overrides are not evaluated (see ACCOUNT_KEY_SCOPE)."""
    binary=next((name for name in ('/usr/sbin/sshd','/usr/local/sbin/sshd') if Path(name).is_file()),None)
    if binary is None:return None
    try:
        output,_,code=bounded([binary,'-T'],timeout=10,limit=32768,return_status=True,allowed_codes=tuple(range(256)),stdin=subprocess.DEVNULL,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    except (TimeoutError,subprocess.TimeoutExpired,OSError,ValueError,RuntimeError):return None
    if code!=0:return None
    settings={}
    for line in output.splitlines():
        parts=line.split()
        if parts and parts[0] in ('authorizedkeysfile','authorizedkeyscommand'):
            if parts[0] in settings:return None
            settings[parts[0]]=parts[1:]
    files=settings.get('authorizedkeysfile')
    if not files or not set(files)<=set(ACCOUNT_KEY_FILES) or settings.get('authorizedkeyscommand')!=['none']:return None
    return tuple(dict.fromkeys(files))


def account_key_file(account,uid,home,relative):
    """(entry, complete) for one authorized_keys path walked with no-follow directory descriptors.
    A missing file is complete with no entry; a symlink or unreadable component is incomplete."""
    fds=[]
    try:
        try:fds.append(os.open(home,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC))
        except (FileNotFoundError,NotADirectoryError):return None,True
        infos=[os.fstat(fds[-1])]
        parts=relative.split('/')
        for part in parts[:-1]:
            try:fds.append(os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC,dir_fd=fds[-1]))
            except FileNotFoundError:return None,True
            except NotADirectoryError:
                # O_DIRECTORY|O_NOFOLLOW reports a symlinked directory as ENOTDIR, not ELOOP.
                return None,not stat.S_ISLNK(os.lstat(part,dir_fd=fds[-1]).st_mode)
            infos.append(os.fstat(fds[-1]))
        try:data,info=account_read(parts[-1],ACCOUNT_KEY_FILE_LIMIT,dir_fd=fds[-1])
        except (FileNotFoundError,NotADirectoryError):return None,True
        infos.append(info)
        keys=[]
        for line in data.decode('utf-8','replace').split('\n'):
            key=account_key(line)
            if key is None:continue
            if len(keys)==ACCOUNT_MAX_KEYS:return None,False
            keys.append(key)
        return {'account':account,'writable_by_others':any(item.st_mode&0o022 for item in infos),
                'owner_ok':all(item.st_uid in (uid,0) for item in infos),'keys':keys},True
    except (OSError,ValueError):return None,False  # ELOOP (symlink), EACCES, non-regular or oversized
    finally:
        for fd in fds:os.close(fd)


def account_posture():
    """Fixed read-only collection of the posture_accounts evidence shape."""
    deadline=time.monotonic()+ACCOUNT_DEADLINE
    result={'version':1,'collected_at':time.time(),'source':'passwd, shadow, login.defs, authorized_keys','uid_min':None,
            'accounts_complete':False,'keys_complete':False,'key_settings_scope':ACCOUNT_KEY_SCOPE,'key_files_checked':[],'accounts':[],'key_files':[]}
    try:result['uid_min']=account_uid_min(account_read(ACCOUNT_PATHS['login_defs'],ACCOUNT_FILE_LIMIT)[0])
    except (OSError,ValueError):pass
    try:users=account_read(ACCOUNT_PATHS['users'],ACCOUNT_FILE_LIMIT)[0].decode('utf-8','replace')
    except (OSError,ValueError):return dict(result,error='passwd_unreadable')
    complete=True;enumerated=True;shadow=None
    try:
        shadow={}
        for line in account_read(ACCOUNT_PATHS['shadow'],ACCOUNT_FILE_LIMIT)[0].decode('utf-8','replace').split('\n'):
            if not line:continue
            fields=line.split(':')
            if line[0] in '+-' or len(fields)!=9 or not fields[0]:complete=False;continue
            shadow.setdefault(fields[0],fields[1])
    except (OSError,ValueError):complete=False;shadow=None
    homes=[]
    for line in users.split('\n'):
        if not line:continue
        fields=line.split(':')
        if line[0] in '+-' or len(fields)!=7 or not fields[0] or not re.fullmatch('[0-9]{1,10}',fields[2]) or int(fields[2])>ACCOUNT_MAX_UID:
            complete=enumerated=False;continue
        if len(result['accounts'])==ACCOUNT_MAX:complete=enumerated=False;break
        name,field,uid=fields[0],fields[1],int(fields[2])
        if field=='x':state='unreadable' if shadow is None or name not in shadow else account_field_state(shadow[name])
        else:state=account_field_state(field)
        result['accounts'].append({'name':name,'uid':uid,'password':state})
        homes.append((name,uid,fields[5]))
    result['accounts_complete']=complete
    key_files=account_sshd_key_files()
    # A skipped or truncated passwd entry was never inspected, so key coverage cannot be complete.
    # Shadow gaps affect only password evidence: names and homes still come from a fully parsed passwd.
    keys_complete=key_files is not None and enumerated
    result['key_files_checked']=list(key_files or ())
    if key_files is not None:
        for name,uid,home in homes:
            if time.monotonic()>deadline:keys_complete=False;break
            if not home.startswith('/'):continue  # sshd cannot resolve a relative home either
            home=os.path.realpath(home)
            for relative in key_files:
                entry,ok=account_key_file(name,uid,home,relative)
                keys_complete=keys_complete and ok
                if entry is None:continue
                if len(result['key_files'])==ACCOUNT_MAX_KEY_FILES:keys_complete=False;break
                result['key_files'].append(entry)
    result['keys_complete']=keys_complete
    return result


# Read-only SELinux/AppArmor status for the posture_mac rule family (#2429, part of #335).
# Fixed kernel/config paths only; no command runs and nothing is written. Only modes and
# profile counts leave the target: never profile names, paths or file content.
MAC_PATHS={
    'container':'/run/systemd/container',
    'docker':'/.dockerenv','podman':'/run/.containerenv',
    'selinux_enforce':'/sys/fs/selinux/enforce',
    'selinux_config':'/etc/selinux/config',
    'apparmor_module':'/sys/module/apparmor',
    'apparmor_enabled':'/sys/module/apparmor/parameters/enabled',
    'lsm':'/sys/kernel/security/lsm',
    'apparmor_profiles':'/sys/kernel/security/apparmor/profiles',
}
MAC_SMALL_LIMIT=4096
MAC_CONFIG_LIMIT=65536
MAC_PROFILES_LIMIT=16*1024*1024
MAC_MAX_PROFILES=100000
# AppArmor profile modes as the kernel prints them. kill enforces (and kills on denial);
# unconfined profiles confine nothing. Any other mode is not interpreted.
MAC_ENFORCE_MODES=('enforce','kill')
MAC_COMPLAIN_MODES=('complain',)
MAC_NEUTRAL_MODES=('unconfined',)
MAC_PROFILE_LINE=re.compile(rb'(?:[^\n]*) \(([a-z_]{1,32})\)')


def mac_read(path,limit,nofollow=False):
    """Read at most ``limit`` bytes; raise ValueError when the file is larger. securityfs
    and sysfs report size 0, so read until EOF instead of trusting stat."""
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOCTTY|(os.O_NOFOLLOW if nofollow else 0))
    try:
        if nofollow and not stat.S_ISREG(os.fstat(fd).st_mode):raise ValueError('not a regular file')
        chunks=[];size=0
        while True:
            chunk=os.read(fd,min(65536,limit+1-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
            if size>limit:raise ValueError('oversized')
        return b''.join(chunks)
    finally:os.close(fd)


def mac_selinux_config_mode(data):
    """SELINUX= as libselinux's selinux_getenforcemode reads it: the first line starting with
    the exact tag whose value begins, case-insensitively, with a known mode."""
    for line in data.split(b'\n'):
        if not line.startswith(b'SELINUX='):continue
        value=line[len(b'SELINUX='):].lower()
        for mode in ('enforcing','permissive','disabled'):
            if value.startswith(mode.encode()):return mode
    return None


def mac_selinux():
    enforce,config=MAC_PATHS['selinux_enforce'],MAC_PATHS['selinux_config']
    mounted,configured=os.path.lexists(enforce),os.path.lexists(config)
    if not mounted and not configured:return {'present':False}
    if mounted:
        try:value=mac_read(enforce,MAC_SMALL_LIMIT).strip()
        except (OSError,ValueError):return None
        mode={b'1':'enforcing',b'0':'permissive'}.get(value)
        if mode is None:return None
    else:mode='disabled'  # SELinux mounts selinuxfs whenever it is enabled
    config_mode=None
    if configured:
        try:config_mode=mac_selinux_config_mode(mac_read(config,MAC_CONFIG_LIMIT,nofollow=True))
        except (OSError,ValueError):config_mode=None
    return {'present':True,'mode':mode,'config_mode':config_mode}


def mac_apparmor():
    if not os.path.isdir(MAC_PATHS['apparmor_module']):return {'present':False}
    try:flag=mac_read(MAC_PATHS['apparmor_enabled'],MAC_SMALL_LIMIT).strip()
    except (OSError,ValueError):return None
    if flag not in (b'Y',b'N'):return None
    enabled=flag==b'Y'
    if enabled:
        try:active=mac_read(MAC_PATHS['lsm'],MAC_SMALL_LIMIT).strip().split(b',')
        except (OSError,ValueError):active=None  # an unreadable LSM list leaves the parameter
        if active is not None and b'apparmor' not in active:enabled=False
    if not enabled:return {'present':True,'enabled':False,'enforce':None,'complain':None}
    try:data=mac_read(MAC_PATHS['apparmor_profiles'],MAC_PROFILES_LIMIT)
    except (OSError,ValueError):return None
    enforce=complain=0
    lines=[line for line in data.split(b'\n') if line]
    if len(lines)>MAC_MAX_PROFILES:return None
    for line in lines:
        match=MAC_PROFILE_LINE.fullmatch(line)
        if not match:return None
        mode=match[1].decode()
        if mode in MAC_ENFORCE_MODES:enforce+=1
        elif mode in MAC_COMPLAIN_MODES:complain+=1
        elif mode not in MAC_NEUTRAL_MODES:return None
    return {'present':True,'enabled':True,'enforce':enforce,'complain':complain}


def mac_posture():
    """Bounded SELinux/AppArmor status in the posture_mac evidence shape. A framework whose
    status cannot be read or is not understood is reported as None (not checked)."""
    result={'version':1,'collected_at':time.time(),'source':'selinuxfs, /etc/selinux/config, AppArmor securityfs'}
    # Container-visible securityfs cannot establish host-wide confinement.
    # Check only marker metadata. Never follow links or read its contents.
    for marker in ('container','docker','podman'):
        try:
            os.lstat(MAC_PATHS[marker])
        except FileNotFoundError:
            continue
        except OSError:
            return dict(result,error='collection_failed')
        return dict(result,error='container_scope')
    try:return dict(result,selinux=mac_selinux(),apparmor=mac_apparmor())
    except Exception:return dict(result,error='collection_failed')


# Read-only audit and system-logging status for the posture_audit rule family (#2471, part of #335).
# Fixed commands and config paths only; nothing is written. Only unit states, the kernel audit
# flag, a rule count and the journald Storage= value leave the target: never rule text, unit
# paths or file content.
AUDIT_ENV={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
AUDIT_TIMEOUT=10
AUDIT_SYSTEMD_DIR='/run/systemd/system'  # present only when systemd is the running init
AUDIT_BIN_DIRS=('/usr/sbin','/usr/bin','/sbin','/bin')
# Queried in this order; syslog.service is the alias a syslog daemon may claim.
AUDIT_UNITS=('auditd.service','systemd-journald.service','rsyslog.service','syslog-ng.service','sysklogd.service','syslog.service')
AUDIT_SYSLOG_UNITS={'rsyslog':'rsyslog.service','syslog-ng':'syslog-ng.service','sysklogd':'sysklogd.service'}
AUDIT_ACTIVE={'active':True,'inactive':False,'failed':False}
AUDIT_ENABLED={'enabled':True,'enabled-runtime':True,'disabled':False,'masked':False,'masked-runtime':False}
AUDIT_SHOW_LIMIT=65536
AUDIT_STATUS_LIMIT=65536
AUDIT_RULES_LIMIT=64*1024*1024
AUDIT_MAX_RULES=1_000_000
# journald.conf as systemd reads it: the first main file found, then every journald.conf.d/*.conf
# drop-in sorted by file name, where a name in an earlier directory masks the same name later.
AUDIT_JOURNALD_DIRS=('/etc/systemd','/run/systemd','/usr/local/lib/systemd','/usr/lib/systemd','/lib/systemd')
AUDIT_JOURNAL_DIR='/var/log/journal'
AUDIT_CONF_LIMIT=65536
AUDIT_MAX_DROPINS=256
AUDIT_STORAGE=('persistent','auto','volatile','none')


def audit_binary(name):
    return next((str(Path(folder,name)) for folder in AUDIT_BIN_DIRS if Path(folder,name).is_file()),None)


def audit_command(args,limit):
    """Run a fixed command; return (stdout text, exit code) or None when it cannot complete."""
    try:
        output,_,code=bounded(list(args),timeout=AUDIT_TIMEOUT,limit=limit,return_status=True,
            allowed_codes=tuple(range(256)),stdin=subprocess.DEVNULL,env=dict(AUDIT_ENV))
    except (TimeoutError,subprocess.TimeoutExpired,OSError,RuntimeError,ValueError):return None
    # bounded() decodes with replacement characters, which never match a recognised value.
    return output,code


def audit_units(units_to_read=AUDIT_UNITS):
    """Id/LoadState/ActiveState/UnitFileState for AUDIT_UNITS in order, or None."""
    systemctl=audit_binary('systemctl')
    if systemctl is None:return None
    reply=audit_command([systemctl,'show','--no-pager','--property=Id,LoadState,ActiveState,UnitFileState',*units_to_read],AUDIT_SHOW_LIMIT)
    if reply is None or reply[1]!=0:return None
    blocks=[block for block in reply[0].strip('\n').split('\n\n')]
    if len(blocks)!=len(units_to_read):return None
    units=[]
    for block in blocks:
        fields={}
        for line in block.split('\n'):
            key,sep,value=line.partition('=')
            if not sep or key in fields:return None
            fields[key]=value
        if set(fields)!={'Id','LoadState','ActiveState','UnitFileState'}:return None
        units.append(fields)
    return units


def audit_active(unit):
    """True/False for a unit that is or is not running; a missing unit is not running."""
    if unit['LoadState']=='not-found':return False
    if unit['LoadState'] not in ('loaded','masked'):return None
    return AUDIT_ACTIVE.get(unit['ActiveState'])


def audit_enabled(unit):
    if unit['LoadState']=='not-found':return False
    if unit['LoadState'] not in ('loaded','masked'):return None
    return AUDIT_ENABLED.get(unit['UnitFileState'])


def firewall_nft(text):
    """Reduce base input chains. Never export table names, rules, addresses or counters."""
    def unique(pairs):
        data = dict(pairs)
        if len(data)!=len(pairs):
            raise ValueError
        return data
    rows = json.loads(text, object_pairs_hook=unique)['nftables']
    if not isinstance(rows, list) or not rows or len(rows)>16384:
        raise ValueError
    if not isinstance(rows[0],dict) or 'metainfo' not in rows[0]:
        raise ValueError
    tables, chains, rules = {}, {}, {}
    for row in rows:
        if not isinstance(row, dict) or len(row)!=1:
            raise ValueError
        kind, item = next(iter(row.items()))
        if not isinstance(item, dict):
            raise ValueError
        if kind == 'metainfo':
            if type(item.get('json_schema_version')) is not int or item['json_schema_version'] != 1:
                raise ValueError
            continue
        if kind not in ('table','chain','rule','set','map','element','counter','quota','limit','flowtable'):
            raise ValueError
        family = item['family']
        if family in ('arp','bridge','netdev'):
            continue
        if family not in ('ip','ip6','inet'):
            raise ValueError
        if kind == 'table':
            key = (family,item['name'])
            if key in tables or item.get('flags',[]) not in ([],['dormant']):
                raise ValueError
            tables[key] = not item.get('flags')
        elif kind == 'chain':
            key = (family,item['table'],item['name'])
            if key in chains or key[:2] not in tables:
                raise ValueError
            if ('hook' in item) != ('policy' in item) or ('hook' in item and not isinstance(item['hook'],str)):
                raise ValueError
            chains[key] = item
        elif kind == 'rule':
            key = (family,item['table'],item['chain'])
            if key not in chains or not isinstance(item['expr'],list) or not item['expr']:
                raise ValueError
            rules.setdefault(key,[]).append(item['expr'])
    defaults = {'ipv4': 'accept', 'ipv6': 'accept'}
    active = False
    for key, chain in chains.items():
        if not tables[key[:2]] or chain.get('hook') != 'input':
            continue
        verdict = chain.get('policy')
        if chain.get('type') != 'filter' or verdict not in ('accept','drop') or 'dev' in chain:
            raise ValueError
        active = True
        for expressions in rules.get(key,[]):
            # Only a recognized conditional match may leave the default unchanged.
            conditional = False
            final = None
            for expr in expressions:
                if final or not isinstance(expr,dict) or len(expr)!=1:
                    raise ValueError
                op, value = next(iter(expr.items()))
                if op == 'match' and isinstance(value,dict) and {'left','right','op'} <= set(value):
                    conditional = True
                elif op in ('accept','drop') and value is None:
                    final = op
                elif op == 'reject' and isinstance(value,dict):
                    final = op
                elif op not in ('counter','log'):
                    verdict = None
                    break
            if verdict is None:
                break
            if final and not conditional:
                verdict = final
                break
        for protocol in {'ip':['ipv4'],'ip6':['ipv6'],'inet':['ipv4','ipv6']}[key[0]]:
            if defaults[protocol] not in ('drop','reject') and verdict != 'accept':
                defaults[protocol] = verdict
    return active, defaults


def firewall_posture():
    """Read-only native nftables observations. Unknown on any incomplete negative."""
    result = {'version':1, 'collected_at':time.time(), 'complete':False,
              'backends':[], 'inbound_default':{}, 'ipv6_enabled':None}
    try:
        binary = audit_binary('nft')
        if not binary:
            return dict(result,error='helper_unavailable')
        output, err, code = bounded([binary,'--json','list','ruleset'], timeout=3,
            limit=1024*1024, return_status=True, stdin=subprocess.DEVNULL, env=dict(AUDIT_ENV))
        if code or err or '\ufffd' in output:
            raise ValueError
        active, defaults = firewall_nft(output)
        result['inbound_default'] = defaults
        try:
            enabled = mac_read('/sys/module/ipv6/parameters/disable',32).strip()
            result['ipv6_enabled'] = {b'0':True,b'1':False,b'N':True,b'Y':False}.get(enabled)
        except (OSError,ValueError):
            pass
        # Missing /proc listings do not prove absence of legacy rules.
        legacy_empty = True
        for path in ('/proc/net/ip_tables_names','/proc/net/ip6_tables_names'):
            try:
                if mac_read(path,4096).strip():
                    legacy_empty = False
            except (OSError,ValueError):
                legacy_empty = False
        units = ('nftables.service','ufw.service','firewalld.service')
        observed = audit_units(units)
        boot = None
        standalone = False
        if observed and tuple(u['Id'] for u in observed)==units:
            standalone = all(audit_active(u) is False for u in observed[1:])
            unit = observed[0]
            if standalone and legacy_empty and audit_active(unit) is True and unit['UnitFileState'] in ('enabled','disabled'):
                boot = unit['UnitFileState']=='enabled'
        result['backends'] = [{'name':'nftables','active':active,'enabled_at_boot':boot}]
        result['complete'] = legacy_empty and standalone and all(defaults.values())
        return result
    except Exception:
        return {'version':1,'collected_at':result['collected_at'],'error':'collection_failed'}


def audit_kernel():
    """(kernel_enabled, rule_count) from auditctl; either is None when it cannot be read."""
    auditctl=audit_binary('auditctl')
    if auditctl is None:return None,None
    enabled=None
    reply=audit_command([auditctl,'-s'],AUDIT_STATUS_LIMIT)
    if reply is not None and reply[1]==0:
        values=[line.split() for line in reply[0].split('\n') if line.split()[:1]==['enabled']]
        if len(values)==1 and len(values[0])==2 and values[0][1] in ('0','1','2'):enabled=int(values[0][1])
    count=None
    reply=audit_command([auditctl,'-l'],AUDIT_RULES_LIMIT)
    if reply is not None and reply[1]==0:
        lines=[line for line in reply[0].split('\n') if line.strip()]
        if lines==['No rules']:count=0
        elif lines and all(line.startswith('-') for line in lines) and len(lines)<=AUDIT_MAX_RULES:count=len(lines)
    return enabled,count


def audit_conf_storage(data,storage):
    """Apply one journald.conf file to the current Storage= value; raise ValueError when unreadable."""
    section=None
    for raw in data.decode('utf-8').split('\n'):
        line=raw.strip()
        if not line or line[0] in '#;':continue
        if line.endswith('\\'):raise ValueError('continuation lines are not interpreted')
        if line.startswith('['):
            if not line.endswith(']'):raise ValueError('malformed section')
            section=line[1:-1];continue
        key,sep,value=line.partition('=')
        if not sep:raise ValueError('malformed assignment')
        if section!='Journal' or key.strip()!='Storage':continue
        value=value.strip()
        if value=='':storage='auto'  # an empty assignment restores the default
        elif value in AUDIT_STORAGE:storage=value
        else:raise ValueError('unknown storage')
    return storage


def audit_journald_storage():
    """The effective journald Storage= value (default auto), or None when any file cannot be read."""
    storage='auto'
    try:
        main=next((Path(folder,'journald.conf') for folder in AUDIT_JOURNALD_DIRS if os.path.lexists(Path(folder,'journald.conf'))),None)
        files=[main] if main is not None else []
        dropins={}
        for folder in AUDIT_JOURNALD_DIRS:
            directory=Path(folder,'journald.conf.d')
            if not directory.is_dir():continue
            for entry in directory.iterdir():
                if entry.name.endswith('.conf') and entry.name not in dropins:dropins[entry.name]=entry
                if len(dropins)>AUDIT_MAX_DROPINS:return None
        files+=[dropins[name] for name in sorted(dropins)]
        for path in files:
            # systemd treats a symlink to /dev/null as masking the file.
            if os.path.islink(path) and os.path.realpath(path)=='/dev/null':continue
            # Never open a FIFO or device: only regular files are read.
            if not stat.S_ISREG(os.stat(path).st_mode):return None
            storage=audit_conf_storage(mac_read(path,AUDIT_CONF_LIMIT),storage)
    except (OSError,ValueError,UnicodeDecodeError):return None
    return storage


def audit_in_container():
    """True or False from systemd-detect-virt --container, None when it cannot tell."""
    detect=audit_binary('systemd-detect-virt')
    if detect is None:return None
    reply=audit_command([detect,'--container'],AUDIT_STATUS_LIMIT)
    if reply is None:return None
    return {0:True,1:False}.get(reply[1])


def audit_posture():
    """Bounded auditd, kernel audit and log-retention status in the posture_audit evidence shape.
    A value that cannot be read or is not understood is reported as None (not checked)."""
    result={'version':1,'collected_at':time.time(),'source':'systemctl show, auditctl -s/-l, journald.conf'}
    try:
        if not os.path.isdir(AUDIT_SYSTEMD_DIR):return dict(result,error='systemd_unavailable')
        if audit_in_container() is True:return dict(result,applicable=False)
        units=audit_units()
        enabled,count=audit_kernel()
        audit={'daemon_active':None,'enabled_at_boot':None,'kernel_enabled':enabled,'rule_count':count}
        logging={'journald_active':None,'journald_storage':audit_journald_storage(),
                 'journal_dir_exists':os.path.isdir(AUDIT_JOURNAL_DIR),'syslog_daemons':[]}
        complete=units is not None and logging['journald_storage'] is not None
        if units is not None:
            by_name=dict(zip(AUDIT_UNITS,units))
            audit['daemon_active']=audit_active(by_name['auditd.service'])
            audit['enabled_at_boot']=audit_enabled(by_name['auditd.service'])
            logging['journald_active']=audit_active(by_name['systemd-journald.service'])
            if logging['journald_active'] is None:complete=False
            for name,unit in AUDIT_SYSLOG_UNITS.items():
                active=audit_active(by_name[unit])
                if active is None:complete=False
                else:logging['syslog_daemons'].append({'name':name,'active':active})
            alias=by_name['syslog.service']
            # Another daemon providing syslog.service could retain messages unseen.
            if alias['LoadState']!='not-found' and alias['Id'] not in AUDIT_SYSLOG_UNITS.values():complete=False
        return dict(result,applicable=True,complete=complete,audit=audit,logging=logging)
    except Exception:return dict(result,error='collection_failed')




# Raspberry Pi boot-EEPROM status (#1964, part of #402). Only status reads run:
# `rpi-eeprom-update` without any flag (no -a/-d/-f/-r/-u, so nothing is staged,
# applied or cancelled), `vcgencmd bootloader_version` and `systemctl is-active` /
# `is-enabled` for the auto-update unit. The board model gates every command.
RPI_EEPROM_BINARIES=('/usr/bin/rpi-eeprom-update','/usr/sbin/rpi-eeprom-update')
RPI_VCGENCMD_BINARIES=('/usr/bin/vcgencmd','/opt/vc/bin/vcgencmd')
RPI_MODEL_PATHS=('/proc/device-tree/model','/sys/firmware/devicetree/base/model')
RPI_EEPROM_UNIT='rpi-eeprom-update.service'
RPI_EEPROM_TIMEOUT=30
RPI_EEPROM_LIMIT=16384
RPI_MODEL_LIMIT=256
# Boards with an SPI boot EEPROM; CM4S and earlier boards boot from the SD card's firmware.
RPI_EEPROM_MODEL=re.compile(r'Raspberry Pi (?:(?:4|400|5|500)(?![0-9A-Za-z])|Compute Module (?:4|5)(?![0-9A-Za-z]))')
RPI_UNIT_STATES=frozenset({'active','inactive','failed','activating','deactivating','reloading','enabled','disabled',
    'static','masked','masked-runtime','enabled-runtime','linked','linked-runtime','alias','indirect','generated',
    'transient','bad','not-found','unknown'})


def _rpi_model():
    for name in RPI_MODEL_PATHS:
        try:
            with open(name,'rb') as handle:raw=handle.read(RPI_MODEL_LIMIT+1)
        except OSError:continue
        text=raw[:RPI_MODEL_LIMIT].split(b'\0',1)[0].decode('ascii','replace').strip()
        return ''.join(ch for ch in text if ch.isprintable())[:128] or None
    return None


def _rpi_command(args,timeout=RPI_EEPROM_TIMEOUT):
    """Run one fixed status read; return a bounded section, never raising."""
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
    try:out,err,code=bounded(list(args),timeout=timeout,limit=RPI_EEPROM_LIMIT,env=env,
        allowed_codes=tuple(range(256)),return_status=True,stdin=subprocess.DEVNULL)
    except (TimeoutError,subprocess.TimeoutExpired):return {'status':'timeout','exit_code':None,'output':None}
    except RuntimeError as error:return {'status':'output_limit' if 'exceeded' in str(error) else 'failed','exit_code':None,'output':None}
    except OSError:return {'status':'failed','exit_code':None,'output':None}
    return {'status':'completed','exit_code':code,'output':(out+err)[:RPI_EEPROM_LIMIT]}


def _rpi_unit_state(verb):
    binary=next((name for name in ('/usr/bin/systemctl','/bin/systemctl') if Path(name).is_file()),None)
    if binary is None:return None
    section=_rpi_command((binary,verb,RPI_EEPROM_UNIT),timeout=5)
    words=(section.get('output') or '').split()
    return words[0] if section['status']=='completed' and len(words)==1 and words[0] in RPI_UNIT_STATES else None


def rpi_eeprom_status():
    """Fixed read-only Raspberry Pi boot-EEPROM status for ``rpi_eeprom_collection.summarize``."""
    report={'version':1,'collected_at':time.time(),'model':_rpi_model(),'supported_model':False,
            'tool_present':False,'status':None,'bootloader_version':None,'service':None}
    if not report['model'] or not RPI_EEPROM_MODEL.match(report['model']):return report
    report['supported_model']=True
    report['service']={'active':_rpi_unit_state('is-active'),'enabled':_rpi_unit_state('is-enabled')}
    binary=next((name for name in RPI_EEPROM_BINARIES if Path(name).is_file()),None)
    if binary is not None:
        report['tool_present']=True
        report['status']=_rpi_command((binary,))
    vcgencmd=next((name for name in RPI_VCGENCMD_BINARIES if Path(name).is_file()),None)
    report['bootloader_version']=_rpi_command((vcgencmd,'bootloader_version'),timeout=10) if vcgencmd else {'status':'missing_tool','exit_code':None,'output':None}
    return report


# Certificate-file collection (#2451). Mirrors app/cert_expiry.normalize_watch_paths;
# the bridge runs standalone on the target, so the rules are repeated here.
CERT_ROOTS=('/etc/',)
CERT_MAX_PATHS=32
CERT_MAX_PATH_LENGTH=1024
CERT_MAX_BYTES=64*1024
CERT_PEM_BEGIN=b'-----BEGIN CERTIFICATE-----'
CERT_PEM_END=b'-----END CERTIFICATE-----'
CERT_PRIVATE_KEY=b'PRIVATE KEY-----'


def _cert_path_ok(path):
    return (isinstance(path,str) and 0<len(path)<=CERT_MAX_PATH_LENGTH
        and not any(ord(ch)<32 or ord(ch)==127 for ch in path)
        and path.startswith('/') and not path.startswith('//') and '..' not in path.split('/')
        and os.path.normpath(path)==path and any(path.startswith(root) and len(path)>len(root) for root in CERT_ROOTS))


def _der_header(data,offset):
    """Return (tag, body_start, body_length) for one DER element, or None."""
    if offset+2>len(data):return None
    tag=data[offset];first=data[offset+1]
    if first<0x80:return tag,offset+2,first
    count=first&0x7f
    if count==0 or count>4 or offset+2+count>len(data):return None
    return tag,offset+2+count,int.from_bytes(data[offset+2:offset+2+count],'big')


def _der_certificate_shape(data):
    """True only for Certificate ::= SEQUENCE { tbsCertificate SEQUENCE { [0] | INTEGER, ... } ... }.

    Private keys (PKCS#1, SEC1, PKCS#8, encrypted PKCS#8) never have this shape,
    so key bytes are not sent to the controller.
    """
    outer=_der_header(data,0)
    if outer is None or outer[0]!=0x30 or outer[1]+outer[2]!=len(data):return False
    inner=_der_header(data,outer[1])
    if inner is None or inner[0]!=0x30 or inner[1]+inner[2]>len(data):return False
    first=_der_header(data,inner[1])
    return first is not None and first[0] in (0xa0,0x02)


def _cert_content(data):
    """Return only certificate bytes worth sending, or a fixed marker. Never private-key bytes."""
    if CERT_PRIVATE_KEY in data:return {'private_key_present':True}
    start=data.find(CERT_PEM_BEGIN)
    if start>=0:
        end=data.find(CERT_PEM_END,start)
        if end<0:return {'not_certificate':True}
        # The leaf only: later chain certificates and any surrounding text stay on the host.
        return {'content_b64':base64.b64encode(data[start:end+len(CERT_PEM_END)]+b'\n').decode()}
    if _der_certificate_shape(data):return {'content_b64':base64.b64encode(data).decode()}
    return {'not_certificate':True}


def _cert_file(path):
    record={'path':path,'collected_at':time.time()}
    try:
        real=os.path.realpath(path)
        # A link may point to another file below /etc/ (e.g. Let's Encrypt live/ -> archive/).
        if not _cert_path_ok(real):return dict(record,status='collection_failed',detail='symlink_outside_roots')
        before=os.stat(real,follow_symlinks=False)
        # Refuse FIFOs, devices and directories before open() so nothing can block or trigger a device.
        if not stat.S_ISREG(before.st_mode):return dict(record,status='collection_failed',detail='not_regular_file')
        if before.st_size>CERT_MAX_BYTES:return dict(record,status='collection_failed',detail='too_large')
        fd=os.open(real,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC|getattr(os,'O_NOCTTY',0))
        try:
            after=os.fstat(fd)
            if not stat.S_ISREG(after.st_mode) or (after.st_dev,after.st_ino)!=(before.st_dev,before.st_ino):
                return dict(record,status='collection_failed',detail='not_regular_file')
            data=bytearray()
            while len(data)<=CERT_MAX_BYTES:
                chunk=os.read(fd,CERT_MAX_BYTES+1-len(data))
                if not chunk:break
                data.extend(chunk)
        finally:os.close(fd)
    except FileNotFoundError:return dict(record,status='missing')
    except PermissionError:return dict(record,status='permission_denied')
    except OSError:return dict(record,status='collection_failed',detail='read_error')
    if len(data)>CERT_MAX_BYTES:return dict(record,status='collection_failed',detail='too_large')
    if not data:return dict(record,status='read',empty=True)
    return dict(record,status='read',**_cert_content(bytes(data)))


def cert_read(paths):
    """Read only administrator-listed certificate files; no command runs and nothing is written."""
    if (not isinstance(paths,list) or len(paths)>CERT_MAX_PATHS or len(set(map(str,paths)))!=len(paths)
            or not all(_cert_path_ok(path) for path in paths)):
        raise ValueError('Invalid certificate path list')
    return {'version':1,'certificates':[_cert_file(path) for path in paths]}




# Read-only sudoers posture evidence for the posture_sudo rule family (#2466, part of #335).
# Reads /etc/sudoers and its includes (no symlinks, root-owned, not group/world-writable) and
# runs only a bounded `sudo -V`. Only the global authenticate/use_pty/logfile Defaults, rule
# principals with NOPASSWD/ALL flags and the sudo version leave the target: never command
# lines, other Defaults or file content. Anything not understood makes `complete` false so
# the evaluator reports `unknown` instead of `pass`.
SUDO_PATHS={'sudoers':'/etc/sudoers','sudo_conf':'/etc/sudo.conf','nsswitch':'/etc/nsswitch.conf'}
SUDO_BINARIES=('/usr/bin/sudo','/usr/local/bin/sudo','/bin/sudo')
SUDO_FILE_LIMIT=1024*1024
SUDO_MAX_FILES=256
SUDO_MAX_DEPTH=8
SUDO_MAX_ENTRIES=5000  # posture_sudo.MAX_ENTRIES
SUDO_DEFAULT_NAMES=('authenticate','use_pty','logfile')
SUDO_TAGS=frozenset(('PASSWD','NOPASSWD','EXEC','NOEXEC','SETENV','NOSETENV','LOG_INPUT','NOLOG_INPUT','LOG_OUTPUT','NOLOG_OUTPUT',
    'MAIL','NOMAIL','FOLLOW','NOFOLLOW','INTERCEPT','NOINTERCEPT'))
SUDO_AUTH_TAGS=('PASSWD','NOPASSWD')  # the tag pair that toggles sudo's authentication prompt
SUDO_DIGESTS=frozenset(('sha224','sha256','sha384','sha512'))
SUDO_OPTIONS=re.compile(r'(?:ROLE|TYPE|TIMEOUT|NOTBEFORE|NOTAFTER|CWD|CHROOT|APPARMOR_PROFILE|PRIVS|LIMITPRIVS)=\S+\s*')
SUDO_ALIAS_NAME=re.compile(r'[A-Z][A-Z0-9_]*')
SUDO_DEFAULT_ENTRY=re.compile(r'(!*)\s*([a-z_][a-z0-9_]*)\s*(?:(\+=|-=|=)\s*(.*))?',re.S)
SUDO_VERSION=re.compile(r'Sudo version (\d{1,3}\.\d{1,3}\.\d{1,3}(?:p\d{1,3})?)\s*$')


class SudoIncomplete(Exception):
    """The sudoers policy cannot be fully established; evidence is reported incomplete."""


def sudo_split(text,separator):
    """Split at top-level separators, honoring backslash escapes, quotes and parentheses."""
    parts=[];current=[];depth=0;quote=False;index=0
    while index<len(text):
        char=text[index]
        if char=='\\' and index+1<len(text):
            current.append(text[index:index+2]);index+=2;continue
        if char=='"':quote=not quote
        elif not quote and char=='(':depth+=1
        elif not quote and char==')':
            depth-=1
            if depth<0:raise SudoIncomplete('unbalanced parenthesis')
        elif not quote and depth==0 and char==separator:
            parts.append(''.join(current));current=[];index+=1;continue
        current.append(char);index+=1
    if quote or depth:raise SudoIncomplete('unbalanced quote or parenthesis')
    parts.append(''.join(current))
    return parts


def sudo_host_segments(text):
    """Split a rule's right side at `:` host separators, not tag, digest or runas colons."""
    segments=[];start=0;depth=0;index=0
    while index<len(text):
        char=text[index]
        if char=='\\':index+=2;continue
        if char=='(':depth+=1
        elif char==')':depth-=1
        elif char==':' and depth==0:
            word=re.search(r'([A-Za-z0-9_]*)$',text[start:index])[1]
            if word not in SUDO_TAGS and word not in SUDO_DIGESTS:
                segments.append(text[start:index]);start=index+1
        index+=1
    segments.append(text[start:])
    return segments


def sudo_commands(text):
    """Yield (skips_auth, command) per command spec; the NOPASSWD tag sticks until PASSWD overrides it, as sudo applies tags."""
    skips_auth=False
    for spec in sudo_split(text,','):
        spec=spec.strip()
        if spec.startswith('('):
            close=spec.find(')')
            if close<0:raise SudoIncomplete('unterminated runas')
            spec=spec[close+1:].strip()
        while True:
            match=SUDO_OPTIONS.match(spec)
            if not match:break
            spec=spec[match.end():]
        while True:
            match=re.match(r'([A-Z_]+):\s*',spec)
            if not match or match[1] not in SUDO_TAGS:break
            if match[1] in SUDO_AUTH_TAGS:skips_auth=match[1]==SUDO_AUTH_TAGS[1]
            spec=spec[match.end():]
        if not spec:raise SudoIncomplete('empty command')
        yield skips_auth,spec


def sudo_principal(left):
    match=re.fullmatch(r'\s*((?:[^\s,]+\s*,\s*)*[^\s,]+)\s+\S.*',left,re.S)
    if not match:raise SudoIncomplete('malformed user specification')
    return re.sub(r'\s+','',match[1])


def sudo_defaults(body):
    entries=[]
    for item in sudo_split(body,','):
        match=SUDO_DEFAULT_ENTRY.fullmatch(item.strip())
        if not match:raise SudoIncomplete('malformed Defaults entry')
        bangs,name,operator,value=match.groups()
        if bangs and operator:raise SudoIncomplete('negated Defaults with a value')
        if name not in SUDO_DEFAULT_NAMES:continue
        if value is not None:
            value=value.strip()
            if len(value)>=2 and value[0]==value[-1]=='"':value=value[1:-1]
        entries.append({'name':name,'negated':len(bangs)%2==1,'value':value if name=='logfile' else None})
    return entries


def sudo_trusted(info):
    """sudo refuses sudoers files that are not root-owned regular files or are group/world-writable."""
    return stat.S_ISREG(info.st_mode) and info.st_uid==0 and not info.st_mode&0o022


def sudo_read(path):
    """Read one sudoers file as sudo would accept it, or raise SudoIncomplete."""
    try:fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOCTTY|os.O_NOFOLLOW)
    except OSError as error:raise SudoIncomplete('unreadable file') from error
    try:
        if not sudo_trusted(os.fstat(fd)):raise SudoIncomplete('file sudo would not trust')
        chunks=[];size=0
        while True:
            chunk=os.read(fd,min(65536,SUDO_FILE_LIMIT+1-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
            if size>SUDO_FILE_LIMIT:raise SudoIncomplete('oversized file')
        return b''.join(chunks).decode('utf-8','replace')
    finally:os.close(fd)


def sudo_lines(text):
    """Logical lines with continuations joined and comments removed; includes are kept."""
    for raw in re.sub(r'\\\n','',text).split('\n'):
        line=raw.strip()
        if re.match(r'[#@]include(?:dir)?\s',line):yield line;continue
        if line.startswith('#'):continue
        line=re.sub(r'(?<![\\])\s#(?!\d).*$','',line).strip()  # `#123` is a uid, not a comment
        if line:yield line


class SudoParser:
    def __init__(self):
        self.files=0;self.defaults=[];self.rules=[];self.aliases={};self.complete=True;self.entries=0

    def include(self,target,base):
        if '%' in target:raise SudoIncomplete('escaped include path')
        target=target.strip()
        if len(target)>=2 and target[0]==target[-1]=='"':target=target[1:-1]
        return target if target.startswith('/') else os.path.join(os.path.dirname(base),target)

    def parse(self,path,depth=0):
        if depth>SUDO_MAX_DEPTH or self.files>=SUDO_MAX_FILES:raise SudoIncomplete('include limit')
        self.files+=1
        for line in sudo_lines(sudo_read(path)):
            directive=re.match(r'[#@](include(?:dir)?)\s+(.+)$',line)
            if directive:
                target=self.include(directive[2],path)
                if directive[1]=='include':self.parse(target,depth+1)
                else:
                    try:names=sorted(name for name in os.listdir(target) if not name.endswith('~') and '.' not in name)
                    except OSError as error:raise SudoIncomplete('unreadable include directory') from error
                    for name in names:self.parse(os.path.join(target,name),depth+1)
                continue
            self.statement(line)

    def statement(self,line):
        self.entries+=1
        if self.entries>SUDO_MAX_ENTRIES:raise SudoIncomplete('too many entries')
        keyword=re.match(r'(Defaults|User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias|Cmd_Alias)(?=[\s:@!>])',line)
        if keyword and keyword[1]=='Defaults':
            rest=line[len('Defaults'):]
            if rest[0].isspace():self.defaults.extend(sudo_defaults(rest))
            elif any(e['name']=='authenticate' and e['negated'] for e in sudo_defaults(re.sub(r'^\S+','',rest,count=1))):
                raise SudoIncomplete('scoped Defaults disable authentication')
            return
        if keyword:
            for definition in (sudo_host_segments(line[keyword.end():]) if keyword[1] in ('Cmnd_Alias','Cmd_Alias') else sudo_split(line[keyword.end():],':')):
                name,equals,members=definition.partition('=')
                name=name.strip()
                if not equals or not SUDO_ALIAS_NAME.fullmatch(name):raise SudoIncomplete('malformed alias')
                if keyword[1] in ('Cmnd_Alias','Cmd_Alias'):
                    self.aliases[name]=[m.strip() for m in sudo_split(members,',')]
            return
        left,equals,right=line.partition('=')
        if not equals or '\\' in left:raise SudoIncomplete('malformed user specification')
        principal=sudo_principal(left)
        for index,segment in enumerate(sudo_host_segments(right)):
            if index:
                hosts,equals,segment=segment.partition('=')
                if not equals or not hosts.strip():raise SudoIncomplete('malformed host segment')
            for skips_auth,command in sudo_commands(segment):
                self.rules.append((principal,skips_auth,command))
                if len(self.rules)>SUDO_MAX_ENTRIES:raise SudoIncomplete('too many rules')

    def all_commands(self,command,seen=()):
        """True when an un-negated command spec is ALL or a command alias that grants ALL."""
        if command=='ALL':return True  # a negated `!ALL` or `!ALIAS` never matches below
        if not SUDO_ALIAS_NAME.fullmatch(command):return False
        if command in seen or command not in self.aliases:raise SudoIncomplete('undefined or recursive command alias')
        return any(self.all_commands(member,seen+(command,)) for member in self.aliases[command])


def sudo_rule(principal,skips_auth,all_commands):
    """One rule in the posture_sudo shape: booleans for the NOPASSWD tag and ALL commands, never command text."""
    return {'principal':principal,'nopasswd':skips_auth is True,'all_commands':all_commands is True}


def sudo_version():
    binary=next((name for name in SUDO_BINARIES if Path(name).is_file()),None)
    if binary is None:return None
    try:
        output,_errors,code=bounded([binary,'-V'],timeout=10,limit=65536,return_status=True,allowed_codes=tuple(range(256)),stdin=subprocess.DEVNULL,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'})
    except (OSError,ValueError,RuntimeError,TimeoutError,subprocess.TimeoutExpired):return None
    match=SUDO_VERSION.match(output.split('\n',1)[0].strip()) if code==0 else None
    return match[1] if match else None


def sudo_external_sources():
    """True when sudo may load rules from somewhere other than the sudoers files read here."""
    try:conf=sudo_read(SUDO_PATHS['sudo_conf']) if os.path.lexists(SUDO_PATHS['sudo_conf']) else ''
    except SudoIncomplete:return True
    if any(re.match(r'\s*Plugin\s',line) for line in conf.split('\n')):return True
    try:nsswitch=sudo_read(SUDO_PATHS['nsswitch']) if os.path.lexists(SUDO_PATHS['nsswitch']) else ''
    except SudoIncomplete:return True
    for line in nsswitch.split('\n'):
        match=re.match(r'\s*sudoers\s*:(.*)$',line.split('#',1)[0])
        if match and match[1].split()!=['files']:return True
    return False


def sudo_posture():
    """Bounded sudoers evidence in the posture_sudo shape. Unknown policy is never complete."""
    result={'version':1,'collected_at':time.time(),'source':'/etc/sudoers and includes'}
    try:
        if not os.path.lexists(SUDO_PATHS['sudoers']):return dict(result,applicable=False,complete=True,defaults=[],rules=[])
        parser=SudoParser();complete=True
        try:
            parser.parse(SUDO_PATHS['sudoers'])
            rules=[sudo_rule(principal,skips_auth,parser.all_commands(command)) for principal,skips_auth,command in parser.rules]
        except SudoIncomplete:
            complete=False
            # Keep grants found before the problem: a found NOPASSWD ALL still fails, never passes.
            rules=[]
            for principal,skips_auth,command in parser.rules:
                try:rules.append(sudo_rule(principal,skips_auth,parser.all_commands(command)))
                except SudoIncomplete:pass
        if complete and sudo_external_sources():complete=False
        return dict(result,applicable=True,complete=complete,sudo_version=sudo_version(),defaults=parser.defaults[:SUDO_MAX_ENTRIES],rules=rules[:SUDO_MAX_ENTRIES])
    except Exception:return dict(result,error='collection_failed')


def run(args, timeout=1800):
    out,err=bounded(args,timeout=timeout,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'})
    return (out+err)[-20000:]
# Ubuntu release-offer probe (#1940). Only the check-only `-c` mode is ever run:
# no upgrade, frontend or non-interactive mode, and no package or APT state change.
UPGRADE_OFFER_COMMAND=('do-release-upgrade','-c')
UPGRADE_OFFER_TIMEOUT=60
UPGRADE_OFFER_LIMIT=65536
UPGRADE_OFFER_TAIL=4096
def upgrade_offer():
    """Run the bounded Ubuntu offer check and return its raw outcome for the controller to classify."""
    if rpm_backend():return {'result':'unsupported'}
    if not any(Path(folder,UPGRADE_OFFER_COMMAND[0]).is_file() for folder in ('/usr/sbin','/usr/bin','/sbin','/bin')):
        return {'result':'missing_tool'}
    try:
        out,err,code=bounded(list(UPGRADE_OFFER_COMMAND),timeout=UPGRADE_OFFER_TIMEOUT,limit=UPGRADE_OFFER_LIMIT,
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},allowed_codes=tuple(range(256)),
            return_status=True,stdin=subprocess.DEVNULL)
    except FileNotFoundError:return {'result':'missing_tool'}
    except (TimeoutError,subprocess.TimeoutExpired):return {'result':'timeout'}
    except RuntimeError as error:
        return {'result':'output_limit' if 'exceeded' in str(error) else 'failed'}
    return {'result':'completed','exit':code,'output':(out+err)[-UPGRADE_OFFER_TAIL:]}
WORKLOAD_BINARIES={'docker':('/usr/bin/docker','/usr/local/bin/docker'),'podman':('/usr/bin/podman','/usr/local/bin/podman')}
WORKLOAD_MAX_CONTAINERS=512
WORKLOAD_TIMEOUT=10
WORKLOAD_LIMIT=1_000_000
WORKLOAD_TEXT=256
# Only these six fields leave the runtime; environment, mounts, labels and
# credentials are never selected, so they cannot reach the controller.
WORKLOAD_TEMPLATE='[{{json .Id}},{{json .Name}},{{json .State.Status}},{{json .State.Pid}},{{json .Image}},{{json .Config.Image}}]'
WORKLOAD_RUNNING=('running','paused','restarting')


def _workload_failure(errors):
    text=errors.lower()
    if 'permission denied' in text:return 'permission_denied'
    if 'cannot connect' in text or 'daemon running' in text or 'no such file or directory' in text:return 'daemon_unavailable'
    return 'failed'


def _workload_text(value):
    return value if isinstance(value,str) and 0<len(value)<=WORKLOAD_TEXT else None


def _workload_record(runtime,line):
    try:item=json.loads(line)
    except ValueError:return None
    if not isinstance(item,list) or len(item)!=6:return None
    cid,name,status,pid,image,reference=item
    cid=_workload_text(cid);name=_workload_text(name);image=_workload_text(image);reference=_workload_text(reference)
    if cid is None or name is None or image is None or not isinstance(status,str):return None
    name=name[1:] if name.startswith('/') else name
    if re.fullmatch('[0-9a-f]{64}',image):image='sha256:'+image
    running=status in WORKLOAD_RUNNING
    tag=reference if reference and '@' not in reference and not re.fullmatch('(sha256:)?[0-9a-f]{12,64}',reference) else None
    pids=[pid] if running and type(pid) is int and 0<pid<2**22 else []
    return {'runtime':runtime,'id':cid,'name':name,'state':'running' if running else 'stopped',
            'image_digest':image,'image_tag':tag,'pids':pids}


def _workload_run(binary,args):
    # DOCKER_HOST pins the local socket so a root CLI context cannot redirect the query elsewhere.
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DOCKER_HOST':'unix:///var/run/docker.sock'}
    return bounded([binary,*args],timeout=WORKLOAD_TIMEOUT,limit=WORKLOAD_LIMIT,env=env,
        allowed_codes=tuple(range(256)),return_status=True,stdin=subprocess.DEVNULL)


def _runtime_workloads(runtime):
    binary=next((name for name in WORKLOAD_BINARIES[runtime] if Path(name).is_file()),None)
    if binary is None:return {'accessible':False,'reason':'not_installed'},[],False
    try:
        out,err,code=_workload_run(binary,['ps','-aq','--no-trunc'])
        if code!=0:return {'accessible':False,'reason':_workload_failure(err)},[],False
        ids=[line.strip() for line in out.splitlines() if line.strip()]
        if any(not re.fullmatch('[0-9a-f]{12,64}',cid) for cid in ids):return {'accessible':False,'reason':'malformed_output'},[],False
        ids=list(dict.fromkeys(ids));truncated=len(ids)>WORKLOAD_MAX_CONTAINERS;ids=ids[:WORKLOAD_MAX_CONTAINERS]
        if not ids:return {'accessible':True},[],False
        out,err,code=_workload_run(binary,['container','inspect','--format',WORKLOAD_TEMPLATE,*ids])
    except (TimeoutError,subprocess.TimeoutExpired):return {'accessible':False,'reason':'timeout'},[],False
    except RuntimeError as error:
        return {'accessible':False,'reason':'output_limit' if 'exceeded' in str(error) else 'failed'},[],False
    except OSError:return {'accessible':False,'reason':'failed'},[],False
    lines=[line for line in out.splitlines() if line.strip()]
    containers=[record for record in (_workload_record(runtime,line) for line in lines) if record]
    if code!=0 and not containers and 'no such' not in err.lower():return {'accessible':False,'reason':_workload_failure(err)},[],False
    status={'accessible':True}
    # A container removed between listing and inspection is a coverage note, not a failure.
    if len(containers)<len(ids):status['incomplete']='changed_during_collection' if code!=0 else 'malformed_output'
    return status,containers,truncated


def container_workloads():
    """Fixed read-only Docker/Podman listing for ``workload_inventory.normalize``.

    Only ``ps`` and ``container inspect`` with a fixed field template run. Nothing
    is pulled, started, stopped or executed inside a container. Only the root
    runtime stores are visible; rootless per-user stores are not covered.
    """
    report={'version':1,'collected_at':time.time(),'runtimes':{},'not_installed':[],'containers':[],'truncated':False}
    for runtime in WORKLOAD_BINARIES:
        status,containers,truncated=_runtime_workloads(runtime)
        # An absent runtime is left out of ``runtimes`` so it reads as "did not report", not "inaccessible".
        if status.get('reason')=='not_installed':report['not_installed'].append(runtime);continue
        report['runtimes'][runtime]=status;report['containers'].extend(containers)
        report['truncated']=report['truncated'] or truncated
    return report


# Host npm lockfile metadata (#2684, part of #336). Only these fixed roots are
# searched; container filesystems, home directories and other paths are not
# covered. Application roots are walked for project directories; a global
# prefix is only checked as one project directory. Lockfiles are read with
# bounded bytes and parsed only as JSON. Nothing runs npm or node, and nothing
# is resolved, installed or executed; package.json is never read. Bounds mirror
# app/npm_dependency_inventory, which the controller uses to validate this
# report; the collector never imports it.
NPMDEP_APP_ROOTS=('/opt','/srv','/var/www')
NPMDEP_GLOBAL_PREFIXES=('/usr/lib','/usr/local/lib')
NPMDEP_HIDDEN='node_modules/.package-lock.json'
# One source per project, in this order: the hidden lockfile records what is
# installed, and npm prefers a shrinkwrap over package-lock.json.
NPMDEP_SOURCES=(NPMDEP_HIDDEN,'npm-shrinkwrap.json','package-lock.json')
NPMDEP_FIELDS=('version','name','integrity','link','dev','optional','devOptional','peer','inBundle')
NPMDEP_MAX_PROJECTS=64
NPMDEP_MAX_PACKAGES=8192
NPMDEP_MAX_DEPTH=32
NPMDEP_MAX_ROOT_ENTRIES=262144
NPMDEP_MAX_VALUE=2048
NPMDEP_LOCK_BYTES=16*1024*1024
NPMDEP_READ_BUDGET=128*1024*1024
NPMDEP_SECONDS=30
# Mirrors app/npm_dependency_inventory.PATH_SEGMENT; it excludes ':', so no URL can pass.
NPMDEP_PATH_SEGMENT=re.compile(r'[A-Za-z0-9_.+@~-]+')
NPMDEP_PROJECT_ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}')
# Stands in for a value that is not a short JSON scalar. The controller rejects
# it in every field (it is not a bool, version, name or integrity), so the
# record is counted as malformed without the original value crossing the bridge.
NPMDEP_INVALID='<invalid>'


class _NpmdepDeadline(Exception):
    pass


class _NpmdepLimit(Exception):
    def __init__(self,reason):
        super().__init__(reason);self.reason=reason


def _npmdep_value(value):
    if value is None or isinstance(value,(bool,int)):return value
    if isinstance(value,str) and len(value)<=NPMDEP_MAX_VALUE:return value
    return NPMDEP_INVALID


def _npmdep_relative(value):
    """True only for a project-relative path the contract can accept: no absolute path, no empty, ``.`` or ``..`` segment, no URL."""
    if not isinstance(value,str) or not value or len(value)>NPMDEP_MAX_VALUE or value.startswith('/'):return False
    return all(part not in ('','.','..') and NPMDEP_PATH_SEGMENT.fullmatch(part) for part in value.split('/'))


def _npmdep_entry(entry):
    """Only the fields the contract reads. Registry ``resolved`` URLs never leave the host."""
    if not isinstance(entry,dict):return NPMDEP_INVALID
    out={field:_npmdep_value(entry[field]) for field in NPMDEP_FIELDS if field in entry}
    if entry.get('link') is True:
        # A link target is a local relative path. Anything URL-like is withheld,
        # so the controller rejects the record instead of receiving the URL.
        resolved=entry.get('resolved')
        out['resolved']=resolved if _npmdep_relative(resolved) else None
    return out


def _npmdep_lockfile(data):
    """(lockfileVersion, reduced packages map or None) from raw bytes, or None when not a JSON object."""
    try:document=json.loads(data.decode('utf-8'))
    except (UnicodeDecodeError,ValueError,RecursionError):return None
    if not isinstance(document,dict):return None
    version=_npmdep_value(document.get('lockfileVersion'))
    packages=document.get('packages')
    if not isinstance(packages,dict):return version,None
    # One more than the controller bound lets it report truncation itself; the
    # root entry ("") describes the project, not a dependency.
    keys=sorted(key for key in packages if key!='')[:NPMDEP_MAX_PACKAGES+1]
    return version,{key:_npmdep_entry(packages[key]) for key in keys}


def _npmdep_probe(dir_fd,name):
    """lstat-based state of one lockfile name: None when absent, else file/symlink/not_file/unreadable."""
    try:mode=os.lstat(name,dir_fd=dir_fd).st_mode
    except FileNotFoundError:return None
    except OSError:return 'unreadable'
    if stat.S_ISLNK(mode):return 'symlink'
    return 'file' if stat.S_ISREG(mode) else 'not_file'


def _npmdep_fill(dir_fd,name,status,state,record):
    if status!='file':record['reason']=status;return record
    if state['budget']<=0:record['reason']='read_budget';return record
    limit=min(NPMDEP_LOCK_BYTES,state['budget'])
    data=_pydep_read(dir_fd,name,limit+1)
    if data is None:record['reason']='unreadable';return record
    state['budget']-=len(data)
    if len(data)>limit:
        record['reason']='lockfile_limit' if limit==NPMDEP_LOCK_BYTES else 'read_budget';return record
    if time.monotonic()>state['deadline']:raise _NpmdepDeadline()
    parsed=_npmdep_lockfile(data)
    if parsed is None:record['reason']='invalid_lockfile';return record
    record['accessible']=True;record['lockfile_version']=parsed[0]
    if parsed[1] is not None:record['packages']=parsed[1]
    return record


def _npmdep_project(dir_fd,path,has_node_modules,state,inside_project):
    """The project record for one directory, or None when it is not a project.

    The first present source wins, even if it cannot be read: falling back to a
    different file would silently report other packages than are installed.
    """
    record={'scope':'host','path':path,'accessible':False}
    if has_node_modules:
        try:modules=os.open('node_modules',PYDEP_DIR_FLAGS,dir_fd=dir_fd)
        except OSError:
            record.update(source=NPMDEP_HIDDEN,reason='unreadable');return record
        try:
            status=_npmdep_probe(modules,'.package-lock.json')
            if status is not None:
                record['source']=NPMDEP_HIDDEN
                return _npmdep_fill(modules,'.package-lock.json',status,state,record)
        finally:os.close(modules)
    for source in NPMDEP_SOURCES[1:]:
        status=_npmdep_probe(dir_fd,source)
        if status is not None:
            record['source']=source
            return _npmdep_fill(dir_fd,source,status,state,record)
    if not has_node_modules or inside_project:return None
    # Installed packages without any lockfile: present, but their versions are unknown.
    record.update(source=NPMDEP_HIDDEN,reason='no_lockfile')
    return record


def _npmdep_add(record,state,out):
    """Give the record a stable id from its path (a digest when not a valid, unused id) and keep it."""
    path=record['path'];ident=path.strip('/').replace('/','-')
    if not NPMDEP_PROJECT_ID.fullmatch(ident) or ident in state['ids']:
        ident='npm-'+hashlib.sha256(path.encode('utf-8','surrogateescape')).hexdigest()[:32]
    state['ids'].add(ident)
    out.append({'id':ident,**record})
    # One more than the controller bound lets it report truncation itself.
    if len(out)>NPMDEP_MAX_PROJECTS:raise _NpmdepLimit('project_limit')


def _npmdep_open_dir(path):
    """A directory fd for an absolute path, refusing a symlink at every component."""
    fd=None
    try:
        for part in path.strip('/').split('/'):
            nxt=os.open(part if fd is not None else '/'+part,PYDEP_DIR_FLAGS,dir_fd=fd)
            if fd is not None:os.close(fd)
            fd=nxt
        return fd
    except BaseException:
        if fd is not None:os.close(fd)
        raise


def _npmdep_walk(dir_fd,path,depth,state,out,inside_project):
    entries=[]
    with os.scandir(dir_fd) as listing:
        for entry in listing:
            if time.monotonic()>state['deadline']:raise _NpmdepDeadline()
            state['entries']+=1
            if state['entries']>NPMDEP_MAX_ROOT_ENTRIES:raise _NpmdepLimit('entry_limit')
            if entry.is_dir(follow_symlinks=False):entries.append(entry.name)
    record=_npmdep_project(dir_fd,path,'node_modules' in entries,state,inside_project)
    if record is not None:
        _npmdep_add(record,state,out)
        inside_project=inside_project or record.get('reason')!='no_lockfile'
    # node_modules belongs to the project above; dot-directories are caches and VCS state.
    for name in sorted(entries):
        if name=='node_modules' or name.startswith('.'):continue
        if time.monotonic()>state['deadline']:raise _NpmdepDeadline()
        if depth>=NPMDEP_MAX_DEPTH:raise _NpmdepLimit('depth_limit')
        try:fd=os.open(name,PYDEP_DIR_FLAGS,dir_fd=dir_fd)
        except OSError:raise _NpmdepLimit('unreadable') from None
        try:_npmdep_walk(fd,f'{path}/{name}',depth+1,state,out,inside_project)
        finally:os.close(fd)


def _npmdep_root(path,walk,state,out):
    """Collect one fixed root. A root that cannot be fully searched is a not-accessible record at its path."""
    placeholder={'scope':'host','path':path,'source':NPMDEP_SOURCES[0] if not walk else NPMDEP_SOURCES[2],'accessible':False}
    try:mode=os.lstat(path).st_mode
    except FileNotFoundError:return
    except OSError:reason='unreadable'
    else:
        if stat.S_ISLNK(mode):reason='symlink'
        elif not stat.S_ISDIR(mode):reason='not_directory'
        elif time.monotonic()>state['deadline']:reason='time_budget'
        else:reason=None
    if reason is None:
        state['entries']=0
        try:
            fd=_npmdep_open_dir(path)
            try:
                if walk:_npmdep_walk(fd,path,0,state,out,False)
                else:
                    try:modules=os.lstat('node_modules',dir_fd=fd).st_mode
                    except FileNotFoundError:return
                    if stat.S_ISLNK(modules):raise _NpmdepLimit('symlink')
                    if not stat.S_ISDIR(modules):return
                    record=_npmdep_project(fd,path,True,state,False)
                    if record is not None:_npmdep_add(record,state,out)
            finally:os.close(fd)
            return
        except _NpmdepDeadline:reason='time_budget'
        except _NpmdepLimit as limit:
            if limit.reason=='project_limit':raise
            # The controller contract has no partial state for an unfinished
            # walk, so the root is reported as not accessible, never complete.
            reason=limit.reason
        except OSError:reason='unreadable'
    placeholder['reason']=reason
    _npmdep_add(placeholder,state,out)


def npm_dependencies():
    """Fixed read-only host npm lockfile listing for ``npm_dependency_inventory.normalize``.

    Application roots are walked without following symlinks, never entering
    ``node_modules`` or dot-directories, for directories holding a lockfile.
    Global prefixes are checked as one project directory each. Only the fields
    the contract reads cross the bridge. A root that is unreadable, or whose
    walk passes the time, depth or entry bound, is listed as a not-accessible
    project at the root path, so the controller reports it as a gap. Past the
    project bound one extra record is listed, so ``normalize`` reports the
    inventory as truncated.
    """
    state={'deadline':time.monotonic()+NPMDEP_SECONDS,'budget':NPMDEP_READ_BUDGET,'entries':0,'ids':set()}
    projects=[]
    try:
        for path in NPMDEP_APP_ROOTS:_npmdep_root(path,True,state,projects)
        for path in NPMDEP_GLOBAL_PREFIXES:_npmdep_root(path,False,state,projects)
    except _NpmdepLimit:
        pass
    return {'version':1,'collected_at':int(time.time()),'projects':projects,
            'truncated':len(projects)>NPMDEP_MAX_PROJECTS}


# Host Python distribution metadata (#2572, part of #336). Only these fixed system
# roots are searched; virtualenvs, user site-packages and container environments
# are not covered. Bounds mirror app/python_dependency_inventory, which the
# controller uses to validate this report; the collector never imports it.
PYDEP_ROOTS=('/usr/lib','/usr/lib64','/usr/local/lib')
PYDEP_INTERPRETER=re.compile(r'python3(?:\.[0-9]{1,3})?')
PYDEP_SITE_DIRS=('site-packages','dist-packages')
PYDEP_MAX_ENVIRONMENTS=64
PYDEP_MAX_DISTRIBUTIONS=4096
PYDEP_MAX_ROOT_ENTRIES=65536
PYDEP_MAX_ENV_ENTRIES=65536
PYDEP_METADATA_BYTES=65536
PYDEP_INSTALLER_BYTES=64
PYDEP_SECONDS=30
PYDEP_DIR_FLAGS=os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC
PYDEP_FILE_FLAGS=os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC


class _PydepDeadline(Exception):
    pass


def _pydep_read(dir_fd,name,limit):
    """Bytes of one regular file below dir_fd, never following a symlink; None if unreadable."""
    try:fd=os.open(name,PYDEP_FILE_FLAGS,dir_fd=dir_fd)
    except OSError:return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):return None
        chunks=[];size=0
        while size<limit:
            chunk=os.read(fd,min(65536,limit-size))
            if not chunk:break
            chunks.append(chunk);size+=len(chunk)
        return b''.join(chunks)
    except OSError:return None
    finally:os.close(fd)


def _pydep_header(data):
    """First Name and Version header values of core metadata; never guessed."""
    found={}
    if data is None:return None,None
    for line in data.decode('utf-8','replace').splitlines():
        if not line.strip():break
        if line[:1] in (' ','\t') or ':' not in line:continue
        key,value=line.split(':',1);key=key.strip().lower()
        if key in ('name','version') and key not in found:found[key]=value.strip()
    return found.get('name'),found.get('version')


def _pydep_distribution(env_fd,entry):
    name=entry.name
    if name.endswith('.dist-info') and entry.is_dir(follow_symlinks=False):
        fmt='dist-info';metadata='METADATA'
    elif name.endswith('.egg-info') and entry.is_dir(follow_symlinks=False):
        fmt='egg-info';metadata='PKG-INFO'
    elif name.endswith('.egg-info') and entry.is_file(follow_symlinks=False):
        fmt='egg-info';metadata=None
    else:return None
    installer=None
    if metadata is None:data=_pydep_read(env_fd,name,PYDEP_METADATA_BYTES)
    else:
        try:fd=os.open(name,PYDEP_DIR_FLAGS,dir_fd=env_fd)
        except OSError:data=None
        else:
            try:
                data=_pydep_read(fd,metadata,PYDEP_METADATA_BYTES)
                if fmt=='dist-info':
                    raw=_pydep_read(fd,'INSTALLER',PYDEP_INSTALLER_BYTES)
                    installer=raw.decode('utf-8','replace').strip() or None if raw else None
            finally:os.close(fd)
    dist_name,version=_pydep_header(data)
    # A missing or malformed header is passed on unchanged so the controller counts it.
    record={'name':dist_name,'version':version,'format':fmt}
    if installer is not None:record['installer']=installer
    return record


def _pydep_environment(path,deadline):
    env={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':False}
    fd=None
    try:
        for part in path.strip('/').split('/'):
            nxt=os.open(part if fd is not None else '/'+part,PYDEP_DIR_FLAGS,dir_fd=fd)
            if fd is not None:os.close(fd)
            fd=nxt
        distributions=[];examined=0
        with os.scandir(fd) as entries:
            for entry in entries:
                if time.monotonic()>deadline:raise _PydepDeadline()
                examined+=1
                # The controller contract has no partial state for an unfinished
                # listing, so it is reported as not accessible rather than complete.
                if examined>PYDEP_MAX_ENV_ENTRIES:
                    env['reason']='entry_limit';return env
                record=_pydep_distribution(fd,entry)
                if record is None:continue
                distributions.append(record)
                # One more than the controller bound lets it report truncation itself.
                if len(distributions)>PYDEP_MAX_DISTRIBUTIONS:break
    except OSError:
        env['reason']='unreadable';return env
    finally:
        if fd is not None:os.close(fd)
    distributions.sort(key=lambda item:(str(item['name']),str(item['version']),item['format']))
    env['accessible']=True;env['distributions']=distributions
    return env


def _pydep_candidates(deadline):
    """Fixed environment paths and their lstat modes; symlinks are never followed.

    Discovery shares the collection deadline. A root or interpreter directory
    left unvisited when it passes is returned as a ``time_budget`` gap, never
    silently dropped; an absent root seen before then is left out.
    """
    paths=[];unreadable=[]
    for index,root in enumerate(PYDEP_ROOTS):
        if time.monotonic()>deadline:
            unreadable.extend((left,'time_budget') for left in PYDEP_ROOTS[index:]);break
        try:
            if not stat.S_ISDIR(os.lstat(root).st_mode):continue
            names=[]
            with os.scandir(root) as entries:
                for count,entry in enumerate(entries):
                    if count>=PYDEP_MAX_ROOT_ENTRIES:unreadable.append((root,'entry_limit'));break
                    if time.monotonic()>deadline:raise _PydepDeadline()
                    if PYDEP_INTERPRETER.fullmatch(entry.name) and entry.is_dir(follow_symlinks=False):names.append(entry.name)
        except FileNotFoundError:continue
        except _PydepDeadline:
            unreadable.extend((left,'time_budget') for left in PYDEP_ROOTS[index:]);break
        except OSError:unreadable.append((root,'unreadable'));continue
        names=sorted(names)
        for position,name in enumerate(names):
            if time.monotonic()>deadline:
                unreadable.extend((f'{root}/{left}','time_budget') for left in names[position:])
                unreadable.extend((left,'time_budget') for left in PYDEP_ROOTS[index+1:])
                return paths,unreadable
            found={}
            for site in PYDEP_SITE_DIRS:
                path=f'{root}/{name}/{site}'
                try:mode=os.lstat(path).st_mode
                except FileNotFoundError:continue
                except OSError:unreadable.append((f'{root}/{name}','unreadable'));continue
                found[site]=mode
            for site,mode in found.items():
                path=f'{root}/{name}/{site}'
                if stat.S_ISLNK(mode):
                    # A bare link to its real sibling (Debian's site-packages -> dist-packages)
                    # is the same environment, already listed. Any other symlink is reported
                    # as not accessible and never followed.
                    try:target=os.readlink(path)
                    except OSError:target=None
                    if target in found and target!=site and stat.S_ISDIR(found[target]):continue
                paths.append((path,mode))
    return paths,unreadable


def python_dependencies():
    """Fixed read-only host Python distribution listing for ``python_dependency_inventory.normalize``.

    Only ``Name``/``Version`` core-metadata headers and the ``INSTALLER`` marker are
    read, with bounded bytes and no symlinks followed. Nothing is imported, executed,
    resolved or installed. Environments beyond the time budget are reported as not
    accessible rather than left out.

    Every gap is carried in ``environments`` so the contract reports it: an
    unreadable (or over-long) root or interpreter directory is a not-accessible
    host environment at that path, listed first, and an absent root is left out.
    Past the environment bound one extra not-accessible placeholder is listed, so
    ``normalize`` sees more than its bound and reports the inventory as truncated.
    """
    deadline=time.monotonic()+PYDEP_SECONDS
    report={'version':1,'collected_at':int(time.time()),'environments':[],'unreadable_roots':[],'truncated':False}
    candidates,unreadable=_pydep_candidates(deadline)
    # Inaccessible roots come first, then candidates; the combined list is capped,
    # with one not-accessible placeholder for the first path past the bound.
    entries=[(path,reason,None) for path,reason in sorted(dict(unreadable).items())]
    entries+=[(path,None,mode) for path,mode in candidates]
    overflow=None
    if len(entries)>PYDEP_MAX_ENVIRONMENTS:
        report['truncated']=True
        path=entries[PYDEP_MAX_ENVIRONMENTS][0]
        overflow={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':False,'reason':'environment_limit'}
        entries=entries[:PYDEP_MAX_ENVIRONMENTS]
    report['unreadable_roots']=[path for path,reason,_ in entries if reason is not None]
    for path,reason,mode in entries:
        if reason is not None:
            report['environments'].append({'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':False,'reason':reason})
            continue
        env={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':False}
        if stat.S_ISLNK(mode):env['reason']='symlink'
        elif not stat.S_ISDIR(mode):env['reason']='not_directory'
        elif time.monotonic()>deadline:env['reason']='time_budget'
        else:
            try:env=_pydep_environment(path,deadline)
            except _PydepDeadline:env['reason']='time_budget'
        report['environments'].append(env)
    if overflow is not None:report['environments'].append(overflow)
    return report
# Host JAR (Maven) archive metadata (#2677, part of #336). Only these fixed roots
# are walked; container filesystems and other paths are not covered. An archive
# is only opened as a ZIP to read its central directory and the embedded
# META-INF/maven/<groupId>/<artifactId>/pom.properties members. Nothing is
# extracted to disk, loaded, executed or resolved. Bounds mirror
# app/jar_dependency_inventory, which the controller uses to validate this
# report; the collector never imports it.
JARDEP_ROOTS=('/usr/share/java','/usr/local/share/java','/opt')
JARDEP_EXTENSIONS=('.jar','.war','.ear')
JARDEP_MAX_ROOTS=64
JARDEP_MAX_ARCHIVES=4096
JARDEP_MAX_POMS=512
JARDEP_MAX_NESTING=2
JARDEP_MAX_DEPTH=12
JARDEP_MAX_ROOT_ENTRIES=262144
JARDEP_MAX_ZIP_ENTRIES=65536
JARDEP_MAX_CENTRAL_BYTES=16*1024*1024
JARDEP_POM_BYTES=16384
JARDEP_NESTED_BYTES=32*1024*1024
JARDEP_INFLATE_BUDGET=256*1024*1024
JARDEP_SECONDS=30
JARDEP_POM_MEMBER=re.compile(r'META-INF/maven/[^/]+/[^/]+/pom\.properties')
JARDEP_PROPERTY=re.compile(r'([^=:\s]+)\s*[=:\s]\s*(.*)')
JARDEP_KEYS={'groupId':'group_id','artifactId':'artifact_id','version':'version'}


class _JardepDeadline(Exception):
    pass


class _JardepLimit(Exception):
    def __init__(self,reason):
        super().__init__(reason);self.reason=reason


def _jardep_properties(data):
    """``groupId``/``artifactId``/``version`` of one pom.properties; the last value wins, as in Java.

    Values are passed on unchanged, so a malformed one reaches the controller,
    which rejects and counts it. Nothing is inferred from the member path.
    """
    found={field:None for field in JARDEP_KEYS.values()}
    for line in data.decode('utf-8','replace').splitlines():
        line=line.strip()
        if not line or line[0] in '#!':continue
        match=JARDEP_PROPERTY.fullmatch(line)
        if match and match.group(1) in JARDEP_KEYS:found[JARDEP_KEYS[match.group(1)]]=match.group(2).strip()
    return found


def _jardep_entry_count(handle):
    """Central-directory entry count from the end record, or None for a non-ZIP or ZIP64 archive.

    It is read before ``zipfile`` builds its member list, so a huge central
    directory is refused without parsing it.
    """
    size=handle.seek(0,2)
    if size<22:return None
    tail_size=min(size,22+65535)
    handle.seek(size-tail_size);tail=handle.read(tail_size)
    at=len(tail)-22 if tail[-22:-18]==b'PK\x05\x06' else tail.rfind(b'PK\x05\x06')
    if at<0 or len(tail)-at<22:return None
    entries=int.from_bytes(tail[at+10:at+12],'little');central=int.from_bytes(tail[at+12:at+16],'little')
    if entries==0xFFFF or central==0xFFFFFFFF:return None
    if entries>JARDEP_MAX_ZIP_ENTRIES or central>JARDEP_MAX_CENTRAL_BYTES:return -1
    return entries


def _jardep_archive(path,handle,depth,state,out):
    """Append the record for one archive (and its nested archives) to ``out``.

    A corrupt, over-large or unsupported archive is ``readable: false``. Nested
    archives use the ``outer!/inner`` address and share one decompression budget.
    """
    record={'path':path,'readable':False}
    out.append(record)
    if len(out)>JARDEP_MAX_ARCHIVES:raise _JardepLimit('archive_limit')
    try:
        count=_jardep_entry_count(handle)
        if count is None or count<0:return
        handle.seek(0)
        archive=zipfile.ZipFile(handle)
        members=archive.infolist()
    except (OSError,EOFError,ValueError,RuntimeError,NotImplementedError,zipfile.BadZipFile):
        return
    poms=[];nested=[]
    for info in members:
        if time.monotonic()>state['deadline']:raise _JardepDeadline()
        name=info.filename
        if info.is_dir():continue
        if JARDEP_POM_MEMBER.fullmatch(name):
            # One more than the controller bound lets it report truncation itself.
            if len(poms)<=JARDEP_MAX_POMS:poms.append(info)
        elif depth<JARDEP_MAX_NESTING and name.lower().endswith(JARDEP_EXTENSIONS):
            nested.append(info)
    found=[]
    for info in poms:
        # An unreadable or over-large member still counts, as a record the controller rejects.
        unreadable={field:None for field in JARDEP_KEYS.values()}
        if info.file_size>JARDEP_POM_BYTES or state['budget']<JARDEP_POM_BYTES:
            found.append(unreadable);continue
        try:
            with archive.open(info) as member:data=member.read(JARDEP_POM_BYTES+1)
        except Exception:  # zlib, CRC, encryption and format errors in untrusted data
            found.append(unreadable);continue
        state['budget']-=len(data)
        found.append(unreadable if len(data)>JARDEP_POM_BYTES else _jardep_properties(data))
    record['readable']=True;record['poms']=found
    for info in sorted(nested,key=lambda item:item.filename):
        if time.monotonic()>state['deadline']:raise _JardepDeadline()
        inner=f'{path}!/{info.filename}'
        if info.file_size>JARDEP_NESTED_BYTES or info.file_size>state['budget']:
            out.append({'path':inner,'readable':False})
            if len(out)>JARDEP_MAX_ARCHIVES:raise _JardepLimit('archive_limit')
            continue
        try:
            with archive.open(info) as member:data=member.read(JARDEP_NESTED_BYTES+1)
        except Exception:  # zlib, CRC, encryption and format errors in untrusted data
            data=None
        if data is None or len(data)>JARDEP_NESTED_BYTES:
            out.append({'path':inner,'readable':False})
            if len(out)>JARDEP_MAX_ARCHIVES:raise _JardepLimit('archive_limit')
            continue
        state['budget']-=len(data)
        _jardep_archive(inner,io.BytesIO(data),depth+1,state,out)


def _jardep_open_dir(path):
    """A directory fd for an absolute path, refusing a symlink at every component."""
    fd=None
    try:
        for part in path.strip('/').split('/'):
            nxt=os.open(part if fd is not None else '/'+part,PYDEP_DIR_FLAGS,dir_fd=fd)
            if fd is not None:os.close(fd)
            fd=nxt
        return fd
    except BaseException:
        if fd is not None:os.close(fd)
        raise


def _jardep_walk(dir_fd,path,depth,state,out):
    with os.scandir(dir_fd) as listing:
        entries=[]
        for entry in listing:
            if time.monotonic()>state['deadline']:raise _JardepDeadline()
            state['entries']+=1
            if state['entries']>JARDEP_MAX_ROOT_ENTRIES:raise _JardepLimit('entry_limit')
            entries.append(entry)
    for entry in sorted(entries,key=lambda item:item.name):
        if time.monotonic()>state['deadline']:raise _JardepDeadline()
        name=entry.name;child=f'{path}/{name}'
        if entry.is_dir(follow_symlinks=False):
            if depth>=JARDEP_MAX_DEPTH:raise _JardepLimit('depth_limit')
            try:fd=os.open(name,PYDEP_DIR_FLAGS,dir_fd=dir_fd)
            except OSError:raise _JardepLimit('unreadable')
            try:_jardep_walk(fd,child,depth+1,state,out)
            finally:os.close(fd)
        elif entry.is_file(follow_symlinks=False) and name.lower().endswith(JARDEP_EXTENSIONS):
            try:fd=os.open(name,PYDEP_FILE_FLAGS,dir_fd=dir_fd)
            except OSError:
                out.append({'path':child,'readable':False})
                if len(out)>JARDEP_MAX_ARCHIVES:raise _JardepLimit('archive_limit')
                continue
            try:
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    os.close(fd);fd=None
                    out.append({'path':child,'readable':False})
                    if len(out)>JARDEP_MAX_ARCHIVES:raise _JardepLimit('archive_limit')
                    continue
                handle=os.fdopen(fd,'rb');fd=None
                with handle:_jardep_archive(child,handle,0,state,out)
            finally:
                if fd is not None:os.close(fd)


def _jardep_root(path,state):
    root={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':False}
    try:mode=os.lstat(path).st_mode
    except FileNotFoundError:return None
    except OSError:root['reason']='unreadable';return root
    if stat.S_ISLNK(mode):root['reason']='symlink';return root
    if not stat.S_ISDIR(mode):root['reason']='not_directory';return root
    if time.monotonic()>state['deadline']:root['reason']='time_budget';return root
    archives=[];state['entries']=0
    try:
        fd=_jardep_open_dir(path)
        try:_jardep_walk(fd,path,0,state,archives)
        finally:os.close(fd)
    except _JardepDeadline:
        root['reason']='time_budget';return root
    except _JardepLimit as limit:
        if limit.reason!='archive_limit':
            # The controller contract has no partial state for an unfinished walk,
            # so the root is reported as not accessible rather than complete.
            root['reason']=limit.reason;return root
    except OSError:
        root['reason']='unreadable';return root
    root['accessible']=True;root['archives']=archives
    return root


def jar_dependencies():
    """Fixed read-only host JAR listing for ``jar_dependency_inventory.normalize``.

    Present fixed roots are walked without following symlinks. Each ``.jar``,
    ``.war`` or ``.ear`` is read only as a ZIP, for its central directory and
    embedded ``pom.properties`` members, with bounded bytes. A root whose walk
    passes the time, depth or entry bound, or meets an unreadable directory, is
    reported as not accessible with a reason rather than as complete. Past the
    archive bound one extra record is listed, so ``normalize`` reports the root
    as truncated.
    """
    state={'deadline':time.monotonic()+JARDEP_SECONDS,'budget':JARDEP_INFLATE_BUDGET,'entries':0}
    report={'version':1,'collected_at':int(time.time()),'roots':[]}
    for path in JARDEP_ROOTS[:JARDEP_MAX_ROOTS]:
        root=_jardep_root(path,state)
        if root is not None:report['roots'].append(root)
    return report


FIRMWARE_BINARIES=('/usr/bin/fwupdmgr','/bin/fwupdmgr')
FIRMWARE_TIMEOUT=30
FIRMWARE_LIMIT=4_000_000
# Listing only: get-updates reads the cached catalog and --no-metadata-check stops
# it offering a refresh. No refresh, download, install or report upload command runs.
FIRMWARE_COMMANDS={'devices':('get-devices','--json'),'updates':('get-updates','--json','--no-metadata-check')}
# Public fields only: serials, instance IDs, URIs and every other provider field stay on
# the target. Names match fwupd JSON and what firmware_inventory.normalize_* reads.
FIRMWARE_DEVICE_TEXT=('DeviceId','Name','Vendor','Plugin','Version','VersionFormat','VersionLowest','ParentDeviceId','Branch')
FIRMWARE_DEVICE_LISTS=(('Guid',32),('Flags',64),('Problems',32),('Protocol',16))
FIRMWARE_RELEASE_TEXT=('ReleaseId','Protocol','Version','Summary','RemoteId','Remote','Branch','Urgency')
FIRMWARE_RELEASE_LISTS=(('Checksum',8),('Flags',64),('TrustFlags',64))
FIRMWARE_MAX_DEVICES=512
FIRMWARE_MAX_RELEASES=64
FIRMWARE_TEXT=256


def _firmware_fields(raw,text,lists):
    item={key:raw[key][:FIRMWARE_TEXT] for key in text if isinstance(raw.get(key),str)}
    for key,limit in lists:
        value=raw.get(key)
        if isinstance(value,str):value=[value]
        if isinstance(value,list):item[key]=[entry[:FIRMWARE_TEXT] for entry in value[:limit] if isinstance(entry,str)]
    return item


def firmware_release_details(raw):
    """Only catalog references and plain text. Never forward raw markup, links or arbitrary metadata."""
    result={}
    for key in ('BatteryThreshold','Size'):
        value=raw.get(key)
        if type(value) is int and 0<value<=(100 if key=='BatteryThreshold' else 2**53-1):result[key]=value
    issues=raw.get('Issues')
    if isinstance(issues,list) and len(issues)<=64:
        result['Issues']=[v for v in issues if isinstance(v,str)
            and re.fullmatch(r'[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9][A-Za-z0-9._:-]{0,47}',v)]
    # Do not expose descriptions from custom remotes or unverified updates.
    if raw.get('RemoteId')!='lvfs' or not any(isinstance(raw.get(k),list) and
            'trusted-metadata' in raw[k][:64] for k in ('Flags','TrustFlags')):
        return result
    for key in ('Description','UpdateMessage','DetachCaption'):
        text=raw.get(key)
        if not isinstance(text,str) or len(text)>4096:continue
        text=' '.join(re.sub(r'</?(?:p|ul|ol|li|em|strong|code)>',' ',text).split())
        if not text or re.search(r'[<>&@/\\]|(?i:\b(?:token|password|serial|secret|bearer)\b)',text):continue
        result[key]=text
    return result


def firmware_listing_in_bounds(rows, *, projecting=False):
    """Never shorten correlation keys or drop restrictions during projection."""
    def fits(row, keys, lists):
        # Projection would erase an invalid branch and imply the default branch.
        # Raw advisory analysis retains malformed evidence as an unknown result.
        if projecting and row.get('Branch') is not None and (
                not isinstance(row['Branch'],str) or not row['Branch'].strip()):return False
        for key in keys:
            value=row.get(key)
            if isinstance(value,str) and len(value)>FIRMWARE_TEXT:return False
        for key,limit in lists:
            values=row.get(key)
            if values is None:continue
            if isinstance(values,str):values=[values]
            if not isinstance(values,list) or len(values)>limit:return False
            if any(not isinstance(v,str) or len(v)>FIRMWARE_TEXT for v in values):return False
        return True

    for row in rows:
        if not fits(row,('DeviceId','ParentDeviceId','Plugin','Vendor','Version','VersionFormat','VersionLowest','Branch'),
                    FIRMWARE_DEVICE_LISTS):return False
        releases=row.get('Releases')
        if not isinstance(releases,list):continue  # handled as malformed by the device classifier
        if len(releases)>FIRMWARE_MAX_RELEASES:return False
        for release in releases:
            if isinstance(release,dict) and not fits(release,
                    ('ReleaseId','Version','Protocol','RemoteId','Remote','Branch'),FIRMWARE_RELEASE_LISTS):
                return False
    return True


def _firmware_project(payload):
    """Typed public-field projection of one fwupd listing, including nested releases."""
    devices=[]
    groups={}
    for raw in payload['Devices'][:FIRMWARE_MAX_DEVICES]:
        if not isinstance(raw,dict):continue
        device=_firmware_fields(raw,FIRMWARE_DEVICE_TEXT,FIRMWARE_DEVICE_LISTS)
        # Group numbers identify relationships inside this listing only.
        composite=raw.get('CompositeId')
        if isinstance(composite,str) and composite.strip() and len(composite)<=FIRMWARE_TEXT:
            device['CompositeGroup']=groups.setdefault(composite,len(groups)+1)
        if type(raw.get('UpdateState')) in (str,int):
            device['UpdateState']=str(raw['UpdateState'])[:32] if isinstance(raw['UpdateState'],str) else raw['UpdateState']
        releases=raw.get('Releases')
        if isinstance(releases,list) and len(releases)<=FIRMWARE_MAX_RELEASES and all(isinstance(r,dict) for r in releases):
            device['Releases']=[dict(_firmware_fields(release,FIRMWARE_RELEASE_TEXT,FIRMWARE_RELEASE_LISTS),
                **firmware_release_details(release),
                **({'InstallDuration':release['InstallDuration']} if type(release.get('InstallDuration')) is int else {}))
                for release in releases[:FIRMWARE_MAX_RELEASES] if isinstance(release,dict)]
        elif releases is not None:device['Releases']='malformed'
        devices.append(device)
    return {'Devices':devices}


def _firmware_failure(errors):
    text=errors.lower()
    if 'permission denied' in text or 'not authorized' in text or 'authorization' in text:return 'permission_denied'
    if 'failed to connect' in text or 'could not connect' in text or 'was not provided by any .service' in text or 'no such file or directory' in text:return 'daemon_unavailable'
    return 'failed'


def _firmware_context():
    """Fixed local probes before fwupd can activate the daemon. No catalog access."""
    context={'version':1}
    for path in ('/etc/os-release','/usr/lib/os-release'):
        try:
            if path=='/etc/os-release' and os.path.islink(path):
                if os.path.realpath(path)!='/usr/lib/os-release':break
                continue
            release=os_release(account_read(path,16384)[0].decode('utf-8'))
        except FileNotFoundError:continue
        except (ValueError,OSError):break
        for key in ('ID','VERSION_ID'):
            value=release.get(key,'')
            if re.fullmatch(r'[a-z0-9][a-z0-9._-]{0,47}',value):context[key.lower()]=value
        break
    arch=os.uname().machine
    if re.fullmatch(r'[a-zA-Z0-9_][-a-zA-Z0-9_]{0,31}',arch):context['architecture']=arch
    detect=audit_binary('systemd-detect-virt')
    if detect:
        for flag,label in (('--container','container'),('--vm','vm')):
            try:
                output,errors,code=bounded([detect,flag],timeout=2,limit=256,allowed_codes=(0,1),
                    return_status=True,stdin=subprocess.DEVNULL,env=dict(AUDIT_ENV))
            except (OSError,RuntimeError,ValueError,TimeoutError,subprocess.TimeoutExpired):break
            if errors:break
            if code==0 and output.strip()!='none' and re.fullmatch('[a-z0-9_-]+',output.strip()):
                context['environment']=label
                break
            if code!=1 or output.strip()!='none':break
        else:context['environment']='none_detected'
    units=audit_units(('fwupd.service',))
    if units and units[0]['Id']=='fwupd.service':
        unit=units[0]
        if unit['LoadState'] in ('masked','not-found'):context['service']=unit['LoadState']
        elif unit['LoadState']=='loaded' and unit['ActiveState'] in ('active','inactive','failed','activating','deactivating'):
            context['service']=unit['ActiveState']
    return context


def _firmware_section(binary,kind):
    """Run one fixed listing; return its status, exit code and projected public payload."""
    env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
    try:out,err,code=bounded([binary,*FIRMWARE_COMMANDS[kind]],timeout=FIRMWARE_TIMEOUT,limit=FIRMWARE_LIMIT,env=env,
        allowed_codes=tuple(range(256)),return_status=True,stdin=subprocess.DEVNULL)
    except (TimeoutError,subprocess.TimeoutExpired):return {'status':'timeout','exit_code':None,'payload':None}
    except RuntimeError as error:return {'status':'output_limit' if 'exceeded' in str(error) else 'failed','exit_code':None,'payload':None}
    except OSError:return {'status':'failed','exit_code':None,'payload':None}
    # fwupdmgr exits 2 ("nothing to do") when no update applies; that is still a listing.
    try:payload=json.loads(out) if out.strip() else None
    except (ValueError,RecursionError):
        if code==0 or (kind=='updates' and code==2):return {'status':'invalid_json','exit_code':code,'payload':None}
        payload=None
    if isinstance(payload,dict) and 'Error' in payload:
        error=payload['Error']
        message=error.get('Message') if isinstance(error,dict) else None
        return {'status':_firmware_failure(message if isinstance(message,str) else err),'exit_code':code,'payload':None}
    if code!=0 and not (kind=='updates' and code==2):return {'status':_firmware_failure(err),'exit_code':code,'payload':None}
    if not out.strip():return {'status':'nothing_to_do' if code==2 else 'empty_output','exit_code':code,'payload':None}
    if not isinstance(payload,dict) or not isinstance(payload.get('Devices'),list):
        return {'status':'malformed_output','exit_code':code,'payload':None}
    if len(payload['Devices'])>FIRMWARE_MAX_DEVICES:
        return {'status':'output_limit','exit_code':code,'payload':None}
    if any(not isinstance(row,dict) for row in payload['Devices']):
        return {'status':'malformed_output','exit_code':code,'payload':None}
    if not firmware_listing_in_bounds(payload['Devices'],projecting=True):
        return {'status':'malformed_output','exit_code':code,'payload':None}
    return {'status':'ok','exit_code':code,'payload':_firmware_project(payload)}


def _firmware_json(args):
    try:
        out,_,code=bounded(args,timeout=3,limit=131072,env=dict(AUDIT_ENV),
            allowed_codes=tuple(range(256)),return_status=True,stdin=subprocess.DEVNULL)
        if code:return {}
        data=json.loads(out)
        return data if isinstance(data,dict) and 'Error' not in data else {}
    except (OSError,RuntimeError,ValueError,TimeoutError,subprocess.TimeoutExpired,RecursionError):
        return {}


def _firmware_runtime(binary):
    """Independent metadata probes. Never infer a daemon version from a library."""
    result={'version':1}
    versions=_firmware_json([binary,'--version','--json']).get('Versions')
    if isinstance(versions,list) and len(versions)<=128:
        for kind in ('compile','runtime'):
            values=[row.get('Version') for row in versions if isinstance(row,dict)
                    and row.get('Type')==kind and row.get('AppstreamId')=='org.freedesktop.fwupd']
            if len(values)==1:result[kind]=values[0]
    bus=audit_binary('busctl')
    if bus:
        reply=_firmware_json([bus,'--system','--json=short','--auto-start=no','get-property',
                              'org.freedesktop.fwupd','/','org.freedesktop.fwupd','DaemonVersion'])
        if reply.get('type')=='s':result['daemon']=reply.get('data')
    for key in ('compile','runtime','daemon'):
        value=result.get(key)
        if not isinstance(value,str) or not re.fullmatch(r'[0-9][0-9A-Za-z._+~-]{0,47}',value):
            result.pop(key,None)
    rows=_firmware_json([binary,'get-plugins','--json']).get('Plugins')
    if isinstance(rows,list) and len(rows)<=512:
        plugins={}
        for row in rows:
            if not isinstance(row,dict):break
            name,flags=row.get('Name'),row.get('Flags')
            if not isinstance(name,str) or not re.fullmatch('[a-zA-Z0-9_-]{1,80}',name) or name in plugins:break
            if not isinstance(flags,list) or len(flags)>32:break
            if not all(isinstance(f,str) and re.fullmatch('[a-z0-9_-]{1,64}',f) for f in flags):break
            plugins[name]=flags
        else:result['plugins']=plugins
    return result


def firmware_catalog_fields(rows):
    """Retain bounded source settings only. Never export endpoints or paths."""
    if not isinstance(rows,list) or len(rows)>128:return None
    result=[]
    for row in rows:
        if not isinstance(row,dict):return None
        key=row.get('Id')
        if not isinstance(key,str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,127}',key):return None
        if type(row.get('Enabled')) is not bool or row.get('Kind') not in ('download','directory','local'):return None
        item={k:row[k] for k in ('Id','Kind','Enabled')}
        for field in ('ApprovalRequired','AutomaticReports','AutomaticSecurityReports'):
            if type(row.get(field)) is bool:item[field]=row[field]
        if row.get('KeyringKind') in ('jcat','gpg','pkcs7','none'):
            item['KeyringKind']=row['KeyringKind']
        elif 'KeyringKind' not in row:
            # Newer fwupd versions omit the keyring. Reduce signature locations
            # to a format hint on the endpoint before sending the observation.
            from urllib.parse import urlsplit
            for field in ('MetadataUriSig','FilenameCacheSig'):
                value=row.get(field)
                if isinstance(value,str) and len(value)<=4096:
                    try:
                        if urlsplit(value).path.endswith('.jcat'):
                            item['KeyringKind']='jcat'
                            break
                    except ValueError:
                        continue
        if type(row.get('Mtime')) is int and -1<=row['Mtime']<2**64:item['Mtime']=row['Mtime']
        result.append(item)
    return result


def _firmware_pending(row):
    state=row.get('UpdateState')
    return type(state) in (int,str) and state in (1,4,'pending','needs-reboot')


def firmware_staged_records(devices,history):
    """Correlate only unique pending devices. Never copy a history row or infer from offers."""
    if not isinstance(history,list) or len(history)>FIRMWARE_MAX_DEVICES:return None
    indexed={}
    for row in history:
        if not isinstance(row,dict) or not isinstance(row.get('DeviceId'),str):return None
        key=row['DeviceId']
        indexed[key]=None if key in indexed else row
    matches=[]
    ids=[row.get('DeviceId') for row in devices]
    for current in devices:
        key=current.get('DeviceId')
        if not isinstance(key,str) or not key or ids.count(key)!=1 or not _firmware_pending(current):continue
        past=indexed.get(key)
        if not past or not _firmware_pending(past) or past['UpdateState']!=current['UpdateState']:continue
        if any(not isinstance(current.get(k),str) or not current[k] or past.get(k)!=current[k]
               for k in ('Version','Plugin')):continue
        guids=current.get('Guid')
        previous=past.get('Guid')
        if not all(isinstance(group,list) and 0<len(group)<=32 and
                   all(isinstance(g,str) and 0<len(g)<=256 for g in group) for group in (guids,previous)):continue
        if set(guids)!=set(previous):continue
        offers=past.get('Releases')
        if not isinstance(offers,list) or len(offers)!=1 or not isinstance(offers[0],dict):continue
        version=offers[0].get('Version')
        if not isinstance(version,str) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9._+~-]{0,127}',version):continue
        matches.append({k:current[k] for k in ('DeviceId','Version','Plugin','Guid','UpdateState')}
                       | {'Releases':[{'Version':version}]})
    return matches


def firmware_security_fields(data):
    """Keep current HSI attributes only. No events, serials, GUIDs, URIs or firmware settings."""
    keys=[key for key in ('SecurityAttributes','HostSecurityAttributes') if key in data]
    if len(keys)!=1:return None
    rows=data[keys[0]]
    if not isinstance(rows,list) or len(rows)>256:return None
    result=[]
    seen=set()
    for row in rows:
        if not isinstance(row,dict):return None
        key=row.get('AppstreamId')
        if not isinstance(key,str) or not re.fullmatch(r'org\.fwupd\.hsi\.[a-zA-Z0-9._-]{1,230}',key) or key in seen:return None
        seen.add(key)
        record={'AppstreamId':key}
        for field,limit in (('Name',256),('Plugin',64),('HsiResult',64),('HsiResultSuccess',64),('Version',64)):
            if field not in row:continue
            value=row[field]
            if not isinstance(value,str) or len(value)>limit or not value.isprintable():return None
            record[field]=value
        for field in ('Created','HsiLevel'):
            if field in row:
                value=row[field]
                if type(value) is not int or not 0<=value<=2**53-1:return None
                record[field]=value
        flags=row.get('Flags',[])
        if not isinstance(flags,list) or len(flags)>32 or not all(
                isinstance(f,str) and re.fullmatch('[a-z0-9_-]{1,64}',f) for f in flags):return None
        if 'success' in flags and 'missing-data' in flags:return None
        record['Flags']=flags
        result.append(record)
    return {'SecurityAttributes':result}


def firmware_bios_fields(data):
    """Keep bounded identifiers and typed values only. Never project free text."""
    rows=data.get('BiosSettings') if isinstance(data,dict) else None
    if not isinstance(rows,list):return {}
    result=[]
    secret=re.compile(r'pass(?:word|wd|phrase)|secret|token|key|recovery|credential|pin\b|serial|asset.?tag|psid|uuid|certificate',re.I)
    for row in rows[:513]:
        item={}
        result.append(item)
        if not isinstance(row,dict):continue
        identifiers=('Name','BiosSettingId','AppstreamId')
        if any(k in row and (not isinstance(row[k],str) or not 0<len(row[k])<=256 or not row[k].isprintable())
               for k in identifiers):continue
        item.update({k:row[k] for k in identifiers if k in row})
        if 'Name' not in item:continue
        if type(row.get('BiosSettingReadOnly')) is bool:item['BiosSettingReadOnly']=row['BiosSettingReadOnly']
        kind=row.get('BiosSettingType')
        if type(kind) is int:item['BiosSettingType']=kind
        if any(secret.search(row.get(k,'')) for k in identifiers):continue
        value=row.get('BiosSettingCurrentValue')
        if item['Name']=='pending_reboot':
            if value in ('0','1'):item['BiosSettingCurrentValue']=value
            continue
        if type(kind) is not int:continue
        if kind in (2,3):
            for k in ('BiosSettingLowerBound','BiosSettingUpperBound','BiosSettingScalarIncrement'):
                if type(row.get(k)) is int and 0<=row[k]<2**64:item[k]=row[k]
        if kind==2 and isinstance(value,str) and re.fullmatch(r'(?:0x[0-9A-Fa-f]{1,16}|[0-9]{1,20})',value):
            item['BiosSettingCurrentValue']=value
        if kind==1:
            options=row.get('BiosSettingPossibleValues')
            if isinstance(options,list) and 0<len(options)<=128 and all(
                    isinstance(v,str) and 0<len(v)<=128 and v.isprintable() for v in options):
                item['BiosSettingPossibleValues']=options
                if value in options:item['BiosSettingCurrentValue']=value
    return {'BiosSettings':result}


def firmware_bios():
    binary=next((name for name in FIRMWARE_BINARIES if Path(name).is_file()),None)
    report={'version':1,'observed_at':time.time(),'tool_present':bool(binary)}
    if not binary:return report
    command=[binary,'get-bios-settings','--json','--no-unreported-check','--no-metadata-check','--no-authenticate']
    try:
        out,err,code=bounded(command,timeout=FIRMWARE_TIMEOUT,limit=1048576,env=dict(AUDIT_ENV),
            allowed_codes=tuple(range(256)),return_status=True,stdin=subprocess.DEVNULL)
    except (TimeoutError,subprocess.TimeoutExpired,OSError,RuntimeError):return report
    report['exit_code']=code
    if code:
        message=(err+' '+out).lower()
        report['permission_denied']=any(x in message for x in ('permission denied','not authorized','not authorised',
            'polkit','authentication is required','access denied','operation not permitted'))
        report['unsupported']=any(x in message for x in ("doesn't support firmware settings",'does not support firmware settings'))
        return report
    try:data=json.loads(out)
    except (ValueError,RecursionError):return report
    if isinstance(data,dict) and 'Error' not in data:report['payload']=firmware_bios_fields(data)
    return report


def firmware_security():
    """Explicit read with all repair, authentication and reporting prompts disabled."""
    binary=next((name for name in FIRMWARE_BINARIES if Path(name).is_file()),None)
    report={'version':1,'observed_at':time.time(),'tool_present':bool(binary)}
    if not binary:return report
    command=[binary,'security','--json','--no-security-fix','--no-unreported-check','--no-metadata-check','--no-authenticate']
    try:
        out,err,code=bounded(command,timeout=FIRMWARE_TIMEOUT,limit=1048576,env=dict(AUDIT_ENV),
            allowed_codes=tuple(range(256)),return_status=True,stdin=subprocess.DEVNULL)
    except (TimeoutError,subprocess.TimeoutExpired):return {**report,'failure':'timeout'}
    except (OSError,RuntimeError):return {**report,'failure':'failed'}
    report['exit_code']=code
    try:data=json.loads(out)
    except (ValueError,RecursionError):data=None
    if code or not isinstance(data,dict) or 'Error' in data:
        message=(err+' '+out).lower()
        report['permission_denied']=any(x in message for x in ('permission denied','not authorized','not authorised',
            'polkit','authentication is required','access denied','operation not permitted'))
        return {**report,'failure':'failed'}
    report['payload']=firmware_security_fields(data) or {}
    bus=audit_binary('busctl')
    if bus:
        for prop,key,pattern in [('DaemonVersion','fwupd_version',r'v?[0-9]+(?:\.[0-9]+){1,3}'),
                                 ('HostSecurityId','hsi',r'HSI:[0-9A-Za-z!UA*:._() -]+')]:
            reply=_firmware_json([bus,'--system','--json=short','--auto-start=no','get-property',
                                  'org.freedesktop.fwupd','/','org.freedesktop.fwupd',prop])
            value=reply.get('data')
            if reply.get('type')=='s' and isinstance(value,str) and len(value)<=96 and re.fullmatch(pattern,value):
                report[key]=value
    return report


def firmware_inventory(*,passive=False):
    """Fixed read-only fwupd listing for ``firmware_collection.summarize`` (#1959).

    Device, cached update, version and plugin listings do not refresh metadata.
    Nothing is downloaded, staged or installed. Only allowlisted public fields leave the target.
    """
    report={'version':1,'collected_at':time.time(),'tool_present':False,'devices':None,'updates':None}
    report['context']=_firmware_context()
    binary=next((name for name in FIRMWARE_BINARIES if Path(name).is_file()),None)
    if binary is None:return report
    report['tool_present']=True
    if passive and report['context'].get('service')!='active':
        report['devices']={'status':'service_not_active','exit_code':None,'payload':None}
        return report
    report['devices']=_firmware_section(binary,'devices')
    # Updates are only meaningful for a device list the target actually produced.
    if report['devices']['status']=='ok':
        report['advisory_branches']=True
        report['updates']=_firmware_section(binary,'updates')
        report['runtime']=_firmware_runtime(binary)
        remotes=_firmware_json([binary,'get-remotes','--json'])
        report['catalogs']=firmware_catalog_fields(remotes.get('Remotes'))
        devices=report['devices']['payload']['Devices']
        if any(_firmware_pending(row) for row in devices):
            history=_firmware_json([binary,'get-history','--json']).get('Devices')
            report['pending_history']=firmware_staged_records(devices,history)
    return report
def rpm_backend():
    return not Path('/var/lib/dpkg/status').exists()

def rpm_module():
    return managed('rpm_support')

def repo_path(name):
    if rpm_backend():
        if not rpm_module().source_path(name):raise ValueError('Invalid RPM source path')
        return Path(name)
    if name == '/etc/apt/sources.list': return Path(name)
    if not re.fullmatch(r'/etc/apt/sources\.list\.d/[A-Za-z0-9_.-]+\.(list|sources)',name): raise ValueError('Invalid source path')
    return Path(name)

def process_evidence(req):
    path=req.get('executable','');expected=req.get('sha256','')
    expected_uid=req.get('uid')
    observed=req.get('process_identity')
    checks=req.get('checks',[])
    if not isinstance(path,str) or not path.startswith('/') or len(path)>4096 or not re.fullmatch('[a-f0-9]{64}',expected):
        raise ValueError('Invalid executable identity')
    if not isinstance(checks,list) or not set(checks)<={'package','service','executable'}: raise ValueError('Invalid evidence checks')
    if expected_uid is not None and (not isinstance(expected_uid,str) or not re.fullmatch('[0-9]{1,20}',expected_uid)):
        raise ValueError('Invalid observed account identity')
    agent=managed('agent')
    if observed is not None:observed=agent.triage_observation_identity(observed)
    result={'version':2,'identity_verified':False,'checks':checks,
        'coverage':{'cache_eligible':False,'scope':'recorded_process_identity' if observed is not None else 'one_current_matching_executable',
                    'gaps':['no_stable_matching_process']}}
    deadline=time.monotonic()+10;overall_deadline=time.monotonic()+80
    root=agent.response_proc_root()
    try:
        names=[str(observed['pid'])] if observed is not None else os.listdir(root)
        for index,name in enumerate(names):
            if time.monotonic()>deadline or index>=4096:
                result['coverage']['gaps'].append('process_search_budget_exceeded');break
            if not name.isdigit():continue
            directory=None
            try:
                directory=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
                if os.readlink('exe',dir_fd=directory)!=path:continue
                before,context=agent.triage_process_context(directory,int(name),path,expected,deadline,observed)
                if expected_uid is not None and before['credentials']['Uid'][1]!=expected_uid:continue
                candidate={'version':2,'identity_verified':True,'checks':checks,'context':context,
                    'coverage':context['coverage']}
                if 'executable' in checks:
                    candidate['executable']={**context['executable'],'status':[
                        key+':\t'+'\t'.join(context['credentials'][key]) for key in ('Uid','Gid','CapEff','NoNewPrivs','Seccomp')]}
                if 'package' in checks:
                    try:candidate['package']=run((['rpm','-qf','--',path] if rpm_backend() else ['dpkg-query','-S','--',path]),timeout=15)[:8000]
                    except RuntimeError:candidate['package']='No installed package ownership found'
                if 'service' in checks:
                    units=re.findall(r'(?:^|/)([A-Za-z0-9_.@:-]+\.service)(?:/|$)',before['cgroup'].decode(errors='replace'),re.M)
                    candidate['service']=[]
                    for unit in sorted(set(units))[:3]:
                        candidate['service'].append(run(['systemctl','show',unit,'--property=Id,LoadState,ActiveState,SubState,FragmentPath,User,Group,NoNewPrivileges,ProtectSystem'],timeout=15)[:8000])
                # Package/service reads can outlast the hash budget. Recheck the
                # same descriptor after them; never return a mixed-PID result.
                final,fresh=agent.triage_process_context(directory,int(name),path,expected,min(overall_deadline,time.monotonic()+10),observed)
                if before!=final or context!=fresh:
                    raise ValueError('Process changed during follow-up collection')
                return candidate
            except (OSError,ValueError,UnicodeError):
                result['unverified_processes']=result.get('unverified_processes',0)+1
            finally:
                if directory is not None:os.close(directory)
    finally:os.close(root)
    result['reason']=('The recorded process identity is no longer running or its path, bytes, account or context changed' if observed is not None else
        'No stable running process matches the recorded executable path and SHA-256; identity or context is unavailable, changed, or outside the collection budget')
    return result

PACKAGE_OWNER_LIMIT=512
_MERGED_PREFIXES=('/bin/','/sbin/','/lib/','/lib32/','/lib64/','/libx32/')


def _owner_aliases(path):
    """The path itself, then its merged-/usr alias (dpkg may record either)."""
    if path.startswith('/usr/') and path[4:].startswith(_MERGED_PREFIXES):return [path,path[4:]]
    if path.startswith(_MERGED_PREFIXES):return [path,'/usr'+path]
    return [path]


def _dpkg_owner(path):
    for candidate in _owner_aliases(path):
        out,err,code=bounded(['dpkg-query','-S','--',candidate],timeout=10,limit=64000,allowed_codes=(0,1),return_status=True)
        lines=[line for line in out.splitlines() if line.strip()]
        if code or not lines:continue
        # Diversions or several owners make ownership ambiguous: no hint.
        if len(lines)!=1 or lines[0].startswith(('diversion by','local diversion')):return None
        owners,separator,owned=lines[0].rpartition(': ')
        if not separator or owned!=candidate or ',' in owners:return None
        out,err,code=bounded(['dpkg-query','-W','-f','${Package}\t${Version}\t${Architecture}\t${db:Status-Abbrev}\n','--',owners],
                             timeout=10,limit=8000,allowed_codes=(0,1),return_status=True)
        rows=[line.split('\t') for line in out.splitlines() if line.strip()]
        if code or len(rows)!=1 or len(rows[0])!=4 or rows[0][3].strip()!='ii':return None
        package,version,architecture,_=rows[0]
        return {'package':package,'version':version,'architecture':architecture,'path':candidate}
    return None


def _rpm_owner(path):
    for candidate in _owner_aliases(path):
        out,err,code=bounded(['rpm','--noplugins','-q','-f','--qf','%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{ARCH}\n','--',candidate],
                             timeout=10,limit=8000,allowed_codes=(0,1),return_status=True)
        rows=[line.split('\t') for line in out.splitlines() if line.strip()]
        if code or not rows:continue
        if len(rows)!=1 or len(rows[0])!=3:return None
        package,version,architecture=rows[0]
        return {'package':package,'version':version,'architecture':architecture,'path':candidate}
    return None


def package_owners(paths):
    """Read-only package-database ownership hints for recorded file paths.

    The answer is an untrusted hint: the controller only accepts a file as
    verified when its recorded SHA-256 equals bytes it authenticated itself
    from the server's signed repositories."""
    if not isinstance(paths,list) or not paths or len(paths)>PACKAGE_OWNER_LIMIT:raise ValueError('Invalid package owner request')
    for path in paths:
        if not isinstance(path,str) or not path.startswith('/') or len(path)>4095 or any(ord(c)<32 for c in path) or '/../' in path+'/':
            raise ValueError('Invalid package owner path')
    rpm=rpm_backend();owner=_rpm_owner if rpm else _dpkg_owner
    deadline=time.monotonic()+90;owners={};incomplete=False
    for path in dict.fromkeys(paths):
        if time.monotonic()>deadline:incomplete=True;break
        try:owners[path]=owner(path)
        except (OSError,RuntimeError,TimeoutError,ValueError,subprocess.TimeoutExpired):owners[path]=None
    return {'version':1,'backend':'rpm' if rpm else 'dpkg','owners':owners,'incomplete':incomplete}


ROLLBACK_ADAPTER=Path('/etc/mrpatchy/rollback')


def rollback_adapter_error(info):
    if stat.S_ISLNK(info.st_mode):
        return 'symlink'
    if not stat.S_ISREG(info.st_mode):
        return 'not_regular'
    if info.st_uid != 0:
        return 'owner'
    if info.st_mode & 0o022:
        return 'writable'
    if not info.st_mode & stat.S_IXUSR:
        return 'not_executable'
    return None


def rollback_adapter_status():
    try:
        return rollback_adapter_error(ROLLBACK_ADAPTER.lstat())
    except FileNotFoundError:
        return 'missing'
    except OSError:
        return 'unavailable'


def recovery_hook(operation,identifier):
    hook=ROLLBACK_ADAPTER
    if rollback_adapter_error(hook.lstat()):
        raise ValueError('Rollback adapter must be a root-owned, non-writable executable')
    if operation not in ('snapshot','rollback','probe') or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,100}',identifier):raise ValueError('Invalid recovery operation')
    output,_diagnostics=bounded(
        [str(hook),operation,identifier],timeout=1800,
        env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'})
    if len(output.encode())>20_000:raise ValueError('Rollback adapter response exceeds 20 KB')
    try:result=json.loads(output)
    except json.JSONDecodeError:raise ValueError('Invalid rollback adapter response') from None
    if not isinstance(result,dict):raise ValueError('Invalid rollback adapter response')
    return result

def transaction_path(job):
    if not isinstance(job,str) or not re.fullmatch(r'[a-f0-9-]{36}',job):raise ValueError('A durable job ID is required')
    directory=ROOT/'transactions';directory.mkdir(mode=0o700,exist_ok=True)
    return directory/(job+'.json')


BOOT_ID_PATH=Path('/proc/sys/kernel/random/boot_id')
BOOT_ID_PATTERN=r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}'
RPM_REBOOT_MARKER=ROOT/'rpm-reboot-required'


def valid_boot_id(value):
    """True only for the kernel's lowercase UUID boot identity; the one shared format check."""
    return isinstance(value,str) and re.fullmatch(BOOT_ID_PATTERN,value) is not None


def boot_id(path=BOOT_ID_PATH):
    """The one validated boot-identity reader for the bridge, agent, release and RPM helpers."""
    value=Path(path).read_text()[:100].strip()
    if not valid_boot_id(value):raise ValueError('Boot identity unavailable')
    return value


OS_RELEASE_ESCAPE=re.compile(r'\\([\\$"`])')


def os_release(text):
    """The one os-release(5) reader for the target release and RPM helpers.

    Blank and comment lines are skipped, and keys and values are trimmed. A value wrapped in one
    matching pair of double or single quotes loses that pair, and inside double quotes the shell
    escapes for backslash, dollar, double quote and backtick are undone. A mismatched or
    unterminated quote is kept verbatim, so it can never equal a reviewed ID or VERSION_ID.
    A later assignment overrides an earlier one, as when the file is sourced."""
    result={}
    for line in text.splitlines():
        if '=' not in line or line.lstrip().startswith('#'):continue
        key,value=line.split('=',1);value=value.strip()
        if len(value)>=2 and value[0]==value[-1] and value[0] in '"\'':
            quote,value=value[0],value[1:-1]
            if quote=='"':value=OS_RELEASE_ESCAPE.sub(r'\1',value)
        result[key.strip()]=value
    return result


def rpm_reboot_marker_current(marker=RPM_REBOOT_MARKER,boot=BOOT_ID_PATH):
    """True when the RPM reboot marker names the current validated boot.

    The marker is opened without following symlinks and read only up to 200 bytes from a
    regular file, so a replaced marker cannot point the root bridge at a device or a huge file.
    A missing, irregular, oversized or unreadable marker is False. A malformed current boot
    identity raises ValueError, as boot_id() does, so callers keep their fail-closed handling."""
    try:fd=os.open(str(marker),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|getattr(os,'O_CLOEXEC',0))
    except OSError:return False
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size>=200:return False
        recorded=os.read(fd,200).decode('ascii','replace').strip()
    except OSError:return False
    finally:os.close(fd)
    return valid_boot_id(recorded) and recorded==boot_id(boot)


def schedule_reboot(journal,state,rollback=False):
    # Persist intent before the side effect. If submission is interrupted or
    # ambiguous, the journal cannot be mistaken for a completed transaction.
    prefix='rollback_reboot' if rollback else 'reboot'
    state['state']=prefix+'_pending';state['boot_before']=boot_id()
    atomic(journal,json.dumps(state).encode())
    run(['systemd-run','--unit=mrpatchy-'+prefix.replace('_','-')+'-'+state['job'],
         '--on-active=10s','/usr/bin/systemctl','reboot'],timeout=15)
    state['state']=prefix+'_scheduled';atomic(journal,json.dumps(state).encode())
    return {**state.get('result',{}),'outcome':'rollback_pending' if rollback else 'reboot_pending',
            'reboot_scheduled':True,'boot_before':state['boot_before']}


PATCH_CONFIG_ROOT=Path('/etc')


def patch_evidence():
    """Content/metadata only: no configuration plaintext crosses the SSH boundary."""
    agent=managed('agent');release=managed('release')
    inv=handle({'action':'inventory'})
    if rpm_backend():run(['rpm','--verifydb'],timeout=60)
    elif run(['dpkg','--audit'],timeout=60).strip():raise ValueError('Package state must be clean before recovery verification')
    services=release.service_inventory(run(['systemctl','list-units','--type=service','--state=running','--no-legend','--plain'],timeout=30))
    health=handle({'action':'health'})
    if health.get('failed_units') or not health.get('collector_active'):raise ValueError('Service health must be clean before recovery verification')
    names=(set() if rpm_backend() else set(release.conffiles(inv['status']))) | set(AGENT_FILES)
    deadline=time.monotonic()+30
    def walk_error(error):raise error
    for directory,dirs,files in os.walk(PATCH_CONFIG_ROOT,followlinks=False,onerror=walk_error):
        names.update(str(Path(directory)/name) for name in dirs+files)
        if len(names)>10000 or time.monotonic()>deadline:raise ValueError('Configuration recovery manifest exceeds capture budget')
    configs={};cache={}
    for name in sorted(names):
        if time.monotonic()>deadline:raise ValueError('Configuration recovery manifest exceeds capture budget')
        path=Path(name)
        try:info=path.lstat()
        except FileNotFoundError:
            configs[name]={'missing':True};continue
        entry={'mode':info.st_mode,'uid':info.st_uid,'gid':info.st_gid}
        if stat.S_ISLNK(info.st_mode):entry['link']=os.readlink(path)
        elif stat.S_ISREG(info.st_mode):entry['sha256']=agent.hash_artifact(path,cache,expected=(info.st_dev,info.st_ino),deadline=deadline)
        elif not stat.S_ISDIR(info.st_mode):raise ValueError('Unsupported configuration file type: '+name)
        configs[name]=entry
    result={'version':1,'inventory_hash':release.fingerprint(inv),'configs':configs,'services':services}
    if len(json.dumps(result).encode())>3_000_000:raise ValueError('Configuration recovery manifest is too large')
    return result


def verify_patch_original(original):
    if not isinstance(original,dict) or original.get('version')!=1 or not original.get('configs'):
        raise ValueError('Original patch recovery evidence is missing; reconcile target state')
    current=patch_evidence()
    if any(current.get(key)!=original.get(key) for key in ('inventory_hash','configs')):
        raise ValueError('Original packages, repositories, trust or configurations were not restored')
    if not set(original.get('services',[]))<=set(current['services']):
        raise ValueError('Previously running services were not restored')
    return {'outcome':'rolled_back','original_state_verified':True,'boot_after':boot_id()}


def rollback_transaction(journal,state):
    if not state.get('snapshot') or not state['policy'].get('rollback'):
        raise RuntimeError('No approved snapshot rollback is available; reconcile target state')
    state['state']='rollback_pending';atomic(journal,json.dumps(state).encode())
    recovery=recovery_hook('rollback',state['snapshot'])
    state['rollback']=recovery;state['state']='rollback_prepared'
    state['result']={'outcome':'rollback_pending','patch_error':state.get('error','Post-reboot health failed'),'rollback':recovery}
    atomic(journal,json.dumps(state).encode())
    if recovery.get('reboot_required'):
        if not state['policy'].get('reboot'):
            raise RuntimeError('Rollback prepared; reboot required but policy forbids automatic reboot')
        return schedule_reboot(journal,state,rollback=True)
    health=handle({'action':'health'})
    if health['failed_units'] or not health['collector_active']:
        raise RuntimeError('Rollback health could not be verified; reconcile target state')
    verified=verify_patch_original(state.get('original'))
    state['state']='rolled_back';state['result'].update(**verified,health=health)
    atomic(journal,json.dumps(state).encode());return state['result']


def complete_recovery(req):
    journal=transaction_path(req.get('job_id'));state=json.loads(journal.read_text())
    if state['state'] in ('complete','rolled_back'):return state['result']
    if state['state'] not in ('reboot_pending','reboot_scheduled','rollback_reboot_pending','rollback_reboot_scheduled'):
        raise RuntimeError('Recovery has no recorded reboot intent')
    if boot_id()==state['boot_before']:raise RuntimeError('Target has not rebooted yet')
    health=handle({'action':'health'})
    if health['failed_units'] or not health['collector_active']:raise RuntimeError('Post-reboot health is not ready')
    rolled_back=state['state'].startswith('rollback_')
    if rolled_back:state['result'].update(verify_patch_original(state.get('original')))
    state['state']='rolled_back' if rolled_back else 'complete'
    state['result'].update(outcome=state['state'],reboot_verified=True,health=health)
    atomic(journal,json.dumps(state).encode());return state['result']


def rollback_after_reboot(req):
    journal=transaction_path(req.get('job_id'));state=json.loads(journal.read_text())
    if state['state']=='rolled_back':return state['result']
    if state['state'] not in ('reboot_pending','reboot_scheduled') or boot_id()==state['boot_before']:
        raise RuntimeError('Post-reboot rollback requires an observed reboot and an unrecovered patch transaction')
    state['error']='Post-reboot health did not recover within the central verification window'
    return rollback_transaction(journal,state)


def protected_patch(req):
    policy=req.get('policy',{});job=req.get('job_id','');journal=transaction_path(job)
    if journal.exists():
        state=json.loads(journal.read_text())
        if state.get('state')=='complete':return state['result']
        raise RuntimeError('Prior patch attempt is incomplete; reconcile target state before retrying')
    health_before=handle({'action':'health'})
    if (not isinstance(health_before,dict) or 'failed_units' not in health_before or health_before['failed_units'] not in ('',[]) or health_before.get('collector_active') is not True):
        raise ValueError('Pre-patch service health must be clean for automatic recovery; no package changes attempted')
    state={'state':'preparing','job':job,'policy':policy,'boot_before':boot_id(),'health_before':health_before}
    atomic(journal,json.dumps(state).encode())
    if policy.get('rollback'):
        original=req.get('original')
        verify_patch_original(original)
        state['original']=original
        atomic(journal,json.dumps(state).encode())
        probe=recovery_hook('probe',job)
        if probe.get('ready') is not True:raise ValueError('Rollback adapter is not ready')
        snapshot=recovery_hook('snapshot',job).get('snapshot')
        if not isinstance(snapshot,str) or not re.fullmatch(r'[A-Za-z0-9_.:-]{1,100}',snapshot):raise ValueError('Invalid snapshot ID')
        state['snapshot']=snapshot
    state['state']='patching';atomic(journal,json.dumps(state).encode())
    try:
        result=handle({'action':'patch','packages':req['packages']})
        health=handle({'action':'health'})
        if health['failed_units'] or not health['collector_active']:raise RuntimeError('Post-patch health failed: '+json.dumps(health))
    except Exception as error:
        state.update(state='failed',error=str(error)[:4000]);atomic(journal,json.dumps(state).encode())
        if state.get('snapshot'):return rollback_transaction(journal,state)
        raise RuntimeError('Patch failed; recovery state: '+json.dumps(state)) from error
    state['result']={**result,'health':health}
    state['state']='patched';atomic(journal,json.dumps(state).encode())
    if policy.get('reboot') and health['reboot_required']:
        return schedule_reboot(journal,state)
    state['state']='complete';state['result']['outcome']='complete'
    atomic(journal,json.dumps(state).encode());return state['result']

@contextmanager
def nofollow_directory(parts,check=None,create=None,check_root=False):
    """The target's one ancestor walk (#190). Open '/' and then each name in ``parts``
    relative to its parent fd with O_DIRECTORY|O_NOFOLLOW, so no ancestor symlink is ever
    resolved. ``check(fd)`` runs on every opened component below '/' and may raise to
    reject it; with ``check_root`` it also runs on '/' first. ``create`` is the mode for a
    missing component, made with mkdir relative to the parent fd, which is then fsynced.
    Yields the final fd; every handle is closed on exit or error."""
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        if check_root and check is not None:check(fd)
        for part in parts:
            try:child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            except FileNotFoundError:
                if create is None:raise
                os.mkdir(part,create,dir_fd=fd);os.fsync(fd)
                child=os.open(part,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            try:
                if check is not None:check(child)
            except BaseException:
                os.close(child);raise
            os.close(fd);fd=child
        yield fd
    finally:os.close(fd)

def _root_parent(fd):
    info=os.fstat(fd)
    if info.st_uid!=0 or info.st_mode & 0o022:raise ValueError('Unsafe parent')

def agent_file_status(path):
    """No imports from inspected helpers; reject symlinks and writable parents."""
    stack=ExitStack();file_fd=None
    try:
        parts=Path(path).parts[1:]
        fd=stack.enter_context(nofollow_directory(parts[:-1],check=_root_parent))
        file_fd=os.open(parts[-1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
        before=os.fstat(file_fd)
        if not stat.S_ISREG(before.st_mode) or before.st_size>1_000_000:raise ValueError('Invalid managed file')
        sha256,_=bounded_fd_sha256(file_fd,1_000_000,ValueError,'Managed file grew',
                                     budget=(ValueError,'Managed file read budget exceeded'))
        after=os.fstat(file_fd);named=os.stat(parts[-1],dir_fd=fd,follow_symlinks=False)
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) or (named.st_dev,named.st_ino)!=(before.st_dev,before.st_ino):raise ValueError('Managed file changed')
        return {'sha256':sha256,'uid':before.st_uid,'gid':before.st_gid,'mode':stat.S_IMODE(before.st_mode)}
    except FileNotFoundError:return {'missing':True}
    except (OSError,ValueError):return {'unsafe':True}
    finally:
        if file_fd is not None:os.close(file_fd)
        stack.close()

def app_probe(probes):
    """Fixed loopback HTTP/TCP adapter: no commands, no redirects, no response bodies."""
    import http.client,socket
    if not isinstance(probes,list) or len(probes)>16:raise ValueError('Invalid probe list')
    results=[];names=set()
    for probe in probes:
        name=probe.get('name') if isinstance(probe,dict) else None
        port=probe.get('port') if isinstance(probe,dict) else None
        timeout=probe.get('timeout') if isinstance(probe,dict) else None
        if not isinstance(name,str) or not re.fullmatch(r'[a-z0-9][a-z0-9_.-]{0,39}',name) or name in names:raise ValueError('Invalid probe name')
        names.add(name)
        if probe.get('kind') not in ('http','tcp') or type(port) is not int or not 1<=port<=65535 or type(timeout) is not int or not 1<=timeout<=10:raise ValueError('Invalid probe')
        try:
            if probe['kind']=='tcp':
                socket.create_connection(('127.0.0.1',port),timeout=timeout).close();ok,detail=True,'connected'
            else:
                path=probe.get('path');expected=probe.get('expect_status')
                if not isinstance(path,str) or not re.fullmatch(r"/[A-Za-z0-9/_.~%:@!$&'()*+,;=?-]{0,199}",path) or type(expected) is not int:raise ValueError('Invalid probe')
                connection=http.client.HTTPConnection('127.0.0.1',port,timeout=timeout)
                try:
                    connection.request('GET',path,headers={'Connection':'close','User-Agent':'mrpatchy-probe'})
                    status=connection.getresponse().status
                finally:connection.close()
                ok,detail=status==expected,'status '+str(status)
        except ValueError:raise
        except socket.timeout:ok,detail=False,'timeout'
        except OSError as error:ok,detail=False,type(error).__name__
        except http.client.HTTPException as error:ok,detail=False,type(error).__name__
        results.append({'name':name,'ok':ok,'detail':detail})
    return {'results':results}

def agent_status():
    files={path:agent_file_status(path) for path in (*AGENT_FILES,AGENT_DROPIN)}
    def systemctl(*args):
        out,err,code=bounded(['systemctl',*args,'mrpatchy-agent.service'],timeout=5,limit=32000,allowed_codes=(0,1,3,4),return_status=True)
        if err:raise ValueError('Service status diagnostics prevent verification')
        return out.strip(),code
    active,active_code=systemctl('is-active');enabled,enabled_code=systemctl('is-enabled')
    properties,code=systemctl('show','--property=FragmentPath','--property=DropInPaths')
    if code:raise ValueError('Service configuration unavailable')
    values=dict(line.split('=',1) for line in properties.splitlines() if '=' in line)
    return {'version':1,'files':files,'directories_secure':not any(row.get('unsafe') for row in files.values()),
            'active':active_code==0 and active=='active','enabled':enabled_code==0 and enabled=='enabled',
            'unit_path':values.get('FragmentPath'),'dropins':values.get('DropInPaths','').split()}

def spool_settings(path):
    """Return the stored spool.json bytes (None when absent) and effective settings."""
    agent=managed('agent')
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None, {'batch_limit_bytes': agent.DEFAULT_SPOOL_BATCH_BYTES,
                      'capacity_bytes': agent.SPOOL_CAPACITY_BYTES,
                      'reserve_bytes': agent.DEFAULT_SPOOL_RESERVE_BYTES}
    return agent.read_spool_settings(path, info)

def spool_configuration(path):
    data, settings = spool_settings(path)
    return data, settings['batch_limit_bytes']

def spool_service_active():
    state, diagnostics = bounded(
        ['systemctl', 'show', '--property=ActiveState', '--value', 'mrpatchy-agent'],
        timeout=5, limit=32000,
    )
    state = state.strip()
    if diagnostics or state not in ('active', 'inactive', 'failed'):
        raise RuntimeError('Collector running state could not be verified')
    return state == 'active'

def spool_config_status():
    _, settings = spool_settings(ROOT / 'spool.json')
    return {'version': 1, **settings, 'active': spool_service_active()}

def configure_spool(batch_limit_bytes, capacity_bytes=None, reserve_bytes=None):
    """Persist validated spool settings and restart the collector (#519, #1937).

    Omitted capacity and reserve mean the defaults, as for requests from older controllers."""
    if type(batch_limit_bytes) is not int or not 16*1024<=batch_limit_bytes<=1024*1024:
        raise ValueError('Spool batch limit must be an integer from 16384 through 1048576 bytes')
    agent = managed('agent')
    try:
        config = agent.spool_config_document(batch_limit_bytes, capacity_bytes, reserve_bytes)
    except ValueError:
        raise ValueError('Spool capacity must be an integer from %d through %d bytes and the free-space reserve from 0 through %d bytes'
                         % (agent.MIN_SPOOL_CAPACITY_BYTES, agent.MAX_SPOOL_CAPACITY_BYTES, agent.MAX_SPOOL_RESERVE_BYTES)) from None
    path = ROOT / 'spool.json'
    previous, _ = spool_configuration(path)
    was_active = spool_service_active()
    restart_attempted = False
    try:
        atomic(path, json.dumps(config, separators=(',', ':'), sort_keys=True).encode(), 0o600)
        restart_attempted = True
        run(['systemctl', 'restart', 'mrpatchy-agent'], timeout=15)
        if not spool_service_active():
            raise RuntimeError('Collector is inactive after restart')
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        try:
            if previous is None:
                path.unlink(missing_ok=True)
                fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
            else:
                atomic(path, previous, 0o600)
            if restart_attempted:
                run(['systemctl', 'restart' if was_active else 'stop', 'mrpatchy-agent'], timeout=15)
            if spool_configuration(path)[0] != previous or spool_service_active() != was_active:
                raise RuntimeError('Unexpected collector state after restoration')
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            raise RuntimeError('Spool configuration failed and recovery could not be verified') from None
        raise RuntimeError('Spool configuration failed: previous configuration and service state restored') from None
    return {'configured':True,'version':1,'batch_limit_bytes':batch_limit_bytes,
            'capacity_bytes':config.get('capacity_bytes',agent.SPOOL_CAPACITY_BYTES),
            'reserve_bytes':config.get('reserve_bytes',agent.DEFAULT_SPOOL_RESERVE_BYTES)}

def event_reply(req, report):
    """Negotiate only the event vector. Leave all other snapshot data untouched."""
    offered = req.get('event_codecs')
    if not isinstance(offered, list) or not report.get('events'):
        return report
    raw = json.dumps(report['events']).encode('ascii')
    if not 4096 <= len(raw) <= 2 * 1024 * 1024:
        return report
    compressed = None
    if 'zstd-v1' in offered:
        try:
            from compression import zstd
        except ImportError:
            pass
        else:
            compressed = zstd.compress(raw, level=1)
            codec = 'zstd-v1'
    if compressed is None and 'zlib-v1' in offered:
        import zlib
        compressed = zlib.compress(raw, 1)
        codec = 'zlib-v1'
    if compressed is None:
        return report
    data = base64.b64encode(compressed).decode('ascii')
    # Include the envelope overhead in the savings threshold.
    if len(data) > 1024 * 1024 or len(data) + 128 > len(raw) * 9 // 10:
        return report
    result = report.copy()
    del result['events']
    result['event_frame'] = {'codec': codec, 'size': len(raw), 'data': data}
    return result


def handle(req):
    action = req.get('action')
    if isinstance(action,str) and action.startswith('release-'):
        release=managed('release')
        if action=='release-inspect':return release.inspection()
        if action=='release-configs':return release.configurations(req.get('paths'))
        if action=='release-status':return release.read_state(req.get('job_id'))
        if action=='release-start':return release.start(req)
        if action=='release-continue':return release.proceed(req)
        if action=='release-verify':return release.verify(req.get('job_id'))
        if action=='release-restored':return release.restored(req['plan'])
        if action=='release-rollback':return release.rollback(req.get('job_id'))
        raise ValueError('Unsupported release action')
    if action=='repair-readiness':
        return managed('agent').repair_readiness(req.get('id'),req.get('plan'),req.get('manifest'))
    if action in ('repair-publish','repair-publish-status'):
        return managed('agent').repair_publication(req.get('id'),req.get('plan'),req.get('approval'),status_only=action=='repair-publish-status')
    if action in ('repair-stage-begin','repair-stage-chunk','repair-stage-finish','repair-stage-status'):
        agent=managed('agent')
        if action=='repair-stage-begin':return agent.repair_stage_begin(req.get('id'),req.get('plan'),req.get('approval'))
        if action=='repair-stage-chunk':return agent.repair_stage_chunk(req.get('id'),req.get('plan'),req.get('offset'),req.get('data'))
        if action=='repair-stage-finish':return agent.repair_stage_finish(req.get('id'),req.get('plan'))
        return agent.repair_stage_status(req.get('id'),req.get('plan'))
    if action in ('process-prepare','process-suspend','process-status','process-resume'):
        agent=managed('agent')
        if action=='process-prepare':return agent.process_prepare(req.get('quarantine_id'),req.get('quarantine_plan'),req.get('expected'),req.get('boot_id'),req.get('pid_namespace'))
        return agent.process_response(req.get('id'),req.get('plan'),req.get('approval'),status_only=action=='process-status',resume=action=='process-resume')
    if action=='npm-dependencies':
        if set(req)!={'action'}:raise ValueError('npm dependency inventory accepts no arguments')
        return npm_dependencies()
    if action=='container-workloads':
        if set(req)!={'action'}:raise ValueError('Container inventory accepts no arguments')
        return container_workloads()
    if action=='python-dependencies':
        if set(req)!={'action'}:raise ValueError('Python dependency inventory accepts no arguments')
        return python_dependencies()
    if action=='jar-dependencies':
        if set(req)!={'action'}:raise ValueError('JAR dependency inventory accepts no arguments')
        return jar_dependencies()
    if action=='firmware-bios':
        if set(req)!={'action'}:raise ValueError('BIOS inventory accepts no arguments')
        return firmware_bios()
    if action=='firmware-security':
        if set(req)!={'action'}:raise ValueError('Host security accepts no arguments')
        return firmware_security()
    if action=='firmware-inventory-passive':
        if set(req)!={'action'}:raise ValueError('Passive firmware inventory accepts no arguments')
        return firmware_inventory(passive=True)
    if action=='firmware-inventory':
        if set(req)!={'action'}:raise ValueError('Firmware inventory accepts no arguments')
        return firmware_inventory()
    if action=='app-probe':return app_probe(req.get('probes'))
    if action=='response-service-health':
        return managed('agent').response_service_health(req.get('id'),req.get('plan_digest'),req.get('units'))
    if action in ('quarantine-prepare','quarantine-apply','quarantine-status','quarantine-restore','quarantine-audit','quarantine-processes'):
        agent=managed('agent')
        if action=='quarantine-prepare':return agent.response_prepare(req.get('snapshot'))
        if action=='quarantine-status':return agent.response_status(req.get('id'),req.get('plan'))
        if action=='quarantine-audit':return agent.response_audit(req.get('id'),req.get('plan'))
        if action=='quarantine-processes':return agent.response_processes(req.get('id'),req.get('plan'))
        return agent.response_action(req.get('id'),req.get('plan'),req.get('approval'),restore=action=='quarantine-restore')
    if action in ('evidence-prepare','evidence-preserve','evidence-status','evidence-export'):
        agent=managed('agent')
        if action=='evidence-prepare':return agent.evidence_prepare(req.get('expected'))
        if action in ('evidence-preserve','evidence-export'):
            expires=req.get('approved_until')
            if type(expires) not in (int,float) or not time.time()<expires<=time.time()+300:raise ValueError('Evidence execution approval expired or invalid')
        if action=='evidence-export':return agent.evidence_export(req.get('id'),req.get('snapshot'))
        return agent.evidence_preserve(req.get('id'),req.get('snapshot'),status_only=action=='evidence-status')
    if action == 'vendor-inspect':
        return managed('agent').vendor_inspect(req.get('manifest'))
    if action in ('security-inspect-custom','security-inspect'):
        collector=managed('agent')
        options={}
        if 'persistence_entry_limit' in req and hasattr(collector,'persistence_entry_budget'):
            options['entry_limit']=req['persistence_entry_limit']
        paths=req.get('custom_paths') if action=='security-inspect-custom' else None
        return collector.security_inspect(req.get('packages'),req.get('persistence',True),paths,
                                          req.get('cron_jobs') is True,**options)
    if action == 'yara-scan':
        return managed('agent').security_scan(req.get('paths'),req.get('rules'))
    if action == 'security-scan':
        return managed('agent').security_scan(req.get('paths'))
    if action == 'evidence': return process_evidence(req)
    if action == 'package-owners': return package_owners(req.get('paths'))
    if action == 'operation-status':
        with open(ROOT/'bridge.lock','a') as lock:
            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return {'busy':True}
            return {'busy':False}
    if action == 'spool-config':return configure_spool(req.get('batch_limit_bytes'),req.get('capacity_bytes'),req.get('reserve_bytes'))
    if action == 'spool-config-status':return spool_config_status()
    if action == 'observability':
        if type(req.get('ebpf')) is not bool:raise ValueError('Boolean eBPF setting required')
        atomic(ROOT/'observability.json',json.dumps({'ebpf':req['ebpf']}).encode())
        # BPF needs kernel access; the optional collector runs outside restrictive service sandbox.
        dropin=Path(AGENT_DROPIN);overrides=dropin.parent;overrides.mkdir(exist_ok=True)
        if req['ebpf']:atomic(dropin,b'[Service]\nProtectSystem=false\nNoNewPrivileges=false\nRestrictAddressFamilies=AF_UNIX AF_NETLINK\n',0o644)
        else:dropin.unlink(missing_ok=True)
        run(['systemctl','daemon-reload']);run(['systemctl','restart','mrpatchy-agent'])
        return {'configured':True,'ebpf':req['ebpf']}
    if action == 'patch-inspect':return patch_evidence()
    if action == 'patch-restored':return verify_patch_original(req.get('original'))
    if action == 'protected-patch':return protected_patch(req)
    if action == 'complete-recovery':return complete_recovery(req)
    if action == 'rollback-patch':return rollback_after_reboot(req)
    if action == 'recovery-status':
        adapter_error=rollback_adapter_status()
        return {'boot_id':boot_id(),'rollback_adapter':adapter_error is None,
                'rollback_adapter_error':adapter_error,'systemd':Path('/run/systemd/system').exists()}
    if action == 'authorized-keys':
        keys=req.get('keys')
        if not isinstance(keys,list) or not 1<=len(keys)<=2:raise ValueError('One or two Ed25519 keys required')
        for key in keys:
            if not isinstance(key,str) or not re.fullmatch(r'ssh-ed25519 [A-Za-z0-9+/=]+',key):raise ValueError('Invalid public key')
            blob=base64.b64decode(key.split()[1],validate=True)
            if len(blob)!=51 or blob[:19]!=b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20':raise ValueError('Invalid Ed25519 encoding')
        content=''.join('restrict,command="/usr/bin/sudo -n /usr/bin/python3 -I /usr/local/lib/mrpatchy/bridge.py" '+key+' mrpatchy\n' for key in keys)
        atomic(ROOT/'.ssh/authorized_keys',content.encode(),0o644)
        return {'authorized_keys_sha256':hashlib.sha256(content.encode()).hexdigest()}
    if action == 'health':
        # Health comparisons need the complete list, never run()'s trailing 20 KB.
        failed,diagnostics=bounded(['systemctl','--failed','--no-legend','--plain','--no-pager'],timeout=15,
                                   env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'},limit=1_000_000)
        if diagnostics.strip():raise RuntimeError('Unable to obtain an unambiguous failed-unit health snapshot')
        active_out,_active_err,active_code=bounded(['systemctl','is-active','mrpatchy-agent'],timeout=15,limit=32000,allowed_codes=(0,1,2,3,4),return_status=True)
        return {'failed_units':failed.strip(),'reboot_required':Path('/var/run/reboot-required').exists() or (rpm_backend() and rpm_reboot_marker_current()),
                'collector_active':active_code==0 and active_out.strip()=='active'}
    if action == 'agent-status':return agent_status()
    if action == 'verify':return agent_status()  # legacy alias; never stats or follows unchecked paths
    if action == 'deploy':
        if sys.version_info<(3,8):raise RuntimeError('Mr Patchy target helpers require Python 3.8 or newer; this host runs Python %d.%d. Install a newer python3 and finish installation again.'%sys.version_info[:2])
        code = base64.b64decode(req['agent'],validate=True)
        if len(code)>1_000_000 or hashlib.sha256(code).hexdigest()!=req['sha256']: raise ValueError('Invalid agent digest')
        compile(code, 'agent.py', 'exec')
        bridge = None
        if 'bridge' in req:
            bridge = base64.b64decode(req['bridge'],validate=True)
            if len(bridge)>1_000_000 or hashlib.sha256(bridge).hexdigest()!=req.get('bridge_sha256'):
                raise ValueError('Invalid bridge digest')
            compile(bridge,'bridge.py','exec')
        release_code=None
        if 'release' in req:
            release_code=base64.b64decode(req['release'],validate=True)
            if len(release_code)>1_000_000 or hashlib.sha256(release_code).hexdigest()!=req.get('release_sha256'):raise ValueError('Invalid release runner digest')
            compile(release_code,'release.py','exec')
        rpm_code=None
        if 'rpm_support' in req:
            rpm_code=base64.b64decode(req['rpm_support'],validate=True)
            if len(rpm_code)>1_000_000 or hashlib.sha256(rpm_code).hexdigest()!=req.get('rpm_sha256'):raise ValueError('Invalid RPM helper digest')
            compile(rpm_code,'rpm_support.py','exec')
        unit = req.get('unit',UNIT).encode()
        if len(unit)>100_000 or ('unit' in req and hashlib.sha256(unit).hexdigest()!=req.get('unit_sha256')):
            raise ValueError('Invalid systemd unit digest')
        # Validate the complete deployment before replacing any managed file.
        if rpm_code is not None:atomic('/usr/local/lib/mrpatchy/rpm_support.py',rpm_code,0o644)
        if release_code is not None:atomic('/usr/local/lib/mrpatchy/release.py',release_code,0o644)
        if bridge is not None: atomic('/usr/local/lib/mrpatchy/bridge.py',bridge,0o644)
        atomic('/usr/local/lib/mrpatchy/agent.py',code,0o644)
        atomic('/etc/systemd/system/mrpatchy-agent.service',unit,0o644)
        run(['systemctl','daemon-reload']); run(['systemctl','enable','--now','mrpatchy-agent']); run(['systemctl','restart','mrpatchy-agent'])
        return {**({'rpm_sha256':req['rpm_sha256']} if rpm_code is not None else {}),**({'release_sha256':req['release_sha256']} if release_code is not None else {}),'deployed':req['sha256'],'unit_sha256':hashlib.sha256(unit).hexdigest(),'bridge_sha256':hashlib.sha256(Path('/usr/local/lib/mrpatchy/bridge.py').read_bytes()).hexdigest()}
    if action == 'snapshot':
        result = {}
        for k in ['inventory','telemetry','collector-error','ebpf-status','ebpf-diagnostic']:
            p = ROOT/(k+'.json')
            if p.exists(): result[k] = json.loads(p.read_text())
        if (ROOT/'events.db').exists():
            result.update(managed('agent').pending_events())
        return event_reply(req,result)
    if action == 'events':
        return event_reply(req,managed('agent').pending_events())
    if action == 'ack':
        return managed('agent').acknowledge(req.get('ids'))
    if action == 'inventory':
        return managed('agent').inventory()
    if action == 'ssh-posture':
        if set(req)!={'action'}:raise ValueError('SSH posture accepts no arguments')
        return ssh_posture()
    if action == 'account-posture':
        if set(req)!={'action'}:raise ValueError('Account posture accepts no arguments')
        return account_posture()
    if action == 'mac-posture':
        if set(req)!={'action'}:raise ValueError('MAC posture accepts no arguments')
        return mac_posture()
    if action == 'audit-posture':
        if set(req)!={'action'}:raise ValueError('Audit posture accepts no arguments')
        return audit_posture()
    if action == 'rpi-eeprom-status':
        if set(req)!={'action'}:raise ValueError('Raspberry Pi EEPROM status accepts no arguments')
        return rpi_eeprom_status()
    if action == 'cert-read':
        if set(req)!={'action','paths'}:raise ValueError('Certificate read accepts only a path list')
        return cert_read(req['paths'])
    if action == 'sudo-posture':
        if set(req)!={'action'}:raise ValueError('sudo posture accepts no arguments')
        return sudo_posture()
    if action == 'upgrade-offer':
        return upgrade_offer()
    if action == 'repository':
        p = repo_path(req['path']); content = req['content'].encode()
        if p.is_symlink(): raise ValueError('Refusing symlink source file')
        if len(content)>1_000_000: raise ValueError('Source too large')
        backups = ROOT/'backups'; backups.mkdir(mode=0o700,exist_ok=True)
        if p.exists(): atomic(backups/(str(time.time_ns())+'.json'),json.dumps({'path':str(p),'content':p.read_text()}).encode())
        if rpm_backend():rpm_module().repositories({str(p):req['content']},rpm_module().local_inventory()['rpm_vars'])
        atomic(p,content,0o644)
        if rpm_backend() and Path('/usr/sbin/restorecon').exists():run(['/usr/sbin/restorecon',str(p)])
        return {'saved':str(p),'backup_directory':str(backups)}
    if action == 'backups':
        backups=ROOT/'backups'
        rows=[]
        for p in sorted(backups.glob('*.json'),reverse=True)[:100]:
            item=json.loads(p.read_text())
            rows.append({'id':p.stem,'path':item['path'],'content':item['content']})
        return {'backups':rows}
    if action == 'repair':
        if rpm_backend():
            return {'output':run(['rpm','--rebuilddb'])+run(['rpm','--verifydb'])+'RPM database rebuilt and verified; dependency repair requires a reviewed patch transaction.'}
        # Explicit operator action; potentially runs maintainer scripts.
        return {'output':run(['apt-get','-y','--no-remove','--fix-broken','-o','Dpkg::Options::=--force-confold','install'])+run(['dpkg','--force-confold','--configure','-a'])}
    if action == 'key':
        name = req['name']
        if not re.fullmatch(r'[A-Za-z0-9_-]+\.(gpg|asc)',name): raise ValueError('Invalid key filename')
        data = base64.b64decode(req['data'],validate=True)
        if len(data)>2_000_000: raise ValueError('Key too large')
        if rpm_backend():
            public_dir(RPM_GPG_DIR)
            destination=str(RPM_GPG_DIR/name)
            atomic(destination,data,0o644)
            run(['rpm','--import',destination])
            return {'saved':destination}
        public_dir(APT_KEYRINGS)
        atomic(APT_KEYRINGS/name,data,0o644)
        return {'saved':str(APT_KEYRINGS/name)}
    if action == 'patch':
        if rpm_backend():return rpm_module().patch(req.get('packages',[]))
        packages = req.get('packages',[])
        if not packages or len(packages)>500 or any(not re.fullmatch(r'[a-z0-9][a-z0-9+.-]+(?::[a-z0-9-]+)?=[A-Za-z0-9.+:~\-]+',x) for x in packages): raise ValueError('Explicit package=version list required')
        # Only operator-requested installation uses APT on the target.
        out = run(['apt-get','-o','APT::Update::Error-Mode=any','update'])
        out += run(['apt-get','-y','--no-remove','--only-upgrade','-o','Dpkg::Options::=--force-confold','install','--',*packages])
        return {'output':out}
    raise ValueError('Unsupported action')
def main():
    os.umask(0o077)
    raw = sys.stdin.buffer.read(4_000_001)
    if len(raw)>4_000_000: raise ValueError('Request too large')
    request = json.loads(raw)
    if not isinstance(request, dict): raise ValueError('Request must be a JSON object')
    if request.get('action') in ('snapshot','events','ack','evidence','package-owners','backups','operation-status','release-status'):
        # The collector writes snapshots atomically. Reading them must never
        # wait behind a long APT installation holding the mutation lock.
        print(json.dumps(handle(request)))
        return
    with open(ROOT/'bridge.lock','w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        print(json.dumps(handle(request)))

if __name__ == '__main__':
    try: main()
    except Exception as e:
        print(json.dumps({'error':str(e)})); sys.exit(1)
