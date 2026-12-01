"""Run native APT centrally, with isolated state and target trust material.
Never import target apt.conf (hooks execute commands), or disable verification.
"""
import base64
import hashlib
import os
import pwd
from pathlib import Path
import re
import shutil
from urllib.parse import urlsplit
from .db import DATA
from . import debian_versions
from .repository_access import validate as validate_access, rewrite


class SourceRejected(ValueError):
    """Controlled, administrator-facing validation message; the only ValueError text repository health may show."""

def paragraphs(text):
    for block in re.split(r'\n\s*\n',text.strip()):
        item={}; key=None
        for line in block.splitlines():
            if line.startswith('#'): continue
            if line[:1].isspace() and key: item[key]+='\n'+line
            elif ':' in line:
                key,value=line.split(':',1)
                # APT tolerates whitespace before ':'. Reject it rather than let
                # validation and native APT disagree about security fields.
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9-]*',key):
                    raise SourceRejected('Invalid Deb822 field name')
                if key.lower() in {k.lower() for k in item}: raise SourceRejected('Duplicate Deb822 field: '+key)
                item[key]=value.strip()
        if item: yield item

def installed(status):
    result=[]
    for p in paragraphs(status):
        state=p.get('Status','').split()
        if len(state)==3 and state[2] not in ('not-installed','config-files'):
            result.append({'name':p['Package']+':'+p['Architecture'],'installed':p.get('Version',''),'held':state[0]=='hold','dpkg_state':p.get('Status','unknown')})
    return result

FALSE_VALUES = {'no', 'false', '0', 'off'}
TRUE_VALUES = {'yes', 'true', '1', 'on'}

def source_options(content, deb822=False):
    """Parse active stanzas. Duplicate fields are rejected to avoid parser disagreement."""
    if deb822:
        for block in paragraphs(content):
            fields = {key.lower(): value for key, value in block.items()}
            if fields.get('enabled', 'yes').lower() in FALSE_VALUES:
                continue
            if not fields.get('types') or not set(fields['types'].split()) <= {'deb', 'deb-src'}:
                raise SourceRejected('Invalid repository Types')
            if not fields.get('suites') or not fields.get('uris'):
                raise SourceRejected('Repository requires URIs and Suites')
            for uri in fields['uris'].split(): validate_uri(uri)
            yield fields
    else:
        for line in content.splitlines():
            line = line.strip()
            if not line or line.startswith('#'): continue
            match = re.match(r'^(deb|deb-src)\s+(?:\[([^\]]+)\]\s+)?(\S+)\s+(\S+)', line)
            if not match: raise SourceRejected('Invalid one-line APT source')
            validate_uri(match[3])
            fields = {}
            for option in (match[2] or '').split():
                if '=' not in option: raise SourceRejected('Invalid APT source option')
                key, value = option.split('=', 1)
                key = key.lower()
                if key in fields: raise SourceRejected('Duplicate APT source option: '+key)
                fields[key] = value
            yield fields

def signing_refs(value):
    if '-----BEGIN PGP PUBLIC KEY BLOCK-----' in value:
        return []
    refs = []
    for token in re.split(r'[\s,]+', value.strip()):
        if token.startswith('/'):
            if not public_key_path(token): raise SourceRejected('Unsupported signing key path: '+token)
            refs.append(token)
        elif token and not re.fullmatch(r'[A-Fa-f0-9]{40}!?', token):
            raise SourceRejected('Signed-By must use a captured key path, fingerprint, or inline public key')
    return refs

def validate_source(content, deb822=False):
    for fields in source_options(content, deb822):
        for name in ('trusted', 'allow-insecure', 'allow-weak', 'allow-downgrade-to-insecure'):
            if name in fields and fields[name].strip().lower() not in FALSE_VALUES:
                raise SourceRejected('Repository weakens signature verification')
        for name in ('check-valid-until', 'check-date'):
            if name in fields and fields[name].strip().lower() not in TRUE_VALUES:
                raise SourceRejected('Repository weakens expiry verification')
        if any(name in fields for name in ('valid-until-min', 'valid-until-max', 'date-max-future')):
            raise SourceRejected('Repository overrides signed metadata validity policy')
        signing_refs(fields.get('signed-by', ''))
    return content

def validate_uri(uri):
    parsed=urlsplit(uri)
    if parsed.scheme not in ('https','http') or not parsed.hostname or parsed.username or parsed.password:
        raise SourceRejected('Only HTTP(S) repositories without embedded credentials are supported')
    if any(x in uri for x in ['"','\\','\x00']): raise SourceRejected('Invalid repository URI')

def source_path(name):
    return name=='/etc/apt/sources.list' or bool(re.fullmatch(r'/etc/apt/sources\.list\.d/[A-Za-z0-9_.-]+\.(list|sources)',name))
def key_path(name):
    return name=='/etc/apt/trusted.gpg' or bool(re.fullmatch(r'/(etc/apt/(keyrings|trusted\.gpg\.d)|usr/share/keyrings)/[A-Za-z0-9_.+-]+\.(asc|gpg)',name))
def key_destination(root,name):
    return root/name.lstrip('/') if key_path(name) else root/'etc/apt/keyrings'/('captured-'+hashlib.sha256(name.encode()).hexdigest()+Path(name).suffix)

def public_key_path(name):
    return name.startswith('/') and '..' not in Path(name).parts and bool(re.fullmatch(r'/[A-Za-z0-9_./+\-]+\.(asc|gpg)',name))

def private_file(path, text):
    """Write repository credentials at mode 0600 from creation; never follow or reuse an existing entry."""
    path.unlink(missing_ok=True)
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
    with os.fdopen(descriptor,'w') as stream:
        os.fchmod(stream.fileno(),0o600);stream.write(text)

def prepare(host_id, inv, access=None, base='apt'):
    access=validate_access(access or {})
    root=DATA/base/host_id; root.mkdir(parents=True,exist_ok=True)
    for d in ['etc/apt/sources.list.d','etc/apt/trusted.gpg.d','etc/apt/preferences.d','etc/apt/empty','var/lib/apt/lists/partial','var/cache/apt/archives/partial','var/lib/dpkg','var/log/apt']:
        (root/d).mkdir(parents=True,exist_ok=True)
    # Remove stale configuration, never stale lists silently after a failed refresh.
    for folder in ['sources.list.d','trusted.gpg.d','preferences.d','keyrings']:
        directory=root/'etc/apt'/folder
        if directory.exists(): shutil.rmtree(directory)
        directory.mkdir(parents=True)
    directory=root/'usr/share/keyrings'
    if directory.exists(): shutil.rmtree(directory)
    directory.mkdir(parents=True)
    for name in ['sources.list','trusted.gpg','preferences']:
        (root/'etc/apt'/name).unlink(missing_ok=True)
    for name,value in inv['keys'].items():
        if not (key_path(name) or public_key_path(name)): continue
        p=key_destination(root,name); p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(base64.b64decode(value,validate=True)); p.chmod(0o644)
        if name=='/etc/apt/trusted.gpg' or name.startswith('/etc/apt/trusted.gpg.d/'):
            legacy=root/name.lstrip('/');legacy.write_bytes(p.read_bytes());legacy.chmod(0o644)
    for name,value in inv['files'].items():
        if source_path(name):
            value=rewrite(value,access)
            validate_source(value,name.endswith('.sources'))
            # Every absolute key path must resolve to captured signing material.
            refs=[ref for fields in source_options(value,name.endswith('.sources')) for ref in signing_refs(fields.get('signed-by',''))]
            for ref in sorted(set(refs),key=len,reverse=True):
                if ref not in inv['keys']: raise SourceRejected('Signing key was not captured from target: '+ref)
                value=value.replace(ref,str(key_destination(root,ref)))
        elif name!='/etc/apt/preferences' and not re.fullmatch(r'/etc/apt/preferences.d/[A-Za-z0-9_.-]+',name): continue
        p=root/name.lstrip('/'); p.write_text(value)
    (root/'var/lib/dpkg/status').write_text(inv['status'])
    arch=inv['architecture']; arches=[arch]+inv.get('foreign_architectures',[])
    if any(not re.fullmatch(r'[a-z0-9-]+',a) for a in arches): raise SourceRejected('Invalid architecture')
    cfg=root/'apt.conf'
    cfg.write_text(f'''Dir "{root}";
Dir::Etc "{root}/etc/apt";
Dir::Etc::main "-";
Dir::Etc::parts "{root}/etc/apt/empty";
Dir::State::status "{root}/var/lib/dpkg/status";
APT::Architecture "{arch}";
APT::Architectures {{ {' '.join(chr(34)+a+chr(34)+';' for a in arches)} }};
APT::Machine-ID "{inv.get('machine_id','') if re.fullmatch(r'[a-f0-9]{32}',inv.get('machine_id','')) else hashlib.sha256(host_id.encode()).hexdigest()[:32]}";
Acquire::Languages "none";
Acquire::Retries "1";
Acquire::http::Timeout "30";
Acquire::https::Timeout "30";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
APT::Get::AllowUnauthenticated "false";
APT::Update::Error-Mode "any";
APT::Sandbox::User "{pwd.getpwuid(os.geteuid()).pw_name}";
''')
    auth=root/'etc/apt/auth.conf'
    private_file(auth,''.join('machine '+x['machine']+' login '+x['login']+' password '+x['password']+'\n' for x in access.get('credentials',[])))
    ca=root/'repository-ca.pem';ca.unlink(missing_ok=True)
    with cfg.open('a') as stream:
        stream.write('Dir::Etc::netrc "'+str(auth)+'";\n')
        if access.get('proxy'):
            for protocol in ('http','https'): stream.write('Acquire::'+protocol+'::Proxy "'+access['proxy']+'";\n')
        if access.get('ca'):
            ca.write_text(access['ca']);ca.chmod(0o600)
            stream.write('Acquire::https::CaInfo "'+str(ca)+'";\n')
        if access.get('default_release'): stream.write('APT::Default-Release "'+access['default_release']+'";\n')
    return root,cfg

def run(cfg,args):
    from .process import bounded
    out,_=bounded(args,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','APT_CONFIG':str(cfg)})
    return out


# One apt-get process remembers a failed connect address for its whole run, so
# Acquire::Retries cannot recover from a short mirror outage (#1899). A fresh
# process can. Only network-level fetch failures are retried; every attempt is
# fully verified, and verification failures surface on the first attempt.
UPDATE_RETRY_DELAYS=(5,15)
_FETCH_FAILURE=re.compile(r'^(?:E|W): Failed to fetch (\S+)\s+(.*)$')
_TRANSIENT_REASON=re.compile(r'Could not connect to|Connection failed|Connection timed out|Temporary failure resolving|'
                             r'Could not resolve|Unable to connect|Network is unreachable|No route to host|'
                             r'Connection reset by peer|^50[234]\s')
_UNSIGNED=re.compile(r"^(?:E|W): The repository '(\S+) (\S+) InRelease' is not signed\.$")
_VERIFICATION_FAILURE=re.compile(r'NO_PUBKEY|BADSIG|EXPKEYSIG|REVKEYSIG|ERRSIG|GPG error|Hash Sum mismatch|unexpected size|'
                                 r'is expired|not valid yet|signatures were invalid|signatures couldn.t be verified')

def transient_update_failure(text):
    """True when every error from a failed ``apt-get update`` is a network-level fetch failure.

    Any other error or verification diagnostic vetoes a retry, even alongside a connection
    failure from another source. These include a permanent HTTP status, a changed Release
    Origin/Label/Suite and a bad signature. The only exception is APT's secondary "is not
    signed" for a source whose own InRelease fetch failed transiently, because the index
    never arrived."""
    lines=[line.strip() for line in text.splitlines()]
    if any(_VERIFICATION_FAILURE.search(line) for line in lines):return False
    failed=[];secondary=[]
    for line in lines:
        fetch=_FETCH_FAILURE.match(line)
        if fetch:
            if not _TRANSIENT_REASON.search(fetch[2].strip()):return False
            failed.append(fetch[1]);continue
        unsigned=_UNSIGNED.match(line)
        if unsigned:secondary.append(unsigned[1].rstrip('/')+'/dists/'+unsigned[2]+'/');continue
        if line.startswith('E: Some index files failed to download.'):continue
        if line.startswith('E:'):return False
    return bool(failed) and all(any(url.startswith(prefix) for url in failed) for prefix in secondary)

def update(cfg,sleep=None):
    """Refresh signed indexes, retrying a bounded number of transient network failures."""
    import time
    sleep=sleep or time.sleep;notes=[]
    for attempt,delay in enumerate((*UPDATE_RETRY_DELAYS,None),1):
        try:
            return ''.join(notes)+run(cfg,['apt-get','update'])
        except RuntimeError as exc:
            if delay is None or not transient_update_failure(str(exc)):raise
            notes.append(f'APT index refresh attempt {attempt} lost a repository connection; retrying in {delay} seconds.\n')
            sleep(delay)


def parse_policy(text):
    result={}; current=None; version=None
    for line in text.splitlines():
        if line and not line.startswith(' ') and line.endswith(':'):
            current=line[:-1]; version=None; result[current]={'candidate':'','origin':''}
        elif current:
            if line.strip().startswith('Candidate:'):
                result[current]['candidate']=line.split(':',1)[1].strip()
            match=re.fullmatch(r'\s+(?:\*\*\* )?(\S+)\s+-?\d+',line)
            if match: version=match[1]
            elif version==result[current]['candidate'] and line.strip():
                result[current]['origin']+=line+'\n'
    return result

def auto_priority(origin,candidate):
    # Feed absence is not a severity rating. Origin is a scheduling heuristic only.
    return 'high' if candidate and ('-security' in origin or '/security' in origin) else 'normal'


def refresh(host_id,inv,access=None):
    root,cfg=prepare(host_id,inv,access)
    log=update(cfg)
    pkgs=installed(inv['status']); policies={}
    for offset in range(0,len(pkgs),150):
        policies.update(parse_policy(run(cfg,['apt-cache','policy',*[p['name'] for p in pkgs[offset:offset+150]]])))
    pairs=[]
    for p in pkgs:
        policy=policies.get(p['name'],policies.get(p['name'].split(':')[0],{}))
        candidate=policy.get('candidate',''); p['origin']=policy.get('origin','')
        p['candidate']=candidate
        pairs.append((candidate,p['installed']) if candidate not in ('','(none)') else ('',''))
    # Compare the whole inventory so shared version pairs reuse native results.
    for p,newer in zip(pkgs,debian_versions.newer_flags(pairs)):
        candidate=p['candidate']
        p['candidate']=candidate if newer else ''
        p['priority']=auto_priority(p['origin'],newer and candidate)
    return pkgs,log


def download(cfg, spec, directory):
    """Fetch one exact package through the host's authenticated APT configuration.

    ``spec`` is ``name:arch=version``. APT refuses unauthenticated repositories
    (see ``prepare``) and checks the archive's SHA-256 against the signed index
    before keeping it, so the returned bytes are repository-authenticated."""
    if not re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,199}:[a-z0-9][a-z0-9-]{0,63}=[A-Za-z0-9.+:~-]{1,200}',spec):
        raise ValueError('Invalid package download specification')
    from .process import bounded
    bounded(['apt-get','-q','download','--',spec],timeout=300,cwd=str(directory),
            env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C','APT_CONFIG':str(cfg)})
    files=[path for path in Path(directory).iterdir() if path.name.endswith('.deb')]
    if len(files)!=1:raise ValueError('APT did not return exactly one package archive')
    return files[0]
