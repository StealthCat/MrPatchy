"""Bounded current posture evidence (SSH, SELinux/AppArmor); no provider or target I/O on reads."""
import time
from . import posture,posture_mac
from .db import HostPosture,HostPostureFamily

ERRORS={
    'sshd_unavailable':'SSH daemon tooling is unavailable',
    'collection_failed':'SSH configuration could not be read',
    'collection_timeout':'SSH configuration collection timed out',
    'malformed_output':'SSH configuration output is incomplete or malformed',
    'helper_unavailable':'Update target helpers to collect SSH configuration',
}
KEYS={rule[1] for rule in posture.SSH_RULES}
VALUES={
    'permitrootlogin':{'yes','no','prohibit-password','without-password','forced-commands-only'},
    **{key:{'yes','no'} for key in KEYS-{'permitrootlogin','maxauthtries'}},
}


def normalize(raw):
    value={'source':'sshd -T (global defaults)','settings':{}}
    if not isinstance(raw,dict):return dict(value,error='No SSH configuration evidence collected')
    if set(raw)-{'version','collected_at','source','settings','error'}:
        return dict(value,error='Unsupported SSH collection format')
    at=raw.get('collected_at')
    if not posture.valid_collected_at(at):
        return dict(value,error='SSH evidence has no valid collection time')
    value['collected_at']=at
    if type(raw.get('version')) is not int or raw['version']!=1:return dict(value,error='Unsupported SSH collection format')
    if 'error' in raw:return dict(value,error=ERRORS.get(raw['error'],'SSH configuration collection failed') if isinstance(raw['error'],str) else 'SSH configuration collection failed')
    settings=raw.get('settings')
    if not isinstance(settings,dict) or set(settings)!=KEYS:return dict(value,error=ERRORS['malformed_output'])
    for key,item in settings.items():
        valid=(isinstance(item,str) and len(item)<=64 and
            (item in VALUES[key] if key in VALUES else item.isascii() and item.isdecimal() and 0<int(item)<=1000))
        if not valid:return dict(value,error=ERRORS['malformed_output'])
    value['settings']={key:settings[key] for key in sorted(KEYS)}
    return value


def _superseded(previous,value):
    """True when a successful report is older than the stored, plausible evidence.

    A failure is always recorded, so an older success can never hide a newer failure."""
    at=previous.get('collected_at',0) if isinstance(previous,dict) else 0
    return (not value.get('error') and posture.valid_collected_at(at) and
            at<=time.time()+posture.FUTURE_SKEW and 0<value.get('collected_at',0)<at)


def store(session,host_id,raw):
    value=normalize(raw)
    row=session.get(HostPosture,host_id)
    if row is None:session.add(HostPosture(host_id=host_id,evidence=value,rule_version=posture.RULESET_VERSION))
    else:
        if _superseded(row.evidence,value):return
        row.evidence=value;row.rule_version=posture.RULESET_VERSION


def report(session,host_id):
    row=session.get(HostPosture,host_id)
    evidence=row.evidence if row else None
    if row and row.rule_version!=posture.RULESET_VERSION:evidence={'error':'Rule version changed; refresh inventory'}
    result=posture.evaluate_ssh(evidence,time.time())
    result['evidence_collected_at']=row.evidence.get('collected_at') if row else None
    result['collection_rule_version']=row.rule_version if row else None
    result['coverage']='Global sshd defaults only; connection-specific Match blocks are not evaluated. Read-only guidance, not benchmark certification.'
    return result


# SELinux/AppArmor (#2474): the bridge's mac_posture() shape, re-validated before storage.
MAC='mac'
MAC_SOURCE='selinuxfs, /etc/selinux/config, AppArmor securityfs'
MAC_ERRORS={
    'collection_failed':'SELinux/AppArmor status could not be read',
    'helper_unavailable':'Update target helpers to collect SELinux/AppArmor status',
    'malformed_output':'SELinux/AppArmor status is incomplete or malformed',
}
MAC_FIELDS={
    'selinux':{'present':(bool,),'mode':(str,),'config_mode':(str,)},
    'apparmor':{'present':(bool,),'enabled':(bool,),'enforce':(int,),'complain':(int,)},
}


def _mac_framework(name,raw):
    """Return the bounded framework status, None when unchecked, or False when malformed."""
    if raw is None:return None
    fields=MAC_FIELDS[name]
    if not isinstance(raw,dict) or set(raw)-set(fields) or type(raw.get('present')) is not bool:return False
    for key,item in raw.items():
        if item is None:continue
        if type(item) not in fields[key]:return False
        if type(item) is str and item not in posture_mac.MODES:return False
        if type(item) is int and not 0<=item<=posture_mac.MAX_PROFILES:return False
    return dict(raw)


def normalize_mac(raw):
    value={'source':MAC_SOURCE}
    if not isinstance(raw,dict):return dict(value,error=MAC_ERRORS['helper_unavailable'])
    if set(raw)-{'version','collected_at','source','selinux','apparmor','error'}:
        return dict(value,error='Unsupported SELinux/AppArmor collection format')
    at=raw.get('collected_at')
    if not posture.valid_collected_at(at):return dict(value,error='SELinux/AppArmor evidence has no valid collection time')
    value['collected_at']=at
    if type(raw.get('version')) is not int or raw['version']!=1:
        return dict(value,error='Unsupported SELinux/AppArmor collection format')
    if 'error' in raw:
        error=raw['error']
        return dict(value,error=MAC_ERRORS.get(error,'SELinux/AppArmor collection failed') if isinstance(error,str) else 'SELinux/AppArmor collection failed')
    statuses={name:_mac_framework(name,raw.get(name)) for name in MAC_FIELDS}
    if any(status is False for status in statuses.values()):return dict(value,error=MAC_ERRORS['malformed_output'])
    return {**value,**statuses}


def store_mac(session,host_id,raw):
    value=normalize_mac(raw)
    row=session.get(HostPostureFamily,(host_id,MAC))
    if row is None:
        session.add(HostPostureFamily(host_id=host_id,family=MAC,evidence=value,rule_version=posture_mac.RULESET_VERSION))
    elif not _superseded(row.evidence,value):
        row.evidence=value;row.rule_version=posture_mac.RULESET_VERSION


def report_mac(session,host_id):
    row=session.get(HostPostureFamily,(host_id,MAC))
    evidence=row.evidence if row else None
    if row and row.rule_version!=posture_mac.RULESET_VERSION:evidence={'error':'Rule version changed; refresh inventory'}
    result=posture_mac.evaluate_mac(evidence,time.time())
    result['evidence_collected_at']=row.evidence.get('collected_at') if row and isinstance(row.evidence,dict) else None
    result['collection_rule_version']=row.rule_version if row else None
    result['coverage']=('Runtime SELinux mode, configured boot mode and loaded AppArmor profile counts. '
        'Kernel command-line overrides and per-profile policy content are not evaluated. Read-only guidance, not benchmark certification.')
    return result
