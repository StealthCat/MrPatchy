"""Bounded current SSH posture evidence; no provider or target I/O on reads."""
import time
from . import posture
from .db import HostPosture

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
    if type(at) not in (int,float) or not 0<at<253402300800:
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


def store(session,host_id,raw):
    value=normalize(raw)
    row=session.get(HostPosture,host_id)
    if row is None:session.add(HostPosture(host_id=host_id,evidence=value,rule_version=posture.RULESET_VERSION))
    else:
        previous=row.evidence.get('collected_at',0)
        if (not value.get('error') and
                0<previous<=time.time()+posture.FUTURE_SKEW and 0<value.get('collected_at',0)<previous):return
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
