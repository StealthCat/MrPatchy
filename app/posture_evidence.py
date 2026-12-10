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
    if set(raw)-{'version','collected_at','source','settings','error','match'}:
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
    if 'match' in raw:value['match']=normalize_match(raw['match'])
    return value


MATCH_MAX_VALUES=16
MATCH_MAX_BLOCKS=10000


def normalize_match(raw):
    """Checked keyword values set inside sshd Match blocks (#2480). Anything malformed is incomplete coverage.

    Values are kept as reported, so an unexpected word still reaches the rule as a failing override."""
    incomplete={'complete':False,'blocks':None,'overrides':{}}
    if not isinstance(raw,dict) or set(raw)!={'complete','blocks','overrides'}:return incomplete
    blocks,overrides=raw['blocks'],raw['overrides']
    if type(raw['complete']) is not bool or type(blocks) is not int or not 0<=blocks<=MATCH_MAX_BLOCKS:return incomplete
    if not isinstance(overrides,dict) or set(overrides)-KEYS or (overrides and not blocks):return incomplete
    clean={}
    for key in sorted(overrides):
        items=overrides[key]
        # Validate every item before the duplicate check: set() raises TypeError on a nested list or dict.
        if (not isinstance(items,list) or not 0<len(items)<=MATCH_MAX_VALUES or
                not all(isinstance(item,str) and 0<len(item)<=64 and item.isascii() and
                        all(ch.islower() or ch.isdigit() or ch=='-' for ch in item) for item in items) or
                len(set(items))!=len(items)):
            return dict(incomplete,blocks=blocks)
        clean[key]=list(items)
    return {'complete':raw['complete'],'blocks':blocks,'overrides':clean}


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
    match=row.evidence.get('match') if row and isinstance(row.evidence,dict) else None
    result['match_blocks']=match.get('blocks') if isinstance(match,dict) else None
    if not isinstance(match,dict):
        result['coverage']='Global sshd defaults only; connection-specific Match blocks are not evaluated. Read-only guidance, not benchmark certification.'
    elif match.get('complete'):
        result['coverage']=('Global sshd defaults and checked settings inside %d Match block(s). Which connections a Match block applies to is not evaluated. Read-only guidance, not benchmark certification.'%match['blocks'])
    else:
        result['coverage']='Global sshd defaults; Match-block settings could not be fully read, so passing rules are withheld. Read-only guidance, not benchmark certification.'
    return result
