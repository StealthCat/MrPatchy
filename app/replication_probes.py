"""Reviewed database replication-health adapters for rollout health gates (#338, #2484).

This is a pure, unwired contract. An administrator reviews a definition naming one fixed
adapter kind and its bounds; the definition carries no host, port, credential, SQL or
command, because the fixed target adapter only reads the server's own local replica
status. ``evaluate`` turns one adapter observation into a health verdict. A missing,
malformed, stale, future-dated, timed-out or unavailable observation, an unknown (NULL)
lag and a stopped replication thread or WAL receiver are never healthy.
"""
import math
import re

KINDS=('mysql-replica','postgres-standby')
MAX_LAG=86400
MIN_AGE,MAX_AGE=10,3600
CLOCK_SKEW=30
STATUSES=('ok','timeout','unavailable','error')
NAME=re.compile(r'[a-z0-9][a-z0-9_.-]{0,39}')
FIELDS={'name','kind','max_lag_seconds','max_age_seconds','required','reason'}
_SECRETS=(re.compile(r'(?i)\b(password|passwd|pwd|secret|token)\s*[=:]\s*\S+'),
          re.compile(r'((?:[a-z][a-z0-9+.-]*://)?[^/\s:@=]+):[^@\s/]+@',re.I))


def _int(value,low,high,label):
    if type(value) is not int or not low<=value<=high:
        raise ValueError(f'{label} must be a whole number from {low} to {high}')
    return value


def normalize(definition):
    """Validate one reviewed replication probe and return its canonical form."""
    if not isinstance(definition,dict):raise ValueError('A replication probe must be an object')
    extra=set(definition)-FIELDS
    if extra:raise ValueError('Unsupported replication probe field: '+sorted(extra)[0])
    name=definition.get('name')
    if not isinstance(name,str) or not NAME.fullmatch(name):
        raise ValueError('Probe names use 1–40 lowercase letters, digits, dot, dash or underscore')
    kind=definition.get('kind')
    if kind not in KINDS:raise ValueError('Replication probe kind must be mysql-replica or postgres-standby')
    required=definition.get('required',True)
    if type(required) is not bool:raise ValueError('Probe required must be true or false')
    reason=definition.get('reason')
    if not isinstance(reason,str) or not 1<=len(reason.strip())<=200 or any(ord(c)<32 for c in reason):
        raise ValueError('Record why the probe is required (1–200 characters)')
    return {'name':name,'kind':kind,
            'max_lag_seconds':_int(definition.get('max_lag_seconds'),0,MAX_LAG,'Maximum lag'),
            'max_age_seconds':_int(definition.get('max_age_seconds',60),MIN_AGE,MAX_AGE,'Maximum result age'),
            'required':required,'reason':reason.strip()}


def redact(text):
    """Bound adapter error text and remove credential-looking fragments."""
    text=''.join(c if c.isprintable() else ' ' for c in str(text))
    text=_SECRETS[0].sub(lambda m:m.group(1)+'=[redacted]',text)
    text=_SECRETS[1].sub(lambda m:m.group(1)+':[redacted]@',text)
    return text[:200]


def _verdict(healthy,reason,lag=None):
    return {'healthy':healthy,'reason':reason,'lag_seconds':lag}


def _number(value):
    return type(value) in (int,float) and math.isfinite(value)


def evaluate(definition,observation,now):
    """Decide replica health from one fixed-adapter observation at epoch time ``now``."""
    if not isinstance(observation,dict) or observation.get('name')!=definition['name'] or observation.get('kind')!=definition['kind']:
        return _verdict(False,'no trustworthy result')
    status=observation.get('status')
    if status not in STATUSES:return _verdict(False,'no trustworthy result')
    if status!='ok':
        detail=redact(observation.get('error',''))
        label={'timeout':'adapter timed out','unavailable':'replica status unavailable','error':'adapter error'}[status]
        return _verdict(False,label+(': '+detail if detail else ''))
    observed=observation.get('observed_at')
    if not _number(observed) or not _number(now):return _verdict(False,'no trustworthy result')
    if observed>now+CLOCK_SKEW:return _verdict(False,'result is dated in the future')
    if now-observed>definition['max_age_seconds']:return _verdict(False,'result is stale')
    if definition['kind']=='mysql-replica':
        io,sql=observation.get('io_running'),observation.get('sql_running')
        if type(io) is not bool or type(sql) is not bool:return _verdict(False,'no trustworthy result')
        if not io or not sql:
            stopped=[n for n,v in (('IO',io),('SQL',sql)) if not v]
            return _verdict(False,'replication '+' and '.join(stopped)+' thread stopped')
    else:
        recovery,streaming=observation.get('in_recovery'),observation.get('receiver_streaming')
        if type(recovery) is not bool or type(streaming) is not bool:return _verdict(False,'no trustworthy result')
        if not recovery:return _verdict(False,'server is not in recovery as a standby')
        if not streaming:return _verdict(False,'WAL receiver is not streaming')
    lag=observation.get('lag_seconds')
    if lag is None:return _verdict(False,'replication lag is unknown')
    if not _number(lag) or lag<0:return _verdict(False,'no trustworthy result')
    if lag>definition['max_lag_seconds']:
        return _verdict(False,f"replication lag {lag:g}s exceeds {definition['max_lag_seconds']}s",lag)
    return _verdict(True,'replica healthy',lag)
