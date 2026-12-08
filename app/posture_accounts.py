"""Versioned read-only local-account and authorized-keys posture rules; pure evaluation of already-parsed evidence.

No collection, parsing on targets, storage, API, UI or remediation happens here. Each rule yields
exactly one of pass/fail/not_applicable/unknown, and missing, failed, stale, future-dated, malformed
or incomplete evidence is never reported as compliant.

Evidence shape (bounded, produced by a future collector; secrets are never part of it):
    {'collected_at': epoch seconds, 'source': str, 'error': optional str,
     'uid_min': int,                     # login.defs UID_MIN; system accounts are 1 .. uid_min-1
     'accounts_complete': True only when passwd and shadow were read in full,
     'keys_complete': True only when every account's authorized_keys files were checked,
     'accounts': [{'name': str, 'uid': int, 'password': 'usable'|'locked'|'empty'|'unreadable'}, ...],
     'key_files': [{'account': str, 'writable_by_others': bool, 'owner_ok': bool,
                    'keys': [{'type': str, 'bits': int|None}, ...]}, ...]}
`password` is a classification of the shadow field, never the hash. Key material, comments, options and
file paths are not accepted. Every Linux host has local accounts, so `applicable: false` is not trusted."""
import re

from app.posture import DEFAULT_MAX_AGE,FUTURE_SKEW,STATES

RULESET_VERSION=1
MAX_ACCOUNTS=10000
MAX_KEY_FILES=10000
MAX_KEYS_PER_FILE=1000
MAX_NAMES=10
NAME_CHARS=64
MAX_UID=2**32-2
# Exclusive upper bound for collection times (year 10000 UTC), the bound posture_evidence.normalize uses.
MAX_COLLECTED_AT=253402300800
MIN_RSA_BITS=2048
PASSWORD_STATES=('usable','locked','empty','unreadable')
USABLE=('usable','empty')
WEAK_TYPES=('ssh-dss','ssh-dss-cert-v01@openssh.com')
RSA_TYPES=('ssh-rsa','ssh-rsa-cert-v01@openssh.com')
STRONG_TYPES=('ssh-ed25519','ssh-ed25519-cert-v01@openssh.com','sk-ssh-ed25519@openssh.com','sk-ssh-ed25519-cert-v01@openssh.com',
              'ecdsa-sha2-nistp256','ecdsa-sha2-nistp384','ecdsa-sha2-nistp521','sk-ecdsa-sha2-nistp256@openssh.com',
              'ecdsa-sha2-nistp256-cert-v01@openssh.com','ecdsa-sha2-nistp384-cert-v01@openssh.com','ecdsa-sha2-nistp521-cert-v01@openssh.com',
              'sk-ecdsa-sha2-nistp256-cert-v01@openssh.com')
ACCOUNT_FIELDS=frozenset({'name','uid','password'})
KEY_FILE_FIELDS=frozenset({'account','writable_by_others','owner_ok','keys'})
KEY_FIELDS=frozenset({'type','bits'})

# id, setting, expected description, remediation guidance
UID0=('accounts.uid0_root_only','uid0','only root has UID 0','Give every account other than root a unique non-zero UID, or remove it.')
EMPTY_PASSWORD=('accounts.no_empty_password','empty_password','no account has an empty password','Lock or set a password for accounts with an empty password field (passwd -l <account>).')
SYSTEM_PASSWORD=('accounts.system_no_password','system_password','no system account has a usable password','Lock the password of system accounts (passwd -l <account>); services do not need one.')
KEY_FILE_MODE=('keys.file_permissions','authorized_keys_permissions','authorized_keys files are owned by their user or root and not writable by group or others','Run chown <account> and chmod 600 on the authorized_keys file, and chmod go-w on its directories.')
KEY_STRENGTH=('keys.strong_algorithms','authorized_key_algorithms','no DSA keys and no RSA keys shorter than 2048 bits','Replace DSA and short RSA keys with Ed25519 (or RSA of at least 3072 bits) and remove the old keys.')
ACCOUNT_RULES=(UID0,EMPTY_PASSWORD,SYSTEM_PASSWORD)
KEY_RULES=(KEY_FILE_MODE,KEY_STRENGTH)
ACCOUNTS_RULES=ACCOUNT_RULES+KEY_RULES

_CONTROL=re.compile(r'[\x00-\x1f\x7f]')
_INCOMPLETE_ACCOUNTS='Account evidence is incomplete (passwd or shadow was not fully read)'
_INCOMPLETE_KEYS='Authorized-keys evidence is incomplete (some home directories were not checked)'


def _int(value):
    return type(value) is int


def _result(rule,state,measured,reason):
    return {'rule':rule[0],'setting':rule[1],'state':state,'measured':measured,'expected':rule[2],'reason':reason,'remediation':rule[3] if state=='fail' else None,'rule_version':RULESET_VERSION}


def _evidence_problem(evidence,now,max_age):
    """Return (state,reason) when the evidence cannot support any verdict, else None."""
    if not isinstance(evidence,dict):return 'unknown','No evidence collected'
    if evidence.get('error'):return 'unknown','Collection failed: '+_CONTROL.sub(' ',str(evidence['error']))[:200]
    at=evidence.get('collected_at')
    # A range check rather than math.isfinite, which raises OverflowError for an int too large for a float.
    if type(at) not in (int,float) or not 0<at<MAX_COLLECTED_AT:return 'unknown','Evidence has no valid collection time'
    if at>now+FUTURE_SKEW:return 'unknown','Evidence collection time is in the future'
    if now-at>max_age:return 'unknown','Evidence is stale'
    if evidence.get('applicable') is False:return 'unknown','Evidence claims no local accounts, which a Linux target always has'
    if evidence.get('applicable') not in (None,True):return 'unknown','Evidence has an invalid applicability value'
    return None


def _valid_accounts(entries):
    if not isinstance(entries,list) or len(entries)>MAX_ACCOUNTS:return None
    for e in entries:
        if not isinstance(e,dict) or set(e)!=ACCOUNT_FIELDS:return None
        if not isinstance(e['name'],str) or not _int(e['uid']) or not 0<=e['uid']<=MAX_UID or e['password'] not in PASSWORD_STATES:return None
    return entries


def _valid_key_files(entries):
    if not isinstance(entries,list) or len(entries)>MAX_KEY_FILES:return None
    for f in entries:
        if not isinstance(f,dict) or set(f)!=KEY_FILE_FIELDS or not isinstance(f['account'],str):return None
        if type(f['writable_by_others']) is not bool or type(f['owner_ok']) is not bool:return None
        keys=f['keys']
        if not isinstance(keys,list) or len(keys)>MAX_KEYS_PER_FILE:return None
        for k in keys:
            if not isinstance(k,dict) or set(k)!=KEY_FIELDS or not isinstance(k['type'],str):return None
            if k['bits'] is not None and (not _int(k['bits']) or not 0<k['bits']<=65536):return None
    return entries


def _names(names):
    out=[]
    for raw in names:
        name=_CONTROL.sub('',raw).strip()[:NAME_CHARS] or '(unnamed)'
        if name not in out:out.append(name)
    shown=out[:MAX_NAMES]
    extra=len(out)-len(shown)
    return ', '.join(shown)+(f' (+{extra} more)' if extra else '')


def _verdict(rule,offenders,undecided,complete,fail_reason,pass_measured,pass_reason,incomplete_reason):
    """A positively observed violation fails; otherwise a pass needs complete evidence with nothing undecided."""
    if offenders:return _result(rule,'fail',_names(offenders),fail_reason.format(n=len(set(offenders))))
    if not complete:return _result(rule,'unknown',None,incomplete_reason)
    if undecided:return _result(rule,'unknown',None,undecided)
    return _result(rule,'pass',pass_measured,pass_reason)


def _account_results(accounts,complete,uid_min):
    if accounts is None:return [_result(rule,'unknown',None,'Account evidence is missing or malformed') for rule in ACCOUNT_RULES]
    unreadable=[a for a in accounts if a['password']=='unreadable']
    results=[_verdict(UID0,[a['name'] for a in accounts if a['uid']==0 and a['name']!='root'],None,complete,
                      '{n} account(s) other than root have UID 0','root only','Only root has UID 0',_INCOMPLETE_ACCOUNTS),
             _verdict(EMPTY_PASSWORD,[a['name'] for a in accounts if a['password']=='empty'],
                      'The password state of some accounts could not be read' if unreadable else None,complete,
                      '{n} account(s) have an empty password','none','No account has an empty password',_INCOMPLETE_ACCOUNTS)]
    if not _int(uid_min) or not 1<uid_min<=60000:
        results.append(_result(SYSTEM_PASSWORD,'unknown',None,'UID_MIN is missing or invalid, so system accounts cannot be identified'))
        return results
    system=[a for a in accounts if 0<a['uid']<uid_min]
    results.append(_verdict(SYSTEM_PASSWORD,[a['name'] for a in system if a['password'] in USABLE],
                            'The password state of some system accounts could not be read' if any(a['password']=='unreadable' for a in system) else None,complete,
                            '{n} system account(s) have a usable password','none','No system account has a usable password',_INCOMPLETE_ACCOUNTS))
    return results


def _key_weak(key):
    """True when weak, False when strong, None when it cannot be assessed."""
    if key['type'] in WEAK_TYPES:return True
    if key['type'] in RSA_TYPES:return None if key['bits'] is None else key['bits']<MIN_RSA_BITS
    if key['type'] in STRONG_TYPES:return False
    return None


def _key_results(files,complete):
    if files is None:return [_result(rule,'unknown',None,'Authorized-keys evidence is missing or malformed') for rule in KEY_RULES]
    exposed=[f['account'] for f in files if f['writable_by_others'] or not f['owner_ok']]
    weak=[f['account'] for f in files if any(_key_weak(k) for k in f['keys'])]
    unassessed=any(_key_weak(k) is None for f in files for k in f['keys'])
    return [_verdict(KEY_FILE_MODE,exposed,None,complete,'{n} account(s) have an authorized_keys file that others can modify',
                     'safe','Every authorized_keys file is owned by its user or root and not writable by others',_INCOMPLETE_KEYS),
            _verdict(KEY_STRENGTH,weak,'Some keys have an unrecognized type or an unknown RSA size' if unassessed else None,complete,
                     '{n} account(s) authorize DSA or short RSA keys','none','No DSA or short RSA keys are authorized',_INCOMPLETE_KEYS)]


def evaluate_accounts(evidence,now,max_age=DEFAULT_MAX_AGE):
    """Evaluate bounded, already-parsed account and authorized-keys evidence into the posture.evaluate_ssh report shape."""
    problem=_evidence_problem(evidence,now,max_age)
    if problem:
        results=[_result(rule,problem[0],None,problem[1]) for rule in ACCOUNTS_RULES]
    else:
        results=(_account_results(_valid_accounts(evidence.get('accounts')),evidence.get('accounts_complete') is True,evidence.get('uid_min'))+
                 _key_results(_valid_key_files(evidence.get('key_files')),evidence.get('keys_complete') is True))
    counts={s:sum(r['state']==s for r in results) for s in STATES}
    overall='fail' if counts['fail'] else 'unknown' if counts['unknown'] else 'not_applicable' if counts['not_applicable']==len(results) else 'pass'
    return {'ruleset':'accounts','version':RULESET_VERSION,'state':overall,'counts':counts,'results':results,
            'collected_at':evidence.get('collected_at') if problem is None else None,
            'source':_CONTROL.sub(' ',str(evidence.get('source','')))[:100] if isinstance(evidence,dict) else ''}
