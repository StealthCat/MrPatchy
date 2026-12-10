"""Versioned read-only security posture rules; pure evaluation of stored evidence, no target I/O.

Each rule yields exactly one of pass/fail/not_applicable/unknown. Missing, failed, stale or
future-dated evidence is never reported as compliant."""
RULESET_VERSION=1
STATES=('pass','fail','not_applicable','unknown')
DEFAULT_MAX_AGE=86400
FUTURE_SKEW=300
# Exclusive upper bound for evidence collection times (year 10000 UTC), shared with ingest normalization.
MAX_COLLECTED_AT=253402300800


def valid_collected_at(at):
    """True for an int/float epoch time strictly inside (0, MAX_COLLECTED_AT).

    A range comparison rather than math.isfinite: an int too large for a float would raise
    OverflowError there. NaN and +/-inf fail the comparison."""
    return type(at) in (int,float) and 0<at<MAX_COLLECTED_AT


def _in(*allowed):return lambda v:v in allowed
def _max_int(limit):
    def check(v):
        try:return 0<int(v)<=limit
        except (TypeError,ValueError):return False
    return check

# id, sshd keyword, expected description, predicate, remediation guidance
SSH_RULES=(
    ('ssh.permitrootlogin','permitrootlogin','no, prohibit-password or forced-commands-only',_in('no','prohibit-password','without-password','forced-commands-only'),'Set PermitRootLogin to no or prohibit-password.'),
    ('ssh.passwordauthentication','passwordauthentication','no',_in('no'),'Set PasswordAuthentication to no once key-based access is verified.'),
    ('ssh.permitemptypasswords','permitemptypasswords','no',_in('no'),'Set PermitEmptyPasswords to no.'),
    ('ssh.pubkeyauthentication','pubkeyauthentication','yes',_in('yes'),'Set PubkeyAuthentication to yes.'),
    ('ssh.x11forwarding','x11forwarding','no',_in('no'),'Set X11Forwarding to no unless required.'),
    ('ssh.maxauthtries','maxauthtries','1 to 4',_max_int(4),'Set MaxAuthTries to 4 or lower.'),
)


def _result(rule,state,measured,reason):
    return {'rule':rule[0],'setting':rule[1],'state':state,'measured':measured,'expected':rule[2],'reason':reason,'remediation':rule[4] if state=='fail' else None,'rule_version':RULESET_VERSION}


def _evidence_problem(evidence,now,max_age):
    """Return (state,reason) when the evidence cannot support a verdict, else None."""
    if not isinstance(evidence,dict):return 'unknown','No evidence collected'
    if evidence.get('error'):return 'unknown','Collection failed: '+str(evidence['error'])[:200]
    at=evidence.get('collected_at')
    if not valid_collected_at(at):return 'unknown','Evidence has no valid collection time'
    if at>now+FUTURE_SKEW:return 'unknown','Evidence collection time is in the future'
    if now-at>max_age:return 'unknown','Evidence is stale'
    settings=evidence.get('settings')
    if evidence.get('applicable') is False:
        # Absence is only trusted when it is fresh and not contradicted by reported settings.
        if settings not in (None,{}):return 'unknown','Evidence reports settings for an absent SSH daemon'
        return 'not_applicable','SSH daemon is not present on this target'
    if not isinstance(settings,dict):return 'unknown','Evidence has no settings'
    return None


def _match_result(rule,value,match):
    """A passing global value checked against values set inside sshd Match blocks (#2480).

    Evidence without a 'match' key comes from older helpers and keeps the global verdict. A malformed
    or incomplete Match report never yields a pass."""
    if not isinstance(match,dict):return _result(rule,'unknown',value,'Match-block settings were not readable')
    overrides=match.get('overrides') if isinstance(match.get('overrides'),dict) else {}
    values=overrides.get(rule[1]) or []
    values=[item.strip().lower()[:200] for item in values if isinstance(item,str)] if isinstance(values,list) else []
    failing=[item for item in values if not rule[3](item)]
    if failing:
        return _result(rule,'fail',value+' (global); '+', '.join(failing[:4])+' in a Match block',
            'A connection-specific Match block sets a value that does not match')
    if match.get('complete') is not True:
        return _result(rule,'unknown',value+' (global)','Global value matches, but Match-block settings could not be fully read')
    if values:return _result(rule,'pass',value+' (global); '+', '.join(values[:4])+' in a Match block','Global and Match-block values match')
    return _result(rule,'pass',value,'Matches expected value; no Match block sets it')


def evaluate_ssh(evidence,now,max_age=DEFAULT_MAX_AGE):
    """Evaluate bounded `sshd -T` style evidence: {'collected_at','source','settings':{keyword:value}}."""
    problem=_evidence_problem(evidence,now,max_age)
    settings=evidence['settings'] if problem is None else {}
    match=evidence.get('match') if problem is None else None
    results=[]
    for rule in SSH_RULES:
        if problem:results.append(_result(rule,problem[0],None,problem[1]));continue
        raw=settings.get(rule[1])
        if raw is not None and not isinstance(raw,str):results.append(_result(rule,'unknown',None,'Setting has an unsupported value type'));continue
        if raw is None or not raw.strip():results.append(_result(rule,'unknown',None,'Setting not reported'));continue
        value=raw.strip().lower()[:200]
        ok=rule[3](value)
        if ok and match is not None:results.append(_match_result(rule,value,match));continue
        results.append(_result(rule,'pass' if ok else 'fail',value,'Matches expected value' if ok else 'Does not match expected value'))
    counts={s:sum(r['state']==s for r in results) for s in STATES}
    overall='fail' if counts['fail'] else 'unknown' if counts['unknown'] else 'not_applicable' if counts['not_applicable']==len(results) else 'pass'
    return {'ruleset':'ssh','version':RULESET_VERSION,'state':overall,'counts':counts,'results':results,
            'collected_at':evidence.get('collected_at') if problem is None or problem[0]=='not_applicable' else None,'source':str(evidence.get('source',''))[:100] if isinstance(evidence,dict) else ''}
