"""Versioned read-only sudo posture rules; pure evaluation of already-parsed sudoers evidence.

No collection, parsing on targets, storage, API, UI or remediation happens here. Each rule yields
exactly one of pass/fail/not_applicable/unknown, and missing, failed, stale, future-dated, malformed
or incomplete evidence is never reported as compliant.

Evidence shape (bounded, produced by a future collector):
    {'collected_at': epoch seconds, 'source': str, 'error': optional str,
     'applicable': False only when sudo has no policy on the target,
     'complete': True only when every sudoers include was read,
     'sudo_version': optional '1.9.15p5' style string,
     'defaults': [{'name': str, 'negated': bool, 'value': str|None}, ...]  # global Defaults, file order
     'rules': [{'principal': str, 'nopasswd': bool, 'all_commands': bool}, ...]}
Scoped Defaults (Defaults:user, Defaults@host, ...) are out of scope and must not be included."""
import math
import re

from app.posture import DEFAULT_MAX_AGE,FUTURE_SKEW,STATES

RULESET_VERSION=1
MAX_ENTRIES=5000
MAX_PRINCIPALS=10
PRINCIPAL_CHARS=64
USE_PTY_DEFAULT_SINCE=(1,9,14)  # sudo enables use_pty by default from 1.9.14

# id, setting, expected description, remediation guidance
NOPASSWD_ALL=('sudo.no_nopasswd_all','nopasswd_all','no rule grants NOPASSWD for ALL commands','Remove NOPASSWD from rules that allow ALL commands, or restrict them to specific commands.')
AUTHENTICATE=('sudo.authenticate','authenticate','authenticate not disabled by global Defaults','Remove "Defaults !authenticate" so sudo asks users for a password.')
USE_PTY=('sudo.use_pty','use_pty','use_pty enabled','Add "Defaults use_pty" so commands run in a pseudo-terminal.')
LOGFILE=('sudo.logfile','logfile','a sudo logfile is configured','Add "Defaults logfile=/var/log/sudo.log" (or another protected path).')
SUDO_RULES=(NOPASSWD_ALL,AUTHENTICATE,USE_PTY,LOGFILE)
DEFAULTS_RULES=(AUTHENTICATE,USE_PTY,LOGFILE)

_CONTROL=re.compile(r'[\x00-\x1f\x7f]')
_VERSION=re.compile(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})')


def _result(rule,state,measured,reason):
    return {'rule':rule[0],'setting':rule[1],'state':state,'measured':measured,'expected':rule[2],'reason':reason,'remediation':rule[3] if state=='fail' else None,'rule_version':RULESET_VERSION}


def _evidence_problem(evidence,now,max_age):
    """Return (state,reason) when the evidence cannot support any verdict, else None."""
    if not isinstance(evidence,dict):return 'unknown','No evidence collected'
    if evidence.get('error'):return 'unknown','Collection failed: '+_CONTROL.sub(' ',str(evidence['error']))[:200]
    at=evidence.get('collected_at')
    if type(at) not in (int,float) or not math.isfinite(at):return 'unknown','Evidence has no valid collection time'
    if at>now+FUTURE_SKEW:return 'unknown','Evidence collection time is in the future'
    if now-at>max_age:return 'unknown','Evidence is stale'
    if evidence.get('applicable') is False:
        # Absence is only trusted when it is fresh and reports no policy at all.
        if evidence.get('defaults') not in (None,[]) or evidence.get('rules') not in (None,[]):
            return 'unknown','Evidence reports sudoers policy for an absent sudo'
        return 'not_applicable','sudo has no policy on this target'
    if evidence.get('applicable') not in (None,True):return 'unknown','Evidence has an invalid applicability value'
    return None


def _valid_defaults(entries):
    if not isinstance(entries,list) or len(entries)>MAX_ENTRIES:return None
    out=[]
    for e in entries:
        if not isinstance(e,dict) or not isinstance(e.get('name'),str) or type(e.get('negated')) is not bool:return None
        value=e.get('value')
        if value is not None and not isinstance(value,str):return None
        out.append((e['name'].strip().lower(),e['negated'],value))
    return out


def _valid_rules(entries):
    if not isinstance(entries,list) or len(entries)>MAX_ENTRIES:return None
    for e in entries:
        if not isinstance(e,dict) or not isinstance(e.get('principal'),str) or type(e.get('nopasswd')) is not bool or type(e.get('all_commands')) is not bool:return None
    return entries


def _last(defaults,name):
    """sudo applies global Defaults in order, so the last matching entry is effective."""
    found=None
    for entry in defaults:
        if entry[0]==name:found=entry
    return found


def _principals(grants):
    names=[]
    for g in grants:
        name=_CONTROL.sub('',g['principal']).strip()[:PRINCIPAL_CHARS] or '(unnamed)'
        if name not in names:names.append(name)
    shown=names[:MAX_PRINCIPALS]
    extra=len(names)-len(shown)
    return ', '.join(shown)+(f' (+{extra} more)' if extra else '')


def _version(raw):
    if not isinstance(raw,str):return None
    m=_VERSION.match(raw.strip()[:40])
    return tuple(int(x) for x in m.groups()) if m else None


def _nopasswd_result(rules,complete):
    if rules is None:return _result(NOPASSWD_ALL,'unknown',None,'Sudoers rules are missing or malformed')
    grants=[r for r in rules if r['nopasswd'] and r['all_commands']]
    if grants:return _result(NOPASSWD_ALL,'fail',_principals(grants),f'{len(grants)} rule(s) grant NOPASSWD for ALL commands')
    if not complete:return _result(NOPASSWD_ALL,'unknown',None,'Sudoers evidence is incomplete (an include was unreadable or skipped)')
    return _result(NOPASSWD_ALL,'pass','none','No passwordless ALL grant found')


def _defaults_result(rule,defaults,sudo_version):
    entry=_last(defaults,rule[1])
    if rule is AUTHENTICATE:
        if entry and entry[1]:return _result(rule,'fail','disabled','Global Defaults disable authentication')
        return _result(rule,'pass','enabled','Authentication is not disabled')
    if rule is USE_PTY:
        if entry:
            return _result(rule,'fail','disabled','Global Defaults disable use_pty') if entry[1] else _result(rule,'pass','enabled','use_pty is set')
        version=_version(sudo_version)
        if version is None:return _result(rule,'unknown',None,'use_pty not set and the sudo version is unknown, so its built-in default cannot be determined')
        if version>=USE_PTY_DEFAULT_SINCE:return _result(rule,'pass','enabled (default)','use_pty is enabled by default in this sudo version')
        return _result(rule,'fail','not set','use_pty is not set and is off by default in this sudo version')
    # logfile: off by default; a value is configured only by a non-negated entry with a path.
    if entry is None:return _result(rule,'fail','not configured','No sudo logfile is configured')
    if entry[1]:return _result(rule,'fail','disabled','Global Defaults disable the sudo logfile')
    if not (entry[2] or '').strip():return _result(rule,'unknown',None,'logfile is set without a path')
    return _result(rule,'pass','configured','A sudo logfile is configured')


def evaluate_sudo(evidence,now,max_age=DEFAULT_MAX_AGE):
    """Evaluate bounded, already-parsed sudoers evidence into the same report shape as posture.evaluate_ssh."""
    problem=_evidence_problem(evidence,now,max_age)
    results=[]
    if problem:
        results=[_result(rule,problem[0],None,problem[1]) for rule in SUDO_RULES]
    else:
        complete=evidence.get('complete') is True
        defaults=_valid_defaults(evidence.get('defaults'))
        rules=_valid_rules(evidence.get('rules'))
        results.append(_nopasswd_result(rules,complete))
        for rule in DEFAULTS_RULES:
            if defaults is None:results.append(_result(rule,'unknown',None,'Global Defaults are missing or malformed'))
            elif not complete:results.append(_result(rule,'unknown',None,'Sudoers evidence is incomplete (an include was unreadable or skipped)'))
            else:results.append(_defaults_result(rule,defaults,evidence.get('sudo_version')))
    counts={s:sum(r['state']==s for r in results) for s in STATES}
    overall='fail' if counts['fail'] else 'unknown' if counts['unknown'] else 'not_applicable' if counts['not_applicable']==len(results) else 'pass'
    return {'ruleset':'sudo','version':RULESET_VERSION,'state':overall,'counts':counts,'results':results,
            'collected_at':evidence.get('collected_at') if problem is None or problem[0]=='not_applicable' else None,
            'source':_CONTROL.sub(' ',str(evidence.get('source','')))[:100] if isinstance(evidence,dict) else ''}
