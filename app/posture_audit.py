"""Versioned read-only audit and system-logging posture rules; pure evaluation of already-parsed evidence.

No collection, audit-rule review, storage, API, UI or remediation happens here. Each rule yields exactly
one of pass/fail/not_applicable/unknown, and missing, failed, stale, future-dated, malformed or
incomplete evidence is never reported as compliant.

Evidence shape (bounded, produced by a future collector):
    {'collected_at': epoch seconds, 'source': str, 'error': optional str,
     'applicable': False only when the target has no kernel or init of its own (for example a container),
     'complete': True only when every supported logger was queried with sufficient privilege,
     'audit': {'daemon_active': bool|None, 'enabled_at_boot': bool|None,
               'kernel_enabled': 0|1|2|None (auditctl -s "enabled"), 'rule_count': int|None (auditctl -l)},
     'logging': {'journald_active': bool|None, 'journald_storage': one of JOURNALD_STORAGE|None,
                 'journal_dir_exists': bool|None (/var/log/journal is a directory),
                 'syslog_daemons': [{'name': one of SYSLOG_DAEMONS, 'active': bool}, ...]}}
The audit fields are direct observations of auditd and the kernel, so a reported negative is a failure
even when other evidence is incomplete. "No logger retains messages" is different: a logger that was
not queried could still retain them, so that failure needs complete evidence."""
import math
import re

from app.posture import DEFAULT_MAX_AGE,FUTURE_SKEW,STATES

RULESET_VERSION=1
JOURNALD_STORAGE=('persistent','auto','volatile','none')
SYSLOG_DAEMONS=('rsyslog','syslog-ng','sysklogd')
MAX_RULE_COUNT=1_000_000
KERNEL_STATES={0:'disabled',1:'enabled',2:'enabled (locked)'}

# id, setting, expected description, remediation guidance
DAEMON=('audit.daemon_active','auditd_active','the audit daemon (auditd) is running','Install and start auditd so kernel audit events are recorded.')
BOOT=('audit.enabled_at_boot','auditd_enabled_at_boot','auditd is enabled at boot','Enable auditd at boot (for example systemctl enable auditd).')
KERNEL=('audit.kernel_enabled','kernel_audit_enabled','kernel auditing is enabled (auditctl -s enabled 1 or 2)','Enable kernel auditing (remove audit=0 from the kernel command line and run auditctl -e 1).')
RULES=('audit.rules_loaded','audit_rule_count','at least one audit rule is loaded','Load a reviewed audit ruleset (for example with augenrules --load).')
RETAINED=('logging.retained','log_retention','system log messages are kept on persistent storage or by an active syslog daemon','Set journald Storage=persistent (or create /var/log/journal with Storage=auto), or run a syslog daemon that writes to disk.')
AUDIT_RULES=(DAEMON,BOOT,KERNEL,RULES,RETAINED)

_CONTROL=re.compile(r'[\x00-\x1f\x7f]')
_INCOMPLETE='Logging evidence is incomplete (a logger was not queried or access was denied)'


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
        # Absence is only trusted when it is fresh and reports no audit or logging state at all.
        if any(evidence.get(key) not in (None,{}) for key in ('audit','logging')):
            return 'unknown','Evidence reports audit or logging state for a target without its own kernel or init'
        return 'not_applicable','The target has no kernel or init of its own to audit'
    if evidence.get('applicable') not in (None,True):return 'unknown','Evidence has an invalid applicability value'
    return None


def _bool_result(rule,audit,key,true_reason,false_reason,measured):
    value=audit.get(key)
    if value is None:return _result(rule,'unknown',None,'Not reported')
    if type(value) is not bool:return _result(rule,'unknown',None,'Evidence is missing or malformed')
    return _result(rule,'pass' if value else 'fail',measured[value],true_reason if value else false_reason)


def _kernel_result(audit):
    value=audit.get('kernel_enabled')
    if value is None:return _result(KERNEL,'unknown',None,'Kernel audit status not reported')
    if type(value) is not int or value not in KERNEL_STATES:return _result(KERNEL,'unknown',None,'Kernel audit status is missing or malformed')
    if value:return _result(KERNEL,'pass',KERNEL_STATES[value],'Kernel auditing is enabled')
    return _result(KERNEL,'fail',KERNEL_STATES[0],'Kernel auditing is disabled')


def _rules_result(audit):
    value=audit.get('rule_count')
    if value is None:return _result(RULES,'unknown',None,'Loaded audit rules not reported')
    if type(value) is not int or not 0<=value<=MAX_RULE_COUNT:return _result(RULES,'unknown',None,'Loaded audit rule count is missing or malformed')
    if value:return _result(RULES,'pass',str(value),'Audit rules are loaded')
    return _result(RULES,'fail','0','No audit rules are loaded')


def _valid_daemons(entries):
    """Return the syslog daemon list, or None when it is missing, duplicated or malformed."""
    if not isinstance(entries,list):return None
    seen=set()
    for e in entries:
        if not isinstance(e,dict) or e.get('name') not in SYSLOG_DAEMONS or e['name'] in seen:return None
        if type(e.get('active')) is not bool:return None
        seen.add(e['name'])
    return entries


def _retained_result(logging,complete):
    if not isinstance(logging,dict):return _result(RETAINED,'unknown',None,'Logging evidence is missing or malformed')
    active=logging.get('journald_active')
    storage=logging.get('journald_storage')
    journal_dir=logging.get('journal_dir_exists')
    daemons=_valid_daemons(logging.get('syslog_daemons'))
    if (active is not None and type(active) is not bool) or (storage is not None and storage not in JOURNALD_STORAGE) \
            or (journal_dir is not None and type(journal_dir) is not bool) or daemons is None:
        return _result(RETAINED,'unknown',None,'Logging evidence is missing or malformed')
    syslog=sorted(d['name'] for d in daemons if d['active'])
    if active is True and (storage=='persistent' or (storage=='auto' and journal_dir is True)):
        return _result(RETAINED,'pass','journald '+storage+(', '+', '.join(syslog) if syslog else ''),'journald keeps messages on persistent storage')
    if syslog:return _result(RETAINED,'pass',', '.join(syslog),'A syslog daemon is active')
    # Nothing observed retains messages; that is only a failure when every logger was observed.
    if not complete:return _result(RETAINED,'unknown',None,_INCOMPLETE)
    if active is None or (active is True and (storage is None or (storage=='auto' and journal_dir is None))):
        return _result(RETAINED,'unknown',None,'journald storage was not fully reported')
    measured='journald inactive' if active is False else 'journald '+storage+(' without /var/log/journal' if storage=='auto' else '')
    return _result(RETAINED,'fail',measured+'; no syslog daemon','No logger keeps system messages on persistent storage')


def evaluate_audit(evidence,now,max_age=DEFAULT_MAX_AGE):
    """Evaluate bounded, already-parsed audit and logging evidence into the same report shape as posture.evaluate_ssh."""
    problem=_evidence_problem(evidence,now,max_age)
    if problem:
        results=[_result(rule,problem[0],None,problem[1]) for rule in AUDIT_RULES]
    else:
        audit=evidence.get('audit')
        if isinstance(audit,dict):
            audit_results=[_bool_result(DAEMON,audit,'daemon_active','auditd is running','auditd is not running',{True:'running',False:'not running'}),
                           _bool_result(BOOT,audit,'enabled_at_boot','auditd is enabled at boot','auditd is not enabled at boot',{True:'enabled',False:'disabled'}),
                           _kernel_result(audit),_rules_result(audit)]
        else:
            audit_results=[_result(rule,'unknown',None,'Audit evidence is missing or malformed') for rule in (DAEMON,BOOT,KERNEL,RULES)]
        results=audit_results+[_retained_result(evidence.get('logging'),evidence.get('complete') is True)]
    counts={s:sum(r['state']==s for r in results) for s in STATES}
    overall='fail' if counts['fail'] else 'unknown' if counts['unknown'] else 'not_applicable' if counts['not_applicable']==len(results) else 'pass'
    return {'ruleset':'audit','version':RULESET_VERSION,'state':overall,'counts':counts,'results':results,
            'collected_at':evidence.get('collected_at') if problem is None or problem[0]=='not_applicable' else None,
            'source':_CONTROL.sub(' ',str(evidence.get('source','')))[:100] if isinstance(evidence,dict) else ''}
