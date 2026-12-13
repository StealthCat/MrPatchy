"""Versioned read-only host firewall posture rules; pure evaluation of already-parsed firewall evidence.

No collection, rule parsing, storage, API, UI or remediation happens here. Each rule yields exactly
one of pass/fail/not_applicable/unknown, and missing, failed, stale, future-dated, malformed or
incomplete evidence is never reported as compliant.

Evidence shape (bounded, with native nftables observations from the bridge):
    {'collected_at': epoch seconds, 'source': str, 'error': optional str,
     'applicable': False only when the target has no host network stack of its own to filter,
     'complete': True only when every supported backend was queried with sufficient privilege,
     'backends': [{'name': one of BACKENDS, 'active': bool, 'enabled_at_boot': bool|None}, ...],
     'inbound_default': {'ipv4': 'drop'|'reject'|'accept'|None, 'ipv6': 'drop'|'reject'|'accept'|None},
     'ipv6_enabled': bool|None}
`inbound_default` is the effective verdict for unmatched inbound packets, as computed by the collector
across every netfilter input hook it observed (a chain policy or a terminal catch-all rule). A deny on
any hook is final in netfilter, so an observed deny stays a deny even when other hooks were not read;
an observed accept does not, because an unread hook could still drop."""
import re

from app.posture import DEFAULT_MAX_AGE,FUTURE_SKEW,STATES

RULESET_VERSION=1
BACKENDS=('nftables','iptables','ufw','firewalld')
DENY=('drop','reject')
VERDICTS=DENY+('accept',)

# id, setting, expected description, remediation guidance
ACTIVE=('firewall.active','active_backend','a host firewall backend is active','Enable a host firewall (nftables, firewalld or ufw) with a reviewed inbound ruleset.')
INBOUND_V4=('firewall.inbound_default_ipv4','inbound_default_ipv4','unmatched inbound IPv4 traffic is dropped or rejected','Set the IPv4 input default to drop (or add a final reject rule) after allowing required services.')
INBOUND_V6=('firewall.inbound_default_ipv6','inbound_default_ipv6','unmatched inbound IPv6 traffic is dropped or rejected','Set the IPv6 input default to drop (or add a final reject rule), or disable IPv6 if it is unused.')
PERSISTENT=('firewall.enabled_at_boot','enabled_at_boot','every active firewall backend is enabled at boot','Enable the firewall service so its rules load at boot (for example systemctl enable nftables).')
FIREWALL_RULES=(ACTIVE,INBOUND_V4,INBOUND_V6,PERSISTENT)

_MAX_COLLECTED_AT=253402300800  # year 10000 UTC, the bound posture_evidence.normalize applies at ingest
_CONTROL=re.compile(r'[\x00-\x1f\x7f]')
_INCOMPLETE='Firewall evidence is incomplete (a backend was not queried or access was denied)'


def _result(rule,state,measured,reason):
    return {'rule':rule[0],'setting':rule[1],'state':state,'measured':measured,'expected':rule[2],'reason':reason,'remediation':rule[3] if state=='fail' else None,'rule_version':RULESET_VERSION}


def _evidence_problem(evidence,now,max_age):
    """Return (state,reason) when the evidence cannot support any verdict, else None."""
    if not isinstance(evidence,dict):return 'unknown','No evidence collected'
    if evidence.get('error'):return 'unknown','Collection failed: '+_CONTROL.sub(' ',str(evidence['error']))[:200]
    at=evidence.get('collected_at')
    # A range check, not math.isfinite: an oversized int would raise OverflowError in float conversion.
    if type(at) not in (int,float) or not 0<at<_MAX_COLLECTED_AT:return 'unknown','Evidence has no valid collection time'
    if at>now+FUTURE_SKEW:return 'unknown','Evidence collection time is in the future'
    if now-at>max_age:return 'unknown','Evidence is stale'
    if evidence.get('applicable') is False:
        # Absence is only trusted when it is fresh and reports no firewall state at all.
        if any(evidence.get(key) not in (None,[],{}) for key in ('backends','inbound_default')):
            return 'unknown','Evidence reports firewall state for a target without its own network stack'
        return 'not_applicable','The target has no host network stack of its own to filter'
    if evidence.get('applicable') not in (None,True):return 'unknown','Evidence has an invalid applicability value'
    return None


def _valid_backends(entries):
    """Return the backend list, or None when it is missing, duplicated or malformed.

    Names are unique and allowlisted, so a valid list has at most len(BACKENDS) entries."""
    if not isinstance(entries,list):return None
    seen=set()
    for e in entries:
        if not isinstance(e,dict) or e.get('name') not in BACKENDS or e['name'] in seen:return None
        if type(e.get('active')) is not bool:return None
        if e.get('enabled_at_boot') is not None and type(e['enabled_at_boot']) is not bool:return None
        seen.add(e['name'])
    return entries


def _verdict(defaults,family):
    """Return the reported verdict, None when not reported, or False when malformed."""
    if not isinstance(defaults,dict):return False
    value=defaults.get(family)
    if value is None:return None
    return value if value in VERDICTS else False


def _active_result(backends,complete):
    if backends is None:return _result(ACTIVE,'unknown',None,'Firewall backends are missing or malformed')
    active=[b['name'] for b in backends if b['active']]
    if active:return _result(ACTIVE,'pass',', '.join(sorted(active)),'A host firewall backend is active')
    if not complete:return _result(ACTIVE,'unknown',None,_INCOMPLETE)
    return _result(ACTIVE,'fail','none','No host firewall backend is active')


def _inbound_result(rule,defaults,family,complete):
    verdict=_verdict(defaults,family)
    if verdict is False:return _result(rule,'unknown',None,'Inbound default is missing or malformed')
    if verdict is None:return _result(rule,'unknown',None,'Inbound default not reported')
    if verdict in DENY:return _result(rule,'pass',verdict,'Unmatched inbound traffic is denied')
    if not complete:return _result(rule,'unknown',None,_INCOMPLETE)
    return _result(rule,'fail','accept','Unmatched inbound traffic is accepted')


def _ipv6_result(defaults,ipv6_enabled,complete):
    # IPv6 being off is a kernel fact reported independently of which firewall backends were readable.
    if ipv6_enabled is False:return _result(INBOUND_V6,'not_applicable','ipv6 disabled','IPv6 is disabled on this target')
    if ipv6_enabled is not True:return _result(INBOUND_V6,'unknown',None,'IPv6 status is missing or malformed')
    return _inbound_result(INBOUND_V6,defaults,'ipv6',complete)


def _persistent_result(backends,complete):
    if backends is None:return _result(PERSISTENT,'unknown',None,'Firewall backends are missing or malformed')
    active=[b for b in backends if b['active']]
    if not active:
        if not complete:return _result(PERSISTENT,'unknown',None,_INCOMPLETE)
        return _result(PERSISTENT,'fail','none','No active firewall backend is loaded at boot')
    off=sorted(b['name'] for b in active if b.get('enabled_at_boot') is False)
    if off:return _result(PERSISTENT,'fail','not enabled: '+', '.join(off),'An active firewall backend is not enabled at boot')
    if any(b.get('enabled_at_boot') is None for b in active):return _result(PERSISTENT,'unknown',None,'Boot enablement of an active backend was not reported')
    return _result(PERSISTENT,'pass','enabled','Every active firewall backend is enabled at boot')


def evaluate_firewall(evidence,now,max_age=DEFAULT_MAX_AGE):
    """Evaluate bounded, already-parsed host firewall evidence into the same report shape as posture.evaluate_ssh."""
    problem=_evidence_problem(evidence,now,max_age)
    if problem:
        results=[_result(rule,problem[0],None,problem[1]) for rule in FIREWALL_RULES]
    else:
        complete=evidence.get('complete') is True
        backends=_valid_backends(evidence.get('backends'))
        defaults=evidence.get('inbound_default')
        results=[_active_result(backends,complete),_inbound_result(INBOUND_V4,defaults,'ipv4',complete),
                 _ipv6_result(defaults,evidence.get('ipv6_enabled'),complete),_persistent_result(backends,complete)]
    counts={s:sum(r['state']==s for r in results) for s in STATES}
    overall='fail' if counts['fail'] else 'unknown' if counts['unknown'] else 'not_applicable' if counts['not_applicable']==len(results) else 'pass'
    return {'ruleset':'firewall','version':RULESET_VERSION,'state':overall,'counts':counts,'results':results,
            'collected_at':evidence.get('collected_at') if problem is None or problem[0]=='not_applicable' else None,
            'source':_CONTROL.sub(' ',str(evidence.get('source','')))[:100] if isinstance(evidence,dict) else ''}
