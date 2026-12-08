"""Versioned read-only SELinux/AppArmor posture rules; pure evaluation of collected MAC status.

No collection, storage, API, UI or remediation happens here. Each rule yields exactly one of
pass/fail/not_applicable/unknown, and missing, failed, stale, future-dated, malformed or
unchecked evidence is never reported as compliant.

Evidence shape (bounded, produced by a future collector):
    {'collected_at': epoch seconds, 'source': str, 'error': optional str,
     'selinux': {'present': bool,                       # selinuxfs or /etc/selinux/config exists
                 'mode': 'enforcing'|'permissive'|'disabled',     # runtime, as getenforce reports
                 'config_mode': 'enforcing'|'permissive'|'disabled'|None},  # SELINUX= in config
     'apparmor': {'present': bool,                      # kernel AppArmor module is built in
                  'enabled': bool,                      # /sys/module/apparmor/parameters/enabled
                  'enforce': int, 'complain': int}}     # loaded profile counts by mode
A framework key that is missing or None was not checked. A framework with present=False must
carry no other status. Kernel command-line overrides are out of scope."""
import math
import re

from app.posture import DEFAULT_MAX_AGE,FUTURE_SKEW,STATES

RULESET_VERSION=1
MODES=('enforcing','permissive','disabled')
MAX_PROFILES=100000

# id, setting, expected description, remediation guidance
CONFINEMENT=('mac.confinement','confinement','SELinux enforcing, or AppArmor enabled with enforced profiles','Enable and enforce SELinux or AppArmor with the distribution policy.')
SELINUX_MODE=('mac.selinux_enforcing','selinux_mode','enforcing','Switch SELinux to enforcing (setenforce 1) after reviewing denials in permissive mode.')
SELINUX_BOOT=('mac.selinux_boot_enforcing','selinux_config_mode','enforcing','Set SELINUX=enforcing in /etc/selinux/config so enforcement survives a reboot.')
APPARMOR_ENABLED=('mac.apparmor_enabled','apparmor_enabled','enabled','Enable AppArmor in the kernel and start the apparmor service.')
APPARMOR_PROFILES=('mac.apparmor_profiles_enforced','apparmor_profiles','at least one profile enforced and none in complain mode','Load the distribution AppArmor profiles and move complain-mode profiles to enforce (aa-enforce).')
MAC_RULES=(CONFINEMENT,SELINUX_MODE,SELINUX_BOOT,APPARMOR_ENABLED,APPARMOR_PROFILES)
SELINUX_RULES=(SELINUX_MODE,SELINUX_BOOT)
APPARMOR_RULES=(APPARMOR_ENABLED,APPARMOR_PROFILES)

_CONTROL=re.compile(r'[\x00-\x1f\x7f]')


def _result(rule,state,measured,reason):
    return {'rule':rule[0],'setting':rule[1],'state':state,'measured':measured,'expected':rule[2],'reason':reason,'remediation':rule[3] if state=='fail' else None,'rule_version':RULESET_VERSION}


def _evidence_problem(evidence,now,max_age):
    """Return a reason when the evidence cannot support any verdict, else None."""
    if not isinstance(evidence,dict):return 'No evidence collected'
    if evidence.get('error'):return 'Collection failed: '+_CONTROL.sub(' ',str(evidence['error']))[:200]
    at=evidence.get('collected_at')
    if type(at) not in (int,float) or not math.isfinite(at):return 'Evidence has no valid collection time'
    if at>now+FUTURE_SKEW:return 'Evidence collection time is in the future'
    if now-at>max_age:return 'Evidence is stale'
    return None


def _count(value):
    return type(value) is int and 0<=value<=MAX_PROFILES


def _selinux(raw):
    """Return ('absent'|'unchecked'|'invalid', reason) or ('present', status)."""
    if raw is None:return 'unchecked','SELinux status was not checked'
    if not isinstance(raw,dict) or type(raw.get('present')) is not bool:return 'invalid','SELinux status is malformed'
    if raw['present'] is False:
        if any(v is not None for k,v in raw.items() if k!='present'):
            return 'invalid','Evidence reports SELinux status for an absent SELinux'
        return 'absent','SELinux is not present on this target'
    if set(raw)-{'present','mode','config_mode'}:return 'invalid','SELinux status is malformed'
    mode=raw.get('mode')
    if mode not in MODES:return 'invalid','SELinux runtime mode is missing or unsupported'
    config=raw.get('config_mode')
    if config is not None and config not in MODES:return 'invalid','SELinux configured mode is unsupported'
    return 'present',{'mode':mode,'config_mode':config}


def _apparmor(raw):
    """Return ('absent'|'unchecked'|'invalid', reason) or ('present', status)."""
    if raw is None:return 'unchecked','AppArmor status was not checked'
    if not isinstance(raw,dict) or type(raw.get('present')) is not bool:return 'invalid','AppArmor status is malformed'
    if raw['present'] is False:
        if any(v is not None for k,v in raw.items() if k!='present'):
            return 'invalid','Evidence reports AppArmor status for an absent AppArmor'
        return 'absent','AppArmor is not present on this target'
    if set(raw)-{'present','enabled','enforce','complain'}:return 'invalid','AppArmor status is malformed'
    if type(raw.get('enabled')) is not bool:return 'invalid','AppArmor enabled state is missing or malformed'
    if raw['enabled'] is False:
        if any(raw.get(k) not in (None,0) for k in ('enforce','complain')):
            return 'invalid','Evidence reports loaded profiles for a disabled AppArmor'
        return 'present',{'enabled':False,'enforce':None,'complain':None}
    if not _count(raw.get('enforce')) or not _count(raw.get('complain')):return 'invalid','AppArmor profile counts are missing or malformed'
    return 'present',{'enabled':True,'enforce':raw['enforce'],'complain':raw['complain']}


def _selinux_results(kind,status):
    if kind!='present':
        state='not_applicable' if kind=='absent' else 'unknown'
        return [_result(rule,state,None,status) for rule in SELINUX_RULES]
    mode=status['mode']
    out=[_result(SELINUX_MODE,'pass' if mode=='enforcing' else 'fail',mode,'SELinux is enforcing' if mode=='enforcing' else 'SELinux is not enforcing')]
    config=status['config_mode']
    if config is None:out.append(_result(SELINUX_BOOT,'unknown',None,'SELinux configured mode not reported'))
    else:out.append(_result(SELINUX_BOOT,'pass' if config=='enforcing' else 'fail',config,
                            'SELinux is configured to enforce at boot' if config=='enforcing' else 'SELinux is not configured to enforce at boot'))
    return out


def _apparmor_results(kind,status):
    if kind!='present':
        state='not_applicable' if kind=='absent' else 'unknown'
        return [_result(rule,state,None,status) for rule in APPARMOR_RULES]
    if not status['enabled']:
        return [_result(APPARMOR_ENABLED,'fail','disabled','AppArmor is present but disabled'),
                _result(APPARMOR_PROFILES,'not_applicable',None,'AppArmor is disabled, so no profiles are loaded')]
    enforce,complain=status['enforce'],status['complain']
    measured=f'{enforce} enforce, {complain} complain'
    if enforce==0:profiles=_result(APPARMOR_PROFILES,'fail',measured,'No AppArmor profile is enforced')
    elif complain:profiles=_result(APPARMOR_PROFILES,'fail',measured,'Some AppArmor profiles are in complain mode')
    else:profiles=_result(APPARMOR_PROFILES,'pass',measured,'All loaded AppArmor profiles are enforced')
    return [_result(APPARMOR_ENABLED,'pass','enabled','AppArmor is enabled'),profiles]


def _confinement(se_kind,se,aa_kind,aa):
    se_confines=se_kind=='present' and se['mode']=='enforcing'
    aa_confines=aa_kind=='present' and aa['enabled'] and aa['enforce']>0
    if se_confines and aa_confines:return _result(CONFINEMENT,'pass','selinux, apparmor','SELinux and AppArmor both confine processes')
    if se_confines:return _result(CONFINEMENT,'pass','selinux','SELinux is enforcing')
    if aa_confines:return _result(CONFINEMENT,'pass','apparmor','AppArmor enforces profiles')
    if 'unchecked' in (se_kind,aa_kind) or 'invalid' in (se_kind,aa_kind):
        return _result(CONFINEMENT,'unknown',None,'A MAC framework was not checked or reported malformed status')
    return _result(CONFINEMENT,'fail','none','No SELinux or AppArmor confinement is active')


def evaluate_mac(evidence,now,max_age=DEFAULT_MAX_AGE):
    """Evaluate bounded SELinux/AppArmor status evidence (see module docstring)."""
    problem=_evidence_problem(evidence,now,max_age)
    if problem:results=[_result(rule,'unknown',None,problem) for rule in MAC_RULES]
    else:
        se_kind,se=_selinux(evidence.get('selinux'))
        aa_kind,aa=_apparmor(evidence.get('apparmor'))
        results=[_confinement(se_kind,se,aa_kind,aa),*_selinux_results(se_kind,se),*_apparmor_results(aa_kind,aa)]
    counts={s:sum(r['state']==s for r in results) for s in STATES}
    overall='fail' if counts['fail'] else 'unknown' if counts['unknown'] else 'not_applicable' if counts['not_applicable']==len(results) else 'pass'
    source=_CONTROL.sub(' ',str(evidence.get('source','')))[:100] if isinstance(evidence,dict) else ''
    return {'ruleset':'mac','version':RULESET_VERSION,'state':overall,'counts':counts,'results':results,
            'collected_at':evidence.get('collected_at') if problem is None else None,'source':source}
