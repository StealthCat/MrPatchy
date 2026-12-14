"""Bounded current posture evidence (SSH, SELinux/AppArmor); no provider or target I/O on reads."""
import json
import time
from sqlalchemy import select
from . import posture, posture_accounts, posture_audit, posture_firewall, posture_mac, posture_sudo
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


COVERAGE='Global sshd defaults and reported Match settings. Connection-specific applicability is unknown. Read-only guidance, not benchmark certification.'
FLEET_LIMIT=50
_CHUNK=500


def _evaluate(row,now):
    evidence=row.evidence if row else None
    if row and row.rule_version!=posture.RULESET_VERSION:evidence={'error':'Rule version changed; refresh inventory'}
    result=posture.evaluate_ssh(evidence,now)
    collected=row.evidence.get('collected_at') if row and isinstance(row.evidence,dict) else None
    result['evidence_collected_at']=collected if posture.valid_collected_at(collected) else None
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


def report(session,host_id):
    result=_evaluate(session.get(HostPosture,host_id),time.time())
    return result


def fleet(session,hosts,now=None,*,limit=FLEET_LIMIT):
    """Roll up SSH posture for the given enabled, non-deleted servers.

    Each server is evaluated exactly as its own report. Counts are exhaustive; only servers
    that fail or cannot be verified are listed. Unverified servers are never counted as passing."""
    now=time.time() if now is None else now
    hosts=[host for host in hosts if host.enabled and not host.deleted_at]
    rows={}
    ids=[host.id for host in hosts]
    for start in range(0,len(ids),_CHUNK):
        chunk=ids[start:start+_CHUNK]
        rows.update((row.host_id,row) for row in session.scalars(select(HostPosture).where(HostPosture.host_id.in_(chunk))))
    counts=dict(total=0,**dict.fromkeys(posture.STATES,0))
    rules={rule[0]:{'setting':rule[1],'fail':0,'unknown':0} for rule in posture.SSH_RULES}
    listed=[]
    for host in hosts:
        result=_evaluate(rows.get(host.id),now)
        counts['total']+=1;counts[result['state']]+=1
        for item in result['results']:
            if item['state'] in ('fail','unknown'):rules[item['rule']][item['state']]+=1
        if result['state'] in ('fail','unknown'):
            listed.append({'host_id':host.id,'name':host.name,'state':result['state'],
                           'failing_rules':[item['rule'] for item in result['results'] if item['state']=='fail'],
                           'unknown_rules':sum(item['state']=='unknown' for item in result['results']),
                           'evidence_collected_at':result['evidence_collected_at']})
    listed.sort(key=lambda row:(row['state']!='fail',-len(row['failing_rules']),row['name'] or '',row['host_id']))
    return {'ruleset':'ssh','version':posture.RULESET_VERSION,'counts':counts,
            'rules':[{'rule':key,**value} for key,value in rules.items()],
            'servers':listed[:limit],'truncated':len(listed)>limit,'coverage':COVERAGE}


# SELinux/AppArmor (#2474): the bridge's mac_posture() shape, re-validated before storage.
MAC='mac'
MAC_SOURCE='selinuxfs, /etc/selinux/config, AppArmor securityfs'
MAC_ERRORS={
    'container_scope':'This container cannot verify host SELinux or AppArmor policy. Check the underlying host.',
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
    return _mac_report(session.get(HostPostureFamily,(host_id,MAC)), time.time())


def _mac_report(row, now):
    evidence=row.evidence if row else None
    if row and row.rule_version!=posture_mac.RULESET_VERSION:evidence={'error':'Rule version changed; refresh inventory'}
    result=posture_mac.evaluate_mac(evidence,now)
    result['evidence_collected_at']=row.evidence.get('collected_at') if row and isinstance(row.evidence,dict) else None
    result['collection_rule_version']=row.rule_version if row else None
    result['coverage']=('Runtime SELinux mode, configured boot mode and loaded AppArmor profile counts. '
        'Kernel command-line overrides and per-profile policy content are not evaluated. Read-only guidance, not benchmark certification.')
    return result


# Store just the controller's current rule results. No target-supplied labels or diagnostics.
CHECKS = {
    'accounts': (posture_accounts.RULESET_VERSION, posture_accounts.evaluate_accounts,
                 'Local users and standard authorized_keys locations. Alternate SSH key sources are outside these checks.'),
    'sudo': (posture_sudo.RULESET_VERSION, posture_sudo.evaluate_sudo,
             'Global sudo defaults and explicit passwordless grants for all commands.'),
    'firewall': (posture_firewall.RULESET_VERSION, posture_firewall.evaluate_firewall,
                 'Native nftables input defaults. Legacy policies, complex chains and uncertain boot ownership can leave checks unknown.'),
    'audit': (posture_audit.RULESET_VERSION, posture_audit.evaluate_audit,
              'Audit service, kernel rules and evidence of persistent system logging.'),
}


def check_snapshot(family, raw, now):
    version, evaluate, _ = CHECKS[family]
    at = raw.get('collected_at') if isinstance(raw, dict) else None
    value = {}
    if posture.valid_collected_at(at):
        value['collected_at'] = at
    if not isinstance(raw, dict):
        return dict(value, error='Refresh inventory with updated target helpers')
    if (type(raw.get('version')) is not int or raw['version'] != 1 or 'error' in raw
            or 'collected_at' not in value or at > now + posture.FUTURE_SKEW
            or any(type(raw[key]) is not bool for key in ('complete','keys_complete','accounts_complete','applicable') if key in raw)):
        return dict(value, error='Collection failed or evidence was invalid')
    try:
        if len(json.dumps(raw)) > 512 * 1024:
            raise ValueError
        if family == 'accounts' and not raw.get('accounts'):
            raise ValueError
        result = evaluate({**raw, 'source': ''}, now)
    except (TypeError, ValueError, OverflowError, RecursionError):
        return dict(value, error='Malformed evidence')
    for rule in result['results']:
        if rule['state'] == 'fail' and (family == 'accounts' or rule['rule'] == posture_sudo.NOPASSWD_ALL[0]):
            # The rules normally show names. Keep only their controller-generated counts.
            rule['measured'] = rule['reason'].split(' ', 1)[0] + ' affected'
    value['report'] = result
    return value


def store_checks(session, host_id, checks):
    now = time.time()
    for family, (version, _, _) in CHECKS.items():
        raw = checks.get(family) if isinstance(checks, dict) else None
        value = check_snapshot(family, raw, now)
        row = session.get(HostPostureFamily, (host_id, family))
        if row is None:
            if checks is not None:
                session.add(HostPostureFamily(host_id=host_id, family=family, evidence=value, rule_version=version))
        elif not _superseded(row.evidence, value):
            row.evidence = value
            row.rule_version = version


def report_checks(session, host_id):
    rows = session.scalars(select(HostPostureFamily).where(
        HostPostureFamily.host_id == host_id, HostPostureFamily.family.in_(list(CHECKS))))
    return _check_reports({row.family:row for row in rows}, time.time())


def _check_reports(rows, now):
    reports = []
    for family, (version, evaluate, coverage) in CHECKS.items():
        row = rows.get(family)
        value = row.evidence if row and isinstance(row.evidence, dict) else {}
        at = value.get('collected_at')
        result = value.get('report')
        error = value.get('error')
        if row and row.rule_version != version:
            error = 'Rule version changed. Refresh inventory'
        elif result and (not posture.valid_collected_at(at) or at > now + posture.FUTURE_SKEW or now-at > posture.DEFAULT_MAX_AGE):
            error = 'Evidence expired or collection time is invalid. Refresh inventory'
        if error or not result:
            result = evaluate({'error': error or 'No evidence collected'}, now)
        reports.append({**result, 'coverage': coverage, 'evidence_collected_at': at})
    return {'checks': reports}


def fleet_checks(session, hosts, now=None):
    """Summarize every eligible host in bounded queries without loading inventory or review text."""
    hosts = [host for host in hosts if host.enabled and not host.deleted_at]
    now = time.time() if now is None else now
    totals = {family:dict.fromkeys(posture.STATES, 0) for family in ('ssh', MAC, *CHECKS)}
    affected = []
    for start in range(0,len(hosts),_CHUNK):
        chunk = hosts[start:start+_CHUNK]
        ids = [host.id for host in chunk]
        ssh = {r.host_id:r for r in session.scalars(select(HostPosture).where(HostPosture.host_id.in_(ids)))}
        families = {(r.host_id,r.family):r for r in session.scalars(select(HostPostureFamily).where(
            HostPostureFamily.host_id.in_(ids), HostPostureFamily.family.in_([MAC,*CHECKS])))}
        for host in chunk:
            reports = [_evaluate(ssh.get(host.id), now), _mac_report(families.get((host.id,MAC)), now),
                       *_check_reports({name:families.get((host.id,name)) for name in CHECKS}, now)['checks']]
            failed, unknown = [], []
            for report in reports:
                family, state = report['ruleset'], report['state']
                totals[family][state] += 1
                if state == 'fail':
                    failed.append(family)
                elif state == 'unknown':
                    unknown.append(family)
            if failed or unknown:
                affected.append({'host_id':host.id, 'name':host.name, 'failed':failed, 'unknown':unknown})
    affected.sort(key=lambda row:(-len(row['failed']),-len(row['unknown']),row['name'] or '',row['host_id']))
    return {'total':len(hosts), 'families':totals, 'affected':len(affected), 'servers':affected[:FLEET_LIMIT]}
