"""Fleet coverage rollup for host Python dependency evidence (issue #2616, part of #336).

Pure combination of per-server ``python_dependency_evidence.report()`` results.
Nothing here reads the database, files or the network, or runs Python.

Every server gets exactly one status. Only ``complete`` means every reported
environment was read in full; only a ``complete`` server with no components
counts as having no Python dependencies. Every other server is listed as
unknown with fixed reason codes, so an unreadable, truncated, failed, old or
malformed report is never read as "no dependencies" or as full coverage.
"""
import math
import re

STATUSES=('complete','partial','stale','unavailable','not_collected')
REPORT_STATES=('not_collected','unavailable','stale','current')
ENV_STATUSES=('accessible','inaccessible','unreadable')
MAX_SERVERS=10000
MAX_ENVIRONMENTS=64
FUTURE_SKEW=300
# Upper bound a caller may pass as max_age (366 days), matching workload_coverage.
MAX_AGE_LIMIT=366*86400
# hosts.id is String(36); IDs are UUIDs or administrator-chosen slugs.
SERVER_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,35}$')
REASONS={
    'not_collected':'Python dependencies have not been collected.',
    'no_verified_report':'No verified Python dependency report is stored.',
    'malformed_report':'The stored Python dependency report is malformed.',
    'future_dated':'The stored report is dated in the future; it cannot be ordered and is not used.',
    'latest_probe_failed':'The latest collection failed; the stored report may be out of date.',
    'evidence_old':'The stored report is older than the freshness limit.',
    'no_environments':'No Python environment was reported; dependencies are unknown, not absent.',
    'environment_inaccessible':'At least one Python environment could not be accessed.',
    'environment_unreadable':'At least one Python environment returned no readable distribution list.',
    'environment_truncated':'At least one Python environment listed more distributions than were kept.',
    'records_skipped':'Malformed or unattributable records were skipped.',
    'conflicting_versions':'A package was reported with conflicting versions in one environment.',
    'report_truncated':'The server reported more Python environments than were kept.',
}
GAPS=[
    ('Coverage is limited to the host Python environments the collector reports; virtualenvs, user site-packages '
     'and container images are not covered.'),
    'Only complete servers can show that no Python dependency is installed; every other server is unknown.',
    ('Environment and package counts use current, fresh evidence only; versions are reported metadata, '
     'not verified file contents, and no advisory matching is performed.'),
]


def _server_id(value):
    """Return a server ID (``hosts.id``: a bounded string), or None when malformed."""
    if not isinstance(value,str) or not SERVER_ID.fullmatch(value):return None
    return value


def _positive_finite(value):
    """True for a positive int or float that is finite as a float.

    An int too large for a float is rejected here rather than leaking
    ``OverflowError`` from ``math.isfinite``.
    """
    if isinstance(value,bool) or not isinstance(value,(int,float)):return False
    try:
        return math.isfinite(value) and value>0
    except OverflowError:
        return False


def _count(value):
    return value if type(value) is int and 0<=value<2**31 else None


def _evidence(evidence,now):
    """Return (normalised evidence, None) or (None, reason) for one stored report."""
    if not isinstance(evidence,dict):return None,'malformed_report'
    at=evidence.get('collected_at');envs=evidence.get('environments')
    components=evidence.get('components');conflicts=evidence.get('conflicts')
    rejected=_count(evidence.get('rejected'))
    if (type(at) is not int or at<=0 or not isinstance(envs,list) or len(envs)>MAX_ENVIRONMENTS
            or not isinstance(components,list) or not isinstance(conflicts,list) or rejected is None
            or not isinstance(evidence.get('truncated'),bool)):
        return None,'malformed_report'
    if at>now+FUTURE_SKEW:return None,'future_dated'
    parsed=[];keys=set()
    for env in envs:
        if not isinstance(env,dict):return None,'malformed_report'
        key=env.get('key');status=env.get('status');truncated=env.get('truncated')
        env_rejected=env.get('rejected',0);count=_count(env.get('components',0))
        if (not isinstance(key,str) or not key or key in keys or status not in ENV_STATUSES
                or not isinstance(truncated,bool) or _count(env_rejected) is None or count is None):
            return None,'malformed_report'
        keys.add(key)
        parsed.append({'key':key,'status':status,'truncated':truncated,'rejected':env_rejected})
    names=set()
    for item in components:
        # Check the link's type before set membership: a list or dict link is unhashable.
        if (not isinstance(item,dict) or not isinstance(item.get('environment'),str)
                or item['environment'] not in keys
                or not isinstance(item.get('name'),str) or not item['name']
                or not isinstance(item.get('version'),str) or not item['version']):
            return None,'malformed_report'
        names.add(item['name'])
    env_rejected_total=sum(e['rejected'] for e in parsed)
    return {'collected_at':at,'environments':parsed,'components':len(components),'names':names,
            'conflicts':len(conflicts),'truncated':evidence['truncated'],
            # Report-level skipped records not attributed to any kept environment.
            'unattributed_rejected':max(rejected-env_rejected_total,0)},None


def _coverage_reasons(evidence):
    """Reasons why verified evidence does not cover every reported environment in full."""
    reasons=[]
    envs=evidence['environments']
    if not envs:reasons.append('no_environments')
    if any(e['status']=='inaccessible' for e in envs):reasons.append('environment_inaccessible')
    if any(e['status']=='unreadable' for e in envs):reasons.append('environment_unreadable')
    if any(e['truncated'] for e in envs):reasons.append('environment_truncated')
    if any(e['rejected'] for e in envs) or evidence['unattributed_rejected']:reasons.append('records_skipped')
    if evidence['conflicts']:reasons.append('conflicting_versions')
    if evidence['truncated'] and not any(e['truncated'] for e in envs):reasons.append('report_truncated')
    return reasons


def classify(report,now,max_age):
    """Return ``{'status', 'reasons', 'evidence'}`` for one server's report.

    ``evidence`` is the normalised evidence only when it is current and fresh
    (status ``complete`` or ``partial``); otherwise it is None.
    """
    if not isinstance(report,dict) or report.get('state') not in REPORT_STATES:
        return {'status':'unavailable','reasons':['malformed_report'],'evidence':None}
    state=report['state']
    if state=='not_collected':
        if report.get('evidence') is not None:
            return {'status':'unavailable','reasons':['malformed_report'],'evidence':None}
        return {'status':'not_collected','reasons':['not_collected'],'evidence':None}
    if state=='unavailable' or report.get('evidence') is None:
        return {'status':'unavailable','reasons':['no_verified_report'],'evidence':None}
    evidence,reason=_evidence(report['evidence'],now)
    if evidence is None:return {'status':'unavailable','reasons':[reason],'evidence':None}
    stale=[]
    if state=='stale':stale.append('latest_probe_failed')
    if now-evidence['collected_at']>max_age:stale.append('evidence_old')
    partial=_coverage_reasons(evidence)
    if stale:return {'status':'stale','reasons':stale+partial,'evidence':None}
    if partial:return {'status':'partial','reasons':partial,'evidence':evidence}
    return {'status':'complete','reasons':[],'evidence':evidence}


def summarize(reports,now,max_age):
    """Roll up per-server Python dependency reports into fleet coverage.

    ``reports`` maps a server ID to a ``python_dependency_evidence.report()``
    result. ``now`` is a Unix time and ``max_age`` a positive number of seconds
    after which stored evidence is stale. Both must be finite.
    """
    if not _positive_finite(now):raise ValueError('now must be a finite positive Unix time')
    if not _positive_finite(max_age):raise ValueError('max_age must be a finite positive number of seconds')
    if not isinstance(reports,dict):raise ValueError('reports must map server IDs to reports')
    gaps=list(GAPS);servers={};truncated=False;seen=0
    # Only plain strings can be server IDs. Every other key is counted as malformed
    # without calling str() on it: str() of an oversized int raises (#2648).
    ids=[key for key in reports if type(key) is str]
    malformed_ids=len(reports)-len(ids)
    for raw_id in sorted(ids):
        seen+=1
        if seen>MAX_SERVERS:truncated=True;break
        server=_server_id(raw_id)
        if server is None or server in servers:malformed_ids+=1;continue
        servers[server]=classify(reports[raw_id],now,max_age)
    counts={status:0 for status in STATUSES}
    env_counts={'accessible':0,'inaccessible':0,'unreadable':0,'truncated':0,'with_skipped_records':0}
    without=[];complete=[];unknown=[];names={};components=0
    rows=[]
    for server in sorted(servers):
        result=servers[server];status=result['status'];counts[status]+=1
        evidence=result['evidence']
        row={'server':server,'status':status,'reasons':list(result['reasons']),
             'messages':[REASONS[r] for r in result['reasons']],
             'collected_at':evidence['collected_at'] if evidence else None,
             'environments':len(evidence['environments']) if evidence else None,
             'components':evidence['components'] if evidence else None}
        rows.append(row)
        if status=='complete':
            complete.append(server)
            if evidence['components']==0:without.append(server)
        else:
            unknown.append({'server':server,'status':status,'reasons':row['reasons'],'messages':row['messages']})
        if evidence is None:continue
        components+=evidence['components']
        for name in evidence['names']:names[name]=names.get(name,0)+1
        for env in evidence['environments']:
            env_counts[env['status']]+=1
            if env['truncated']:env_counts['truncated']+=1
            if env['rejected']:env_counts['with_skipped_records']+=1
    if malformed_ids:gaps.append(f'{malformed_ids} malformed or duplicate server ID(s) were skipped; their coverage is unknown.')
    if truncated:gaps.append(f'More than {MAX_SERVERS} servers were supplied; the rest are not summarised and their coverage is unknown.')
    for status in ('partial','stale','unavailable','not_collected'):
        if counts[status]:gaps.append(f'{counts[status]} server(s) are {status.replace("_"," ")}; their Python dependencies are unknown, not absent.')
    return {'servers':rows,'counts':counts,'complete_servers':complete,'servers_without_dependencies':without,
            'unknown':unknown,'environments':env_counts,'components':components,
            'packages':{name:names[name] for name in sorted(names)},
            'truncated':truncated,'skipped_server_ids':malformed_ids,'gaps':gaps}
