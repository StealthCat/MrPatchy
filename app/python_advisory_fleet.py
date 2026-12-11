"""Fleet PyPI advisory exposure rollup (issue #2630, part of #336).

Pure combination of per-server results from
``python_dependency_coverage.classify`` and ``python_advisory_match.match``.
Nothing here reads the database, files or the network, or runs Python.

The rollup answers "which servers are affected by advisory X?" without ever
implying that a server missing from that answer is unaffected. A server's
match results are used only when its Python dependency coverage is
``complete`` and its match is well formed, untruncated and free of rejected or
conflicting advisories. Every other server is listed under ``unknown_servers``
with fixed reason codes. No "not affected" server set is produced: a
``not_affected`` result is counted per advisory, never turned into a list
that reads as "safe".
"""
import re

STATUSES=('affected','unknown','vendor_managed','not_affected')
LISTED=('affected','unknown','vendor_managed')
MAX_SERVERS=10000
MAX_ADVISORIES=4096
MAX_RESULTS=20000
MAX_COMPONENTS=64
# hosts.id is String(36); matches python_dependency_coverage.SERVER_ID.
SERVER_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,35}$')
ADVISORY_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
COVERAGE_STATUSES=('complete','partial','stale','unavailable','not_collected')
REASONS={
    'malformed_entry':'The server entry is malformed.',
    'coverage_not_complete':'Python dependency coverage is not complete for this server.',
    'match_missing':'No PyPI advisory match result is available for this server.',
    'match_malformed':'The PyPI advisory match result is malformed.',
    'match_truncated':'More advisories were supplied than were matched; matching is incomplete.',
    'advisories_rejected':'Malformed or conflicting advisories were skipped; matching is incomplete.',
    'results_malformed':'At least one match result was malformed and was skipped.',
    'scan_malformed':'The stored advisory scan state is malformed.',
    'scan_incomplete':'The stored advisory scan is incomplete; packages without a decided result are unknown.',
    'scan_stale':'Newer Python dependency evidence was stored after the advisory scan; rerun the scan.',
}
GAPS=[
    'Only PyPI advisories that were matched are listed; a server or advisory without a result is not proven safe.',
    'Servers without complete Python dependency coverage or a complete match are unknown, not unaffected.',
    ('Distribution-managed components are listed as vendor_managed; their status comes from the OS package '
     'advisory result, not PyPI version ranges.'),
]


def _server_id(value):
    if not isinstance(value,str) or not SERVER_ID.fullmatch(value):return None
    return value


def _count(value):
    return value if type(value) is int and 0<=value<2**31 else None


def _match_reasons(match):
    """Return the reasons a match result cannot be used, or [] when it is usable."""
    if not isinstance(match,dict):return ['match_malformed']
    results=match.get('results');truncated=match.get('truncated');rejected=_count(match.get('rejected'))
    conflicts=match.get('conflicts')
    if (not isinstance(results,list) or not isinstance(truncated,bool) or rejected is None
            or not isinstance(conflicts,list)):
        return ['match_malformed']
    reasons=[]
    if truncated:reasons.append('match_truncated')
    if rejected or conflicts:reasons.append('advisories_rejected')
    return reasons


def _scan_reasons(entry):
    """Reasons from an optional stored-scan state ``{'complete': bool, 'stale': bool}`` (#2678).

    A stored scan's ``complete`` already folds in unanswered queries, unretrieved
    records, partial evidence and matcher rejection or truncation, so an
    incomplete or stale scan can never make a server complete. Without a
    ``scan`` key the entry is judged on coverage and match alone, as before.
    """
    if 'scan' not in entry:return []
    scan=entry['scan']
    if (not isinstance(scan,dict) or not isinstance(scan.get('complete'),bool)
            or not isinstance(scan.get('stale'),bool)):
        return ['scan_malformed']
    reasons=[]
    if not scan['complete']:reasons.append('scan_incomplete')
    if scan['stale']:reasons.append('scan_stale')
    return reasons


def _result(item):
    """Return (advisory, status, component) for one match result, or None when malformed."""
    if not isinstance(item,dict):return None
    adv=item.get('advisory');status=item.get('status');comp=item.get('component')
    if not isinstance(adv,str) or not ADVISORY_ID.fullmatch(adv):return None
    if not isinstance(status,str) or status not in STATUSES:return None
    if not isinstance(comp,str) or not comp or len(comp)>2048:return None
    return adv,status,comp


def _server(entry):
    """Return (usable results, reasons) for one server entry."""
    if not isinstance(entry,dict):return [],['malformed_entry']
    coverage=entry.get('coverage')
    status=coverage.get('status') if isinstance(coverage,dict) else None
    if not isinstance(status,str) or status not in COVERAGE_STATUSES:return [],['malformed_entry']
    reasons=[] if status=='complete' else ['coverage_not_complete']
    match=entry.get('match')
    if match is None:return [],reasons+['match_missing']
    match_reasons=_match_reasons(match)
    if 'match_malformed' in match_reasons:return [],reasons+match_reasons
    reasons+=match_reasons
    reasons+=_scan_reasons(entry)
    raw=match['results']
    parsed=[]
    bad=len(raw)>MAX_RESULTS
    for item in raw[:MAX_RESULTS]:
        value=_result(item)
        if value is None:bad=True;continue
        parsed.append(value)
    if bad:reasons.append('results_malformed')
    return parsed,reasons


def summarize(servers):
    """Roll up per-server PyPI advisory match results into fleet exposure.

    ``servers`` maps a server ID to ``{'coverage': <python_dependency_coverage
    classify result>, 'match': <python_advisory_match.match result or None>}``,
    optionally with ``'scan': {'complete': bool, 'stale': bool}`` for a stored
    advisory scan (#2678).
    Results from a server whose coverage or match is incomplete are still
    shown (an ``affected`` result is real evidence), but that server is also
    listed as unknown so the per-advisory lists are never read as complete.
    """
    if not isinstance(servers,dict):raise TypeError('servers must map server IDs to entries')
    gaps=list(GAPS);truncated=False;seen=0;checked=set()
    advisories={};unknown=[];complete=[]
    # Only plain strings can be server IDs. Every other key is counted as malformed
    # without calling str() on it: str() of an oversized int raises (#2652).
    ids=[key for key in servers if type(key) is str]
    malformed_ids=len(servers)-len(ids)
    for raw_id in sorted(ids):
        seen+=1
        if seen>MAX_SERVERS:truncated=True;break
        server=_server_id(raw_id)
        if server is None or server in checked:malformed_ids+=1;continue
        checked.add(server)
        results,reasons=_server(servers[raw_id])
        if reasons:
            unknown.append({'server':server,'reasons':reasons,'messages':[REASONS[r] for r in reasons]})
        else:complete.append(server)
        for adv,status,comp in results:
            row=advisories.get(adv)
            if row is None:
                if len(advisories)>=MAX_ADVISORIES:truncated=True;continue
                row=advisories[adv]={'advisory':adv,'servers':{s:{} for s in LISTED},
                                     'counts':{s:0 for s in STATUSES}}
            row['counts'][status]+=1
            if status in LISTED:
                comps=row['servers'][status].setdefault(server,[])
                if comp not in comps and len(comps)<MAX_COMPONENTS:comps.append(comp)
    out=[]
    for adv in sorted(advisories):
        row=advisories[adv]
        listed={s:[{'server':srv,'components':sorted(row['servers'][s][srv])} for srv in sorted(row['servers'][s])]
                for s in LISTED}
        out.append({'advisory':adv,**listed,'result_counts':row['counts'],
                    'unknown_servers':len(unknown)})
    if unknown:gaps.append(f'{len(unknown)} server(s) lack complete coverage or a complete match; '
                           'their exposure to every listed advisory is unknown.')
    if malformed_ids:gaps.append(f'{malformed_ids} malformed or duplicate server ID(s) were skipped; their exposure is unknown.')
    if truncated:gaps.append(f'More than {MAX_SERVERS} servers or {MAX_ADVISORIES} advisories were supplied; '
                             'the rollup is incomplete.')
    return {'ecosystem':'PyPI','servers_supplied':len(servers),'servers_checked':len(checked),
            'complete_servers':sorted(complete),'unknown_servers':unknown,'malformed_ids':malformed_ids,
            'advisories':out,'truncated':truncated,'gaps':gaps}
