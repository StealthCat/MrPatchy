"""Stored administrator OSV PyPI advisory scans per server (#2660, part of #336).

Runs the OSV PyPI scan driver (``app.python_advisory_scan``) over a server's
last verified stored Python dependency evidence (``app.python_dependency_evidence``)
and keeps one compact result per server. Like the OS package advisory scan,
it is an explicit administrator action: it sends only PyPI package names and
versions to OSV.dev and never contacts the managed server.

The full OSV records are not stored; the matched result rows, per-component
query outcomes and gaps are. A failed or malformed exchange stays ``unknown``
and makes the result incomplete, never "not affected". A result is marked
``stale`` when newer verified Python dependency evidence has been stored.
"""
import json
import time

from . import python_advisory_scan, python_dependency_coverage as coverage
from .db import HostPythonDependencies, Setting

PREFIX='python-advisories:'
MAX_STORED_BYTES=2000000
SOURCE='https://osv.dev'
COVERAGE=('PyPI advisories from OSV.dev for the Python distributions in this server’s last verified host '
          'Python dependency report. Package names and versions are sent to OSV.dev; the server is not '
          'contacted. Distribution-managed packages are withheld from PyPI version ranges. A package without '
          'a matched advisory is not proven safe, and virtualenvs, user site-packages and container images '
          'are not covered.')
TRUNCATED_EVIDENCE=('The stored Python dependency report was truncated; packages that were not listed were not '
                    'checked and are unknown.')
TOO_LARGE=('The advisory scan result was too large to store; only its counts and gaps were kept, so per-package '
           'results are unknown.')
STALE=('Newer Python dependency evidence has been stored since this scan; rerun the scan to check the current '
       'packages.')


PARTIAL_EVIDENCE=('The stored Python dependency report does not cover every reported environment in full; '
                  'packages it does not list were not checked and are unknown, not unaffected.')


def evidence_reasons(stored,now):
    """Fixed coverage reason codes for verified stored evidence; [] only when it is complete.

    Reuses ``python_dependency_coverage`` so a scan and the fleet coverage rollup
    agree on what partial evidence is. Malformed evidence is never complete.
    """
    parsed,reason=coverage._evidence(stored,now)
    if parsed is None:return [reason]
    return coverage._coverage_reasons(parsed)


class NoEvidence(LookupError):
    """The server has no verified stored Python dependency evidence."""


def evidence(session,host_id):
    """Return the last verified stored evidence for a server, or raise ``NoEvidence``."""
    row=session.get(HostPythonDependencies,host_id)
    if row is None or not isinstance(row.evidence,dict):raise NoEvidence(host_id)
    return row.evidence


def run(stored,send_batch,fetch_records,now=None):
    """Scan one stored evidence record and return the compact result to store.

    Network calls happen only inside the injected callables. No database
    session is needed, so the caller can release it before calling.
    """
    out=python_advisory_scan.run(stored,send_batch,fetch_records)
    gaps=list(out['gaps'])
    reasons=evidence_reasons(stored,time.time() if now is None else now)
    if 'report_truncated' in reasons or 'environment_truncated' in reasons:
        if TRUNCATED_EVIDENCE not in gaps:gaps.append(TRUNCATED_EVIDENCE)
    if reasons:
        gaps.append(PARTIAL_EVIDENCE)
        gaps.extend(coverage.REASONS[r] for r in reasons if coverage.REASONS[r] not in gaps)
    # The driver only judges the components it was given; partial evidence means
    # unlisted packages were never assessed, so the scan cannot be complete (#2665).
    complete=out['complete'] and not reasons
    query=out['query'];matched=out['match']
    result={'checked':time.time() if now is None else now,'source':SOURCE,'ecosystem':out['ecosystem'],
            'evidence_collected_at':stored.get('collected_at'),'complete':complete,
            'evidence_reasons':reasons,
            'sent':out['sent'],'fetched':out['fetched'],
            'unknown_components':out['unknown_components'],
            'vendor_managed_components':out['vendor_managed_components'],
            'components':query['components'] if query else [],
            'unqueried':query['unqueried'] if query else [],
            'unretrieved':query['unretrieved'] if query else [],
            'query_counts':query['counts'] if query else None,
            'results':matched['results'] if matched else [],
            'counts':matched['counts'] if matched else None,
            'gaps':gaps,'coverage':COVERAGE}
    if len(json.dumps(result).encode())>MAX_STORED_BYTES:
        # Never store a partial list that could read as complete: drop every per-package list.
        result.update(complete=False,components=[],unqueried=[],unretrieved=[],results=[],
                      unknown_components=[],vendor_managed_components=[],truncated_for_storage=True)
        result['gaps']=gaps+[TOO_LARGE]
    return result


def store(session,host_id,result):
    session.merge(Setting(key=PREFIX+host_id,value=result))


def report(session,host_id):
    """Return the stored scan for a server with ``stale`` set against current evidence."""
    row=session.get(Setting,PREFIX+host_id)
    if row is None or not isinstance(row.value,dict):
        return {'state':'not_checked','result':None,'stale':False,'coverage':COVERAGE}
    result=dict(row.value)
    current=session.get(HostPythonDependencies,host_id)
    collected=current.collected_at if current is not None and isinstance(current.evidence,dict) else None
    stale=collected is not None and collected!=result.get('evidence_collected_at')
    if stale:result['gaps']=list(result.get('gaps') or [])+[STALE]
    return {'state':'stale' if stale else 'checked','result':result,'stale':stale,'coverage':COVERAGE}


FLEET_BATCH=500


def fleet_entries(session,host_ids,now,max_age):
    """``python_advisory_fleet.summarize`` input for ``host_ids`` from stored rows only (#2678).

    Coverage is ``python_dependency_coverage.classify`` over each server's stored
    evidence. The stored scan supplies the match results plus its own
    ``complete`` and ``stale`` state; the matcher's rejection and truncation are
    already part of a scan's ``complete`` flag, so the match is passed as
    untruncated with nothing rejected and the scan state decides. A server with
    no stored scan has no match, and a malformed stored value has a malformed
    match, so neither can be complete. Reads only; nothing is sent or written.
    """
    from . import python_dependency_evidence
    ids=list(dict.fromkeys(host_ids))
    reports=python_dependency_evidence.reports(session,ids)
    stored={}
    for start in range(0,len(ids),FLEET_BATCH):
        keys=[PREFIX+host_id for host_id in ids[start:start+FLEET_BATCH]]
        stored.update({row.key[len(PREFIX):]:row.value
                       for row in session.query(Setting).filter(Setting.key.in_(keys))})
    entries={}
    for host_id in ids:
        report=reports[host_id]
        entry={'coverage':coverage.classify(report,now,max_age)}
        if host_id not in stored:entry['match']=None
        else:
            value=stored[host_id]
            results=value.get('results') if isinstance(value,dict) else None
            if not isinstance(value,dict) or not isinstance(results,list):entry['match']='malformed'
            else:
                entry['match']={'results':results,'truncated':False,'rejected':0,'conflicts':[]}
                evidence=report.get('evidence') if isinstance(report,dict) else None
                collected=evidence.get('collected_at') if isinstance(evidence,dict) else None
                complete=value.get('complete')
                entry['scan']={'complete':complete if isinstance(complete,bool) else False,
                               'stale':collected is not None and collected!=value.get('evidence_collected_at')}
        entries[host_id]=entry
    return entries
