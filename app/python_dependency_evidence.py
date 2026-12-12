"""Stored per-server host Python dependency evidence (#2594, part of #336).

The worker records the outcome of every read-only ``python-dependencies`` probe
here. Reads make no remote call. Only allow-listed reason codes are kept, never
helper or transport error text. A failed, older or malformed collection never
replaces the last verified report; it is shown separately as the latest attempt.

When a newer verified report replaces a stored one, ``changes`` records the
``python_dependency_inventory.compare`` result against it (#2608). The first
verified report has no baseline, so its ``changes`` is ``None``.
"""
import time

from sqlalchemy import select

from . import python_dependency_inventory as inventory
from .db import HostPythonDependencies

# Bound each IN (...) list for the fleet read; MySQL and SQLite both accept this comfortably.
BATCH=500

FUTURE_SKEW=300
PROBE_FAILURES={
    'helper_unavailable':'This server’s helper predates Python dependency collection. Update target helpers to collect them.',
    'timeout':'Python dependency collection timed out.',
    'probe_failed':'Python dependency collection failed.',
    'malformed_output':'The Python dependency report was malformed.',
    'environments_inaccessible':'No reported Python environment could be read.',
}
COVERAGE=('Host Python environments under /usr/lib, /usr/lib64 and /usr/local/lib only; virtualenvs, '
          'user site-packages and container images are not covered. Versions are reported metadata, '
          'not verified file contents, and no advisory matching is performed.')


def probe_failure(error):
    """Map a transport exception to a fixed reason code; the exception text is not stored."""
    text=str(error)
    if 'Unsupported action' in text:return {'probe_error':'helper_unavailable'}
    if isinstance(error,TimeoutError) or 'deadline' in text:return {'probe_error':'timeout'}
    return {'probe_error':'probe_failed'}


def classify(raw,now):
    """Return ``(evidence, None)`` for a verified report or ``(None, reason)`` for a failed collection."""
    if not isinstance(raw,dict):return None,'malformed_output'
    if 'probe_error' in raw:
        reason=raw['probe_error']
        return None,reason if isinstance(reason,str) and reason in PROBE_FAILURES else 'probe_failed'
    at=raw.get('collected_at')
    if (type(raw.get('version')) is not int or raw['version']!=1 or type(at) is not int
            or not 0<at<=now+FUTURE_SKEW or not isinstance(raw.get('environments'),list)):
        return None,'malformed_output'
    normalized=inventory.normalize(raw)
    # Environments were listed but none was attributable: a malformed reply, not an empty host (#2598).
    if raw['environments'] and not normalized['environments']:return None,'malformed_output'
    statuses={env['status'] for env in normalized['environments']}
    # Environments were reported but none could be read: a failed collection, not an empty host.
    if statuses and 'accessible' not in statuses:return None,'environments_inaccessible'
    source_truncated=raw.get('truncated') is True
    gaps=list(normalized['gaps'])
    if source_truncated and not normalized['truncated']:
        gaps.append('The server reported more Python environments than it listed; the inventory is incomplete.')
    return {'version':1,'collected_at':at,'environments':normalized['environments'],
            'components':normalized['components'],'conflicts':normalized['conflicts'],
            'rejected':normalized['rejected'],'truncated':normalized['truncated'] or source_truncated,
            'source_truncated':source_truncated,'gaps':gaps},None


def store(session,host_id,raw,now=None):
    """Record one probe outcome. Returns the attempt record."""
    now=time.time() if now is None else now
    evidence,reason=classify(raw,now)
    row=session.get(HostPythonDependencies,host_id)
    previous=row.evidence if row is not None else None
    if evidence is None:attempt={'at':now,'outcome':'failed','reason':reason}
    elif previous and evidence['collected_at']<=(row.collected_at or 0):
        attempt={'at':now,'outcome':'ignored_older','reason':None}
    else:
        # Environments that are unreadable or incomplete on either side are
        # listed as unknown by compare(), never as removed or added packages.
        evidence['changes']=inventory.compare(previous,evidence) if previous else None
        attempt={'at':now,'outcome':'stored','reason':None}
    if row is None:
        row=HostPythonDependencies(host_id=host_id,evidence=None,collected_at=0,last_attempt=attempt);session.add(row)
    if attempt['outcome']=='stored':row.evidence=evidence;row.collected_at=evidence['collected_at']
    row.last_attempt=attempt
    return attempt


def report(session,host_id):
    return _report(session.get(HostPythonDependencies,host_id))


def reports(session,host_ids):
    """``{host_id: report()}`` for ``host_ids`` from batched reads (#2672).

    IDs are de-duplicated in order and read in ``IN (...)`` chunks of at most
    ``BATCH``. A server with no stored row is ``not_collected``. Reads only,
    so no probe or write happens."""
    ids=list(dict.fromkeys(host_ids));rows={}
    for start in range(0,len(ids),BATCH):
        chunk=ids[start:start+BATCH]
        rows.update({row.host_id:row for row in session.scalars(
            select(HostPythonDependencies).where(HostPythonDependencies.host_id.in_(chunk)))})
    return {host_id:_report(rows.get(host_id)) for host_id in ids}


def _report(row):
    result={'coverage':COVERAGE,'evidence':None,'last_attempt':None,'state':'not_collected','failure':None}
    if row is None:return result
    attempt=dict(row.last_attempt or {})
    if attempt.get('outcome')=='failed':
        attempt['message']=PROBE_FAILURES.get(attempt.get('reason'),PROBE_FAILURES['probe_failed'])
    result['last_attempt']=attempt;result['evidence']=row.evidence
    if row.evidence is None:result['state']='unavailable'
    elif attempt.get('outcome')=='failed':result['state']='stale'
    else:result['state']='current'
    if attempt.get('outcome')=='failed':result['failure']=attempt['message']
    return result
