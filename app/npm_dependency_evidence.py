"""Stored per-server host npm dependency evidence (#2693, part of #336).

The worker records the outcome of every read-only ``npm-dependencies`` probe
here. Reads make no remote call. Only allow-listed reason codes are kept, never
helper or transport error text. A failed, older or malformed collection never
replaces the last verified report; it is shown separately as the latest attempt.

Change comparison between reports (``npm_dependency_inventory.compare``) is not
stored yet; it is a later #336 slice.
"""
import time

from . import npm_dependency_inventory as inventory
from .db import HostNpmDependencies

FUTURE_SKEW=300
PROBE_FAILURES={
    'helper_unavailable':'This server’s helper predates npm dependency collection. Update target helpers to collect them.',
    'timeout':'npm dependency collection timed out.',
    'probe_failed':'npm dependency collection failed.',
    'malformed_output':'The npm dependency report was malformed.',
    'projects_inaccessible':'No reported npm project could be read.',
}
COVERAGE=('Host npm projects with a lockfile under /opt, /srv and /var/www, plus the global prefixes '
          '/usr/lib and /usr/local/lib, only; container images, workload roots and home directories are '
          'not covered. Versions come only from lockfile metadata (node_modules/.package-lock.json, '
          'npm-shrinkwrap.json or package-lock.json), not verified package contents, and no advisory '
          'matching is performed.')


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
            or not 0<at<=now+FUTURE_SKEW or not isinstance(raw.get('projects'),list)):
        return None,'malformed_output'
    normalized=inventory.normalize(raw)
    # Projects were listed but none was attributable: a malformed reply, not a host without npm projects.
    if raw['projects'] and not normalized['projects']:return None,'malformed_output'
    statuses={project['status'] for project in normalized['projects']}
    # Projects were reported but none could be opened: a failed collection, not a host without npm
    # projects. An unsupported or map-less lockfile was read; its own gap explains it.
    if statuses=={'inaccessible'}:return None,'projects_inaccessible'
    source_truncated=raw.get('truncated') is True
    gaps=list(normalized['gaps'])
    if source_truncated and not normalized['truncated']:
        gaps.append('The server reported more npm projects than it listed; the inventory is incomplete.')
    return {'version':1,'collected_at':at,'projects':normalized['projects'],
            'components':normalized['components'],'rejected':normalized['rejected'],
            'truncated':normalized['truncated'] or source_truncated,
            'source_truncated':source_truncated,'gaps':gaps},None


def store(session,host_id,raw,now=None):
    """Record one probe outcome. Returns the attempt record."""
    now=time.time() if now is None else now
    evidence,reason=classify(raw,now)
    row=session.get(HostNpmDependencies,host_id)
    previous=row.evidence if row is not None else None
    if evidence is None:attempt={'at':now,'outcome':'failed','reason':reason}
    elif previous and evidence['collected_at']<=(row.collected_at or 0):
        attempt={'at':now,'outcome':'ignored_older','reason':None}
    else:attempt={'at':now,'outcome':'stored','reason':None}
    if row is None:
        row=HostNpmDependencies(host_id=host_id,evidence=None,collected_at=0,last_attempt=attempt);session.add(row)
    if attempt['outcome']=='stored':row.evidence=evidence;row.collected_at=evidence['collected_at']
    row.last_attempt=attempt
    return attempt


def report(session,host_id):
    row=session.get(HostNpmDependencies,host_id)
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
