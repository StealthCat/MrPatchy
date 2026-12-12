"""Stored per-server container workload evidence (#2066, part of #1943).

The worker records the outcome of every read-only ``container-workloads`` probe
here. Reads make no remote call. Only allow-listed reason codes are kept, never
runtime error text. A failed, older or malformed collection never replaces the
last verified report; it is shown separately as the latest attempt.
"""
import time

from sqlalchemy import select

from . import workload_inventory
from .db import HostWorkloads

FUTURE_SKEW=300
# Bound each IN (...) list; MySQL and SQLite both accept this comfortably.
BATCH=500
RUNTIME_REASONS={
    'permission_denied':'permission was denied',
    'daemon_unavailable':'the runtime service was unavailable',
    'timeout':'the runtime did not answer in time',
    'output_limit':'its output exceeded the collection limit',
    'malformed_output':'its output was malformed',
    'failed':'collection failed',
}
INCOMPLETE_REASONS={
    'changed_during_collection':'containers changed while they were being listed',
    'malformed_output':'some container records were malformed',
}
PROBE_FAILURES={
    'helper_unavailable':'This server’s helper predates container collection. Update target helpers to collect workloads.',
    'timeout':'Container collection timed out.',
    'probe_failed':'Container collection failed.',
    'malformed_output':'The container report was malformed.',
    'runtime_inaccessible':'No container runtime could be read.',
}
COVERAGE=('Root Docker and Podman stores only; rootless per-user containers are not covered. '
          'Image IDs identify content; tags are movable labels.')


def probe_failure(error):
    """Map a transport exception to a fixed reason code; the exception text is not stored."""
    text=str(error)
    if 'Unsupported action' in text:return {'probe_error':'helper_unavailable'}
    if isinstance(error,TimeoutError) or 'deadline' in text:return {'probe_error':'timeout'}
    return {'probe_error':'probe_failed'}


def _runtimes(raw):
    raw_runtimes=raw.get('runtimes') if isinstance(raw.get('runtimes'),dict) else {}
    missing=raw.get('not_installed') if isinstance(raw.get('not_installed'),list) else []
    rows=[]
    for name in workload_inventory.RUNTIMES:
        item=raw_runtimes.get(name)
        if isinstance(item,dict) and item.get('accessible') is True:
            row={'runtime':name,'status':'accessible'}
            if 'incomplete' in item:
                reason=item['incomplete']
                row['incomplete']=reason if isinstance(reason,str) and reason in INCOMPLETE_REASONS else 'malformed_output'
        elif isinstance(item,dict):
            reason=item.get('reason')
            row={'runtime':name,'status':'inaccessible',
                 'reason':reason if isinstance(reason,str) and reason in RUNTIME_REASONS else 'failed'}
        elif name in missing:row={'runtime':name,'status':'not_installed'}
        else:row={'runtime':name,'status':'not_reported'}
        rows.append(row)
    return rows


def _gaps(normalized,runtimes,source_truncated):
    names=tuple(f'{name} runtime' for name in workload_inventory.RUNTIMES)
    gaps=[gap for gap in normalized['gaps'] if not gap.startswith(names)]
    for row in runtimes:
        name=row['runtime']
        if row['status']=='inaccessible':gaps.append(f'{name}: {RUNTIME_REASONS[row["reason"]]}; its workloads are unknown.')
        elif row['status']=='not_reported':gaps.append(f'{name} did not report; its workloads are unknown.')
        elif row['status']=='not_installed':gaps.append(f'{name} was not found at its standard paths.')
        if row.get('incomplete'):gaps.append(f'{name}: {INCOMPLETE_REASONS[row["incomplete"]]}; the list may be incomplete.')
    # normalize() already states the collector's truncation; keep a single copy.
    if source_truncated and workload_inventory.SOURCE_TRUNCATED_GAP not in gaps:gaps.append(workload_inventory.SOURCE_TRUNCATED_GAP)
    return gaps


def classify(raw,now):
    """Return ``(evidence, None)`` for a verified report or ``(None, reason)`` for a failed collection."""
    if not isinstance(raw,dict):return None,'malformed_output'
    if 'probe_error' in raw:
        reason=raw['probe_error']
        return None,reason if isinstance(reason,str) and reason in PROBE_FAILURES else 'probe_failed'
    at=raw.get('collected_at')
    if (type(raw.get('version')) is not int or raw['version']!=1 or type(at) not in (int,float)
            or not 0<at<=now+FUTURE_SKEW or not isinstance(raw.get('runtimes'),dict)):
        return None,'malformed_output'
    runtimes=_runtimes(raw)
    statuses={row['status'] for row in runtimes}
    # Unreadable runtimes with none readable is a failed collection, not an empty fleet.
    if 'accessible' not in statuses and 'inaccessible' in statuses:return None,'runtime_inaccessible'
    normalized=workload_inventory.normalize(raw)
    source_truncated=raw.get('truncated') is True
    return {'version':1,'collected_at':at,'runtimes':runtimes,'workloads':normalized['workloads'],
            'images':normalized['images'],'rejected':normalized['rejected'],
            'truncated':normalized['truncated'] or source_truncated,'source_truncated':source_truncated,
            'workloads_truncated':normalized['workloads_truncated'],
            'gaps':_gaps(normalized,runtimes,source_truncated)},None


def store(session,host_id,raw,now=None):
    """Record one probe outcome. Returns the attempt record."""
    now=time.time() if now is None else now
    evidence,reason=classify(raw,now)
    row=session.get(HostWorkloads,host_id)
    previous=row.evidence if row is not None else None
    if evidence is None:attempt={'at':now,'outcome':'failed','reason':reason}
    elif previous and evidence['collected_at']<=(row.collected_at or 0):
        attempt={'at':now,'outcome':'ignored_older','reason':None}
    else:
        evidence['changes']=workload_inventory.compare(previous,evidence) if previous else None
        attempt={'at':now,'outcome':'stored','reason':None}
    if row is None:
        row=HostWorkloads(host_id=host_id,evidence=None,collected_at=0,last_attempt=attempt);session.add(row)
    if attempt['outcome']=='stored':row.evidence=evidence;row.collected_at=evidence['collected_at']
    row.last_attempt=attempt
    return attempt


def _visible_evidence(evidence):
    if evidence is None:return None
    tag=workload_inventory.image_tag
    # Older reports may have stored an immutable repository reference as a tag.
    # Project it out without rewriting the verified evidence.
    visible=dict(evidence,
        workloads=[dict(row,image_tag=tag(row.get('image_tag'))) for row in evidence['workloads']],
        images=[dict(image,tags=[value for value in image['tags'] if tag(value)]) for image in evidence['images']])
    changes=evidence.get('changes')
    if changes is not None:
        visible['changes']=dict(changes,retagged={
            value:digests for value,digests in changes['retagged'].items() if tag(value)})
    return visible


def report(session,host_id):
    return _report(session.get(HostWorkloads,host_id))


def reports(session,host_ids):
    """``{host_id: report()}`` for ``host_ids`` from one batched read (#2669).

    A server with no stored row is ``not_collected``. Reads only, so no probe or
    write happens."""
    ids=list(dict.fromkeys(host_ids));rows={}
    for start in range(0,len(ids),BATCH):
        chunk=ids[start:start+BATCH]
        rows.update({row.host_id:row for row in session.scalars(select(HostWorkloads).where(HostWorkloads.host_id.in_(chunk)))})
    return {host_id:_report(rows.get(host_id)) for host_id in ids}


def _report(row):
    result={'coverage':COVERAGE,'evidence':None,'last_attempt':None,'state':'not_collected','failure':None}
    if row is None:return result
    attempt=dict(row.last_attempt or {})
    if attempt.get('outcome')=='failed':
        attempt['message']=PROBE_FAILURES.get(attempt.get('reason'),PROBE_FAILURES['probe_failed'])
    result['last_attempt']=attempt;result['evidence']=_visible_evidence(row.evidence)
    if row.evidence is None:result['state']='unavailable'
    elif attempt.get('outcome')=='failed':result['state']='stale'
    else:result['state']='current'
    if attempt.get('outcome')=='failed':result['failure']=attempt['message']
    return result
