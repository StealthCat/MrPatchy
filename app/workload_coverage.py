"""Fleet container-workload coverage rollup (#2615, part of #336).

Pure: it combines ``workload_evidence.report()`` results for many servers and
performs no network, file, database or subprocess access. A server counts as
having no containers only when its stored evidence is current, fresh and
covers every runtime that reported. Any other server is listed as unknown with
a reason, never as empty. Images are only listed by immutable digest; their
contents are never scanned here, so every image is reported as not scanned.
"""
import math
import re

from . import workload_evidence, workload_inventory

STATUSES=('complete','partial','stale','unavailable','not_collected')
RUNTIME_STATUSES=('accessible','inaccessible','not_installed','not_reported')
MAX_AGE_LIMIT=366*86400
# hosts.id is String(36); IDs are UUIDs or administrator-chosen slugs.
SERVER_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,35}$')
IMAGES_NOT_SCANNED_GAP='Image contents are not scanned: images listed here are not assessed for advisories.'
REASONS={
    'not_collected':'Container collection has not run on this server.',
    'unavailable':'No verified container report is stored for this server.',
    'malformed':'The stored container report could not be read.',
    'probe_failed':'The latest container collection failed; the stored report may be out of date.',
    'too_old':'The stored container report is older than the freshness limit.',
    'future':'The stored container report is dated in the future.',
    'runtime_uncovered':'A container runtime was unreadable, did not report or listed containers incompletely.',
    'listing_cut':'The container listing was truncated or had skipped records.',
}


def _finite(value):
    if type(value) not in (int,float):return None
    try:
        value=float(value)
    except OverflowError:
        return None
    return value if math.isfinite(value) else None


def _uncovered_runtimes(evidence):
    """Runtimes in stored evidence whose container list may be incomplete, or ``None`` when malformed."""
    rows=evidence.get('runtimes')
    if not isinstance(rows,list):return None
    seen={}
    for row in rows:
        if not isinstance(row,dict) or row.get('runtime') not in workload_inventory.RUNTIMES:return None
        if row.get('status') not in RUNTIME_STATUSES or row['runtime'] in seen:return None
        seen[row['runtime']]=row
    covered=workload_inventory.covered_runtimes(evidence)
    # A runtime with no row is as unknown as one that did not report.
    return sorted(name for name in workload_inventory.RUNTIMES
                  if name not in covered and seen.get(name,{}).get('status')!='not_installed')


def _match(value,pattern):
    return isinstance(value,str) and pattern.fullmatch(value) is not None


def _rows_valid(workloads,images):
    """Every field the rollup reads must have its stored type and identity (#2620).

    A row missing its runtime, container ID, state or image digest cannot be
    attributed, so the whole report is malformed rather than counted or empty."""
    if not isinstance(workloads,list) or not isinstance(images,list):return False
    for item in workloads:
        if (not isinstance(item,dict) or not isinstance(item.get('runtime'),str) or item['runtime'] not in workload_inventory.RUNTIMES
                or not isinstance(item.get('state'),str) or item['state'] not in workload_inventory.STATES
                or not _match(item.get('container_id'),workload_inventory.CONTAINER_ID)
                or not _match(item.get('image_digest'),workload_inventory.IMAGE_DIGEST)):
            return False
    return all(isinstance(image,dict) and _match(image.get('digest'),workload_inventory.IMAGE_DIGEST) for image in images)


def _classify(report,now,max_age):
    """Return ``(status, reasons, evidence or None, uncovered runtimes)`` for one server."""
    if not isinstance(report,dict) or report.get('state') not in ('not_collected','unavailable','stale','current'):
        return 'unavailable',['malformed'],None,[]
    state=report['state'];evidence=report.get('evidence')
    if state=='not_collected':return 'not_collected',['not_collected'],None,[]
    if evidence is None:
        return ('unavailable',['unavailable'],None,[]) if state=='unavailable' else ('unavailable',['malformed'],None,[])
    if state=='unavailable' or not isinstance(evidence,dict):return 'unavailable',['malformed'],None,[]
    at=_finite(evidence.get('collected_at'))
    workloads=evidence.get('workloads');images=evidence.get('images')
    uncovered=_uncovered_runtimes(evidence)
    if at is None or at<=0 or uncovered is None or not _rows_valid(workloads,images):
        return 'unavailable',['malformed'],None,[]
    if at>now+workload_evidence.FUTURE_SKEW:return 'unavailable',['future'],None,[]
    reasons=[]
    if state=='stale':reasons.append('probe_failed')
    if now-at>max_age:reasons.append('too_old')
    cut=evidence.get('workloads_truncated',evidence.get('truncated'))
    if cut is not False or evidence.get('source_truncated',False) is not False or type(evidence.get('rejected')) is not int or evidence['rejected']!=0:
        reasons.append('listing_cut')
    elif uncovered:reasons.append('runtime_uncovered')
    if 'probe_failed' in reasons or 'too_old' in reasons:return 'stale',reasons,evidence,uncovered
    if reasons:return 'partial',reasons,evidence,uncovered
    return 'complete',[],evidence,uncovered


def summarize(reports,now,max_age):
    """Summarise container coverage for ``{server_id: workload_evidence.report()}``.

    ``servers_without_workloads`` holds only ``complete`` servers with no
    workloads; every other server is listed in ``unknown`` with its reasons.
    Runtime and image counts come only from verified evidence that passes the
    validity checks, whatever its freshness, and are labelled as such.
    """
    now=_finite(now);max_age=_finite(max_age)
    if now is None or now<=0 or max_age is None or not 0<max_age<=MAX_AGE_LIMIT:
        raise ValueError('now and max_age must be finite positive numbers within bounds')
    if not isinstance(reports,dict):raise TypeError('reports must map server IDs to workload reports')
    counts={status:0 for status in STATUSES}
    runtime_counts={name:{status:0 for status in RUNTIME_STATUSES+('incomplete',)} for name in workload_inventory.RUNTIMES}
    servers=[];unknown=[];empty=[];images={};workload_counts={'running':0,'stopped':0}
    # Only a plain string shaped like hosts.id is a server ID. Any other key is
    # skipped and counted, never emitted or str()-ed: str() of an oversized int
    # raises, and 7 and '7' would otherwise be two servers (#2648).
    ids=sorted(key for key in reports if type(key) is str and SERVER_ID.fullmatch(key))
    skipped=len(reports)-len(ids)
    for server_id in ids:
        status,reasons,evidence,uncovered=_classify(reports[server_id],now,max_age)
        counts[status]+=1
        row={'server_id':server_id,'status':status,'reasons':reasons,
             'messages':[REASONS[r] for r in reasons],'uncovered_runtimes':uncovered,'workloads':None}
        if evidence is not None:
            row['workloads']=len(evidence['workloads'])
            for item in evidence['runtimes']:
                runtime_counts[item['runtime']][item['status']]+=1
                if item.get('incomplete'):runtime_counts[item['runtime']]['incomplete']+=1
            for name in workload_inventory.RUNTIMES:
                if name not in {item['runtime'] for item in evidence['runtimes']}:runtime_counts[name]['not_reported']+=1
            for item in evidence['workloads']:workload_counts[item['state']]+=1
            for image in evidence['images']:images.setdefault(image['digest'],set()).add(server_id)
        servers.append(row)
        if status=='complete':
            if row['workloads']==0:empty.append(server_id)
        else:unknown.append({'server_id':server_id,'status':status,'messages':row['messages']})
    image_rows=[{'digest':digest,'servers':len(hosts),'scanned':False} for digest,hosts in sorted(images.items())]
    gaps=[]
    if image_rows:gaps.append(IMAGES_NOT_SCANNED_GAP)
    if skipped:
        gaps.append(f'{skipped} malformed server ID(s) were skipped; their container coverage is unknown.')
    if unknown:
        gaps.append(f'{len(unknown)} server(s) have unknown or incomplete container coverage; '
                    'they are not counted as having no containers.')
    return {'servers':servers,'counts':counts,'unknown':unknown,'servers_without_workloads':empty,
            'workloads':workload_counts,'runtimes':runtime_counts,'images':image_rows,'gaps':gaps,
            'skipped_server_ids':skipped,
            'max_age':max_age,'complete':counts['complete']==len(servers) and bool(servers) and not skipped}
