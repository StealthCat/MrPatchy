"""Fleet lookup of servers running a container image by immutable digest (#2584, part of #336).

Reads only stored workload evidence (``host_workloads``); it makes no remote call.
A movable tag is never identity: only the image digest selects workloads, and the
tag each workload reported is shown as a label. A server is reported as running
the image only from verified evidence. A server whose evidence is missing or
incomplete is *unknown*, never counted as not running the image.
"""
from sqlalchemy import select
from sqlalchemy.orm import load_only

from . import workload_evidence, workload_inventory
from .db import Host, HostWorkloads

MAX_MATCHES=200
MAX_UNKNOWN=200
UNKNOWN_REASONS={
    'not_collected':'No container collection has run for this server yet.',
    'unavailable':'Container collection has never produced verified evidence for this server.',
    'incomplete':'The stored inventory is incomplete, so the image may be present but unlisted.',
}
COVERAGE=('Searched stored container evidence only; no server was contacted. '
          'Image digests identify content; tags are movable labels and never select workloads. '
          + workload_evidence.COVERAGE)


def valid_digest(value):
    return isinstance(value,str) and workload_inventory.IMAGE_DIGEST.fullmatch(value) is not None


def incomplete(evidence):
    """True when a missing image in this evidence does not prove absence."""
    if evidence.get('truncated') is True or evidence.get('rejected'):return True
    for row in evidence.get('runtimes') or []:
        if row.get('status') not in ('accessible','not_installed') or row.get('incomplete'):return True
    return False


def search(session,digest,scope):
    """Return matches and unknowns for ``digest`` across hosts that ``scope`` allows.

    ``scope`` narrows a ``select`` over ``Host.id``; the caller supplies its
    role-based readable-host filter. Deleted servers are never searched.
    """
    query=(select(Host,HostWorkloads).outerjoin(HostWorkloads,HostWorkloads.host_id==Host.id)
           .options(load_only(Host.id,Host.name,Host.enabled,Host.deleted_at))
           .where(Host.deleted_at==0).order_by(Host.name,Host.id))
    matches=[];unknown=[];counts={key:0 for key in UNKNOWN_REASONS};searched=0;stale=0
    matched_total=0
    for host,row in session.execute(scope(query)).all():
        server={'host_id':host.id,'name':host.name,'enabled':bool(host.enabled)}
        evidence=row.evidence if row is not None else None
        if evidence is None:
            reason='not_collected' if row is None else 'unavailable'
        else:
            searched+=1
            failed=(row.last_attempt or {}).get('outcome')=='failed'
            stale+=failed
            visible=workload_evidence._visible_evidence(evidence)
            found=[w for w in visible['workloads'] if w.get('image_digest')==digest]
            if found:
                matched_total+=1
                if len(matches)<MAX_MATCHES:
                    tags=next((i['tags'] for i in visible['images'] if i.get('digest')==digest),[])
                    matches.append(dict(server,state='stale' if failed else 'current',
                        collected_at=evidence.get('collected_at'),tags=list(tags),
                        incomplete=incomplete(evidence),
                        workloads=[{'runtime':w['runtime'],'container_id':w['container_id'],'name':w['name'],
                                    'state':w['state'],'image_tag':w.get('image_tag')} for w in found]))
                continue
            if not incomplete(evidence):continue
            reason='incomplete'
        counts[reason]+=1
        if len(unknown)<MAX_UNKNOWN:unknown.append(dict(server,reason=reason,message=UNKNOWN_REASONS[reason]))
    gaps=[]
    for reason,count in counts.items():
        if count:gaps.append(f'{count} server(s): {UNKNOWN_REASONS[reason]} Whether they run this image is unknown.')
    if stale:gaps.append(f'{stale} searched server(s) had a later failed collection; their evidence may be out of date.')
    if matched_total>len(matches):gaps.append(f'More than {MAX_MATCHES} servers matched; only the first {MAX_MATCHES} are listed.')
    if sum(counts.values())>len(unknown):gaps.append(f'Only the first {MAX_UNKNOWN} unknown servers are listed.')
    return {'digest':digest,'coverage':COVERAGE,'servers_searched':searched,'matched_servers':matched_total,
            'matches':matches,'unknown_counts':counts,'unknown':unknown,
            'truncated':matched_total>len(matches) or sum(counts.values())>len(unknown),'gaps':gaps}
