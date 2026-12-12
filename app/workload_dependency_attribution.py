"""Attribute workload-scoped Python dependencies to container images (issue #2599, part of #336).

Pure, read-only join of two normalised inventories from one host: the Python
dependency inventory (``python_dependency_inventory.normalize``) and the
container workload inventory (``workload_inventory.normalize``). Nothing here
executes a runtime, reads files or contacts a registry.

A component observed inside a running container belongs to that workload
instance. It is linked to the workload's immutable image digest, never to a
movable tag or a container name. Two containers from one image keep two
attributions. The per-image view only reports what the attributed containers
held; it is not a scan of the image's contents. Containers from one image that
disagree are reported as divergent rather than resolved to one version.
"""
from app.workload_inventory import RUNTIMES

GAPS=[
    'Packages are attributed from what running containers reported, not from a scan of the image; image contents are not assessed.',
    'Both inventories are expected to come from the same host collection; this attribution does not verify their timing.',
    'Host-scoped Python environments are never attributed to a container image.',
]
UNKNOWN_GAP='The Python or container inventory was missing or malformed; image attribution is unknown, not empty.'


def _unknown():
    return {'status':'unknown','attributions':[],'images':[],'unattributed':[],
            'host_environments':0,'rejected':0,'gaps':list(GAPS)+[UNKNOWN_GAP]}


def _complete(env):
    return env.get('status')=='accessible' and not env.get('truncated') and not env.get('rejected')


def _records(value):
    return [item for item in value if isinstance(item,dict)] if isinstance(value,list) else None


def attribute(python_inventory,workload_inventory):
    """Return per-component and per-image attribution with explicit coverage gaps.

    ``status`` is ``unknown`` when either input is not a normalised inventory.
    Otherwise it is ``complete`` only when every container of every attributed
    image reported a complete Python environment, no environment was left
    unattributed, and both inventories were complete; it is ``partial``
    otherwise.
    """
    if not isinstance(python_inventory,dict) or not isinstance(workload_inventory,dict):return _unknown()
    envs=_records(python_inventory.get('environments'));components=_records(python_inventory.get('components'))
    workload_list=_records(workload_inventory.get('workloads'));image_list=_records(workload_inventory.get('images'))
    runtimes=workload_inventory.get('runtimes')
    if None in (envs,components,workload_list,image_list) or not isinstance(runtimes,dict):return _unknown()
    rejected=0
    workloads={}
    for w in workload_list:
        key=w.get('key');digest=w.get('image_digest')
        if not isinstance(key,str) or not isinstance(digest,str) or w.get('runtime') not in RUNTIMES:rejected+=1;continue
        workloads[key]=w
    tags={i['digest']:sorted(t for t in i.get('tags',[]) if isinstance(t,str))
          for i in image_list if isinstance(i.get('digest'),str) and isinstance(i.get('tags'),list)}
    attributed={};unattributed=[];host_envs=0;gaps=list(GAPS)
    for env in envs:
        key=env.get('key');scope=env.get('scope')
        if not isinstance(key,str) or scope not in ('host','workload'):rejected+=1;continue
        if scope=='host':host_envs+=1;continue
        owner=env.get('workload')
        if not isinstance(owner,str):rejected+=1;continue
        workload=workloads.get(owner)
        if workload is None:
            runtime=owner.split(':',1)[0]
            reason=('container_not_in_inventory' if runtimes.get(runtime)=='accessible' else 'runtime_not_read')
            unattributed.append({'environment':key,'workload':owner,'reason':reason})
            if reason=='runtime_not_read':
                gaps.append(f'{key} belongs to a {runtime} container whose runtime was not read; it is not linked to any image.')
            else:
                gaps.append(f'{key} belongs to a container absent from the container inventory; it is not linked to any image.')
            continue
        attributed[key]={'environment':key,'workload':owner,'complete':_complete(env)}
        if not _complete(env):
            gaps.append(f"{key} in {workload['name']} ({workload['image_digest']}) is incomplete; packages it may hold are unknown.")
    attributions=[];by_image={}
    for c in components:
        env=attributed.get(c.get('environment'))
        if env is None or c.get('scope')!='workload':continue
        name=c.get('name');version=c.get('version')
        if not isinstance(name,str) or not isinstance(version,str):rejected+=1;continue
        w=workloads[env['workload']]
        attributions.append({'component':c.get('key'),'name':name,'version':version,'purl':c.get('purl'),
                             'environment':env['environment'],'workload':w['key'],'runtime':w['runtime'],
                             'container_name':w.get('name'),'image_digest':w['image_digest'],
                             'image_tag':w.get('image_tag')})
        by_image.setdefault(w['image_digest'],{}).setdefault(name,{}).setdefault(w['key'],set()).add(version)
    attributions.sort(key=lambda a:(a['image_digest'],a['workload'],a['environment'],a['name']))
    covered={}
    for env in attributed.values():
        covered[env['workload']]=covered.get(env['workload'],True) and env['complete']
    images=[];all_consistent=True
    for digest in sorted({workloads[k]['image_digest'] for k in covered}):
        members=sorted(k for k,w in workloads.items() if w['image_digest']==digest)
        complete=[k for k in members if covered.get(k) is True]
        incomplete=[k for k in members if covered.get(k) is False]
        unreported=[k for k in members if k not in covered]
        packages=[]
        for name,held in sorted(by_image.get(digest,{}).items()):
            seen={k:frozenset(held.get(k,())) for k in complete}
            seen.update({k:frozenset(v) for k,v in held.items() if k in incomplete})
            versions={}
            for k,vs in held.items():
                for v in vs:versions.setdefault(v,[]).append(k)
            if len(set(seen.values()))>1:status='divergent'
            elif incomplete or unreported:status='partial'
            else:status='consistent'
            if status!='consistent':all_consistent=False
            packages.append({'name':name,'status':status,
                             'versions':[{'version':v,'workloads':sorted(ks)} for v,ks in sorted(versions.items())],
                             'missing_from':sorted(k for k in complete if not held.get(k))})
        if incomplete or unreported:all_consistent=False
        if unreported:
            gaps.append(f'{len(unreported)} container(s) from {digest} reported no Python environment; their packages are unknown.')
        divergent=sum(1 for p in packages if p['status']=='divergent')
        if divergent:
            gaps.append(f'{divergent} package(s) differ between containers from {digest}; no single image version is asserted.')
        images.append({'digest':digest,'tags':tags.get(digest,[]),'workloads':members,'complete_workloads':complete,
                       'incomplete_workloads':incomplete,'unreported_workloads':unreported,'packages':packages})
    for name in RUNTIMES:
        if runtimes.get(name)!='accessible':
            gaps.append(f'The {name} runtime was not read; its containers and their Python dependencies are unattributed.')
    if workload_inventory.get('truncated') or workload_inventory.get('rejected'):
        gaps.append('The container inventory skipped or truncated records; some containers may be missing from this attribution.')
    if python_inventory.get('truncated') or python_inventory.get('rejected'):
        gaps.append('The Python inventory skipped or truncated records; some environments or packages may be missing.')
    if rejected:gaps.append(f'{rejected} malformed inventory record(s) were skipped during attribution.')
    complete_result=(all_consistent and not unattributed and not rejected
                     and not workload_inventory.get('truncated') and not workload_inventory.get('rejected')
                     and not python_inventory.get('truncated') and not python_inventory.get('rejected')
                     and all(runtimes.get(n)=='accessible' for n in RUNTIMES))
    return {'status':'complete' if complete_result else 'partial','attributions':attributions,'images':images,
            'unattributed':sorted(unattributed,key=lambda u:u['environment']),'host_environments':host_envs,
            'rejected':rejected,'gaps':gaps}
