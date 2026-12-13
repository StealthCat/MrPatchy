"""CycloneDX export contract for container workloads (issue #2595, part of #336).

Pure conversion of a normalised container workload inventory (the output of
``app.workload_inventory.normalize``) into a CycloneDX 1.5 fragment:
``components``, ``dependencies`` and ``compositions``. Nothing here runs a
container runtime, reads files or contacts a registry. The SBOM endpoint opts in with workloads=true.

Images are identified only by immutable digest. A tag is a movable label, so
it is carried as a non-identifying property and never as a name, version or
package-url. Each workload stays its own component, so two containers from one
image are two workloads that both depend on the single image component. Image
contents are not scanned, so an image's own dependencies are ``unknown``.
"""
import re

SPEC_VERSION='1.5'
RUNTIMES=('docker','podman')
STATES=('running','stopped')
IMAGE_REF_PREFIX='mrpatchy:oci-image:'
WORKLOAD_REF_PREFIX='mrpatchy:workload:'
RUNTIME_REF_PREFIX='mrpatchy:runtime:'
PROPERTY_PREFIX='mrpatchy:'
MAX_TAGS=16
GAPS=[
    'Image contents are not scanned; each image component depends on unknown components.',
    'Image tags are movable labels: they are listed as properties only, and no image name, repository or package-url is asserted.',
]
_DIGEST=re.compile(r'^sha256:[0-9a-f]{64}$')
_CONTAINER_ID=re.compile(r'^[0-9a-f]{12,64}$')
_NAME=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')
_TAG=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,255}$')


def _prop(name,value):
    return {'name':PROPERTY_PREFIX+name,'value':str(value)}


def _workload(item,runtimes):
    """Return a validated workload record, or None when it is malformed or unattributable."""
    if not isinstance(item,dict):return None
    runtime=item.get('runtime');cid=item.get('container_id');name=item.get('name')
    digest=item.get('image_digest');state=item.get('state');tag=item.get('image_tag')
    if runtime not in RUNTIMES or runtimes.get(runtime)!='accessible' or state not in STATES:return None
    for value,pattern in ((cid,_CONTAINER_ID),(name,_NAME),(digest,_DIGEST)):
        if not isinstance(value,str) or not pattern.fullmatch(value):return None
    if item.get('key')!=f'{runtime}:{cid}':return None
    if tag is not None and not (isinstance(tag,str) and _TAG.fullmatch(tag)):tag=None
    return {'key':item['key'],'runtime':runtime,'container_id':cid,'name':name,'state':state,
            'image_digest':digest,'image_tag':tag}


def _tags(images):
    """Return observed tags per digest from the inventory's image records."""
    result={}
    for image in images:
        if not isinstance(image,dict):continue
        digest=image.get('digest');tags=image.get('tags')
        if not isinstance(digest,str) or not _DIGEST.fullmatch(digest) or not isinstance(tags,list):continue
        result.setdefault(digest,set()).update(t for t in tags if isinstance(t,str) and _TAG.fullmatch(t))
    return result


def export(inventory):
    """Return ``{'bom': CycloneDX fragment, 'counts': {...}, 'gaps': [...]}``.

    Malformed workload records are skipped and counted, never guessed. Because
    neither a skipped record nor the inventory's own rejected count can be
    attributed to one runtime, either one downgrades every accessible runtime
    from ``complete`` to ``incomplete``.
    """
    valid=isinstance(inventory,dict)
    if not valid:inventory={}
    raw_runtimes=inventory.get('runtimes')
    raw_runtimes=raw_runtimes if isinstance(raw_runtimes,dict) else {}
    runtimes={name:raw_runtimes[name] for name in RUNTIMES if raw_runtimes.get(name) in ('accessible','inaccessible')}
    raw_workloads=inventory.get('workloads');raw_images=inventory.get('images')
    raw_workloads=raw_workloads if isinstance(raw_workloads,list) else []
    raw_images=raw_images if isinstance(raw_images,list) else []

    skipped=0;workloads={};duplicates=set()
    for item in raw_workloads:
        workload=_workload(item,runtimes)
        if workload is None or workload['key'] in duplicates:skipped+=1;continue
        if workload['key'] in workloads:
            # One container key twice cannot be attributed safely: drop both.
            del workloads[workload['key']];duplicates.add(workload['key']);skipped+=2;continue
        workloads[workload['key']]=workload
    tags=_tags(raw_images)
    for workload in workloads.values():
        if workload['image_tag']:tags.setdefault(workload['image_digest'],set()).add(workload['image_tag'])
    digests=sorted({w['image_digest'] for w in workloads.values()})

    rejected=inventory.get('rejected')
    upstream_rejected=not (isinstance(rejected,int) and not isinstance(rejected,bool) and rejected==0)
    # Newer inventories separate a cut container list from tag overflow; older
    # ones only have the combined flag, which is read conservatively.
    cut=inventory.get('workloads_truncated',inventory.get('truncated'))
    incomplete_runtimes=inventory.get('incomplete_runtimes',[])
    if not isinstance(incomplete_runtimes,list):incomplete_runtimes=list(RUNTIMES)
    unattributed=upstream_rejected or skipped>0 or cut is not False

    components=[];dependencies=[];complete=[];incomplete=[];unknown=[]
    for name in RUNTIMES:
        ref=RUNTIME_REF_PREFIX+name;status=runtimes.get(name,'not-reported')
        components.append({'type':'platform','bom-ref':ref,'name':name,
                           'properties':[_prop('runtime',name),_prop('status',status)]})
        own=sorted(WORKLOAD_REF_PREFIX+k for k,w in workloads.items() if w['runtime']==name)
        dependencies.append({'ref':ref,'dependsOn':own})
        if status!='accessible':unknown.append(ref)
        elif unattributed or name in incomplete_runtimes:incomplete.append(ref)
        else:complete.append(ref)
    workload_refs=[]
    for key in sorted(workloads):
        w=workloads[key];ref=WORKLOAD_REF_PREFIX+key;workload_refs.append(ref)
        props=[_prop('runtime',w['runtime']),_prop('container-id',w['container_id']),_prop('state',w['state'])]
        if w['image_tag']:props.append(_prop('image-tag',w['image_tag']))
        components.append({'type':'container','bom-ref':ref,'name':w['name'],'properties':props})
        dependencies.append({'ref':ref,'dependsOn':[IMAGE_REF_PREFIX+w['image_digest']]})
    image_refs=[];tags_truncated=False
    for digest in digests:
        ref=IMAGE_REF_PREFIX+digest;image_refs.append(ref)
        observed=sorted(tags.get(digest,()))
        if len(observed)>MAX_TAGS:observed=observed[:MAX_TAGS];tags_truncated=True
        props=[_prop('image-digest',digest)]+[_prop('image-tag',t) for t in observed]
        components.append({'type':'container','bom-ref':ref,'name':digest,
                           'hashes':[{'alg':'SHA-256','content':digest.split(':',1)[1]}],'properties':props})
        dependencies.append({'ref':ref,'dependsOn':[]})
    compositions=[]
    for aggregate,refs in (('complete',complete),('incomplete',incomplete),('unknown',unknown)):
        if refs:compositions.append({'aggregate':aggregate,'dependencies':refs})
    # Each kept workload names exactly one image digest, so its own link is complete.
    if workload_refs:compositions.append({'aggregate':'complete','dependencies':workload_refs})
    if image_refs:compositions.append({'aggregate':'unknown','dependencies':image_refs})

    upstream_gaps=inventory.get('gaps')
    gaps=[g for g in upstream_gaps if isinstance(g,str)] if isinstance(upstream_gaps,list) else []
    if not valid or not isinstance(upstream_gaps,list):gaps.append('The workload inventory was missing or malformed; no workloads are exported.')
    gaps.extend(GAPS)
    if skipped:gaps.append(f'{skipped} malformed or unattributable workload record(s) were not exported.')
    if tags_truncated:gaps.append(f'More than {MAX_TAGS} tags were observed for an image; only the first {MAX_TAGS} are listed.')
    return {'bom':{'specVersion':SPEC_VERSION,'components':components,'dependencies':dependencies,
                   'compositions':compositions},
            'counts':{'runtimes':len(RUNTIMES),'workloads':len(workload_refs),'images':len(image_refs),'skipped':skipped},
            'gaps':gaps}


def include_report(document, report):
    """Add last verified workload evidence to a host package BOM."""
    evidence = report['evidence']
    rows = evidence['runtimes']
    inventory = dict(evidence, runtimes={row['runtime']: row['status'] for row in rows},
                     incomplete_runtimes=[row['runtime'] for row in rows if row.get('incomplete')])
    if report['state'] != 'current' or evidence.get('source_truncated'):
        inventory['workloads_truncated'] = True
    result = export(inventory)
    fragment = result['bom']
    document['components'].extend(fragment['components'])
    document['dependencies'] = fragment['dependencies']
    document['compositions'] = fragment['compositions']
    properties = [_prop('workload-state', report['state']),
                  _prop('workload-collected-at-epoch', evidence['collected_at']),
                  _prop('workload-coverage', report['coverage'])]
    if report.get('failure'):
        properties.append(_prop('workload-gap', report['failure']))
    properties.extend(_prop('workload-gap', gap) for gap in result['gaps'])
    document['metadata'] = {'properties': properties}
