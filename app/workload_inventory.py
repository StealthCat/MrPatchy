"""Container workload inventory contract (issue #336, first slice).

Pure, read-only normalisation of Docker/Podman container reports. Nothing here
executes a runtime, reads manifests or installs anything: it only validates a
bounded report that a collector produced and attributes workloads to images by
immutable digest. A movable tag is never treated as identity.
"""
import re

RUNTIMES=('docker','podman')
STATES=('running','stopped')
MAX_CONTAINERS=512
MAX_TAGS=16
MAX_TEXT=256
CONTAINER_ID=re.compile(r'^[0-9a-f]{12,64}$')
IMAGE_DIGEST=re.compile(r'^sha256:[0-9a-f]{64}$')
NAME=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$')
TAG=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,%d}$'%(MAX_TEXT-1))
SOURCE_TRUNCATED_GAP=f'The server listed more than {MAX_CONTAINERS} containers for a runtime; the inventory is incomplete.'
GAPS=[
    'Host packages, image packages and application dependencies are separate inventories; none is implied by a container record.',
    'Image contents are not scanned: an image listed here is not assessed for advisories.',
    'Only runtimes that reported are covered; an inaccessible or absent runtime is a gap, not proof of no workloads.',
]


def _text(value,pattern):
    return value if isinstance(value,str) and len(value)<=MAX_TEXT and pattern.fullmatch(value) else None


def image_tag(value):
    return _text(value,TAG)


def _pid_list(value):
    if not isinstance(value,list) or len(value)>64:return []
    return sorted({p for p in value if isinstance(p,int) and not isinstance(p,bool) and 0<p<2**22})


def workload_key(runtime,container_id):
    """Stable identity of one workload instance (the same image in two containers differs)."""
    return f'{runtime}:{container_id}'


def normalize(report):
    """Return a normalised inventory for one host report.

    Malformed records are counted and skipped, never guessed. Workloads are keyed
    by runtime and container id; images by immutable digest with their observed
    tags as non-identifying labels. Duplicate container reports collapse, and
    reports beyond the bound set ``truncated`` instead of being silently dropped.
    """
    runtimes={};workloads={};images={};rejected=0;truncated=False;conflicts=set();tags_truncated=False;incomplete=[]
    raw_runtimes=report.get('runtimes') if isinstance(report,dict) else None
    if not isinstance(raw_runtimes,dict):raw_runtimes={}
    for name in RUNTIMES:
        item=raw_runtimes.get(name)
        if name in RUNTIMES and isinstance(item,dict):
            runtimes[name]='accessible' if item.get('accessible') is True else 'inaccessible'
            # Any incomplete marker, even a malformed one, means the listing may lack containers.
            if runtimes[name]=='accessible' and 'incomplete' in item:incomplete.append(name)
    # The collector's own truncation means containers were cut before this report.
    source_truncated=isinstance(report,dict) and report.get('truncated') is True
    containers=report.get('containers') if isinstance(report,dict) else None
    if not isinstance(containers,list):containers=[]
    if len(containers)>MAX_CONTAINERS:containers=containers[:MAX_CONTAINERS];truncated=True
    for item in containers:
        if not isinstance(item,dict):rejected+=1;continue
        runtime=item.get('runtime');cid=_text(item.get('id'),CONTAINER_ID);digest=_text(item.get('image_digest'),IMAGE_DIGEST)
        state=item.get('state');name=_text(item.get('name'),NAME)
        if runtime not in RUNTIMES or cid is None or digest is None or state not in STATES or name is None:rejected+=1;continue
        if runtimes.get(runtime)!='accessible':rejected+=1;continue
        tag=image_tag(item.get('image_tag'))
        key=workload_key(runtime,cid)
        value={'key':key,'runtime':runtime,'container_id':cid,'name':name,'state':state,'image_digest':digest,
               'image_tag':tag,'pids':_pid_list(item.get('pids')) if state=='running' else []}
        if key in conflicts:rejected+=1;continue
        if key in workloads:
            if workloads[key]==value:continue
            del workloads[key];conflicts.add(key);rejected+=2;continue
        workloads[key]=value
    # Build reverse links only after duplicate/conflict handling, so every image
    # reference resolves to exactly one retained workload observation.
    for key,item in workloads.items():
        digest=item['image_digest'];tag=item['image_tag']
        image=images.setdefault(digest,{'digest':digest,'tags':[],'workloads':[]})
        if tag and tag not in image['tags']:
            if len(image['tags'])<MAX_TAGS:image['tags'].append(tag)
            else:tags_truncated=True
        image['workloads'].append(key)
    for image in images.values():image['tags'].sort();image['workloads'].sort()
    gaps=list(GAPS)
    for name in RUNTIMES:
        if runtimes.get(name)=='inaccessible':gaps.append(f'{name} runtime was present but not accessible; its workloads are unknown.')
        elif name not in runtimes:gaps.append(f'{name} runtime did not report; its workloads are unknown.')
    if rejected:gaps.append(f'{rejected} malformed or unattributable container record(s) were skipped.')
    for name in incomplete:gaps.append(f'{name} runtime listing was incomplete; its workloads may be missing.')
    if truncated:gaps.append(f'More than {MAX_CONTAINERS} containers were reported; the inventory is incomplete.')
    if source_truncated:gaps.append(SOURCE_TRUNCATED_GAP)
    if tags_truncated:gaps.append(f'More than {MAX_TAGS} tags were reported for an image; tag coverage is incomplete.')
    return {'runtimes':runtimes,'workloads':sorted(workloads.values(),key=lambda w:w['key']),
            'images':sorted(images.values(),key=lambda i:i['digest']),'rejected':rejected,
            'truncated':truncated or tags_truncated or source_truncated,'workloads_truncated':truncated or source_truncated,
            'incomplete_runtimes':incomplete,'gaps':gaps}


def covered_runtimes(inventory):
    """Runtimes whose workload list in this inventory is complete.

    A runtime is covered only when it was accessible and not marked incomplete,
    and the report was neither truncated nor had skipped (malformed, unattributable
    or conflicting) container records. A skipped record cannot be attributed to a
    runtime safely, so it makes every runtime in that report uncovered. Accepts
    ``normalize()`` output (a runtime map) and stored evidence (runtime rows).
    """
    if not isinstance(inventory,dict):return set()
    # Tag overflow drops no workload; only a cut container list does. Older stored
    # evidence has no separate flag, so its combined ``truncated`` is used.
    cut=inventory.get('workloads_truncated',inventory.get('truncated'))
    if cut is not False or inventory.get('source_truncated',False) is not False or inventory.get('rejected')!=0:return set()
    raw=inventory.get('runtimes')
    if isinstance(raw,dict):
        incomplete=inventory.get('incomplete_runtimes')
        if not isinstance(incomplete,list):return set()
        return {name for name in RUNTIMES if raw.get(name)=='accessible' and name not in incomplete}
    if isinstance(raw,list):
        return {row['runtime'] for row in raw if isinstance(row,dict) and row.get('runtime') in RUNTIMES
                and row.get('status')=='accessible' and not row.get('incomplete')}
    return set()


def compare(previous,current):
    """Classify changes between two normalised inventories by workload identity.

    ``removed`` needs the runtime to be fully covered in the current report and
    ``added`` needs it fully covered in the previous one, so an unreadable,
    incomplete or truncated listing is reported in ``unknown_runtimes`` rather
    than as containers disappearing or appearing. ``replaced`` is a container
    whose name persists under a new id; ``retagged`` lists every newly observed
    digest for an image tag. It does not assert the current registry resolution
    of that movable label. Neither is conflated with an unchanged workload.
    """
    old={w['key']:w for w in previous['workloads']};new={w['key']:w for w in current['workloads']}
    before=covered_runtimes(previous);after=covered_runtimes(current)
    added=sorted(k for k in set(new)-set(old) if new[k]['runtime'] in before)
    removed=sorted(k for k in set(old)-set(new) if old[k]['runtime'] in after)
    by_name={}
    for k in removed:by_name.setdefault((old[k]['runtime'],old[k]['name']),[]).append(k)
    replacements={}
    for k in added:replacements.setdefault((new[k]['runtime'],new[k]['name']),[]).append(k)
    replaced=sorted((values[0],replacements[name][0]) for name,values in by_name.items()
        if len(values)==1 and len(replacements.get(name,[]))==1)
    changed=sorted(k for k in set(old)&set(new) if (old[k]['state'],old[k]['image_digest'])!=(new[k]['state'],new[k]['image_digest']))
    tags={}
    for image in previous['images']:
        for tag in image['tags']:tags.setdefault(tag,set()).add(image['digest'])
    moved={}
    for image in current['images']:
        for tag in image['tags']:
            if tag in tags and image['digest'] not in tags[tag]:moved.setdefault(tag,set()).add(image['digest'])
    return {'added':added,'removed':removed,'replaced':[list(p) for p in replaced],'changed':changed,
            'retagged':{tag:sorted(digests) for tag,digests in sorted(moved.items())},
            'unknown_runtimes':[name for name in RUNTIMES if name not in before&after]}
