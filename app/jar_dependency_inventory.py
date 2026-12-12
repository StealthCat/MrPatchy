"""JAR (Maven) application-dependency inventory contract (issue #2553, part of #336).

Pure, read-only normalisation of a bounded collector report listing Java
archives (``.jar``/``.war``/``.ear``) per scan root and the Maven coordinates
each archive embeds in ``META-INF/maven/<groupId>/<artifactId>/pom.properties``.
Nothing here opens an archive, reads files, runs Java or Maven, resolves
dependencies or installs anything: it only validates what a collector already
produced and attributes each archive to exactly one scan root.

Coordinates come only from embedded ``pom.properties``. File names, manifest
``Implementation-*`` fields and hashes are never turned into coordinates: an
archive without ``pom.properties`` stays ``unidentified``. An archive that
embeds several ``pom.properties`` (a shaded or "fat" jar) is ``shaded``; each
embedded coordinate is its own component and none becomes the archive's own
identity. Nested archives such as Spring Boot ``BOOT-INF/lib/*.jar`` are
addressed as ``outer.jar!/BOOT-INF/lib/inner.jar`` and are distinct archives.

Application dependencies are a separate inventory from OS packages and
container images. Every component carries ``ecosystem: maven`` plus its root
and archive, so the same coordinates in two archives, roots or containers stay
distinct components.
"""
import re
from urllib.parse import quote

from app.workload_inventory import CONTAINER_ID, RUNTIMES, workload_key

ECOSYSTEM='maven'
SCOPES=('host','workload')
EXTENSIONS=('.jar','.war','.ear')
MAX_ROOTS=64
MAX_ARCHIVES=4096
MAX_POMS=512
MAX_NESTING=2
MAX_TEXT=256
MAX_PATH=1024
ROOT_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
# Path segments are deliberately narrow: no spaces, control characters or '!'.
PATH_SEGMENT=re.compile(r'^[A-Za-z0-9_.+@=,~-]+$')
GROUP_ID=re.compile(r'^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$')
ARTIFACT_ID=re.compile(r'^[A-Za-z0-9_-][A-Za-z0-9_.-]*$')
# A bounded version string. It is validated, never parsed or guessed; an
# unresolved property such as ${project.version} is malformed.
VERSION=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$')
SHA256=re.compile(r'^[0-9a-f]{64}$')
GAPS=[
    'JAR dependencies are a separate inventory from OS packages, container images and other language ecosystems; none is implied by another.',
    'Only reported scan roots are covered; archives outside them, exploded class directories and runtime class loading are unknown.',
    'Coordinates come only from embedded pom.properties; archives without them are unidentified, and file names or hashes are never used to guess coordinates.',
    'Versions are reported metadata, not verified class contents; no advisory matching is performed by this inventory.',
]


def _segments(value):
    parts=value.split('/')
    if any(p in ('','.','..') or not PATH_SEGMENT.fullmatch(p) for p in parts):return None
    return parts


def _root_path(value):
    if not isinstance(value,str) or not value.startswith('/') or len(value)>MAX_PATH:return None
    return value if _segments(value[1:]) else None


def archive_path(value,root):
    """Validated archive address under ``root``, or None.

    The outer archive is an absolute path inside ``root``; each nested level
    is a relative entry inside its parent joined with ``!/``. Every level must
    end in a Java archive extension.
    """
    if not isinstance(value,str) or len(value)>MAX_PATH or not value.startswith(root+'/'):return None
    levels=value.split('!/')
    if len(levels)>MAX_NESTING+1:return None
    for index,level in enumerate(levels):
        if index==0:level=level[1:]
        if not level.lower().endswith(EXTENSIONS) or _segments(level) is None:return None
    return value


def _root(item):
    """Return (key, normalised root) or None for a malformed record."""
    if not isinstance(item,dict):return None
    root_id=item.get('id');scope=item.get('scope');path=_root_path(item.get('path'))
    if not isinstance(root_id,str) or not ROOT_ID.fullmatch(root_id) or scope not in SCOPES or path is None:return None
    if not isinstance(item.get('accessible'),bool):return None
    owner=None
    if scope=='workload':
        runtime=item.get('runtime');cid=item.get('container_id')
        if not isinstance(runtime,str) or runtime not in RUNTIMES:return None
        if not isinstance(cid,str) or not CONTAINER_ID.fullmatch(cid):return None
        owner=workload_key(runtime,cid)
    elif 'runtime' in item or 'container_id' in item:
        return None
    key=f'workload:{owner}:{root_id}' if owner else f'host:{root_id}'
    return key,{'key':key,'scope':scope,'workload':owner,'path':path,
                'status':'accessible' if item['accessible'] else 'inaccessible','truncated':False,'rejected':0}


def _coordinates(pom):
    if not isinstance(pom,dict):return None
    group=pom.get('group_id');artifact=pom.get('artifact_id');version=pom.get('version')
    for value,pattern in ((group,GROUP_ID),(artifact,ARTIFACT_ID),(version,VERSION)):
        if not isinstance(value,str) or len(value)>MAX_TEXT or not pattern.fullmatch(value):return None
    return group,artifact,version


def purl(group,artifact,version):
    """Package URL for Maven coordinates, percent-encoding each part."""
    return f"pkg:maven/{quote(group,safe='')}/{quote(artifact,safe='')}@{quote(version,safe='')}"


def component_key(archive,group,artifact):
    """Stable identity of one ``groupId:artifactId`` in one archive."""
    return f'{archive}|{group}:{artifact}'


def _archive(root,item):
    """Return (archive, components, conflicts, rejected, truncated) or None."""
    if not isinstance(item,dict):return None
    path=archive_path(item.get('path'),root['path'])
    readable=item.get('readable');digest=item.get('sha256',None)
    if path is None or not isinstance(readable,bool):return None
    if digest is not None and (not isinstance(digest,str) or not SHA256.fullmatch(digest)):return None
    akey=f"{root['key']}|{path}"
    archive={'key':akey,'root':root['key'],'path':path,'nested':'!/' in path,'sha256':digest,
             'status':'unreadable','components':0,'truncated':False,'rejected':0}
    if not readable:return archive,{},set(),0,False
    poms=item.get('poms')
    if not isinstance(poms,list):return archive,{},set(),0,False
    truncated=False
    if len(poms)>MAX_POMS:poms=poms[:MAX_POMS];truncated=archive['truncated']=True
    components={};conflicts=set();rejected=0
    for pom in poms:
        coords=_coordinates(pom)
        if coords is None:rejected+=1;continue
        group,artifact,version=coords
        ckey=component_key(akey,group,artifact)
        if ckey in conflicts:rejected+=1;continue
        if ckey in components:
            if components[ckey]['version']==version:continue
            del components[ckey];conflicts.add(ckey);rejected+=2;continue
        components[ckey]={'key':ckey,'ecosystem':ECOSYSTEM,'root':root['key'],'scope':root['scope'],
                          'workload':root['workload'],'archive':akey,'archive_path':path,
                          'group_id':group,'artifact_id':artifact,'version':version,
                          'purl':purl(group,artifact,version)}
    archive['components']=len(components);archive['rejected']=rejected
    archive['status']='unidentified' if not components and not conflicts else 'shaded' if len(components)+len(conflicts)>1 else 'identified'
    return archive,components,conflicts,rejected,truncated


def normalize(report):
    """Return a normalised JAR dependency inventory for one host report.

    Malformed records are counted and skipped, never guessed. A scan root or
    archive reported twice cannot be attributed safely, so every copy is
    rejected with its components. Each skipped archive record (malformed,
    out-of-root or duplicate) is also counted on its root's ``rejected`` field.
    Two versions of one ``groupId:artifactId`` in one archive are a conflict
    and both are rejected. Reports beyond the bounds set ``truncated``. An
    inaccessible root or unreadable archive never yields components, even if
    it lists some.
    """
    roots={};archives={};components={};conflicts=set()
    rejected_roots=0;rejected_archives=0;rejected=0;truncated=False;roots_truncated=False
    collected_at=report.get('collected_at') if isinstance(report,dict) else None
    if isinstance(collected_at,bool) or not isinstance(collected_at,int) or not 0<collected_at<2**40:collected_at=None
    raw=report.get('roots') if isinstance(report,dict) else None
    if not isinstance(raw,list):raw=[]
    if len(raw)>MAX_ROOTS:raw=raw[:MAX_ROOTS];truncated=roots_truncated=True
    duplicate_roots=set()

    def drop(prefix):
        for table in (archives,components):
            for key in [k for k in table if k.startswith(prefix)]:del table[key]
        conflicts.difference_update({k for k in conflicts if k.startswith(prefix)})

    for item in raw:
        parsed=_root(item)
        if parsed is None:rejected_roots+=1;continue
        key,root=parsed
        if key in duplicate_roots:rejected_roots+=1;continue
        if key in roots:
            del roots[key];duplicate_roots.add(key);rejected_roots+=2;drop(key+'|');continue
        roots[key]=root
        if root['status']!='accessible':continue
        listed=item.get('archives')
        if not isinstance(listed,list):root['status']='unreadable';continue
        if len(listed)>MAX_ARCHIVES:listed=listed[:MAX_ARCHIVES];truncated=root['truncated']=True
        duplicate_archives=set()
        for entry in listed:
            parsed_archive=_archive(root,entry)
            if parsed_archive is None:rejected_archives+=1;root['rejected']+=1;continue
            archive,found,clashes,bad,cut=parsed_archive
            akey=archive['key']
            if akey in duplicate_archives:rejected_archives+=1;root['rejected']+=1;continue
            if akey in archives:
                del archives[akey];duplicate_archives.add(akey);rejected_archives+=2;root['rejected']+=2;drop(akey+'|');continue
            archives[akey]=archive;components.update(found);conflicts|=clashes;rejected+=bad
            if cut:truncated=True
    for root in roots.values():
        root['archives']=sum(1 for a in archives.values() if a['root']==root['key'])
        root['components']=sum(1 for c in components.values() if c['root']==root['key'])
    gaps=list(GAPS)
    if collected_at is None:gaps.append('Collection time is unknown; this inventory cannot be ordered against other reports.')
    if not roots:gaps.append('No JAR scan root was reported; JAR dependencies are unknown, not absent.')
    for root in sorted(roots.values(),key=lambda r:r['key']):
        if root['status']=='inaccessible':gaps.append(f"{root['path']} ({root['key']}) was not accessible; its archives are unknown.")
        elif root['status']=='unreadable':gaps.append(f"{root['path']} ({root['key']}) returned no readable archive list; its archives are unknown.")
        elif root['truncated']:gaps.append(f"{root['path']} ({root['key']}) listed more than {MAX_ARCHIVES} archives; it is incomplete.")
        if root['rejected']:gaps.append(f"{root['path']} ({root['key']}) skipped {root['rejected']} malformed, out-of-root or duplicate archive record(s); it is incomplete.")
    by_status=lambda status:sum(1 for a in archives.values() if a['status']==status)
    if by_status('unreadable'):gaps.append(f"{by_status('unreadable')} archive(s) could not be read; their dependencies are unknown.")
    if by_status('unidentified'):gaps.append(f"{by_status('unidentified')} archive(s) embed no pom.properties; their coordinates are unknown.")
    cut=sum(1 for a in archives.values() if a['truncated'])
    if cut:gaps.append(f'{cut} archive(s) embedded more than {MAX_POMS} pom.properties entries; they are incomplete.')
    if rejected_roots:gaps.append(f'{rejected_roots} malformed, unattributable or duplicate scan root record(s) were skipped.')
    if rejected_archives:gaps.append(f'{rejected_archives} malformed, out-of-root or duplicate archive record(s) were skipped.')
    if rejected:gaps.append(f'{rejected} malformed or conflicting pom.properties record(s) were skipped.')
    if conflicts:gaps.append(f'{len(conflicts)} groupId:artifactId pair(s) had conflicting versions in one archive and are not listed.')
    if roots_truncated:gaps.append(f'More than {MAX_ROOTS} scan roots were reported; the inventory is incomplete.')
    return {'ecosystem':ECOSYSTEM,'collected_at':collected_at,
            'roots':sorted(roots.values(),key=lambda r:r['key']),
            'archives':sorted(archives.values(),key=lambda a:a['key']),
            'components':sorted(components.values(),key=lambda c:c['key']),
            'conflicts':sorted(conflicts),'rejected':rejected_roots+rejected_archives+rejected,
            'truncated':truncated,'gaps':gaps}


def compare(previous,current):
    """Classify changes between two normalised inventories by component key.

    Only roots fully readable in both reports are compared; others are
    ``unknown_roots``. A root with any skipped (malformed, out-of-root or
    duplicate) archive record is not fully readable: the skipped archive may
    still hold its packages, and a skipped record has no trustworthy path to
    attribute, so the whole root is unknown rather than its packages being
    reported as removed or added (#2666). Inside them, an archive that is unreadable or truncated
    in either report is ``unknown_archives`` rather than every component in it
    being reported as added or removed. So is an archive with any skipped
    (malformed or conflicting) pom.properties record: the skipped component
    may still be embedded, so it is unknown, not removed or added (#2659).
    """
    def readable_roots(inv):return {r['key'] for r in inv['roots'] if r['status']=='accessible' and not r['truncated'] and not r.get('rejected')}
    roots=readable_roots(previous)&readable_roots(current)
    def archive_state(inv):return {a['key']:a for a in inv['archives'] if a['root'] in roots}
    old_archives=archive_state(previous);new_archives=archive_state(current)
    unknown_archives={k for k,a in {**old_archives,**new_archives}.items()
                      if any(x.get(k) is not None and (x[k]['status']=='unreadable' or x[k]['truncated'] or x[k].get('rejected'))
                             for x in (old_archives,new_archives))}
    def comparable(inv):return {c['key']:c for c in inv['components'] if c['root'] in roots and c['archive'] not in unknown_archives}
    old=comparable(previous);new=comparable(current)
    unknown=sorted(({r['key'] for r in previous['roots']}|{r['key'] for r in current['roots']})-roots)
    return {'added':sorted(set(new)-set(old)),'removed':sorted(set(old)-set(new)),
            'changed':sorted(k for k in set(old)&set(new) if old[k]['version']!=new[k]['version']),
            'unknown_roots':unknown,'unknown_archives':sorted(unknown_archives)}
