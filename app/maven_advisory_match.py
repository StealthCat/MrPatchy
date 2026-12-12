"""Maven advisory-matching contract for JAR dependencies (issue #2580, part of #336).

Pure matching of Maven components against a bounded list of OSV-format
advisories for the ``Maven`` ecosystem. Nothing here fetches feeds, opens
archives, reads files, runs Java or Maven or installs anything.

Components are read by field, in the shape produced by the JAR inventory
contract (#2553): ``key``, ``root``, ``scope``, ``workload``, ``archive``,
``group_id``, ``artifact_id`` and ``version``. Every component is a Maven
coordinate embedded in an archive, including each coordinate of a shaded
archive, so every one is matched.

Versions are ordered by a deliberately conservative subset of Maven's
``ComparableVersion``. Forms whose ordering needs nested list items or has
changed between Maven releases get no key, so they are never compared.

Every (component, advisory) pair whose ``groupId:artifactId`` matches yields
exactly one status: ``affected``, ``not_affected`` or ``unknown``. A version
without a key, an unparseable range event or an unsupported range type is
``unknown``; it is never reported as ``not_affected``. A component with no
matching advisory gets no result: absence of a result is not proof of safety.
"""
import re

ECOSYSTEM='Maven'
# OSV Maven advisories use ECOSYSTEM ranges ordered by Maven's own version
# rules. SEMVER and GIT ranges do not describe Maven ordering and are unknown.
RANGE_TYPES=('ECOSYSTEM',)
MAX_ADVISORIES=4096
MAX_AFFECTED=64
MAX_RANGES=16
MAX_EVENTS=64
MAX_VERSIONS=1024
MAX_ALIASES=16
MAX_VERSION=128
MAX_PART=256
ADVISORY_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
GROUP_ID=re.compile(r'^[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*$')
ARTIFACT_ID=re.compile(r'^[A-Za-z0-9_-][A-Za-z0-9_.-]*$')
EVENT_TYPES=('introduced','fixed','last_affected')
GAPS=[
    'Only the supplied Maven advisories are considered; a component without a result is not proven safe.',
    'Matching uses coordinates embedded in pom.properties, not verified class contents, and covers only the Maven ecosystem.',
]
# Supported forms: a dot-separated numeric release, then optionally either one
# qualifier attached by "-" or directly, with an optional number attached
# directly or by "-", or one trailing ".Final", ".GA" or ".RELEASE".
_VERSION=re.compile(
    r'^(?P<core>[0-9]+(?:\.[0-9]+)*)'
    r'(?:(?P<sep>-?)(?P<qual>[A-Za-z]+)(?:(?P<nsep>-?)(?P<num>[0-9]+))?'
    r'|\.(?P<rel>[A-Za-z]+))?$')
# Maven's well-known qualifier order. The release ("") rank is shared by
# "ga", "final" and "release"; any other qualifier sorts after "sp".
_QUALIFIERS={'alpha':0,'beta':1,'milestone':2,'rc':3,'cr':3,'snapshot':4,
             '':5,'ga':5,'final':5,'release':5,'sp':6}
_UNKNOWN_RANK=7
# Single-letter aliases apply only when a number follows directly ("a1").
_ALIASES={'a':'alpha','b':'beta','m':'milestone'}
_RELEASE=5
_RANK={'affected':2,'unknown':1,'not_affected':0}


def package_name(group,artifact):
    """Return the OSV Maven package name ``groupId:artifactId`` or None."""
    if not isinstance(group,str) or not isinstance(artifact,str):return None
    if len(group)>MAX_PART or len(artifact)>MAX_PART:return None
    if not GROUP_ID.fullmatch(group) or not ARTIFACT_ID.fullmatch(artifact):return None
    return f'{group}:{artifact}'


def valid_name(name):
    """Return ``name`` when it is a well-formed ``groupId:artifactId``, else None."""
    if not isinstance(name,str) or name.count(':')!=1:return None
    group,artifact=name.split(':')
    return package_name(group,artifact)


def version_key(text):
    """Return a sortable Maven version key for ``text``, or None.

    The numeric release compares part by part with trailing zeros ignored, so
    ``1``, ``1.0`` and ``1.0.0`` are equal. A qualifier sorts by Maven's
    well-known order (alpha, beta, milestone, rc/cr, snapshot, release, sp),
    then any other qualifier in lower-case lexical order, then by its number,
    where a missing number equals zero. Equal keys mean equal precedence.
    Versions outside the supported subset return None.
    """
    if not isinstance(text,str) or not text or len(text)>MAX_VERSION:return None
    m=_VERSION.fullmatch(text)
    if m is None:return None
    core=[int(p) for p in m.group('core').split('.')]
    while core and core[-1]==0:core.pop()
    rel=m.group('rel')
    if rel is not None:
        # Only a release-equivalent word may follow a dot: Maven releases
        # disagree on how other dot-attached qualifiers order.
        if rel.lower() not in ('final','ga','release'):return None
        return (tuple(core),(_RELEASE,'',0))
    qual=m.group('qual')
    if qual is None:return (tuple(core),(_RELEASE,'',0))
    qual=qual.lower();num=m.group('num')
    if qual in _ALIASES:
        if num is None or m.group('nsep'):return None
        qual=_ALIASES[qual]
    rank=_QUALIFIERS.get(qual,_UNKNOWN_RANK)
    # Maven drops a release-equivalent word and keeps its number as a nested
    # list item ("1.0-ga1"), which this key cannot represent.
    if rank==_RELEASE and num is not None:return None
    name=qual if rank==_UNKNOWN_RANK else ''
    return (tuple(core),(rank,name,int(num) if num is not None else 0))


def compare(left,right):
    """Compare two version keys: -1, 0 or 1.

    Trailing zero release parts are already removed, so plain tuple order
    equals zero-padded part-by-part order.
    """
    return (left>right)-(left<right)


def _event(event):
    """Return (type, version text) for one OSV event or None when malformed."""
    if not isinstance(event,dict) or len(event)!=1:return None
    (kind,value),=event.items()
    if kind not in EVENT_TYPES and kind!='limit':return None
    if not isinstance(value,str) or not value or len(value)>MAX_VERSION:return None
    return kind,value


def _range_status(installed,rng):
    """Evaluate one OSV range: True (affected), False (not affected) or a reason string (unknown)."""
    if not isinstance(rng,dict):return 'a range is malformed'
    if rng.get('type') not in RANGE_TYPES:return f"range type {str(rng.get('type'))[:32]!r} is not supported for Maven"
    events=rng.get('events')
    if not isinstance(events,list) or not events:return 'a range has no events'
    if len(events)>MAX_EVENTS:return f'a range lists more than {MAX_EVENTS} events'
    parsed=[]
    for raw in events:
        event=_event(raw)
        if event is None:return 'a range event is malformed'
        kind,value=event
        if kind=='limit':return 'range limit events are not supported for Maven'
        if kind=='introduced' and value=='0':key=None
        else:
            key=version_key(value)
            if key is None:return f'range {kind} version {value!r} is outside the supported Maven version forms'
        parsed.append((kind,key))
    if not any(kind=='introduced' for kind,_ in parsed):return 'a range has no introduced event'
    # OSV evaluation: walk events in version order ("0" first); at equal versions
    # introduced is applied before last_affected and fixed.
    order={'introduced':0,'last_affected':1,'fixed':2}
    parsed.sort(key=lambda e:((0,) if e[1] is None else (1,e[1]),order[e[0]]))
    affected=False
    for kind,key in parsed:
        if kind=='introduced' and (key is None or compare(installed,key)>=0):affected=True
        elif kind=='fixed' and compare(installed,key)>=0:affected=False
        elif kind=='last_affected' and compare(installed,key)>0:affected=False
    return affected


def _affected_status(version,installed,entry):
    """Status of one installed version against one OSV ``affected`` entry: (status, reason)."""
    reasons=[]
    versions=entry['versions']
    if versions:
        if version in versions:return 'affected',f'version {version} is listed as affected'
        if installed is not None:
            for listed in versions:
                key=version_key(listed)
                if key is not None and compare(key,installed)==0:return 'affected',f'version {listed} is listed as affected'
    if installed is None:
        reasons.append(f'installed version {version!r} is outside the supported Maven version forms and cannot be compared')
    else:
        for rng in entry['ranges']:
            status=_range_status(installed,rng)
            if status is True:return 'affected',f'version {version} is inside an affected range'
            if status is not False:reasons.append(status)
    if reasons:return 'unknown','; '.join(dict.fromkeys(reasons))
    return 'not_affected',f'version {version} is outside every listed range and version'


def _advisory(item):
    """Return a normalised advisory (only its Maven entries) or None when malformed."""
    if not isinstance(item,dict):return None
    adv_id=item.get('id')
    if not isinstance(adv_id,str) or not ADVISORY_ID.fullmatch(adv_id):return None
    aliases=item.get('aliases',[])
    if not isinstance(aliases,list) or len(aliases)>MAX_ALIASES:return None
    if any(not isinstance(a,str) or not ADVISORY_ID.fullmatch(a) for a in aliases):return None
    withdrawn=item.get('withdrawn')
    if withdrawn is not None and not isinstance(withdrawn,str):return None
    affected=item.get('affected')
    if not isinstance(affected,list) or not affected or len(affected)>MAX_AFFECTED:return None
    entries=[]
    for entry in affected:
        if not isinstance(entry,dict) or not isinstance(entry.get('package'),dict):return None
        pkg=entry['package']
        if pkg.get('ecosystem')!=ECOSYSTEM:continue
        name=valid_name(pkg.get('name'))
        ranges=entry.get('ranges',[]);versions=entry.get('versions',[])
        if name is None or not isinstance(ranges,list) or not isinstance(versions,list):return None
        if len(ranges)>MAX_RANGES or len(versions)>MAX_VERSIONS:return None
        if any(not isinstance(v,str) or not v or len(v)>MAX_VERSION for v in versions):return None
        if not ranges and not versions:return None
        entries.append({'name':name,'ranges':ranges,'versions':versions})
    return {'id':adv_id,'aliases':sorted(set(aliases)),'withdrawn':withdrawn is not None,'entries':entries}


def match(inventory,advisories):
    """Match a JAR (Maven) inventory against OSV-format Maven advisories.

    Malformed advisories are counted and skipped. Two different advisories
    with one id are a conflict and both are skipped; identical repeats
    collapse. Withdrawn advisories and advisories without a Maven entry are
    counted but never matched. Components without valid coordinates are
    counted. Coverage gaps from the inventory carry over.
    """
    if not isinstance(inventory,dict):inventory={}
    raw_components=inventory.get('components',[])
    components=[c for c in raw_components if isinstance(c,dict)] if isinstance(raw_components,list) else []
    raw=advisories if isinstance(advisories,list) else []
    truncated=len(raw)>MAX_ADVISORIES
    raw=raw[:MAX_ADVISORIES]
    accepted={};conflicts=set();rejected=0;withdrawn=0;other_ecosystem=0
    for item in raw:
        adv=_advisory(item)
        if adv is None:rejected+=1;continue
        if adv['id'] in conflicts:rejected+=1;continue
        if adv['id'] in accepted:
            if accepted[adv['id']]==adv:continue
            del accepted[adv['id']];conflicts.add(adv['id']);rejected+=2;continue
        accepted[adv['id']]=adv
    by_name={}
    for adv in accepted.values():
        if adv['withdrawn']:withdrawn+=1;continue
        if not adv['entries']:other_ecosystem+=1;continue
        for entry in adv['entries']:by_name.setdefault(entry['name'],[]).append((adv,entry))
    results=[];invalid=0
    for comp in sorted(components,key=lambda c:str(c.get('key',''))):
        name=package_name(comp.get('group_id'),comp.get('artifact_id'));version=comp.get('version')
        if name is None or not isinstance(version,str) or not version or len(version)>MAX_VERSION:invalid+=1;continue
        installed=version_key(version)
        grouped={}
        for adv,entry in by_name.get(name,[]):
            status,reason=_affected_status(version,installed,entry)
            prior=grouped.get(adv['id'])
            # Several Maven entries for one advisory: any affected wins, then unknown.
            if prior is None or _RANK[status]>_RANK[prior[0]]:grouped[adv['id']]=(status,reason,adv)
        for adv_id in sorted(grouped):
            status,reason,adv=grouped[adv_id]
            results.append({'component':comp.get('key'),'archive':comp.get('archive'),'root':comp.get('root'),
                            'scope':comp.get('scope'),'workload':comp.get('workload'),'name':name,'version':version,
                            'advisory':adv_id,'aliases':adv['aliases'],'status':status,'reason':reason})
    counts={s:sum(1 for r in results if r['status']==s) for s in ('affected','not_affected','unknown')}
    gaps=list(GAPS)
    if truncated:gaps.append(f'More than {MAX_ADVISORIES} advisories were supplied; matching is incomplete.')
    if rejected:gaps.append(f'{rejected} malformed or conflicting advisory record(s) were skipped.')
    if conflicts:gaps.append(f'{len(conflicts)} advisory id(s) had conflicting content and were not matched.')
    if invalid:gaps.append(f'{invalid} component(s) had no valid Maven coordinates or version and were not matched.')
    if counts['unknown']:gaps.append(f"{counts['unknown']} component/advisory pair(s) could not be decided and are unknown, not unaffected.")
    inventory_gaps=inventory.get('gaps',[])
    if isinstance(inventory_gaps,list):gaps.extend(g for g in inventory_gaps if isinstance(g,str) and g not in gaps)
    return {'ecosystem':ECOSYSTEM,'advisories':len(accepted),'withdrawn':withdrawn,'other_ecosystem':other_ecosystem,
            'rejected':rejected,'conflicts':sorted(conflicts),'truncated':truncated,
            'invalid_components':invalid,'results':results,'counts':counts,'gaps':gaps}
