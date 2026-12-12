"""npm advisory-matching contract for npm dependencies (issue #2576, part of #336).

Pure matching of npm components against a bounded list of OSV-format
advisories for the ``npm`` ecosystem. Nothing here fetches feeds, reads files,
executes npm or installs anything.

Components are read by field, in the shape produced by the npm inventory
contract (#2547): ``key``, ``project``, ``workload``, ``kind``, ``name`` and
``version``. Only installed ``package`` components are matched; links and
workspaces are local code, so they are counted and never reported safe.

Every (component, advisory) pair whose package names match yields exactly one
status: ``affected``, ``not_affected`` or ``unknown``. A version that is not
strict SemVer 2.0.0, an unparseable range event or an unsupported range type
is ``unknown``; it is never reported as ``not_affected``. A component with no
matching advisory gets no result: absence of a result is not proof of safety.
"""
import re

ECOSYSTEM='npm'
# OSV npm advisories use SEMVER ranges; an ECOSYSTEM range for npm uses the
# same SemVer ordering, so both are evaluated. GIT ranges are unknown.
RANGE_TYPES=('SEMVER','ECOSYSTEM')
MAX_ADVISORIES=4096
MAX_AFFECTED=64
MAX_RANGES=16
MAX_EVENTS=64
MAX_VERSIONS=1024
MAX_ALIASES=16
MAX_VERSION=128
MAX_NAME=214
ADVISORY_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
# npm package names: optional @scope/, then URL-safe characters. Legacy
# uppercase names are still installable, so names are compared exactly.
NAME=re.compile(r'^(?:@[A-Za-z0-9~][A-Za-z0-9._~-]*/)?[A-Za-z0-9~][A-Za-z0-9._~-]*$')
EVENT_TYPES=('introduced','fixed','last_affected')
GAPS=[
    'Only the supplied npm advisories are considered; a component without a result is not proven safe.',
    'Matching uses reported lockfile versions, not verified package contents, and covers only the npm ecosystem.',
]
# Strict SemVer 2.0.0 (https://semver.org), no leading "v" and no leading zeros.
_SEMVER=re.compile(
    r'^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
    r'(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?'
    r'(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$')
_RANK={'affected':2,'unknown':1,'not_affected':0}


def valid_name(name):
    """Return ``name`` when it is a well-formed npm package name, else None."""
    if not isinstance(name,str) or not name or len(name)>MAX_NAME:return None
    return name if NAME.fullmatch(name) else None


def version_key(text):
    """Return a sortable SemVer 2.0.0 precedence key for ``text``, or None.

    Major, minor and patch compare numerically; a pre-release sorts below its
    release; pre-release identifiers compare numerically when all digits and
    in ASCII order otherwise, numeric below alphanumeric, and a longer list
    above its prefix. Build metadata is ignored, so equal keys mean equal
    precedence.
    """
    if not isinstance(text,str) or len(text)>MAX_VERSION:return None
    m=_SEMVER.fullmatch(text)
    if m is None:return None
    core=(int(m.group(1)),int(m.group(2)),int(m.group(3)))
    if m.group(4) is None:return (core,(1,))
    pre=tuple((0,int(p),'') if p.isdigit() else (1,0,p) for p in m.group(4).split('.'))
    return (core,(0,pre))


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
    if rng.get('type') not in RANGE_TYPES:return f"range type {str(rng.get('type'))[:32]!r} is not supported for npm"
    events=rng.get('events')
    if not isinstance(events,list) or not events:return 'a range has no events'
    if len(events)>MAX_EVENTS:return f'a range lists more than {MAX_EVENTS} events'
    parsed=[]
    for raw in events:
        event=_event(raw)
        if event is None:return 'a range event is malformed'
        kind,value=event
        if kind=='limit':return 'range limit events are not supported for npm'
        if kind=='introduced' and value=='0':key=None
        else:
            key=version_key(value)
            if key is None:return f'range {kind} version {value!r} is not SemVer'
        parsed.append((kind,key))
    if not any(kind=='introduced' for kind,_ in parsed):return 'a range has no introduced event'
    # OSV evaluation: walk events in version order ("0" first); at equal versions
    # introduced is applied before last_affected and fixed.
    order={'introduced':0,'last_affected':1,'fixed':2}
    parsed.sort(key=lambda e:((0,) if e[1] is None else (1,e[1]),order[e[0]]))
    affected=False
    for kind,key in parsed:
        if kind=='introduced' and (key is None or installed>=key):affected=True
        elif kind=='fixed' and installed>=key:affected=False
        elif kind=='last_affected' and installed>key:affected=False
    return affected


def _affected_status(version,installed,entry):
    """Status of one installed version against one OSV ``affected`` entry: (status, reason)."""
    reasons=[]
    versions=entry['versions']
    if versions:
        if version in versions:return 'affected',f'version {version} is listed as affected'
        if installed is not None:
            for listed in versions:
                if version_key(listed)==installed:return 'affected',f'version {listed} is listed as affected'
    if installed is None:
        reasons.append(f'installed version {version!r} is not SemVer and cannot be compared')
    else:
        for rng in entry['ranges']:
            status=_range_status(installed,rng)
            if status is True:return 'affected',f'version {version} is inside an affected range'
            if status is not False:reasons.append(status)
    if reasons:return 'unknown','; '.join(dict.fromkeys(reasons))
    return 'not_affected',f'version {version} is outside every listed range and version'


def _advisory(item):
    """Return a normalised advisory (only its npm entries) or None when malformed."""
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
    """Match an npm inventory against OSV-format npm advisories.

    Malformed advisories are counted and skipped. Two different advisories
    with one id are a conflict and both are skipped; identical repeats
    collapse. Withdrawn advisories and advisories without an npm entry are
    counted but never matched. Links and workspaces are counted as not
    matched. Coverage gaps from the inventory carry over.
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
    results=[];local=0;invalid=0
    for comp in sorted(components,key=lambda c:str(c.get('key',''))):
        if comp.get('kind','package')!='package':local+=1;continue
        name=valid_name(comp.get('name'));version=comp.get('version')
        if name is None or not isinstance(version,str) or not version or len(version)>MAX_VERSION:invalid+=1;continue
        installed=version_key(version)
        grouped={}
        for adv,entry in by_name.get(name,[]):
            status,reason=_affected_status(version,installed,entry)
            prior=grouped.get(adv['id'])
            # Several npm entries for one advisory: any affected wins, then unknown.
            if prior is None or _RANK[status]>_RANK[prior[0]]:grouped[adv['id']]=(status,reason,adv)
        for adv_id in sorted(grouped):
            status,reason,adv=grouped[adv_id]
            results.append({'component':comp.get('key'),'project':comp.get('project'),
                            'workload':comp.get('workload'),'name':name,'version':version,
                            'advisory':adv_id,'aliases':adv['aliases'],'status':status,'reason':reason})
    counts={s:sum(1 for r in results if r['status']==s) for s in ('affected','not_affected','unknown')}
    gaps=list(GAPS)
    if truncated:gaps.append(f'More than {MAX_ADVISORIES} advisories were supplied; matching is incomplete.')
    if rejected:gaps.append(f'{rejected} malformed or conflicting advisory record(s) were skipped.')
    if conflicts:gaps.append(f'{len(conflicts)} advisory id(s) had conflicting content and were not matched.')
    if local:gaps.append(f'{local} linked or workspace component(s) are local code and were not matched against registry advisories.')
    if invalid:gaps.append(f'{invalid} component(s) had no valid npm name or version and were not matched.')
    if counts['unknown']:gaps.append(f"{counts['unknown']} component/advisory pair(s) could not be decided and are unknown, not unaffected.")
    inventory_gaps=inventory.get('gaps',[])
    if isinstance(inventory_gaps,list):gaps.extend(g for g in inventory_gaps if isinstance(g,str) and g not in gaps)
    return {'ecosystem':ECOSYSTEM,'advisories':len(accepted),'withdrawn':withdrawn,'other_ecosystem':other_ecosystem,
            'rejected':rejected,'conflicts':sorted(conflicts),'truncated':truncated,'unmatched_local':local,
            'invalid_components':invalid,'results':results,'counts':counts,'gaps':gaps}
