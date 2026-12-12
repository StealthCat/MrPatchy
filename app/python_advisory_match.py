"""PyPI advisory-matching contract for Python dependencies (issue #2557, part of #336).

Pure matching of already-normalised Python components (the output of
``app.python_dependency_inventory.normalize``) against a bounded list of
OSV-format advisories for the ``PyPI`` ecosystem. Nothing here fetches feeds,
reads files, executes Python or installs anything.

Every (component, advisory) pair whose package names match yields exactly one
status: ``affected``, ``not_affected`` or ``unknown``. A version that is not
valid PEP 440, an unparseable range event or an unsupported range type is
``unknown``; it is never reported as ``not_affected``. A component with no
matching advisory gets no result: absence of a result is not proof of safety.

Distribution package managers (Debian/Ubuntu, RPM families) backport security
fixes without changing the upstream version recorded in the Python metadata,
so a distribution-managed component is never decided from PyPI ranges. Such a
component (installer ``debian`` or ``rpm``, or no installer marker in a site
directory only the distribution package manager writes) is ``vendor_managed``
and must be judged by the OS package advisory result instead (issue #2605).
"""
import re

from app.python_dependency_inventory import normalize_name

ECOSYSTEM='PyPI'
MAX_ADVISORIES=4096
MAX_AFFECTED=64
MAX_RANGES=16
MAX_EVENTS=64
MAX_VERSIONS=1024
MAX_ALIASES=16
MAX_VERSION=128
ADVISORY_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
EVENT_TYPES=('introduced','fixed','last_affected')
STATUSES=('affected','not_affected','unknown','vendor_managed')
# INSTALLER markers written by distribution package builds (Debian/Ubuntu write
# "debian", Fedora/RHEL family write "rpm").
DISTRO_INSTALLERS=frozenset({'debian','rpm'})
# Site directories that only the distribution package manager writes: Debian's
# dist-packages under /usr/lib and the RPM/distribution site-packages under
# /usr/lib or /usr/lib64. pip writes /usr/local, virtualenvs and user sites.
DISTRO_SITE=re.compile(r'^/usr/lib(?:64)?/python[23](?:\.[0-9]+)?/(?:dist|site)-packages$')
GAPS=[
    'Only the supplied PyPI advisories are considered; a component without a result is not proven safe.',
    'Matching uses reported distribution versions, not verified file contents, and covers only the PyPI ecosystem.',
]
# PEP 440 public and local version syntax (normalisable forms), matched case-insensitively.
_PEP440=re.compile(r'''^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$''',re.VERBOSE|re.IGNORECASE)
_PRE={'a':0,'alpha':0,'b':1,'beta':1,'c':2,'rc':2,'pre':2,'preview':2}
# Rank wrappers so that "missing" sorts below or above every present value.
_LOW=(0,);_HIGH=(2,)


def version_key(text):
    """Return a sortable PEP 440 key for ``text``, or None when it is not PEP 440.

    The key follows PEP 440 ordering: epoch, release (trailing zeros ignored),
    a dev-only release before its pre-releases, pre-release, post-release,
    dev-release and finally the local label. Equal keys mean equal versions.
    """
    if not isinstance(text,str) or len(text)>MAX_VERSION:return None
    m=_PEP440.match(text)
    if m is None:return None
    release=[int(p) for p in m.group('release').split('.')]
    while len(release)>1 and release[-1]==0:release.pop()
    pre=post=dev=None
    if m.group('pre'):pre=(_PRE[m.group('pre_l').lower()],int(m.group('pre_n') or 0))
    if m.group('post'):post=int(m.group('post_n1') or m.group('post_n2') or 0)
    if m.group('dev'):dev=int(m.group('dev_n') or 0)
    if pre is None and post is None and dev is not None:pre_key=_LOW
    elif pre is None:pre_key=_HIGH
    else:pre_key=(1,pre)
    local=m.group('local')
    if local is None:local_key=_LOW
    else:
        local_key=(1,tuple((1,int(s),'') if s.isdigit() else (0,0,s.lower()) for s in re.split(r'[-_.]',local)))
    return (int(m.group('epoch') or 0),tuple(release),pre_key,
            _LOW if post is None else (1,post),_HIGH if dev is None else (1,dev),local_key)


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
    if rng.get('type')!='ECOSYSTEM':return f"range type {str(rng.get('type'))[:32]!r} is not supported for PyPI"
    events=rng.get('events')
    if not isinstance(events,list) or not events:return 'a range has no events'
    if len(events)>MAX_EVENTS:return f'a range lists more than {MAX_EVENTS} events'
    parsed=[]
    for raw in events:
        event=_event(raw)
        if event is None:return 'a range event is malformed'
        kind,value=event
        if kind=='limit':return 'range limit events are not supported for PyPI'
        if kind=='introduced' and value=='0':key=None
        else:
            key=version_key(value)
            if key is None:return f'range {kind} version {value!r} is not PEP 440'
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


def _affected_status(component,installed,entry):
    """Status of one component against one OSV ``affected`` entry: (status, reason)."""
    reasons=[]
    versions=entry.get('versions',[])
    if versions:
        if component['version'] in versions:return 'affected',f"version {component['version']} is listed as affected"
        if installed is not None:
            for listed in versions:
                if version_key(listed)==installed:return 'affected',f'version {listed} is listed as affected'
    ranges=entry.get('ranges',[])
    if installed is None:
        reasons.append(f"installed version {component['version']!r} is not PEP 440 and cannot be compared")
    else:
        for rng in ranges:
            status=_range_status(installed,rng)
            if status is True:return 'affected',f"version {component['version']} is inside an affected range"
            if status is not False:reasons.append(status)
    if reasons:return 'unknown','; '.join(dict.fromkeys(reasons))
    return 'not_affected',f"version {component['version']} is outside every listed range and version"


def provenance(component,environment_path):
    """Classify who installed ``component``: (provenance, detail).

    ``distribution`` when the installer marker names a distribution package
    manager, or when there is no marker and the environment is a
    distribution-only site directory. ``python_installer`` when another
    installer (pip, uv, ...) is recorded. ``unrecorded`` when no marker exists
    in a non-distribution path; such components remain PyPI-decided.
    """
    installer=component.get('installer')
    if isinstance(installer,str) and installer:
        if installer.lower() in DISTRO_INSTALLERS:return 'distribution',f'installer {installer.lower()}'
        return 'python_installer',f'installer {installer.lower()}'
    if isinstance(environment_path,str) and DISTRO_SITE.fullmatch(environment_path):
        return 'distribution',f'no installer marker in distribution path {environment_path}'
    return 'unrecorded','no installer marker'


def _advisory(item):
    """Return a normalised advisory (only its PyPI entries) or None when malformed."""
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
        name=normalize_name(pkg.get('name'))
        ranges=entry.get('ranges',[]);versions=entry.get('versions',[])
        if name is None or not isinstance(ranges,list) or not isinstance(versions,list):return None
        if len(ranges)>MAX_RANGES or len(versions)>MAX_VERSIONS:return None
        if any(not isinstance(v,str) or not v or len(v)>MAX_VERSION for v in versions):return None
        if not ranges and not versions:return None
        entries.append({'name':name,'ranges':ranges,'versions':versions})
    return {'id':adv_id,'aliases':sorted(set(aliases)),'withdrawn':withdrawn is not None,'entries':entries}


def _component_ok(comp):
    """True when a component has the string fields matching relies on.

    The key orders results, name and version drive matching, and the optional
    environment link is looked up in the environment records.
    """
    if not isinstance(comp,dict):return False
    if not all(isinstance(comp.get(k),str) for k in ('key','name','version')):return False
    env=comp.get('environment')
    return env is None or isinstance(env,str)


def match(inventory,advisories):
    """Match a normalised Python inventory against OSV-format PyPI advisories.

    Malformed advisories are counted and skipped. Two different advisories
    with one id are a conflict and both are skipped; identical repeats
    collapse. Withdrawn advisories and advisories without a PyPI entry are
    counted but never matched. Coverage gaps from the inventory carry over.
    Malformed inventory fields and component records never raise: they are
    skipped and reported as gaps, never as ``not_affected`` (issue #2622).
    """
    if not isinstance(inventory,dict):inventory={}
    malformed_fields=[]
    def field(name):
        value=inventory.get(name,[])
        if isinstance(value,list):return value
        malformed_fields.append(name);return []
    components=[];skipped=0
    for comp in field('components'):
        if _component_ok(comp):components.append(comp)
        else:skipped+=1
    inventory_gaps=field('gaps')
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
    for adv in list(accepted.values()):
        if adv['withdrawn']:withdrawn+=1;continue
        if not adv['entries']:other_ecosystem+=1;continue
        for entry in adv['entries']:by_name.setdefault(entry['name'],[]).append((adv,entry))
    # Only string-keyed environment records can be looked up; a malformed record never
    # makes a component distribution-managed.
    env_paths={e['key']:e.get('path') for e in field('environments') if isinstance(e,dict) and isinstance(e.get('key'),str)}
    results=[];withheld=set()
    for comp in sorted(components,key=lambda c:c['key']):
        name=comp['name']
        installed=version_key(comp['version'])
        origin,detail=provenance(comp,env_paths.get(comp.get('environment')))
        grouped={}
        for adv,entry in by_name.get(name,[]):
            if origin=='distribution':
                grouped[adv['id']]=('vendor_managed',f'distribution-managed ({detail}); vendor backports do not change the '
                                    f"upstream version {comp['version']}, so PyPI ranges are not applied; use the OS "
                                    'package advisory result',adv)
                continue
            status,reason=_affected_status(comp,installed,entry)
            if origin=='unrecorded':reason+='; installer provenance was not recorded'
            prior=grouped.get(adv['id'])
            # Several PyPI entries for one advisory: any affected wins, then unknown.
            rank={'affected':2,'unknown':1,'not_affected':0}
            if prior is None or rank[status]>rank[prior[0]]:grouped[adv['id']]=(status,reason,adv)
        if origin=='distribution' and grouped:withheld.add(comp.get('key'))
        for adv_id in sorted(grouped):
            status,reason,adv=grouped[adv_id]
            results.append({'component':comp.get('key'),'environment':comp.get('environment'),
                            'workload':comp.get('workload'),'name':name,'version':comp['version'],
                            'advisory':adv_id,'aliases':adv['aliases'],'provenance':origin,
                            'status':status,'reason':reason})
    counts={s:sum(1 for r in results if r['status']==s) for s in STATUSES}
    gaps=list(GAPS)
    if truncated:gaps.append(f'More than {MAX_ADVISORIES} advisories were supplied; matching is incomplete.')
    if rejected:gaps.append(f'{rejected} malformed or conflicting advisory record(s) were skipped.')
    if conflicts:gaps.append(f'{len(conflicts)} advisory id(s) had conflicting content and were not matched.')
    if withheld:gaps.append(f'{len(withheld)} distribution-managed component(s) were withheld from PyPI decisions; '
                            'their status comes from the OS package advisory result, not upstream version ranges.')
    if counts['unknown']:gaps.append(f"{counts['unknown']} component/advisory pair(s) could not be decided and are unknown, not unaffected.")
    if malformed_fields:gaps.append(f"Inventory field(s) {', '.join(malformed_fields)} were not lists; their contents "
                                    'were not matched and are not proven safe.')
    if skipped:gaps.append(f'{skipped} malformed component record(s) were skipped; they were not matched and are not proven safe.')
    gaps.extend(g for g in inventory_gaps if isinstance(g,str) and g not in gaps)
    return {'ecosystem':ECOSYSTEM,'advisories':len(accepted),'withdrawn':withdrawn,'other_ecosystem':other_ecosystem,
            'rejected':rejected,'conflicts':sorted(conflicts),'truncated':truncated,
            'results':results,'counts':counts,'gaps':gaps}
