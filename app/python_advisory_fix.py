"""PyPI upgrade-target contract for affected Python dependencies (issue #2642, part of #336).

Pure derivation, over the merged PyPI matcher (``app.python_advisory_match``),
of the lowest *listed* fixed release that takes an affected component outside
every supplied advisory for its package. Nothing here fetches feeds, reads
files, executes Python, installs or upgrades anything, or authorizes any
action: a target is information for an administrator.

Per component with at least one ``affected`` result:

* ``fix_available``: a target was found. It is the lowest ``fixed`` event above
  the current candidate in each affected range, repeated (bounded) until the
  candidate is outside every supplied advisory entry for the package. A target
  that is itself affected by another supplied advisory is never reported.
* ``no_fix_listed``: an affecting range has only ``last_affected`` or no upper
  event, or the version is affected only through an explicit ``versions`` list,
  so no fixed release can be derived.
* ``undecided``: some supplied advisory cannot be decided for the installed
  version or a candidate. Never reported as a fix, and it takes precedence
  over ``no_fix_listed`` whatever the advisory id order.
* ``vendor_managed``: the component is distribution-managed; its remediation
  comes from the OS package advisory result, not PyPI ranges.

Components without an ``affected`` result get no entry. A target is a release
named by the supplied advisories, not proof that it exists on PyPI, installs
cleanly, is compatible, or fixes vulnerabilities absent from the input.
"""
from app import python_advisory_match as pam

STATUSES=('fix_available','no_fix_listed','undecided','vendor_managed')
MAX_STEPS=64
GAPS=[
    'An upgrade target is the lowest fixed release named by the supplied PyPI advisories; it is not proof that '
    'the release exists on PyPI, is compatible, or fixes vulnerabilities absent from the supplied advisories.',
    'Targets are information only; nothing is installed or upgraded and no response action is authorized.',
]


def _clean_inventory(inventory):
    """Return (inventory safe for the matcher, skipped component count, malformed-structure flag)."""
    if not isinstance(inventory,dict):return {'components':[],'environments':[],'gaps':[]},0,True
    raw=inventory.get('components');envs=inventory.get('environments');gaps=inventory.get('gaps',[])
    malformed=not isinstance(raw,list) or not isinstance(envs,list) or not isinstance(gaps,list)
    raw=raw if isinstance(raw,list) else [];envs=envs if isinstance(envs,list) else []
    gaps=gaps if isinstance(gaps,list) else []
    comps=[];skipped=0;seen=set()
    for comp in raw:
        if (not isinstance(comp,dict) or not isinstance(comp.get('key'),str) or not comp['key']
                or not isinstance(comp.get('name'),str) or not isinstance(comp.get('version'),str)
                or (comp.get('installer') is not None and not isinstance(comp.get('installer'),str))
                or (comp.get('environment') is not None and not isinstance(comp.get('environment'),str))
                or comp['key'] in seen):
            skipped+=1;continue
        seen.add(comp['key']);comps.append(comp)
    # A malformed environment row could hide a distribution path, so it is dropped
    # and makes coverage incomplete rather than being filtered silently.
    valid=[e for e in envs if isinstance(e,dict) and isinstance(e.get('key'),str)
           and (e.get('path') is None or isinstance(e.get('path'),str))]
    if len(valid)!=len(envs):malformed=True
    envs=valid
    if any(not isinstance(g,str) for g in gaps):malformed=True
    return {'components':comps,'environments':envs,'gaps':[g for g in gaps if isinstance(g,str)]},skipped,malformed


def _accepted(advisories,ids):
    """Normalised advisories by id, limited to ids the matcher decided on (no conflicts or withdrawn)."""
    out={}
    raw=advisories if isinstance(advisories,list) else []
    for item in raw[:pam.MAX_ADVISORIES]:
        adv=pam._advisory(item)
        if adv is not None and adv['id'] in ids and not adv['withdrawn']:out.setdefault(adv['id'],adv)
    return out


def _parsed_events(rng):
    """Sorted (kind, key, text) events of a range the matcher already evaluated."""
    events=[]
    for raw in rng.get('events',[]):
        kind,text=pam._event(raw)
        key=None if kind=='introduced' and text=='0' else pam.version_key(text)
        events.append((kind,key,text))
    order={'introduced':0,'last_affected':1,'fixed':2}
    events.sort(key=lambda e:((0,) if e[1] is None else (1,e[1]),order[e[0]]))
    return events


def _range_fix(candidate,rng):
    """Lowest ``fixed`` event above ``candidate`` that closes the affected interval holding it, or None.

    A later ``introduced`` keeps the interval open; a ``last_affected`` at or
    above the candidate means the range names no fixed release for it.
    """
    for kind,key,text in _parsed_events(rng):
        if key is None or key<candidate:continue
        if kind=='last_affected':return None
        if kind=='fixed' and key>candidate:return key,text
    return None


def _entry_step(candidate,text,entry):
    """Evaluate one advisory entry at a candidate: ('clear'|'unknown'|'nofix'|'fix', detail)."""
    status,reason=pam._affected_status({'version':text},candidate,entry)
    if status=='not_affected':return 'clear',None
    if status=='unknown':return 'unknown',reason
    fixes=[];open_ranges=False
    for rng in entry['ranges']:
        if pam._range_status(candidate,rng) is not True:continue
        fix=_range_fix(candidate,rng)
        if fix is None:open_ranges=True
        else:fixes.append(fix)
    if open_ranges:return 'nofix','an affecting range lists no fixed release above it'
    if not fixes:return 'nofix','it is listed explicitly as affected and no fixed release can be derived'
    return 'fix',max(fixes)


def _target(component,entries):
    """Walk candidates from the installed version: (status, target text, reason)."""
    text=component['version'];candidate=pam.version_key(text)
    if candidate is None:return 'undecided',None,f'installed version {text!r} is not PEP 440'
    for _ in range(MAX_STEPS):
        # Evaluate every entry before deciding, so the outcome never depends on
        # advisory id order: any unknown entry wins, then any entry without a fix.
        best=None;unknown=None;nofix=None
        for adv_id,entry in entries:
            outcome,detail=_entry_step(candidate,text,entry)
            if outcome=='unknown' and unknown is None:unknown=f'{adv_id} cannot be decided at {text}: {detail}'
            if outcome=='nofix' and nofix is None:nofix=f'{adv_id} affects {text} and {detail}'
            if outcome=='fix' and (best is None or detail[0]>best[0]):best=detail
        if unknown is not None:return 'undecided',None,unknown
        if nofix is not None:return 'no_fix_listed',None,nofix
        if best is None:
            if text==component['version']:return 'undecided',None,'no supplied advisory affects the installed version'
            return 'fix_available',text,f'{text} is outside every supplied advisory range and listed version'
        candidate,text=best
    return 'undecided',None,f'no target was settled within {MAX_STEPS} steps'


def _prerelease(text):
    match=pam._PEP440.match(text)
    return bool(match and (match.group('pre') or match.group('dev')))


def targets(inventory,advisories):
    """Derive upgrade targets for affected components of a normalised Python inventory."""
    clean,skipped,malformed=_clean_inventory(inventory)
    matched=pam.match(clean,advisories)
    by_comp={}
    for res in matched['results']:by_comp.setdefault(res['component'],[]).append(res)
    accepted=_accepted(advisories,{r['advisory'] for r in matched['results']})
    comps={c['key']:c for c in clean['components']}
    out=[]
    for key in sorted(by_comp):
        results=by_comp[key]
        affected=sorted(r['advisory'] for r in results if r['status']=='affected')
        vendor=any(r['status']=='vendor_managed' for r in results)
        if not affected and not vendor:continue
        comp=comps[key]
        base={'component':key,'environment':comp.get('environment'),'workload':comp.get('workload'),
              'name':comp['name'],'version':comp['version'],'advisories':affected,'target':None,'prerelease':False}
        if vendor:
            out.append({**base,'status':'vendor_managed','reason':'distribution-managed; use the OS package advisory '
                        'result for remediation, not PyPI ranges'});continue
        entries=[(adv_id,entry) for adv_id in sorted(accepted) for entry in accepted[adv_id]['entries']
                 if entry['name']==comp['name']]
        status,target,reason=_target(comp,entries)
        out.append({**base,'status':status,'target':target,'prerelease':bool(target and _prerelease(target)),
                    'reason':reason})
    counts={s:sum(1 for r in out if r['status']==s) for s in STATUSES}
    gaps=list(GAPS)
    if skipped:gaps.append(f'{skipped} malformed or duplicate component record(s) were skipped; their targets are unknown.')
    if malformed:gaps.append('The inventory structure or its coverage gaps were malformed; coverage limits are unknown.')
    if counts['undecided']:gaps.append(f"{counts['undecided']} affected component(s) have no decidable target.")
    if counts['no_fix_listed']:gaps.append(f"{counts['no_fix_listed']} affected component(s) have no listed fixed release.")
    gaps.extend(g for g in matched['gaps'] if g not in gaps)
    complete=(not skipped and not malformed and not matched['truncated'] and not matched['rejected']
              and not counts['undecided'] and not matched['counts']['unknown'])
    return {'ecosystem':pam.ECOSYSTEM,'results':out,'counts':counts,'complete':complete,'gaps':gaps,
            'authorizes_action':False}
