"""CycloneDX export contract for Python application dependencies (issue #2561, part of #336).

Pure conversion of a normalised Python dependency inventory (the output of
``app.python_dependency_inventory.normalize``) into a CycloneDX 1.5 fragment:
``components``, ``dependencies`` and ``compositions``. Nothing here reads
files, executes Python or contacts a feed. The host SBOM endpoint includes this fragment with applications=true.

Every inventory component stays its own CycloneDX component, so one package in
two environments (or in two containers built from one image) keeps two
``bom-ref`` values. Each environment is a ``platform`` component that depends
on exactly its own components. Coverage is stated in ``compositions``: an
environment is ``complete`` only when nothing about it was skipped, and
package-to-package relationships, which are not collected, are ``unknown``.
"""
import re
from urllib.parse import quote

SPEC_VERSION='1.5'
REF_PREFIX='mrpatchy:pypi:'
ENV_REF_PREFIX='mrpatchy:pypi-env:'
PROPERTY_PREFIX='mrpatchy:'
STATUSES=('accessible','inaccessible','unreadable')
GAPS=[
    'Package-to-package dependency relationships are not collected; each library component depends on unknown components.',
]
# A component or environment key as produced by the inventory contract.
_KEY=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:|-]{0,511}$')


def purl(name,version):
    """Return the package-url for a PEP 503 name and reported version.

    The version is percent-encoded like the OS-package SBOM, so ``+`` and ``!``
    in local and epoch versions are never left raw.
    """
    return 'pkg:pypi/'+quote(name,safe='')+'@'+quote(version,safe='')


def _prop(name,value):
    return {'name':PROPERTY_PREFIX+name,'value':str(value)}


def _environment(env):
    """Return a validated environment record, or None when it is malformed."""
    if not isinstance(env,dict):return None
    key=env.get('key');path=env.get('path');status=env.get('status');scope=env.get('scope')
    if not isinstance(key,str) or '|' in key or not _KEY.fullmatch(key):return None
    if not isinstance(path,str) or not path.startswith('/') or status not in STATUSES or scope not in ('host','workload'):return None
    workload=env.get('workload')
    if workload is not None and not isinstance(workload,str):return None
    return {'key':key,'path':path,'status':status,'scope':scope,'workload':workload,'truncated':env.get('truncated') is True}


def _component(comp,environments):
    """Return a validated component record, or None when it is malformed or unattributable."""
    if not isinstance(comp,dict):return None
    key=comp.get('key');name=comp.get('name');version=comp.get('version');env=comp.get('environment')
    if not isinstance(key,str) or not _KEY.fullmatch(key) or not isinstance(name,str) or not name:return None
    if not isinstance(version,str) or not version or env not in environments or key!=f'{env}|{name}':return None
    if environments[env]['status']!='accessible':return None
    return comp


def export(inventory):
    """Return ``{'bom': CycloneDX fragment, 'counts': {...}, 'gaps': [...]}``.

    Malformed environments and components are skipped and counted, never
    guessed. Because the inventory's own rejected count cannot be attributed
    to one environment, any rejected record downgrades every accessible
    environment from ``complete`` to ``incomplete``.
    """
    if not isinstance(inventory,dict):inventory={}
    raw_envs=inventory.get('environments');raw_comps=inventory.get('components')
    raw_envs=raw_envs if isinstance(raw_envs,list) else []
    raw_comps=raw_comps if isinstance(raw_comps,list) else []
    skipped=0;environments={};duplicates=set()
    for item in raw_envs:
        env=_environment(item)
        if env is None or env['key'] in duplicates:skipped+=1;continue
        if env['key'] in environments:
            # One environment key twice cannot be attributed safely: drop both.
            del environments[env['key']];duplicates.add(env['key']);skipped+=2;continue
        environments[env['key']]=env
    components={}
    for item in raw_comps:
        comp=_component(item,environments)
        if comp is None or comp['key'] in components:skipped+=1;continue
        components[comp['key']]=comp
    conflicts=inventory.get('conflicts') if isinstance(inventory.get('conflicts'),list) else []
    conflict_envs={c.partition('|')[0] for c in conflicts if isinstance(c,str)}
    rejected=inventory.get('rejected')
    upstream_rejected=not (isinstance(rejected,int) and not isinstance(rejected,bool) and rejected==0)
    # Per-environment truncation is flagged on the environment itself; the
    # inventory-wide ``truncated`` flag also covers unreported environments,
    # which the inventory already reports as a gap.
    unattributed=upstream_rejected or skipped>0

    bom_components=[];dependencies=[];complete=[];incomplete=[];unknown=[]
    for key in sorted(environments):
        env=environments[key];ref=ENV_REF_PREFIX+key
        props=[_prop('ecosystem','pypi'),_prop('scope',env['scope']),_prop('path',env['path']),_prop('status',env['status'])]
        if env['workload']:props.append(_prop('workload',env['workload']))
        bom_components.append({'type':'platform','bom-ref':ref,'name':env['path'],'properties':props})
        own=sorted(c for c in components if components[c]['environment']==key)
        dependencies.append({'ref':ref,'dependsOn':[REF_PREFIX+c for c in own]})
        if env['status']!='accessible':unknown.append(ref)
        elif env['truncated'] or key in conflict_envs or unattributed:incomplete.append(ref)
        else:complete.append(ref)
    library_refs=[]
    for key in sorted(components):
        comp=components[key];ref=REF_PREFIX+key;library_refs.append(ref)
        props=[_prop('environment',comp['environment'])]
        if comp.get('workload'):props.append(_prop('workload',comp['workload']))
        for field in ('format','installer','reported_name'):
            if isinstance(comp.get(field),str):props.append(_prop(field,comp[field]))
        bom_components.append({'type':'library','bom-ref':ref,'name':comp['name'],'version':comp['version'],
                               'purl':purl(comp['name'],comp['version']),'properties':props})
    compositions=[]
    for aggregate,refs in (('complete',complete),('incomplete',incomplete),('unknown',unknown)):
        if refs:compositions.append({'aggregate':aggregate,'assemblies':refs})
    if library_refs:compositions.append({'aggregate':'unknown','dependencies':library_refs})
    gaps=list(GAPS)
    if not environments:gaps.append('No valid Python environment was supplied; the exported Python dependencies are unknown, not absent.')
    if skipped:gaps.append(f'{skipped} malformed, duplicate or unattributable inventory record(s) were not exported.')
    if upstream_rejected and not (isinstance(rejected,int) and rejected>0):gaps.append('The inventory did not state its rejected-record count; coverage is incomplete.')
    upstream=inventory.get('gaps') if isinstance(inventory.get('gaps'),list) else []
    gaps.extend(g for g in upstream if isinstance(g,str) and g not in gaps)
    counts={'environments':len(environments),'components':len(components),'skipped':skipped,
            'complete':len(complete),'incomplete':len(incomplete),'unknown':len(unknown)}
    return {'bom':{'specVersion':SPEC_VERSION,'components':bom_components,'dependencies':dependencies,
                   'compositions':compositions},'counts':counts,'gaps':gaps}
