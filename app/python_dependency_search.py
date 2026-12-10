"""Fleet lookup of servers with a Python package (issue #2589, part of #336).

Pure and read-only. The input is already-stored normalised inventories from
``app.python_dependency_inventory.normalize()``, one per server. Nothing here
reads files, contacts a server, parses versions or matches advisories.

Every server lands in exactly one of three states for the queried package:

- ``found``: at least one complete or partial environment lists the package.
  Other environments on that server that could not be checked are still
  reported as unknown.
- ``absent``: the server has at least one environment, and every one of its
  environments was accessible, not truncated and had no skipped records and no
  conflicting versions of the queried name.
- ``unknown``: anything else. A missing, malformed or partial inventory is
  never reported as the package being absent.
"""
import re

from app.python_dependency_inventory import MAX_ENVIRONMENTS, VERSION, normalize_name

MAX_SERVERS=10000
MAX_MATCHES=5000
SERVER_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
REASONS={
    'no_inventory':'No Python dependency inventory is stored for this server.',
    'malformed_inventory':'The stored inventory could not be read.',
    'no_environments':'No Python environment was reported; its packages are unknown, not absent.',
    'environments_truncated':f'More than {MAX_ENVIRONMENTS} environments were reported; unlisted environments are unknown.',
    'inaccessible':'The environment was not accessible.',
    'unreadable':'The environment returned no readable distribution list.',
    'truncated':'The environment listed more distributions than the inventory keeps.',
    'skipped_records':'Some distribution records in this environment were skipped as malformed or conflicting; the package may be present.',
    'environments_skipped':'Some environment records were skipped as malformed or duplicate; their packages are unknown.',
    'records_skipped':'Some environment or distribution records were skipped; the package may be present.',
    'conflict':'The package was listed with conflicting versions in this environment.',
}
GAPS=[
    'Only stored inventories are searched; Python environments that were not reported are unknown.',
    'Versions are reported metadata matched as exact strings; no version ranges or advisories are evaluated.',
    'Python application dependencies are separate from OS packages and container images; neither is searched here.',
]


class QueryError(ValueError):
    """The query name or version is invalid; no fuzzy match is attempted."""


def _server_id(value):
    if isinstance(value,bool):return None
    if isinstance(value,int):return str(value) if 0<value<2**63 else None
    return value if isinstance(value,str) and SERVER_ID.fullmatch(value) else None


def _environment_reason(env,conflicted):
    """Why this environment cannot show the package is absent, or None."""
    status=env.get('status')
    if status=='inaccessible':return 'inaccessible'
    if status!='accessible':return 'unreadable'
    if env.get('truncated') is not False:return 'truncated'
    if conflicted:return 'conflict'
    skipped=env.get('rejected',0)
    if isinstance(skipped,bool) or not isinstance(skipped,int) or skipped!=0:return 'skipped_records'
    return None


def _records_skipped(inventory,environments):
    """Reason when skipped records cannot be pinned to a listed environment.

    Inventories normalised after #2586 count skipped distribution records per
    environment, so any remainder of the report-level count is skipped
    environment records: whole environments that are not listed. Before #2586
    only the report-level count exists and may belong to either kind.
    """
    total=inventory.get('rejected')
    if isinstance(total,bool) or not isinstance(total,int) or total<0:return 'records_skipped'
    if not total:return None
    per_env=[e.get('rejected') for e in environments]
    if not all(isinstance(n,int) and not isinstance(n,bool) and n>=0 for n in per_env):return 'records_skipped'
    return 'environments_skipped' if total>sum(per_env) else None


ENVIRONMENT_LIMIT_GAP=f'More than {MAX_ENVIRONMENTS} environments were reported; the inventory is incomplete.'


def _environments_truncated(inventory,environments):
    """True when the inventory may omit whole environments."""
    flag=inventory.get('truncated')
    if flag is not True and flag is not False:return True
    gaps=inventory.get('gaps')
    if isinstance(gaps,list) and ENVIRONMENT_LIMIT_GAP in gaps:return True
    # A truncated inventory with no truncated environment can only have lost
    # environments, whatever wording produced it.
    return flag is True and not any(e.get('truncated') is True for e in environments)


def _valid_inventory(inventory):
    if not isinstance(inventory,dict):return False
    envs=inventory.get('environments');comps=inventory.get('components')
    if not isinstance(envs,list) or not isinstance(comps,list):return False
    if not all(isinstance(e,dict) and isinstance(e.get('key'),str) for e in envs):return False
    keys={e['key'] for e in envs}
    if len(keys)!=len(envs):return False
    # Check the link is a string before set membership: a list or dict link
    # is unhashable and would abort the whole fleet search (#2624).
    return all(isinstance(c,dict) and isinstance(c.get('environment'),str) and c['environment'] in keys
               and isinstance(c.get('name'),str)
               and isinstance(c.get('version'),str) for c in comps)


def search(inventories,name,version=None):
    """Return which servers have Python package ``name`` (optionally ``version``).

    ``inventories`` maps server ID to a normalised inventory, or to ``None``
    when nothing is stored. Raises ``QueryError`` for an invalid query.
    """
    query=normalize_name(name)
    if query is None:raise QueryError('Enter a valid Python package name.')
    if version is not None and (not isinstance(version,str) or not VERSION.fullmatch(version)):
        raise QueryError('Enter a valid version, or leave it empty to match any version.')
    if not isinstance(inventories,dict):inventories={}
    gaps=list(GAPS);servers=[];matches=[];bad_ids=0;match_truncated=False
    items=[]
    for raw_id,inventory in inventories.items():
        sid=_server_id(raw_id)
        if sid is None:bad_ids+=1;continue
        items.append((sid,inventory))
    items.sort(key=lambda item:item[0])
    if len(items)>MAX_SERVERS:
        gaps.append(f'More than {MAX_SERVERS} servers were supplied; servers beyond the limit were not searched.')
        items=items[:MAX_SERVERS]
    seen=set()
    for sid,inventory in items:
        if sid in seen:
            bad_ids+=1;continue
        seen.add(sid)
        unknown=[];found=[]
        if inventory is None:unknown.append({'environment':None,'reason':'no_inventory'})
        elif not _valid_inventory(inventory):unknown.append({'environment':None,'reason':'malformed_inventory'})
        else:
            envs=sorted(inventory['environments'],key=lambda e:e['key'])
            conflicts=inventory.get('conflicts') if isinstance(inventory.get('conflicts'),list) else []
            conflicted={c.split('|',1)[0] for c in conflicts if isinstance(c,str) and c.split('|',1)[-1]==query}
            if not envs:unknown.append({'environment':None,'reason':'no_environments'})
            if _environments_truncated(inventory,envs):
                unknown.append({'environment':None,'reason':'environments_truncated'})
            skipped=_records_skipped(inventory,envs)
            if skipped:unknown.append({'environment':None,'reason':skipped})
            by_env={e['key']:e for e in envs}
            for comp in sorted(inventory['components'],key=lambda c:c['environment']):
                if normalize_name(comp['name'])!=query:continue
                if version is not None and comp['version']!=version:continue
                env=by_env[comp['environment']]
                found.append({'server':sid,'environment':env['key'],'scope':env.get('scope'),
                              'workload':env.get('workload'),'path':env.get('path'),'version':comp['version']})
            for env in envs:
                reason=_environment_reason(env,env['key'] in conflicted)
                if reason:unknown.append({'environment':env['key'],'reason':reason})
        if found:state='found'
        elif unknown:state='unknown'
        else:state='absent'
        for row in found:
            if len(matches)>=MAX_MATCHES:match_truncated=True;break
            matches.append(row)
        servers.append({'server':sid,'state':state,'matches':len(found),
                        'unknown':[{**u,'explanation':REASONS[u['reason']]} for u in unknown]})
    if bad_ids:gaps.append(f'{bad_ids} server record(s) with a malformed or duplicate server ID were skipped.')
    if match_truncated:gaps.append(f'More than {MAX_MATCHES} matching components were found; the match list is incomplete.')
    counts={s:sum(1 for row in servers if row['state']==s) for s in ('found','absent','unknown')}
    return {'query':{'name':query,'version':version},'servers':servers,'matches':matches,
            'counts':counts,'gaps':gaps}
