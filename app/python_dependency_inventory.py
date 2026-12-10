"""Python application-dependency inventory contract (issue #2534, part of #336).

Pure, read-only normalisation of a bounded collector report listing Python
distributions (``*.dist-info``/``*.egg-info`` ``Name`` and ``Version``
metadata) per environment. Nothing here executes Python, reads files, resolves
dependencies or installs anything: it only validates what a collector already
produced and attributes each distribution to exactly one environment.

Application dependencies are a separate inventory from OS packages and from
container images. Every component carries ``ecosystem: pypi`` plus the
environment it was observed in, so the same package in two environments (or
two containers built from one image) stays two components.
"""
import re

from app.workload_inventory import CONTAINER_ID, RUNTIMES, workload_key

ECOSYSTEM='pypi'
SCOPES=('host','workload')
FORMATS=('dist-info','egg-info')
MAX_ENVIRONMENTS=64
MAX_DISTRIBUTIONS=4096
MAX_TEXT=256
MAX_PATH=1024
# PEP 508 project name: ASCII letters/digits with single . _ - separators inside.
PROJECT_NAME=re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,%d}[A-Za-z0-9])?$'%(MAX_TEXT-2))
# A bounded version string. It is validated, never parsed or guessed: non-PEP 440
# legacy versions remain visible as reported so a later matcher can refuse them.
VERSION=re.compile(r'^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,127}$')
ENV_ID=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
INSTALLER=re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$')
PATH_SEGMENT=re.compile(r'^[A-Za-z0-9_.+@-]+$')
GAPS=[
    'Python dependencies are a separate inventory from OS packages and container images; none is implied by another.',
    'Only reported environments are covered; virtualenvs, user site-packages and interpreters that were not reported are unknown.',
    'Versions are reported metadata, not verified file contents; no advisory matching is performed by this inventory.',
]


def normalize_name(name):
    """PEP 503 normalised project name, or None for an invalid name."""
    if not isinstance(name,str) or len(name)>MAX_TEXT or not PROJECT_NAME.fullmatch(name):return None
    return re.sub(r'[-_.]+','-',name).lower()


def _path(value):
    if not isinstance(value,str) or not value.startswith('/') or len(value)>MAX_PATH:return None
    parts=value.split('/')[1:]
    if not parts or any(p in ('','.','..') or not PATH_SEGMENT.fullmatch(p) for p in parts):return None
    return value


def _environment(item):
    """Return (key, normalised environment) or None for a malformed record."""
    if not isinstance(item,dict):return None
    env_id=item.get('id');scope=item.get('scope');path=_path(item.get('path'))
    if not isinstance(env_id,str) or not ENV_ID.fullmatch(env_id) or scope not in SCOPES or path is None:return None
    if not isinstance(item.get('accessible'),bool):return None
    owner=None
    if scope=='workload':
        runtime=item.get('runtime');cid=item.get('container_id')
        if not isinstance(runtime,str) or runtime not in RUNTIMES:return None
        if not isinstance(cid,str) or not CONTAINER_ID.fullmatch(cid):return None
        owner=workload_key(runtime,cid)
    elif 'runtime' in item or 'container_id' in item:
        return None
    key=f'{scope}:{owner}:{env_id}' if owner else f'host:{env_id}'
    return key,{'key':key,'scope':scope,'workload':owner,'path':path,
                'status':'accessible' if item['accessible'] else 'inaccessible'}


def component_key(environment,name):
    """Stable identity of one distribution in one environment."""
    return f'{environment}|{name}'


def normalize(report):
    """Return a normalised Python dependency inventory for one host report.

    Malformed records are counted and skipped, never guessed. Duplicate
    distributions at one version collapse, including a dist-info and egg-info
    pair (the dist-info record is kept); two different versions of one name in
    one environment are a conflict and both are rejected. Reports beyond the
    bounds set ``truncated``. An inaccessible environment never yields
    components, even if it lists some.
    """
    environments={};components={};conflicts=set();rejected_env=0;rejected=0;truncated=False;env_truncated=False
    collected_at=report.get('collected_at') if isinstance(report,dict) else None
    if isinstance(collected_at,bool) or not isinstance(collected_at,int) or not 0<collected_at<2**40:collected_at=None
    raw=report.get('environments') if isinstance(report,dict) else None
    if not isinstance(raw,list):raw=[]
    if len(raw)>MAX_ENVIRONMENTS:raw=raw[:MAX_ENVIRONMENTS];truncated=env_truncated=True
    duplicate_envs=set()
    for item in raw:
        parsed=_environment(item)
        if parsed is None:rejected_env+=1;continue
        key,env=parsed
        if key in duplicate_envs:rejected_env+=1;continue
        if key in environments:
            # The same environment reported twice cannot be attributed safely.
            del environments[key];duplicate_envs.add(key);rejected_env+=2
            for ckey in [c for c in components if c.startswith(key+'|')]:del components[ckey]
            continue
        environments[key]=env
        dists=item.get('distributions')
        env['rejected']=0
        if env['status']!='accessible':continue
        if not isinstance(dists,list):env['status']='unreadable';continue
        if len(dists)>MAX_DISTRIBUTIONS:dists=dists[:MAX_DISTRIBUTIONS];truncated=True;env['truncated']=True
        for dist in dists:
            if not isinstance(dist,dict):rejected+=1;env['rejected']+=1;continue
            name=normalize_name(dist.get('name'));version=dist.get('version');fmt=dist.get('format')
            if name is None or not isinstance(version,str) or not VERSION.fullmatch(version) or fmt not in FORMATS:rejected+=1;env['rejected']+=1;continue
            installer=dist.get('installer')
            if installer is not None and (not isinstance(installer,str) or not INSTALLER.fullmatch(installer)):installer=None
            ckey=component_key(key,name)
            value={'key':ckey,'ecosystem':ECOSYSTEM,'environment':key,'scope':env['scope'],'workload':env['workload'],
                   'name':name,'reported_name':dist['name'],'version':version,'format':fmt,
                   'installer':installer.lower() if installer else None,
                   'purl':f'pkg:pypi/{name}@{version}'}
            if ckey in conflicts:rejected+=1;env['rejected']+=1;continue
            if ckey in components:
                old=components[ckey]
                if old['version']==version:
                    # One installation can carry both metadata formats at one
                    # version (Debian ships e.g. cryptography-X.dist-info and
                    # cryptography.egg-info). That is one component; keep the
                    # dist-info record whichever order they were reported in.
                    if fmt=='dist-info' and old['format']!='dist-info':components[ckey]=value
                    continue
                del components[ckey];conflicts.add(ckey);rejected+=2;env['rejected']+=2;continue
            components[ckey]=value
    for env in environments.values():
        env['components']=sum(1 for c in components.values() if c['environment']==env['key'])
        env.setdefault('truncated',False)
    gaps=list(GAPS)
    if collected_at is None:gaps.append('Collection time is unknown; this inventory cannot be ordered against other reports.')
    if not environments:gaps.append('No Python environment was reported; Python dependencies are unknown, not absent.')
    for env in sorted(environments.values(),key=lambda e:e['key']):
        if env['status']=='inaccessible':gaps.append(f"{env['path']} ({env['key']}) was not accessible; its dependencies are unknown.")
        elif env['status']=='unreadable':gaps.append(f"{env['path']} ({env['key']}) returned no readable distribution list; its dependencies are unknown.")
        elif env['truncated']:gaps.append(f"{env['path']} ({env['key']}) listed more than {MAX_DISTRIBUTIONS} distributions; it is incomplete.")
    if rejected_env:gaps.append(f'{rejected_env} malformed, unattributable or duplicate environment record(s) were skipped.')
    if rejected:gaps.append(f'{rejected} malformed or conflicting distribution record(s) were skipped.')
    if conflicts:gaps.append(f'{len(conflicts)} package name(s) had conflicting versions in one environment and are not listed.')
    if env_truncated:gaps.append(f'More than {MAX_ENVIRONMENTS} environments were reported; the inventory is incomplete.')
    return {'ecosystem':ECOSYSTEM,'collected_at':collected_at,
            'environments':sorted(environments.values(),key=lambda e:e['key']),
            'components':sorted(components.values(),key=lambda c:c['key']),
            'conflicts':sorted(conflicts),'rejected':rejected_env+rejected,'truncated':truncated,'gaps':gaps}


def compare(previous,current):
    """Classify changes between two normalised inventories by component key.

    Only environments that were accessible and complete in both reports are
    compared, so an environment that became unreadable is reported as
    ``unknown`` rather than as every package being removed. An environment
    with any skipped distribution record (malformed, or a name listed with
    conflicting versions) is incomplete too: the skipped package may still be
    installed, so its absence is unknown, not a removal or an addition.
    """
    def readable(inv):return {e['key'] for e in inv['environments']
                              if e['status']=='accessible' and not e['truncated'] and not e.get('rejected')}
    both=readable(previous)&readable(current)
    old={c['key']:c for c in previous['components'] if c['environment'] in both}
    new={c['key']:c for c in current['components'] if c['environment'] in both}
    unknown=sorted(({e['key'] for e in previous['environments']}|{e['key'] for e in current['environments']})-both)
    return {'added':sorted(set(new)-set(old)),'removed':sorted(set(old)-set(new)),
            'changed':sorted(k for k in set(old)&set(new) if old[k]['version']!=new[k]['version']),
            'unknown_environments':unknown}
