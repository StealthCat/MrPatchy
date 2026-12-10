import ast
import pathlib

import pytest

from app import python_dependency_inventory as pdi
from app import python_dependency_search as pds

CID='a'*64
CID2='b'*64
REQ={'name':'requests','version':'2.31.0','format':'dist-info'}
IDNA={'name':'idna','version':'3.6','format':'dist-info'}


def host_env(**over):
    env={'id':'system','scope':'host','path':'/usr/lib/python3/dist-packages','accessible':True,'distributions':[REQ]}
    env.update(over);return env


def wl_env(cid=CID,**over):
    env={'id':'site','scope':'workload','runtime':'docker','container_id':cid,
         'path':'/usr/local/lib/python3.12/site-packages','accessible':True,'distributions':[REQ]}
    env.update(over);return env


def inv(*envs):
    return pdi.normalize({'collected_at':1765300000,'environments':list(envs)})


def legacy(inventory):
    """An inventory as normalised before #2586: no per-environment skipped count."""
    return {**inventory,'environments':[{k:v for k,v in e.items() if k!='rejected'} for e in inventory['environments']]}


def current(inventory):
    """An inventory with #2586's per-environment skipped count, whichever main this runs on."""
    if all('rejected' in e for e in inventory['environments']):return inventory
    assert inventory['rejected']==0,'only clean inventories can be upgraded without #2586'
    return {**inventory,'environments':[{**e,'rejected':0} for e in inventory['environments']]}


def state(result,server):
    return next(s for s in result['servers'] if s['server']==server)


def reasons(result,server):
    return [(u['environment'],u['reason']) for u in state(result,server)['unknown']]


def test_found_absent_and_unknown_are_distinct_and_identical_packages_stay_separate():
    fleet={1:inv(host_env(),wl_env(),wl_env(cid=CID2)),2:inv(host_env(distributions=[IDNA])),3:None}
    out=pds.search(fleet,'Requests')
    assert out['query']=={'name':'requests','version':None}
    assert [(s['server'],s['state'],s['matches']) for s in out['servers']]==[('1','found',3),('2','absent',0),('3','unknown',0)]
    assert [(m['server'],m['environment'],m['scope'],m['workload']) for m in out['matches']]==[
        ('1','host:system','host',None),
        ('1',f'workload:docker:{CID}:site','workload',f'docker:{CID}'),
        ('1',f'workload:docker:{CID2}:site','workload',f'docker:{CID2}')]
    assert out['matches'][0]['path']=='/usr/lib/python3/dist-packages' and out['matches'][0]['version']=='2.31.0'
    assert reasons(out,'3')==[(None,'no_inventory')]
    assert out['counts']=={'found':1,'absent':1,'unknown':1}


@pytest.mark.parametrize('query',['python_dateutil','Python.Dateutil','python--dateutil'])
def test_names_match_by_pep503_normalisation(query):
    fleet={'web-1':inv(host_env(distributions=[{'name':'python-dateutil','version':'2.9.0','format':'dist-info'}]))}
    out=pds.search(fleet,query)
    assert out['query']['name']=='python-dateutil' and state(out,'web-1')['state']=='found'


def test_version_filter_is_an_exact_string_match():
    fleet={1:inv(host_env()),2:inv(host_env(distributions=[{**REQ,'version':'2.31.0.post1'}]))}
    out=pds.search(fleet,'requests','2.31.0')
    assert [(s['server'],s['state']) for s in out['servers']]==[('1','found'),('2','absent')]
    assert pds.search(fleet,'requests','2.31')['counts']=={'found':0,'absent':2,'unknown':0}


@pytest.mark.parametrize('name,version',[('',None),('bad name!',None),(None,None),('requests','1 0'),('requests',3),('requests','')])
def test_invalid_queries_are_refused_not_fuzzy_matched(name,version):
    with pytest.raises(pds.QueryError):pds.search({1:inv(host_env())},name,version)


@pytest.mark.parametrize('env,reason',[
    (host_env(accessible=False),'inaccessible'),
    (host_env(distributions=None),'unreadable'),
    (host_env(distributions=[IDNA]*1+[{'name':f'p{i}','version':'1','format':'dist-info'} for i in range(pdi.MAX_DISTRIBUTIONS)]),'truncated'),
])
def test_incomplete_environments_are_unknown_not_absent(env,reason):
    out=pds.search({1:current(inv(env))},'requests')
    assert state(out,'1')['state']=='unknown' and reasons(out,'1')==[('host:system',reason)]
    assert state(out,'1')['unknown'][0]['explanation']==pds.REASONS[reason]


def test_unknown_environments_are_reported_alongside_a_match():
    out=pds.search({1:inv(host_env(),wl_env(accessible=False))},'requests')
    assert state(out,'1')['state']=='found' and state(out,'1')['matches']==1
    assert reasons(out,'1')==[(f'workload:docker:{CID}:site','inaccessible')]


def test_server_with_no_environments_is_unknown():
    out=pds.search({1:inv()},'requests')
    assert reasons(out,'1')==[(None,'no_environments')] and state(out,'1')['state']=='unknown'


def test_environment_limit_truncation_makes_the_server_unknown():
    envs=[host_env(id=f'e{i}',distributions=[IDNA]) for i in range(pdi.MAX_ENVIRONMENTS+1)]
    out=pds.search({1:current(inv(*envs))},'requests')
    assert state(out,'1')['state']=='unknown' and (None,'environments_truncated') in reasons(out,'1')


def test_truncation_without_a_truncated_environment_is_treated_as_lost_environments():
    inventory={**current(inv(host_env(distributions=[IDNA]))),'truncated':True,'gaps':[]}
    assert reasons(pds.search({1:inventory},'requests'),'1')==[(None,'environments_truncated')]


def test_conflicting_versions_of_the_queried_name_are_unknown():
    inventory=inv(host_env(distributions=[REQ,IDNA,{**REQ,'version':'2.32.3'}]))
    for shape in (legacy(inventory),inventory):
        out=pds.search({1:shape},'requests')
        assert state(out,'1')['state']=='unknown' and ('host:system','conflict') in reasons(out,'1')


def test_skipped_records_with_per_environment_counts_only_affect_that_environment():
    inventory=inv(host_env(distributions=[{**REQ,'version':'2.31.0 bad'},IDNA]),wl_env(distributions=[IDNA]))
    if not all('rejected' in e for e in inventory['environments']):
        # Simulate #2586's additive count on a main that predates it.
        inventory={**inventory,'environments':[{**e,'rejected':1 if e['key']=='host:system' else 0}
                                                for e in inventory['environments']]}
    out=pds.search({1:inventory},'requests')
    assert state(out,'1')['state']=='unknown' and reasons(out,'1')==[('host:system','skipped_records')]


def test_legacy_inventory_with_skipped_records_is_conservatively_unknown():
    inventory=legacy(inv(host_env(distributions=[{**REQ,'version':'2.31.0 bad'},IDNA]),wl_env(distributions=[IDNA])))
    out=pds.search({1:inventory},'requests')
    assert state(out,'1')['state']=='unknown' and reasons(out,'1')==[(None,'records_skipped')]
    clean=legacy(inv(host_env(distributions=[IDNA])))
    assert state(pds.search({1:clean},'requests'),'1')['state']=='absent'


def test_skipped_environment_records_make_the_server_unknown():
    # A duplicate environment record removes that environment from the inventory.
    inventory=current(legacy(inv(host_env(distributions=[IDNA]))))
    inventory={**inventory,'rejected':2}
    assert reasons(pds.search({1:inventory},'requests'),'1')==[(None,'environments_skipped')]


@pytest.mark.parametrize('bad',[{},[],'x',{'environments':[],'components':None},
                                {'environments':[{'key':'host:a'},{'key':'host:a'}],'components':[]},
                                {'environments':[],'components':[{'environment':'host:none','name':'requests','version':'1'}]}])
def test_malformed_inventories_are_unknown(bad):
    out=pds.search({1:bad},'requests')
    assert state(out,'1')['state']=='unknown' and reasons(out,'1')==[(None,'malformed_inventory')]


@pytest.mark.parametrize('link',[[],{},{'a':1},['host:system'],None,1])
def test_non_string_component_environment_link_marks_only_that_server_unknown(link):
    # #2624: a list or dict link raised TypeError (unhashable) at the set
    # membership check and aborted search() for every server.
    good=inv(host_env())
    bad={**good,'components':[{**good['components'][0],'environment':link}]}
    out=pds.search({'good':good,'bad':bad},'requests')
    assert state(out,'bad')['state']=='unknown' and reasons(out,'bad')==[(None,'malformed_inventory')]
    assert state(out,'good')==state(pds.search({'good':good},'requests'),'good')
    assert state(out,'good')['state']=='found'
    assert out['counts']=={'found':1,'absent':0,'unknown':1}


def test_malformed_and_duplicate_server_ids_are_skipped_with_a_gap():
    out=pds.search({1:inv(host_env()),'1':inv(host_env()),-5:inv(host_env()),'bad id':inv(host_env()),0:None},'requests')
    assert [s['server'] for s in out['servers']]==['1']
    assert any('4 server record(s)' in g for g in out['gaps'])
    out=pds.search({True:inv(host_env()),2.0:inv(host_env())},'requests')
    assert out['servers']==[] and any('2 server record(s)' in g for g in out['gaps'])


def test_fleet_and_match_bounds_are_reported(monkeypatch):
    monkeypatch.setattr(pds,'MAX_SERVERS',2);monkeypatch.setattr(pds,'MAX_MATCHES',3)
    fleet={i:inv(host_env(),wl_env()) for i in range(1,5)}
    out=pds.search(fleet,'requests')
    assert [s['server'] for s in out['servers']]==['1','2'] and len(out['matches'])==3
    assert state(out,'2')['matches']==2
    assert any('More than 2 servers' in g for g in out['gaps']) and any('More than 3 matching' in g for g in out['gaps'])


def test_output_is_deterministic_and_does_not_mutate_inputs():
    fleet={'b':inv(wl_env(),host_env()),'a':inv(host_env(accessible=False))}
    before=repr(fleet)
    first=pds.search(fleet,'requests');second=pds.search(dict(reversed(list(fleet.items()))),'requests')
    assert first==second and repr(fleet)==before and [s['server'] for s in first['servers']]==['a','b']


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(pds.__file__).read_text())
    imported={a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imported|={n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert imported<= {'re','app'}
    froms={n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert froms=={'app.python_dependency_inventory'}
