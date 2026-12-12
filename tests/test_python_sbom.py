import ast
import json
import pathlib

import pytest

from app import python_dependency_inventory as pdi
from app import python_sbom as ps

CID='a'*64
CID2='b'*64


def host_env(**over):
    env={'id':'system','scope':'host','path':'/usr/lib/python3/dist-packages','accessible':True,
         'distributions':[{'name':'requests','version':'2.31.0','format':'dist-info','installer':'pip'}]}
    env.update(over);return env


def wl_env(cid=CID,**over):
    env={'id':'site','scope':'workload','runtime':'docker','container_id':cid,
         'path':'/usr/local/lib/python3.12/site-packages','accessible':True,
         'distributions':[{'name':'requests','version':'2.31.0','format':'dist-info'}]}
    env.update(over);return env


def export(*envs):
    return ps.export(pdi.normalize({'collected_at':1765300000,'environments':list(envs)}))


def by_ref(out):
    return {c['bom-ref']:c for c in out['bom']['components']}


def composition(out,aggregate):
    return [c for c in out['bom']['compositions'] if c['aggregate']==aggregate]


def assemblies(out,aggregate):
    return sorted(r for c in composition(out,aggregate) for r in c.get('assemblies',[]))


def test_identical_packages_in_distinct_instances_stay_distinct():
    out=export(host_env(),wl_env(),wl_env(cid=CID2))
    libs=[c for c in out['bom']['components'] if c['type']=='library']
    assert [c['bom-ref'] for c in libs]==['mrpatchy:pypi:host:system|requests',
                                         f'mrpatchy:pypi:workload:docker:{CID}:site|requests',
                                         f'mrpatchy:pypi:workload:docker:{CID2}:site|requests']
    assert {c['purl'] for c in libs}=={'pkg:pypi/requests@2.31.0'}
    refs=[c['bom-ref'] for c in out['bom']['components']]
    assert len(refs)==len(set(refs))==6
    assert out['counts']=={'environments':3,'components':3,'skipped':0,'complete':3,'incomplete':0,'unknown':0}


def test_each_environment_depends_on_exactly_its_own_components():
    two=[{'name':'Flask','version':'3.0.0','format':'dist-info'},{'name':'requests','version':'2.31.0','format':'dist-info'}]
    out=export(host_env(distributions=two),wl_env())
    deps={d['ref']:d['dependsOn'] for d in out['bom']['dependencies']}
    assert deps=={'mrpatchy:pypi-env:host:system':['mrpatchy:pypi:host:system|flask','mrpatchy:pypi:host:system|requests'],
                  f'mrpatchy:pypi-env:workload:docker:{CID}:site':[f'mrpatchy:pypi:workload:docker:{CID}:site|requests']}
    every=set(by_ref(out))
    assert all(r in every for d in out['bom']['dependencies'] for r in [d['ref'],*d['dependsOn']])


def test_environment_and_library_properties():
    out=export(host_env(),wl_env())
    comps=by_ref(out)
    host=comps['mrpatchy:pypi-env:host:system']
    assert host['type']=='platform' and host['name']=='/usr/lib/python3/dist-packages'
    props={p['name']:p['value'] for p in host['properties']}
    assert props=={'mrpatchy:ecosystem':'pypi','mrpatchy:scope':'host','mrpatchy:path':'/usr/lib/python3/dist-packages',
                   'mrpatchy:status':'accessible'}
    wl=comps[f'mrpatchy:pypi-env:workload:docker:{CID}:site']
    assert {p['name']:p['value'] for p in wl['properties']}['mrpatchy:workload']==f'docker:{CID}'
    lib=comps['mrpatchy:pypi:host:system|requests']
    lprops={p['name']:p['value'] for p in lib['properties']}
    assert lprops=={'mrpatchy:environment':'host:system','mrpatchy:format':'dist-info','mrpatchy:installer':'pip',
                    'mrpatchy:reported_name':'requests'}
    assert all(isinstance(p['value'],str) for c in out['bom']['components'] for p in c['properties'])


@pytest.mark.parametrize('name,version,expected',[
    ('requests','2.31.0','pkg:pypi/requests@2.31.0'),
    ('torch','2.1.0+cu121','pkg:pypi/torch@2.1.0%2Bcu121'),
    ('foo','1!2.0','pkg:pypi/foo@1%212.0'),
    ('zope-interface','6.0','pkg:pypi/zope-interface@6.0'),
])
def test_purl_percent_encodes_the_version(name,version,expected):
    assert ps.purl(name,version)==expected


def test_exported_purl_is_encoded_even_though_the_inventory_purl_is_raw():
    out=export(host_env(distributions=[{'name':'Torch','version':'2.1.0+cu121','format':'dist-info'}]))
    lib=by_ref(out)['mrpatchy:pypi:host:system|torch']
    assert lib['purl']=='pkg:pypi/torch@2.1.0%2Bcu121' and lib['version']=='2.1.0+cu121'


def test_compositions_for_each_environment_status():
    out=export(host_env(),
               wl_env(accessible=False),
               wl_env(cid=CID2,distributions='not a list'))
    assert assemblies(out,'complete')==['mrpatchy:pypi-env:host:system']
    assert assemblies(out,'unknown')==[f'mrpatchy:pypi-env:workload:docker:{CID}:site',
                                       f'mrpatchy:pypi-env:workload:docker:{CID2}:site']
    assert assemblies(out,'incomplete')==[]
    deps={d['ref']:d['dependsOn'] for d in out['bom']['dependencies']}
    assert deps[f'mrpatchy:pypi-env:workload:docker:{CID}:site']==[]
    statuses={c['bom-ref']:{p['name']:p['value'] for p in c['properties']}['mrpatchy:status']
              for c in out['bom']['components'] if c['type']=='platform'}
    assert sorted(statuses.values())==['accessible','inaccessible','unreadable']


def test_package_relationships_are_unknown_not_empty_and_complete():
    out=export(host_env())
    lib_comps=composition(out,'unknown')
    assert lib_comps==[{'aggregate':'unknown','dependencies':['mrpatchy:pypi:host:system|requests']}]
    assert not any(d['ref'].startswith('mrpatchy:pypi:') for d in out['bom']['dependencies'])
    assert ps.GAPS[0] in out['gaps']


def test_truncated_environment_is_incomplete(monkeypatch):
    monkeypatch.setattr(pdi,'MAX_DISTRIBUTIONS',1)
    two=[{'name':'a','version':'1','format':'dist-info'},{'name':'b','version':'1','format':'dist-info'}]
    out=export(host_env(distributions=two),wl_env())
    assert assemblies(out,'incomplete')==['mrpatchy:pypi-env:host:system']
    assert assemblies(out,'complete')==[f'mrpatchy:pypi-env:workload:docker:{CID}:site']


def test_conflicting_versions_make_only_that_environment_incomplete_when_nothing_else_is_rejected():
    inv=pdi.normalize({'environments':[host_env(),wl_env()]})
    inv['conflicts']=['host:system|flask'];inv['rejected']=0
    out=ps.export(inv)
    assert assemblies(out,'incomplete')==['mrpatchy:pypi-env:host:system']
    assert assemblies(out,'complete')==[f'mrpatchy:pypi-env:workload:docker:{CID}:site']


def test_real_conflict_from_the_inventory_downgrades_coverage():
    dists=[{'name':'flask','version':'3.0.0','format':'dist-info'},{'name':'Flask','version':'2.0.0','format':'dist-info'}]
    out=export(host_env(distributions=dists))
    assert assemblies(out,'complete')==[] and assemblies(out,'incomplete')==['mrpatchy:pypi-env:host:system']
    assert not any(c['type']=='library' for c in out['bom']['components'])
    assert any('conflicting versions' in g for g in out['gaps'])


def test_unattributable_rejections_downgrade_every_accessible_environment():
    bad=[{'name':'requests','version':'2.31.0','format':'dist-info'},{'name':'bad name','version':'1','format':'dist-info'}]
    out=export(host_env(distributions=bad),wl_env(),wl_env(cid=CID2,accessible=False))
    assert assemblies(out,'complete')==[]
    assert assemblies(out,'incomplete')==['mrpatchy:pypi-env:host:system',f'mrpatchy:pypi-env:workload:docker:{CID}:site']
    assert assemblies(out,'unknown')==[f'mrpatchy:pypi-env:workload:docker:{CID2}:site']


def test_missing_rejected_count_is_not_treated_as_complete():
    inv=pdi.normalize({'environments':[host_env()]});del inv['rejected']
    out=ps.export(inv)
    assert assemblies(out,'complete')==[] and assemblies(out,'incomplete')==['mrpatchy:pypi-env:host:system']
    assert any('rejected-record count' in g for g in out['gaps'])


def test_inventory_gaps_are_carried_over_once():
    inv=pdi.normalize({'environments':[host_env(),wl_env(accessible=False)]})
    out=ps.export(inv)
    for gap in inv['gaps']:assert out['gaps'].count(gap)==1
    assert out['gaps'][0]==ps.GAPS[0]


@pytest.mark.parametrize('inventory',[None,[],'x',1,{},{'environments':'x','components':{}},{'environments':[None,1,'x']}])
def test_malformed_or_empty_inventory_gives_an_empty_valid_fragment(inventory):
    out=ps.export(inventory)
    assert out['bom']['components']==[] and out['bom']['dependencies']==[] and out['bom']['compositions']==[]
    assert out['bom']['specVersion']=='1.5'
    assert any('unknown, not absent' in g for g in out['gaps'])


def test_malformed_and_unattributable_records_are_skipped_and_counted():
    inv=pdi.normalize({'environments':[host_env()]})
    good=inv['components'][0]
    inv['environments'].append(dict(inv['environments'][0]))  # duplicate environment
    inv['environments'].append({'key':'host:x|y','path':'/p','status':'accessible','scope':'host'})
    inv['environments'].append({'key':'host:z','path':'relative','status':'accessible','scope':'host'})
    inv['environments'].append({'key':'host:w','path':'/p','status':'weird','scope':'host'})
    inv['components']+= [dict(good),                                   # duplicate component
                         dict(good,key='host:nowhere|requests',environment='host:nowhere'),
                         dict(good,key='host:system|other'),           # key does not match name
                         dict(good,version=''),
                         dict(good,name=None),
                         'junk']
    out=ps.export(inv)
    assert out['counts']['skipped']==12 and out['counts']['components']==0 and out['counts']['environments']==0
    assert out['bom']['components']==[] and out['bom']['compositions']==[]
    assert any('12 malformed' in g for g in out['gaps'])


def test_malformed_records_beside_a_valid_environment_are_skipped_and_counted():
    inv=pdi.normalize({'environments':[host_env()]})
    good=inv['components'][0]
    inv['environments'].append({'key':'host:z','path':'relative','status':'accessible','scope':'host'})
    inv['components']+= [dict(good),dict(good,version=''),'junk']
    out=ps.export(inv)
    assert out['counts']['skipped']==4 and out['counts']['components']==1 and out['counts']['environments']==1
    assert assemblies(out,'incomplete')==['mrpatchy:pypi-env:host:system']


def test_duplicate_environment_keys_drop_both_copies():
    inv=pdi.normalize({'environments':[host_env(),wl_env()]})
    inv['environments'].append(dict(inv['environments'][0],path='/elsewhere'))
    inv['environments'].append(dict(inv['environments'][0],path='/third'))
    out=ps.export(inv)
    assert [c['bom-ref'] for c in out['bom']['components'] if c['type']=='platform']==[f'mrpatchy:pypi-env:workload:docker:{CID}:site']
    assert out['counts']['skipped']==4  # two dropped copies, a third copy and the orphaned host component
    assert assemblies(out,'incomplete')==[f'mrpatchy:pypi-env:workload:docker:{CID}:site']


def test_component_in_an_inaccessible_environment_is_never_exported():
    inv=pdi.normalize({'environments':[host_env(accessible=False)]})
    inv['components']=[{'key':'host:system|requests','environment':'host:system','name':'requests','version':'1'}]
    out=ps.export(inv)
    assert not any(c['type']=='library' for c in out['bom']['components']) and out['counts']['skipped']==1


def test_output_is_deterministic_and_json_serialisable():
    envs=[wl_env(cid=CID2),host_env(),wl_env()]
    first=export(*envs);second=export(*reversed(envs))
    assert first==second
    assert json.loads(json.dumps(first))==first


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(ps.__file__).read_text())
    imported={a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imported|={n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert imported<={'re','urllib'}
    names={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}|{n.attr for n in ast.walk(tree) if isinstance(n,ast.Attribute)}
    assert not names&{'open','subprocess','system','eval','exec','urlopen','socket'}
