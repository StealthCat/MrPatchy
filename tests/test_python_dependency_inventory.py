import ast
import pathlib

import pytest

from app import python_dependency_inventory as pdi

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


def inv(*envs,collected_at=1765300000):
    return pdi.normalize({'collected_at':collected_at,'environments':list(envs)})


def test_host_and_workload_attribution_keep_identical_packages_distinct():
    out=inv(host_env(),wl_env(),wl_env(cid=CID2))
    keys=[c['key'] for c in out['components']]
    assert keys==['host:system|requests',f'workload:docker:{CID}:site|requests',f'workload:docker:{CID2}:site|requests']
    host,first,_=out['components']
    assert host['scope']=='host' and host['workload'] is None and host['installer']=='pip'
    assert first['scope']=='workload' and first['workload']==f'docker:{CID}' and first['installer'] is None
    assert all(c['ecosystem']=='pypi' and c['purl']=='pkg:pypi/requests@2.31.0' for c in out['components'])
    assert [e['components'] for e in out['environments']]==[1,1,1]
    assert out['rejected']==0 and not out['truncated'] and out['collected_at']==1765300000


@pytest.mark.parametrize('raw,expected',[
    ('Flask','flask'),('zope.interface','zope-interface'),('Foo__Bar-.baz','foo-bar-baz'),('a','a'),('X1','x1'),
])
def test_pep503_normalisation(raw,expected):
    assert pdi.normalize_name(raw)==expected


@pytest.mark.parametrize('raw',['','-lead','trail-','has space','ünïcode','a/b','x'*300,None,1,['a'],{'a':1},True])
def test_invalid_names_are_refused(raw):
    assert pdi.normalize_name(raw) is None


def test_normalised_names_collapse_exact_duplicates():
    dists=[{'name':'Zope.Interface','version':'6.0','format':'dist-info'},
           {'name':'zope_interface','version':'6.0','format':'dist-info'}]
    out=inv(host_env(distributions=dists))
    assert [c['name'] for c in out['components']]==['zope-interface'] and out['rejected']==0 and out['conflicts']==[]


@pytest.mark.parametrize('second',[
    {'name':'requests','version':'2.32.0','format':'dist-info'},
    {'name':'Requests','version':'2.32.0','format':'egg-info'},
])
def test_conflicting_versions_in_one_environment_are_rejected_not_resolved(second):
    dists=[{'name':'requests','version':'2.31.0','format':'dist-info'},second,
           {'name':'requests','version':'2.31.0','format':'dist-info'},{'name':'idna','version':'3.6','format':'dist-info'}]
    out=inv(host_env(distributions=dists))
    assert [c['name'] for c in out['components']]==['idna']
    assert out['conflicts']==['host:system|requests'] and out['rejected']==3
    assert any('conflicting versions' in g for g in out['gaps'])


@pytest.mark.parametrize('dist',[
    'requests',None,[],{'name':'requests'},{'name':'requests','version':'2.0','format':'wheel'},
    {'name':'requests','version':'','format':'dist-info'},{'name':'requests','version':'1 2','format':'dist-info'},
    {'name':'requests','version':'1.0\n','format':'dist-info'},{'name':'requests','version':'9'*200,'format':'dist-info'},
    {'name':'requests','version':2,'format':'dist-info'},{'name':['requests'],'version':'1','format':'dist-info'},
    {'name':'requests','version':'1','format':['dist-info']},
])
def test_malformed_distributions_are_counted_and_skipped(dist):
    out=inv(host_env(distributions=[dist,{'name':'idna','version':'3.6','format':'dist-info'}]))
    assert [c['name'] for c in out['components']]==['idna'] and out['rejected']==1
    assert any('1 malformed or conflicting distribution' in g for g in out['gaps'])


def test_untrusted_installer_text_is_dropped_but_component_kept():
    out=inv(host_env(distributions=[{'name':'six','version':'1.16.0','format':'dist-info','installer':'pip; rm -rf'}]))
    assert out['components'][0]['installer'] is None and out['rejected']==0


@pytest.mark.parametrize('over',[
    {'id':''},{'id':'bad id'},{'id':['x']},{'scope':'image'},{'scope':None},{'path':'relative/site-packages'},
    {'path':'/usr/../etc'},{'path':'/usr//lib'},{'path':'/usr/lib/'},{'path':'/'+'a'*1100},{'path':['/usr']},
    {'accessible':'yes'},{'accessible':None},{'runtime':'docker'},
])
def test_malformed_host_environments_are_rejected(over):
    out=inv(host_env(**over))
    assert out['environments']==[] and out['components']==[] and out['rejected']==1
    assert any('No Python environment was reported' in g for g in out['gaps'])


@pytest.mark.parametrize('over',[
    {'runtime':'lxc'},{'runtime':['docker']},{'runtime':None},{'container_id':'XYZ'},{'container_id':'abc'},
    {'container_id':['a'*64]},{'container_id':None},
])
def test_unattributable_workload_environments_are_rejected(over):
    out=inv(wl_env(**over))
    assert out['environments']==[] and out['components']==[] and out['rejected']==1


@pytest.mark.parametrize('report',[None,[],'x',{'environments':'x'},{'environments':None},{}])
def test_malformed_reports_yield_empty_inventory_with_gaps(report):
    out=pdi.normalize(report)
    assert out['components']==[] and out['environments']==[] and out['collected_at'] is None
    assert any('Collection time is unknown' in g for g in out['gaps'])
    assert any('unknown, not absent' in g for g in out['gaps'])


@pytest.mark.parametrize('value',[None,0,-1,True,'1765300000',1.5,2**41])
def test_invalid_collection_time_is_a_gap(value):
    out=inv(host_env(),collected_at=value)
    assert out['collected_at'] is None and any('Collection time is unknown' in g for g in out['gaps'])
    assert len(out['components'])==1


def test_inaccessible_environment_never_yields_components():
    out=inv(host_env(accessible=False))
    assert out['components']==[] and out['environments'][0]['status']=='inaccessible'
    assert any('was not accessible' in g for g in out['gaps'])


@pytest.mark.parametrize('dists',[None,'x',{'a':1}])
def test_accessible_environment_without_a_list_is_unreadable(dists):
    out=inv(host_env(distributions=dists))
    assert out['components']==[] and out['environments'][0]['status']=='unreadable'
    assert any('no readable distribution list' in g for g in out['gaps'])


def test_empty_list_is_a_genuinely_empty_environment():
    out=inv(host_env(distributions=[]))
    assert out['components']==[] and out['environments'][0]['status']=='accessible'
    assert not any(out['environments'][0]['path'] in g for g in out['gaps'])


def test_duplicate_environment_reports_are_rejected_with_their_components():
    out=inv(host_env(),wl_env(),host_env(distributions=[{'name':'idna','version':'3.6','format':'dist-info'}]),host_env())
    assert [e['key'] for e in out['environments']]==[f'workload:docker:{CID}:site']
    assert [c['environment'] for c in out['components']]==[f'workload:docker:{CID}:site']
    assert out['rejected']==3


def test_distribution_bound_truncates_and_reports():
    dists=[{'name':f'p{i}','version':'1','format':'dist-info'} for i in range(pdi.MAX_DISTRIBUTIONS+5)]
    out=inv(host_env(distributions=dists))
    assert len(out['components'])==pdi.MAX_DISTRIBUTIONS and out['truncated'] and out['environments'][0]['truncated']
    assert any('is incomplete' in g for g in out['gaps'])


def test_environment_bound_truncates_and_reports():
    envs=[host_env(id=f'e{i}',distributions=[]) for i in range(pdi.MAX_ENVIRONMENTS+1)]
    out=inv(*envs)
    assert len(out['environments'])==pdi.MAX_ENVIRONMENTS and out['truncated']
    assert any(f'More than {pdi.MAX_ENVIRONMENTS} environments' in g for g in out['gaps'])


def test_standing_gaps_always_present():
    out=inv(host_env())
    for gap in pdi.GAPS:assert gap in out['gaps']


def test_compare_reports_added_removed_and_changed():
    before=inv(host_env(distributions=[{'name':'requests','version':'2.31.0','format':'dist-info'},
                                       {'name':'six','version':'1.16.0','format':'dist-info'}]))
    after=inv(host_env(distributions=[{'name':'requests','version':'2.32.3','format':'dist-info'},
                                      {'name':'idna','version':'3.6','format':'dist-info'}]))
    diff=pdi.compare(before,after)
    assert diff=={'added':['host:system|idna'],'removed':['host:system|six'],
                  'changed':['host:system|requests'],'unknown_environments':[]}


def test_compare_never_reports_an_unreadable_environment_as_removed():
    before=inv(host_env(),wl_env())
    after=inv(host_env(accessible=False),wl_env(distributions=[]))
    diff=pdi.compare(before,after)
    assert diff['removed']==[f'workload:docker:{CID}:site|requests'] and diff['added']==[]
    assert diff['unknown_environments']==['host:system']
    truncated=inv(host_env(distributions=[{'name':f'p{i}','version':'1','format':'dist-info'} for i in range(pdi.MAX_DISTRIBUTIONS+1)]))
    assert pdi.compare(before,truncated)['removed']==[] and pdi.compare(before,truncated)['unknown_environments']==['host:system',f'workload:docker:{CID}:site']


REQ={'name':'requests','version':'2.31.0','format':'dist-info'}
IDNA={'name':'idna','version':'3.6','format':'dist-info'}
# Debian/Ubuntu python3-cryptography ships both cryptography-41.0.7.dist-info and
# cryptography.egg-info (Version 41.0.7) in /usr/lib/python3/dist-packages (#2603).
CRYPTO_DIST={'name':'cryptography','version':'41.0.7','format':'dist-info','installer':'debian'}
CRYPTO_EGG={'name':'cryptography','version':'41.0.7','format':'egg-info'}


@pytest.mark.parametrize('pair',[[CRYPTO_DIST,CRYPTO_EGG],[CRYPTO_EGG,CRYPTO_DIST],
                                 [CRYPTO_EGG,CRYPTO_DIST,CRYPTO_EGG,CRYPTO_DIST]])
def test_same_version_dist_info_and_egg_info_are_one_component(pair):
    out=inv(host_env(distributions=[IDNA,*pair]))
    assert [c['key'] for c in out['components']]==['host:system|cryptography','host:system|idna']
    crypto=out['components'][0]
    # The dist-info record is kept deterministically, whatever the report order.
    assert crypto['format']=='dist-info' and crypto['installer']=='debian' and crypto['purl']=='pkg:pypi/cryptography@41.0.7'
    assert out['conflicts']==[] and out['rejected']==0 and out['environments'][0]['rejected']==0
    assert not any('conflicting' in g or 'skipped' in g for g in out['gaps'])


def test_same_version_egg_info_pair_alone_is_one_component():
    eggs=[CRYPTO_EGG,{'name':'Cryptography','version':'41.0.7','format':'egg-info','installer':'pip'}]
    out=inv(host_env(distributions=eggs))
    assert [(c['format'],c['installer']) for c in out['components']]==[('egg-info',None)]
    assert out['rejected']==0 and out['conflicts']==[]


@pytest.mark.parametrize('third',[
    {'name':'cryptography','version':'42.0.5','format':'dist-info'},
    {'name':'cryptography','version':'42.0.5','format':'egg-info'},
])
def test_a_different_version_after_a_same_version_pair_is_still_a_conflict(third):
    for dists in ([CRYPTO_DIST,CRYPTO_EGG,third],[third,CRYPTO_EGG,CRYPTO_DIST]):
        out=inv(host_env(distributions=[*dists,IDNA]))
        assert [c['name'] for c in out['components']]==['idna']
        assert out['conflicts']==['host:system|cryptography'] and out['rejected']>=2
        assert any('conflicting versions' in g for g in out['gaps'])


def test_compare_keeps_a_same_version_pair_environment_comparable():
    before=inv(host_env(distributions=[CRYPTO_DIST,CRYPTO_EGG,REQ]))
    after=inv(host_env(distributions=[CRYPTO_EGG,CRYPTO_DIST,{**REQ,'version':'2.32.3'},IDNA]))
    assert pdi.compare(before,after)=={'added':['host:system|idna'],'removed':[],
                                       'changed':['host:system|requests'],'unknown_environments':[]}
    upgraded=inv(host_env(distributions=[{**CRYPTO_DIST,'version':'42.0.5'},{**CRYPTO_EGG,'version':'42.0.5'},REQ]))
    assert pdi.compare(before,upgraded)['changed']==['host:system|cryptography']


@pytest.mark.parametrize('skipped',[
    [REQ,IDNA,{'name':'requests','version':'2.32.3','format':'dist-info'}],  # conflicting versions of one name
    [{'name':'requests','version':'2.31.0 bad','format':'dist-info'},IDNA],   # malformed version
    [{'name':'requests','version':'2.31.0','format':'wheel'},IDNA],           # unsupported format
    ['requests',IDNA],                                                        # not a record
])
def test_compare_never_reports_a_skipped_package_as_removed_or_added(skipped):
    clean=inv(host_env(distributions=[REQ,IDNA]),wl_env())
    partial=inv(host_env(distributions=skipped),wl_env())
    assert partial['environments'][0]['rejected']>0 and partial['environments'][1]['rejected']==0
    for diff in (pdi.compare(clean,partial),pdi.compare(partial,clean)):
        # The other environment is still compared; the incomplete one is unknown.
        assert diff=={'added':[],'removed':[],'changed':[],'unknown_environments':['host:system']}


def test_skipped_records_in_one_environment_do_not_hide_changes_in_another():
    before=inv(host_env(distributions=[REQ,{'name':'bad name!','version':'1','format':'dist-info'}]),wl_env())
    after=inv(host_env(distributions=[REQ]),wl_env(distributions=[IDNA]))
    diff=pdi.compare(before,after)
    assert diff['added']==[f'workload:docker:{CID}:site|idna'] and diff['removed']==[f'workload:docker:{CID}:site|requests']
    assert diff['unknown_environments']==['host:system']


def test_every_environment_records_its_skipped_record_count():
    out=inv(host_env(distributions=[REQ,REQ,IDNA]),wl_env(accessible=False),
            {**host_env(id='other'),'distributions':None})
    assert {e['key']:e['rejected'] for e in out['environments']}=={'host:system':0,'host:other':0,f'workload:docker:{CID}:site':0}
    assert out['rejected']==0


def test_replaced_container_is_a_different_environment():
    diff=pdi.compare(inv(wl_env()),inv(wl_env(cid=CID2)))
    assert diff['added']==[] and diff['removed']==[] and diff['unknown_environments']==sorted([f'workload:docker:{CID}:site',f'workload:docker:{CID2}:site'])


def test_module_is_pure_stdlib_only():
    tree=ast.parse(pathlib.Path(pdi.__file__).read_text())
    imported=set()
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):imported.update(a.name for a in node.names)
        elif isinstance(node,ast.ImportFrom):imported.add(node.module)
    assert imported<={'re','app.workload_inventory'}
    wi=ast.parse(pathlib.Path(pdi.__file__).with_name('workload_inventory.py').read_text())
    assert {a.name for n in ast.walk(wi) if isinstance(n,ast.Import) for a in n.names}<={'re'}
    assert not [n for n in ast.walk(wi) if isinstance(n,ast.ImportFrom)]
