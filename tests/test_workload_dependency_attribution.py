import ast
import pathlib

import pytest

from app import python_dependency_inventory as pdi
from app import workload_dependency_attribution as wda
from app import workload_inventory as wi

CID='a'*64
CID2='b'*64
CID3='c'*64
DIGEST='sha256:'+'1'*64
DIGEST2='sha256:'+'2'*64


def container(cid=CID,digest=DIGEST,name='web',tag='app:1.0',runtime='docker',state='running'):
    return {'runtime':runtime,'id':cid,'name':name,'state':state,'image_digest':digest,'image_tag':tag,'pids':[100]}


def workloads(*containers,runtimes=None):
    runtimes=runtimes or {'docker':{'accessible':True},'podman':{'accessible':True}}
    return wi.normalize({'runtimes':runtimes,'containers':list(containers)})


def wl_env(cid=CID,dists=None,runtime='docker',env_id='site',**over):
    env={'id':env_id,'scope':'workload','runtime':runtime,'container_id':cid,
         'path':'/usr/local/lib/python3.12/site-packages','accessible':True,
         'distributions':dists if dists is not None else [{'name':'requests','version':'2.31.0','format':'dist-info'}]}
    env.update(over);return env


def host_env():
    return {'id':'system','scope':'host','path':'/usr/lib/python3/dist-packages','accessible':True,
            'distributions':[{'name':'requests','version':'2.25.1','format':'dist-info'}]}


def python(*envs):
    return pdi.normalize({'collected_at':1765300000,'environments':list(envs)})


def dist(name,version):
    return {'name':name,'version':version,'format':'dist-info'}


def test_two_containers_from_one_image_keep_distinct_attributions_and_a_consistent_image_view():
    out=wda.attribute(python(wl_env(),wl_env(cid=CID2)),
                      workloads(container(),container(cid=CID2,name='web2')))
    assert out['status']=='complete' and out['unattributed']==[] and out['rejected']==0
    assert [(a['workload'],a['image_digest'],a['name'],a['version']) for a in out['attributions']]==[
        (f'docker:{CID}',DIGEST,'requests','2.31.0'),(f'docker:{CID2}',DIGEST,'requests','2.31.0')]
    assert out['attributions'][0]['component']==f'workload:docker:{CID}:site|requests'
    assert out['attributions'][0]['purl']=='pkg:pypi/requests@2.31.0'
    [image]=out['images']
    assert image['digest']==DIGEST and image['tags']==['app:1.0']
    assert image['complete_workloads']==[f'docker:{CID}',f'docker:{CID2}']
    assert image['packages']==[{'name':'requests','status':'consistent','missing_from':[],
                                'versions':[{'version':'2.31.0','workloads':[f'docker:{CID}',f'docker:{CID2}']}]}]
    assert any('not from a scan of the image' in g for g in out['gaps'])


def test_containers_from_one_image_with_different_versions_are_divergent_not_resolved():
    out=wda.attribute(python(wl_env(),wl_env(cid=CID2,dists=[dist('requests','2.32.3')])),
                      workloads(container(),container(cid=CID2,name='web2')))
    [package]=out['images'][0]['packages']
    assert package['status']=='divergent'
    assert package['versions']==[{'version':'2.31.0','workloads':[f'docker:{CID}']},
                                 {'version':'2.32.3','workloads':[f'docker:{CID2}']}]
    assert out['status']=='partial'
    assert any('differ between containers' in g for g in out['gaps'])


def test_package_missing_from_one_complete_container_is_divergent():
    out=wda.attribute(python(wl_env(dists=[dist('requests','2.31.0'),dist('flask','3.0.0')]),wl_env(cid=CID2)),
                      workloads(container(),container(cid=CID2,name='web2')))
    flask,requests=out['images'][0]['packages']
    assert flask['name']=='flask' and flask['status']=='divergent' and flask['missing_from']==[f'docker:{CID2}']
    assert requests['status']=='consistent'


def test_removed_container_is_unattributed_and_never_linked_by_name_or_tag():
    # The Python report still lists CID2, but that container is gone; a new
    # container with the same name and tag must not inherit its packages.
    out=wda.attribute(python(wl_env(cid=CID2)),workloads(container(cid=CID3,name='web')))
    assert out['attributions']==[]
    assert out['unattributed']==[{'environment':f'workload:docker:{CID2}:site','workload':f'docker:{CID2}',
                                  'reason':'container_not_in_inventory'}]
    assert out['images']==[] and out['status']=='partial'
    assert any('absent from the container inventory' in g for g in out['gaps'])


def test_unread_runtime_is_a_gap_not_a_link():
    out=wda.attribute(python(wl_env(runtime='podman')),
                      workloads(container(),runtimes={'docker':{'accessible':True},'podman':{'accessible':False}}))
    assert out['unattributed'][0]['reason']=='runtime_not_read'
    assert out['status']=='partial'
    assert any('podman runtime was not read' in g for g in out['gaps'])
    # The docker container reported no Python environment: its packages are unknown.
    assert out['images']==[]


def test_unread_runtime_without_python_reports_still_prevents_a_complete_status():
    out=wda.attribute(python(wl_env()),
                      workloads(container(),runtimes={'docker':{'accessible':True},'podman':{'accessible':False}}))
    assert out['unattributed']==[] and out['images'][0]['packages'][0]['status']=='consistent'
    assert out['status']=='partial'
    assert any('podman runtime was not read' in g for g in out['gaps'])


def test_unreadable_and_inaccessible_environments_make_the_image_partial():
    out=wda.attribute(python(wl_env(),wl_env(cid=CID2,distributions=None)),
                      workloads(container(),container(cid=CID2,name='web2')))
    [image]=out['images']
    assert image['incomplete_workloads']==[f'docker:{CID2}'] and image['complete_workloads']==[f'docker:{CID}']
    assert image['packages'][0]['status']=='partial'
    assert out['status']=='partial' and any('is incomplete' in g for g in out['gaps'])
    inaccessible=wda.attribute(python(wl_env(),wl_env(cid=CID2,accessible=False)),
                               workloads(container(),container(cid=CID2,name='web2')))
    assert inaccessible['images'][0]['packages'][0]['status']=='partial'


def test_incomplete_container_reporting_a_different_version_is_still_divergent():
    partial=wl_env(cid=CID2,dists=[dist('requests','2.32.3'),{'name':'bad name'}])
    out=wda.attribute(python(wl_env(),partial),workloads(container(),container(cid=CID2,name='web2')))
    [package]=out['images'][0]['packages']
    assert package['status']=='divergent'


def test_container_without_a_reported_environment_is_unreported():
    out=wda.attribute(python(wl_env()),workloads(container(),container(cid=CID2,name='web2')))
    [image]=out['images']
    assert image['unreported_workloads']==[f'docker:{CID2}']
    assert image['packages'][0]['status']=='partial' and out['status']=='partial'
    assert any('reported no Python environment' in g for g in out['gaps'])


def test_host_environments_are_counted_but_never_attributed():
    out=wda.attribute(python(host_env(),wl_env()),workloads(container()))
    assert out['host_environments']==1
    assert [a['environment'] for a in out['attributions']]==[f'workload:docker:{CID}:site']
    assert out['status']=='complete'


def test_tag_movement_keeps_attribution_on_the_digest():
    out=wda.attribute(python(wl_env(),wl_env(cid=CID2,dists=[dist('requests','2.32.3')])),
                      workloads(container(),container(cid=CID2,name='web2',digest=DIGEST2)))
    # One tag now points at two digests; each container stays on its own digest.
    assert [(i['digest'],i['tags']) for i in out['images']]==[(DIGEST,['app:1.0']),(DIGEST2,['app:1.0'])]
    assert [(a['image_digest'],a['version']) for a in out['attributions']]==[(DIGEST,'2.31.0'),(DIGEST2,'2.32.3')]
    assert all(p['status']=='consistent' for i in out['images'] for p in i['packages'])


def test_truncated_or_rejected_inputs_prevent_a_complete_status():
    python_inv=python(wl_env())
    container_inv=workloads(container(),'not a container')
    out=wda.attribute(python_inv,container_inv)
    assert out['status']=='partial' and any('container inventory skipped' in g for g in out['gaps'])


@pytest.mark.parametrize('python_inv,container_inv',[
    (None,None),('x',{}),({},{}),({'environments':'x','components':[]},{'workloads':[],'images':[],'runtimes':{}}),
    ({'environments':[],'components':[]},{'workloads':[],'images':[],'runtimes':'x'}),
])
def test_malformed_inputs_are_unknown_not_empty(python_inv,container_inv):
    out=wda.attribute(python_inv,container_inv)
    assert out['status']=='unknown' and out['attributions']==[] and out['images']==[]
    assert wda.UNKNOWN_GAP in out['gaps']


def test_malformed_records_inside_inventories_are_skipped_and_counted():
    python_inv=python(wl_env())
    python_inv['environments'].append({'key':5})
    python_inv['components'].append({'environment':f'workload:docker:{CID}:site','scope':'workload','name':None})
    container_inv=workloads(container())
    container_inv['workloads'].append({'key':'docker:x','runtime':'lxc','image_digest':DIGEST})
    out=wda.attribute(python_inv,container_inv)
    assert out['rejected']==3 and out['status']=='partial'
    assert len(out['attributions'])==1


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(wda.__file__).read_text())
    imported={a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imported|={n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.ImportFrom) and n.module}
    assert imported<={'app'}
    names={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}
    assert not names&{'open','exec','eval','subprocess','__import__'}
