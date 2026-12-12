"""CycloneDX export contract for container workloads (issue #2595, part of #336)."""
import ast
import copy
import json
import pathlib

import pytest

from app import workload_inventory as wi
from app import workload_sbom as ws

D1='sha256:'+'a'*64
D2='sha256:'+'b'*64
C1='1'*12
C2='2'*12


def c(cid=C1,name='web',digest=D1,tag='nginx:1',state='running',runtime='docker'):
    return {'runtime':runtime,'id':cid,'name':name,'image_digest':digest,'image_tag':tag,'state':state,'pids':[10]}


def report(*containers,docker=True,podman=False):
    runtimes={}
    if docker is not None:runtimes['docker']={'accessible':docker}
    if podman is not None:runtimes['podman']={'accessible':podman}
    return {'runtimes':runtimes,'containers':list(containers)}


def export(*containers,**kw):
    return ws.export(wi.normalize(report(*containers,**kw)))


def by_ref(result):
    return {comp['bom-ref']:comp for comp in result['bom']['components']}


def deps(result):
    return {d['ref']:d['dependsOn'] for d in result['bom']['dependencies']}


def aggregate(result,ref):
    found=[comp['aggregate'] for comp in result['bom']['compositions'] if ref in comp['dependencies']]
    assert len(found)==1,(ref,found)
    return found[0]


def props(component):
    return [(p['name'],p['value']) for p in component['properties']]


DOCKER=ws.RUNTIME_REF_PREFIX+'docker'
PODMAN=ws.RUNTIME_REF_PREFIX+'podman'
IMAGE1=ws.IMAGE_REF_PREFIX+D1
IMAGE2=ws.IMAGE_REF_PREFIX+D2
W1=ws.WORKLOAD_REF_PREFIX+'docker:'+C1
W2=ws.WORKLOAD_REF_PREFIX+'docker:'+C2


def test_two_workloads_from_one_image_stay_distinct_and_share_one_image_component():
    result=export(c(C1,'a'),c(C2,'b'))
    refs=by_ref(result)
    assert [r for r in refs if r.startswith(ws.IMAGE_REF_PREFIX)]==[IMAGE1]
    assert refs[W1]['type']==refs[W2]['type']=='container'
    assert deps(result)[W1]==deps(result)[W2]==[IMAGE1]
    assert deps(result)[DOCKER]==[W1,W2]
    assert result['counts']=={'runtimes':2,'workloads':2,'images':1,'skipped':0}
    assert len(refs)==len(result['bom']['components'])


def test_image_is_keyed_by_digest_with_hash_and_tags_only_as_properties():
    image=by_ref(export(c()))[IMAGE1]
    assert image['name']==D1 and 'version' not in image and 'purl' not in image
    assert image['hashes']==[{'alg':'SHA-256','content':'a'*64}]
    assert ('mrpatchy:image-tag','nginx:1') in props(image)


def test_moved_tag_never_merges_two_digests():
    result=export(c(C1,'a',D1,'app:latest'),c(C2,'b',D2,'app:latest'))
    refs=by_ref(result)
    assert IMAGE1 in refs and IMAGE2 in refs
    assert deps(result)[W1]==[IMAGE1] and deps(result)[W2]==[IMAGE2]
    assert all(r.startswith(ws.IMAGE_REF_PREFIX+'sha256:') for r in refs if r.startswith(ws.IMAGE_REF_PREFIX))


def test_runtime_statuses_and_compositions():
    result=export(c(),docker=True,podman=False)
    assert ('mrpatchy:status','accessible') in props(by_ref(result)[DOCKER])
    assert ('mrpatchy:status','inaccessible') in props(by_ref(result)[PODMAN])
    assert aggregate(result,DOCKER)=='complete' and aggregate(result,PODMAN)=='unknown'
    assert aggregate(result,W1)=='complete'
    # Image contents are not scanned: never empty-and-complete.
    assert deps(result)[IMAGE1]==[] and aggregate(result,IMAGE1)=='unknown'
    missing=export(c(),podman=None)
    assert ('mrpatchy:status','not-reported') in props(by_ref(missing)[PODMAN])
    assert aggregate(missing,PODMAN)=='unknown'


def test_inaccessible_runtime_workloads_are_not_exported():
    result=export(c(runtime='podman'),docker=True,podman=False)
    assert result['counts']['workloads']==0
    assert deps(result)[PODMAN]==[] and aggregate(result,PODMAN)=='unknown'
    # normalize() rejected the record, so the accessible runtime is not complete either.
    assert aggregate(result,DOCKER)=='incomplete'


def test_truncation_and_rejection_downgrade_every_accessible_runtime():
    inv=wi.normalize(report(c(),c(C2,'b',runtime='podman'),podman=True))
    assert aggregate(ws.export(inv),DOCKER)=='complete'
    # An older inventory has only the combined flag, which is read conservatively.
    older={k:v for k,v in inv.items() if k not in ('workloads_truncated','incomplete_runtimes')}
    for change in ({'truncated':True},{'workloads_truncated':True},{'rejected':1},{'rejected':None},
                   {'incomplete_runtimes':'docker'}):
        result=ws.export({**older,**change})
        assert aggregate(result,DOCKER)=='incomplete' and aggregate(result,PODMAN)=='incomplete',change
    # Tag overflow alone drops no workload when a newer inventory says so.
    assert aggregate(ws.export({**inv,'truncated':True,'workloads_truncated':False}),DOCKER)=='complete'


def test_per_runtime_incomplete_listing_downgrades_only_that_runtime():
    inv=wi.normalize(report(c(),c(C2,'b',runtime='podman'),podman=True))
    result=ws.export({**inv,'incomplete_runtimes':['podman'],'workloads_truncated':False})
    assert aggregate(result,DOCKER)=='complete' and aggregate(result,PODMAN)=='incomplete'


def test_malformed_and_duplicate_workload_records_are_skipped_and_downgrade():
    inv=wi.normalize(report(c(),c(C2,'b')))
    bad=copy.deepcopy(inv)
    bad['workloads'].append('junk')
    bad['workloads'].append({**inv['workloads'][0],'image_digest':'sha256:short'})
    bad['workloads'].append({**inv['workloads'][1],'key':'docker:'+'3'*12})
    result=ws.export(bad)
    assert result['counts']['skipped']==3 and result['counts']['workloads']==2
    assert aggregate(result,DOCKER)=='incomplete'
    assert any('3 malformed' in g for g in result['gaps'])
    dup=copy.deepcopy(inv)
    dup['workloads'].append({**inv['workloads'][0],'state':'stopped'})
    result=ws.export(dup)
    assert W1 not in by_ref(result) and W2 in by_ref(result)
    assert result['counts']['skipped']==2 and aggregate(result,DOCKER)=='incomplete'


def test_invalid_tag_is_dropped_not_exported():
    inv=wi.normalize(report(c()))
    inv['workloads'][0]['image_tag']='bad tag'
    inv['images'][0]['tags']=['bad tag',7]
    image=by_ref(ws.export(inv))[IMAGE1]
    assert [p for p in props(image) if p[0]=='mrpatchy:image-tag']==[]


def test_tag_properties_are_bounded():
    inv=wi.normalize(report(c()))
    inv['images'][0]['tags']=[f'app:{n:02d}' for n in range(ws.MAX_TAGS+3)]
    result=ws.export(inv)
    assert len([p for p in props(by_ref(result)[IMAGE1]) if p[0]=='mrpatchy:image-tag'])==ws.MAX_TAGS
    assert any('tags were observed' in g for g in result['gaps'])


def test_inventory_gaps_are_carried_unchanged():
    inv=wi.normalize(report(c(),podman=None))
    result=ws.export(inv)
    assert result['gaps'][:len(inv['gaps'])]==inv['gaps']
    assert all(g in result['gaps'] for g in ws.GAPS)


@pytest.mark.parametrize('value',[None,[],'x',{},{'runtimes':'x','workloads':'y','images':5,'gaps':None},
                                  {'runtimes':{'docker':'accessible'},'workloads':[None],'images':[None]}])
def test_malformed_inventory_gives_a_valid_empty_fragment_with_a_gap(value):
    result=ws.export(value)
    assert result['counts']['workloads']==0 and result['counts']['images']==0
    assert all(comp['type']=='platform' for comp in result['bom']['components'])
    assert any('missing or malformed' in g for g in result['gaps'])
    json.loads(json.dumps(result))


def test_empty_normalised_inventory_is_valid_without_malformed_gap():
    result=ws.export(wi.normalize(report()))
    assert result['counts']['workloads']==0
    assert aggregate(result,DOCKER)=='complete' and aggregate(result,PODMAN)=='unknown'
    assert not any('missing or malformed' in g for g in result['gaps'])


def test_output_is_deterministic_and_round_trips_through_json():
    containers=[c(C2,'b',D2,'x:1'),c(C1,'a',D1,'y:2'),c('3'*12,'c',D1,'z:3',runtime='podman')]
    first=export(*containers,podman=True)
    second=export(*reversed(containers),podman=True)
    assert first==second
    assert json.loads(json.dumps(first))==first
    assert first['bom']['specVersion']=='1.5'
    refs=[comp['bom-ref'] for comp in first['bom']['components']]
    assert len(refs)==len(set(refs))
    assert {d['ref'] for d in first['bom']['dependencies']}==set(refs)
    for d in first['bom']['dependencies']:
        assert set(d['dependsOn'])<=set(refs)


def test_inventory_is_not_mutated():
    inv=wi.normalize(report(c(),c(C2,'b')))
    before=copy.deepcopy(inv)
    ws.export(inv)
    assert inv==before


def test_contract_is_pure():
    tree=ast.parse(pathlib.Path(ws.__file__).read_text())
    imported={alias.name for node in ast.walk(tree) if isinstance(node,ast.Import) for alias in node.names}
    imported|={node.module for node in ast.walk(tree) if isinstance(node,ast.ImportFrom)}
    assert imported=={'re'}
