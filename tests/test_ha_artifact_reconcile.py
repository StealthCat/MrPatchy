import ast
import pathlib

from app import ha_artifact_reconcile as rec
from app import ha_artifacts

A='a'*64
B='b'*64


def ref(artifact_id='ev-1',consumer='evidence_archive',sha256=A,size=10):
    return {'consumer':consumer,'artifact_id':artifact_id,'sha256':sha256,'size':size}


def obj(artifact_id='ev-1',consumer='evidence_archive',sha256=A,size=10,state='committed'):
    return {'consumer':consumer,'artifact_id':artifact_id,'state':state,'sha256':sha256,'size':size}


def blocking(result):
    return {c:result['counts'][c] for c in rec.BLOCKING if result['counts'][c]}


def test_matching_committed_objects_are_consistent_and_admitted():
    refs=[ref(),ref('pkg-1','vendor_packages',B,0),ref('rules.v2','yara_rules')]
    objs=[obj(),obj('pkg-1','vendor_packages',B,0),obj('rules.v2','yara_rules')]
    result=rec.reconcile(refs,objs,True)
    assert result['admit'] and result['reason']==''
    assert result['counts']['consistent']==3 and blocking(result)=={}
    assert all(v==[] for v in result['findings'].values()) and not result['truncated']


def test_empty_store_and_database_is_admitted():
    result=rec.reconcile([],[],True)
    assert result['admit'] and result['counts']==dict.fromkeys(rec.CATEGORIES,0)


def test_reference_without_object_is_missing():
    result=rec.reconcile([ref()],[],True)
    assert not result['admit'] and result['reason']==rec.DISAGREEMENT
    assert result['findings']['missing']==[{'consumer':'evidence_archive','artifact_id':'ev-1','code':'missing',
                                            'next_step':'restore_from_matching_backup'}]


def test_reference_with_only_staging_object_is_unpublished():
    result=rec.reconcile([ref()],[obj(state='staging')],True)
    assert not result['admit'] and blocking(result)=={'unpublished':1}
    assert result['findings']['unpublished'][0]['next_step']=='resume_or_restart_publication'


def test_digest_or_size_mismatch_is_corrupt():
    for changed in (obj(sha256=B),obj(size=11)):
        result=rec.reconcile([ref()],[changed],True)
        assert not result['admit'] and blocking(result)=={'corrupt':1}


def test_matching_staging_does_not_rescue_a_corrupt_committed_object():
    result=rec.reconcile([ref()],[obj(sha256=B),obj(state='staging')],True)
    assert blocking(result)=={'corrupt':1}


def test_committed_match_with_pending_republication_staging_is_consistent():
    result=rec.reconcile([ref()],[obj(),obj(sha256=B,state='staging')],True)
    assert result['admit'] and result['counts']['consistent']==1


def test_duplicate_or_contradictory_entries_are_conflicts():
    cases=[
        ([ref(),ref()],[obj()]),                 # duplicate reference
        ([ref(),ref(sha256=B)],[obj()]),         # contradictory references
        ([ref()],[obj(),obj()]),                 # two committed objects
        ([],[obj(),obj(sha256=B)]),              # two committed objects, unreferenced
    ]
    for refs,objs in cases:
        result=rec.reconcile(refs,objs,True)
        assert not result['admit'] and blocking(result)=={'conflict':1},(refs,objs)


def test_unreferenced_objects_are_advisories_that_never_block_or_delete():
    result=rec.reconcile([ref()],[obj(),obj('old'),obj('tmp',state='staging')],True)
    assert result['admit'] and result['reason']==''
    assert result['counts']['orphan']==1 and result['counts']['abandoned_staging']==1
    for finding in result['findings']['orphan']+result['findings']['abandoned_staging']:
        assert finding['next_step']=='administrator_review'
    assert not any('delete' in step for step in rec.NEXT_STEP.values())


def test_same_artifact_id_under_different_consumers_is_distinct():
    result=rec.reconcile([ref('x1','evidence_archive')],[obj('x1','yara_rules')],True)
    assert blocking(result)=={'missing':1} and result['counts']['orphan']==1


def test_incomplete_listing_fails_closed_even_when_everything_matches():
    for flag in (False,None,1,'true'):
        result=rec.reconcile([ref()],[obj()],flag)
        assert not result['admit'] and result['reason']==rec.LISTING_INCOMPLETE
        assert result['counts']['consistent']==0


def test_malformed_containers_and_limits_fail_closed():
    assert rec.reconcile(None,[],True)['reason']==rec.INVALID_INPUT
    assert rec.reconcile([],{},True)['reason']==rec.INVALID_INPUT
    big=[ref(f'e{i}') for i in range(rec.MAX_ENTRIES+1)]
    assert rec.reconcile(big,[],True)['reason']==rec.TOO_MANY_ENTRIES
    assert rec.reconcile([],big,True)['reason']==rec.TOO_MANY_ENTRIES


def test_invalid_references_and_objects_are_refused_with_their_index():
    bad_refs=[
        'nope',{**ref(),'path':'/data/x'},{k:v for k,v in ref().items() if k!='size'},
        ref('../etc'),ref('a/b'),ref('.hidden'),ref('a..b'),ref(''),ref('x'*129),ref(1),
        ref(sha256=A.upper()),ref(sha256='a'*63),ref(sha256=None),
        ref(size=-1),ref(size=True),ref(size=1.0),ref(size=2**53),
    ]
    for bad in bad_refs:
        result=rec.reconcile([ref('ok'),bad],[],True)
        assert not result['admit'] and result['reason']==rec.INVALID_REFERENCE and result['index']==1,bad
    for bad in (obj(state='published'),obj(state=None),{**ref()},obj(size='10')):
        result=rec.reconcile([],[obj('ok'),bad],True)
        assert not result['admit'] and result['reason']==rec.INVALID_OBJECT and result['index']==1,bad


def test_non_artifact_or_unknown_consumers_are_refused():
    for consumer in ('instance_key','ssh_keys','apt_workdirs','operation_locks','nope',None):
        assert rec.reconcile([ref(consumer=consumer)],[],True)['reason']==rec.UNKNOWN_CONSUMER
        assert rec.reconcile([],[obj(consumer=consumer)],True)['reason']==rec.UNKNOWN_CONSUMER


def test_findings_are_sorted_bounded_and_counted():
    refs=[ref(f'e{i:03d}') for i in range(rec.MAX_SAMPLE+5)]
    result=rec.reconcile(list(reversed(refs)),[],True)
    sample=result['findings']['missing']
    assert result['counts']['missing']==rec.MAX_SAMPLE+5 and len(sample)==rec.MAX_SAMPLE and result['truncated']
    assert [f['artifact_id'] for f in sample]==sorted(f['artifact_id'] for f in sample)
    assert sample[0]['artifact_id']=='e000'


def test_findings_carry_only_fixed_fields():
    result=rec.reconcile([ref(),ref('m')],[obj(sha256=B),obj('o')],True)
    for findings in result['findings'].values():
        for finding in findings:
            assert set(finding)=={'consumer','artifact_id','code','next_step'}
            assert finding['code'] in rec.CATEGORIES and finding['next_step'] in rec.NEXT_STEP.values()
    assert A not in repr(result) and B not in repr(result)


def test_result_is_deterministic_regardless_of_input_order():
    refs=[ref('a'),ref('b',sha256=B),ref('c')]
    objs=[obj('c'),obj('a'),obj('b'),obj('d')]
    first=rec.reconcile(refs,objs,True)
    assert first==rec.reconcile(list(reversed(refs)),list(reversed(objs)),True)


def test_artifact_consumers_are_authoritative_inventory_entries():
    known={c['id']:c for c in ha_artifacts.inventory()}
    for entry in rec.consumers():
        assert entry['id'] in known and entry['class']==ha_artifacts.AUTHORITATIVE
        assert '<id>' in known[entry['id']]['path']


def test_module_is_pure_and_unwired():
    source=pathlib.Path('app/ha_artifact_reconcile.py').read_text()
    imports=set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node,ast.Import):imports|={a.name for a in node.names}
        elif isinstance(node,ast.ImportFrom):imports.add(node.module or '.'+','.join(a.name for a in node.names))
    assert imports=={'re','.ha_artifacts'}
    for path in pathlib.Path('app').rglob('*.py'):
        if path.name!='ha_artifact_reconcile.py':
            assert 'ha_artifact_reconcile' not in path.read_text(),path
