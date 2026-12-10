import ast
import pathlib

import pytest

from app import deployment_topology as topo
from app import self_maintenance_impact as smi

NOW=10000


def c(id,host,kind='worker',source='registration',conf='verified',at=NOW-10,**k):
    return dict(id=id,kind=kind,host_identity=host,source=source,confidence=conf,observed_at=at,**k)


def rows(*components):
    return topo.classify(list(components),NOW)


def tx(host='h1',*effects):
    return {'host_identity':host,'effects':list(effects) or ['reboot']}


SPLIT=[c('ctl1','h1','controller'),c('ctl2','h2','controller'),c('w1','h1'),c('w2','h2'),
       c('sch1','h1','scheduler'),c('sch2','h2','scheduler'),c('db','h3','database'),c('px','h3','proxy')]
ALL_READY={x['id']:'healthy' for x in SPLIT}


def test_redundant_components_must_drain_first():
    r=smi.plan(rows(*SPLIT),tx(),ALL_READY)
    assert r['decision']==smi.DRAIN_FIRST
    assert r['drain']==['ctl1','sch1','w1'] and r['functions_lost']==[]
    assert [a['id'] for a in r['affected']]==['ctl1','sch1','w1']
    assert smi.R_DRAIN in r['reasons'] and smi.R_SUBSTITUTE in r['reasons']


def test_already_drained_components_proceed():
    health=dict(ALL_READY,ctl1='maintenance',w1='maintenance',sch1='maintenance')
    r=smi.plan(rows(*SPLIT),tx(),health)
    assert r['decision']==smi.PROCEED and r['drain']==[] and r['reasons']==[smi.R_SUBSTITUTE]


def test_offline_affected_component_needs_no_drain():
    # Coordinator review of 8f17fdb: an already offline component is not serving, so it is not drained.
    two=rows(c('w1','h1'),c('w2','h2'))
    r=smi.plan(two,tx(),{'w1':'offline','w2':'healthy'})
    assert r['decision']==smi.PROCEED and r['drain']==[] and r['reasons']==[smi.R_SUBSTITUTE]
    for state in ('healthy','degraded','unknown'):
        r=smi.plan(two,tx(),{'w1':state,'w2':'healthy'})
        assert r['decision']==smi.DRAIN_FIRST and r['drain']==['w1'],state
    r=smi.plan(two,tx(),{'w2':'healthy'})
    assert r['decision']==smi.DRAIN_FIRST and r['drain']==['w1']


def test_unaffected_host_proceeds():
    r=smi.plan(rows(*SPLIT),tx('h9'),ALL_READY)
    assert r['decision']==smi.PROCEED and r['affected']==[] and r['reasons']==[smi.R_UNAFFECTED]


def test_single_colocated_deployment_defers_with_lost_functions():
    one=[c('ctl','h1','controller'),c('w','h1'),c('db','h1','database')]
    r=smi.plan(rows(*one),tx(),{x['id']:'healthy' for x in one},executing='w')
    assert r['decision']==smi.DEFER and r['drain']==[]
    assert r['functions_lost']==['api_and_ui','job_execution','state']
    assert {smi.R_NO_SUBSTITUTE,smi.R_NO_FAILOVER,smi.R_NO_EXECUTOR,smi.R_EXECUTOR_ON_TARGET}<=set(r['reasons'])


def test_preexisting_outage_or_unknown_health_is_not_a_substitute():
    for state in ('offline','degraded','unknown','maintenance'):
        r=smi.plan(rows(*SPLIT),tx(),dict(ALL_READY,w2=state))
        assert r['decision']==smi.DEFER and r['functions_lost']==['job_execution'],state
    health=dict(ALL_READY);del health['w2']
    assert smi.plan(rows(*SPLIT),tx(),health)['decision']==smi.DEFER


def test_colocated_or_shared_storage_substitute_does_not_count():
    same=[c('w1','h1'),c('w2','h1')]
    r=smi.plan(rows(*same),tx(),{'w1':'healthy','w2':'healthy'})
    assert r['decision']==smi.DEFER and [a['id'] for a in r['affected']]==['w1','w2']
    shared=[c('w1','h1',storage_id='san'),c('w2','h2',storage_id='san')]
    r=smi.plan(rows(*shared),tx(),{'w1':'healthy','w2':'healthy'})
    assert r['decision']==smi.DEFER and r['functions_lost']==['job_execution']


def test_database_is_never_redundant_without_supported_failover():
    dbs=[c('db1','h1','database'),c('db2','h2','database')]
    health={'db1':'healthy','db2':'healthy'}
    r=smi.plan(rows(*dbs),tx(),health)
    assert r['decision']==smi.DEFER and r['reasons']==[smi.R_NO_FAILOVER] and r['functions_lost']==['state']
    r=smi.plan(rows(*dbs),tx(),health,supported_failover=['database'])
    assert r['decision']==smi.DRAIN_FIRST and r['drain']==['db1']
    stores=[c('a1','h1','artifact_store'),c('a2','h2','artifact_store')]
    assert smi.plan(rows(*stores),tx(),{'a1':'healthy','a2':'healthy'})['decision']==smi.DEFER


def test_executing_worker_on_target_must_hand_off():
    r=smi.plan(rows(*SPLIT),tx(),dict(ALL_READY,w1='maintenance',ctl1='maintenance',sch1='maintenance'),executing='w1')
    assert r['decision']==smi.DRAIN_FIRST and r['drain']==['w1'] and smi.R_EXECUTOR_ON_TARGET in r['reasons']
    r=smi.plan(rows(*SPLIT),tx(),ALL_READY,executing='w2')
    assert smi.R_EXECUTOR_ON_TARGET not in r['reasons']


def test_unproven_or_conflicting_required_placement_blocks():
    for extra in (c('w3','h4',source='config',conf='declared'),c('w3','h4',at=NOW-9999),c('w3',None)):
        r=smi.plan(rows(*SPLIT,extra),tx('h9'),ALL_READY)
        assert r['decision']==smi.BLOCK and smi.R_UNPROVEN in r['reasons'],extra
    conflict=rows(*SPLIT,c('w3','h4'),c('w3','h1',source='manual',conf='declared'))
    r=smi.plan(conflict,tx('h9'),ALL_READY)
    assert r['decision']==smi.BLOCK and smi.R_CONFLICT in r['reasons']
    optional=rows(*SPLIT,c('w3',None,required=False))
    assert smi.plan(optional,tx('h9'),ALL_READY)['decision']==smi.PROCEED
    assert smi.plan(optional,tx('h9'),ALL_READY,executing='w3')['decision']==smi.BLOCK


def test_only_files_only_changes_are_non_disruptive():
    one=rows(c('w','h1'))
    r=smi.plan(one,tx('h1','package_files_only'),{'w':'healthy'})
    assert r['decision']==smi.PROCEED and r['reasons']==[smi.R_NON_DISRUPTIVE]
    for effect in smi.DISRUPTIVE:
        assert smi.plan(one,tx('h1','package_files_only',effect),{'w':'healthy'})['decision']==smi.DEFER,effect
    assert smi.plan(rows(c('w',None)),tx('h1','package_files_only'))['decision']==smi.PROCEED


def test_unknown_effect_or_kind_blocks():
    r=smi.plan(rows(*SPLIT),tx('h9','package_files_only','firmware_flash'),ALL_READY)
    assert r['decision']==smi.BLOCK and r['reasons']==[smi.R_UNKNOWN_EFFECT]
    r=smi.plan(rows(*SPLIT,c('x','h9','mystery')),tx('h9'),ALL_READY)
    assert r['decision']==smi.BLOCK and smi.R_UNKNOWN_KIND in r['reasons']


@pytest.mark.parametrize('args,field',[
    (([1],tx()),'rows[0]'),
    (('x',tx()),'rows'),
    (([{'id':'a','state':'verified','required':True,'host_identity':''}],tx()),'rows[0]'),
    (([{'id':'a','state':'weird','required':True}],tx()),'rows[0]'),
    (([{'id':'a','state':'unknown','required':'yes'}],tx()),'rows[0]'),
    (([{'id':'a','state':'unknown','required':True},{'id':'a','state':'unknown','required':True}],tx()),'rows[1]'),
    (([],{'host_identity':'h1'}),'transaction'),
    (([],{'host_identity':'h1','effects':[],}),'transaction.effects'),
    (([],{'host_identity':' h1','effects':['reboot']}),'transaction.host_identity'),
    (([],{'host_identity':'h1','effects':['reboot']*33}),'transaction.effects'),
])
def test_malformed_input_fails_closed(args,field):
    r=smi.plan(*args)
    assert r['decision']==smi.BLOCK and r['reasons']==[smi.R_INVALID] and r['error']['field']==field
    assert r['plan_fingerprint'] is None and r['affected']==[]


def test_malformed_options_fail_closed():
    base=rows(*SPLIT)
    assert smi.plan(base,tx(),{'w1':'fine'})['error']['field']=='health'
    assert smi.plan(base,tx(),[])['error']['field']=='health'
    assert smi.plan(base,tx(),ALL_READY,executing='nope')['error']['field']=='executing'
    assert smi.plan(base,tx(),ALL_READY,supported_failover=['mysql'])['error']['field']=='supported_failover'
    assert smi.plan([{'id':'a','state':'unknown','required':True}]*1001,tx())['error']['field']=='rows'


ROW={'id':'w','kind':'worker','required':True,'state':'verified','host_identity':'h1'}


@pytest.mark.parametrize('kind',[[],{},['worker'],{'worker':1},1,1.5,True,b'worker',('worker',)])
def test_non_string_kind_is_refused_without_raising(kind):
    # #2532: unhashable kinds used to raise TypeError at the kind lookup.
    r=smi.plan([dict(ROW,kind=kind)],tx())
    assert r['decision']==smi.BLOCK and r['reasons']==[smi.R_INVALID]
    assert r['error']=={'code':'row_kind_invalid','field':'rows[0]'} and r['plan_fingerprint'] is None


@pytest.mark.parametrize('executing',[[],{},['w'],{'w':1},1,True,b'w',('w',)])
def test_non_string_executor_is_refused_without_raising(executing):
    # #2532: unhashable executor ids used to raise TypeError at the membership test.
    r=smi.plan([ROW],tx(),executing=executing)
    assert r['decision']==smi.BLOCK and r['reasons']==[smi.R_INVALID]
    assert r['error']=={'code':'executing_invalid','field':'executing'} and r['plan_fingerprint'] is None


@pytest.mark.parametrize('flag',[None,0,1,'',"yes",[],{}])
def test_non_boolean_conflict_flag_is_refused(flag):
    # A present placement-conflict flag must be a real boolean; truthiness used to let null, 0, '' and [] proceed.
    r=smi.plan([dict(ROW,conflict=flag)],tx('h9'))
    assert r['decision']==smi.BLOCK and r['error']=={'code':'row_conflict_invalid','field':'rows[0]'}
    assert r['plan_fingerprint'] is None


def test_boolean_conflict_flag_is_honoured():
    assert smi.plan([ROW],tx('h9'))['decision']==smi.PROCEED
    assert smi.plan([dict(ROW,conflict=False)],tx('h9'))['decision']==smi.PROCEED
    r=smi.plan([dict(ROW,conflict=True)],tx('h9'))
    assert r['decision']==smi.BLOCK and r['reasons']==[smi.R_CONFLICT]


def test_string_kind_and_executor_boundaries_are_preserved():
    assert smi.plan([ROW],tx())['decision']==smi.DEFER
    unknown=smi.plan([dict(ROW,kind='mystery')],tx())
    assert unknown['decision']==smi.BLOCK and unknown['reasons']==[smi.R_UNKNOWN_KIND] and unknown['plan_fingerprint']
    missing=smi.plan([dict(ROW,kind=None)],tx())
    assert missing['decision']==smi.BLOCK and smi.R_UNKNOWN_KIND in missing['reasons']
    assert smi.plan([ROW],tx(),executing='other')['error']=={'code':'executing_unknown','field':'executing'}


def test_fingerprint_binds_every_input_and_ignores_order():
    base=smi.plan(rows(*SPLIT),tx(),ALL_READY)
    assert base==smi.plan(list(reversed(rows(*SPLIT))),tx(),dict(reversed(list(ALL_READY.items()))))
    variants=[
        smi.plan(rows(*SPLIT),tx(),dict(ALL_READY,w2='degraded')),
        smi.plan(rows(*SPLIT),tx('h1','reboot','kernel_change'),ALL_READY),
        smi.plan(rows(*SPLIT),tx(),ALL_READY,executing='w2'),
        smi.plan(rows(*SPLIT),tx(),ALL_READY,supported_failover=['database']),
        smi.plan(rows(*SPLIT[:-1],c('px','h4','proxy')),tx(),ALL_READY),
    ]
    prints={base['plan_fingerprint']}|{v['plan_fingerprint'] for v in variants}
    assert len(prints)==6 and all(len(p)==64 for p in prints)


def test_output_contains_only_ids_and_fixed_codes():
    r=smi.plan(rows(*SPLIT),tx(),ALL_READY)
    assert set(r)=={'decision','reasons','error','plan_fingerprint','affected','drain','functions_lost'}
    for a in r['affected']:
        assert set(a)=={'id','kind','function','required','health'} and a['function'] in smi.FUNCTIONS.values()
    codes={v for k,v in vars(smi).items() if k.startswith('R_')}
    assert set(r['reasons'])<=codes


def test_vocabularies_match_topology_and_health():
    from app import deployment_health
    assert smi.HEALTH_STATES==deployment_health.STATES
    assert set(smi.FAILOVER_GATED)<=set(smi.KINDS)
    assert not set(smi.NON_DISRUPTIVE)&set(smi.DISRUPTIVE)


def test_module_is_pure_and_unwired():
    source=pathlib.Path('app/self_maintenance_impact.py').read_text()
    imports=set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node,ast.Import):imports|={a.name for a in node.names}
        elif isinstance(node,ast.ImportFrom):imports.add(node.module or '.'+','.join(a.name for a in node.names))
    assert imports=={'hashlib','json','.deployment_topology'}
    for path in pathlib.Path('app').rglob('*.py'):
        if path.name!='self_maintenance_impact.py':
            assert 'self_maintenance_impact' not in path.read_text(),path
