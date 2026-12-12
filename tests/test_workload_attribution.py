"""Container workload to observed-process attribution contract (#2577, part of #336)."""
import ast
import json
import pathlib

import pytest

from app import workload_attribution as wa
from app import workload_inventory as wi

D1='sha256:'+'a'*64
D2='sha256:'+'b'*64
BOOT='0123abcd-0000-1111-2222-333344445555'
BOOT2='0123abcd-0000-1111-2222-999988887777'
NS=4026531836
A='docker:'+'1'*12
B='docker:'+'2'*12


def c(cid='1'*12,name='web',digest=D1,state='running',pids=(10,),runtime='docker'):
    return {'runtime':runtime,'id':cid,'name':name,'image_digest':digest,'image_tag':'app:1','state':state,'pids':list(pids)}


def inventory(*containers,docker=True,podman=True):
    return wi.normalize({'runtimes':{'docker':{'accessible':docker},'podman':{'accessible':podman}},
                         'containers':list(containers) or [c()]})


def ident(pid=10,start=500,boot=BOOT,ns=NS,**extra):
    return {'pid':pid,'start_ticks':start,'boot_id':boot,'pid_namespace':ns,**extra}


def obs(oid='o1',**kw):
    return {'id':oid,'identity':ident(**kw)}


def test_exact_full_identity_links():
    result=wa.attribute(inventory(),{A:[ident()]},[obs()])
    assert result['links']==[{'workload':A,'observation':'o1','pid':10,'image_digest':D1}]
    assert result['workloads']==[{'key':A,'state':'running','observations':['o1'],'verified_pids':1,'unverified_pids':0}]
    assert result['unattributed']==[] and result['rejected']==0 and result['truncated'] is False
    assert result['gaps']==wa.GAPS


def test_extra_identity_fields_are_ignored():
    result=wa.attribute(inventory(),{A:[ident(proc_device=5,proc_inode=7)]},[obs(proc_device=9)])
    assert result['counts']['linked']==1


def test_pid_only_match_is_never_a_link():
    result=wa.attribute(inventory(),{},[obs()])
    assert result['links']==[] and result['unattributed']==['o1']
    assert result['counts']['pid_only']==1 and result['counts']['unverified_pids']==1
    assert any('shared only a PID' in g for g in result['gaps'])
    assert any('1 workload PID(s) had no full process identity' in g for g in result['gaps'])


def test_identities_absent_entirely_still_reports_unverified_pids():
    result=wa.attribute(inventory(c(pids=(10,11))),None,[])
    assert result['counts']['unverified_pids']==2 and result['rejected']==0


def test_pid_reuse_by_start_boot_or_namespace_is_not_linked():
    for changed in ({'start':501},{'boot':BOOT2},{'ns':NS+1}):
        result=wa.attribute(inventory(),{A:[ident()]},[obs(**changed)])
        assert result['links']==[] and result['counts']['reused']==1, changed
        assert result['counts']['pid_only']==0
        assert any('different start time, boot or PID namespace' in g for g in result['gaps'])


def test_identity_pid_must_be_one_of_the_workload_pids():
    result=wa.attribute(inventory(),{A:[ident(pid=99)]},[obs(pid=99)])
    assert result['links']==[] and result['rejected']==1
    assert result['counts']['pid_only']==0 and result['counts']['reused']==0


def test_stopped_workload_never_links():
    inv=inventory(c(state='stopped'))
    assert inv['workloads'][0]['pids']==[]
    raw={'runtimes':{'docker':{'accessible':True},'podman':{'accessible':True}},'workloads':[
        {**inv['workloads'][0],'pids':[10]}]}  # even a stopped record that still lists the PID
    result=wa.attribute(raw,{A:[ident()]},[obs()])
    assert result['links']==[] and result['rejected']==1
    assert result['workloads'][0]['state']=='stopped' and result['workloads'][0]['unverified_pids']==0


def test_identity_claimed_by_two_workloads_is_a_conflict():
    inv=inventory(c('1'*12,'a'),c('2'*12,'b',digest=D2))
    result=wa.attribute(inv,{A:[ident()],B:[ident()]},[obs()])
    assert result['links']==[] and result['counts']['conflicts']==1
    assert result['counts']['pid_only']==0 and result['counts']['reused']==0
    assert result['unattributed']==['o1']


def test_two_start_times_for_one_pid_slot_are_both_withheld():
    result=wa.attribute(inventory(),{A:[ident(start=500),ident(start=600)]},[obs('o1',start=500),obs('o2',start=600)])
    assert result['links']==[] and result['counts']['conflicts']==2
    assert result['workloads'][0]['verified_pids']==0


def test_one_slot_conflict_does_not_block_other_pids():
    inv=inventory(c(pids=(10,11)))
    result=wa.attribute(inv,{A:[ident(pid=10,start=1),ident(pid=10,start=2),ident(pid=11)]},[obs('a',pid=11)])
    assert [link['observation'] for link in result['links']]==['a']
    assert result['workloads'][0]['verified_pids']==1 and result['workloads'][0]['unverified_pids']==1


def test_duplicate_observation_ids():
    same=wa.attribute(inventory(),{A:[ident()]},[obs(),obs()])
    assert same['counts']['linked']==1 and same['rejected']==0
    different=wa.attribute(inventory(),{A:[ident()]},[obs(),obs(start=9),obs()])
    assert different['links']==[] and different['unattributed']==[]
    assert different['rejected']==3 and different['counts']['conflicts']==1


def test_malformed_identities_and_observations_are_rejected():
    bad=[ident(pid=True),ident(pid=0),ident(pid=2**22),ident(start=-1),ident(start=1.0),ident(ns=0),
         ident(boot='BOOT'),ident(boot=None),'x',None]
    result=wa.attribute(inventory(),{A:bad,'docker:'+'9'*12:[ident()],B:'x'},[
        {'id':'bad id','identity':ident()},{'id':'o2','identity':{'pid':10}},'x',{'identity':ident()}])
    assert result['links']==[] and result['rejected']==len(bad)+2+4
    assert result['unattributed']==[]


def test_malformed_top_level_input():
    result=wa.attribute(None,'x',{'id':'o1'})
    assert result['links']==[] and result['workloads']==[] and result['rejected']==2
    assert any('missing or malformed' in g for g in result['gaps'])


def test_bounds_mark_attribution_incomplete():
    inv=inventory(c(pids=(10,)))
    many=[ident()]*(wa.MAX_IDENTITIES+3)
    result=wa.attribute(inv,{A:many},[obs(f'o{i}') for i in range(wa.MAX_OBSERVATIONS+2)])
    assert result['truncated'] is True and result['rejected']==5
    assert result['counts']['linked']==wa.MAX_OBSERVATIONS
    assert any('exceeded the attribution bounds' in g for g in result['gaps'])


def test_inventory_gaps_carry_over():
    inv=inventory(docker=True,podman=False)
    inv['truncated']=True
    result=wa.attribute(inv,{A:[ident()]},[obs()])
    assert result['counts']['linked']==1
    assert any('inventory is incomplete' in g for g in result['gaps'])
    assert any(g.startswith('podman workloads were not inventoried') for g in result['gaps'])
    assert not any(g.startswith('docker workloads') for g in result['gaps'])
    unreported=wi.normalize({'runtimes':{},'containers':[]})
    gaps=wa.attribute(unreported,{},[])['gaps']
    assert sum('were not inventoried' in g for g in gaps)==2


def test_unattributed_process_is_not_called_a_host_process():
    result=wa.attribute(inventory(),{A:[ident()]},[obs('host',pid=4242)])
    assert result['unattributed']==['host'] and result['counts']['pid_only']==0 and result['counts']['reused']==0
    assert any('does not prove it runs outside a container' in g for g in result['gaps'])


def test_output_is_deterministic_and_json_safe():
    inv=inventory(c('1'*12,'a',pids=(10,11)),c('2'*12,'b',digest=D2,pids=(20,)))
    ids={B:[ident(pid=20)],A:[ident(pid=11),ident(pid=10)]}
    observations=[obs('z',pid=20),obs('m',pid=10),obs('a',pid=11),obs('q',pid=77)]
    first=wa.attribute(inv,ids,observations)
    second=wa.attribute(inv,dict(reversed(list(ids.items()))),list(reversed(observations)))
    assert first==second and json.loads(json.dumps(first))==first
    assert [(link['workload'],link['observation']) for link in first['links']]==[(A,'a'),(A,'m'),(B,'z')]
    assert first['unattributed']==['q']


def test_inputs_are_not_mutated():
    inv=inventory();ids={A:[ident()]};observations=[obs()]
    snapshot=json.dumps([inv,ids,observations],sort_keys=True)
    wa.attribute(inv,ids,observations)
    assert json.dumps([inv,ids,observations],sort_keys=True)==snapshot


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(wa.__file__).read_text())
    imported=set()
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):imported.update(alias.name for alias in node.names)
        elif isinstance(node,ast.ImportFrom):imported.add(node.module)
    assert imported<={'re','app.workload_inventory'}
    names={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}|{n.attr for n in ast.walk(tree) if isinstance(n,ast.Attribute)}
    assert not names&{'open','subprocess','system','popen','Session','listdir','readlink'}


# #2626: one workload row with malformed PIDs is skipped and counted, never aborts peers.
@pytest.mark.parametrize('bad',[[[1]],[{}],[{'pid':1}],[True],[1.0],['10'],[None],[0],[-1],[wa.MAX_PID],[10,[1]]])
def test_malformed_workload_pids_are_skipped_and_counted(bad):
    inv=inventory()
    inv['workloads'].append({'key':B,'state':'running','pids':bad})
    result=wa.attribute(inv,{A:[ident()]},[obs()])
    good=wa.attribute(inventory(),{A:[ident()]},[obs()])
    assert result['links']==good['links']
    assert result['workloads']==good['workloads']
    assert result['rejected']==good['rejected']+1
    assert any('malformed' in gap for gap in result['gaps'])


def test_identities_for_a_skipped_malformed_workload_are_rejected_not_linked():
    inv=inventory()
    inv['workloads'].append({'key':B,'state':'running','pids':[[20]]})
    result=wa.attribute(inv,{A:[ident()],B:[ident(pid=20)]},[obs(),obs('o2',pid=20)])
    assert result['links']==[{'workload':A,'observation':'o1','pid':10,'image_digest':D1}]
    assert [w['key'] for w in result['workloads']]==[A]
    assert result['rejected']==2


@pytest.mark.parametrize('row',[
    {'key':B,'state':'running'},
    {'key':B,'state':'running','pids':None},
    {'key':B,'state':'running','pids':10},
    {'key':B,'state':'running','pids':'10'},
    {'key':B,'state':'running','pids':{'10':1}},
    {'key':B,'state':'running','pids':(10,)},
    {'key':7,'state':'running','pids':[10]},
    {'state':'running','pids':[10]},
    {'key':B,'state':'paused','pids':[10]},
    {'key':B,'pids':[10]},
    'docker:222222222222',
    None,
    [B],
])
def test_malformed_workload_rows_are_skipped_and_counted(row):
    inv=inventory()
    inv['workloads'].append(row)
    result=wa.attribute(inv,{A:[ident()]},[obs()])
    good=wa.attribute(inventory(),{A:[ident()]},[obs()])
    assert result['links']==good['links']
    assert result['workloads']==good['workloads']
    assert result['rejected']==good['rejected']+1


def test_duplicate_workload_keys_are_withheld_and_counted():
    inv=inventory()
    inv['workloads'].append(dict(inv['workloads'][0],pids=[20]))
    result=wa.attribute(inv,{A:[ident()]},[obs()])
    assert result['links']==[] and result['workloads']==[]
    # both duplicate rows, plus the identity claimed for the withheld key
    assert result['rejected']==3
