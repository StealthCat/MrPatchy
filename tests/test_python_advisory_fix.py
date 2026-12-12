import ast
import pathlib

import pytest

from app import python_dependency_inventory as pdi

from app import python_advisory_fix as fix


def inventory(*dists,path='/usr/local/lib/python3.12/dist-packages',installer=None):
    distributions=[]
    for n,v in dists:
        dist={'name':n,'version':v,'format':'dist-info'}
        if installer:dist['installer']=installer
        distributions.append(dist)
    return pdi.normalize({'collected_at':1765300000,'environments':[
        {'id':'system','scope':'host','path':path,'accessible':True,'distributions':distributions}]})


def advisory(adv_id='GHSA-aaaa-bbbb-0001',name='requests',ranges=(({'introduced':'0'},{'fixed':'2.32.0'}),),
             versions=None,range_type='ECOSYSTEM'):
    entry={'package':{'ecosystem':'PyPI','name':name}}
    if ranges is not None:entry['ranges']=[{'type':range_type,'events':list(events)} for events in ranges]
    if versions is not None:entry['versions']=list(versions)
    return {'id':adv_id,'aliases':[],'affected':[entry]}


def one(version,advisories,name='requests',**kw):
    out=fix.targets(inventory((name,version),**kw),advisories)
    assert len(out['results'])==1,out
    return out,out['results'][0]


def test_single_range_gives_its_fixed_release():
    out,res=one('2.31.0',[advisory()])
    assert (res['status'],res['target'],res['prerelease'])==('fix_available','2.32.0',False)
    assert res['advisories']==['GHSA-aaaa-bbbb-0001'] and out['complete'] is True
    assert out['authorizes_action'] is False and out['counts']['fix_available']==1


def test_target_is_never_affected_by_another_advisory():
    a=advisory()
    b=advisory('GHSA-aaaa-bbbb-0002',ranges=(({'introduced':'2.32.0'},{'fixed':'2.32.3'}),))
    _,res=one('2.31.0',[a,b])
    assert (res['status'],res['target'])==('fix_available','2.32.3')
    # Only advisories affecting the installed version are named.
    assert res['advisories']==['GHSA-aaaa-bbbb-0001']


def test_highest_fix_across_advisories_and_branches():
    a=advisory(ranges=(({'introduced':'0'},{'fixed':'2.0.5'},{'introduced':'2.1.0'},{'fixed':'2.1.4'}),))
    b=advisory('GHSA-aaaa-bbbb-0002',ranges=(({'introduced':'0'},{'fixed':'2.1.2'}),))
    assert one('2.1.1',[a,b])[1]['target']=='2.1.4'
    assert one('2.0.1',[a])[1]['target']=='2.0.5'


def test_listed_affected_version_at_candidate_is_skipped_past():
    a=advisory()
    b=advisory('GHSA-aaaa-bbbb-0002',ranges=(({'introduced':'2.32.0'},{'fixed':'2.32.1'}),),versions=['2.32.0'])
    assert one('2.31.0',[a,b])[1]['target']=='2.32.1'


def test_later_introduced_keeps_interval_open_until_fixed():
    a=advisory(ranges=(({'introduced':'0'},{'introduced':'1.5'},{'fixed':'2.0'}),))
    assert one('1.0',[a])[1]['target']=='2.0'


@pytest.mark.parametrize('ranges,versions',[
    ((({'introduced':'0'},),),None),
    ((({'introduced':'0'},{'last_affected':'2.31.0'}),),None),
    ((({'introduced':'0'},{'last_affected':'2.40'},{'fixed':'3.0'}),),None),
    (None,['2.31.0']),
    ((({'introduced':'3.0'},{'fixed':'3.1'}),),['2.31.0']),
])
def test_no_fix_listed_never_reports_a_target(ranges,versions):
    out,res=one('2.31.0',[advisory(ranges=ranges,versions=versions)])
    assert res['status']=='no_fix_listed' and res['target'] is None
    assert 'GHSA-aaaa-bbbb-0001' in res['reason'] and out['counts']['no_fix_listed']==1
    assert any('no listed fixed release' in g for g in out['gaps'])


def test_no_fix_on_a_later_advisory_after_candidate_step():
    a=advisory()
    b=advisory('GHSA-aaaa-bbbb-0002',ranges=(({'introduced':'2.32.0'},),))
    res=one('2.31.0',[a,b])[1]
    assert res['status']=='no_fix_listed' and 'GHSA-aaaa-bbbb-0002' in res['reason']


def test_undecidable_advisory_at_installed_version_is_undecided():
    a=advisory()
    b=advisory('GHSA-aaaa-bbbb-0002',ranges=(({'introduced':'0'},{'fixed':'9'}),),range_type='SEMVER')
    out,res=one('2.31.0',[a,b])
    assert res['status']=='undecided' and res['target'] is None and out['complete'] is False


def test_undecidable_range_beyond_installed_is_still_undecided():
    a=advisory()
    b=advisory('GHSA-aaaa-bbbb-0002',ranges=(({'introduced':'2.32.0'},{'fixed':'not a version!'}),))
    res=one('2.31.0',[a,b])[1]
    assert res['status']=='undecided' and res['target'] is None
    assert 'GHSA-aaaa-bbbb-0002' in res['reason'] and 'not PEP 440' in res['reason']


def test_prerelease_target_is_flagged():
    res=one('1.0',[advisory(ranges=(({'introduced':'0'},{'fixed':'1.1rc1'}),))])[1]
    assert (res['target'],res['prerelease'])==('1.1rc1',True)


def test_not_affected_and_unmatched_components_get_no_entry():
    out=fix.targets(inventory(('requests','2.32.0'),('flask','3.0.0')),[advisory()])
    assert out['results']==[] and out['complete'] is True


def test_distribution_managed_is_vendor_managed_without_target():
    out,res=one('2.31.0',[advisory()],path='/usr/lib/python3/dist-packages',installer='debian')
    assert res['status']=='vendor_managed' and res['target'] is None
    assert out['counts']['vendor_managed']==1


def test_withdrawn_and_conflicting_advisories_never_set_targets():
    w=advisory();w['withdrawn']='2026-01-01T00:00:00Z'
    assert fix.targets(inventory(('requests','2.31.0')),[w])['results']==[]
    c1=advisory();c2=advisory(ranges=(({'introduced':'0'},{'fixed':'2.40'}),))
    out=fix.targets(inventory(('requests','2.31.0')),[c1,c2])
    assert out['results']==[] and out['complete'] is False


@pytest.mark.parametrize('inv',[None,[],'x',{'components':'x'},{'components':[None,1,{'key':5}]},
                                {'components':[{'key':'k','name':None,'version':'1'}]},
                                {'components':[],'environments':[None,{'key':3}],'gaps':[1]}])
def test_malformed_inventory_never_raises_and_is_incomplete(inv):
    out=fix.targets(inv,[advisory()])
    assert out['results']==[] and out['complete'] is False


def test_malformed_component_is_skipped_valid_peer_kept():
    inv=inventory(('requests','2.31.0'))
    inv['components'].append({'key':inv['components'][0]['key'],'name':'requests','version':'1.0'})
    inv['components'].append({'name':'requests'})
    out=fix.targets(inv,[advisory()])
    assert [r['target'] for r in out['results']]==['2.32.0'] and out['complete'] is False
    assert any('2 malformed or duplicate' in g for g in out['gaps'])


@pytest.mark.parametrize('advs',[None,'x',[None,1,{'id':'bad id!'}]])
def test_malformed_advisories_never_raise(advs):
    out=fix.targets(inventory(('requests','2.31.0')),advs)
    assert out['results']==[]


def test_bounded_steps_report_undecided():
    advs=[advisory(f'GHSA-step-{i:04d}',ranges=(({'introduced':f'1.{i}'},{'fixed':f'1.{i+1}'}),))
          for i in range(fix.MAX_STEPS+2)]
    res=one('1.0',advs)[1]
    assert res['status']=='undecided' and 'steps' in res['reason']
    res=one('1.0',advs[:10])[1]
    assert res['target']=='1.10'


def test_deterministic_regardless_of_advisory_order():
    a=advisory();b=advisory('GHSA-aaaa-bbbb-0002',ranges=(({'introduced':'2.32.0'},{'fixed':'2.32.3'}),))
    inv=inventory(('requests','2.31.0'),('requests-oauthlib','1.0'))
    assert fix.targets(inv,[a,b])==fix.targets(inv,[b,a])


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(fix.__file__).read_text())
    imported={a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n,(ast.Import,ast.ImportFrom))
              for a in n.names}|{n.module.split('.')[0] for n in ast.walk(tree)
                                  if isinstance(n,ast.ImportFrom) and n.module}
    assert imported<={'app','python_advisory_match'}


def test_open_range_reason_names_the_missing_fixed_release():
    res=one('2.31.0',[advisory(ranges=(({'introduced':'0'},),))])[1]
    assert 'lists no fixed release above it' in res['reason']
    res=one('2.31.0',[advisory(ranges=None,versions=['2.31.0'])])[1]
    assert 'listed explicitly as affected' in res['reason']


def test_unknown_pair_elsewhere_keeps_the_result_incomplete():
    semver=advisory('GHSA-aaaa-bbbb-0009',name='flask',ranges=(({'introduced':'0'},{'fixed':'9'}),),range_type='SEMVER')
    out=fix.targets(inventory(('requests','2.31.0'),('flask','3.0.0')),[advisory(),semver])
    assert [r['target'] for r in out['results']]==['2.32.0'] and out['complete'] is False


# Review findings on exact head 2b625c7 (issue #2642 acceptance).

@pytest.mark.parametrize('link',[[],{},7,('e',)])
def test_malformed_environment_link_is_skipped_not_raised(link):
    inv=inventory(('requests','2.31.0'),('flask','2.0.0'))
    next(c for c in inv['components'] if c['name']=='requests')['environment']=link
    out=fix.targets(inv,[advisory(),advisory('GHSA-aaaa-bbbb-0002',name='flask',
                                            ranges=(({'introduced':'0'},{'fixed':'2.2.5'}),))])
    assert out['complete'] is False
    assert any('malformed or duplicate component' in g for g in out['gaps'])
    # The valid sibling is still decided; the malformed one is never reported as fixed.
    assert [r['name'] for r in out['results']]==['flask']


@pytest.mark.parametrize('bad_env',[{'key':[],'path':'/usr/lib/python3/dist-packages'},
                                    {'key':'other','path':7},'not-a-row',None])
def test_malformed_environment_row_makes_coverage_incomplete(bad_env):
    inv=inventory(('requests','2.31.0'))
    inv['environments'].append(bad_env)
    out=fix.targets(inv,[advisory()])
    assert out['complete'] is False
    assert any('inventory structure' in g for g in out['gaps'])
    assert out['results'][0]['status']=='fix_available'


@pytest.mark.parametrize('open_id,unknown_id',[('GHSA-aaaa-bbbb-0001','GHSA-aaaa-bbbb-0002'),
                                               ('GHSA-aaaa-bbbb-0002','GHSA-aaaa-bbbb-0001')])
def test_unknown_advisory_wins_over_no_fix_in_either_id_order(open_id,unknown_id):
    opened=advisory(open_id,ranges=(({'introduced':'0'},),))
    unknown=advisory(unknown_id,ranges=(({'introduced':'0'},{'fixed':'3.0'}),),range_type='SEMVER')
    out,res=one('2.31.0',[opened,unknown])
    assert res['status']=='undecided' and res['target'] is None
    assert unknown_id in res['reason'] and out['complete'] is False


@pytest.mark.parametrize('first',[0,1])
def test_no_fix_wins_over_fix_in_either_id_order(first):
    ids=['GHSA-aaaa-bbbb-0001','GHSA-aaaa-bbbb-0002']
    opened=advisory(ids[first],ranges=(({'introduced':'0'},),))
    fixed=advisory(ids[1-first])
    _,res=one('2.31.0',[opened,fixed])
    assert (res['status'],res['target'])==('no_fix_listed',None)
