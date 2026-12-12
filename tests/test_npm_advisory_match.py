import ast
import itertools
import pathlib
import random

import pytest

from app import npm_advisory_match as nam

CID='a'*64


def comp(name,version,path=None,project='host:app',workload=None,kind='package'):
    path=path or f'node_modules/{name}'
    out={'key':f'{project}/{path}','ecosystem':'npm','project':project,'scope':'host' if workload is None else 'workload',
         'workload':workload,'kind':kind,'name':name}
    if version is not None:out['version']=version
    return out


def inventory(*components,gaps=()):
    return {'ecosystem':'npm','components':list(components),'gaps':list(gaps)}


def advisory(name='lodash',events=({'introduced':'0'},{'fixed':'4.17.21'}),versions=None,adv_id='GHSA-35jh-r3h4-6jhm',
             range_type='SEMVER',**extra):
    entry={'package':{'ecosystem':'npm','name':name}}
    if events is not None:entry['ranges']=[{'type':range_type,'events':list(events)}]
    if versions is not None:entry['versions']=list(versions)
    adv={'id':adv_id,'aliases':['CVE-2021-23337'],'affected':[entry]}
    adv.update(extra);return adv


def status(version,adv,name='lodash'):
    out=nam.match(inventory(comp(name,version)),[adv])
    assert len(out['results'])==1,out
    return out['results'][0]['status']


# --- SemVer 2.0.0 precedence ------------------------------------------------

# The example chain from semver.org section 11, plus core ordering.
ORDERED=['0.0.0','0.0.1','0.1.0','0.10.0','1.0.0-alpha','1.0.0-alpha.1','1.0.0-alpha.beta','1.0.0-beta',
         '1.0.0-beta.2','1.0.0-beta.11','1.0.0-rc.1','1.0.0','1.0.1','1.2.0','1.10.0','2.0.0-0','2.0.0',
         '10.0.0-x.7.z.92','10.0.0','10.0.1']


def test_semver_precedence_follows_the_specification():
    keys=[nam.version_key(v) for v in ORDERED]
    assert None not in keys
    assert keys==sorted(keys) and len(set(keys))==len(keys)


@pytest.mark.parametrize('a,b',[('1.0.0+build.1','1.0.0'),('1.0.0-rc.1+x','1.0.0-rc.1'),('1.0.0+a','1.0.0+b')])
def test_build_metadata_is_ignored_for_precedence(a,b):
    assert nam.version_key(a)==nam.version_key(b) is not None


@pytest.mark.parametrize('a,b',[('1.0.0-1','1.0.0-a'),('1.0.0-2','1.0.0-10'),('1.0.0-a','1.0.0-a.0'),
                                ('1.0.0-A','1.0.0-a'),('1.0.0-alpha.9','1.0.0-alpha.10'),('1.0.0-a.b','1.0.0-a-b'),
                                ('1.0.0-1','1.0.0-0a')])
def test_prerelease_identifier_order(a,b):
    assert nam.version_key(a)<nam.version_key(b)


@pytest.mark.parametrize('raw',['','1','1.0','v1.0.0','01.0.0','1.01.0','1.0.01','1.0.0-01','1.0.0-','1.0.0+',
                                '1.0.0-a..b','1.0.0 ','=1.0.0','^1.0.0','1.0.0||2.0.0','1.x','latest',None,1,['1.0.0'],
                                '1.0.0-'+'a'*130])
def test_non_semver_versions_have_no_key(raw):
    assert nam.version_key(raw) is None


def test_random_versions_sort_consistently_with_pairwise_rules():
    rng=random.Random(2576)
    ids=['0','1','2','10','a','b','alpha','beta','rc','x-y','0a']
    pool=set()
    for _ in range(400):
        core='.'.join(str(rng.choice([0,1,2,10])) for _ in range(3))
        if rng.random()<0.6:
            core+='-'+'.'.join(rng.choice(ids) for _ in range(rng.randint(1,3)))
        pool.add(core)
    keys={v:nam.version_key(v) for v in pool}
    assert None not in keys.values()
    for a,b in itertools.combinations(sorted(pool),2):
        ka,kb=keys[a],keys[b]
        assert (ka<kb)+(ka==kb)+(ka>kb)==1
        assert (ka==kb)==(a==b)


# --- OSV range evaluation ---------------------------------------------------

@pytest.mark.parametrize('version,expected',[('4.17.20','affected'),('4.17.21','not_affected'),('4.17.21-rc.1','affected'),
                                             ('0.0.0','affected'),('5.0.0','not_affected'),('4.17.21+build','not_affected')])
def test_introduced_zero_and_fixed(version,expected):
    assert status(version,advisory())==expected


@pytest.mark.parametrize('version,expected',[('1.9.9','not_affected'),('2.0.0','affected'),('2.3.0','affected'),
                                             ('2.3.1','not_affected'),('2.3.0+meta','affected'),('2.3.1-0','not_affected')])
def test_last_affected_is_inclusive(version,expected):
    adv=advisory(events=({'introduced':'2.0.0'},{'last_affected':'2.3.0'}))
    assert status(version,adv)==expected


@pytest.mark.parametrize('version,expected',[('1.0.0','affected'),('1.5.0','not_affected'),('2.0.0','affected'),
                                             ('2.1.0','not_affected'),('0.9.0','not_affected')])
def test_multiple_introduced_fixed_pairs(version,expected):
    adv=advisory(events=({'introduced':'2.0.0'},{'fixed':'2.1.0'},{'introduced':'1.0.0'},{'fixed':'1.5.0'}))
    assert status(version,adv)==expected


def test_equal_introduced_and_fixed_versions_apply_introduced_first():
    adv=advisory(events=({'fixed':'1.0.0'},{'introduced':'1.0.0'}))
    assert status('1.0.0',adv)=='not_affected'
    assert status('0.9.0',adv)=='not_affected'


def test_ecosystem_range_type_uses_semver_ordering():
    assert status('4.17.20',advisory(range_type='ECOSYSTEM'))=='affected'
    assert status('4.17.21',advisory(range_type='ECOSYSTEM'))=='not_affected'


def test_listed_versions_match_literally_or_by_precedence():
    adv=advisory(events=None,versions=['1.2.3','2.0.0+build'])
    assert status('1.2.3',adv)=='affected'
    assert status('2.0.0',adv)=='affected'
    assert status('1.2.4',adv)=='not_affected'


@pytest.mark.parametrize('rng,why',[
    ({'type':'GIT','repo':'https://example.invalid/r','events':[{'introduced':'0'}]},'not supported'),
    ({'type':'SEMVER','events':[{'introduced':'0'},{'limit':'2.0.0'}]},'limit'),
    ({'type':'SEMVER','events':[{'introduced':'0'},{'fixed':'2.0'}]},'not SemVer'),
    ({'type':'SEMVER','events':[{'fixed':'2.0.0'}]},'no introduced'),
    ({'type':'SEMVER','events':[]},'no events'),
    ({'type':'SEMVER','events':[{'introduced':'0','fixed':'1.0.0'}]},'malformed'),
    ({'type':'SEMVER','events':[{'introduced':'0'}]*65},'more than'),
    ('SEMVER','malformed'),
])
def test_undecidable_ranges_are_unknown_never_unaffected(rng,why):
    adv=advisory(events=None,versions=['9.9.9'])
    adv['affected'][0]['ranges']=[rng]
    out=nam.match(inventory(comp('lodash','1.0.0')),[adv])
    (result,)=out['results']
    assert result['status']=='unknown' and why in result['reason']
    assert any('unknown, not unaffected' in g for g in out['gaps'])


def test_non_semver_installed_version_is_unknown():
    out=nam.match(inventory(comp('lodash','4.17')),[advisory()])
    (result,)=out['results']
    assert result['status']=='unknown' and 'not SemVer' in result['reason']


def test_literal_listed_version_still_matches_a_non_semver_install():
    assert status('4.17',advisory(events=None,versions=['4.17']))=='affected'


def test_affected_evidence_wins_over_unknown_range_and_other_entries():
    adv=advisory()
    adv['affected'][0]['ranges'].insert(0,{'type':'GIT','events':[{'introduced':'0'}]})
    assert status('4.0.0',adv)=='affected'
    adv=advisory(events=({'introduced':'9.0.0'},))
    adv['affected'].append({'package':{'ecosystem':'npm','name':'lodash'},
                            'ranges':[{'type':'SEMVER','events':[{'introduced':'0'},{'fixed':'5.0.0'}]}]})
    assert status('4.0.0',adv)=='affected'


def test_unknown_entry_outranks_not_affected_entry_of_one_advisory():
    adv=advisory(events=({'introduced':'9.0.0'},))
    adv['affected'].append({'package':{'ecosystem':'npm','name':'lodash'},'ranges':[{'type':'GIT','events':[{'introduced':'0'}]}]})
    assert status('4.0.0',adv)=='unknown'


# --- Names, components and attribution --------------------------------------

def test_names_match_exactly_including_scope_and_case():
    adv=advisory(name='@babel/traverse')
    out=nam.match(inventory(comp('@babel/traverse','7.0.0'),comp('@babel/Traverse','7.0.0',path='node_modules/x'),
                            comp('traverse','7.0.0')),[adv])
    assert [r['name'] for r in out['results']]==['@babel/traverse']


def test_links_and_workspaces_are_counted_not_matched():
    out=nam.match(inventory(comp('lodash',None,kind='link'),comp('lodash','1.0.0',kind='workspace',path='packages/a'),
                            comp('lodash','1.0.0',path='node_modules/lodash')),[advisory()])
    assert len(out['results'])==1 and out['unmatched_local']==2
    assert any('linked or workspace' in g for g in out['gaps'])


@pytest.mark.parametrize('bad',[{'name':'../x','version':'1.0.0'},{'name':'lodash','version':None},
                                {'name':'lodash','version':''},{'name':'lodash','version':'1.0.0'*40},{'name':None}])
def test_components_without_valid_name_or_version_are_counted(bad):
    c={'key':'host:app/node_modules/x','project':'host:app','workload':None,'kind':'package',**bad}
    out=nam.match(inventory(c),[advisory()])
    assert out['results']==[] and out['invalid_components']==1
    assert any('no valid npm name or version' in g for g in out['gaps'])


def test_same_package_in_two_projects_and_nested_paths_gives_separate_results():
    w={'runtime':'docker','container_id':CID}
    out=nam.match(inventory(comp('lodash','4.17.20'),comp('lodash','4.17.21',path='node_modules/a/node_modules/lodash'),
                            comp('lodash','4.17.20',project=f'docker:{CID}:app',workload=w)),[advisory()])
    got=sorted((r['component'],r['project'],r['status']) for r in out['results'])
    assert got==[(f'docker:{CID}:app/node_modules/lodash',f'docker:{CID}:app','affected'),
                 ('host:app/node_modules/a/node_modules/lodash','host:app','not_affected'),
                 ('host:app/node_modules/lodash','host:app','affected')]
    assert [r['workload'] for r in out['results'] if r['project'].startswith('docker')]==[w]
    assert out['counts']=={'affected':2,'not_affected':1,'unknown':0}


def test_result_carries_advisory_id_and_sorted_aliases():
    adv=advisory(aliases=['CVE-2', 'CVE-1','CVE-1'])
    (r,)=nam.match(inventory(comp('lodash','1.0.0')),[adv])['results']
    assert r['advisory']=='GHSA-35jh-r3h4-6jhm' and r['aliases']==['CVE-1','CVE-2']
    assert set(r)=={'component','project','workload','name','version','advisory','aliases','status','reason'}


def test_component_without_matching_advisory_has_no_result_and_standing_gap():
    out=nam.match(inventory(comp('express','4.0.0')),[advisory()])
    assert out['results']==[]
    assert any('not proven safe' in g for g in out['gaps'])


# --- Advisory validation, bounds and gaps -----------------------------------

@pytest.mark.parametrize('mutate',[
    lambda a:a.update(id='bad id'),lambda a:a.update(id=''),lambda a:a.update(aliases='CVE-1'),
    lambda a:a.update(aliases=['CVE']*17),lambda a:a.update(aliases=['bad alias']),lambda a:a.update(withdrawn=1),
    lambda a:a.update(affected=[]),lambda a:a.update(affected=[{}]*65),lambda a:a.update(affected='x'),
    lambda a:a['affected'][0].update(package='lodash'),lambda a:a['affected'][0]['package'].update(name='../x'),
    lambda a:a['affected'][0].update(ranges={}),lambda a:a['affected'][0].update(ranges=[{}]*17),
    lambda a:a['affected'][0].update(versions=['1.0.0']*1025),lambda a:a['affected'][0].update(versions=[1]),
    lambda a:a['affected'][0].update(ranges=[],versions=[]),
])
def test_malformed_advisories_are_rejected_and_counted(mutate):
    adv=advisory();mutate(adv)
    out=nam.match(inventory(comp('lodash','1.0.0')),[adv,advisory(adv_id='GHSA-ok')])
    assert out['rejected']==1 and out['advisories']==1
    assert [r['advisory'] for r in out['results']]==['GHSA-ok']
    assert any('1 malformed or conflicting' in g for g in out['gaps'])


def test_non_dict_advisory_is_rejected():
    assert nam.match(inventory(),['x',None])['rejected']==2


def test_identical_repeats_collapse_and_conflicts_skip_both():
    out=nam.match(inventory(comp('lodash','1.0.0')),[advisory(),advisory()])
    assert out['advisories']==1 and out['rejected']==0 and len(out['results'])==1
    other=advisory(events=({'introduced':'5.0.0'},))
    out=nam.match(inventory(comp('lodash','1.0.0')),[advisory(),other,advisory()])
    assert out['results']==[] and out['conflicts']==['GHSA-35jh-r3h4-6jhm'] and out['rejected']==3
    assert any('conflicting content' in g for g in out['gaps'])


def test_withdrawn_and_other_ecosystem_advisories_are_counted_not_matched():
    pypi=advisory(adv_id='PYSEC-1');pypi['affected'][0]['package']['ecosystem']='PyPI'
    out=nam.match(inventory(comp('lodash','1.0.0')),[advisory(withdrawn='2024-01-01T00:00:00Z'),pypi])
    assert out['results']==[] and out['withdrawn']==1 and out['other_ecosystem']==1


def test_advisory_list_is_truncated_with_a_gap():
    advs=[advisory(adv_id=f'GHSA-{i}',name='other') for i in range(nam.MAX_ADVISORIES+1)]
    out=nam.match(inventory(),advs)
    assert out['truncated'] and out['advisories']==nam.MAX_ADVISORIES
    assert any('More than' in g for g in out['gaps'])


def test_inventory_gaps_carry_over_without_duplicates():
    out=nam.match(inventory(gaps=['Project /srv/app is inaccessible.',nam.GAPS[0],3]),[])
    assert out['gaps'].count(nam.GAPS[0])==1 and 'Project /srv/app is inaccessible.' in out['gaps']


@pytest.mark.parametrize('inv,advs',[(None,None),('x',{}),({'components':'x','gaps':'y'},[]),({'components':[1,None]},[])])
def test_malformed_inputs_degrade_to_empty_results(inv,advs):
    out=nam.match(inv,advs)
    assert out['results']==[] and out['counts']=={'affected':0,'not_affected':0,'unknown':0}


def test_output_is_deterministic_regardless_of_input_order():
    comps=[comp('lodash','4.17.20'),comp('lodash','4.17.21',path='node_modules/a/node_modules/lodash')]
    advs=[advisory(),advisory(adv_id='GHSA-zzzz',events=({'introduced':'4.0.0'},))]
    assert nam.match(inventory(*comps),advs)==nam.match(inventory(*reversed(comps)),list(reversed(advs)))


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(nam.__file__).read_text())
    imported={a.name for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imported|={n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert imported=={'re'}
