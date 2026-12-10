import ast
import itertools
import pathlib
import random

import pytest

from app import python_advisory_match as pam
from app import python_dependency_inventory as pdi

CID='a'*64


def inventory(*dists,workload=False,accessible=True):
    envs=[{'id':'system','scope':'host','path':'/usr/lib/python3/dist-packages','accessible':accessible,
           'distributions':[{'name':n,'version':v,'format':'dist-info'} for n,v in dists]}]
    if workload:
        envs.append({'id':'site','scope':'workload','runtime':'docker','container_id':CID,
                     'path':'/usr/local/lib/python3.12/site-packages','accessible':True,
                     'distributions':[{'name':n,'version':v,'format':'dist-info'} for n,v in dists]})
    return pdi.normalize({'collected_at':1765300000,'environments':envs})


def advisory(name='requests',events=({'introduced':'0'},{'fixed':'2.32.0'}),versions=None,adv_id='GHSA-aaaa-bbbb-cccc',
             range_type='ECOSYSTEM',**extra):
    entry={'package':{'ecosystem':'PyPI','name':name}}
    if events is not None:entry['ranges']=[{'type':range_type,'events':list(events)}]
    if versions is not None:entry['versions']=list(versions)
    adv={'id':adv_id,'aliases':['CVE-2024-35195'],'affected':[entry]}
    adv.update(extra);return adv


def status(version,adv,name='requests'):
    out=pam.match(inventory((name,version)),[adv])
    assert len(out['results'])==1,out
    return out['results'][0]['status']


# --- PEP 440 ordering -------------------------------------------------------

ORDERED=['1.0.dev0','1.0a1.dev1','1.0a1','1.0a2','1.0b1','1.0rc1','1.0','1.0+abc','1.0+abc.5','1.0+5',
         '1.0.post1.dev0','1.0.post1','1.0.post1+local','1.1.dev1','1.1','1!0.1']


def test_pep440_ordering_follows_the_specification():
    keys=[pam.version_key(v) for v in ORDERED]
    assert None not in keys
    assert keys==sorted(keys) and len(set(keys))==len(keys)


@pytest.mark.parametrize('a,b',[('1.0','1.0.0'),('1.0','1.0.0.0'),('1.0a1','1.0alpha1'),('1.0rc1','1.0c1'),
                                ('1.0rc1','1.0pre1'),('1.0-1','1.0.post1'),('1.0.post','1.0.post0'),
                                ('v1.0','1.0'),('1.0.DEV','1.0.dev0'),('1.0+ABC','1.0+abc'),('0!1.0','1.0')])
def test_equivalent_spellings_have_equal_keys(a,b):
    assert pam.version_key(a)==pam.version_key(b) is not None


@pytest.mark.parametrize('raw',['','abc','1.0-beta-final','2004d','1..0','1.0+','1.0+a..b','1.0 1',None,1,['1.0'],
                                '1'+'.0'*80])
def test_non_pep440_versions_have_no_key(raw):
    assert pam.version_key(raw) is None


def test_ordering_matches_packaging_differentially():
    packaging_version=pytest.importorskip('packaging.version')
    rng=random.Random(2557)
    parts=['1','1.0','2.0.1','0','10.2','1!2.0']
    suffixes=['','a1','b2','rc0','.post1','.dev3','a1.dev1','.post2.dev1','-3','+loc.1','+1.a','rc1+x']
    versions=[p+s for p in parts for s in suffixes]
    versions+=[f'{rng.randint(0,3)}.{rng.randint(0,3)}{rng.choice(suffixes)}' for _ in range(200)]
    for a,b in itertools.combinations(versions,2):
        ka,kb=pam.version_key(a),pam.version_key(b)
        pa,pb=packaging_version.Version(a),packaging_version.Version(b)
        assert (ka<kb,ka==kb,ka>kb)==(pa<pb,pa==pb,pa>pb),(a,b)


# --- OSV range semantics ----------------------------------------------------

@pytest.mark.parametrize('version,expected',[('2.31.0','affected'),('0.1','affected'),('2.32.0','not_affected'),
                                             ('2.32.0rc1','affected'),('2.32.0.post1','not_affected'),('3.0','not_affected')])
def test_introduced_zero_and_fixed(version,expected):
    assert status(version,advisory())==expected


@pytest.mark.parametrize('version,expected',[('1.9','not_affected'),('2.0','affected'),('2.4','affected'),
                                             ('2.4.post1','not_affected'),('2.5','not_affected')])
def test_introduced_and_last_affected(version,expected):
    assert status(version,advisory(events=[{'introduced':'2.0'},{'last_affected':'2.4'}]))==expected


@pytest.mark.parametrize('version,expected',[('1.0','not_affected'),('1.5','affected'),('2.0','not_affected'),
                                             ('3.1','affected'),('3.2','not_affected')])
def test_multiple_intervals_in_one_range_ignore_event_order(version,expected):
    events=[{'fixed':'3.2'},{'introduced':'3.0'},{'fixed':'2.0'},{'introduced':'1.5'}]
    assert status(version,advisory(events=events))==expected


def test_introduced_without_fix_affects_everything_after():
    assert status('99.0',advisory(events=[{'introduced':'1.0'}]))=='affected'
    assert status('0.9',advisory(events=[{'introduced':'1.0'}]))=='not_affected'


def test_explicit_versions_list_matches_equivalent_spellings():
    adv=advisory(events=None,versions=['2.31','2.30.0'])
    assert status('2.31.0',adv)=='affected'
    assert status('2.32.0',adv)=='not_affected'


def test_advisory_names_are_pep503_normalised():
    assert status('1.0',advisory(name='Zope_Interface',events=[{'introduced':'0'}]),name='zope.interface')=='affected'


@pytest.mark.parametrize('reverse',[False,True])
def test_any_affected_entry_wins_over_other_entries_of_one_advisory(reverse):
    adv=advisory(events=[{'introduced':'5.0'}])
    adv['affected'].append({'package':{'ecosystem':'PyPI','name':'requests'},'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'}]}]})
    adv['affected'].append({'package':{'ecosystem':'PyPI','name':'requests'},'ranges':[{'type':'SEMVER','events':[{'introduced':'0'}]}]})
    if reverse:adv['affected'].reverse()
    assert status('1.0',adv)=='affected'
    adv['affected']=[e for e in adv['affected'] if e['ranges'][0]['events']!=[{'introduced':'0'}] or e['ranges'][0]['type']=='SEMVER']
    assert status('1.0',adv)=='unknown'


def test_zero_length_range_at_one_version_is_not_affected():
    assert status('1.0',advisory(events=[{'fixed':'1.0'},{'introduced':'1.0'}]))=='not_affected'
    assert status('1.0',advisory(events=[{'introduced':'1.0'},{'last_affected':'1.0'}]))=='affected'


# --- Unknown, never unaffected ----------------------------------------------

def test_legacy_installed_version_is_unknown():
    out=pam.match(inventory(('requests','2004d')),[advisory()])
    (res,)=out['results']
    assert res['status']=='unknown' and 'not PEP 440' in res['reason']
    assert out['counts']=={'affected':0,'not_affected':0,'unknown':1}
    assert any('unknown, not unaffected' in g for g in out['gaps'])


def test_legacy_installed_version_listed_literally_is_affected():
    assert status('2004d',advisory(events=None,versions=['2004d']))=='affected'
    assert status('2004d',advisory(events=None,versions=['2004e']))=='unknown'


@pytest.mark.parametrize('rng,reason',[
    ({'type':'SEMVER','events':[{'introduced':'0'}]},'not supported'),
    ({'type':'GIT','repo':'x','events':[{'introduced':'abc'}]},'not supported'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'not-a-version'}]},'not PEP 440'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'0'},{'limit':'3.0'}]},'limit'),
    ({'type':'ECOSYSTEM','events':[{'fixed':'3.0'}]},'no introduced'),
    ({'type':'ECOSYSTEM','events':[]},'no events'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'0','fixed':'1'}]},'malformed'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'0'}]*(pam.MAX_EVENTS+1)},'more than'),
    ('nope','malformed'),
])
def test_undecidable_ranges_are_unknown(rng,reason):
    adv=advisory();adv['affected'][0]['ranges']=[rng]
    out=pam.match(inventory(('requests','2.31.0')),[adv])
    (res,)=out['results']
    assert res['status']=='unknown' and reason in res['reason']


def test_affected_range_beats_an_unsupported_sibling_range():
    adv=advisory();adv['affected'][0]['ranges'].insert(0,{'type':'SEMVER','events':[{'introduced':'0'}]})
    assert status('2.31.0',adv)=='affected'
    assert status('2.33.0',adv)=='unknown'


# --- Attribution, coverage and input bounds ----------------------------------

def test_one_advisory_two_environments_gives_two_results():
    out=pam.match(inventory(('requests','2.31.0'),workload=True),[advisory()])
    assert [(r['environment'],r['workload'],r['status']) for r in out['results']]==[
        ('host:system',None,'affected'),(f'workload:docker:{CID}:site',f'docker:{CID}','affected')]
    assert all(r['advisory']=='GHSA-aaaa-bbbb-cccc' and r['aliases']==['CVE-2024-35195'] for r in out['results'])


def test_unmatched_components_get_no_result_and_the_gap_says_so():
    out=pam.match(inventory(('flask','3.0.0')),[advisory()])
    assert out['results']==[] and out['advisories']==1
    assert any('not proven safe' in g for g in out['gaps'])


def test_inventory_coverage_gaps_carry_over():
    inv=inventory(('requests','2.31.0'),accessible=False)
    out=pam.match(inv,[advisory()])
    assert out['results']==[]
    assert any('was not accessible' in g for g in out['gaps'])


def test_other_ecosystems_and_withdrawn_advisories_never_match():
    npm=advisory(adv_id='GHSA-npm1-xxxx-yyyy');npm['affected'][0]['package']['ecosystem']='npm'
    gone=advisory(adv_id='PYSEC-2024-1',withdrawn='2024-06-01T00:00:00Z')
    out=pam.match(inventory(('requests','2.31.0')),[npm,gone])
    assert out['results']==[] and out['other_ecosystem']==1 and out['withdrawn']==1 and out['rejected']==0


def test_duplicate_ids_collapse_when_identical_and_conflict_otherwise():
    out=pam.match(inventory(('requests','2.31.0')),[advisory(),advisory()])
    assert out['advisories']==1 and out['rejected']==0 and len(out['results'])==1
    other=advisory(events=[{'introduced':'0'},{'fixed':'1.0'}])
    out=pam.match(inventory(('requests','2.31.0')),[advisory(),other,advisory()])
    assert out['results']==[] and out['conflicts']==['GHSA-aaaa-bbbb-cccc'] and out['rejected']==3
    assert any('conflicting content' in g for g in out['gaps'])


@pytest.mark.parametrize('mutate',[
    lambda a:a.update(id='bad id'),lambda a:a.update(id=None),lambda a:a.update(aliases='CVE-1'),
    lambda a:a.update(aliases=['x y']),lambda a:a.update(aliases=['A']*(pam.MAX_ALIASES+1)),
    lambda a:a.update(affected=[]),lambda a:a.update(affected='x'),lambda a:a.update(withdrawn=True),
    lambda a:a.update(affected=[{'package':{'ecosystem':'PyPI','name':'re quests'},'ranges':[]}]),
    lambda a:a['affected'][0].update(ranges=[],versions=[]),
    lambda a:a['affected'][0].update(versions=['1']*(pam.MAX_VERSIONS+1)),
    lambda a:a['affected'][0].update(ranges=[{}]*(pam.MAX_RANGES+1)),
    lambda a:a['affected'][0].update(versions=[1]),
    lambda a:a['affected'][0].update(package='requests'),
    lambda a:a.update(affected=[a['affected'][0]]*(pam.MAX_AFFECTED+1)),
])
def test_malformed_advisories_are_counted_and_skipped(mutate):
    adv=advisory();mutate(adv)
    out=pam.match(inventory(('requests','2.31.0')),[adv,'junk'])
    assert out['results']==[] and out['rejected']==2 and out['advisories']==0
    assert any('2 malformed or conflicting advisory' in g for g in out['gaps'])


def test_advisory_count_is_bounded():
    advs=[advisory(adv_id=f'PYSEC-{i}') for i in range(pam.MAX_ADVISORIES+1)]
    out=pam.match(inventory(('requests','2.31.0')),advs)
    assert out['truncated'] and out['advisories']==pam.MAX_ADVISORIES
    assert len(out['results'])==pam.MAX_ADVISORIES
    assert any('matching is incomplete' in g for g in out['gaps'])


@pytest.mark.parametrize('inv,advs',[(None,None),({},[]),({'components':'x'},'x'),({'components':[1,{'name':1}]},[advisory()])])
def test_hostile_top_level_input_is_refused_without_errors(inv,advs):
    out=pam.match(inv,advs)
    assert out['results']==[]


def test_module_is_pure_stdlib_only():
    tree=ast.parse(pathlib.Path(pam.__file__).read_text())
    imported=set()
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):imported.update(a.name for a in node.names)
        elif isinstance(node,ast.ImportFrom):imported.add(node.module)
    assert imported<={'re','app.python_dependency_inventory'}
