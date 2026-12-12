import ast
import pathlib

import pytest

from app import maven_advisory_match as mam

CID='b'*64


def comp(group='org.apache.logging.log4j',artifact='log4j-core',version='2.14.1',archive_path='/opt/app/lib/log4j-core.jar',
         root='host:apps',workload=None):
    archive=f'{root}|{archive_path}'
    out={'key':f'{archive}|{group}:{artifact}','ecosystem':'maven','root':root,
         'scope':'host' if workload is None else 'workload','workload':workload,'archive':archive,
         'archive_path':archive_path,'group_id':group,'artifact_id':artifact}
    if version is not None:out['version']=version
    return out


def inventory(*components,gaps=()):
    return {'ecosystem':'maven','components':list(components),'gaps':list(gaps)}


def advisory(name='org.apache.logging.log4j:log4j-core',events=({'introduced':'2.0-beta9'},{'fixed':'2.15.0'}),
             versions=None,adv_id='GHSA-jfh8-c2jp-5v3q',range_type='ECOSYSTEM',**extra):
    entry={'package':{'ecosystem':'Maven','name':name}}
    if events is not None:entry['ranges']=[{'type':range_type,'events':list(events)}]
    if versions is not None:entry['versions']=list(versions)
    adv={'id':adv_id,'aliases':['CVE-2021-44228'],'affected':[entry]}
    adv.update(extra);return adv


def result(version,adv):
    out=mam.match(inventory(comp(version=version)),[adv])
    assert len(out['results'])==1,out
    return out['results'][0]


def status(version,adv):
    return result(version,adv)['status']


# --- Maven version ordering ---------------------------------------------------

# Ascending chain; every adjacent order was confirmed against Maven 3.9.11's
# org.apache.maven.artifact.versioning.ComparableVersion.
ORDERED=['0.0.1','0.1','0.9','0.10','1-alpha','1-alpha1','1-alpha-2','1.0-alpha10','1-a11','1-beta','1.0b1',
         '1-milestone1','1-m2','1-rc','1-cr1','1.0-RC2','1-SNAPSHOT','1','1-sp','1-sp1','1-android','1-jre',
         '1-jre8','1.0.1','1.1-beta1','1.1','1.9','1.10','2.0-rc1','2','2.0.0.1','10']


def test_ordered_chain_matches_maven():
    keys=[mam.version_key(v) for v in ORDERED]
    assert None not in keys
    for a,b in zip(keys,keys[1:]):
        assert mam.compare(a,b)==-1 and mam.compare(b,a)==1


@pytest.mark.parametrize('a,b',[('1','1.0'),('1','1.0.0'),('1.0','1.0.0'),('01','1'),('1.01','1.1'),('1-final','1'),
                                ('1.0.Final','1'),('5.4.2.Final','5.4.2'),('1.0.GA','1-ga'),('1.0.RELEASE','1'),
                                ('1-rc1','1-cr1'),('1.0-RC-1','1-rc1'),('1-alpha0','1-alpha'),('1a1','1-alpha1'),
                                ('1b2','1-beta-2'),('1m3','1-milestone3'),('1-ALPHA','1-alpha'),('1-Jre','1-jre'),
                                ('1-sp0','1-sp'),('1.0-alpha','1-alpha')])
def test_equal_precedence(a,b):
    assert mam.version_key(a) is not None
    assert mam.compare(mam.version_key(a),mam.version_key(b))==0


@pytest.mark.parametrize('text',[
    '','x','v1.0','1..0','.1','1.','1-','1-1','1.0-0','1.0.RC1','1.0.alpha','1.0.sp1','1.0.Final1',
    '1.0-beta-2-SNAPSHOT','1.0-alpha.1','1.0-rc1-jre','1-a','1-b','1-m','1-a-1','1.0-ga1','1-final-1','1-release2',
    '${project.version}','1.0 ','1.0+build','1_0','1.0-é','9'*129,None,1,1.0,['1']])
def test_unsupported_forms_have_no_key(text):
    assert mam.version_key(text) is None


def test_compare_is_a_total_order_on_supported_versions():
    keys=[mam.version_key(v) for v in ORDERED]
    for a in keys:
        for b in keys:
            assert mam.compare(a,b)==-mam.compare(b,a)
            assert (mam.compare(a,b)==0)==(a==b)


# --- names --------------------------------------------------------------------

@pytest.mark.parametrize('name',['org.apache:commons','a:b','com.fasterxml.jackson.core:jackson-databind','g_1:a.b-c'])
def test_valid_names(name):
    assert mam.valid_name(name)==name


@pytest.mark.parametrize('name',['commons','a:b:c',':b','a:','a..b:c','a:b c','a/b:c','a:'+'b'*257,None,1])
def test_invalid_names(name):
    assert mam.valid_name(name) is None


def test_names_compare_exactly():
    out=mam.match(inventory(comp(group='Org.Apache.Logging.Log4j')),[advisory()])
    assert out['results']==[]


# --- OSV range evaluation -----------------------------------------------------

@pytest.mark.parametrize('version,expected',[('2.0-beta8','not_affected'),('2.0-beta9','affected'),('2.0-rc1','affected'),
                                              ('2.0','affected'),('2.14.1','affected'),('2.15.0-rc1','affected'),
                                              ('2.15.0','not_affected'),('2.15','not_affected'),('2.16.0','not_affected'),
                                              ('1.2.17','not_affected')])
def test_introduced_fixed_range(version,expected):
    assert status(version,advisory())==expected


def test_introduced_zero_affects_every_version_below_fixed():
    adv=advisory(events=({'introduced':'0'},{'fixed':'1.5'}))
    assert status('0.0.1',adv)=='affected' and status('1.5-SNAPSHOT',adv)=='affected'
    assert status('1.5',adv)=='not_affected' and status('1.5-sp1',adv)=='not_affected'


def test_last_affected_is_inclusive():
    adv=advisory(events=({'introduced':'1.0'},{'last_affected':'1.2'}))
    assert status('1.2',adv)=='affected' and status('1.2.0',adv)=='affected'
    assert status('1.2-sp1',adv)=='not_affected' and status('1.2.1',adv)=='not_affected'
    assert status('1.0-rc1',adv)=='not_affected'


def test_multiple_introduced_fixed_pairs_in_one_range():
    adv=advisory(events=({'introduced':'1.0'},{'fixed':'1.3'},{'introduced':'2.0'},{'fixed':'2.1.4'}))
    assert [status(v,adv) for v in ('0.9','1.1','1.3','1.9','2.0','2.1.3','2.1.4','3')]==[
        'not_affected','affected','not_affected','not_affected','affected','affected','not_affected','not_affected']


def test_unsorted_events_are_evaluated_in_version_order():
    adv=advisory(events=({'fixed':'2.1.4'},{'introduced':'2.0'},{'fixed':'1.3'},{'introduced':'1.0'}))
    assert status('1.1',adv)=='affected' and status('1.5',adv)=='not_affected' and status('2.0.1',adv)=='affected'


def test_equal_version_events_apply_introduced_first():
    adv=advisory(events=({'fixed':'1.0'},{'introduced':'1.0'}))
    assert status('1.0',adv)=='not_affected'


def test_explicit_versions_match_by_literal_or_equal_key():
    adv=advisory(events=None,versions=['1.0.Final','2.3'])
    assert status('1.0.Final',adv)=='affected' and status('1',adv)=='affected' and status('2.3.0',adv)=='affected'
    assert status('2.3.1',adv)=='not_affected'
    unparsed=advisory(events=None,versions=['weird-1.0'])
    assert status('weird-1.0',unparsed)=='affected'


# --- unknown, never unaffected ----------------------------------------------------

@pytest.mark.parametrize('rng,needle',[
    ({'type':'SEMVER','events':[{'introduced':'0'},{'fixed':'2.0'}]},'not supported'),
    ({'type':'GIT','events':[{'introduced':'abc'}]},'not supported'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'0'},{'limit':'3.0'}]},'limit'),
    ({'type':'ECOSYSTEM','events':[{'fixed':'2.0'}]},'no introduced'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'1.0.RC1'}]},'outside the supported'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'0','fixed':'2'}]},'malformed'),
    ({'type':'ECOSYSTEM','events':[{'unknown':'2'}]},'malformed'),
    ({'type':'ECOSYSTEM','events':[]},'no events'),
    ({'type':'ECOSYSTEM','events':[{'introduced':'0'}]*(mam.MAX_EVENTS+1)},'more than'),
    ('not-a-range','malformed'),
])
def test_undecidable_ranges_are_unknown(rng,needle):
    adv=advisory();adv['affected'][0]['ranges']=[rng]
    out=result('1.0',adv)
    assert out['status']=='unknown' and needle in out['reason']


def test_unsupported_installed_version_is_unknown_never_unaffected():
    out=result('2.14.1.RC1',advisory())
    assert out['status']=='unknown' and 'cannot be compared' in out['reason']
    full=mam.match(inventory(comp(version='2.14.1.RC1')),[advisory()])
    assert any('unknown, not unaffected' in g for g in full['gaps'])


def test_positive_evidence_wins_over_unknown_in_one_entry():
    adv=advisory()
    adv['affected'][0]['ranges'].insert(0,{'type':'GIT','events':[{'introduced':'abc'}]})
    assert status('2.14.1',adv)=='affected'
    assert status('2.16',adv)=='unknown'


def test_several_entries_for_one_advisory_affected_then_unknown_wins():
    adv=advisory()
    adv['affected'].append({'package':{'ecosystem':'Maven','name':'org.apache.logging.log4j:log4j-core'},
                            'ranges':[{'type':'GIT','events':[{'introduced':'x'}]}]})
    out=mam.match(inventory(comp(version='2.16')),[adv])
    assert [r['status'] for r in out['results']]==['unknown']
    out=mam.match(inventory(comp(version='2.14')),[adv])
    assert [r['status'] for r in out['results']]==['affected']


# --- advisory validation and accounting ------------------------------------------

def test_malformed_advisories_are_counted_and_skipped():
    bad=[None,'x',{'id':'bad id','affected':[]},advisory(adv_id='A-1',aliases=['bad alias']),
         {'id':'A-2','affected':[]},{'id':'A-3','affected':[{'package':'x'}]},
         advisory(adv_id='A-4',name='no-colon'),advisory(adv_id='A-5',events=None),
         advisory(adv_id='A-6',withdrawn=5),advisory(adv_id='A-7',versions=[''],events=None),
         advisory(adv_id='A-8',aliases=['X']*(mam.MAX_ALIASES+1))]
    out=mam.match(inventory(comp()),bad+[advisory()])
    assert out['rejected']==len(bad) and out['advisories']==1
    assert [r['advisory'] for r in out['results']]==['GHSA-jfh8-c2jp-5v3q']
    assert any('malformed' in g for g in out['gaps'])


def test_conflicting_ids_skip_both_and_identical_repeats_collapse():
    a=advisory();b=advisory(events=({'introduced':'0'},{'fixed':'9'}))
    out=mam.match(inventory(comp()),[a,b])
    assert out['conflicts']==['GHSA-jfh8-c2jp-5v3q'] and out['results']==[] and out['rejected']==2
    out=mam.match(inventory(comp()),[a,advisory(),a])
    assert out['conflicts']==[] and out['rejected']==0 and len(out['results'])==1
    out=mam.match(inventory(comp()),[a,b,advisory()])
    assert out['results']==[] and out['rejected']==3


def test_withdrawn_and_other_ecosystem_advisories_are_counted_not_matched():
    other=advisory(adv_id='PYSEC-1');other['affected'][0]['package']['ecosystem']='PyPI'
    withdrawn=advisory(adv_id='GHSA-w',withdrawn='2022-01-01T00:00:00Z')
    out=mam.match(inventory(comp()),[other,withdrawn])
    assert out['other_ecosystem']==1 and out['withdrawn']==1 and out['results']==[]


def test_mixed_ecosystem_advisory_matches_only_maven_entries():
    adv=advisory()
    adv['affected'].insert(0,{'package':{'ecosystem':'npm','name':'not maven'},'ranges':'ignored'})
    assert status('2.14.1',adv)=='affected'


def test_advisory_count_is_bounded():
    many=[advisory(adv_id=f'A-{i}',name=f'g:a{i}') for i in range(mam.MAX_ADVISORIES+1)]
    out=mam.match(inventory(comp()),many)
    assert out['truncated'] and out['advisories']==mam.MAX_ADVISORIES
    assert any('More than' in g for g in out['gaps'])


@pytest.mark.parametrize('field,limit',[('affected',mam.MAX_AFFECTED),('ranges',mam.MAX_RANGES),('versions',mam.MAX_VERSIONS)])
def test_entry_bounds_reject_the_advisory(field,limit):
    adv=advisory(versions=['1'])
    if field=='affected':adv['affected']=adv['affected']*(limit+1)
    else:adv['affected'][0][field]=adv['affected'][0][field][:1]*(limit+1)
    out=mam.match(inventory(comp()),[adv])
    assert out['rejected']==1 and out['results']==[]


# --- components, attribution and gaps -------------------------------------------------

def test_result_attribution_and_shaded_components():
    shaded=comp(group='com.google.guava',artifact='guava',version='31.1-jre',archive_path='/srv/app.jar',
                root='workload:docker:'+CID+':app',workload='docker:'+CID)
    own=comp(group='com.example',artifact='app',version='1.0',archive_path='/srv/app.jar',
             root='workload:docker:'+CID+':app',workload='docker:'+CID)
    guava=advisory(name='com.google.guava:guava',events=({'introduced':'0'},{'fixed':'32.0.0-android'}),adv_id='GHSA-7g45-4rm6-3mm3',
                   aliases=['CVE-2023-2976'])
    out=mam.match(inventory(own,shaded),[guava])
    assert out['results']==[{'component':shaded['key'],'archive':shaded['archive'],'root':shaded['root'],'scope':'workload',
                             'workload':'docker:'+CID,'name':'com.google.guava:guava','version':'31.1-jre',
                             'advisory':'GHSA-7g45-4rm6-3mm3','aliases':['CVE-2023-2976'],'status':'affected',
                             'reason':'version 31.1-jre is inside an affected range'}]
    assert status('32.1.2-jre',advisory(events=({'introduced':'0'},{'fixed':'32.0.0-android'})))=='not_affected'


def test_same_coordinates_in_two_archives_stay_distinct():
    a=comp(archive_path='/a/lib/x.jar');b=comp(archive_path='/b/lib/x.jar',version='2.17.1')
    out=mam.match(inventory(b,a),[advisory()])
    assert [(r['component'],r['status']) for r in out['results']]==[(a['key'],'affected'),(b['key'],'not_affected')]


def test_invalid_components_are_counted():
    bad=[comp(group='bad group'),comp(artifact=''),comp(version=None),comp(version=''),comp(version='1'*(mam.MAX_VERSION+1)),
         comp(version=3)]
    out=mam.match(inventory(*bad,'not-a-dict'),[advisory()])
    assert out['invalid_components']==len(bad) and out['results']==[]
    assert any('no valid Maven coordinates' in g for g in out['gaps'])


def test_inventory_gaps_carry_over_and_standing_gaps_remain():
    out=mam.match(inventory(comp(),gaps=['root x was not accessible',mam.GAPS[0],7]),[])
    assert out['gaps'][:2]==mam.GAPS and 'root x was not accessible' in out['gaps']
    assert out['gaps'].count(mam.GAPS[0])==1 and 7 not in out['gaps']


@pytest.mark.parametrize('inv,advs',[(None,None),('x',{}),({'components':'x'},[]),({},[advisory()])])
def test_hostile_top_level_inputs_are_safe(inv,advs):
    out=mam.match(inv,advs)
    assert out['results']==[] and out['gaps'][:2]==mam.GAPS


def test_counts_summarise_results():
    out=mam.match(inventory(comp(version='2.14.1',archive_path='/a.jar'),comp(version='2.17.1',archive_path='/b.jar'),
                            comp(version='2.14.1.RC1',archive_path='/c.jar')),[advisory()])
    assert out['counts']=={'affected':1,'not_affected':1,'unknown':1}


# --- purity -------------------------------------------------------------------

def test_module_is_pure():
    tree=ast.parse(pathlib.Path(mam.__file__).read_text())
    imports={a.name for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imports|={n.module for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert imports=={'re'}
