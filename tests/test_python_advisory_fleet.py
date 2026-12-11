"""Fleet PyPI advisory exposure rollup (#2630, part of #336)."""
import ast
import copy
import pathlib

import pytest

from app import python_advisory_fleet as fleet
from app import python_advisory_match as pam
from app import python_dependency_coverage as cov
from app import python_dependency_evidence as pe

NOW=1_800_000_000
LOCAL='/usr/local/lib/python3.12/dist-packages'
SITE='/usr/lib/python3.12/site-packages'
ADV={'id':'GHSA-aaaa-bbbb-cccc','affected':[{'package':{'ecosystem':'PyPI','name':'requests'},
     'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'2.32.0'}]}]}]}
ADV2={'id':'PYSEC-2024-1','affected':[{'package':{'ecosystem':'PyPI','name':'jinja2'},
      'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'3.1.4'}]}]}]}


def env(path,dists,accessible=True,installer='pip'):
    item={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':accessible}
    if accessible:item['distributions']=[{'name':n,'version':v,'format':'dist-info','installer':installer} for n,v in dists]
    return item


def server(environments,advisories=(ADV,ADV2),state='current',at=NOW-60):
    raw={'version':1,'collected_at':at,'environments':list(environments)}
    evidence,reason=pe.classify(raw,NOW)
    assert reason is None,reason
    coverage=cov.classify({'state':state,'evidence':evidence},NOW,86400)
    return {'coverage':coverage,'match':pam.match(evidence,list(advisories))}


def by_id(result):
    return {a['advisory']:a for a in result['advisories']}


def test_affected_and_not_affected_servers_across_the_fleet():
    result=fleet.summarize({
        'web-1':server([env(LOCAL,[('requests','2.31.0'),('jinja2','3.1.4')])]),
        'web-2':server([env(LOCAL,[('requests','2.32.0')])]),
        'db-1':server([env(LOCAL,[('flask','3.0.0')])]),
    })
    adv=by_id(result)
    assert adv['GHSA-aaaa-bbbb-cccc']['affected']==[{'server':'web-1','components':['host:usr-local-lib-python3.12-dist-packages|requests']}]
    assert adv['GHSA-aaaa-bbbb-cccc']['result_counts']=={'affected':1,'unknown':0,'vendor_managed':0,'not_affected':1}
    assert adv['PYSEC-2024-1']['affected']==[] and adv['PYSEC-2024-1']['result_counts']['not_affected']==1
    assert result['complete_servers']==['db-1','web-1','web-2'] and result['unknown_servers']==[]
    # No server list ever reads as "not affected".
    assert all('not_affected' not in a for a in result['advisories'])
    assert fleet.GAPS[0] in result['gaps']


def test_unknown_versions_and_vendor_managed_are_listed_separately():
    result=fleet.summarize({
        'a':server([env(LOCAL,[('requests','2.31.0-custom-build')])]),
        'b':server([env(SITE,[('requests','2.25.1')],installer='rpm')]),
    })
    adv=by_id(result)['GHSA-aaaa-bbbb-cccc']
    assert [s['server'] for s in adv['unknown']]==['a']
    assert [s['server'] for s in adv['vendor_managed']]==['b']
    assert adv['affected']==[]


@pytest.mark.parametrize('environments,state,reason',[
    ([env(LOCAL,[],accessible=False),env(SITE,[('requests','2.31.0')])],'current','coverage_not_complete'),
    ([env(LOCAL,[('requests','2.31.0')])],'stale','coverage_not_complete'),
])
def test_incomplete_coverage_keeps_affected_evidence_but_marks_the_server_unknown(environments,state,reason):
    result=fleet.summarize({'s1':server(environments,state=state)})
    assert result['complete_servers']==[]
    assert result['unknown_servers'][0]['server']=='s1' and reason in result['unknown_servers'][0]['reasons']
    assert [s['server'] for s in by_id(result)['GHSA-aaaa-bbbb-cccc']['affected']]==['s1']
    assert any('exposure to every listed advisory is unknown' in g for g in result['gaps'])


def test_missing_match_is_unknown_not_clear():
    entry=server([env(LOCAL,[('requests','2.31.0')])]);entry['match']=None
    result=fleet.summarize({'s1':entry})
    assert result['unknown_servers'][0]['reasons']==['match_missing'] and result['advisories']==[]


def test_truncated_or_rejecting_match_is_unknown():
    truncated=server([env(LOCAL,[('requests','2.31.0')])]);truncated['match']['truncated']=True
    rejecting=server([env(LOCAL,[('requests','2.31.0')])],advisories=(ADV,{'id':'bad id'}))
    result=fleet.summarize({'t':truncated,'r':rejecting})
    reasons={u['server']:u['reasons'] for u in result['unknown_servers']}
    assert reasons=={'r':['advisories_rejected'],'t':['match_truncated']}
    assert [s['server'] for s in by_id(result)['GHSA-aaaa-bbbb-cccc']['affected']]==['r','t']


@pytest.mark.parametrize('entry',[None,[],'x',{},{'coverage':None},{'coverage':{'status':'done'}},
                                  {'coverage':{'status':['complete']}}])
def test_malformed_entries_are_unknown(entry):
    good=server([env(LOCAL,[('requests','2.31.0')])])
    result=fleet.summarize({'bad':entry,'good':good})
    assert result['unknown_servers']==[{'server':'bad','reasons':['malformed_entry'],'messages':[fleet.REASONS['malformed_entry']]}]
    assert result['complete_servers']==['good']


@pytest.mark.parametrize('match',[[],'x',{'results':{}},{'results':[],'truncated':0,'rejected':0,'conflicts':[]},
                                  {'results':[],'truncated':False,'rejected':-1,'conflicts':[]},
                                  {'results':[],'truncated':False,'rejected':True,'conflicts':[]},
                                  {'results':[],'truncated':False,'rejected':10**400,'conflicts':[]},
                                  {'results':[],'truncated':False,'rejected':0,'conflicts':None}])
def test_malformed_match_is_unknown_and_contributes_nothing(match):
    entry=server([env(LOCAL,[('requests','2.31.0')])]);entry['match']=match
    result=fleet.summarize({'s':entry})
    assert result['unknown_servers'][0]['reasons']==['match_malformed'] and result['advisories']==[]


@pytest.mark.parametrize('bad',[None,[],{'advisory':['x'],'status':'affected','component':'c'},
                                {'advisory':'A-1','status':{},'component':'c'},
                                {'advisory':'A-1','status':'safe','component':'c'},
                                {'advisory':'A-1','status':'affected','component':['c']},
                                {'advisory':'A-1','status':'affected','component':''},
                                {'advisory':'bad id','status':'affected','component':'c'}])
def test_malformed_results_are_skipped_and_flagged(bad):
    entry=server([env(LOCAL,[('requests','2.31.0')])]);entry['match']['results'].append(bad)
    result=fleet.summarize({'s':entry})
    assert result['unknown_servers'][0]['reasons']==['results_malformed']
    assert list(by_id(result))==['GHSA-aaaa-bbbb-cccc']


@pytest.mark.parametrize('key',[1,None,('a',),'','-bad','x'*37,'a b'])
def test_malformed_server_ids_are_counted_and_skipped(key):
    result=fleet.summarize({key:server([env(LOCAL,[('requests','2.31.0')])]),'ok':server([env(LOCAL,[])])})
    assert result['malformed_ids']==1 and result['complete_servers']==['ok']
    assert any('malformed or duplicate server ID' in g for g in result['gaps'])
    assert by_id(result)=={}


@pytest.mark.parametrize('key',[10**5000,-10**5000,True,2.5,b'ok',frozenset({'a'})],
                         ids=['huge-int','huge-negative-int','bool','float','bytes','frozenset'])
def test_non_string_server_ids_never_abort_the_rollup(key):
    # str() of an oversized int raises ValueError; such a key is one malformed ID (#2652).
    entry=server([env(LOCAL,[('requests','2.31.0')])])
    result=fleet.summarize({key:entry,'ok':entry})
    assert result['malformed_ids']==1 and result['servers_checked']==1 and result['complete_servers']==['ok']
    assert result['servers_supplied']==2 and not result['truncated']
    assert [s['server'] for s in by_id(result)['GHSA-aaaa-bbbb-cccc']['affected']]==['ok']
    assert any('1 malformed or duplicate server ID' in g for g in result['gaps'])


def test_malformed_keys_do_not_use_server_bound(monkeypatch):
    monkeypatch.setattr(fleet,'MAX_SERVERS',2)
    entry=server([env(LOCAL,[('requests','2.31.0')])])
    result=fleet.summarize({10**5000:entry,7:entry,'a':entry,'b':entry})
    assert result['malformed_ids']==2 and result['servers_checked']==2 and not result['truncated']


@pytest.mark.parametrize('value',[None,[],'x',1])
def test_non_mapping_input_raises_type_error(value):
    with pytest.raises(TypeError):fleet.summarize(value)


def test_server_bound_truncates(monkeypatch):
    monkeypatch.setattr(fleet,'MAX_SERVERS',2)
    entry=server([env(LOCAL,[('requests','2.31.0')])])
    result=fleet.summarize({'a':entry,'b':entry,'c':entry})
    assert result['truncated'] and result['servers_checked']==2 and result['servers_supplied']==3
    assert any('rollup is incomplete' in g for g in result['gaps'])


def test_advisory_bound_truncates(monkeypatch):
    monkeypatch.setattr(fleet,'MAX_ADVISORIES',1)
    result=fleet.summarize({'a':server([env(LOCAL,[('requests','2.31.0'),('jinja2','3.0.0')])])})
    assert result['truncated'] and len(result['advisories'])==1


def test_oversized_result_list_is_flagged(monkeypatch):
    monkeypatch.setattr(fleet,'MAX_RESULTS',1)
    result=fleet.summarize({'a':server([env(LOCAL,[('requests','2.31.0'),('jinja2','3.0.0')])])})
    assert result['unknown_servers'][0]['reasons']==['results_malformed']


def test_components_deduplicated_and_bounded(monkeypatch):
    monkeypatch.setattr(fleet,'MAX_COMPONENTS',1)
    entry=server([env(LOCAL,[('requests','2.31.0')]),env('/usr/local/lib/python3.11/dist-packages',[('requests','2.0')])])
    entry['match']['results'].append(copy.deepcopy(entry['match']['results'][0]))
    result=fleet.summarize({'a':entry})
    adv=by_id(result)['GHSA-aaaa-bbbb-cccc']
    assert len(adv['affected'][0]['components'])==1 and adv['result_counts']['affected']==3


def test_input_is_not_mutated_and_output_is_deterministic():
    servers={'b':server([env(LOCAL,[('requests','2.31.0')])]),'a':server([env(LOCAL,[('jinja2','3.0')])])}
    before=copy.deepcopy(servers)
    first=fleet.summarize(servers);second=fleet.summarize(dict(reversed(list(servers.items()))))
    assert servers==before and first==second


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(fleet.__file__).read_text())
    imported={a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imported|={(n.module or '').split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert imported<= {'re'}
    names={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}
    assert not names&{'open','exec','eval','__import__'}
