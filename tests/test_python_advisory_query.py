import ast
import pathlib

import pytest

from app import python_advisory_query as paq
from app import python_dependency_inventory as pdi

CID='a'*64


def env(env_id='system',path='/usr/lib/python3/dist-packages',dists=None,**over):
    item={'id':env_id,'scope':'host','path':path,'accessible':True,
          'distributions':dists if dists is not None else [
              {'name':'requests','version':'2.31.0','format':'dist-info','installer':'pip'},
              {'name':'Jinja2','version':'3.1.2','format':'dist-info'}]}
    item.update(over);return item


def wl(dists):
    return {'id':'site','scope':'workload','runtime':'docker','container_id':CID,
            'path':'/usr/local/lib/python3.12/site-packages','accessible':True,'distributions':dists}


def inv(*envs):
    return pdi.normalize({'collected_at':1765300000,'environments':list(envs)})


def record(adv_id,name='jinja2'):
    return {'id':adv_id,'affected':[{'package':{'ecosystem':'PyPI','name':name},
                                     'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':'3.1.3'}]}]}]}


def drive(state,responses):
    """Run the pagination loop with canned responses, returning the bodies sent."""
    sent=[];responses=list(responses)
    while (body:=paq.next_request(state)) is not None:
        sent.append(body)
        paq.apply_response(state,responses.pop(0) if responses else {'results':[{}]*len(body['queries'])})
    return sent


def test_plan_deduplicates_one_name_and_version_across_environments():
    state=paq.plan(inv(env(),wl([{'name':'jinja2','version':'3.1.2','format':'dist-info'},
                                 {'name':'requests','version':'2.32.0','format':'dist-info'}])))
    body=paq.next_request(state)
    assert body=={'queries':[
        {'package':{'ecosystem':'PyPI','name':'jinja2'},'version':'3.1.2'},
        {'package':{'ecosystem':'PyPI','name':'requests'},'version':'2.31.0'},
        {'package':{'ecosystem':'PyPI','name':'requests'},'version':'2.32.0'}]}
    shared=state['queries'][0]
    assert shared['components']==['host:system|jinja2',f'workload:docker:{CID}:site|jinja2']
    assert state['skipped']==0 and state['truncated'] is False


def test_single_page_answers_split_ids_from_no_advisory_and_hand_records_to_the_matcher():
    state=paq.plan(inv(env()))
    sent=drive(state,[{'results':[{'vulns':[{'id':'GHSA-h75v-3vvj-5mfj','modified':'x'},{'id':'PYSEC-2024-1'},
                                            {'id':'GHSA-h75v-3vvj-5mfj'}]},{}]}])
    assert len(sent)==1
    assert paq.advisory_ids(state)==['GHSA-h75v-3vvj-5mfj','PYSEC-2024-1']
    out=paq.summary(state,{'GHSA-h75v-3vvj-5mfj':record('GHSA-h75v-3vvj-5mfj'),'PYSEC-2024-1':record('PYSEC-2024-1')})
    assert [r['id'] for r in out['records']]==['GHSA-h75v-3vvj-5mfj','PYSEC-2024-1']
    by={c['component']:c for c in out['components']}
    assert by['host:system|jinja2']['outcome']=='answered'
    assert by['host:system|jinja2']['advisories']==['GHSA-h75v-3vvj-5mfj','PYSEC-2024-1']
    assert by['host:system|requests']['outcome']=='no_advisory'
    assert out['counts']=={'answered':1,'no_advisory':1,'unanswered':0,'unretrieved':0}
    assert any('not proof of safety' in g for g in out['gaps'])
    assert out['unretrieved']==[]


def test_page_tokens_are_followed_only_for_queries_that_return_one():
    state=paq.plan(inv(env()))
    sent=drive(state,[
        {'results':[{'vulns':[{'id':'A-1'}],'next_page_token':'tok'},{'vulns':[]}]},
        {'results':[{'vulns':[{'id':'A-2'},{'id':'A-1'}]}]}])
    assert sent[1]=={'queries':[{'package':{'ecosystem':'PyPI','name':'jinja2'},'version':'3.1.2','page_token':'tok'}]}
    q=state['queries'][0]
    assert q['status']=='answered' and q['ids']==['A-1','A-2'] and q['pages']==2
    assert state['queries'][1]['status']=='answered' and state['queries'][1]['ids']==[]


def test_page_limit_leaves_paged_queries_unanswered_not_clean():
    state=paq.plan(inv(env()))
    responses=[{'results':[{'vulns':[{'id':'A-1'}],'next_page_token':'t'},{}]}]+[
        {'results':[{'vulns':[{'id':'A-1'}],'next_page_token':'t'}]}]*(paq.MAX_PAGES-1)
    sent=drive(state,responses)
    assert len(sent)==paq.MAX_PAGES
    out=paq.summary(state,{'A-1':record('A-1')})
    by={c['component']:c for c in out['components']}
    assert by['host:system|jinja2']['outcome']=='unanswered'
    assert by['host:system|jinja2']['advisories']==[]
    assert 'result pages' in by['host:system|jinja2']['reason']
    assert by['host:system|requests']['outcome']=='no_advisory'
    assert out['records']==[] and paq.advisory_ids(state)==[]
    assert any('not absent' in g for g in out['gaps'])


@pytest.mark.parametrize('payload',[None,[],{},{'results':None},{'results':[{}]},{'results':[{},{},{}]}])
def test_incomplete_or_malformed_batch_leaves_every_pending_query_unanswered(payload):
    state=paq.plan(inv(env()))
    paq.next_request(state);paq.apply_response(state,payload)
    assert paq.next_request(state) is None
    out=paq.summary(state,{})
    assert {c['outcome'] for c in out['components']}=={'unanswered'}
    assert out['counts']['unanswered']==2 and out['counts']['no_advisory']==0


@pytest.mark.parametrize('item,reason',[
    ('x','malformed result'),
    ({'vulns':'GHSA-1'},'malformed advisory list'),
    ({'vulns':[{'id':'../etc'}]},'invalid advisory id'),
    ({'vulns':[{'id':None}]},'invalid advisory id'),
    ({'vulns':['GHSA-1']},'invalid advisory id'),
    ({'vulns':[],'next_page_token':7},'malformed page token'),
    ({'vulns':[],'next_page_token':'t'*(paq.MAX_TOKEN+1)},'malformed page token'),
])
def test_one_malformed_item_leaves_only_its_query_unanswered(item,reason):
    state=paq.plan(inv(env()))
    paq.next_request(state);paq.apply_response(state,{'results':[item,{'vulns':[{'id':'B-1'}]}]})
    jinja,requests=state['queries']
    assert jinja['status']=='unanswered' and reason in jinja['reason']
    assert requests['status']=='answered' and requests['ids']==['B-1']


def test_an_earlier_page_does_not_survive_a_later_malformed_page():
    state=paq.plan(inv(env(dists=[{'name':'jinja2','version':'3.1.2','format':'dist-info'}])))
    drive(state,[{'results':[{'vulns':[{'id':'A-1'}],'next_page_token':'t'}]},{'results':[{'vulns':[{'id':'bad id'}]}]}])
    out=paq.summary(state,{'A-1':record('A-1')})
    assert out['components'][0]['outcome']=='unanswered' and out['components'][0]['advisories']==[]
    assert paq.advisory_ids(state)==[] and out['records']==[]


def test_too_many_ids_for_one_query_is_unanswered():
    state=paq.plan(inv(env(dists=[{'name':'jinja2','version':'3.1.2','format':'dist-info'}])))
    paq.next_request(state)
    paq.apply_response(state,{'results':[{'vulns':[{'id':f'A-{i}'} for i in range(paq.MAX_IDS_PER_QUERY+1)]}]})
    assert state['queries'][0]['status']=='unanswered'


def test_unretrieved_records_stay_unknown_for_the_components_that_listed_them():
    state=paq.plan(inv(env(),wl([{'name':'jinja2','version':'3.1.2','format':'dist-info'}])))
    drive(state,[{'results':[{'vulns':[{'id':'A-1'},{'id':'A-2'},{'id':'A-3'},{'id':'A-4'}]},{}]}])
    out=paq.summary(state,{'A-1':record('A-1'),'A-2':'Advisory detail could not be retrieved',
                           'A-3':record('A-other')})
    assert [r['id'] for r in out['records']]==['A-1']
    assert out['unretrieved']==[{'advisory':'A-2','reason':'Advisory detail could not be retrieved'},
                                {'advisory':'A-3','reason':'the advisory record was not retrieved'},
                                {'advisory':'A-4','reason':'the advisory record was not retrieved'}]
    jinja=[c for c in out['components'] if c['name']=='jinja2']
    assert len(jinja)==2
    for comp in jinja:
        assert comp['outcome']=='answered'
        assert [u['advisory'] for u in comp['unknown']]==['A-2','A-3','A-4']
    assert out['counts']['unretrieved']==2
    assert any('3 advisory record(s) could not be retrieved; 2 component(s)' in g for g in out['gaps'])


def test_malformed_components_are_counted_and_inventory_gaps_carry_over():
    good=inv(env())
    good['components']+= [None,{'key':'x','name':'Not_Normal','version':'1'},
                          {'key':'y','name':'ok','version':'bad version'},{'name':'ok','version':'1'}]
    state=paq.plan(good)
    assert state['skipped']==4 and len(state['queries'])==2
    assert any('4 malformed component' in g for g in state['gaps'])
    assert all(g in state['gaps'] for g in good['gaps'])
    assert paq.plan(None)['queries']==[] and paq.next_request(paq.plan({}) ) is None


@pytest.mark.parametrize('bad',[5,None,'abc',{'x':1},['ok gap',7]])
def test_malformed_inventory_gaps_do_not_raise_or_split_and_are_reported(bad):
    good=inv(env())
    good['gaps']=bad
    state=paq.plan(good)
    assert len(state['queries'])==2
    assert paq.MALFORMED_GAPS in state['gaps']
    assert not any(g in ('a','b','c','x') for g in state['gaps'])
    if isinstance(bad,list):assert 'ok gap' in state['gaps']
    assert paq.MALFORMED_GAPS in paq.summary(state,{})['gaps']


def test_absent_or_well_formed_inventory_gaps_add_no_malformed_gap():
    good=inv(env())
    assert paq.MALFORMED_GAPS not in paq.plan(good)['gaps']
    good.pop('gaps',None)
    assert paq.MALFORMED_GAPS not in paq.plan(good)['gaps']


def test_more_than_the_batch_limit_is_truncated_and_names_the_left_out_components():
    comps=[{'key':f'host:e|p{i:05d}','name':f'p{i:05d}','version':'1.0'} for i in range(paq.MAX_QUERIES+3)]
    state=paq.plan({'components':comps,'gaps':[]})
    assert len(paq.next_request(state)['queries'])==paq.MAX_QUERIES
    assert state['truncated'] is True
    assert state['unqueried']==['host:e|p01000','host:e|p01001','host:e|p01002']
    assert any('3 (covering 3 component(s)) were not queried' in g for g in state['gaps'])
    out=paq.summary(state,{})
    assert out['unqueried']==state['unqueried'] and out['truncated'] is True


def test_summary_of_a_query_never_sent_is_unanswered():
    state=paq.plan(inv(env()))
    out=paq.summary(state,{})
    assert {c['outcome'] for c in out['components']}=={'unanswered'}
    assert all(c['reason']=='the query was never answered' for c in out['components'])


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(paq.__file__).read_text())
    imported={a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imported|={n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert imported<={'re','app'}
    names={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}
    assert not names&{'open','exec','eval','__import__'}
