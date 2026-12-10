import ast
import pathlib

import pytest

from app import python_advisory_query as paq
from app import python_advisory_scan as pas
from app import python_dependency_inventory as pdi

SITE='/usr/local/lib/python3.12/site-packages'


def inv(dists=None):
    dists=dists if dists is not None else [
        {'name':'requests','version':'2.31.0','format':'dist-info','installer':'pip'},
        {'name':'Jinja2','version':'3.1.2','format':'dist-info','installer':'pip'}]
    return pdi.normalize({'collected_at':1765300000,'environments':[
        {'id':'venv','scope':'host','path':SITE,'accessible':True,'distributions':dists}]})


def record(adv_id,name='jinja2',fixed='3.1.3'):
    return {'id':adv_id,'affected':[{'package':{'ecosystem':'PyPI','name':name},
                                     'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':fixed}]}]}]}


class Transport:
    """Fake querybatch/record transport that records every call."""

    def __init__(self,batches=None,records=None,send_error=None,fetch_error=None):
        self.batches=list(batches or []);self.records=records or {}
        self.send_error=send_error;self.fetch_error=fetch_error
        self.bodies=[];self.fetched=[]

    def send(self,body):
        self.bodies.append(body)
        if self.send_error:raise self.send_error
        if self.batches:return self.batches.pop(0)
        return {'results':[{} for _ in body['queries']]}

    def fetch(self,ids):
        self.fetched.append(list(ids))
        if self.fetch_error:raise self.fetch_error
        return self.records if not callable(self.records) else self.records(ids)


def run(inventory,transport):
    return pas.run(inventory,transport.send,transport.fetch)


def test_affected_component_is_found_and_the_scan_is_complete():
    t=Transport(batches=[{'results':[{'vulns':[{'id':'GHSA-h75v-3vvj-5mfj'}]},{}]}],
                records={'GHSA-h75v-3vvj-5mfj':record('GHSA-h75v-3vvj-5mfj')})
    out=run(inv(),t)
    assert out['complete'] is True and out['unknown_components']==[]
    assert out['sent']==1 and out['fetched']==1
    assert t.fetched==[['GHSA-h75v-3vvj-5mfj']]
    [result]=out['match']['results']
    assert (result['name'],result['advisory'],result['status'])==('jinja2','GHSA-h75v-3vvj-5mfj','affected')
    assert out['query']['counts']['no_advisory']==1
    assert any('not proof of safety' in g for g in out['gaps'])


def test_no_advisory_anywhere_skips_record_fetch_and_stays_complete_without_claiming_safety():
    t=Transport()
    out=run(inv(),t)
    assert out['complete'] is True and out['fetched']==0 and t.fetched==[]
    assert out['match']['results']==[]
    assert any('not proof of safety' in g for g in out['gaps'])


def test_paging_follows_tokens_through_the_injected_sender():
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}],'next_page_token':'t1'},{}]},
                         {'results':[{'vulns':[{'id':'PYSEC-2'}]}]}],
                records={'PYSEC-1':record('PYSEC-1'),'PYSEC-2':record('PYSEC-2',fixed='3.0.0')})
    out=run(inv(),t)
    assert out['sent']==2 and t.bodies[1]['queries'][0]['page_token']=='t1'
    assert len(t.bodies[1]['queries'])==1
    statuses={r['advisory']:r['status'] for r in out['match']['results']}
    assert statuses=={'PYSEC-1':'affected','PYSEC-2':'not_affected'}
    assert out['complete'] is True


def test_page_limit_is_never_exceeded_and_leaves_the_query_unknown():
    t=Transport(batches=[{'results':[{'vulns':[],'next_page_token':'again'},{}]}]
                +[{'results':[{'vulns':[],'next_page_token':'again'}]}]*(paq.MAX_PAGES+5))
    out=run(inv(),t)
    assert out['sent']==paq.MAX_PAGES
    assert out['complete'] is False
    assert len(out['unknown_components'])==1


@pytest.mark.parametrize('error',[RuntimeError('https://user:secret@example.invalid/boom'),TimeoutError('slow')])
def test_send_failure_marks_every_pending_query_unknown_without_leaking_exception_text(error):
    t=Transport(send_error=error)
    out=run(inv(),t)
    assert out['sent']==1 and t.fetched==[]
    assert out['complete'] is False
    assert len(out['unknown_components'])==2
    assert all(c['reason']==pas.SEND_FAILED for c in out['query']['components'])
    assert 'secret' not in repr(out) and 'slow' not in repr(out)


def test_send_failure_on_a_later_page_keeps_earlier_answers_and_marks_only_pending_unknown():
    calls=[]

    def send(body):
        calls.append(body)
        if len(calls)==1:return {'results':[{'vulns':[],'next_page_token':'t'},{}]}
        raise OSError('reset')
    out=pas.run(inv(),send,lambda ids:{})
    outcomes={c['name']:c['outcome'] for c in out['query']['components']}
    assert outcomes=={'jinja2':'unanswered','requests':'no_advisory'}
    assert out['complete'] is False


@pytest.mark.parametrize('payload',[None,'x',[],{'results':'x'},{'results':[{}]},{}])
def test_malformed_batch_is_unknown_not_unaffected(payload):
    out=run(inv(),Transport(batches=[payload]))
    assert out['complete'] is False and len(out['unknown_components'])==2
    assert out['match']['results']==[]


def test_fetch_failure_leaves_listed_advisories_unretrieved():
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]},{}]}],fetch_error=ValueError('body: token=abc'))
    out=run(inv(),t)
    assert out['complete'] is False
    assert out['query']['unretrieved']==[{'advisory':'PYSEC-1','reason':pas.FETCH_FAILED}]
    assert out['unknown_components']==[c['component'] for c in out['query']['components'] if c['name']=='jinja2']
    assert 'token=abc' not in repr(out)


@pytest.mark.parametrize('records',[None,['PYSEC-1'],'oops',5])
def test_non_mapping_fetch_result_is_unretrieved(records):
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]},{}]}],records=lambda ids:records)
    out=run(inv(),t)
    assert out['query']['unretrieved']==[{'advisory':'PYSEC-1','reason':pas.INVALID_RECORDS}]
    assert out['complete'] is False


def test_unrequested_or_mismatched_records_never_enter_matching():
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]},{}]}],
                records={'PYSEC-1':record('PYSEC-9'),'PYSEC-2':record('PYSEC-2')})
    out=run(inv(),t)
    assert out['match']['results']==[] and out['match']['advisories']==0
    assert out['query']['unretrieved'][0]['advisory']=='PYSEC-1'
    assert out['complete'] is False


def test_record_reason_string_is_kept_as_unretrieved():
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]},{}]}],records={'PYSEC-1':'Advisory detail limit reached'})
    out=run(inv(),t)
    assert out['query']['unretrieved']==[{'advisory':'PYSEC-1','reason':'Advisory detail limit reached'}]
    assert out['complete'] is False


def test_matcher_rejecting_a_retrieved_record_makes_the_scan_incomplete():
    bad={'id':'PYSEC-1','affected':'not-a-list'}
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]},{}]}],records={'PYSEC-1':bad})
    out=run(inv(),t)
    assert out['match']['rejected']==1
    assert out['complete'] is False


def test_distribution_managed_component_stays_vendor_managed():
    dists=[{'name':'Jinja2','version':'3.1.2','format':'dist-info','installer':'debian'}]
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]}]}],records={'PYSEC-1':record('PYSEC-1')})
    out=run(inv(dists),t)
    assert [r['status'] for r in out['match']['results']]==['vendor_managed']


def test_malformed_component_record_makes_the_scan_incomplete():
    inventory=inv();inventory['components'].append('junk')
    out=run(inventory,Transport())
    assert out['query']['counts']['no_advisory']==2
    assert out['complete'] is False


@pytest.mark.parametrize('inventory',[
    None,'x',[],5,
    {'components':'x'},{'components':[],'environments':{'a':1}},
    {'components':[],'gaps':'abc'},{'components':[],'gaps':5},{'components':[],'gaps':['ok',3]},
])
def test_malformed_inventory_never_calls_the_transport(inventory):
    t=Transport()
    out=run(inventory,t)
    assert t.bodies==[] and t.fetched==[]
    assert out['complete'] is False and out['sent']==0 and out['fetched']==0
    assert out['gaps']==[pas.MALFORMED_INVENTORY]
    assert out['query'] is None and out['match'] is None


def test_empty_inventory_sends_nothing_and_is_complete():
    t=Transport()
    out=run(pdi.normalize({'collected_at':1765300000,'environments':[]}),t)
    assert t.bodies==[] and out['sent']==0
    assert out['unknown_components']==[]


def test_inventory_gaps_carry_over_and_input_is_unchanged():
    inventory=inv();inventory['gaps']=['collector could not read /opt/app']
    before=repr(inventory)
    out=run(inventory,Transport())
    assert 'collector could not read /opt/app' in out['gaps']
    assert repr(inventory)==before


def test_module_is_pure():
    tree=ast.parse(pathlib.Path(pas.__file__).read_text())
    imported={a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.Import) for a in n.names}
    imported|={n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n,ast.ImportFrom)}
    assert imported<={'app'}
    names={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}
    assert not names&{'open','exec','eval','__import__','httpx','sqlalchemy','subprocess'}


def semver_record(adv_id,name='jinja2'):
    rec=record(adv_id,name);rec['affected'][0]['ranges'][0]['type']='SEMVER'
    return rec


def test_matcher_unknown_result_makes_the_component_unknown_and_the_scan_incomplete():
    # P3 #2640: an answered, retrieved, accepted advisory the matcher cannot decide.
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]},{}]}],records={'PYSEC-1':semver_record('PYSEC-1')})
    out=run(inv(),t)
    assert out['match']['rejected']==0 and out['match']['counts']['unknown']==1
    jinja=[c['component'] for c in out['query']['components'] if c['name']=='jinja2']
    assert out['unknown_components']==jinja
    assert out['complete'] is False


def test_matcher_unknown_and_affected_on_one_component_is_listed_once():
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'},{'id':'PYSEC-2'}]},{}]}],
                records={'PYSEC-1':semver_record('PYSEC-1'),'PYSEC-2':record('PYSEC-2')})
    out=run(inv(),t)
    assert sorted(r['status'] for r in out['match']['results'])==['affected','unknown']
    assert len(out['unknown_components'])==1 and out['complete'] is False


def test_vendor_managed_is_listed_separately_and_does_not_make_the_scan_incomplete():
    dists=[{'name':'Jinja2','version':'3.1.2','format':'dist-info','installer':'debian'}]
    t=Transport(batches=[{'results':[{'vulns':[{'id':'PYSEC-1'}]}]}],records={'PYSEC-1':semver_record('PYSEC-1')})
    out=run(inv(dists),t)
    assert [r['status'] for r in out['match']['results']]==['vendor_managed']
    assert out['unknown_components']==[]
    assert out['vendor_managed_components']==[c['component'] for c in out['query']['components']]
    assert out['complete'] is True
    assert any('OS package advisory result' in g for g in out['gaps'])
