"""Administrator OSV PyPI advisory scans over stored Python dependency evidence (#2660, part of #336)."""
import time

import httpx
import pytest

from app import advisories, python_advisory_results as par
from app.db import Audit, Host, Session, Setting
from sqlalchemy import select
from tests.test_python_dependency_evidence import LOCAL, SITE, add_host, dist, env, report, store

URL='/api/operations/py-host/python-advisories'
ADV='GHSA-h75v-3vvj-5mfj'


def record(adv_id=ADV,name='jinja2',fixed='3.1.3'):
    return {'id':adv_id,'affected':[{'package':{'ecosystem':'PyPI','name':name},
                                     'ranges':[{'type':'ECOSYSTEM','events':[{'introduced':'0'},{'fixed':fixed}]}]}]}


class Transport:
    """Fake OSV querybatch and record transports patched into the route."""

    def __init__(self,monkeypatch,answer=None,records=None,send_error=None):
        self.bodies=[];self.fetched=[]
        self.answer=answer;self.records=records if records is not None else {ADV:record()}
        self.send_error=send_error
        monkeypatch.setattr(advisories,'osv_querybatch',self.send)
        monkeypatch.setattr(advisories,'_fetch_records',self.fetch)

    def send(self,body):
        self.bodies.append(body)
        if self.send_error:raise self.send_error
        if self.answer:return self.answer(body)
        return {'results':[{'vulns':[{'id':ADV}]} if q['package']['name']=='jinja2' else {} for q in body['queries']]}

    def fetch(self,ids):
        self.fetched.append(list(ids))
        return {i:self.records[i] for i in ids if i in self.records}


def seed(dists=None,truncated=False,at=None,path=LOCAL):
    add_host();at=at or int(time.time())-60
    dists=dists if dists is not None else [dist('Jinja2','3.1.2','pip'),dist('requests','2.31.0','pip')]
    assert store(report(at,[env(path,dists)],truncated=truncated))['outcome']=='stored'
    return at


def test_scan_finds_an_affected_package_stores_it_and_audits(admin,monkeypatch):
    at=seed();t=Transport(monkeypatch)
    response=admin.post(URL)
    assert response.status_code==200,response.text
    body=response.json()
    assert body['state']=='checked' and body['stale'] is False
    result=body['result']
    assert result['complete'] is True and result['evidence_collected_at']==at and result['source']=='https://osv.dev'
    assert result['evidence_reasons']==[]
    [row]=result['results']
    assert (row['name'],row['version'],row['advisory'],row['status'])==('jinja2','3.1.2',ADV,'affected')
    assert result['counts']['affected']==1 and result['unknown_components']==[]
    # Only PyPI name/version queries are sent; nothing about the server itself.
    [sent]=t.bodies
    assert sorted((q['package']['ecosystem'],q['package']['name'],q['version']) for q in sent['queries'])==[
        ('PyPI','jinja2','3.1.2'),('PyPI','requests','2.31.0')]
    assert 'py-host' not in repr(sent) and '192.0.2.10' not in repr(sent)
    assert t.fetched==[[ADV]]
    with Session() as s:
        stored=s.get(Setting,par.PREFIX+'py-host').value
        assert 'records' not in stored and stored['results']==result['results']
        [entry]=s.scalars(select(Audit).where(Audit.action=='scan python advisories')).all()
        assert 'py-host' in entry.detail and 'complete=True' in entry.detail and 'affected=1' in entry.detail
    assert admin.get(URL).json()==body


def test_newer_evidence_marks_the_stored_scan_stale(admin,monkeypatch):
    at=seed();Transport(monkeypatch)
    assert admin.post(URL).status_code==200
    assert store(report(at+30,[env(LOCAL,[dist('Jinja2','3.1.3','pip')])]))['outcome']=='stored'
    body=admin.get(URL).json()
    assert body['state']=='stale' and body['stale'] is True
    assert body['result']['evidence_collected_at']==at and par.STALE in body['result']['gaps']


def test_never_checked_server_reports_not_checked(admin):
    add_host()
    assert admin.get(URL).json()=={'state':'not_checked','result':None,'stale':False,'coverage':par.COVERAGE}


def test_missing_evidence_inactive_or_unknown_server_sends_nothing(admin,monkeypatch):
    t=Transport(monkeypatch)
    assert admin.post('/api/operations/nope/python-advisories').status_code==404
    add_host()
    response=admin.post(URL)
    assert response.status_code==409 and 'No verified Python dependency evidence' in response.json()['detail']
    store(report(int(time.time()),[env(LOCAL,[dist('Jinja2','3.1.2','pip')])]))
    with Session() as s:
        s.get(Host,'py-host').enabled=False;s.commit()
    assert admin.post(URL).status_code==409
    assert t.bodies==[] and t.fetched==[]
    with Session() as s:assert s.get(Setting,par.PREFIX+'py-host') is None


def test_failed_evidence_collection_alone_is_not_scannable(admin,monkeypatch):
    add_host();t=Transport(monkeypatch)
    assert store({'probe_error':'timeout'})['outcome']=='failed'
    assert admin.post(URL).status_code==409 and t.bodies==[]


def test_transport_failure_leaves_every_component_unknown_without_error_text(admin,monkeypatch):
    seed();t=Transport(monkeypatch,send_error=httpx.ConnectError('secret-proxy.internal refused'))
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and result['results']==[]
    assert sorted(c['name'] for c in result['components'] if c['outcome']=='unanswered')==['jinja2','requests']
    assert len(result['unknown_components'])==2 and t.fetched==[]
    assert 'secret-proxy' not in repr(result)
    assert any('incomplete' in gap for gap in result['gaps'])


def test_unretrieved_record_is_unknown_not_unaffected(admin,monkeypatch):
    seed();Transport(monkeypatch,records={})
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and result['results']==[]
    assert [u['advisory'] for u in result['unretrieved']]==[ADV] and len(result['unknown_components'])==1


def test_truncated_evidence_makes_the_scan_incomplete(admin,monkeypatch):
    seed(truncated=True);Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and par.TRUNCATED_EVIDENCE in result['gaps']
    assert result['evidence_reasons']==['report_truncated']
    assert [r['status'] for r in result['results']]==['affected']


def test_distribution_managed_package_is_vendor_managed_not_ranged(admin,monkeypatch):
    seed(path=SITE,dists=[dist('Jinja2','3.1.2','debian')]);Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert [r['status'] for r in result['results']]==['vendor_managed']
    assert result['counts']['affected']==0 and len(result['vendor_managed_components'])==1


def test_oversized_result_keeps_no_partial_per_package_lists(monkeypatch):
    monkeypatch.setattr(par,'MAX_STORED_BYTES',200)
    stored={'version':1,'collected_at':1,'environments':[],'components':[],'gaps':[],'truncated':False}
    result=par.run(stored,lambda body:{'results':[]},lambda ids:{},now=5)
    assert result['truncated_for_storage'] is True and result['complete'] is False
    assert result['results']==[] and result['components']==[] and par.TOO_LARGE in result['gaps']


def test_querybatch_transport_posts_without_redirects(monkeypatch):
    calls=[]

    def post(url,**kw):
        calls.append((url,kw))
        return httpx.Response(200,json={'results':[]},request=httpx.Request('POST',url))
    monkeypatch.setattr(advisories.httpx,'post',post)
    assert advisories.osv_querybatch({'queries':[]})=={'results':[]}
    [(url,kw)]=calls
    assert url=='https://api.osv.dev/v1/querybatch' and kw['follow_redirects'] is False and kw['timeout']==30

    def failing(url,**kw):
        return httpx.Response(503,request=httpx.Request('POST',url))
    monkeypatch.setattr(advisories.httpx,'post',failing)
    with pytest.raises(httpx.HTTPStatusError):advisories.osv_querybatch({'queries':[]})


# P3 #2665: partial verified evidence never yields a complete scan.

def test_skipped_records_make_the_scan_incomplete_but_keep_valid_results(admin,monkeypatch):
    seed(dists=[dist('Jinja2','3.1.2','pip'),{'name':'bad name','version':'1','format':'dist-info'}])
    Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and result['evidence_reasons']==['records_skipped']
    assert par.PARTIAL_EVIDENCE in result['gaps']
    assert [(r['name'],r['status']) for r in result['results']]==[('jinja2','affected')]


def test_only_skipped_records_with_nothing_to_query_is_not_complete(admin,monkeypatch):
    seed(dists=[{'name':'bad name','version':'1','format':'dist-info'}]);t=Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and 'records_skipped' in result['evidence_reasons']
    assert t.bodies==[] and result['results']==[]


def test_conflicting_versions_make_the_scan_incomplete(admin,monkeypatch):
    seed(dists=[dist('six','1.16.0','pip'),dist('six','1.15.0','pip')]);Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and 'conflicting_versions' in result['evidence_reasons']


def test_inaccessible_environment_makes_the_scan_incomplete(admin,monkeypatch):
    add_host();at=int(time.time())-60
    assert store(report(at,[env(LOCAL,[dist('requests','2.31.0','pip')]),
                            env(SITE,accessible=False,reason='permission_denied')]))['outcome']=='stored'
    Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and result['evidence_reasons']==['environment_inaccessible']


def test_no_reported_environment_is_not_a_complete_scan(admin,monkeypatch):
    add_host();assert store(report(int(time.time())-60))['outcome']=='stored'
    t=Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert result['complete'] is False and result['evidence_reasons']==['no_environments'] and t.bodies==[]


def test_clean_empty_environment_is_the_complete_control(admin,monkeypatch):
    seed(dists=[]);t=Transport(monkeypatch)
    result=admin.post(URL).json()['result']
    assert result['complete'] is True and result['evidence_reasons']==[] and t.bodies==[]
