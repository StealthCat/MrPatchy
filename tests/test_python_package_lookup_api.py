"""Read-only fleet Python package lookup API (#2673, part of #336)."""
import time

import pytest

from app import ssh, python_dependency_lookup as lookup
from app.db import Host, HostPythonDependencies, Session
from tests.test_python_dependency_evidence import SITE, LOCAL, add_host, dist, env, now, report, store

URL='/api/python-packages'


def search(client,**params):
    response=client.get(URL,params=params)
    assert response.status_code==200,response.text
    return response.json()


def servers(body):
    return {row['server']:row for row in body['servers']}


def test_found_absent_and_uncollected_servers(admin):
    add_host('py-a');add_host('py-b');add_host('py-none');t=now()
    store(report(t,[env(SITE,[dist('Requests','2.31.0','pip'),dist('six','1.16.0')])]),host_id='py-a')
    store(report(t,[env(SITE,[dist('six','1.16.0')])]),host_id='py-b')
    body=search(admin,name='requests')
    by=servers(body)
    assert {k:v['state'] for k,v in by.items()}=={'py-a':'found','py-b':'absent','py-none':'unknown'}
    assert [u['reason'] for u in by['py-none']['unknown']]==['no_inventory']
    assert by['py-none']['evidence']=={'state':'not_collected','collected_at':None}
    assert by['py-a']['evidence']=={'state':'current','collected_at':t}
    assert body['counts']=={'found':1,'absent':1,'unknown':1}
    assert [(m['server'],m['path'],m['version']) for m in body['matches']]==[('py-a',SITE,'2.31.0')]
    assert body['query']=={'name':'requests','version':None}
    assert lookup.STALE_GAP not in body['gaps']


def test_exact_version_and_name_normalisation(admin):
    add_host('py-v');t=now()
    store(report(t,[env(SITE,[dist('Zope.Interface','6.1')])]),host_id='py-v')
    assert servers(search(admin,name='zope_interface',version='6.1'))['py-v']['state']=='found'
    assert servers(search(admin,name='zope-interface',version='6.0'))['py-v']['state']=='absent'
    # An empty version matches any version.
    assert servers(search(admin,name='zope.interface',version=''))['py-v']['matches']==1


def test_partial_evidence_is_unknown_never_absent(admin):
    add_host('py-part');t=now()
    store(report(t,[env(SITE,[dist('six','1.16.0')]),env(LOCAL,accessible=False,reason='permission_denied')]),host_id='py-part')
    row=servers(search(admin,name='requests'))['py-part']
    assert row['state']=='unknown' and [u['reason'] for u in row['unknown']]==['inaccessible']


def test_failed_collection_keeps_last_verified_report_as_stale(admin):
    add_host('py-stale');t=now()
    store(report(t,[env(SITE,[dist('six','1.16.0')])]),host_id='py-stale')
    store({'probe_error':'timeout'},host_id='py-stale')
    body=search(admin,name='six')
    row=servers(body)['py-stale']
    assert row['state']=='found' and row['evidence']=={'state':'stale','collected_at':t}
    assert row['evidence']['state']==admin.get('/api/hosts/py-stale/python-dependencies').json()['state']
    assert lookup.STALE_GAP in body['gaps']


def test_failed_first_collection_is_unavailable_and_unknown(admin):
    add_host('py-fail')
    store({'probe_error':'timeout'},host_id='py-fail')
    row=servers(search(admin,name='six'))['py-fail']
    assert row['state']=='unknown' and row['evidence']=={'state':'unavailable','collected_at':None}
    assert row['evidence']['state']==admin.get('/api/hosts/py-fail/python-dependencies').json()['state']


@pytest.mark.parametrize('params',[{},{'name':''},{'name':'not a name'},{'name':'x'*300},
                                   {'name':'six','version':'1 0'},{'name':'six','version':'v'*300}])
def test_invalid_query_is_rejected_without_echo_or_read(admin,monkeypatch,params):
    add_host('py-q');store(report(now(),[env(SITE,[dist('six','1.16.0')])]),host_id='py-q')
    def no_read(*a,**kw):pytest.fail('an invalid query must not read stored evidence')
    monkeypatch.setattr(lookup,'select',no_read)
    response=admin.get(URL,params=params)
    assert response.status_code==400
    detail=response.json()['detail']
    assert detail in ('Enter a valid Python package name.','Enter a valid version, or leave it empty to match any version.')
    for value in params.values():
        if value:assert value not in detail


def test_batched_read_spans_chunks(admin,monkeypatch):
    monkeypatch.setattr(lookup,'BATCH',2);t=now()
    ids=[f'py-{n}' for n in range(5)]
    for host_id in ids:add_host(host_id);store(report(t,[env(SITE,[dist('six','1.16.0')])]),host_id=host_id)
    statements=[]
    from sqlalchemy import event
    from app.db import engine
    listener=lambda *a:statements.append(a[2])
    event.listen(engine,'before_cursor_execute',listener)
    try:body=search(admin,name='six')
    finally:event.remove(engine,'before_cursor_execute',listener)
    assert [servers(body)[i]['state'] for i in ids]==['found']*5
    reads=[sql for sql in statements if 'host_python_dependencies' in sql]
    assert len(reads)==3


def test_roles_inactive_servers_and_no_remote_call_or_write(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('GET must not contact target'))
    t=now()
    for host_id in ('py-live','py-off','py-gone'):
        add_host(host_id,enabled=host_id!='py-off');store(report(t,[env(SITE,[dist('six','1.16.0')])]),host_id=host_id)
    with Session() as s:s.get(Host,'py-gone').deleted_at=time.time();s.commit()
    with Session() as s:before=[(r.host_id,r.collected_at,r.evidence,r.last_attempt) for r in s.query(HostPythonDependencies).order_by(HostPythonDependencies.host_id)]
    for client in (admin,session_for(admin,'viewer'),session_for(admin,'operator')):
        body=search(client,name='six')
        assert sorted(servers(body))==['py-live']
        assert client.post(URL,json={'name':'six'}).status_code==405
    with Session() as s:after=[(r.host_id,r.collected_at,r.evidence,r.last_attempt) for r in s.query(HostPythonDependencies).order_by(HostPythonDependencies.host_id)]
    assert after==before
