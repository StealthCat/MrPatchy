"""Stored per-server container workload evidence and its read API (#2066)."""
import time

import pytest

from app import host_lifecycle, ssh, worker, workload_evidence as we
from app.db import Host, HostWorkloads, Session
from target import bridge

ID_A='a'*64
ID_B='b'*64
ID_C='c'*64
IMG_1='sha256:'+'1'*64
IMG_2='sha256:'+'2'*64


def now():
    # A whole second survives the MySQL JSON float round-trip exactly.
    return float(int(time.time()))


def container(cid,name,state,image,tag,runtime='docker',pids=None):
    return {'runtime':runtime,'id':cid,'name':name,'state':state,'image_digest':image,'image_tag':tag,
            'pids':pids if pids is not None else ([42] if state=='running' else [])}


def report(at,containers=(),runtimes=None,not_installed=(),truncated=False):
    return {'version':1,'collected_at':at,'runtimes':runtimes if runtimes is not None else {'docker':{'accessible':True}},
            'not_installed':list(not_installed),'containers':list(containers),'truncated':truncated}


def add_host(host_id='wl-host',**kw):
    with Session() as s:
        s.add(Host(id=host_id,name='Workload host',address='192.0.2.9',fingerprint='test',**kw));s.commit()


def store(raw,host_id='wl-host',at=None):
    with Session() as s:
        attempt=we.store(s,host_id,raw,at or time.time());s.commit()
        return attempt


def test_both_runtimes_stopped_containers_and_digest_versus_tag(admin):
    add_host();t=now()
    store(report(t,[container(ID_A,'web','running',IMG_1,'nginx:1.25'),
                    container(ID_B,'old','stopped',IMG_1,'nginx:latest'),
                    container(ID_C,'db','running',IMG_2,None,runtime='podman')],
                 runtimes={'docker':{'accessible':True},'podman':{'accessible':True}}))
    body=admin.get('/api/hosts/wl-host/workloads').json()
    assert body['state']=='current' and body['failure'] is None
    ev=body['evidence']
    assert ev['collected_at']==t and ev['changes'] is None and ev['truncated'] is False
    assert [(w['runtime'],w['name'],w['state']) for w in ev['workloads']]==[
        ('docker','web','running'),('docker','old','stopped'),('podman','db','running')]
    assert {i['digest']:i['tags'] for i in ev['images']}=={IMG_1:['nginx:1.25','nginx:latest'],IMG_2:[]}
    assert [r['status'] for r in ev['runtimes']]==['accessible','accessible']


def test_genuine_empty_report_differs_from_missing_runtime_and_permission_denial(admin):
    add_host();t=now()
    store(report(t))
    body=admin.get('/api/hosts/wl-host/workloads').json()
    assert body['state']=='current' and body['evidence']['workloads']==[]
    assert body['evidence']['runtimes']==[{'runtime':'docker','status':'accessible'},{'runtime':'podman','status':'not_reported'}]
    # Neither runtime installed is a valid, empty report with explicit absence.
    store(report(t+1,runtimes={},not_installed=['docker','podman']))
    ev=admin.get('/api/hosts/wl-host/workloads').json()['evidence']
    assert [r['status'] for r in ev['runtimes']]==['not_installed','not_installed']
    assert any('not found at its standard paths' in gap for gap in ev['gaps'])
    # Every installed runtime denied is a failed collection; the empty report is kept.
    attempt=store(report(t+2,runtimes={'docker':{'accessible':False,'reason':'permission_denied'}},not_installed=['podman']))
    assert attempt['outcome']=='failed' and attempt['reason']=='runtime_inaccessible'
    body=admin.get('/api/hosts/wl-host/workloads').json()
    assert body['state']=='stale' and body['evidence']['collected_at']==t+1
    assert body['failure']=='No container runtime could be read.'


def test_partial_access_preserves_allowlisted_reasons_and_source_truncation(admin):
    add_host();t=now()
    store(report(t,[container(ID_A,'web','running',IMG_1,'nginx:1')],
                 runtimes={'docker':{'accessible':True,'incomplete':'changed_during_collection'},
                           'podman':{'accessible':False,'reason':'permission_denied: /secret/path'}},truncated=True))
    ev=admin.get('/api/hosts/wl-host/workloads').json()['evidence']
    assert ev['runtimes']==[{'runtime':'docker','status':'accessible','incomplete':'changed_during_collection'},
                            {'runtime':'podman','status':'inaccessible','reason':'failed'}]
    # The bridge already applied the bound, so the normaliser alone reports no truncation.
    assert ev['truncated'] is True and ev['source_truncated'] is True
    assert '/secret/path' not in str(ev)
    assert any('changed while they were being listed' in gap for gap in ev['gaps'])
    assert any('podman: collection failed' in gap for gap in ev['gaps'])



@pytest.mark.parametrize('field', ['probe_error', 'reason', 'incomplete'])
def test_worker_records_malformed_diagnostics_without_leaking_values(admin, monkeypatch, field):
    add_host()
    collected = now()
    store(report(collected, [container(ID_A, 'previous', 'running', IMG_1, 'web:1')]))
    raw = report(collected + 1, [container(ID_B, 'latest', 'running', IMG_2, 'web:2')])
    if field == 'probe_error':
        raw = {'probe_error': ['private probe diagnostic']}
    elif field == 'reason':
        raw['runtimes']['podman'] = {'accessible': False, 'reason': {'private runtime diagnostic': True}}
    else:
        raw['runtimes']['docker']['incomplete'] = ['private partial diagnostic']
    monkeypatch.setattr(ssh, 'call', lambda *args, **kwargs: raw)

    with Session() as session:
        worker.probe_container_workloads(session, session.get(Host, 'wl-host'))

    response = admin.get('/api/hosts/wl-host/workloads')
    assert response.status_code == 200
    body = response.json()
    assert 'private' not in response.text
    evidence = body['evidence']
    if field == 'probe_error':
        assert body['state'] == 'stale'
        assert body['last_attempt']['reason'] == 'probe_failed'
        assert evidence['collected_at'] == collected
        assert evidence['workloads'][0]['name'] == 'previous'
    else:
        assert body['state'] == 'current'
        assert body['last_attempt']['outcome'] == 'stored'
        assert evidence['collected_at'] == collected + 1
        assert evidence['workloads'][0]['name'] == 'latest'
        if field == 'reason':
            assert evidence['runtimes'][1] == {'runtime': 'podman', 'status': 'inaccessible', 'reason': 'failed'}
            assert any('podman: collection failed' in gap for gap in evidence['gaps'])
        else:
            assert evidence['runtimes'][0]['incomplete'] == 'malformed_output'
            assert any('some container records were malformed' in gap for gap in evidence['gaps'])


def test_replaced_containers_and_tag_movement_are_reported(admin):
    add_host();t=now()
    store(report(t,[container(ID_A,'web','running',IMG_1,'app:stable')]))
    store(report(t+60,[container(ID_B,'web','running',IMG_2,'app:stable')]))
    changes=admin.get('/api/hosts/wl-host/workloads').json()['evidence']['changes']
    assert changes['replaced']==[['docker:'+ID_A,'docker:'+ID_B]]
    assert changes['retagged']=={'app:stable':[IMG_2]}


def test_older_and_failed_collections_never_replace_newer_good_evidence(admin):
    add_host();t=now()
    store(report(t,[container(ID_A,'web','running',IMG_1,None)]))
    assert store(report(t-30,[]))['outcome']=='ignored_older'
    body=admin.get('/api/hosts/wl-host/workloads').json()
    assert body['state']=='current' and len(body['evidence']['workloads'])==1
    for raw,reason in [({'probe_error':'timeout'},'timeout'),({'version':2},'malformed_output'),
                       ('not a report','malformed_output'),(report(time.time()+3600),'malformed_output'),
                       ({'probe_error':'untrusted text'},'probe_failed')]:
        assert store(raw)=={'at':pytest.approx(time.time(),abs=5),'outcome':'failed','reason':reason}
        body=admin.get('/api/hosts/wl-host/workloads').json()
        assert body['state']=='stale' and body['evidence']['collected_at']==t
    assert 'untrusted text' not in str(body)
    # A fresh good report clears the stale state.
    store(report(t+5))
    assert admin.get('/api/hosts/wl-host/workloads').json()['state']=='current'


def test_oversized_report_is_bounded(admin):
    add_host();t=now()
    many=[container(f'{n:064x}','c'+str(n),'stopped',IMG_1,None) for n in range(600)]
    store(report(t,many))
    ev=admin.get('/api/hosts/wl-host/workloads').json()['evidence']
    assert len(ev['workloads'])==512 and ev['truncated'] is True and ev['source_truncated'] is False


@pytest.mark.parametrize('error,reason',[
    (RuntimeError('Unsupported action'),'helper_unavailable'),
    (TimeoutError('SSH call exceeded its total deadline'),'timeout'),
    (RuntimeError('SSH container-workloads exceeded its 60 s deadline; the remote outcome is unknown.'),'timeout'),
    (RuntimeError('SSH connection unavailable. secret hint'),'probe_failed'),
])
def test_worker_probe_records_old_helpers_and_transport_failures(admin,monkeypatch,error,reason):
    add_host()
    def fail(host,payload,timeout=60,**kw):raise error
    monkeypatch.setattr(ssh,'call',fail)
    with Session() as s:worker.probe_container_workloads(s,s.get(Host,'wl-host'))
    body=admin.get('/api/hosts/wl-host/workloads').json()
    assert body['state']=='unavailable' and body['last_attempt']['reason']==reason and body['evidence'] is None
    assert 'secret hint' not in str(body)


def test_worker_probe_uses_the_fixed_bridge_action(admin,monkeypatch):
    add_host();calls=[]
    def call(host,payload,timeout=60,**kw):
        calls.append((host.id,payload,timeout));return report(now(),[container(ID_A,'web','running',IMG_1,'web:1')])
    monkeypatch.setattr(ssh,'call',call)
    with Session() as s:worker.probe_container_workloads(s,s.get(Host,'wl-host'))
    assert calls==[('wl-host',{'action':'container-workloads'},60)]
    assert admin.get('/api/hosts/wl-host/workloads').json()['evidence']['workloads'][0]['image_tag']=='web:1'


def test_worker_probe_skips_inactive_servers(admin,monkeypatch):
    add_host()
    def inactive(*a,**k):raise host_lifecycle.Inactive('disabled')
    monkeypatch.setattr(ssh,'call',inactive)
    with Session() as s:worker.probe_container_workloads(s,s.get(Host,'wl-host'))
    assert admin.get('/api/hosts/wl-host/workloads').json()['state']=='not_collected'


def test_end_to_end_bridge_report_round_trips(admin,monkeypatch):
    from tests.test_container_workloads import Runtime,line
    Runtime(monkeypatch,installed=('docker',),responses={
        ('docker','ps'):(ID_A+'\n','',0),('docker','container'):(line(ID_A,'/web','running',7,IMG_1,'nginx:1'),'',0)})
    add_host()
    store(bridge.handle({'action':'container-workloads'}))
    ev=admin.get('/api/hosts/wl-host/workloads').json()['evidence']
    assert [r['status'] for r in ev['runtimes']]==['accessible','not_installed']
    assert ev['workloads'][0]['name']=='web' and ev['workloads'][0]['pids']==[7]


def test_read_roles_retained_hosts_and_no_remote_calls(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('GET must not contact target'))
    add_host(enabled=False)
    assert admin.get('/api/hosts/wl-host/workloads').json()['state']=='not_collected'
    for role in ('viewer','operator'):
        reader=session_for(admin,role)
        assert reader.get('/api/hosts/wl-host/workloads').status_code==200
        assert reader.post('/api/hosts/wl-host/workloads',json={}).status_code==405
    with Session() as s:s.get(Host,'wl-host').deleted_at=time.time();s.commit()
    assert session_for(admin,'viewer').get('/api/hosts/wl-host/workloads').status_code==403
    assert admin.get('/api/hosts/wl-host/workloads').status_code==200
    assert admin.get('/api/hosts/missing/workloads').status_code==404


def test_new_table_is_additive_and_idempotent(admin):
    from sqlalchemy import inspect
    from app.db import engine,init
    HostWorkloads.__table__.drop(engine)
    init();init()
    assert 'host_workloads' in inspect(engine).get_table_names()


def test_workload_tags_omit_pinned_references_from_old_helpers_and_stored_reports(admin):
    from copy import deepcopy

    add_host()
    collected = now()
    pinned = 'registry.example:5000/team/web@sha256:' + '3' * 64
    tagged = 'registry.example:5000/team/workers:stable'
    containers = [container(ID_A, 'web', 'running', IMG_1, pinned),
                  container(ID_B, 'worker', 'running', IMG_1, tagged)]
    store(report(collected, containers))
    url = '/api/hosts/wl-host/workloads'
    evidence = admin.get(url).json()['evidence']
    assert {row['name']: row['image_tag'] for row in evidence['workloads']} == {'web': None, 'worker': tagged}
    assert evidence['images'][0]['tags'] == [tagged]
    assert evidence['images'][0]['digest'] == IMG_1

    # Emulate evidence persisted by the older controller, including false tag movement.
    legacy = deepcopy(evidence)
    legacy['workloads'][0]['image_tag'] = pinned
    legacy['images'][0]['tags'].append(pinned)
    legacy['changes'] = {'retagged': {pinned: [IMG_2], tagged: [IMG_2]}}
    with Session() as session:
        session.get(HostWorkloads, 'wl-host').evidence = legacy
        session.commit()
    visible = admin.get(url).json()['evidence']
    assert visible['workloads'][0]['image_tag'] is None
    assert visible['images'][0]['tags'] == [tagged]
    assert visible['changes']['retagged'] == {tagged: [IMG_2]}
    with Session() as session:
        assert session.get(HostWorkloads, 'wl-host').evidence == legacy

    # A true tag can still move on the next refresh from an older helper.
    store(report(collected + 1, [container(ID_A, 'web', 'running', IMG_2, pinned),
                                 container(ID_B, 'worker', 'running', IMG_2, tagged)]))
    latest = admin.get(url).json()['evidence']
    assert latest['changes']['retagged'] == {tagged: [IMG_2]}


def test_changes_do_not_report_an_unreadable_runtime_as_removed():
    """Issue #2590: classify() -> compare(), the path store() uses."""
    from app import workload_inventory
    digest='sha256:'+'a'*64
    web={'runtime':'docker','id':'1'*12,'image_digest':digest,'state':'running','name':'web'}
    db={'runtime':'podman','id':'2'*12,'image_digest':digest,'state':'running','name':'db'}
    def raw(at,docker,containers,**extra):
        return {'version':1,'collected_at':at,'runtimes':{'docker':docker,'podman':{'accessible':True}},'containers':containers,**extra}
    previous,_=we.classify(raw(100,{'accessible':True},[web,db]),1000)
    cases=[raw(200,{'accessible':False,'reason':'permission_denied'},[db]),
           raw(200,{'accessible':True,'incomplete':'changed_during_collection'},[db]),
           raw(200,{'accessible':True},[db,dict(web,image_digest='bad')]),
           raw(200,{'accessible':True},[db],truncated=True)]
    for current in cases:
        evidence,reason=we.classify(current,1000)
        assert reason is None
        diff=workload_inventory.compare(previous,evidence)
        assert diff['removed']==[] and 'docker' in diff['unknown_runtimes']
    evidence,_=we.classify(raw(200,{'accessible':True},[db]),1000)
    assert workload_inventory.compare(previous,evidence)['removed']==['docker:'+'1'*12]
    assert evidence['workloads_truncated'] is False
