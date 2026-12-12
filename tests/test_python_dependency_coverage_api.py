"""Read-only fleet Python dependency coverage API (#2672, part of #336)."""
import time

import pytest
from sqlalchemy import event

from app import main, python_dependency_coverage, python_dependency_evidence as pe, ssh
from app.db import Host, HostPythonDependencies, Session, engine
from tests.test_python_dependency_evidence import SITE, LOCAL, add_host, dist, env, now, report, store


def coverage(client):
    response=client.get('/api/python-dependency-coverage')
    assert response.status_code==200
    return response.json()


def rows(body):
    return {row['server']:row for row in body['servers']}


def test_no_hosts_reports_nothing_as_complete(admin):
    body=coverage(admin)
    assert body['servers']==[] and body['complete_servers']==[] and body['servers_without_dependencies']==[]


def test_uncollected_server_is_unknown_never_without_dependencies(admin):
    add_host('py-none')
    body=coverage(admin)
    assert rows(body)['py-none']['status']=='not_collected'
    assert body['servers_without_dependencies']==[] and body['complete_servers']==[]
    assert [u['server'] for u in body['unknown']]==['py-none']
    assert any('unknown, not absent' in gap for gap in body['gaps'])


def test_complete_partial_and_populated_servers(admin):
    for host_id in ('py-empty','py-busy','py-partial'):add_host(host_id)
    t=now()
    store(report(t,[env(SITE)]),host_id='py-empty')
    store(report(t,[env(SITE,[dist('Requests','2.31.0','pip'),dist('six','1.16.0')])]),host_id='py-busy')
    store(report(t,[env(SITE,[dist('six','1.16.0')]),env(LOCAL,accessible=False,reason='permission_denied')]),
          host_id='py-partial')
    body=coverage(admin);by=rows(body)
    assert {k:(v['status'],v['components']) for k,v in by.items()}=={
        'py-empty':('complete',0),'py-busy':('complete',2),'py-partial':('partial',1)}
    assert by['py-partial']['reasons']==['environment_inaccessible']
    assert body['complete_servers']==['py-busy','py-empty']
    assert body['servers_without_dependencies']==['py-empty']
    assert body['packages']=={'requests':1,'six':2}


def test_failed_probe_and_old_evidence_are_stale(admin):
    add_host('py-failed');add_host('py-old');t=now()
    store(report(t,[env(SITE)]),host_id='py-failed');store({'probe_error':'timeout'},host_id='py-failed')
    old=t-3*86400
    store(report(old,[env(SITE)]),host_id='py-old',at=old)
    body=coverage(admin);by=rows(body)
    assert (by['py-failed']['status'],by['py-failed']['reasons'])==('stale',['latest_probe_failed'])
    assert (by['py-old']['status'],by['py-old']['reasons'])==('stale',['evidence_old'])
    assert body['servers_without_dependencies']==[] and body['complete_servers']==[]


def test_freshness_follows_the_repository_check_interval(admin):
    current=admin.get('/api/settings').json()
    body={k:current[k] for k in ('repo_minutes','deadlines','history_days')}
    assert admin.put('/api/settings',json=dict(body,repo_minutes=2880)).status_code==200
    with Session() as s:cfg=main.config(s)
    assert cfg['repo_minutes']==2880
    assert coverage(admin)['max_age']==main.python_dependency_coverage_max_age(cfg)==2880*120
    for bad in ({},{'repo_minutes':None},{'repo_minutes':'x'},{'repo_minutes':float('nan')},
                {'repo_minutes':float('inf')},{'repo_minutes':-5},{'repo_minutes':0},{'repo_minutes':10**400}):
        assert main.python_dependency_coverage_max_age(bad)==60*120
    assert main.python_dependency_coverage_max_age({'repo_minutes':10**9})==python_dependency_coverage.MAX_AGE_LIMIT


def test_server_report_matches_the_per_server_api(admin):
    add_host('py-same');add_host('py-uncollected');t=now()
    store(report(t,[env(SITE,[dist('six','1.16.0')])]),host_id='py-same')
    store({'probe_error':'timeout'},host_id='py-same')
    with Session() as s:batch=pe.reports(s,['py-same','py-uncollected','py-same'])
    assert list(batch)==['py-same','py-uncollected']
    for host_id in batch:
        assert batch[host_id]==admin.get(f'/api/hosts/{host_id}/python-dependencies').json()


def test_batched_read_spans_chunks(admin,monkeypatch):
    monkeypatch.setattr(pe,'BATCH',2);t=now()
    ids=[f'py-{n}' for n in range(5)]
    for host_id in ids:add_host(host_id);store(report(t,[env(SITE)]),host_id=host_id)
    statements=[]
    listener=lambda *args:statements.append(args[2]) if 'host_python_dependencies' in args[2] else None
    event.listen(engine,'before_cursor_execute',listener)
    try:
        with Session() as s:batch=pe.reports(s,ids)
    finally:event.remove(engine,'before_cursor_execute',listener)
    assert [batch[i]['state'] for i in ids]==['current']*5
    assert len(statements)==3


def test_roles_inactive_servers_and_no_remote_call_or_write(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('GET must not contact target'))
    add_host('py-live');add_host('py-off',enabled=False);add_host('py-gone')
    with Session() as s:s.get(Host,'py-gone').deleted_at=time.time();s.commit()
    for client in (admin,session_for(admin,'viewer'),session_for(admin,'operator')):
        assert sorted(rows(coverage(client)))==['py-live']
        assert client.post('/api/python-dependency-coverage',json={}).status_code==405
    with Session() as s:assert s.query(HostPythonDependencies).count()==0
