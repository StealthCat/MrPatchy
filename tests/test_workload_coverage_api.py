"""Read-only fleet container-workload coverage API (#2669, part of #336)."""
import time

import pytest

from app import main, ssh, workload_coverage, workload_evidence as we
from app.db import Host, HostWorkloads, Session
from tests.test_workload_evidence import IMG_1, ID_A, add_host, container, now, store
from tests.test_workload_evidence import report as raw_report


def report(at,containers=()):
    # Docker read in full and Podman absent: the only shape the rollup can call complete.
    return raw_report(at,containers,not_installed=('podman',))


def coverage(client):
    response=client.get('/api/workload-coverage')
    assert response.status_code==200
    return response.json()


def rows(body):
    return {row['server_id']:row for row in body['servers']}


def test_no_hosts_is_not_complete(admin):
    body=coverage(admin)
    assert body['servers']==[] and body['complete'] is False and body['servers_without_workloads']==[]


def test_uncollected_server_is_unknown_never_empty(admin):
    add_host('wl-none')
    body=coverage(admin)
    assert rows(body)['wl-none']['status']=='not_collected'
    assert body['servers_without_workloads']==[] and body['complete'] is False
    assert [u['server_id'] for u in body['unknown']]==['wl-none']


def test_current_empty_and_populated_servers(admin):
    add_host('wl-empty');add_host('wl-busy');t=now()
    store(report(t),host_id='wl-empty')
    store(report(t,[container(ID_A,'web','running',IMG_1,'nginx:1.25')]),host_id='wl-busy')
    body=coverage(admin)
    assert {k:(v['status'],v['workloads']) for k,v in rows(body).items()}=={
        'wl-empty':('complete',0),'wl-busy':('complete',1)}
    assert body['servers_without_workloads']==['wl-empty'] and body['complete'] is True
    assert body['images']==[{'digest':IMG_1,'servers':1,'scanned':False}]
    assert workload_coverage.IMAGES_NOT_SCANNED_GAP in body['gaps']


def test_failed_probe_and_old_evidence_are_stale(admin):
    add_host('wl-failed');add_host('wl-old');t=now()
    store(report(t),host_id='wl-failed');store({'probe_error':'timeout'},host_id='wl-failed')
    old=t-3*86400
    store(report(old),host_id='wl-old',at=old)
    body=coverage(admin);by=rows(body)
    assert (by['wl-failed']['status'],by['wl-failed']['reasons'])==('stale',['probe_failed'])
    assert (by['wl-old']['status'],by['wl-old']['reasons'])==('stale',['too_old'])
    assert body['servers_without_workloads']==[] and body['complete'] is False


def test_freshness_follows_the_repository_check_interval(admin):
    current=admin.get('/api/settings').json()
    body={k:current[k] for k in ('repo_minutes','deadlines','history_days')}
    assert admin.put('/api/settings',json=dict(body,repo_minutes=2880)).status_code==200
    with Session() as s:cfg=main.config(s)
    assert cfg['repo_minutes']==2880
    assert coverage(admin)['max_age']==main.workload_coverage_max_age(cfg)==2880*120
    for bad in ({},{'repo_minutes':None},{'repo_minutes':'x'},{'repo_minutes':float('nan')},{'repo_minutes':-5}):
        assert main.workload_coverage_max_age(bad)==60*120
    assert main.workload_coverage_max_age({'repo_minutes':10**9})==workload_coverage.MAX_AGE_LIMIT


def test_server_report_matches_the_per_server_api(admin):
    add_host('wl-same');add_host('wl-uncollected');t=now()
    store(report(t,[container(ID_A,'web','running',IMG_1,'nginx:1.25')]),host_id='wl-same')
    store({'probe_error':'timeout'},host_id='wl-same')
    with Session() as s:batch=we.reports(s,['wl-same','wl-uncollected','wl-same'])
    assert list(batch)==['wl-same','wl-uncollected']
    for host_id in batch:
        assert batch[host_id]==admin.get(f'/api/hosts/{host_id}/workloads').json()


def test_batched_read_spans_chunks(admin,monkeypatch):
    monkeypatch.setattr(we,'BATCH',2);t=now()
    ids=[f'wl-{n}' for n in range(5)]
    for host_id in ids:add_host(host_id);store(report(t),host_id=host_id)
    with Session() as s:batch=we.reports(s,ids)
    assert [batch[i]['state'] for i in ids]==['current']*5


def test_roles_inactive_servers_and_no_remote_call_or_write(admin,monkeypatch):
    from tests.test_route_roles import session_for
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('GET must not contact target'))
    add_host('wl-live');add_host('wl-off',enabled=False);add_host('wl-gone')
    with Session() as s:s.get(Host,'wl-gone').deleted_at=time.time();s.commit()
    for client in (admin,session_for(admin,'viewer'),session_for(admin,'operator')):
        assert sorted(rows(coverage(client)))==['wl-live']
        assert client.post('/api/workload-coverage',json={}).status_code==405
    with Session() as s:assert s.query(HostWorkloads).count()==0
