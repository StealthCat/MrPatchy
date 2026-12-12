"""Read-only per-server agent spool health (issue #108 increment)."""
import re
import time
import pytest
from app import agent_spool_health as health
from app.db import Session, Host
from app.identity import User

CAPACITY=48_000_000


def spool(queued=0,pending=0,**extra):
    value={'pending':pending,'queued_bytes':queued,'capacity_bytes':CAPACITY,'batch_limit_bytes':262_144,
           'dropped':5,'dropped_observations':7,
           'drop_reasons':{'oversize':{'batches':1,'observations':2},'capacity':{'batches':3,'observations':5},'unclassified_batches':1}}
    value.update(extra);return value


def add_host(name='h',telemetry=None,**fields):
    with Session() as s:
        s.add(Host(id=name,name=name,address='192.0.2.1',fingerprint='',telemetry=telemetry if telemetry is not None else {},**fields));s.commit()


def set_role(name):
    with Session() as s:
        s.get(User,'admin').role=name;s.commit()


def test_fresh_report_has_queue_pressure_and_loss_by_reason(admin):
    add_host(telemetry={'collected':time.time(),'spool':spool(queued=int(CAPACITY*.5),pending=4)})
    body=admin.get('/api/hosts/h/spool-health').json()
    assert body['status']=='fresh' and body['pressure']=='ok' and body['lifecycle']=='enabled'
    assert body['queue']=={'pending_batches':4,'queued_bytes':CAPACITY//2,'capacity_bytes':CAPACITY,'utilization_percent':50.0,'batch_limit_bytes':262_144,'reserve':None}
    assert body['loss']['by_reason']['capacity']=={'batches':3,'observations':5}
    assert body['loss']['dropped_batches']==5 and body['loss']['unclassified_batches']==1
    assert 'oldest_observation_age' in body['unavailable_metrics']
    assert 'oldest_observation_age' not in body.get('queue',{})


@pytest.mark.parametrize('fraction,expected',[(.69,'ok'),(.70,'warning'),(.89,'warning'),(.90,'critical'),(1.5,'critical')])
def test_pressure_thresholds(fraction,expected):
    host=Host(id='x',telemetry={'collected':time.time(),'spool':spool(queued=int(CAPACITY*fraction))})
    result=health.health(host)
    assert result['pressure']==expected and result['queue']['utilization_percent']<=100


def test_stale_and_missing_and_malformed_are_explicit_not_zero(admin):
    add_host('old',{'collected':time.time()-3600,'spool':spool()})
    add_host('none',{'collected':time.time()})
    add_host('bad',{'collected':time.time(),'spool':spool(queued=-1)})
    add_host('nan',{'collected':time.time(),'spool':spool(pending='Infinity')})
    add_host('zero',{'collected':time.time(),'spool':spool(capacity_bytes=0)})
    assert admin.get('/api/hosts/old/spool-health').json()['status']=='stale'
    for name in ('none','bad','nan','zero'):
        body=admin.get(f'/api/hosts/{name}/spool-health').json()
        assert body['status']=='unavailable' and body['pressure']=='unavailable' and 'queue' not in body,name


def test_non_finite_pending_is_unavailable_without_persisting_it():
    host=Host(id='x',telemetry={'collected':time.time(),'spool':spool(pending=float('inf'))})
    result=health.health(host)
    assert result['status']=='unavailable' and 'queue' not in result


@pytest.mark.parametrize('field',['pending','queued_bytes'])
def test_fractional_queue_counters_are_unavailable(field):
    host=Host(id='x',telemetry={'collected':time.time(),'spool':spool(**{field:1.9})})
    result=health.health(host)
    assert result['status']=='unavailable' and 'queue' not in result


@pytest.mark.parametrize('field',['dropped','dropped_observations','batch_limit_bytes'])
def test_fractional_optional_counters_are_null_not_truncated(field):
    host=Host(id='x',telemetry={'collected':time.time(),'spool':spool(**{field:2.5})})
    result=health.health(host)
    assert health.count(2.5) is None and health.count(3.0)==3
    flat=[result['loss']['dropped_batches'],result['loss']['lost_observations'],result['queue']['batch_limit_bytes']]
    assert 2 not in flat


def test_fractional_loss_reason_counters_are_null():
    reasons={'oversize':{'batches':1.5,'observations':2.5},'capacity':{'batches':3,'observations':5}}
    host=Host(id='x',telemetry={'collected':time.time(),'spool':spool(drop_reasons=reasons)})
    loss=health.health(host)['loss']['by_reason']
    assert loss['oversize']=={'batches':None,'observations':None} and loss['capacity']['batches']==3


def test_payloads_and_unknown_keys_never_returned(admin):
    secret='/private/executable-secret'
    value=spool(extra_key=secret,events=[{'executable':secret}])
    value['drop_reasons']['custom']={'batches':1,'path':secret}
    add_host(telemetry={'collected':time.time(),'spool':value,'processes':[{'executable':secret}]})
    assert secret not in admin.get('/api/hosts/h/spool-health').text


def test_lifecycle_and_roles(admin):
    add_host('off',{'collected':time.time(),'spool':spool()},enabled=False)
    add_host('gone',{'collected':time.time(),'spool':spool()},deleted_at=1)
    assert admin.get('/api/hosts/off/spool-health').json()['lifecycle']=='disabled'
    assert admin.get('/api/hosts/gone/spool-health').json()['lifecycle']=='deleted'
    assert admin.get('/api/hosts/missing/spool-health').status_code==404
    set_role('viewer')
    assert admin.get('/api/hosts/off/spool-health').status_code==200
    assert admin.get('/api/hosts/gone/spool-health').status_code==403
    assert admin.post('/api/hosts/off/spool-health').status_code in (404,405)


def test_fleet_rollup_counts_every_state_and_lists_urgent_servers(admin):
    now=time.time()
    add_host('ok',{'collected':now,'spool':spool(queued=1,dropped=0,dropped_observations=0)})
    add_host('warn',{'collected':now,'spool':spool(queued=int(CAPACITY*.75),dropped=0,dropped_observations=0)})
    add_host('crit',{'collected':now,'spool':spool(queued=int(CAPACITY*.95))})
    add_host('old',{'collected':now-3600,'spool':spool(dropped=0,dropped_observations=0)})
    add_host('none',{'collected':now})
    add_host('off',{'collected':now,'spool':spool(queued=CAPACITY)},enabled=False)
    add_host('gone',{'collected':now,'spool':spool(queued=CAPACITY)},deleted_at=now)
    body=admin.get('/api/spool-health').json()
    assert body['counts']=={'total':5,'ok':1,'warning':1,'critical':1,'stale':1,'unavailable':1}
    assert [r['host_id'] for r in body['servers']]==['crit','warn','old']
    assert body['loss']=={'dropped_batches':5,'lost_observations':7,'servers_with_loss':1}
    assert 'spool' not in str(body) and body['more']==0


def test_fleet_rollup_caps_list_and_never_calls_missing_data_healthy(admin):
    for i in range(14):add_host(f'c{i:02}',{'collected':time.time(),'spool':spool(queued=CAPACITY)})
    add_host('nodata',{})
    body=admin.get('/api/spool-health').json()
    assert body['counts']['critical']==14 and body['counts']['unavailable']==1 and body['counts']['ok']==0
    assert len(body['servers'])==10 and body['more']==4


def test_fleet_delivery_coverage_counts_only_enabled_hosts(admin):
    assert admin.get("/api/spool-health").json()["delivery_coverage"] == {
        "available": 0, "no_receipt": 0, "stale": 0, "unavailable": 0,
    }
    now = time.time()
    receipt = spool(acknowledged_batches=3, last_acknowledged_at=int(now)-10, reported_at=now)
    no_receipt = spool(acknowledged_batches=0, last_acknowledged_at=None, reported_at=now)
    add_host("reporting", {"collected": now, "spool": receipt})
    add_host("stale", {"collected": now-3600, "spool": receipt})
    add_host("new", {"collected": now, "spool": no_receipt})
    add_host("legacy", {"collected": now, "spool": spool(reported_at=now)})
    add_host("never", {})
    add_host("disabled", {"collected": now, "spool": receipt}, enabled=False)
    add_host("deleted", {"collected": now, "spool": no_receipt}, deleted_at=now)
    set_role("viewer")

    response = admin.get("/api/spool-health")
    assert response.status_code == 200
    coverage = response.json()["delivery_coverage"]
    assert coverage == {"available": 1, "no_receipt": 1, "stale": 1, "unavailable": 2}
    assert sum(coverage.values()) == response.json()["counts"]["total"]


def test_fleet_rollup_is_readable_by_viewers(admin):
    add_host('v',{'collected':time.time(),'spool':spool()})
    set_role('viewer')
    assert admin.get('/api/spool-health').status_code==200


def test_fleet_rollup_does_not_select_or_lazy_load_unused_host_blobs(admin):
    from sqlalchemy import event
    from app.db import engine
    for i in range(5):add_host(f'p{i}',{'collected':time.time(),'spool':spool()})
    statements=[]
    def capture(conn,cursor,statement,*a):statements.append(statement)
    event.listen(engine,'before_cursor_execute',capture)
    try:body=admin.get('/api/spool-health').json()
    finally:event.remove(engine,'before_cursor_execute',capture)
    hosts=[q for q in statements if 'FROM hosts' in q and 'hosts.telemetry' in q]
    assert body['counts']['total']==5 and len(hosts)==1
    selected=set(re.findall(r'hosts\.(\w+)',hosts[0].split(' FROM ')[0]))
    assert selected=={'id','name','enabled','deleted_at','telemetry'}
    assert not any('FROM hosts' in q and q not in hosts and 'hosts.id =' in q for q in statements)


def test_configured_spool_thresholds_affect_host_and_fleet_health(admin):
    add_host(telemetry={'collected':time.time(),'spool':spool(queued=int(CAPACITY*.55),pending=1)})
    assert admin.get('/api/settings').json()['spool_warning_percent']==70
    assert admin.get('/api/spool-health').json()['thresholds']=={'warning_percent':70,'critical_percent':90}
    body={'repo_minutes':60,'deadlines':{'critical':24,'high':72,'normal':168,'low':720},
          'spool_warning_percent':40,'spool_critical_percent':55}
    assert admin.put('/api/settings/patching',json=body).status_code==200
    report=admin.get('/api/hosts/h/spool-health').json()
    assert report['pressure']=='critical'
    assert report['thresholds']=={'warning_percent':40,'critical_percent':55}
    fleet=admin.get('/api/spool-health').json()
    assert fleet['counts']['critical']==1
    assert fleet['thresholds']==report['thresholds']
    body.pop('spool_warning_percent')
    body['spool_critical_percent']=40
    assert admin.put('/api/settings/patching',json=body).status_code==400
    assert admin.get('/api/settings').json()['spool_critical_percent']==55
    body.pop('spool_critical_percent')
    assert admin.put('/api/settings/patching',json=body).status_code==200
    assert admin.get('/api/settings').json()['spool_warning_percent']==40
    set_role('viewer')
    assert admin.put('/api/settings/patching',json=body|{'spool_warning_percent':10}).status_code==403
    assert admin.get('/api/hosts/h/spool-health').json()['thresholds']['warning_percent']==40


def test_invalid_stored_spool_thresholds_fall_back_to_default():
    host=Host(id='x',telemetry={'collected':time.time(),'spool':spool(queued=int(CAPACITY*.80),pending=1)})
    invalid={'spool_warning_percent':True,'spool_critical_percent':40}
    assert health.health(host,limits=health.thresholds(invalid))['pressure']=='warning'


def test_agent_acknowledged_delivery_is_visible_through_host_endpoint(admin):
    now = time.time()
    add_host(telemetry={"collected": now, "spool": spool(
        acknowledged_batches=4, last_acknowledged_at=int(now)-30, reported_at=now,
    )})
    report = admin.get("/api/hosts/h/spool-health").json()
    assert report["delivery"] == {
        "status": "available", "acknowledged_batches": 4, "last_acknowledged_at": int(now)-30,
        "oldest_batch_delay_ms": None,
    }


@pytest.mark.parametrize("extra,stale,status", [
    ({}, False, "unavailable"),
    ({"acknowledged_batches": 0, "last_acknowledged_at": None}, False, "no_receipt"),
    ({"acknowledged_batches": 1, "last_acknowledged_at": 99}, True, "stale"),
    ({"acknowledged_batches": 1, "last_acknowledged_at": 101}, False, "unavailable"),
    ({"acknowledged_batches": True, "last_acknowledged_at": 99}, False, "unavailable"),
    ({"acknowledged_batches": 0, "last_acknowledged_at": 99}, False, "unavailable"),
])
def test_delivery_receipt_coverage(extra, stale, status):
    host = Host(id="x", telemetry={"collected": 100, "spool": spool(reported_at=100, **extra)})
    report = health.health(host, now=1100 if stale else 100)
    receipt = report["delivery"]
    assert receipt["status"] == status
    assert receipt["last_acknowledged_at"] == (99 if stale else None)
    if status == "unavailable":
        assert receipt["acknowledged_batches"] is None


@pytest.mark.parametrize("sample,expected", [(4250, 4250), (0, 0), (None, None), (-1, None), (True, None)])
def test_delivery_delay_api_reports_only_valid_samples(admin, sample, expected):
    now = time.time()
    add_host(telemetry={"collected": now, "spool": spool(
        acknowledged_batches=2, last_acknowledged_at=int(now), reported_at=now,
        last_acknowledged_oldest_delay_ms=sample,
    )})
    delivery = admin.get("/api/hosts/h/spool-health").json()["delivery"]
    assert delivery["oldest_batch_delay_ms"] == expected
