import time

from app import health_trends as trends
from app import worker
from app.db import Host, Session, Setting
from tests.test_agent_fleet_health import device, pressure
from tests.test_route_roles import session_for

URL = '/api/hosts/one/resource-history'


def create(session):
    host = Host(id='one', name='test', address='192.0.2.9', fingerprint='fixture')
    session.add(host)
    session.commit()
    return host


def sample(when, low=True):
    disk = device(available=50 if low else 600, used=300)
    resources = pressure(cpu=60 if low else 2)
    disk['collected'] = resources['collected'] = when
    return {'collected': when, 'hashed_at': when, 'device_health': disk, 'resource_pressure': resources,
            'managed': {}, 'processes': []}


def by_name(data):
    return {row['name']: row for row in data['signals']}


def test_ingest_is_bounded_idempotent_and_has_alert_hysteresis(admin):
    now = time.time() - 60
    with Session() as session:
        host = create(session)
        def observe(index, low=True):
            telemetry = sample(now+index, low)
            worker.ingest(session, host, {'telemetry':telemetry})
            session.commit()
            return by_name(trends.report(session,host))['disk_available_percent']
        assert observe(0)['level'] == 'none'
        assert observe(1)['level'] == 'none'
        assert observe(1)['level'] == 'none'
        assert observe(2)['level'] == 'attention'
        assert observe(3, False)['level'] == 'attention'
        assert observe(4, False)['level'] == 'attention'
        assert observe(5, False)['level'] == 'none'
    result = admin.get(URL).json()
    assert result['samples'] == 6 and result['current']
    assert not result['authorization'] and result['remediation'] is None
    disk = by_name(result)['disk_available_percent']
    assert disk['value'] == 60 and disk['summary']['min'] == 5
    assert by_name(result)['cpu_pressure_avg60']['summary']['max'] == 60
    assert by_name(result)['clock_synchronized']['status'] == 'unknown'
    assert session_for(admin,'viewer').get(URL).status_code == 403
    assert session_for(admin,'operator').get(URL).status_code == 403


def test_retention_identity_and_stale_or_partial_signals(client):
    end = 1800000000
    with Session() as session:
        host = create(session)
        for index in range(30):
            now = end - (29-index)*3600
            host.telemetry = sample(now)
            trends.observe(session, host, host.telemetry, now)
            session.flush()
        report = trends.report(session,host,end)
        assert report['buckets'] == report['samples'] == 24
        assert by_name(report)['disk_available_percent']['level'] == 'none'
        assert not trends.report(session,host,end+901)['current']
        broken = sample(end+1)
        broken['resource_pressure']['applicability'] = 'partial'
        broken['resource_pressure']['cpu'] = {'state':'unknown'}
        broken['device_health']['collected'] = end-1
        host.telemetry = broken
        trends.observe(session,host,broken,end+1)
        session.flush()
        rows = by_name(trends.report(session,host,end+1))
        assert rows['cpu_pressure_avg60']['value'] is None
        assert rows['disk_available_percent']['value'] is None
        assert rows['memory_available_percent']['value'] == 75
        assert rows['memory_available_percent']['summary']['coverage']['with_value'] == 25
        host.fingerprint = 'replacement'
        assert trends.report(session,host,end+1)['samples'] == 0


def test_missing_or_expired_input_creates_no_history(client):
    now = 1800000000
    with Session() as session:
        host = create(session)
        for payload in ({'collected':now},sample(now-901),sample(now+121)):
            trends.observe(session,host,payload,now)
        session.flush()
        assert session.get(Setting,trends._key(host)) is None


def test_unknown_does_not_clear_raised_alert_or_fake_a_zero(client):
    now = 1800000000
    with Session() as session:
        host = create(session)
        for index in range(6):
            payload = sample(now+index, low=index<3)
            if index == 5:
                payload['device_health']['bytes'] = {'state': 'unknown'}
            host.telemetry = payload
            trends.observe(session, host, payload, now+index)
            session.flush()
        row = by_name(trends.report(session,host,now+5))['disk_available_percent']
        assert row['status'] == 'unknown' and row['level'] == 'attention'
        assert row['summary']['coverage'] == {'with_value': 5, 'samples': 6}
        assert row['summary']['min'] == 5


def test_old_agent_sample_interrupts_clear_streak(client):
    now = 1800000000
    with Session() as session:
        host = create(session)
        for index in range(7):
            payload = sample(now+index, low=index<3) if index!=5 else {'collected':now+index}
            trends.observe(session,host,payload,now+index)
            host.telemetry = payload
            session.flush()
        assert by_name(trends.report(session,host,now+6))['disk_available_percent']['level'] == 'attention'


def test_pending_reboot_review_is_current_scoped_and_admin_only(admin):
    now = time.time()
    with Session() as session:
        host = create(session)
        host.inventory = {'collected': now, 'reboot': {'required': True, 'packages': [], 'packages_truncated': False}}
        worker.ingest(session, host, {'telemetry': sample(now)})
        session.commit()
        stale = trends.reboot_review(session, host, now + 1800)
        assert stale['collected'] is None
        assert all(row == {'value': None, 'status': 'unknown'} for row in stale['signals'].values())
    url = '/api/hosts/one/summary'
    review = admin.get(url).json()['reboot']['health']
    assert review['authorization'] is False
    assert review['signals']['disk_available_percent']['status'] == 'attention'
    assert review['signals']['cpu_pressure_avg60']['status'] == 'attention'
    assert review['signals']['clock_synchronized']['status'] == 'unknown'
    assert 'history' not in review
    for role in ('viewer', 'operator'):
        assert 'health' not in session_for(admin, role).get(url).json()['reboot']
    with Session() as session:
        host = session.get(Host, 'one')
        host.lifecycle_revision = 'new-enrollment'
        session.commit()
        assert trends.reboot_review(session, host, now)['collected'] is None
        host.enabled = False
        session.commit()
    assert 'health' not in admin.get(url).json()['reboot']
