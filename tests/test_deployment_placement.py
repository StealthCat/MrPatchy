"""Declared host placement of controllers and workers (issue #1966)."""
import json
import time

import pytest

from app import controller_registry, deployment_placement as placement, worker_registry
from app.db import Audit, Job, Session, Setting
from app.identity import User


def c(identity, host=None, state='reporting', heartbeat=1000):
    return {'id': identity, 'host_identity': host, 'state': state, 'heartbeat': heartbeat}


def w(identity, host=None, state='reporting', heartbeat=1000, role='worker'):
    return {**c(identity, host, state, heartbeat), 'role': role}


def rows(data):
    return {e['kind'] + ':' + e['id']: e for e in data['components']}


def test_missing_identity_is_unknown_and_never_counted():
    data = placement.build([c('ctl')], [w('w1'), w('w2', host='')], 1000)
    assert {e['state'] for e in data['components']} == {'unknown'}
    assert data['hosts'] == [] and data['verified_independent'] is False
    assert data['counts']['workers'] == {'declared_hosts': 0, 'declared': 0, 'unknown': 2, 'stale': 0}


def test_declared_identities_are_never_verified_or_independent():
    data = placement.build([c('ctl', 'host-a')], [w('w1', 'host-b'), w('w2', 'host-c')], 1000)
    assert {e['state'] for e in data['components']} == {'declared'}
    assert data['source'] == 'declared' and data['verified_independent'] is False
    assert data['counts']['workers']['declared_hosts'] == 2
    assert not any(group['co_located'] for group in data['hosts'])


def test_two_components_on_one_declared_host_are_co_located():
    data = placement.build([c('ctl', 'host-a')], [w('w1', 'host-a'), w('w2', 'host-b')], 1000)
    by_id = rows(data)
    assert by_id['controller:ctl']['co_located_with'] == ['worker:w1']
    assert by_id['worker:w1']['co_located'] is True and by_id['worker:w2']['co_located'] is False
    assert {'host_identity': 'host-a', 'components': ['controller:ctl', 'worker:w1'], 'co_located': True} in data['hosts']


@pytest.mark.parametrize('kwargs', [{'state': 'stale'}, {'state': 'stopped'}, {'state': 'unknown'},
                                    {'heartbeat': 1000 - 121}, {'heartbeat': None}])
def test_stale_or_stopped_registrations_are_stale_and_not_co_located(kwargs):
    data = placement.build([c('ctl', 'host-a')], [w('old', 'host-a', **kwargs)], 1000, 120)
    by_id = rows(data)
    assert by_id['worker:old']['state'] in ('stale', 'unknown') and by_id['worker:old']['state'] != 'declared'
    assert by_id['controller:ctl']['co_located'] is False
    assert data['counts']['workers']['declared'] == 0


def test_malformed_host_identity_reads_as_unknown_and_same_ids_in_both_registries_stay_distinct():
    data = placement.build([c('same', 'host a<script>')], [w('same', 'host-a')], 1000)
    by_id = rows(data)
    assert by_id['controller:same']['state'] == 'unknown' and by_id['controller:same']['host_identity'] is None
    assert by_id['worker:same']['state'] == 'declared'


def test_configured_host_validation(monkeypatch):
    monkeypatch.delenv(placement.HOST_ENV, raising=False)
    assert placement.configured_host() is None
    monkeypatch.setenv(placement.HOST_ENV, ' node-1.example:a ')
    assert placement.configured_host() == 'node-1.example:a'
    monkeypatch.setenv(placement.HOST_ENV, 'bad host')
    with pytest.raises(ValueError, match=placement.HOST_ENV):
        placement.configured_host()


def test_worker_registration_records_declared_host(admin, monkeypatch):
    monkeypatch.setenv('MRPATCHY_WORKER_ID', 'placement-worker')
    monkeypatch.setenv(placement.HOST_ENV, 'host-a')
    with worker_registry.Registration('worker'):
        row = next(r for r in worker_registry.page(now=time.time())['items'] if r['id'] == 'placement-worker')
        assert row['host_identity'] == 'host-a'
    monkeypatch.setenv(placement.HOST_ENV, 'not valid')
    with pytest.raises(ValueError, match=placement.HOST_ENV):
        worker_registry.Registration('worker')


def test_controller_registration_records_declared_host(monkeypatch):
    monkeypatch.setenv('MRPATCHY_CONTROLLER_ID', 'placement-ctl')
    monkeypatch.setenv(placement.HOST_ENV, 'host-a')
    presence = controller_registry.Presence(False)
    presence.write('reporting')
    row = next(r for r in controller_registry.page(0, time.time())['items'] if r['id'] == 'placement-ctl')
    assert row['host_identity'] == 'host-a'


def test_deployment_health_api_reports_placement_read_only_and_admin_only(admin, client):
    now = time.time()
    with Session() as s:
        for row in s.query(Setting).filter(Setting.key.startswith(controller_registry.PREFIX)).all():
            s.delete(row)
        s.merge(Setting(key=controller_registry.record_key('ctl'), value={
            'id': 'ctl', 'boot_id': 'b' * 32, 'state': 'reporting', 'heartbeat': now - 5,
            'version': worker_registry.source_version(), 'host_identity': 'host-a', 'secret': 'must-not-leak'}))
        s.merge(Setting(key=worker_registry.record_key('w1'), value={
            'id': 'w1', 'boot_id': 'a' * 32, 'role': 'worker', 'state': 'reporting', 'heartbeat': now - 5,
            'version': worker_registry.source_version(), 'host_identity': 'host-a'}))
        s.merge(Setting(key=worker_registry.record_key('w2'), value={
            'id': 'w2', 'boot_id': 'c' * 32, 'role': 'worker', 'state': 'reporting', 'heartbeat': now - 5,
            'version': worker_registry.source_version()}))
        s.commit()
        audits, jobs, settings = s.query(Audit).count(), s.query(Job).count(), s.query(Setting).count()
    response = admin.get('/api/operations/deployment-health')
    assert response.status_code == 200
    data = response.json()['placement']
    by_id = rows(data)
    assert by_id['controller:ctl']['co_located_with'] == ['worker:w1']
    assert by_id['worker:w2']['state'] == 'unknown'
    assert data['verified_independent'] is False
    assert 'must-not-leak' not in json.dumps(data)
    with Session() as s:
        assert (s.query(Audit).count(), s.query(Job).count(), s.query(Setting).count()) == (audits, jobs, settings)
    for role in ('viewer', 'operator'):
        with Session() as s:
            user = s.query(User).filter_by(username='admin').one()
            user.role = role
            s.commit()
        assert admin.get('/api/operations/deployment-health').status_code == 403
        with Session() as s:
            s.query(User).filter_by(username='admin').one().role = 'admin'
            s.commit()
