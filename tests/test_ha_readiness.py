"""Read-only HA readiness summary in deployment health (issue #1974)."""
import json
import time

import pytest

from app import controller_registry, worker_registry
from app import ha_readiness as ha
from app.db import Audit, Job, Session, Setting
from app.identity import User

NOW = 1_800_000_000.0


def reg(identity, state='reporting', role=None, host=None):
    item = {'id': identity, 'state': state}
    if role:
        item['role'] = role
    if host is not None:
        item['host_identity'] = host
    return item


@pytest.mark.parametrize('dialect,workers,expected', [
    ('sqlite', [], 'standalone_sqlite'),
    ('sqlite', [reg('w', role='worker')], 'standalone_sqlite'),
    ('mysql', [], 'single_controller_mysql'),
    ('mysql', [reg('e', role='embedded')], 'single_controller_mysql'),
    ('mysql', [reg('w', state='stale', role='worker'), reg('x', state='stopped', role='worker')], 'single_controller_mysql'),
    ('mysql', [reg('w', role='worker')], 'split_controller_workers'),
    ('mariadb', [reg('w', state='draining', role='worker')], 'split_controller_workers'),
    ('postgresql', [], 'unknown'),
])
def test_mode_is_derived_from_dialect_and_active_separate_workers(dialect, workers, expected):
    data = ha.build(dialect, [reg('c')], workers, [], NOW)
    assert data['mode'] == expected
    assert data['mode_text'] == ha.MODES[expected]
    assert data['ha_supported'] is False


def test_every_mode_lists_fixed_gaps_and_never_claims_ha():
    for dialect, workers in (('sqlite', []), ('mysql', []), ('mysql', [reg('w', role='worker')] * 3)):
        data = ha.build(dialect, [reg('a'), reg('b')], workers, [], NOW)
        assert data['ha_supported'] is False
        assert [gap['id'] for gap in data['unsupported']] == [
            'controller_failover', 'redundant_ingress', 'database_ha', 'failure_drill']
        assert ha.HOST_GAP in data['gaps']
        assert data['hosts']['source'] == 'declared' and data['hosts']['verified'] is False
        assert any('not a supported HA configuration' in gap for gap in data['gaps'])
    assert ha.SQLITE_GAP in ha.build('sqlite', [], [], [], NOW)['gaps']
    assert ha.SQLITE_GAP not in ha.build('mysql', [], [], [], NOW)['gaps']


def test_instances_count_only_active_registrations_not_hosts():
    controllers = [reg('c1'), reg('c2', state='stale'), reg('c3', state='stopped'), reg('c4', state='version_mismatch')]
    workers = [reg('w1', role='worker'), reg('w2', role='worker', state='drained'), reg('w3', role='worker', state='unknown'),
               reg('e1', role='embedded')]
    data = ha.build('mysql', controllers, workers, [], NOW)
    assert data['instances'] == {'controllers': 2, 'workers': 2}
    # No declared identity: zero declared hosts, every active instance undeclared, never a complete count.
    assert data['hosts']['controllers'] == {'declared_hosts': 0, 'undeclared_instances': 2, 'complete': False}
    assert data['hosts']['workers'] == {'declared_hosts': 0, 'undeclared_instances': 2, 'complete': False}


def test_distinct_declared_hosts_count_only_active_instances():
    controllers = [reg('c1', host='node-a'), reg('c2', host='node-a'), reg('c3', host='node-b', state='stale')]
    workers = [reg('w1', role='worker', host='node-a'), reg('w2', role='worker', host='node-c'),
               reg('w3', role='worker', host='node-c', state='draining'), reg('w4', role='worker', host='node-d', state='stopped'),
               reg('e1', role='embedded', host='node-e')]
    data = ha.build('mysql', controllers, workers, [], NOW)
    assert data['instances'] == {'controllers': 2, 'workers': 3}
    assert data['hosts']['controllers'] == {'declared_hosts': 1, 'undeclared_instances': 0, 'complete': True}
    assert data['hosts']['workers'] == {'declared_hosts': 2, 'undeclared_instances': 0, 'complete': True}
    assert data['hosts']['verified'] is False and data['ha_supported'] is False
    assert data['gaps'][0] == ha.HOST_GAP
    assert not any('declare no host identity' in gap for gap in data['gaps'])
    assert 'node-a' not in json.dumps(data)


def test_undeclared_or_malformed_identity_makes_the_host_count_a_lower_bound():
    controllers = [reg('c1', host='node-a'), reg('c2', host='bad host!'), reg('c3')]
    workers = [reg('w1', role='worker', host='node-a'), reg('w2', role='worker', host=['node-b'])]
    data = ha.build('mysql', controllers, workers, [], NOW)
    assert data['hosts']['controllers'] == {'declared_hosts': 1, 'undeclared_instances': 2, 'complete': False}
    assert data['hosts']['workers'] == {'declared_hosts': 1, 'undeclared_instances': 1, 'complete': False}
    assert ha.UNDECLARED_GAP.format(count=2, noun='controller') in data['gaps']
    assert ha.UNDECLARED_GAP.format(count=1, noun='worker') in data['gaps']
    assert 'bad host' not in json.dumps(data)


def test_partial_registry_read_is_never_a_complete_count():
    data = ha.build('mysql', [reg('c1', host='a')], [reg('w1', role='worker', host='b')], [], NOW,
                    {'controllers': True, 'workers': False})
    assert data['instances_complete'] is False
    assert data['hosts']['controllers']['complete'] is True
    assert data['hosts']['workers']['complete'] is False
    assert ha.PARTIAL_GAP in data['gaps']
    assert ha.PARTIAL_GAP not in ha.build('mysql', [], [], [], NOW)['gaps']


def test_no_reporting_controller_is_a_gap():
    data = ha.build('mysql', [reg('c', state='stale')], [], [], NOW)
    assert data['instances']['controllers'] == 0
    assert any('No controller is currently reporting' in gap for gap in data['gaps'])


def test_missing_recovery_drill_reads_as_a_gap():
    receipts = [{'stage': 'backup', 'completed': NOW - 60}, 'junk', {'stage': 'isolated_restore', 'completed': 'soon'},
                {'stage': 'boot_recovery', 'completed': float('nan')}, {'completed': NOW - 5}]
    data = ha.build('mysql', [reg('c')], [], receipts, NOW)
    assert data['recovery_drill'] is None
    assert data['recovery_drill_text'] == 'No recovery drill receipt is recorded.'


def test_latest_recovery_drill_age_is_reported_without_claiming_an_ha_drill():
    receipts = [{'stage': 'backup', 'completed': NOW - 10},
                {'stage': 'isolated_restore', 'completed': NOW - 7200},
                {'stage': 'application_recovery', 'completed': NOW - 3600},
                {'stage': 'boot_recovery', 'completed': NOW + 86400}]  # future-dated receipts are ignored
    data = ha.build('sqlite', [reg('c')], [], receipts, NOW)
    assert data['recovery_drill'] == {'completed': NOW - 3600, 'age_seconds': 3600}
    assert 'not an HA failure drill' in data['recovery_drill_text']
    assert data['ha_supported'] is False


@pytest.fixture
def _clean(admin, monkeypatch):
    monkeypatch.delenv('MRPATCHY_EXPECTED_WORKER_IDS', raising=False)
    monkeypatch.delenv('MRPATCHY_EXPECTED_CONTROLLER_IDS', raising=False)
    with Session() as s:
        for prefix in (controller_registry.PREFIX, worker_registry.PREFIX):
            for row in s.query(Setting).filter(Setting.key.startswith(prefix)).all():
                s.delete(row)
        s.query(Setting).filter(Setting.key == 'recovery-receipts').delete()
        s.commit()


def test_deployment_health_api_includes_read_only_ha_readiness(admin, _clean):
    now = time.time()
    with Session() as s:
        for identity in ('ctl-a', 'ctl-b'):
            s.merge(Setting(key=controller_registry.record_key(identity), value={
                'id': identity, 'boot_id': 'b' * 32, 'state': 'reporting', 'heartbeat': now - 5,
                'version': worker_registry.source_version(), 'host_identity': 'host-ctl'}))
        s.merge(Setting(key=worker_registry.record_key('wrk-1'), value={
            'id': 'wrk-1', 'boot_id': 'a' * 32, 'role': 'worker', 'state': 'reporting', 'heartbeat': now - 5,
            'version': worker_registry.source_version()}))
        s.merge(Setting(key='recovery-receipts', value={'items': [
            {'id': 'f' * 32, 'stage': 'isolated_restore', 'completed': now - 120, 'adapter': 'secret-adapter'}]}))
        s.commit()
        before = (s.query(Audit).count(), s.query(Job).count(), {r.key: r.value for r in s.query(Setting).all()})
    response = admin.get('/api/operations/deployment-health')
    assert response.status_code == 200
    data = response.json()['ha_readiness']
    from app.db import engine
    assert data['mode'] == ('standalone_sqlite' if engine.dialect.name == 'sqlite' else 'split_controller_workers')
    assert data['ha_supported'] is False
    assert data['instances'] == {'controllers': 2, 'workers': 1}
    assert data['hosts']['controllers'] == {'declared_hosts': 1, 'undeclared_instances': 0, 'complete': True}
    assert data['hosts']['workers'] == {'declared_hosts': 0, 'undeclared_instances': 1, 'complete': False}
    assert data['recovery_drill']['age_seconds'] >= 120
    assert 'secret-adapter' not in json.dumps(data) and 'ctl-a' not in json.dumps(data)
    assert 'host-ctl' not in json.dumps(data)
    with Session() as s:
        after = (s.query(Audit).count(), s.query(Job).count(), {r.key: r.value for r in s.query(Setting).all()})
    assert before == after


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_ha_readiness_is_only_visible_to_deployment_health_roles(admin, role):
    with Session() as s:
        s.get(User, 'admin').role = role
        s.commit()
    response = admin.get('/api/operations/deployment-health')
    assert response.status_code == 403
    assert 'ha_readiness' not in response.text


def test_api_counts_registrations_beyond_the_first_registry_page(admin, _clean):
    now = time.time()
    with Session() as s:
        for index in range(53):
            identity = 'wrk-%02d' % index
            s.merge(Setting(key=worker_registry.record_key(identity), value={
                'id': identity, 'boot_id': 'a' * 32, 'role': 'worker', 'state': 'reporting', 'heartbeat': now - 5,
                'version': worker_registry.source_version(), 'host_identity': 'node-%d' % (index % 7)}))
        s.commit()
    data = admin.get('/api/operations/deployment-health').json()['ha_readiness']
    assert data['instances']['workers'] == 53
    assert data['instances_complete'] is True
    assert data['hosts']['workers'] == {'declared_hosts': 7, 'undeclared_instances': 0, 'complete': True}
