
import time

import pytest

from app import controller_registry, worker_registry
from app.db import Session, Setting


def report(identity, **changes):
    return {
        'id': identity,
        'boot_id': 'a' * 32,
        'heartbeat': time.time(),
        'state': 'reporting',
        'version': worker_registry.source_version(),
        'uptime_seconds': 1,
        **changes,
    }


def store_malformed_report(registry, value, healthy=None):
    with Session() as session:
        if session.get_bind().dialect.name != 'sqlite':
            pytest.skip('The out-of-range JSON number is stored only in the SQLite fixture')
        session.add(Setting(key=registry.record_key(value['id']), value=value))
        if healthy:
            session.add(Setting(key=registry.record_key(healthy['id']), value=healthy))
        session.commit()


@pytest.mark.parametrize('registry', [worker_registry, controller_registry])
def test_unrepresentable_heartbeat_is_unknown_before_storage(registry):
    now = time.time()
    assert registry.report_state(report('healthy', heartbeat=now), now)[0] == 'reporting'
    for heartbeat in (10**400, -(10**400), float('nan'), float('inf'), True, 'now'):
        state, _, age = registry.report_state(report('invalid', heartbeat=heartbeat), now)
        assert state == 'unknown'
        assert age is None


@pytest.mark.parametrize('kind,registry', [
    ('workers', worker_registry), ('controllers', controller_registry),
])
@pytest.mark.parametrize('field', ['heartbeat', 'uptime_seconds'])
def test_listing_preserves_healthy_nodes_with_a_malformed_report(admin, kind, registry, field):
    store_malformed_report(registry, report('oversized', **{field: 10**400}), report('healthy'))

    response = admin.get(f'/api/operations/{kind}')
    assert response.status_code == 200, response.text
    items = {row['id']: row for row in response.json()['items']}
    assert items['healthy']['state'] == 'reporting'
    malformed = items['oversized']
    assert malformed[field] is None
    assert malformed['state'] == ('unknown' if field == 'heartbeat' else 'reporting')
    if kind == 'workers' and field == 'heartbeat':
        assert not malformed['controllable']


def test_worker_control_refuses_malformed_heartbeat_without_writing(admin):
    value = report('oversized', heartbeat=10**400)
    store_malformed_report(worker_registry, value)

    response = admin.post('/api/operations/workers/control', json={
        'worker_id': value['id'], 'boot_id': value['boot_id'],
        'revision': 0, 'action': 'drain', 'reason': 'Planned maintenance',
    })
    assert response.status_code == 409, response.text
    with Session() as session:
        assert session.get(Setting, worker_registry.control_key(value['id'])) is None
