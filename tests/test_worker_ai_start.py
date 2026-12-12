"""Per-worker AI start eligibility on Activity → Workers (#2781)."""
import pytest

from app import worker_ai_start, worker_registry as registry


def item(**changes):
    base = {'state': 'reporting', 'control': {'revision': 0, 'action': 'resume'}, 'ai_capacity': 4,
            'active_ai_tasks': 1}
    base.update(changes)
    return base


@pytest.mark.parametrize('changes,state,free', [
    ({}, 'open', 3),
    ({'ai_capacity': 4.0, 'active_ai_tasks': 0.0}, 'open', 4),
    ({'active_ai_tasks': 4}, 'full', 0),
    ({'state': 'draining', 'active_ai_tasks': 2}, 'draining', 0),
    ({'state': 'drained', 'active_ai_tasks': 0}, 'draining', 0),
    ({'control': {'revision': 3, 'action': 'drain'}}, 'drain_requested', None),
    ({'control': {'revision': None, 'action': 'invalid'}}, 'blocked', 0),
    ({'state': 'stale'}, 'unknown', None),
    ({'state': 'stopped'}, 'unknown', None),
    ({'state': 'version_mismatch'}, 'unknown', None),
    ({'state': 'unknown'}, 'unknown', None),
    ({'state': '<b>x</b>'}, 'unknown', None),
    ({'ai_capacity': None}, 'unknown', None),
    ({'active_ai_tasks': None}, 'unknown', None),
    ({'ai_capacity': 0}, 'unknown', None),
    ({'ai_capacity': 9}, 'unknown', None),
    ({'ai_capacity': 2.5}, 'unknown', None),
    ({'ai_capacity': True}, 'unknown', None),
    ({'ai_capacity': '4'}, 'unknown', None),
    ({'active_ai_tasks': -1}, 'unknown', None),
    ({'active_ai_tasks': 5}, 'unknown', None),
    ({'control': 'drain'}, 'open', 3),
])
def test_states(changes, state, free):
    result = worker_ai_start.describe(item(**changes))
    assert result['state'] == state and result['free_slots'] == free
    assert result['reason'] in worker_ai_start.REASONS.values()


def test_no_state_promises_a_start():
    # Only the open state mentions slots being free, and it defers to the fleet-wide gates.
    assert 'Fleet-wide start gates still decide' in worker_ai_start.REASONS['open']
    for text in worker_ai_start.REASONS.values():
        assert 'will start' not in text and 'starts now' not in text


def test_capacity_bound_matches_worker_configuration(monkeypatch):
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', str(worker_ai_start.MAX_CAPACITY))
    assert registry.capacities()['ai'] == worker_ai_start.MAX_CAPACITY
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', str(worker_ai_start.MAX_CAPACITY + 1))
    with pytest.raises(ValueError):
        registry.capacities()


def test_api_reports_each_worker(admin, monkeypatch):
    monkeypatch.setenv('MRPATCHY_WORKER_ID', 'ai-start-worker')
    with registry.Registration('worker') as worker:
        worker.last -= 16
        worker.heartbeat(True, [], 0, False)
        row = admin.get('/api/operations/workers').json()['items'][0]
        assert row['id'] == 'ai-start-worker' and row['state'] == 'reporting'
        assert row['ai_start']['state'] == 'open'
        assert row['ai_start']['free_slots'] == row['ai_capacity'] - row['active_ai_tasks']
        registry.request_control(worker.id, worker.boot, row['control']['revision'], 'drain', 'maintenance', 'admin')
        row = admin.get('/api/operations/workers').json()['items'][0]
        assert row['ai_start']['state'] == 'drain_requested'
        worker.heartbeat(True, [], 0, False)
        row = admin.get('/api/operations/workers').json()['items'][0]
        assert row['state'] == 'drained' and row['ai_start']['state'] == 'draining'
    row = admin.get('/api/operations/workers').json()['items'][0]
    assert row['state'] == 'stopped' and row['ai_start']['state'] == 'unknown'


def test_malformed_registrations_and_roles(admin):
    from app.db import Session, Setting
    from app.identity import User
    with Session() as s:
        s.add(Setting(key=registry.PREFIX + 'broken', value={'state': 'reporting', 'heartbeat': 'soon'}))
        s.add(Setting(key=registry.PREFIX + 'not-a-dict', value=['x']))
        s.commit()
    rows = admin.get('/api/operations/workers').json()['items']
    assert len(rows) == 2 and all(row['ai_start']['state'] == 'unknown' for row in rows)
    for role in ('viewer', 'operator'):
        with Session() as s:
            s.get(User, 'admin').role = role
            s.commit()
        assert admin.get('/api/operations/workers').status_code == 403
