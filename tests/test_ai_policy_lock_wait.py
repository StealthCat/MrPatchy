"""Saving a server's AI pause/capacity waits only briefly for AI locks (#2205)."""
import threading
import time

import pytest
from app import ai_policy
from app.coordination import Lock
from app.db import Audit, Host, Session, Setting
from sqlalchemy import select

BASE = '/api/hosts/one/security/ai-policy'


@pytest.fixture
def managed(admin, monkeypatch):
    monkeypatch.setattr(ai_policy, 'CHANGE_LOCK_WAIT', 0.3, raising=False)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint=''))
        s.add(Setting(key='config', value={'ai_enabled': True}))
        s.commit()
    return admin


def body(client, **changes):
    current = client.get(BASE).json()
    return {'paused': True, 'expected_revision': current['revision'],
            'reason': 'Pause provider processing for review', **changes}


def saved_state():
    with Session() as s:
        row = s.get(Setting, ai_policy.PREFIX + 'one')
        # The generic per-request audit row is expected; no policy audit is.
        audits = [(a.action, a.detail) for a in s.scalars(select(Audit).where(Audit.action != 'request'))]
        return (row.value if row else None), audits


def put_with_deadline(client, payload, seconds=5):
    """Run the PUT in a thread so an unbounded wait shows up as a timeout."""
    result = {}
    thread = threading.Thread(target=lambda: result.update(response=client.put(BASE, json=payload)), daemon=True)
    started = time.monotonic()
    thread.start()
    thread.join(seconds)
    return result.get('response'), time.monotonic() - started, thread


@pytest.mark.parametrize('name', ['ai-triage', 'ai-policy-change:one'])
def test_busy_lock_refuses_within_bound_without_change(managed, name):
    payload = body(managed)
    before = saved_state()
    held = Lock(name)
    assert held.acquire(False)
    try:
        response, elapsed, thread = put_with_deadline(managed, payload)
        assert response is not None, f'save waited unboundedly for {name}'
        assert response.status_code == 409
        assert 'State has not changed' in response.json()['detail']
        assert elapsed < 3
    finally:
        held.release()
        thread.join(10)
    assert saved_state() == before
    assert not managed.get(BASE).json()['paused']


def test_lock_released_within_bound_lets_the_save_proceed(managed, monkeypatch):
    monkeypatch.setattr(ai_policy, 'CHANGE_LOCK_WAIT', 5)
    payload = body(managed)
    held = Lock('ai-triage')
    assert held.acquire(False)
    timer = threading.Timer(0.3, held.release)
    timer.start()
    try:
        response, _, thread = put_with_deadline(managed, payload, seconds=8)
    finally:
        timer.join()
    assert response is not None and response.status_code == 200, response and response.text
    assert response.json()['paused']
    thread.join(1)


def test_wait_budget_is_shared_across_both_locks(managed, monkeypatch):
    monkeypatch.setattr(ai_policy, 'CHANGE_LOCK_WAIT', 0.6)
    payload = body(managed)
    policy = Lock('ai-policy-change:one')
    triage = Lock('ai-triage')
    assert policy.acquire(False) and triage.acquire(False)
    timer = threading.Timer(0.4, policy.release)
    timer.start()
    try:
        response, elapsed, thread = put_with_deadline(managed, payload)
        assert response is not None and response.status_code == 409
        assert elapsed < 1.5
    finally:
        timer.join()
        triage.release()
        thread.join(10)
    assert not managed.get(BASE).json()['paused']


def test_unbusy_save_and_existing_refusals_are_unchanged(managed):
    with Lock('ai-provider:one'):
        response = managed.put(BASE, json=body(managed))
    assert response.status_code == 409 and 'in flight' in response.json()['detail']
    stale = body(managed, expected_revision='stale')
    assert managed.put(BASE, json=stale).status_code == 400
    saved = managed.put(BASE, json=body(managed))
    assert saved.status_code == 200 and saved.json()['paused']
    resumed = managed.put(BASE, json=body(managed, paused=False, reason='Resume provider processing after review'))
    assert resumed.status_code == 200 and not resumed.json()['paused']
