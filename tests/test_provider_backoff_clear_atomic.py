"""Clearing the shared AI provider backoff is bounded and atomic (#2206).

The administrator clear resets the fleet floor, revokes deferred items'
provider-only waits and records an audit row. Those three commit together, and
the request waits only a bounded time for ``ai-triage``. A busy lock or a
failure part-way through must leave the floor, item waits and audit unchanged.
"""
import threading
import time

import pytest
from sqlalchemy import select

from app import ai_provider_backoff, ai_retry, worker
from app.db import Audit, Session

ACTION = 'clear AI provider backoff'


def seed():
    now = time.time()
    with Session.begin() as session:
        session.add(ai_provider_backoff.ProviderBackoff(
            id='global', blocked_until=now + 600, failures=2, updated=now, reason='fixture backoff'))
        session.add(ai_retry.TriageRetry(subject='waiting', configuration='c', attempts=1,
            state='deferred', next_at=now + 600, provider_until=now + 600))
    with Session() as session:
        return ai_provider_backoff.status(session)['revision']


def body(revision):
    return {'expected_revision': revision, 'reason': 'Reviewed the provider status page.',
            'confirmation': 'CLEAR BACKOFF'}


def snapshot():
    with Session() as session:
        row = session.get(ai_provider_backoff.ProviderBackoff, 'global')
        retry = session.get(ai_retry.TriageRetry, 'waiting')
        audits = session.scalars(select(Audit.detail).where(Audit.action == ACTION)).all()
        return (row.blocked_until, row.failures, row.reason), (retry.next_at, retry.provider_until), audits


@pytest.fixture
def held():
    """Hold ``ai-triage`` in another thread, as a worker's section would."""
    threads = []

    def hold(seconds):
        acquired = threading.Event()

        def run():
            lock = worker.Lock('ai-triage')
            assert lock.acquire()
            acquired.set()
            time.sleep(seconds)
            lock.release()

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        assert acquired.wait(5)
        threads.append(thread)

    yield hold
    for thread in threads:
        thread.join(10)


def test_clear_waits_for_a_short_admission_section(admin, held):
    revision = seed()
    held(0.4)
    response = admin.post('/api/ai/provider-backoff/clear', json=body(revision))
    assert response.status_code == 200, response.text
    floor, wait, audits = snapshot()
    assert floor == (0, 0, '')
    assert wait[1] == 0 and wait[0] <= time.time()
    assert len(audits) == 1 and 'Reviewed the provider status page.' in audits[0]


def test_busy_admission_refuses_within_bound_without_any_change(admin, held, monkeypatch):
    monkeypatch.setattr(ai_provider_backoff, 'ADMISSION_WAIT', 0.3)
    revision = seed()
    before = snapshot()
    held(3)
    started = time.monotonic()
    response = admin.post('/api/ai/provider-backoff/clear', json=body(revision))
    assert time.monotonic() - started < 2
    assert response.status_code == 409
    assert 'has not changed' in response.json()['detail']
    assert snapshot() == before and before[2] == []


def test_failed_item_revocation_leaves_floor_and_audit_unchanged(admin, monkeypatch):
    revision = seed()
    before = snapshot()

    def fail(_session, _now):
        raise RuntimeError('simulated database failure')

    monkeypatch.setattr(ai_provider_backoff, '_revoke_item_waits', fail)
    response = admin.post('/api/ai/provider-backoff/clear', json=body(revision))
    assert response.status_code == 500
    assert snapshot() == before


def test_failed_audit_leaves_floor_and_item_waits_unchanged(admin):
    revision = seed()
    before = snapshot()

    def fail(_session):
        raise RuntimeError('simulated audit failure')

    with pytest.raises(RuntimeError):
        ai_provider_backoff.clear(expected_revision=revision, record=fail)
    assert snapshot() == before


def test_conflict_releases_admission_lock(admin):
    seed()
    response = admin.post('/api/ai/provider-backoff/clear', json=body('b' * 64))
    assert response.status_code == 409
    lock = worker.Lock('ai-triage')
    assert lock.acquire(False)
    lock.release()
