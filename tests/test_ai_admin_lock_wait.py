"""Administrator investigation actions wait briefly for the fleet admission lock.

With parallel investigations, workers hold ``ai-triage`` for short admission,
result and release critical sections. An administrator action must not be
refused just because one of those sections is in progress; it waits a bounded
time and still refuses when the lock stays busy.
"""
import threading
import time

import pytest

from app import ai_claims, worker
from app.db import Session, Setting, Behavior, Host


RELEASE_AFTER = 0.4
FINGERPRINT = 'f' * 64
REVISION = 'a' * 64


def setup():
    with Session() as s:
        s.merge(Setting(key='config', value={'ai_enabled': False}))
        s.add(Host(id='host', name='Fixture', address='192.0.2.1', fingerprint=''))
        s.add(Behavior(id='subject', host_id='host', verdict='error',
                       evidence={'executable': '/srv/fixture', 'sha256': 'a' * 64}))
        s.commit()


@pytest.fixture
def held():
    """Hold ``ai-triage`` in another thread, as a worker admission would."""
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


REASON = 'Fixture administrator reason'
REQUESTS = {
    'retry': ('/api/investigations/subject/retry', None, 200),
    'retriage': ('/api/investigations/missing/retriage',
                 {'expected_revision': REVISION, 'reason': REASON}, 404),
    'bulk-retriage': ('/api/investigations/retriage',
                      {'items': [{'id': 'missing', 'expected_revision': REVISION}], 'reason': REASON}, 404),
    'retry-blocked': ('/api/investigations/blocked/retry', None, 200),
    'host-retry-blocked': ('/api/hosts/host/investigations/blocked/retry', None, 200),
    'known-good-revoke': (f'/api/ai/known-good/{FINGERPRINT}/revoke',
                          {'expected_version': 1, 'reason': REASON}, 404),
    'known-good-review': (f'/api/ai/known-good/{FINGERPRINT}/review',
                          {'expected_version': 1, 'expected_revoked_at': 1.0, 'note': REASON}, 404),
}


@pytest.mark.parametrize('name', sorted(REQUESTS))
def test_admin_action_waits_for_a_short_admission_section(admin, held, name):
    setup()
    path, body, expected = REQUESTS[name]
    uncontended = admin.post(path, json=body)
    assert uncontended.status_code == expected, uncontended.text
    held(RELEASE_AFTER)
    started = time.monotonic()
    result = admin.post(path, json=body)
    assert result.status_code == expected, f'{name} was refused while a worker briefly held ai-triage: {result.text}'
    assert time.monotonic() - started >= RELEASE_AFTER * 0.5


@pytest.mark.parametrize('name', sorted(REQUESTS))
def test_admin_action_still_refuses_when_admission_stays_busy(admin, held, monkeypatch, name):
    setup()
    monkeypatch.setattr(ai_claims, 'ADMIN_LOCK_WAIT', 0.1)
    path, body, _ = REQUESTS[name]
    held(1.0)
    started = time.monotonic()
    result = admin.post(path, json=body)
    assert result.status_code == 409
    assert time.monotonic() - started < 0.9


def test_admin_lock_wait_is_bounded():
    assert 0 < ai_claims.ADMIN_LOCK_WAIT <= 10
