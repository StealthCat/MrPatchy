"""Server lifecycle changes wait briefly for the fleet AI admission lock.

With parallel investigations, workers on other servers hold ``ai-triage`` for
short admission, result, heartbeat and release sections. Disabling, enabling or
deleting an idle server must not be refused just because one of those sections
is in progress. It waits a bounded time and still refuses when the lock stays
busy, when this server has in-flight activity, or when it has an active claim.
"""
import threading
import time

import pytest

from app import host_lifecycle as lifecycle, worker
from app.db import Session, Behavior


RELEASE_AFTER = 0.4
REASON = 'Review server management and pending work before changing lifecycle.'


def create(admin, name='Admission wait fixture'):
    response = admin.post('/api/hosts', json={'name': name, 'address': '192.0.2.18'})
    assert response.status_code == 200, response.text
    return response.json()['id']


def summary(admin, identifier):
    return admin.get('/api/hosts/' + identifier + '/summary').json()['host']


def disable(admin, identifier):
    record = summary(admin, identifier)
    return admin.put('/api/hosts/' + identifier + '/lifecycle', json={
        'enabled': False, 'expected_revision': record['lifecycle_revision'], 'reason': REASON})


def delete(admin, identifier):
    record = summary(admin, identifier)
    return admin.request('DELETE', '/api/hosts/' + identifier, json={
        'confirmation': record['name'], 'expected_revision': record['lifecycle_revision'],
        'reason': 'Remove management after reviewing operations and retained records.'})


ACTIONS = {'disable': disable, 'delete': delete}


@pytest.fixture
def held():
    """Hold ``ai-triage`` in another thread, as a worker's short section would."""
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


@pytest.mark.parametrize('action', sorted(ACTIONS))
def test_lifecycle_change_waits_for_a_short_admission_section(admin, held, action):
    identifier = create(admin)
    held(RELEASE_AFTER)
    response = ACTIONS[action](admin, identifier)
    assert response.status_code == 200, response.text
    record = summary(admin, identifier)
    if action == 'disable':
        assert record['enabled'] is False
    else:
        assert record.get('deleted_at')


@pytest.mark.parametrize('action', sorted(ACTIONS))
def test_lifecycle_change_still_refuses_a_busy_admission_lock(admin, held, monkeypatch, action):
    monkeypatch.setattr(lifecycle, 'ADMISSION_WAIT', 0.2)
    identifier = create(admin)
    before = summary(admin, identifier)
    held(1.5)
    started = time.monotonic()
    response = ACTIONS[action](admin, identifier)
    elapsed = time.monotonic() - started
    assert response.status_code == 409
    assert 'retry after it finishes' in response.json()['detail']
    # Bounded: the request gives up after the wait instead of following the holder.
    assert elapsed < 1.2
    after = summary(admin, identifier)
    assert (after['enabled'], after['lifecycle_revision']) == (True, before['lifecycle_revision'])


def test_wait_is_bounded_by_the_shared_admin_bound():
    assert lifecycle.ADMISSION_WAIT == 5


@pytest.mark.parametrize('action', sorted(ACTIONS))
def test_server_activity_and_active_claim_still_refuse_at_once(admin, action, monkeypatch):
    from app import ai_claims
    identifier = create(admin)
    waits = []
    original = worker.Lock.acquire

    def recording(self, blocking=True, wait=None):
        waits.append((self.name, blocking, wait))
        return original(self, blocking, wait)

    with lifecycle.activity([identifier], 'telemetry'):
        monkeypatch.setattr(worker.Lock, 'acquire', recording)
        started = time.monotonic()
        assert ACTIONS[action](admin, identifier).status_code == 409
        assert time.monotonic() - started < 2
        monkeypatch.setattr(worker.Lock, 'acquire', original)
    # Only ai-triage waits; the host and server activity locks stay non-blocking.
    triage = worker.Lock('ai-triage').name
    assert [entry for entry in waits if entry[0] == triage] == [(triage, True, lifecycle.ADMISSION_WAIT)]
    server = [entry for entry in waits if entry[0] != triage]
    assert len(server) >= 2 and all(blocking is False for _, blocking, _ in server)

    now = time.time()
    with Session() as s:
        s.add(Behavior(id='claimed', host_id=identifier, verdict='pending', evidence={}))
        s.add(ai_claims.Claim(subject='claimed', host_id=identifier, token='t', worker_id='w', boot_id='b',
                              run_id='r', revision='', configuration='', created=now, renewed=now,
                              expires=now + 120))
        s.commit()
    response = ACTIONS[action](admin, identifier)
    assert response.status_code == 409
    assert 'AI investigation is active' in response.json()['detail']
    assert summary(admin, identifier)['enabled'] is True


def test_refused_admission_is_busy_and_never_released(monkeypatch):
    """A refused ai-triage acquisition is a 409 Busy, not a release of an unheld lock (500)."""
    events = []

    class RefusedLock:
        def __init__(self, name):
            self.name = name

        def acquire(self, blocking=True, wait=None):
            events.append(('acquire', self.name, blocking, wait))
            return False

        def release(self):
            events.append(('release', self.name))

    monkeypatch.setattr(lifecycle, 'Lock', RefusedLock)
    with pytest.raises(lifecycle.Busy, match='retry after it finishes'):
        with lifecycle.changing('fixture-host'):
            events.append(('entered',))
    assert events == [('acquire', 'ai-triage', True, lifecycle.ADMISSION_WAIT)]
