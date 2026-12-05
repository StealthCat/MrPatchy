"""A live investigation lease releases its own claim without the fleet admission lock (#2189)."""
import os
import threading
import time

import pytest
from sqlalchemy import select

from app import ai_claims, ai_runs
from app.coordination import Lock
from app.db import Behavior, Host, Session, Setting
from app.security import seal


@pytest.fixture
def lease(admin):
    with Session() as s:
        s.add_all([
            Host(id='release-host', name='Fixture', address='192.0.2.1', fingerprint=''),
            Behavior(id='release-subject', host_id='release-host', evidence={'executable': '/srv/fixture'}),
            Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture'}),
            Setting(key='openai_key', value={'encrypted': seal('fixture-key')}),
        ])
        s.commit()
    claimed = ai_claims.acquire()
    assert claimed is not None
    return claimed


@pytest.fixture
def acquired(monkeypatch):
    """Names of the coordination locks ai_claims acquires."""
    names = []

    class Recording(Lock):
        def __init__(self, name):
            super().__init__(name)
            self.label = name

        def acquire(self, *args, **kwargs):
            names.append(self.label)
            return super().acquire(*args, **kwargs)

    monkeypatch.setattr(ai_claims, 'Lock', Recording)
    return names


def claim():
    with Session() as s:
        return s.get(ai_claims.Claim, 'release-subject')


def run_state(run_id):
    with Session() as s:
        return s.get(ai_runs.AIRun, run_id).state


def set_claim(**values):
    with Session() as s:
        row = s.get(ai_claims.Claim, 'release-subject')
        for key, value in values.items():
            setattr(row, key, value)
        s.commit()


def test_live_release_does_not_wait_for_the_admission_lock(lease, acquired):
    held = Lock('ai-triage')
    assert held.acquire(False)
    done = threading.Event()

    def release():
        with lease:
            pass
        done.set()

    worker = threading.Thread(target=release, daemon=True)
    try:
        worker.start()
        # On main the release queues behind whoever holds the admission lock.
        finished = done.wait(5)
    finally:
        held.release()
        worker.join(10)
    assert finished, 'a live lease waited for ai-triage to release its own claim'
    assert 'ai-triage' not in acquired
    assert claim() is None
    # A normal release never interrupts its run.
    assert run_state(lease.run_id) == 'running'


def test_lost_lease_keeps_the_locked_interrupting_release(lease, acquired):
    with lease:
        lease.lost.set()
    assert acquired.count('ai-triage') == 1
    assert claim() is None
    assert run_state(lease.run_id) == 'interrupted'


def test_replaced_claim_is_left_to_its_new_owner(lease, acquired):
    set_claim(token='replacement-token')
    with lease:
        pass
    assert acquired.count('ai-triage') == 1
    assert claim().token == 'replacement-token'
    assert run_state(lease.run_id) == 'running'


def test_claim_near_expiry_falls_back_to_the_lock(lease, acquired):
    # Recovery may already be reading a claim this close to expiry.
    set_claim(expires=time.time() + ai_claims.RELEASE_MARGIN_SECONDS / 2)
    with lease:
        pass
    assert acquired.count('ai-triage') == 1
    assert claim() is None
    assert run_state(lease.run_id) == 'running'


def test_recovered_claim_is_not_released_twice(lease, acquired):
    set_claim(expires=0)
    with Session() as s:
        ai_claims.reconcile(s, time.time())
        s.commit()
    assert claim() is None and run_state(lease.run_id) == 'interrupted'
    with lease:
        pass
    assert acquired.count('ai-triage') == 1
    with Session() as s:
        events = s.scalars(select(ai_runs.AIEvent).where(
            ai_runs.AIEvent.run_id == lease.run_id, ai_runs.AIEvent.stage == 'interrupted')).all()
    assert len(events) == 1


def test_abandoned_owner_is_fenced_and_released_under_the_lock(lease, acquired):
    ai_claims.abandon_owner(('process-' + str(os.getpid()), ai_claims.PROCESS_BOOT))
    assert claim().expires == 0
    assert run_state(lease.run_id) == 'interrupted'
    with lease:
        pass
    # The fenced claim is not live, so release takes the existing locked path.
    assert acquired.count('ai-triage') == 2
    assert claim() is None


def test_abandon_after_a_concurrent_live_release_is_harmless(lease, acquired):
    with lease:
        pass
    ai_claims.abandon_owner(('process-' + str(os.getpid()), ai_claims.PROCESS_BOOT))
    assert claim() is None
    assert run_state(lease.run_id) == 'running'
