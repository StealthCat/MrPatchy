"""A live investigation lease renews its own claim without the fleet admission lock (#2195)."""
import os
import threading
import time

import pytest

from app import ai_claims, ai_runs
from app.coordination import Lock
from app.db import Behavior, Host, Session, Setting
from app.security import seal


@pytest.fixture
def lease(admin):
    with Session() as s:
        s.add_all([
            Host(id='renew-host', name='Fixture', address='192.0.2.1', fingerprint=''),
            Behavior(id='renew-subject', host_id='renew-host', evidence={'executable': '/srv/fixture'}),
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
        return s.get(ai_claims.Claim, 'renew-subject')


def set_claim(**values):
    with Session() as s:
        row = s.get(ai_claims.Claim, 'renew-subject')
        for key, value in values.items():
            setattr(row, key, value)
        s.commit()


def run_state(run_id):
    with Session() as s:
        return s.get(ai_runs.AIRun, run_id).state


def renew_in_thread(lease):
    errors = []

    def target():
        try:
            lease.renew()
        except Exception as exc:  # surfaced to the test thread
            errors.append(exc)

    worker = threading.Thread(target=target, daemon=True)
    worker.start()
    worker.join(10)
    assert not worker.is_alive()
    return errors


def test_live_renewal_extends_while_another_worker_holds_the_admission_lock(lease, acquired):
    set_claim(expires=time.time() + 60)
    before = claim().expires
    held = Lock('ai-triage')
    assert held.acquire(False)
    try:
        # Renewal runs on the heartbeat thread; on main it skips silently here.
        errors = renew_in_thread(lease)
    finally:
        held.release()
    assert errors == []
    after = claim()
    assert after.expires > before, 'a live lease skipped renewal while ai-triage was held'
    assert after.expires >= after.renewed + ai_claims.LEASE_SECONDS - 1
    assert 'ai-triage' not in acquired
    assert not lease.lost.is_set()


def test_live_renewal_never_takes_the_admission_lock(lease, acquired):
    lease.renew()
    assert 'ai-triage' not in acquired
    assert claim().token == lease.token


def test_renewal_keeps_a_revision_written_by_a_concurrent_mutation(lease):
    original = lease.validate

    def validate_then_mutate(s):
        result = original(s)
        # Lease.mutation() on the investigation thread commits a new revision
        # after the heartbeat validated the old one.
        set_claim(revision='mutated-revision')
        return result

    lease.validate = validate_then_mutate
    before = claim().expires
    lease.renew()
    after = claim()
    assert after.revision == 'mutated-revision'
    assert after.expires >= before


def test_fenced_claim_is_not_extended(lease, acquired):
    ai_claims.abandon_owner(('process-' + str(os.getpid()), ai_claims.PROCESS_BOOT))
    assert claim().expires == 0
    with pytest.raises(ai_claims.Lost):
        lease.renew()
    assert claim().expires == 0
    assert lease.lost.is_set()
    assert run_state(lease.run_id) == 'interrupted'


def test_replaced_claim_is_not_extended(lease, acquired):
    set_claim(token='replacement-token', expires=time.time() + 60)
    before = claim().expires
    with pytest.raises(ai_claims.Lost):
        lease.renew()
    assert claim().expires == before
    assert lease.lost.is_set()


def test_near_expiry_claim_falls_back_to_the_lock(lease, acquired):
    # Recovery may already be reading a claim this close to expiry.
    near = time.time() + ai_claims.RELEASE_MARGIN_SECONDS / 2
    set_claim(expires=near)
    lease.renew()
    assert 'ai-triage' in acquired
    assert claim().expires > near + ai_claims.RELEASE_MARGIN_SECONDS


def test_near_expiry_claim_is_left_alone_while_recovery_holds_the_lock(lease, acquired):
    near = time.time() + ai_claims.RELEASE_MARGIN_SECONDS / 2
    set_claim(expires=near)
    held = Lock('ai-triage')
    assert held.acquire(False)
    try:
        errors = renew_in_thread(lease)
    finally:
        held.release()
    assert errors == []
    assert claim().expires == near
    assert not lease.lost.is_set()


def test_failed_validation_marks_the_lease_lost_without_renewing(lease, acquired):
    with Session() as s:
        s.get(Behavior, 'renew-subject').evidence = {'executable': '/srv/changed'}
        s.commit()
    before = claim().expires
    with pytest.raises(ai_claims.Lost):
        lease.renew()
    assert claim().expires == before
    assert lease.lost.is_set()
    assert 'ai-triage' not in acquired
