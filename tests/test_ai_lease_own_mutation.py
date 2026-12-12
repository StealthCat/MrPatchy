"""Follow-up evidence persists through the lease's own claim fence, not the fleet lock (#2210)."""
import os
import threading
import time

import pytest

from app import ai_assessments, ai_claims, ai_runs, worker
from app.coordination import Lock
from app.db import Behavior, Host, Session, Setting
from app.security import seal


@pytest.fixture
def lease(admin):
    with Session() as s:
        s.add_all([
            Host(id='own-host', name='Fixture', address='192.0.2.1', fingerprint=''),
            Behavior(id='own-subject', host_id='own-host', evidence={'executable': '/srv/fixture'}),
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
        return s.get(ai_claims.Claim, 'own-subject')


def evidence():
    with Session() as s:
        return s.get(Behavior, 'own-subject').evidence


def set_claim(**values):
    with Session() as s:
        row = s.get(ai_claims.Claim, 'own-subject')
        for key, value in values.items():
            setattr(row, key, value)
        s.commit()


def persist(lease, details):
    with lease.own_mutation() as (s, saved):
        saved.evidence = {**saved.evidence, 'investigation': {'collected': 1.0, 'details': details}}


def persist_in_thread(lease, details):
    errors = []

    def target():
        try:
            persist(lease, details)
        except Exception as exc:  # surfaced to the test thread
            errors.append(exc)

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(10)
    alive = thread.is_alive()
    return alive, errors


def test_evidence_persists_while_another_worker_holds_the_admission_lock(lease, acquired):
    held = Lock('ai-triage')
    assert held.acquire(False)
    try:
        # On main this waits for ai-triage until the holder releases it.
        alive, errors = persist_in_thread(lease, {'check': 'ran'})
        assert not alive, 'follow-up evidence waited for the fleet admission lock'
    finally:
        held.release()
    assert errors == []
    assert evidence()['investigation']['details'] == {'check': 'ran'}
    assert 'ai-triage' not in acquired
    assert not lease.lost.is_set()


def test_committed_revision_matches_the_stored_row(lease):
    persist(lease, {'check': 'ran'})
    with Session() as s:
        assert s.get(ai_claims.Claim, 'own-subject').revision == ai_assessments.lease_revision(s.get(Behavior, 'own-subject'))
    lease.check()
    assert not lease.lost.is_set()


def test_fenced_claim_writes_nothing(lease, acquired):
    ai_claims.abandon_owner(('process-' + str(os.getpid()), ai_claims.PROCESS_BOOT))
    with pytest.raises(ai_claims.Lost):
        persist(lease, {'check': 'ran'})
    assert 'investigation' not in evidence()
    assert lease.lost.is_set()
    with Session() as s:
        assert s.get(ai_runs.AIRun, lease.run_id).state == 'interrupted'


def test_replaced_claim_writes_nothing(lease, acquired):
    set_claim(token='replacement-token', expires=time.time() + 60)
    with pytest.raises(ai_claims.Lost):
        persist(lease, {'check': 'ran'})
    assert 'investigation' not in evidence()
    assert lease.lost.is_set()
    assert claim().token == 'replacement-token'


def test_failed_validation_writes_nothing(lease, acquired):
    with Session() as s:
        s.get(Behavior, 'own-subject').evidence = {'executable': '/srv/changed'}
        s.commit()
    with pytest.raises(ai_claims.Lost):
        persist(lease, {'check': 'ran'})
    assert evidence() == {'executable': '/srv/changed'}
    assert lease.lost.is_set()
    assert 'ai-triage' not in acquired


def test_near_expiry_claim_takes_the_locked_path(lease, acquired):
    # Recovery may already be reading a claim this close to expiry.
    set_claim(expires=time.time() + ai_claims.RELEASE_MARGIN_SECONDS / 2)
    persist(lease, {'check': 'ran'})
    assert acquired.count('ai-triage') == 1
    assert evidence()['investigation']['details'] == {'check': 'ran'}


def test_failed_body_writes_nothing(lease):
    before = claim().revision
    with pytest.raises(RuntimeError):
        with lease.own_mutation() as (s, saved):
            saved.evidence = {**saved.evidence, 'investigation': {'details': 'partial'}}
            raise RuntimeError('body failed')
    assert 'investigation' not in evidence()
    assert claim().revision == before
    assert not lease.lost.is_set()


def test_follow_up_evidence_uses_the_own_mutation():
    import inspect
    source = inspect.getsource(worker)
    persistence = source[source.index("ai_runs.measure('evidence_persistence')"):]
    persistence = persistence[:persistence.index('row.evidence=copy.deepcopy(saved.evidence)')]
    assert 'lease.own_mutation()' in persistence
    assert 'lease.mutation()' not in persistence
