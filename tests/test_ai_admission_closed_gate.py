"""#2190: a closed shared rate gate rejects without the fleet admission lock."""
import threading
from contextlib import contextmanager

import pytest

from app import ai, ai_admission
from app.coordination import Lock
from app.db import Session, Setting


def configure(mode='rate', rate=20):
    with Session() as session:
        session.merge(Setting(key='config', value={
            'ai_enabled': True, 'ai_model': 'fixture-model',
            'ai_control_mode': mode, 'ai_rate_per_hour': rate,
        }))
        session.commit()


def record(monkeypatch, attribute, calls):
    original = getattr(ai_admission, attribute)

    def wrapped(*args, **kwargs):
        calls.append(attribute)
        return original(*args, **kwargs)

    monkeypatch.setattr(ai_admission, attribute, wrapped)


@pytest.mark.parametrize('mode', ['rate', 'rate_and_daily'])
def test_closed_gate_rejects_while_another_worker_holds_the_lock(admin, monkeypatch, mode):
    configure(mode, rate=20)
    clock = [7000.0]
    monkeypatch.setattr(ai_admission.time, 'time', lambda: clock[0])
    assert ai_admission.admit('fixture-model')['next_at'] == pytest.approx(7180)
    clock[0] = 7030.0
    calls = []
    record(monkeypatch, 'Lock', calls)
    held, done = threading.Event(), threading.Event()

    def hold():
        with Lock('ai-shared-admission'):
            held.set()
            done.wait(10)

    holder = threading.Thread(target=hold)
    holder.start()
    try:
        assert held.wait(10)
        outcome = {}

        def attempt():
            try:
                ai_admission.admit('fixture-model')
            except ai.AIError as error:
                outcome['error'] = error

        waiter = threading.Thread(target=attempt)
        waiter.start()
        waiter.join(5)
        # On the former path the rejection queued behind the holder.
        assert not waiter.is_alive()
    finally:
        done.set()
        holder.join(10)
    error = outcome['error']
    assert error.policy_wait and error.retry_after == pytest.approx(150)
    assert error.rate_wait_until == pytest.approx(7180)
    assert str(error).startswith('Shared AI rate throttle is waiting')
    assert calls == []
    with Session() as session:
        row = session.get(ai_admission.Admission, 'global')
        assert row.admitted == 1 and row.next_at == pytest.approx(7180)


def test_retired_legacy_mode_uses_shared_pacing(admin, monkeypatch):
    configure('legacy')
    monkeypatch.setattr(ai_admission.time, 'time', lambda: 7000.0)
    decision = ai_admission.admit('fixture-model')
    assert decision['mode'] == 'rate' and decision['next_at'] > 7000
    with pytest.raises(ai.AIError) as error:
        ai_admission.admit('fixture-model')
    assert error.value.policy_wait and error.value.rate_wait_until == decision['next_at']


@pytest.mark.parametrize('mode', ['daily_cap', 'unthrottled'])
def test_unpaced_admission_opens_one_session_and_no_lock(admin, monkeypatch, mode):
    configure(mode)
    opened = []
    original = ai_admission.Session

    def counting_session(*args, **kwargs):
        opened.append(1)
        return original(*args, **kwargs)

    calls = []
    monkeypatch.setattr(ai_admission, 'Session', counting_session)
    record(monkeypatch, 'Lock', calls)
    assert ai_admission.admit('fixture-model') == {'mode': mode, 'admitted': True, 'next_at': None}
    assert len(opened) == 1 and calls == []


def test_open_gate_still_admits_under_the_lock_and_rereads(admin, monkeypatch):
    configure('rate', rate=20)
    monkeypatch.setattr(ai_admission.time, 'time', lambda: 8000.0)
    names = []
    lock = ai_admission.Lock

    @contextmanager
    def admitting_elsewhere(name):
        names.append(name)
        # Another worker admits between the unlocked read and the lock.
        with Session() as session:
            session.merge(ai_admission.Admission(id='global', next_at=8180.0, admitted=1, updated=8000.0))
            session.commit()
        with lock(name):
            yield

    monkeypatch.setattr(ai_admission, 'Lock', admitting_elsewhere)
    with pytest.raises(ai.AIError) as blocked:
        ai_admission.admit('fixture-model')
    assert blocked.value.retry_after == pytest.approx(180)
    assert names == ['ai-shared-admission']
    with Session() as session:
        assert session.get(ai_admission.Admission, 'global').admitted == 1
