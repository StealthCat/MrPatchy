"""Ledger transitions that cannot raise the counted total skip the fleet budget lock (#2171, #2176, roadmap A).

``reserved -> sent`` and ``sent -> uncertain`` keep counting the full reservation, so
they cannot change what ``reserve()`` admits against. Releases and settlements at
or below the reservation can only lower it (#2176). These tests hold the real
``ai-shared-budget`` lock (a file lock on SQLite, ``GET_LOCK`` on MySQL) from another
thread and require the transition to finish while it is held. Before #2171/#2176
every one of these transitions waited for the holder.
"""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from decimal import Decimal
from functools import partial
import threading

import pytest

from app import ai_budget
from app.coordination import Lock
from app.db import Session
from tests.test_ai_budget import configure, payload

WAIT = 10


def counted():
    with Session() as session:
        state = ai_budget.status(session)
    return state['counted_usd'], state['remaining_usd']


def status_of(identifier):
    with Session() as session:
        return session.get(ai_budget.BudgetEntry, identifier).status


def run_while_lock_held(function, *args):
    """Run ``function`` in a worker while another thread owns the budget lock."""
    held, finished = threading.Event(), threading.Event()

    def holder():
        with Lock('ai-shared-budget'):
            held.set()
            finished.wait(WAIT * 3)

    with ThreadPoolExecutor(2) as pool:
        holding = pool.submit(holder)
        assert held.wait(WAIT)
        try:
            transition = pool.submit(function, *args)
            try:
                return transition.result(timeout=WAIT)
            except FutureTimeout:
                pytest.fail(f'{function.__name__} waited for the fleet ai-shared-budget lock')
        finally:
            finished.set()
            holding.result(timeout=WAIT)


def test_neutral_transitions_do_not_wait_for_budget_lock(admin):
    configure(cap=Decimal(1))
    identifier = ai_budget.reserve(payload())
    before = counted()

    run_while_lock_held(ai_budget.mark_sent, identifier, 'fixture-call')
    assert status_of(identifier) == 'sent'
    assert counted() == before

    run_while_lock_held(ai_budget.mark_uncertain, identifier, 'Provider outcome is unknown.')
    assert status_of(identifier) == 'uncertain'
    assert counted() == before


def test_mark_sent_still_refuses_a_changed_reservation_without_the_lock(admin):
    configure(cap=Decimal(1))
    identifier = ai_budget.reserve(payload())
    ai_budget.release_unsent(identifier, 'Released before transmission.')
    with pytest.raises(RuntimeError, match='changed before provider transmission'):
        run_while_lock_held(ai_budget.mark_sent, identifier, 'late-call')
    assert status_of(identifier) == 'released'
    # A released row is not reopened as uncertain either.
    run_while_lock_held(ai_budget.mark_uncertain, identifier, 'Late timeout.')
    assert status_of(identifier) == 'released'


def record_locks(monkeypatch):
    names = []
    real = ai_budget.Lock

    def record(name):
        names.append(name)
        return real(name)

    monkeypatch.setattr(ai_budget, 'Lock', record)
    return names


def reserved_amount(identifier):
    with Session() as session:
        return Decimal(session.get(ai_budget.BudgetEntry, identifier).reservation_usd)


def sent_reservation():
    configure(cap=Decimal(1))
    identifier = ai_budget.reserve(payload())
    ai_budget.mark_sent(identifier, 'fixture-call')
    return identifier


@pytest.mark.parametrize('call_id', [None, 'pool-call'])
def test_release_unsent_does_not_wait_for_budget_lock(admin, call_id):
    """#2176: releasing only removes a row from the counted total."""
    configure(cap=Decimal(1))
    identifier = ai_budget.reserve(payload())
    if call_id:
        ai_budget.mark_sent(identifier, call_id)
    counted_before, remaining_before = counted()
    amount = reserved_amount(identifier)

    release = partial(ai_budget.release_unsent, pool_timeout_call_id=call_id) if call_id else ai_budget.release_unsent
    release.__name__ = 'release_unsent'
    run_while_lock_held(release, identifier, 'Released before transmission.')
    assert status_of(identifier) == 'released'
    counted_after, remaining_after = counted()
    assert Decimal(counted_after) == Decimal(counted_before) - amount
    assert Decimal(remaining_after) == Decimal(remaining_before) + amount


def test_release_unsent_keeps_exact_guards_without_the_lock(admin):
    identifier = sent_reservation()
    before = counted()
    # A pool-timeout release must match the exact receipt, and a plain release
    # cannot release a row that has already been sent.
    wrong_receipt = partial(ai_budget.release_unsent, pool_timeout_call_id='FIXTURE-CALL')
    wrong_receipt.__name__ = 'release_unsent'
    run_while_lock_held(wrong_receipt, identifier, 'Wrong receipt.')
    run_while_lock_held(ai_budget.release_unsent, identifier, 'Already sent.')
    assert status_of(identifier) == 'sent'
    assert counted() == before


@pytest.mark.parametrize('values', [
    {'status': 'unavailable', 'reason': 'Usage was not reported.'},
    {'status': 'estimated', 'pricing': {'estimated_usd': 'not-a-number'}},
])
def test_uncertain_reconciliation_does_not_wait_for_budget_lock(admin, values):
    identifier = sent_reservation()
    before = counted()
    run_while_lock_held(ai_budget.reconcile, identifier, values)
    assert status_of(identifier) == 'uncertain'
    assert counted() == before


@pytest.mark.parametrize('fraction', ['0', '0.25', '1'])
def test_settlement_at_or_below_reservation_does_not_wait_for_budget_lock(admin, fraction):
    identifier = sent_reservation()
    amount = reserved_amount(identifier)
    actual = amount * Decimal(fraction)
    counted_before, _remaining = counted()

    run_while_lock_held(ai_budget.reconcile, identifier, {'status': 'estimated', 'pricing': {'estimated_usd': str(actual)}})
    assert status_of(identifier) == 'settled'
    assert Decimal(counted()[0]) == Decimal(counted_before) - amount + actual


def test_settlement_above_reservation_still_waits_for_budget_lock(admin, monkeypatch):
    """Raising the counted total must stay ordered against reserve()."""
    identifier = sent_reservation()
    above = reserved_amount(identifier) + Decimal('0.000000001')
    values = {'status': 'estimated', 'pricing': {'estimated_usd': str(above)}}
    held, release = threading.Event(), threading.Event()

    def holder():
        with Lock('ai-shared-budget'):
            held.set()
            release.wait(WAIT * 3)

    with ThreadPoolExecutor(2) as pool:
        holding = pool.submit(holder)
        assert held.wait(WAIT)
        settling = pool.submit(ai_budget.reconcile, identifier, values)
        try:
            with pytest.raises(FutureTimeout):
                settling.result(timeout=1)
            assert status_of(identifier) == 'sent'
        finally:
            release.set()
        settling.result(timeout=WAIT)
        holding.result(timeout=WAIT)
    assert status_of(identifier) == 'settled'

    second = sent_reservation()
    names = record_locks(monkeypatch)
    ai_budget.reconcile(second, {'status': 'estimated', 'pricing': {
        'estimated_usd': str(reserved_amount(second) + Decimal('0.01'))}})
    assert names == ['ai-shared-budget']


def test_reserve_keeps_the_budget_lock_and_downward_transitions_skip_it(admin, monkeypatch):
    configure(cap=Decimal(1))
    names = record_locks(monkeypatch)
    released = ai_budget.reserve(payload())
    assert names == ['ai-shared-budget']
    ai_budget.release_unsent(released, 'Released before transmission.')
    settled = ai_budget.reserve(payload())
    ai_budget.mark_sent(settled, 'fixture-call')
    ai_budget.reconcile(settled, {'status': 'estimated', 'pricing': {'estimated_usd': '0'}})
    assert names == ['ai-shared-budget', 'ai-shared-budget']


def test_settling_a_missing_row_takes_the_locked_noop_path(admin, monkeypatch):
    configure(cap=Decimal(1))
    names = record_locks(monkeypatch)
    ai_budget.reconcile('missing-row', {'status': 'estimated', 'pricing': {'estimated_usd': '0'}})
    assert names == ['ai-shared-budget']
