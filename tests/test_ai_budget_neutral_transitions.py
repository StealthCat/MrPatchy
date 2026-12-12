"""Counted-total-neutral ledger transitions skip the fleet budget lock (#2171, roadmap A).

``reserved -> sent`` and ``sent -> uncertain`` keep counting the full reservation, so
they cannot change what ``reserve()`` admits against. These tests hold the real
``ai-shared-budget`` lock (a file lock on SQLite, ``GET_LOCK`` on MySQL) from another
thread and require the transition to finish while it is held. On main before #2171
both transitions waited for the holder.
"""
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from decimal import Decimal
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


@pytest.mark.parametrize('operation', ['release_unsent', 'reconcile'])
def test_total_changing_transitions_keep_the_budget_lock(admin, monkeypatch, operation):
    configure(cap=Decimal(1))
    identifier = ai_budget.reserve(payload())
    if operation == 'reconcile':
        ai_budget.mark_sent(identifier, 'fixture-call')
    names = []
    real = ai_budget.Lock

    def record(name):
        names.append(name)
        return real(name)

    monkeypatch.setattr(ai_budget, 'Lock', record)
    if operation == 'release_unsent':
        ai_budget.release_unsent(identifier, 'Released before transmission.')
    else:
        ai_budget.reconcile(identifier, {'status': 'estimated', 'pricing': {'estimated_usd': '0.000001'}})
    assert names == ['ai-shared-budget']
    assert status_of(identifier) in ('released', 'settled')
