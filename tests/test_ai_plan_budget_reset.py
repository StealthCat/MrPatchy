"""Queued AI plans keep the exact daily-cap reset from budget admission (#1859).

Budget admission stores the absolute window reset on its refusal. Planning
jobs convert controlled waits through ``ai.defer_until()``. Before this fix the
helper re-derived the reset from the relative ``retry_after``, so time spent
handling the refusal pushed ``next_at`` past the reset.
"""
import math
import time

import pytest
from sqlalchemy import func, select

from app import ai, ai_budget, ai_runs, incidents, worker
from app.db import Job, Session
from tests.test_ai_daily_cap_billable_paths import (
    NOW,
    RESET,
    Clock,
    configure,
    ledger_rows,
    plan_body,
    refuse_transport,
    respond,
    seed_security_plan,
    spend,
)


@pytest.fixture
def clock(monkeypatch):
    value = Clock(NOW)
    monkeypatch.setattr(time, 'time', value)
    return value


def budget_refusal(reset, retry_after):
    error = ai.AIError('cap', policy_wait=True, retry_after=retry_after)
    error.budget_wait_until = reset
    return error


def test_defer_until_prefers_the_admission_reset_over_the_relative_delay():
    error = budget_refusal(RESET, 3)
    assert ai.defer_until(error, now=RESET + 4) == RESET
    # The saved instant stays stable for every later caller.
    assert ai.defer_until(error, now=RESET + 60) == RESET


def test_defer_until_keeps_a_reset_whose_relative_delay_rounded_to_zero():
    # Admission at the boundary yields retry_after 0, which previously meant
    # "paused until an administrator resumes AI" instead of the reset.
    assert ai.defer_until(budget_refusal(RESET, 0), now=RESET) == RESET


def test_defer_until_keeps_pause_and_relative_provider_and_rate_delays():
    assert ai.defer_until(ai.AIError('paused', policy_wait=True), now=100) == 0
    assert ai.defer_until(ai.AIError('rate', policy_wait=True, retry_after=5), now=100) == 105
    assert ai.defer_until(ai.AIError('provider', transient=True, retry_after=7), now=100) == 107
    assert ai.defer_until(ai.AIError('terminal'), now=100) is None
    # A reset only counts on a controlled policy wait, and never when malformed.
    transient = ai.AIError('provider', transient=True, retry_after=7)
    transient.budget_wait_until = RESET
    assert ai.defer_until(transient, now=100) == 107
    for bad in (None, 0, -1, math.inf, math.nan, '1793491200', True):
        assert ai.defer_until(budget_refusal(bad, 5), now=100) == 105


@pytest.mark.parametrize('handled_at', [RESET - 1, RESET + 2, RESET + 4],
                         ids=['before-reset', 'two-seconds-after', 'four-seconds-after'])
def test_security_plan_waits_for_the_exact_reset_when_refusal_handling_is_slow(
        admin, clock, monkeypatch, handled_at):
    configure(1)
    spend('0.999999')
    job_id, incident_id = seed_security_plan()
    refuse_transport(monkeypatch)
    clock.value = RESET - 3
    reserve = ai_budget.reserve

    def slow_refusal(payload):
        try:
            return reserve(payload)
        except ai.AIError as error:
            assert error.budget_wait_until == RESET
            clock.value = handled_at
            raise

    with monkeypatch.context() as delayed:
        delayed.setattr(ai_budget, 'reserve', slow_refusal)
        worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.next_at == RESET
        assert job.payload['_ai_deferred'] is True
        run = session.scalar(select(ai_runs.AIRun).where(ai_runs.AIRun.purpose == 'security_plan'))
        assert run.state == 'deferred' and run.calls == 0
        assert session.scalar(select(func.count()).select_from(incidents.Plan)) == 0
    assert ledger_rows() == []

    if clock.value < RESET:
        # Still inside the spent window: the worker leaves the job alone.
        worker.execute(job_id)
        with Session() as session:
            assert session.get(Job, job_id).state == 'queued'
        assert ledger_rows() == []
        clock.value = RESET
    monkeypatch.setattr(ai.transport, 'post', respond(plan_body(incident_id)))
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'complete', job.output
        assert '_ai_deferred' not in job.payload
        assert session.scalar(select(incidents.Plan)).incident_id == incident_id
    [entry] = ledger_rows()
    assert entry.status == 'settled' and entry.reset_at == RESET + 86400
