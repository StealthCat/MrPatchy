"""#2733: explain daily-cap headroom deferrals on update-scoring batches.

When a batch's own conservative reservation fits the daily cap but not the headroom
left in the current window, capped admission defers it until the reset. Before this
change every package of the batch stored the generic "Queued until shared AI
eligibility" text, the same as a rate or provider wait, so the cause, the amounts and
the reset were not visible. The tests drive the real ``update_scores.run_one`` path;
only the provider transport is a fixture.
"""
from decimal import Decimal

import pytest
from sqlalchemy import select

from app import ai, ai_budget, ai_runs, update_scores
from app.db import Session
from tests.test_ai_daily_cap_billable_paths import (
    MODEL,
    RESET,
    clock,  # noqa: F401  (fixture)
    configure,
    ledger_rows,
    refuse_transport,
    respond,
    scores,
    scoring_quote,
    seed_scoring,
    spend,
)


def score():
    with Session() as session:
        return session.scalar(select(update_scores.UpdateScore))


def test_headroom_deferral_names_quote_remaining_cap_and_reset(admin, clock, monkeypatch):
    quote = scoring_quote()
    cap = quote * 2
    spent = cap - quote / 2
    configure(cap)
    spend(str(spent))
    seed_scoring()
    refuse_transport(monkeypatch)
    update_scores.run_one()
    row = score()
    assert row.state == 'deferred' and row.next_at == pytest.approx(RESET, abs=1) and row.score is None
    text = row.explanation
    money = ai_budget._money
    remaining = Decimal(str(float(cap))) - Decimal(spent)
    assert 'conservative reservation of $' in text and 'Nothing was reserved or sent' in text
    assert 'cap of $' + money(Decimal(str(float(cap)))) in text and '(UTC day)' in text
    assert 'until the reset at 2026-11-01T00:00:00Z' in text
    assert '$' + money(remaining) + ' that remained' in text
    assert 'deferred and not discarded' in text and 'not a provider invoice' in text
    assert ledger_rows() == []
    with Session() as session:
        assert session.get(ai_runs.AIRun, row.run_id).calls == 0

    # After the reset the batch is admitted and scored normally.
    clock.value = RESET + 5
    monkeypatch.setattr(update_scores.ai.transport, 'post', respond(scores))
    update_scores.run_one()
    row = score()
    assert row.state == 'complete' and row.score == 40
    assert len(ledger_rows()) == 1


def test_spent_cap_deferral_reports_no_remaining_headroom(admin, clock, monkeypatch):
    configure(Decimal(1))
    spend('1')
    seed_scoring()
    refuse_transport(monkeypatch)
    update_scores.run_one()
    row = score()
    assert row.state == 'deferred' and row.next_at == pytest.approx(RESET, abs=1)
    assert 'more than the $0 that remained of the shared daily AI spend cap of $1 (UTC day)' in row.explanation


def test_reserve_refusal_keeps_contract_and_marks_only_headroom_waits(admin, clock):
    quote = scoring_quote()
    payload = {'model': MODEL, 'input': 'x', 'max_output_tokens': 4000}
    configure(quote * 2)
    spend(str(quote * 2 - quote / 2))
    with pytest.raises(ai.AIError) as caught:
        ai_budget.reserve(payload)
    error = caught.value
    assert error.policy_wait and error.budget_wait_until == pytest.approx(RESET, abs=1)
    assert error.cap_exceeded is None
    assert error.headroom_wait['quote'] == quote and error.headroom_wait['timezone'] == 'UTC'
    assert error.headroom_wait['reset'] == pytest.approx(RESET, abs=1)

    configure(quote / 2)
    with pytest.raises(ai.AIError) as caught:
        ai_budget.reserve(payload)
    assert caught.value.cap_exceeded is not None and caught.value.headroom_wait is None


@pytest.mark.parametrize('error', [
    ai.AIError('Shared AI rate throttle.', policy_wait=True, retry_after=60),
    ai.AIError('Provider asked to wait.', transient=True, retry_after=30),
    RuntimeError('not an AI error'),
], ids=['rate-throttle', 'provider-wait', 'other'])
def test_other_waits_keep_the_generic_explanation(error):
    assert update_scores.deferred_explanation(error) == update_scores.DEFERRED_EXPLANATION


def test_malformed_headroom_details_fall_back_to_generic_text():
    error = ai.AIError('wait', policy_wait=True, retry_after=60)
    error.headroom_wait = {'quote': Decimal(1)}
    assert update_scores.deferred_explanation(error) == update_scores.DEFERRED_EXPLANATION
