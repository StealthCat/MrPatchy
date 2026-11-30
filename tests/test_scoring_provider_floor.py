"""Previously observed provider floors remain stable when scoring saves its wait."""
from decimal import Decimal

import pytest
from sqlalchemy import select

from app import ai, ai_provider_backoff, ai_runs, update_scores
from app.db import Session
from tests.test_ai_daily_cap_billable_paths import (
    NOW,
    clock as clock,
    configure,
    ledger_rows,
    refuse_transport,
    respond,
    scores,
    seed_scoring,
)

FLOOR = NOW + 30


@pytest.mark.parametrize('recorded_at', [FLOOR - 1, FLOOR + 1], ids=['before-floor', 'after-floor'])
def test_scoring_keeps_the_admitted_provider_floor_when_persistence_is_delayed(admin, clock, monkeypatch, recorded_at):
    configure(Decimal('1'))
    seed_scoring()
    with Session.begin() as session:
        session.add(ai_provider_backoff.ProviderBackoff(id='global', blocked_until=FLOOR, failures=1,
                                                       updated=NOW, reason='Fixture provider floor'))
    refuse_transport(monkeypatch)
    clock.value = FLOOR - 3
    admit = ai_provider_backoff.admit

    def delay_refusal():
        try:
            return admit()
        except ai.AIError as error:
            assert error.provider_wait_until == FLOOR
            clock.value = recorded_at
            raise

    with monkeypatch.context() as delayed:
        delayed.setattr(ai_provider_backoff, 'admit', delay_refusal)
        update_scores.run_one()
    with Session() as session:
        score = session.scalar(select(update_scores.UpdateScore))
        assert score.state == 'deferred' and score.score is None
        assert score.next_at == FLOOR
        first_run_id = score.run_id
        first_run = session.get(ai_runs.AIRun, first_run_id)
        assert first_run.state == 'deferred' and first_run.calls == 0
    assert ledger_rows() == []

    if clock.value < FLOOR:
        update_scores.run_one()
        assert ledger_rows() == []
        clock.value = FLOOR

    # A newer provider response can extend the floor while this row is queued.
    extended_floor = FLOOR + 15
    with Session.begin() as session:
        session.get(ai_provider_backoff.ProviderBackoff, 'global').blocked_until = extended_floor
    update_scores.run_one()
    with Session() as session:
        score = session.scalar(select(update_scores.UpdateScore))
        assert score.state == 'deferred' and score.next_at == extended_floor
        second_run = session.get(ai_runs.AIRun, score.run_id)
        assert second_run.state == 'deferred' and second_run.calls == 0
    assert ledger_rows() == []

    clock.value = extended_floor
    monkeypatch.setattr(ai.transport, 'post', respond(scores))
    update_scores.run_one()
    with Session() as session:
        score = session.scalar(select(update_scores.UpdateScore))
        assert score.state == 'complete' and score.score == 40 and score.next_at == 0
        retry_run_id = score.run_id
        assert session.get(ai_runs.AIRun, retry_run_id).calls == 1
        assert session.get(ai_runs.AIRun, first_run_id).calls == 0
    [entry] = ledger_rows()
    assert entry.run_id == retry_run_id and entry.call_id and entry.status == 'settled'
