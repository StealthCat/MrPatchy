"""#2730: an update-scoring batch whose own reservation exceeds the whole daily cap.

Capped admission refuses such a batch as a wait until the window reset, so before
this fix scoring re-deferred it every day with "Queued until shared AI eligibility"
and it never reached the blocked count, notification or retry. It is now blocked
under the model/key signature like process triage (#1003). The tests drive the real
``update_scores.run_one`` path; only the provider transport is a fixture.
"""
from decimal import Decimal

import pytest
from sqlalchemy import select

from app import ai_runs, scoring_block_notifications, update_scores
from app.db import Session, Setting, config
from tests.test_ai_daily_cap_billable_paths import (
    NOW,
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


def set_cap(cap):
    # Change only the cap: re-saving the key would change the signature and re-admit by itself.
    with Session() as session:
        row = session.get(Setting, 'config')
        session.merge(Setting(key='config', value={**row.value, 'ai_daily_cap_usd': float(cap)}))
        session.commit()


def blocked_count():
    with Session() as session:
        return scoring_block_notifications.blocked_count(session, config(session))[0]


def test_batch_above_whole_cap_is_blocked_not_deferred(admin, clock, monkeypatch):
    configure(scoring_quote() / 2)
    seed_scoring()
    refuse_transport(monkeypatch)
    update_scores.run_one()
    row = score()
    assert row.state == 'blocked' and row.next_at == 0 and row.score is None
    assert row.configuration
    assert 'can never be admitted' in row.explanation and 'Nothing was reserved or sent' in row.explanation
    assert 'Retry blocked scores' in row.explanation
    assert ledger_rows() == []
    assert blocked_count() == 1
    with Session() as session:
        assert session.get(ai_runs.AIRun, row.run_id).calls == 0

    # The next windows do not select or re-attempt the blocked batch.
    attempted = row.attempted
    for day in (1, 2):
        clock.value = NOW + day * 86400
        update_scores.run_one()
        row = score()
        assert row.state == 'blocked' and row.attempted == attempted
    assert ledger_rows() == []


def test_raising_the_cap_and_retrying_scores_the_blocked_batch(admin, clock, monkeypatch):
    configure(scoring_quote() / 2)
    seed_scoring()
    refuse_transport(monkeypatch)
    update_scores.run_one()
    assert score().state == 'blocked'

    set_cap(Decimal(5))
    # Raising the cap alone does not re-admit it: the administrator retries explicitly.
    update_scores.run_one()
    assert score().state == 'blocked'
    with Session() as session:
        assert scoring_block_notifications.retry(session, config(session)) == 1
        session.commit()
    monkeypatch.setattr(update_scores.ai.transport, 'post', respond(scores))
    update_scores.run_one()
    row = score()
    assert row.state == 'complete' and row.score == 40
    assert len(ledger_rows()) == 1


def test_batch_above_only_the_remaining_headroom_still_defers_to_reset(admin, clock, monkeypatch):
    quote = scoring_quote()
    configure(quote * 2)
    spend(str(quote * 2 - quote / 2))
    seed_scoring()
    refuse_transport(monkeypatch)
    update_scores.run_one()
    row = score()
    assert row.state == 'deferred' and row.next_at == pytest.approx(RESET, abs=1)
    # #2733 names the headroom cause instead of the generic shared-eligibility text.
    assert 'remained of the shared daily AI spend cap' in row.explanation
    assert blocked_count() == 0 and ledger_rows() == []
