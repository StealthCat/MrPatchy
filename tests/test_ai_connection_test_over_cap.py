"""#2749: the AI connection test explains daily-cap refusals.

``ai_budget.reserve`` refuses a quote above the whole cap and one above the
remaining headroom with the same wait. The connection test is not deferred, so
its message must say whether testing again after the reset can help. Only the
provider transport is a fixture.
"""
from decimal import Decimal

from sqlalchemy import select

from app import ai_budget, ai_runs
from app.db import Session, Setting
from tests.test_ai_daily_cap_billable_paths import (  # noqa: F401 - fixtures
    clock,
    configure,
    ledger_rows,
    refuse_transport,
    spend,
)


def run_test(admin):
    response=admin.post('/api/settings/ai-test', json={})
    assert response.status_code==502
    detail=response.json()['detail']
    with Session() as session:
        run=session.get(ai_runs.AIRun, response.json()['run_id'])
        assert run.purpose=='connection_test' and run.calls==0 and run.state=='error'
        message=run.message
    assert ledger_rows()==[]
    return detail, message


def set_timezone(name):
    with Session() as session:
        row=session.get(Setting, 'config');value=dict(row.value);value['ai_budget_timezone']=name
        row.value=value;session.commit()


def test_quote_above_whole_cap_says_waiting_cannot_help(admin, clock, monkeypatch):
    configure(Decimal('0.000001'))
    refuse_transport(monkeypatch)
    detail, message=run_test(admin)
    for text in (detail, message):
        assert 'daily AI spend cap ($0.0000) is smaller than this connection test' in text
        assert 'so no budget window can admit it' in text
        assert 'Nothing was reserved. No provider request was sent.' in text
        assert 'Raise the cap or change the model, then test again.' in text
        assert 'no remaining safe reservation' not in text
    assert detail.startswith('Test failed for model gpt-6-luna. ')
    assert detail.endswith('Your saved model was not changed.')


def test_headroom_refusal_keeps_wording_and_names_the_reset(admin, clock, monkeypatch):
    configure(Decimal(1));spend('0.999999')
    refuse_transport(monkeypatch)
    detail, message=run_test(admin)
    for text in (detail, message):
        assert 'The configured daily AI spend cap has no remaining safe reservation. No provider request was sent.' in text
        assert 'The budget window resets at 2026-11-01 00:00 UTC; test again after the reset or raise the cap.' in text
        assert 'smaller than this connection test' not in text


def test_headroom_reset_uses_the_configured_budget_timezone(admin, clock, monkeypatch):
    configure(Decimal(1));set_timezone('America/New_York')
    # Fill the New York window that contains NOW (2026-10-30 21:00 EDT).
    with Session() as session:
        cfg=ai_budget.config(session)
        reset=ai_budget._state(session, cfg, clock.value)[3]
        session.add(ai_budget.BudgetEntry(id='fill', created=clock.value-60, updated=clock.value-60,
            reset_at=reset, timezone='America/New_York', model='gpt-6-luna', status='settled',
            reservation_usd=Decimal('0.999999'), actual_usd=Decimal('0.999999'),
            pricing_version='fixture', pricing_source='fixture'))
        session.commit()
    refuse_transport(monkeypatch)
    detail, _message=run_test(admin)
    assert 'The budget window resets at 2026-10-31 00:00 EDT;' in detail


def test_other_policy_waits_are_unchanged(admin, clock, monkeypatch):
    from app import ai, main
    error=ai.AIError('Shared AI rate gate is closed.', policy_wait=True, retry_after=30)
    monkeypatch.setattr(ai, 'investigate', lambda *a, **k: (_ for _ in ()).throw(error))
    configure(Decimal(1))
    with Session() as session:
        assert session.scalar(select(Setting).where(Setting.key=='ai-test:last')) is None
    response=admin.post('/api/settings/ai-test', json={})
    assert response.status_code==502
    assert response.json()['detail']=='Test failed for model gpt-6-luna. Shared AI rate gate is closed. Your saved model was not changed.'
    assert main._ai_test_budget_refusal(ai.AIError('x'), 'UTC') is None
