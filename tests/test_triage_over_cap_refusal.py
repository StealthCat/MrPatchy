"""#2738: a triage call whose own reservation exceeds the whole daily cap is blocked, not deferred.

The admission preflight (#1003) blocks subjects whose quoted first call can never
fit. Two paths still reach the atomic reservation refusal instead: a follow-up that
carries collected evidence, and a first-stage call the preflight quoted lower than
the payload actually sent. No reset can admit either, so neither may wait for one.
These tests drive the real worker path with the provider and SSH replaced.
"""
import sys
import time
from decimal import Decimal

import pytest
from sqlalchemy import select

from app import ai, ai_budget, ai_pricing, ai_retry, ai_runs, worker
from app.db import Behavior, Session, Setting
from tests.test_ai_budget_followup_acceptance import Provider, seed, ssh, midday_clock  # noqa: F401,F811 (pytest fixtures)


@pytest.fixture
def quotes(monkeypatch):
    """Record the conservative quote of every payload that reaches the atomic reservation."""
    seen=[];real=ai_budget.reserve
    def reserve(payload):
        seen.append(ai_pricing.reservation(payload)['amount_usd']);return real(payload)
    monkeypatch.setattr(ai_budget,'reserve',reserve)
    return seen


SUBJECT='subject-1'


def measure(monkeypatch,quotes,cap):
    """Measure one fitting two-stage investigation, then set ``cap(first, follow_up)`` for subject-1.

    Both subjects carry identical evidence, so subject-1's calls quote the same amounts.
    The measured run's ledger rows are removed so subject-1 starts with a fresh window.
    """
    seed(count=2,cap=Decimal('10'))
    with monkeypatch.context() as patch:
        provider=Provider();patch.setattr(ai.transport,'post',provider)
        worker.investigate_one()
    assert [first for _,first,_ in provider.sent]==[True,False]
    first,follow_up=quotes[:2]
    assert first<follow_up
    limit=cap(first,follow_up)
    with Session() as s:
        s.query(ai_budget.BudgetEntry).delete()
        setting=s.get(Setting,'config');setting.value={**setting.value,'ai_daily_cap_usd':float(limit)}
        s.commit()
    del quotes[:]
    return first,follow_up,Decimal(str(float(limit)))


def state(provider):
    with Session() as s:
        retry=s.get(ai_retry.TriageRetry,SUBJECT)
        run=s.scalars(select(ai_runs.AIRun).where(ai_runs.AIRun.subject==SUBJECT)).one()
        return (retry.state,retry.reason,retry.next_at,retry.attempts,run.state,
            s.get(Behavior,SUBJECT).analysis,[first for _,first,_ in provider.sent])


def test_follow_up_over_the_whole_cap_is_blocked_and_says_the_first_call_was_sent(admin,monkeypatch,ssh,quotes):  # noqa: F811
    _first,_follow_up,cap=measure(monkeypatch,quotes,lambda first,follow_up:(first+follow_up)/2)
    provider=Provider();monkeypatch.setattr(ai.transport,'post',provider)
    worker.investigate_one()
    retry_state,reason,next_at,attempts,run_state,analysis,sent=state(provider)
    assert sent==[True]  # the first stage went out; the follow-up never did
    assert retry_state=='blocked' and next_at==0 and attempts==0
    # The follow-up quote binds subject-1's own evidence, so it differs slightly from the measured one.
    assert len(quotes)==2 and quotes[0]<=cap<quotes[1]
    assert reason==ai_retry.over_cap_reason(quotes[1],cap,follow_up=True)
    assert f'${cap:.4f}' in reason and f'${quotes[1]:.4f}' in reason
    assert 'first-stage provider call was sent' in reason and 'reset' not in reason
    assert reason in analysis and ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON not in analysis
    assert run_state=='error'  # not reclassified as queued work
    # Still within the window and after its reset, nothing is retried automatically.
    worker.investigate_one()
    with Session() as s:reset=ai_budget.status(s)['next_reset']
    real=time.time;shift=reset-real()+5
    monkeypatch.setattr(time,'time',lambda:real()+shift)
    worker.investigate_one()
    assert [first for _,first,_ in provider.sent]==[True]


def test_first_stage_quoted_below_the_cap_but_reserved_above_it_is_blocked(admin,monkeypatch,ssh,quotes):  # noqa: F811
    first,_follow_up,cap=measure(monkeypatch,quotes,lambda first,follow_up:first-Decimal('0.0001'))
    # Model a preflight that underestimates the payload: admission sees a fitting quote.
    real_reservation=ai_pricing.reservation
    def reservation(payload):
        quote=real_reservation(payload)
        # Only the claim preflight is understated; the atomic reservation prices the real payload.
        if sys._getframe(1).f_globals['__name__']=='app.ai_claims':quote={**quote,'amount_usd':Decimal('0')}
        return quote
    monkeypatch.setattr(ai_pricing,'reservation',reservation)
    provider=Provider();monkeypatch.setattr(ai.transport,'post',provider)
    worker.investigate_one()
    retry_state,reason,next_at,attempts,run_state,analysis,sent=state(provider)
    assert sent==[]
    assert retry_state=='blocked' and next_at==0 and attempts==0
    assert quotes==[first] and reason==ai_retry.over_cap_reason(first,cap)
    assert 'Nothing was reserved or sent' in reason and ai_retry.BUDGET_WAIT_REASON not in analysis
    assert run_state=='error'


def test_follow_up_that_only_exceeds_the_remaining_headroom_still_waits_for_the_reset(admin,monkeypatch,ssh,quotes):  # noqa: F811
    # The follow-up fits a fresh window but not after an unreconciled first call.
    first,follow_up,cap=measure(monkeypatch,quotes,lambda first,follow_up:first*Decimal('1.5'))
    assert follow_up<cap<first+follow_up
    provider=Provider(usage=False);monkeypatch.setattr(ai.transport,'post',provider)
    worker.investigate_one()
    retry_state,reason,next_at,attempts,run_state,_analysis,sent=state(provider)
    with Session() as s:reset=ai_budget.status(s)['next_reset']
    assert sent==[True]
    assert retry_state=='deferred' and next_at==pytest.approx(reset,abs=1) and attempts==0
    assert reason.startswith(ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON+' ') and run_state=='deferred'


def test_over_cap_refusal_without_the_flag_keeps_the_reset_wait(admin):
    # A refusal with no cap_exceeded detail (older callers, headroom-only) is unchanged.
    seed(cap=Decimal('1'))
    with Session() as s:
        row=s.get(Behavior,'subject-0');ai_retry.begin(s,row,'sig',100.0)
        error=ai.AIError('wait',policy_wait=True,retry_after=50);error.budget_wait_until=500.0
        error.cap_exceeded=None
        retry=ai_retry.failed(s,row,error,100.0)
        assert retry.state=='deferred' and retry.next_at==500.0 and retry.reason==ai_retry.BUDGET_WAIT_REASON
