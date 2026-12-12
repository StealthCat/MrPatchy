"""#2762: a process investigation deferred for daily-cap headroom explains the wait.

``ai_budget.reserve`` attaches ``headroom_wait`` to a refusal whose quote fits the
whole cap but not the remaining headroom (#2733). Triage keeps its deferral to the
reset and now names the amounts observed at admission. Whole-cap blocks (#2738),
rate and provider waits, pauses and malformed details are unchanged.
"""
import re
from datetime import datetime, timezone
from decimal import Decimal

import pytest
from sqlalchemy import select

from app import ai, ai_budget, ai_retry, ai_runs, worker
from app.db import Behavior, Session
from tests.test_ai_budget_followup_acceptance import Provider, first_quote, seed, ssh, midday_clock  # noqa: F401,F811 (pytest fixtures)

RESET=1_800_000_000.0
RESET_TEXT=datetime.fromtimestamp(RESET,timezone.utc).isoformat().replace('+00:00','Z')


def refusal(**wait):
    error=ai.AIError('The configured daily AI spend cap has no remaining safe reservation. No provider request was sent.',
                     policy_wait=True,retry_after=50)
    error.budget_wait_until=RESET;error.cap_exceeded=None
    error.headroom_wait=wait or dict(quote=Decimal('0.25'),remaining=Decimal('0.1'),cap=Decimal('2.5'),
                                     timezone='Europe/Paris',reset=RESET)
    return error


def record(error,cause=None):
    seed(cap=Decimal('2.5'))
    if cause:error.cause=cause
    with Session() as s:
        row=s.get(Behavior,'subject-0');ai_retry.begin(s,row,'sig',100.0)
        retry=ai_retry.failed(s,row,error,100.0)
        return retry.state,retry.next_at,retry.attempts,retry.reason


def test_first_stage_headroom_deferral_names_the_amounts_and_reset(admin):
    state,next_at,attempts,reason=record(refusal())
    assert state=='deferred' and next_at==RESET and attempts==0
    assert reason.startswith(ai_retry.BUDGET_WAIT_REASON+' ')
    for text in ('conservative reservation of $0.25','the $0.1 that remained','daily AI spend cap of $2.5',
                 '(Europe/Paris day)','reset at '+RESET_TEXT,'Nothing was reserved','enough headroom is released',
                 'raises the cap or changes the mode','local estimates, not a provider invoice'):
        assert text in reason
    assert 'first-stage provider call was sent' not in reason


def test_follow_up_headroom_deferral_keeps_the_sent_first_call_warning(admin):
    state,next_at,attempts,reason=record(refusal(),cause='follow_up_budget')
    assert state=='deferred' and next_at==RESET and attempts==0
    assert reason.startswith(ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON+' The required follow-up needs')
    assert 'first-stage provider call was sent and can still count toward the cap' in reason
    assert 'no provider request was sent' not in reason.lower()


@pytest.mark.parametrize('wait',[None,'text',{'quote':Decimal('1')},
                                 {'quote':Decimal('1'),'remaining':Decimal('0'),'cap':Decimal('2'),'timezone':'UTC','reset':float('nan')}])
def test_missing_or_malformed_detail_keeps_the_generic_wording(admin,wait):
    error=refusal();error.headroom_wait=wait
    assert record(error)[3]==ai_retry.BUDGET_WAIT_REASON


def test_rate_wait_and_whole_cap_block_are_unchanged(admin):
    seed(cap=Decimal('2.5'))
    with Session() as s:
        row=s.get(Behavior,'subject-0');ai_retry.begin(s,row,'sig',100.0)
        rate=ai.AIError('rate',policy_wait=True,retry_after=30)
        assert ai_retry.failed(s,row,rate,100.0).reason==ai_retry.RATE_WAIT_REASON
        blocked=refusal();blocked.cap_exceeded=(Decimal('3'),Decimal('2.5'))
        retry=ai_retry.failed(s,row,blocked,100.0)
        assert retry.state=='blocked' and retry.reason==ai_retry.over_cap_reason(Decimal('3'),Decimal('2.5'))


def test_real_worker_headroom_deferral_reaches_the_analysis_and_api(admin,monkeypatch,ssh):  # noqa: F811
    # The first subject's sent call uses the headroom; the second subject's first call
    # then fits the whole cap but not what remains, so the reservation defers it.
    quote=first_quote();cap=quote*Decimal('1.5')
    seed(count=2,cap=cap)
    provider=Provider(usage=False);monkeypatch.setattr(ai.transport,'post',provider)
    worker.investigate_one()
    monkeypatch.setattr(ai_budget,'waiting',lambda *args,**kwargs:0)
    worker.investigate_one()
    assert [first for _,first,_ in provider.sent]==[True]
    with Session() as s:
        sent=s.get(ai_runs.AIRun,provider.sent[0][0]).subject
        subject=({'subject-0','subject-1'}-{sent}).pop()
        retry=s.get(ai_retry.TriageRetry,subject)
        reset=ai_budget.status(s)['next_reset']
        analysis=s.get(Behavior,subject).analysis
        run=s.scalars(select(ai_runs.AIRun).where(ai_runs.AIRun.subject==subject)).one()
        reason,state,next_at=retry.reason,retry.state,retry.next_at
    assert state=='deferred' and next_at==pytest.approx(reset,abs=1) and run.state=='deferred'
    # The reserved quote and remaining headroom are the amounts observed at admission.
    match=re.search(r'reservation of \$([0-9.]+), more than the \$([0-9.]+) that remained',reason)
    assert match and Decimal(match.group(2))<Decimal(match.group(1))<=cap
    assert f'daily AI spend cap of ${ai_budget._money(Decimal(str(float(cap))))} (UTC day)' in reason
    assert 'reset at '+datetime.fromtimestamp(reset,timezone.utc).isoformat().replace('+00:00','Z') in reason
    assert reason in analysis
    listed=[row for row in admin.get('/api/investigations').json() if row['id']==subject][0]
    assert listed['retry']['reason']==reason
