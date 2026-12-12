"""#2761: a triage call deferred on daily-cap headroom names the amounts and the reset.

The atomic reservation (`ai_budget.reserve`) can refuse a claimed investigation's
call after the claim preflight: other work used the headroom first, or the required
follow-up does not fit after the first-stage call was sent. Since #2733 that refusal
carries ``headroom_wait``. The retry reason keeps its existing first sentence and adds
the quote, the remaining headroom, the cap and its timezone day, and the reset.
"""
import math
from datetime import datetime, timezone
from decimal import Decimal

import pytest
from sqlalchemy import select

from app import ai, ai_budget, ai_retry, ai_runs, worker
from app.db import Behavior, Session
from tests.test_ai_budget_followup_acceptance import Provider, first_quote, seed, ssh, midday_clock  # noqa: F401,F811 (pytest fixtures)
from tests.test_triage_over_cap_refusal import SUBJECT, measure, quotes, state  # noqa: F401,F811 (pytest fixtures)

TAIL='Amounts are local estimates, not a provider invoice.'


def money(value):
    return '$'+ai_budget._money(value)


def utc(instant):
    return datetime.fromtimestamp(instant,timezone.utc).isoformat().replace('+00:00','Z')


def listed_reason(admin,subject):
    return [row for row in admin.get('/api/investigations').json() if row['id']==subject][0]['retry']['reason']


def test_first_stage_headroom_refusal_names_the_amounts_and_reset(admin,monkeypatch,ssh,quotes):  # noqa: F811
    # The first subject's sent call uses the headroom; the second subject's first call
    # is refused by the atomic reservation (the claim preflight is bypassed), so nothing was sent for it.
    cap=Decimal(str(float(first_quote()*Decimal('1.5'))))
    seed(count=2,cap=cap)
    provider=Provider(usage=False);monkeypatch.setattr(ai.transport,'post',provider)
    worker.investigate_one()
    monkeypatch.setattr(ai_budget,'waiting',lambda *args,**kwargs:0)
    worker.investigate_one()
    assert [first for _,first,_ in provider.sent]==[True]
    with Session() as s:
        sent_subject=s.get(ai_runs.AIRun,provider.sent[0][0]).subject
        subject=({'subject-0','subject-1'}-{sent_subject}).pop()
        retry=s.get(ai_retry.TriageRetry,subject)
        reset=ai_budget.status(s)['next_reset']
        analysis=s.get(Behavior,subject).analysis
        runs=s.scalars(select(ai_runs.AIRun).where(ai_runs.AIRun.subject==subject)).all()
    # Deferral itself is unchanged: queued until the reset, no attempt counted.
    assert retry.state=='deferred' and retry.attempts==0 and retry.next_at==pytest.approx(reset,abs=1)
    assert [run.state for run in runs]==['deferred']
    reason=retry.reason
    assert reason.startswith(ai_retry.BUDGET_WAIT_REASON+' ') and reason!=ai_retry.BUDGET_WAIT_REASON
    # The sent call's reservation is counted; the refused call (the last reservation attempt) is named.
    sent_quote,refused_quote=quotes[0],quotes[-1]
    for text in (money(refused_quote),money(cap-sent_quote),money(cap),'(UTC day)',utc(retry.next_at),
            'Nothing was reserved or sent.','deferred and not discarded',TAIL):
        assert text in reason
    assert reason in analysis and listed_reason(admin,subject)==reason


def test_follow_up_headroom_refusal_keeps_the_sent_first_stage_wording(admin,monkeypatch,ssh,quotes):  # noqa: F811
    first,follow_up,cap=measure(monkeypatch,quotes,lambda first,follow_up:first*Decimal('1.5'))
    assert follow_up<cap<first+follow_up
    provider=Provider(usage=False);monkeypatch.setattr(ai.transport,'post',provider)
    worker.investigate_one()
    retry_state,reason,next_at,attempts,run_state,analysis,sent=state(provider)
    with Session() as s:reset=ai_budget.status(s)['next_reset']
    assert sent==[True]
    assert retry_state=='deferred' and next_at==pytest.approx(reset,abs=1) and attempts==0 and run_state=='deferred'
    assert reason.startswith(ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON+' ')
    # The follow-up's own quote; the remaining headroom is what the first call left.
    # The refused follow-up's own quote (its evidence can differ slightly from the measured run).
    assert quotes[0]==first and quotes[-1]==pytest.approx(follow_up,rel=Decimal('0.01'))
    for text in (money(quotes[-1]),money(cap-first),money(cap),'(UTC day)',utc(next_at),
            'required follow-up','Nothing was reserved for the follow-up.',TAIL):
        assert text in reason
    assert 'first-stage provider call was sent' in reason and 'no provider request was sent' not in reason.lower()
    assert reason in analysis and listed_reason(admin,SUBJECT)==reason


def refusal(detail=None,*,follow_up=False):
    error=ai.AIError('The configured daily AI spend cap has no remaining safe reservation. No provider request was sent.',
        policy_wait=True,retry_after=50)
    error.budget_wait_until=500.0;error.cap_exceeded=None;error.headroom_wait=detail
    if follow_up:error.cause=ai.FOLLOW_UP_BUDGET;error.diagnostic=ai.FOLLOW_UP_BUDGET_DIAGNOSTIC
    return error


def failed(error,*,seeded=False):
    if not seeded:seed(cap=Decimal('1'))
    with Session() as s:
        row=s.get(Behavior,'subject-0');ai_retry.begin(s,row,'sig',100.0)
        retry=ai_retry.failed(s,row,error,100.0)
        return retry.state,retry.next_at,retry.reason


GOOD=dict(quote=Decimal('0.0123'),remaining=Decimal('0.004'),cap=Decimal('1'),timezone='Europe/London',reset=500.0)


@pytest.mark.parametrize('follow_up',[False,True])
def test_well_formed_detail_is_rendered_exactly(admin,follow_up):
    retry_state,next_at,reason=failed(refusal(dict(GOOD),follow_up=follow_up))
    base=ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON if follow_up else ai_retry.BUDGET_WAIT_REASON
    assert retry_state=='deferred' and next_at==500.0
    assert reason==ai_retry.headroom_wait_reason(refusal(dict(GOOD),follow_up=follow_up),follow_up=follow_up)
    assert reason.startswith(base+' ')
    assert '$0.0123' in reason and '$0.004' in reason and '$1 (Europe/London day)' in reason
    assert '1970-01-01T00:08:20Z' in reason


@pytest.mark.parametrize('detail',[
    None,'not a dict',{},
    {**GOOD,'quote':'0.01'},{**GOOD,'remaining':0.004},{**GOOD,'cap':Decimal('NaN')},
    {**GOOD,'quote':Decimal('-1')},{**GOOD,'timezone':''},{**GOOD,'timezone':None},{**GOOD,'timezone':'x'*65},
    {**GOOD,'reset':math.inf},{**GOOD,'reset':0},{**GOOD,'reset':'500'},{**GOOD,'reset':1e300},
    {key:value for key,value in GOOD.items() if key!='reset'},
])
@pytest.mark.parametrize('follow_up',[False,True])
def test_missing_or_malformed_detail_keeps_the_existing_reason(admin,detail,follow_up):
    retry_state,next_at,reason=failed(refusal(detail,follow_up=follow_up))
    assert retry_state=='deferred' and next_at==500.0
    assert reason==(ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON if follow_up else ai_retry.BUDGET_WAIT_REASON)


def test_over_cap_rate_and_pause_reasons_are_unchanged(admin):
    over=refusal(dict(GOOD));over.cap_exceeded=(Decimal('2'),Decimal('1'))
    assert failed(over)[2]==ai_retry.over_cap_reason(Decimal('2'),Decimal('1'))
    rate=ai.AIError('rate',policy_wait=True,retry_after=50);rate.headroom_wait=dict(GOOD)
    assert failed(rate,seeded=True)[2]==ai_retry.RATE_WAIT_REASON
    pause=ai.AIError('paused',policy_wait=True);pause.headroom_wait=dict(GOOD)
    assert failed(pause,seeded=True)[2]=='Waiting for AI policy resume; eligibility is rechecked before every provider call.'
