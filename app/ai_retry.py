"""Durable process-triage retry scheduling. Not shared pacing or cost admission.

The existing distributed ai-triage lock owns all mutations. No network calls or
sleeps occur here. Legacy/interrupted attempts retain a one-hour recovery delay.
"""
import hashlib
import json
import math
import random
import time
from sqlalchemy import String, Double, Integer, Text, and_, case, or_, delete, func, select
from sqlalchemy.orm import Mapped, mapped_column
from . import ai_provider_backoff
from .db import Base, Behavior, Setting, config, config_from_setting

MAX_ATTEMPTS=5
RATE_WAIT_REASON='Waiting for shared AI rate eligibility; no provider request was sent.'
BUDGET_WAIT_REASON='Waiting for the daily AI spend cap to reset; no provider request was sent.'
FOLLOW_UP_BUDGET_WAIT_REASON=('Waiting for the daily AI spend cap to reset before the required follow-up; the follow-up was not sent, '
    'but the earlier first-stage provider call was sent and can still count toward the cap.')
PROVIDER_BLOCKED_REASON='Review the failure and correct API configuration or explicitly retry. No automatic retry is scheduled.'
# A local refusal is not a key, quota or model problem (#1007): say so, so an
# administrator does not rotate the key or change the model to clear it.
EVIDENCE_SIZE_BLOCKED_REASON=('This observation\'s evidence is larger than Mr Patchy shares with the AI provider, so '
    'nothing was sent. Review it manually. Changing the API key or model does not help. No automatic retry is scheduled.')
FOLLOW_UP_EVIDENCE_SIZE_BLOCKED_REASON=('The follow-up evidence collected from the server is larger than Mr Patchy shares with '
    'the AI provider, so the follow-up request was not sent. The first-stage request was sent and may be billed. '
    'Review it manually. Changing the API key or model does not help. No automatic retry is scheduled.')
# Both requests reached the provider (#1158), so neither reason may say nothing was
# sent, and neither is a key or quota problem. A model change still re-admits them.
MODEL_REFUSAL_BLOCKED_REASON=('The AI model declined to assess this observation. The request was sent and may be billed. '
    'Review it manually. Changing the API key does not help; a different model may assess it. '
    'No automatic retry is scheduled.')
TOKEN_BUDGET_BLOCKED_REASON=('The AI model used its whole response token budget before finishing the assessment. '
    'The request was sent and may be billed. Select a model that completes within Mr Patchy\'s task budget, '
    'or review it manually. Changing the API key does not help. No automatic retry is scheduled.')


class TriageRetry(Base):
    __tablename__='ai_triage_retries'
    subject: Mapped[str]=mapped_column(String(64),primary_key=True)
    configuration: Mapped[str]=mapped_column(String(64))
    attempts: Mapped[int]=mapped_column(Integer,default=0)
    state: Mapped[str]=mapped_column(String(30),default='interrupted')
    next_at: Mapped[float]=mapped_column(Double,default=0,index=True)
    provider_until: Mapped[float]=mapped_column(Double,default=0)
    reason: Mapped[str]=mapped_column(Text,default='')


def configuration(s, *, settings=None, snapshot=None):
    from . import ai_connection_inventory as routes
    keys = ('config', 'openai_key', routes.ACTIVE_ROUTES_KEY)
    if snapshot is None:
        snapshot = {row.key: row for row in s.scalars(select(Setting).where(Setting.key.in_(keys)))}
    if settings is None:
        settings = config_from_setting(snapshot.get('config'))
    key = snapshot.get('openai_key')
    active = snapshot.get(routes.ACTIVE_ROUTES_KEY)
    first, followup = triage_models(settings, active.value if active else None)
    return configuration_signature(first, key.value if key else None, followup)


def triage_models(settings, active):
    """Both investigation models, or a pair of None values when its route cannot be sent (#1939)."""
    from . import ai_connection_inventory as routes
    try:
        return routes.triage_models(settings, active)
    except ValueError:
        return None, None


def configuration_signature(model,key_value,followup=None):
    # The ciphertext is hashed locally, never returned. Model/key changes unblock
    # configuration failures; enable/disable toggles do not reset attempt limits.
    # Preserve existing retry history when both stages use the same model.
    identity = (['triage-retry-v2', model, followup, key_value] if followup and followup != model
                else ['triage-retry-v1', model, key_value])
    return hashlib.sha256(json.dumps(identity,sort_keys=True).encode()).hexdigest()


def _requires_new_configuration():
    return or_(TriageRetry.state == 'blocked',
               and_(TriageRetry.state == 'interrupted', TriageRetry.attempts >= MAX_ATTEMPTS))


def eligible(signature,now):
    return or_(and_(TriageRetry.subject.is_(None),Behavior.attempted<=now-3600),
               and_(TriageRetry.state.in_(('deferred','interrupted')),TriageRetry.attempts<MAX_ATTEMPTS,TriageRetry.next_at<=now),
               and_(_requires_new_configuration(),TriageRetry.configuration!=signature,TriageRetry.provider_until<=now))


def queue_waits(signature):
    """SQL expressions for an indefinite configuration block and a timed retry."""
    configuration_blocked = _requires_new_configuration()
    same_configuration = TriageRetry.configuration == signature
    blocked = and_(TriageRetry.subject.is_not(None), configuration_blocked, same_configuration)
    wake = case(
        (TriageRetry.subject.is_(None), Behavior.attempted + 3600),
        (configuration_blocked, case((same_configuration, 0), else_=TriageRetry.provider_until)),
        else_=TriageRetry.next_at,
    )
    return blocked, wake


# Admission passes the retry row it loaded with the subject (or None when the
# subject has none), so these helpers skip their own read (#2162).
UNLOADED=object()


def _loaded(s,row,retry):
    return s.get(TriageRetry,row.id) if retry is UNLOADED else retry


def begin(s,row,signature,now,retry=UNLOADED):
    retry=_loaded(s,row,retry)
    if not retry:
        retry=TriageRetry(subject=row.id,configuration=signature,attempts=0);s.add(retry)
    if retry.configuration!=signature:retry.attempts=0
    retry.configuration=signature;retry.attempts+=1
    retry.state='interrupted';retry.next_at=now+3600
    retry.reason='Interrupted attempt; waiting for the one-hour recovery interval.'
    retry.provider_until=0
    return retry


def failed(s,row,error,now,retry=UNLOADED):
    from .ai import AIError, BUDGET_CONNECTION_LOST, defer_until
    retry=_loaded(s,row,retry)
    retry.state='blocked';retry.next_at=0
    retry.reason=PROVIDER_BLOCKED_REASON
    cause=getattr(error,'cause',None) if isinstance(error,AIError) else None
    if cause=='evidence_size':retry.reason=EVIDENCE_SIZE_BLOCKED_REASON
    elif cause=='follow_up_evidence_size':retry.reason=FOLLOW_UP_EVIDENCE_SIZE_BLOCKED_REASON
    elif cause=='model_refusal':retry.reason=MODEL_REFUSAL_BLOCKED_REASON
    elif cause=='token_budget':retry.reason=TOKEN_BUDGET_BLOCKED_REASON
    exceeded=getattr(error,'cap_exceeded',None) if isinstance(error,AIError) and error.policy_wait else None
    if isinstance(exceeded,tuple) and len(exceeded)==2:
        # The call's own reservation exceeds the whole cap, so no reset can admit
        # it (#2738). Block it now, like the admission refusal (#1003), instead of
        # promising a reset. No attempt is counted; other investigations continue.
        retry.attempts=max(0,retry.attempts-1)
        retry.reason=over_cap_reason(*exceeded,follow_up=cause=='follow_up_budget')
    elif isinstance(error,AIError) and error.policy_wait:
        retry.attempts=max(0,retry.attempts-1)
        retry.state='deferred';retry.next_at=now+(error.retry_after or 0)
        provider_wait=getattr(error,'provider_wait_until',0)
        provider_wait=(provider_wait if type(provider_wait) in (int,float)
            and math.isfinite(provider_wait) and provider_wait>0 else 0)
        budget_reset=getattr(error,'budget_wait_until',None)
        if cause==BUDGET_CONNECTION_LOST:
            retry.next_at=defer_until(error,now)
            retry.reason=error.diagnostic
        elif provider_wait:
            retry.provider_until=provider_wait
            retry.next_at=max(now,provider_wait)
            retry.reason='Waiting for shared provider backoff; no provider request was sent.'
        elif budget_reset is not None:
            retry.next_at=max(now,budget_reset)
            retry.reason=headroom_wait_reason(error,follow_up=cause=='follow_up_budget')
        elif error.retry_after:
            retry.next_at=defer_until(error,now)
            # Only rate waiters share the pacing queue. Budget and provider
            # waits each have their own time boundary.
            tail=s.scalar(select(func.max(TriageRetry.next_at)).where(TriageRetry.subject!=row.id,
                TriageRetry.state=='deferred',TriageRetry.next_at>now,TriageRetry.provider_until<=now,
                TriageRetry.reason==RATE_WAIT_REASON))
            cfg=config(s);rate=cfg['ai_rate_per_hour'] if cfg['ai_control_mode'] in ('rate','rate_and_daily') else 120
            if tail is not None:retry.next_at=max(retry.next_at,tail+3600.0/max(1,rate))
            retry.reason=RATE_WAIT_REASON
        else:
            retry.reason='Waiting for AI policy resume; eligibility is rechecked before every provider call.'
    elif isinstance(error,AIError) and error.transient:
        provider=min(error.provider_retry_after or 0,ai_provider_backoff.MAX_PROVIDER_DELAY)
        retry.provider_until=now+provider if provider else 0
        if retry.attempts<MAX_ATTEMPTS:
            delay=random.uniform(30,min(1800,60*2**(retry.attempts-1)))
            retry.state='deferred';retry.next_at=max(now+delay,retry.provider_until)
            retry.reason='Transient failure; queued until retry eligibility. Existing hourly and AI policy limits still apply.'
        else:retry.reason='Automatic retry limit reached (5 attempts). Review the failure before explicitly retrying.'
    return retry


def headroom_wait_reason(error,*,follow_up=False):
    """Explain a triage call deferred because its quote exceeds the remaining daily-cap headroom (#2761).

    The refusal's ``headroom_wait`` detail (#2733) names the amounts observed at
    admission. The existing reason stays first, so its meaning is unchanged; the
    amounts follow. A refusal without a well-formed detail keeps the existing text.
    """
    base=FOLLOW_UP_BUDGET_WAIT_REASON if follow_up else BUDGET_WAIT_REASON
    wait=getattr(error,'headroom_wait',None)
    if not isinstance(wait,dict):return base
    from datetime import datetime, timezone
    from decimal import Decimal
    from .ai_budget import _money
    try:
        quote,remaining,cap=(wait[key] for key in ('quote','remaining','cap'))
        if not all(isinstance(value,Decimal) and value.is_finite() and value>=0 for value in (quote,remaining,cap)):
            return base
        zone=wait['timezone']
        if not isinstance(zone,str) or not zone or len(zone)>64:return base
        reset=wait['reset']
        if type(reset) not in (int,float) or not math.isfinite(reset) or reset<=0:return base
        instant=datetime.fromtimestamp(reset,timezone.utc).isoformat().replace('+00:00','Z')
    except (KeyError,TypeError,ValueError,OverflowError,OSError,ArithmeticError):
        return base
    call='required follow-up' if follow_up else 'call'
    unsent='Nothing was reserved for the follow-up.' if follow_up else 'Nothing was reserved or sent.'
    return (f'{base} This investigation\'s {call} needs a conservative reservation of ${_money(quote)}, more than the '
        f'${_money(remaining)} that remained of the shared daily AI spend cap of ${_money(cap)} ({zone} day) when it '
        f'was admitted. {unsent} It stays queued, deferred and not discarded, until the reset at {instant}, until '
        'enough headroom is released, or until an administrator raises the cap or changes the mode. Amounts are '
        'local estimates, not a provider invoice.')


def over_cap_reason(quote,cap,*,follow_up=False):
    """Explain a triage call whose own conservative reservation exceeds the whole cap."""
    if follow_up:
        return (f'The daily spend cap (${cap:.4f}) is smaller than this investigation\'s required follow-up '
            f'reservation (${quote:.4f}), so the follow-up can never be admitted and was not sent. The earlier '
            'first-stage provider call was sent and can still count toward the cap. Raise the cap or change the '
            'model, then explicitly retry. Other investigations continue.')
    return (f'The daily spend cap (${cap:.4f}) is smaller than this investigation\'s conservative '
        f'reservation (${quote:.4f}), so it can never be admitted. Nothing was reserved or sent. Raise the '
        'cap or change the model, then explicitly retry. Other investigations continue.')


def over_cap(s,row,signature,quote,cap,retry=UNLOADED):
    """Block a subject whose conservative reservation alone exceeds the daily cap.

    No attempt is counted because nothing was reserved or sent. The row keeps the
    current model/key signature, so the existing blocked count, notification and
    administrator retry apply, and a model or key change makes it eligible again.
    """
    retry=_loaded(s,row,retry)
    if not retry:
        retry=TriageRetry(subject=row.id,configuration=signature,attempts=0);s.add(retry)
    if retry.configuration!=signature:retry.attempts=0
    retry.configuration=signature;retry.state='blocked';retry.next_at=0
    retry.reason=over_cap_reason(quote,cap)
    return retry


def clear(s,row):
    """Remove completed retry state in the caller's result transaction."""
    s.execute(
        delete(TriageRetry).where(TriageRetry.subject == row.id)
        .execution_options(synchronize_session='evaluate')
    )


def manual(s,row,now=None):
    """Clear retry state for an administrator retry, refusing an active provider wait.

    The guard is part of the DELETE, so an eligible row costs one statement and
    an active provider Retry-After can never be removed by a stale read. Only a
    statement that removes nothing reads the row back to explain the refusal.
    """
    now=time.time() if now is None else now
    removed=s.execute(
        delete(TriageRetry).where(TriageRetry.subject==row.id,TriageRetry.provider_until<=now)
        .execution_options(synchronize_session='evaluate')
    ).rowcount
    if not removed and (s.scalar(select(TriageRetry.provider_until).where(TriageRetry.subject==row.id)) or 0)>now:
        raise ValueError('Provider Retry-After is still active; retry after the displayed eligibility time.')


def summary(retry,signature,now,attempted=0):
    if not retry:
        return {'state':'legacy_wait' if attempted>now-3600 else 'ready','attempts':0,
                'next_at':attempted+3600 if attempted>now-3600 else 0,'reason':''}
    exhausted=retry.state=='interrupted' and retry.attempts>=MAX_ATTEMPTS
    if (retry.state=='blocked' or exhausted) and retry.configuration!=signature:
        if retry.provider_until>now:
            return {'state':'deferred','attempts':retry.attempts,'next_at':retry.provider_until,
                    'reason':'API configuration changed. Waiting for the provider Retry-After to expire.'}
        return {'state':'ready','attempts':retry.attempts,'next_at':0,
                'reason':'API configuration changed; eligible for another attempt.'}
    if exhausted:return {'state':'blocked','attempts':retry.attempts,'next_at':0,'reason':'Interrupted automatic attempt limit reached. Review the failure before explicitly retrying.'}
    state='ready' if retry.state in ('deferred','interrupted') and retry.next_at<=now else retry.state
    return {'state':state,'attempts':retry.attempts,'next_at':retry.next_at or retry.provider_until,
            'reason':retry.reason}
