"""Durable, redacted AI run diagnostics. Provider bodies and input evidence stay out."""
import math
import logging
import re
import time
import uuid
from decimal import Decimal
from contextvars import ContextVar
from contextlib import contextmanager
from sqlalchemy import String, Text, Double, Integer, JSON, Index, select, delete, func, and_, or_, case, union_all, update
from sqlalchemy.orm import Mapped, mapped_column
from .db import Base, Session, Setting, Behavior, Package, Job, config
from . import ai_pricing

log = logging.getLogger('uvicorn.error')
active = ContextVar('ai_run', default=None)
pending_timings = ContextVar('ai_timings', default=None)

class AIRun(Base):
    __tablename__ = 'ai_runs'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    purpose: Mapped[str] = mapped_column(String(30), index=True)
    host_id: Mapped[str] = mapped_column(String(36), default='', index=True)
    subject: Mapped[str] = mapped_column(String(400), default='')
    model: Mapped[str] = mapped_column(String(100), default='')
    state: Mapped[str] = mapped_column(String(30), default='running')
    stage: Mapped[str] = mapped_column(String(80), default='starting')
    message: Mapped[str] = mapped_column(Text, default='')
    started: Mapped[float] = mapped_column(Double, default=time.time, index=True)
    finished: Mapped[float] = mapped_column(Double, default=0)
    calls: Mapped[int] = mapped_column(Integer, default=0)


ACTIVE_RUN_INDEX = Index('ix_ai_runs_purpose_state_started', AIRun.purpose, AIRun.state, AIRun.started)
RECENT_RUN_INDEX = Index('ix_ai_runs_purpose_started', AIRun.purpose, AIRun.started)


class AIEvent(Base):
    __tablename__ = 'ai_events'
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    created: Mapped[float] = mapped_column(Double, default=time.time)
    stage: Mapped[str] = mapped_column(String(80))
    message: Mapped[str] = mapped_column(Text)


class AICall(Base):
    """One durable usage receipt per attempted provider call, with no prompt/body."""
    __tablename__ = 'ai_calls'
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    run_id: Mapped[str] = mapped_column(String(36), index=True)
    number: Mapped[int] = mapped_column(Integer)
    created: Mapped[float] = mapped_column(Double, default=time.time)
    requested_model: Mapped[str] = mapped_column(String(100))
    response_model: Mapped[str] = mapped_column(String(100), default='')
    service_tier: Mapped[str] = mapped_column(String(30), default='')
    usage: Mapped[dict] = mapped_column(JSON, default=dict)
    pricing: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(30), default='unavailable')
    reason: Mapped[str] = mapped_column(Text, default='No usage receipt was received. The call may still have incurred a charge.')


class AIRunHost(Base):
    """Durable membership survives a package score being superseded or retried."""
    __tablename__ = 'ai_run_hosts'
    run_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(36), primary_key=True, index=True)


def prune_history(s, cutoff):
    """Delete finished run diagnostics started before ``cutoff``; ``running`` runs stay.

    Only run history is touched. The daily spend ledger (``ai_budget_entries``)
    keeps its own rows and is never joined or deleted here, so capped admission,
    reconciliation and retained spend history do not depend on this retention.
    The caller owns the transaction and commits.
    """
    expired = select(AIRun.id).where(AIRun.started < cutoff, AIRun.state != 'running')
    s.execute(delete(AIEvent).where(AIEvent.run_id.in_(expired)))
    s.execute(delete(AICall).where(AICall.run_id.in_(expired)))
    s.execute(delete(AIRunHost).where(AIRunHost.run_id.in_(expired)))
    s.execute(delete(AIRun).where(AIRun.started < cutoff, AIRun.state != 'running'))


def runs_for_host(host_id):
    """Match server AI history, including scores linked before durable membership."""
    from .update_scores import UpdateScore

    return or_(
        AIRun.host_id == host_id,
        AIRun.id.in_(select(AIRunHost.run_id).where(AIRunHost.host_id == host_id)),
        AIRun.id.in_(select(UpdateScore.run_id).where(UpdateScore.host_id == host_id)),
    )


def shared_run_ids(s, run_ids):
    """Return the visible runs with score or membership links to multiple servers."""
    if not run_ids:
        return set()
    from .update_scores import UpdateScore
    # Score links recover some historical batches created before durable membership.
    members = union_all(
        select(AIRunHost.run_id, AIRunHost.host_id).where(AIRunHost.run_id.in_(run_ids)),
        select(UpdateScore.run_id, UpdateScore.host_id).where(UpdateScore.run_id.in_(run_ids)),
    ).subquery()
    # Preserve exact identifier equality under case-insensitive MySQL collations.
    return set(s.scalars(
        select(members.c.run_id)
        .group_by(members.c.run_id, func.hex(members.c.run_id))
        .having(func.count(func.distinct(func.hex(members.c.host_id))) > 1)
    ))


# These diagnostic timings share ordinary run-history retention, not a budget or
# cache ledger. Monotonic elapsed time never depends on host wall-clock changes.
TIMING_STAGES = {'provider_admission','provider','receipt_persistence','usage_persistence',
                 'ssh_evidence','evidence_persistence','result_persistence','run','admission','queue_age',
                 'file_provenance','trusted_verification','known_good_lookup','claim_lock','claim_lock_hold','oldest_update_age',
                 'budget_reserve_lock_wait','budget_reserve_lock_hold',
                 'budget_reconcile_lock_wait','budget_reconcile_lock_hold','host_activity_wait'}


TIMING_SUMMARY_RUN_LIMIT = 100
TIMING_SUMMARY_PURPOSES = ('triage', 'update_scoring', 'security_plan', 'release_configuration')
# Planning runs record only the shared provider, budget-lock and persistence stages.
_PLAN_TIMING_STAGES = frozenset({
    'provider_admission', 'provider', 'receipt_persistence', 'usage_persistence', 'result_persistence', 'run',
    'budget_reserve_lock_wait', 'budget_reserve_lock_hold', 'budget_reconcile_lock_wait', 'budget_reconcile_lock_hold',
})
TIMING_SUMMARY_STAGES = {
    'triage': frozenset(TIMING_STAGES - {'oldest_update_age', 'host_activity_wait'}),
    'update_scoring': frozenset(TIMING_STAGES),
    'security_plan': _PLAN_TIMING_STAGES,
    'release_configuration': _PLAN_TIMING_STAGES,
}
TIMING_SUMMARY_EVENT_LIMIT = 2048
_TIMING_MESSAGE = re.compile(r'([a-z ]{1,32}): ([0-9]{1,16}\.[0-9]{3}) ms; outcome=(complete|error)')


def triage_timing_summary(s, limit, purpose='triage', *, host_id=None):
    """Summarize a bounded sample of retained timing events for one AI activity.

    Process triage is the default. Update scoring records the same stage events;
    security and release planning list only the stages their runs record.
    """
    if purpose not in TIMING_SUMMARY_PURPOSES:
        raise ValueError('unsupported timing summary purpose')
    runs = select(AIRun.id).where(
        AIRun.purpose == purpose, AIRun.state.in_(('complete', 'error')), AIRun.finished > 0)
    if host_id is not None:
        runs = runs.where(runs_for_host(host_id))
    sampled_runs = (
        runs.order_by(AIRun.started.desc(), AIRun.id)
        .limit(limit)
        .cte('sampled_timing_runs')
    )
    timing_stages = TIMING_SUMMARY_STAGES[purpose]
    stage_names = {'timing_' + stage: stage for stage in sorted(timing_stages)}
    sampled_events = (
        select(AIEvent.id, AIEvent.run_id, AIEvent.stage, AIEvent.created,
               func.substr(AIEvent.message, 1, 96).label('message'))
        .where(AIEvent.run_id.in_(select(sampled_runs.c.id)), AIEvent.stage.in_(tuple(stage_names)))
        .order_by(AIEvent.id.desc())
        .limit(TIMING_SUMMARY_EVENT_LIMIT + 1)
        .subquery('sampled_timing_events')
    )
    # Keep the run and event selections on one snapshot during retention.
    # The event limit applies before keeping runs without any sampled event.
    result = s.execute(
        select(sampled_runs.c.id, sampled_events.c.id, sampled_events.c.stage,
               sampled_events.c.message, sampled_events.c.created)
        .select_from(sampled_runs.outerjoin(sampled_events, sampled_events.c.run_id == sampled_runs.c.id))
        .order_by(sampled_events.c.id.desc())
    )
    run_ids = set()
    rows = []
    for run_id, event_id, stage, message, created in result:
        run_ids.add(run_id)
        if event_id is not None:
            rows.append((run_id, stage, message, created))

    timings = {stage: [] for stage in stage_names.values()}
    errors = dict.fromkeys(timings, 0)
    covered_runs = set()
    discarded = 0
    sample_times = []
    for run_id, event_stage, message, created in rows[:TIMING_SUMMARY_EVENT_LIMIT]:
        stage = stage_names.get(event_stage)
        match = _TIMING_MESSAGE.fullmatch(message) if isinstance(message, str) else None
        if stage is None or not match or match[1] != stage.replace('_', ' '):
            discarded += 1
            continue
        timings[stage].append(float(match[2]))
        errors[stage] += match[3] == 'error'
        covered_runs.add(run_id)
        if math.isfinite(created) and created > 0:
            sample_times.append(created)

    stages = {}
    for stage, samples in timings.items():
        samples.sort()
        size = len(samples)
        stages[stage] = {
            'samples': size, 'errors': errors[stage],
            'p50_ms': samples[(size * 50 + 99) // 100 - 1] if size else None,
            'p95_ms': samples[(size * 95 + 99) // 100 - 1] if size else None,
        }
    return {
        'purpose': purpose,
        'run_limit': limit, 'event_limit': TIMING_SUMMARY_EVENT_LIMIT,
        'sampled_runs': len(run_ids), 'runs_without_samples': len(run_ids) - len(covered_runs),
        'discarded_events': discarded, 'events_truncated': len(rows) > TIMING_SUMMARY_EVENT_LIMIT,
        'first_sample_at': min(sample_times, default=None),
        'last_sample_at': max(sample_times, default=None),
        'stages': stages,
    }


def timing(stage, seconds, outcome='complete'):
    run_id = active.get()
    if not run_id or stage not in TIMING_STAGES or outcome not in ('complete','error'):return
    if not isinstance(seconds,(int,float)) or not math.isfinite(seconds) or seconds<0:return
    buffer=pending_timings.get()
    if buffer is None:return
    message=f'{stage.replace("_"," ")}: {seconds*1000:.3f} ms; outcome={outcome}'
    buffer.append((stage,message,time.time()))
    if len(buffer)>=32:flush_timings()


def flush_timings():
    buffer=pending_timings.get();run_id=active.get()
    if not buffer or not run_id:return
    try:
        with Session() as s:
            if s.scalar(select(AIRun.id).where(AIRun.id == run_id)) is None:return
            s.add_all(AIEvent(run_id=run_id,stage='timing_'+stage,message=message,created=created) for stage,message,created in buffer)
            s.commit()
    except Exception:
        # Diagnostics never convert a validated result into a retry or mask the
        # original error. Bounded batches can be missing after a crash/failure.
        log.warning('AI timing could not be persisted; performance coverage is incomplete')
    finally:buffer.clear()


@contextmanager
def measure(stage):
    started=time.perf_counter();outcome='error'
    try:
        yield
        outcome='complete'
    finally:timing(stage,time.perf_counter()-started,outcome)


def request_started(model):
    run_id = active.get()
    if not run_id: return None
    message = 'Sending bounded structured-output request to OpenAI.'
    with Session() as s:
        row = s.get(AIRun, run_id)
        if not row: return None
        row.calls += 1; row.stage = 'api_request'; row.message = message
        receipt = AICall(id=str(uuid.uuid4()), run_id=run_id, number=row.calls, requested_model=ai_pricing.identifier(model))
        s.add(receipt)
        s.add(AIEvent(run_id=run_id, stage='api_request', message=message)); s.commit()
        return receipt.id


def record_usage(call_id, values):
    """Persist the computed usage estimate in the diagnostic receipt."""
    if not call_id or not values:
        return
    with Session() as s:
        s.execute(
            update(AICall).where(AICall.id == call_id).values(values)
            .execution_options(synchronize_session=False)
        )
        s.commit()


def call_receipts(s, run_ids):
    grouped = {identifier: [] for identifier in run_ids}
    if not grouped: return grouped
    for row in s.scalars(select(AICall).where(AICall.run_id.in_(grouped)).order_by(AICall.number)):
        grouped[row.run_id].append(row)
    return grouped


def cost_summary(run, receipts):
    priced = [r for r in receipts if r.status == 'estimated']
    amount = sum((Decimal(r.pricing['estimated_usd']) for r in priced), Decimal(0))
    calls = max(run.calls, len(receipts))
    status = ('no_calls' if not calls else 'estimated' if len(priced) == calls
              else 'partial' if priced else 'unavailable')
    usages = [r.usage for r in receipts if r.usage]
    tokens = {key: sum(u[key] for u in usages if u.get(key) is not None) for key in ai_pricing.TOKEN_FIELDS}
    return {'status': status, 'estimated_usd': format(amount, 'f') if priced or not calls else None,
            'currency': 'USD', 'priced_calls': len(priced), 'total_calls': calls,
            'usage_calls': len(usages), 'tokens': tokens, 'in_progress': run.state == 'running'}


def safe_error(error):
    from .ai import AIError
    if isinstance(error, AIError): return error.diagnostic
    # Never persist str(unexpected_error): request bodies, SQL parameters and
    # cryptographic failures may contain evidence or credentials.
    kind = type(error).__name__
    return 'Internal '+kind+' during AI processing. Check worker/database health; no provider result was accepted.'


def event(stage, message, *, state=None):
    run_id = active.get()
    if not run_id: return
    message = message[:2000]
    values = {'stage': stage, 'message': message}
    if state:
        values.update(state=state, finished=time.time())
    with Session() as s:
        changed = s.execute(
            update(AIRun).where(AIRun.id == run_id, AIRun.state == 'running').values(values)
            .execution_options(synchronize_session=False)
        )
        if not changed.rowcount:
            return
        s.add(AIEvent(run_id=run_id, stage=stage, message=message))
        s.commit()
    log.info('AI run=%s stage=%s %s', run_id, stage, message)


def defer(run_id,next_at):
    """Reclassify a controlled shared-eligibility refusal as retained queued work."""
    if not run_id or not isinstance(next_at,(int,float)) or not math.isfinite(next_at) or next_at<0:return
    message=('Work remains queued until shared AI eligibility; no provider request will bypass the saved floor.' if next_at else
        'Work remains queued until server and global AI resume; no provider request will bypass the administrator pause.')
    with Session() as s:
        changed = s.execute(
            update(AIRun).where(AIRun.id == run_id, AIRun.state == 'error')
            .values(state='deferred', stage='deferred', message=message, finished=time.time())
            .execution_options(synchronize_session=False)
        )
        if not changed.rowcount:
            return
        s.add(AIEvent(run_id=run_id, stage='deferred', message=message))
        s.commit()


def stage_run(session, purpose, model, host_id='', subject='', host_ids=None, *, run_id=None):
    """Stage a new run and its host links in the caller's transaction."""
    row = AIRun(id=run_id or str(uuid.uuid4()), purpose=purpose, model=model, host_id=host_id, subject=subject)
    session.add(row)
    for member in set(host_ids or []) | ({host_id} if host_id else set()):
        session.add(AIRunHost(run_id=row.id, host_id=member))
    return row


@contextmanager
def track(purpose, model, host_id='', subject='', host_ids=None, run_id=None, *, new_run_id=None):
    # Callers can reserve ownership for a new ID before publishing the run.
    if run_id is not None and new_run_id is not None:
        raise ValueError('An existing run ID and a new run ID are mutually exclusive')
    with Session() as s:
        if run_id:
            row = s.execute(select(
                AIRun.id, AIRun.purpose, AIRun.model, AIRun.host_id, AIRun.subject, AIRun.state,
            ).where(AIRun.id == run_id)).one_or_none()
            if not row or (row.purpose,row.model,row.host_id,row.subject,row.state)!=(purpose,model,host_id,subject,'running'):
                raise ValueError('Pre-admitted AI run changed; refusing execution')
        else:
            row = stage_run(s, purpose, model, host_id, subject, host_ids, run_id=new_run_id)
            s.commit()
        identifier = row.id
    from . import ai_policy,ai_admission
    admission_token=ai_admission.begin_scope()
    policy_token=ai_policy.scope.set(tuple(set(host_ids or []) | ({host_id} if host_id else set())))
    token = active.set(identifier)
    timing_token=pending_timings.set([])
    started=time.perf_counter();outcome='error'
    try:
        event('starting', 'Run accepted by the worker.')
        yield identifier
    except Exception as error:
        event('failed', safe_error(error), state='error')
        raise
    else:
        event('complete', 'Structured result validated and processing completed.', state='complete');outcome='complete'
    finally:
        timing('run',time.perf_counter()-started,outcome)
        flush_timings()
        pending_timings.reset(timing_token);active.reset(token);ai_policy.scope.reset(policy_token);ai_admission.end_scope(admission_token)


def response_received(response):
    request_id = getattr(response,'headers',{}).get('x-request-id', '')
    suffix = '; request ID '+request_id if re.fullmatch(r'req_[A-Za-z0-9_-]{1,120}', request_id) else ''
    event('api_response', 'OpenAI HTTP '+str(getattr(response,'status_code','unknown'))+suffix)


def reconcile(s, purpose, *, is_live=None):
    """Interrupt abandoned runs in the caller's transaction under its execution lock."""
    rows = list(s.scalars(select(AIRun).where(AIRun.purpose == purpose, AIRun.state == 'running')))
    if is_live is not None:
        rows = [row for row in rows if not is_live(row.id)]
    for row in rows:
        row.state = 'interrupted'
        row.finished = time.time()
        row.stage = 'interrupted'
        row.message = 'Previous run lost its worker before completion. Normal retry limits still apply.'
        s.add(AIEvent(run_id=row.id, stage=row.stage, message=row.message))
    return rows


def heartbeat():
    with Session() as s:
        row=s.get(Setting,'worker:heartbeat'); now=time.time()
        if not row or now-row.value.get('seen',0)>=15:
            s.merge(Setting(key='worker:heartbeat',value={'seen':now})); s.commit()


def task_failure(error):
    with Session() as s:
        message=safe_error(error)
        s.add(AIRun(id=str(uuid.uuid4()),purpose='worker',state='error',stage='worker_failure',message=message,finished=time.time()))
        s.commit()
    log.error('AI worker task failed: %s',message)


def _status_run_details(s, now):
    from .ai_claims import Claim

    # Each fixed purpose can seek its newest run using the purpose/start index.
    candidates = []
    for purpose in ('triage', 'worker'):
        newest_for_purpose = (
            select(AIRun.id, AIRun.started).where(AIRun.purpose == purpose)
            .order_by(AIRun.started.desc(), AIRun.id.desc()).limit(1).subquery()
        )
        candidates.append(select(newest_for_purpose))
    latest_candidates = union_all(*candidates).subquery()
    newest = (
        select(latest_candidates.c.id)
        .order_by(latest_candidates.c.started.desc(), latest_candidates.c.id.desc())
        .limit(1).scalar_subquery()
    )
    active_claim = Claim.expires > now
    leased_run = select(Claim.run_id).where(Claim.run_id == AIRun.id, active_claim).exists()
    running_stage = (
        select(AIRun.stage).where(AIRun.purpose == 'triage', AIRun.state == 'running', leased_run)
        .order_by(AIRun.started.desc(), AIRun.id.desc()).limit(1).scalar_subquery()
    )
    # Occupancy and stage use the same statement snapshot during lease recovery.
    occupancy = (
        select(func.count().label('active'), func.min(Claim.expires).label('earliest'))
        .where(active_claim).subquery()
    )
    last_error = case((AIRun.state.in_(('error', 'interrupted')), AIRun.message), else_='')
    return s.execute(
        select(running_stage, AIRun.id, last_error, occupancy.c.active, occupancy.c.earliest)
        .select_from(occupancy).outerjoin(AIRun, AIRun.id == newest)
    ).one()


def _pending_behavior_scope():
    from . import host_lifecycle
    return (Behavior.approved==False,Behavior.verdict.in_(('pending','error')),
        Behavior.host_id.not_in(host_lifecycle.inactive_ids()))


def viewer_status(s):
    pending,oldest=s.execute(select(func.count(),func.min(Behavior.first_seen))
        .select_from(Behavior).where(*_pending_behavior_scope())).one()
    cfg=config(s)
    return {'pending':pending,'oldest':oldest,'enabled':cfg['ai_enabled'],
            'workspace_paused':cfg['ai_integration_paused']}


def status(s):
    from . import (ai_retry, ai_policy, host_lifecycle, ai_claims, ai_admission, ai_budget,
                   ai_control_status, ai_provider_backoff, worker_registry)
    from .update_scores import UpdateScore
    now=time.time(); cfg=config(s)
    signature=ai_retry.configuration(s, settings=cfg)
    TR=ai_retry.TriageRetry
    pending_where=_pending_behavior_scope()
    unpaused=Behavior.host_id.not_in(ai_policy.paused_ids())
    ready_sql=ai_retry.eligible(signature,now)
    claim=ai_claims.Claim
    eligible_unclaimed=and_(unpaused,ready_sql,Behavior.host_id.in_(host_lifecycle.active_ids()),claim.subject.is_(None))
    blocked_sql,wake=ai_retry.queue_waits(signature)
    def counted(condition):return func.count(case((condition,1)))
    # One statement keeps the triage counts and minima on a single snapshot:
    # separate reads let a concurrent insert make `paused` negative.
    # Daily-cap waits keep their reason prefix when amounts are appended (#2761).
    budget_wait=and_(unpaused,Behavior.host_id.in_(host_lifecycle.active_ids()),TR.state=='deferred',
        TR.next_at>now,or_(*(TR.reason.startswith(prefix,autoescape=True)
            for prefix in (ai_retry.BUDGET_WAIT_REASON,ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON))))
    pending_count,oldest,unpaused_count,ready,blocked,retry,waiting,oldest_waiting,timed,budget_waiting=s.execute(select(
        func.count(),func.min(Behavior.first_seen),counted(unpaused),counted(and_(unpaused,ready_sql)),
        counted(and_(unpaused,blocked_sql)),func.min(case((and_(unpaused,wake>now),wake))),
        counted(eligible_unclaimed),func.min(case((eligible_unclaimed,Behavior.first_seen))),
        counted(and_(unpaused,wake>now)),counted(budget_wait),
    ).select_from(Behavior).outerjoin(TR,TR.subject==Behavior.id)
        .outerjoin(claim,and_(claim.subject==Behavior.id,claim.expires>now)).where(*pending_where)).one()
    paused=pending_count-unpaused_count
    heartbeat_row=s.get(Setting,'worker:heartbeat'); seen=heartbeat_row.value.get('seen',0) if heartbeat_row else 0
    running_stage,last_run,last_error,active_count,active_lease_expires=_status_run_details(s, now)
    reports=[r.value for r in s.scalars(select(Setting).where(Setting.key.startswith(worker_registry.PREFIX)))]
    capacity=sum(v['ai_capacity'] for v in reports if isinstance(v,dict) and worker_registry.report_state(v,now)[0] in ('reporting','draining','drained') and type(v.get('ai_capacity')) is int and 1<=v['ai_capacity']<=8)
    admission=ai_admission.status(s, settings=cfg)
    legacy_blocked,legacy_next=False,None
    if admission['mode']=='legacy':
        used,legacy_blocked,legacy_next=ai_control_status.legacy_triage_allowance(s,cfg['ai_hourly_limit'],now)
    else:
        attempts=s.scalar(select(func.count()).select_from(Behavior).where(Behavior.attempted>now-3600))
        runs=s.scalar(select(func.count()).select_from(AIRun).where(
            AIRun.purpose=='triage',AIRun.started>now-3600))
        used=max(attempts,runs)
    budget=ai_budget.status(s, now, settings=cfg)
    provider_backoff=ai_provider_backoff.status(s,now)
    scoring_scope=and_(UpdateScore.host_id==Package.host_id,UpdateScore.name==Package.name,
        UpdateScore.installed==Package.installed,UpdateScore.candidate==Package.candidate)
    scoring_where=(UpdateScore.state=='deferred',Package.candidate!='',
        Package.host_id.not_in(host_lifecycle.inactive_ids()))
    scoring_allowed=and_(cfg['ai_enabled'] and cfg['ai_updates_enabled'],
        Package.host_id.in_(host_lifecycle.active_ids()),Package.host_id.not_in(ai_policy.paused_ids()))
    scoring_deferred,scoring_ready,scoring_next=s.execute(select(
        func.count(),counted(and_(scoring_allowed,UpdateScore.next_at<=now)),
        func.min(case((and_(scoring_allowed,UpdateScore.next_at>now),UpdateScore.next_at))))
        .select_from(UpdateScore).join(Package,scoring_scope).where(*scoring_where)).one()
    # JSON numeric 1 compares equal to true after scalar extraction on SQLite.
    # Retained malformed markers must match the public API's `is True` contract.
    marker_type=(func.json_type(Job.payload,'$._ai_deferred')=='true' if s.get_bind().dialect.name=='sqlite' else
        func.json_type(func.json_extract(Job.payload,'$._ai_deferred'))=='BOOLEAN')
    plan_actions=('release-plan','security-plan','startup-plan')
    plan_where=(Job.action.in_(plan_actions),Job.state=='queued',Job.host_id.not_in(host_lifecycle.inactive_ids()),
        marker_type,Job.payload['_ai_deferred'].as_boolean()==True)
    plan_unpaused=and_(Job.host_id.in_(host_lifecycle.active_ids()),Job.host_id.not_in(ai_policy.paused_ids()))
    plan_due=and_(Job.next_at<=now,plan_unpaused)
    plan_future=Job.next_at>now
    plan_by_action={action:{'deferred':0,'ready':0,'next_at':None,'oldest_queued_at':None} for action in plan_actions}
    # Canonical labels preserve the existing action predicate under MySQL collations.
    plan_action=case(*[(Job.action==action,action) for action in plan_actions]).label('plan_action')
    plan_rows=s.execute(select(plan_action,func.count(),counted(plan_due),
        func.min(case((plan_future,Job.next_at))),
        func.min(case((and_(plan_future,plan_unpaused),Job.next_at))),func.min(Job.created))
        .where(*plan_where).group_by('plan_action'))
    plan_next_eligible=None
    for action,deferred,due,next_at,eligible_at,oldest_queued in plan_rows:
        # Job creation time: how long the plan has been queued, not time since its last deferral.
        plan_by_action[action]={'deferred':deferred,'ready':due,'next_at':next_at,'oldest_queued_at':oldest_queued}
        if eligible_at is not None and (plan_next_eligible is None or eligible_at<plan_next_eligible):
            plan_next_eligible=eligible_at
    if not cfg['ai_enabled']:plan_next_eligible=None
    plan_deferred=sum(row['deferred'] for row in plan_by_action.values())
    plan_ready=sum(row['ready'] for row in plan_by_action.values())
    plan_next=min((row['next_at'] for row in plan_by_action.values() if row['next_at'] is not None),default=None)
    plan_oldest=min((row['oldest_queued_at'] for row in plan_by_action.values() if row['oldest_queued_at'] is not None),default=None)
    if scoring_next is not None:retry=min([value for value in (retry,scoring_next) if value is not None])
    if plan_next_eligible is not None:retry=min([value for value in (retry,plan_next_eligible) if value is not None])
    if provider_backoff['blocked']:
        retry=min([value for value in (retry,provider_backoff['next_at']) if value is not None])
    if admission['mode'] in ('rate','rate_and_daily') and admission['next_at'] and admission['next_at']>now:
        retry=min([value for value in (retry,admission['next_at']) if value is not None])
    if cfg['ai_integration_paused']: reason='paused'; message=ai_policy.GLOBAL_PAUSE_MESSAGE
    elif not cfg['ai_enabled']: reason='disabled'; message='Automatic AI triage is disabled in Settings.'
    elif not cfg['ai_model'] or not s.get(Setting,'openai_key'): reason='configuration'; message='Save a model ID and API key in Settings.'
    elif not seen or now-seen>90: reason='worker_unavailable'; message='No recent scheduler heartbeat. Check app/worker container logs and DISABLE_SCHEDULER.'
    elif active_count:
        reason='running'
        message=f'{active_count} process investigation(s) hold current leases.'
        if running_stage:
            message+=f' Latest stage: {running_stage}'
    elif provider_backoff['blocked']:reason='backoff';message='Shared provider backoff is waiting for retry eligibility after a transient failure.'
    elif legacy_blocked:
        reason='rate_limited'; message='Legacy hourly investigation limit reached.'; retry=legacy_next
    elif admission['mode'] in ('rate','rate_and_daily') and admission['next_at'] and admission['next_at']>now: reason='rate_limited'; message='Shared smooth-rate admission is waiting for the next provider start.'
    elif budget['enabled'] and float(budget['remaining_usd'])<=0:
        reason='spend_limited'
        message='The daily AI spend cap has no remaining headroom.'
        retry=budget['next_reset'] if budget['next_reset_authoritative'] else None
        if retry is None:
            message+=' Spend from earlier budget windows can still count after the configured reset.'
    elif not pending_count and plan_deferred and plan_ready:reason='ready';message='Deferred advisory AI planning is eligible for the next scheduler slot.'
    elif not pending_count and plan_next_eligible is not None:reason='backoff';message='Advisory AI planning is queued until shared AI eligibility.'
    elif not pending_count and plan_deferred:reason='blocked';message='Advisory AI planning remains queued until its server AI integration is resumed.'
    elif not pending_count and scoring_ready:reason='ready';message='Deferred update scoring is eligible for the next scheduler slot.'
    elif not pending_count and scoring_next is not None:reason='backoff';message='Update scoring is queued until shared AI eligibility.'
    elif not pending_count and scoring_deferred:
        reason='blocked'
        message=('Deferred update scoring is held because update scoring is disabled.' if not cfg['ai_updates_enabled']
                 else 'Deferred update scoring is held until its server can resume AI work.')
    elif not pending_count: reason='idle'; message='No unapproved pending behaviors. Collectors must report observations before triage can run.'
    elif not ready and retry and budget_waiting:
        reason='backoff'
        message=(f'{budget_waiting} investigation(s) are waiting for the daily AI spend cap to reset or for headroom '
            'to be released; no provider request was sent for them.')
        if timed>budget_waiting:
            message+=' Other investigations are waiting for transient-failure, rate or interrupted-attempt retry eligibility.'
        message+=' Configuration failures require review.'
    elif not ready and retry: reason='backoff'; message='Transient or interrupted investigations are waiting for retry eligibility. Configuration failures require review.'
    elif not ready: reason='blocked'; message='Investigations need configuration review, explicit retry or server AI resume. No automatic call is eligible.'
    else: reason='ready'; message='Pending behaviors are eligible; waiting for the next AI worker slot.'
    return {'pending':pending_count,'oldest':oldest,'hourly_limit':cfg['ai_hourly_limit'],
            'enabled':cfg['ai_enabled'],'reason':reason,'message':message,'ready':ready,'retry_at':retry,'worker_seen':seen,
            'blocked':blocked,'budget_deferred':budget_waiting,'paused':paused,'workspace_paused':cfg['ai_integration_paused'],
            'eligible_unclaimed':waiting,'oldest_eligible_unclaimed_observation_at':oldest_waiting,
            'active':active_count,'active_lease_expires_at':active_lease_expires,
            'queued':max(0,pending_count-active_count),'reported_capacity':capacity or None,
            'per_server_limit':ai_policy.DEFAULT_CONCURRENCY,
            'per_server_limit_min':ai_policy.MIN_CONCURRENCY,'per_server_limit_max':ai_policy.MAX_CONCURRENCY,
            'recent_attempts':used,'last_error':last_error,
            'last_run':last_run,'admission':admission,'budget':budget,'provider_backoff':provider_backoff,
            'scoring_deferred':scoring_deferred,'scoring_ready':scoring_ready,'scoring_next_at':scoring_next,
            'plan_deferred':plan_deferred,'plan_ready':plan_ready,'plan_next_at':plan_next,
            'plan_next_eligible_at':plan_next_eligible,'plan_oldest_queued_at':plan_oldest,
            'plan_deferred_by_action':plan_by_action}
