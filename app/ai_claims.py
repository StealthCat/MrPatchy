"""Short, distributed triage admission and renewable, fenced per-subject leases.

No provider/SSH operation runs under the admission lock or a SQL transaction.
Leases prevent stale acceptance, not duplicate billing after a lost response.
"""
import copy
import os
import threading
import time
import uuid
from contextlib import contextmanager
from decimal import Decimal
from math import ceil
from contextvars import ContextVar
from types import SimpleNamespace
from time import perf_counter
from sqlalchemy import String, Double, select, func, and_, or_, union_all, literal, bindparam, update, delete
from sqlalchemy.orm import Mapped, mapped_column
from .db import Base, Session, Behavior, Host, Setting, config_from_setting
from .coordination import Lock
from . import ai, ai_runs, ai_retry, ai_assessments, ai_policy, host_lifecycle

LEASE_SECONDS=120
RENEW_SECONDS=15
# A live claim normally has more than LEASE_SECONDS-RENEW_SECONDS left.
RELEASE_MARGIN_SECONDS=30
# Administrator actions wait this long for a worker's short ai-triage section.
ADMIN_LOCK_WAIT=5
PROCESS_BOOT=uuid.uuid4().hex
current=ContextVar('ai_triage_lease',default=None)


class Claim(Base):
    __tablename__='ai_triage_claims'
    subject: Mapped[str]=mapped_column(String(64),primary_key=True)
    host_id: Mapped[str]=mapped_column(String(36),index=True)
    token: Mapped[str]=mapped_column(String(36))
    worker_id: Mapped[str]=mapped_column(String(48))
    boot_id: Mapped[str]=mapped_column(String(32))
    run_id: Mapped[str]=mapped_column(String(36),index=True)
    revision: Mapped[str]=mapped_column(String(64))
    configuration: Mapped[str]=mapped_column(String(64))
    created: Mapped[float]=mapped_column(Double)
    renewed: Mapped[float]=mapped_column(Double)
    expires: Mapped[float]=mapped_column(Double,index=True)


def occupancy(s,host_id,now=None):
    now=time.time() if now is None else now
    count,earliest=s.execute(select(func.count(Claim.subject),func.min(Claim.expires)).where(
        Claim.host_id==host_id,Claim.expires>now)).one()
    return {'active_lease_count':count,'earliest_lease_expires_at':earliest}


class HostTurn(Base):
    """Durable cross-worker order for fair process-investigation admission."""
    __tablename__='ai_triage_host_turns'
    host_id: Mapped[str]=mapped_column(String(36),primary_key=True)
    last_turn: Mapped[int]=mapped_column(index=True)


class Lost(ai.AIError):
    def __init__(self):
        super().__init__('Investigation ownership, evidence, approval or configuration changed; no stale result was accepted. A sent request may still be billable.')


def _owner_state(row, owner):
    """The registered worker's report state, or None when its boot changed."""
    from .worker_registry import report_state
    value = row.value if row else {}
    if value.get('boot_id') != owner[1]:
        return None
    return report_state(value, time.time())[0]


def _lease_owner_valid(row, owner):
    # An existing lease survives a drain; only new admission is refused.
    return owner is None or _owner_state(row, owner) in ('reporting', 'draining', 'drained')


def owner_valid(s, owner, *, admission_settings=None):
    if owner is None:return True
    from .worker_registry import record_key, control_key, control_from_setting
    key = record_key(owner[0])
    if admission_settings is None:
        return _lease_owner_valid(s.get(Setting, key), owner)
    state = _owner_state(admission_settings.get(key), owner)
    return (state == 'reporting' and
            control_from_setting(admission_settings.get(control_key(owner[0])), owner[1])['action'] != 'drain')


def _recovery_query():
    runs = ai_runs.AIRun
    expired = select(Claim.subject.label('claim_subject'), Claim.run_id.label('run_id')).where(
        Claim.expires <= bindparam('expiry_cutoff', type_=Double))
    has_claim = select(Claim.subject).where(Claim.run_id == runs.id).exists()
    orphaned = select(literal(None, String(64)), runs.id).where(
        runs.purpose == 'triage', runs.state == 'running', ~has_claim)
    # The expired branch already includes runs whose last claim is about to be
    # deleted. Select only keys in each branch before loading the recovery rows.
    recovery = union_all(expired, orphaned).subquery()
    return (select(Claim, runs).select_from(recovery)
            .outerjoin(Claim, Claim.subject == recovery.c.claim_subject)
            .outerjoin(runs, runs.id == recovery.c.run_id))


_RECOVERY_QUERY = _recovery_query()


def reconcile(s,now):
    # Called under ai-triage. Never interrupt a different worker's live lease.
    for claim, run in s.execute(_RECOVERY_QUERY, {'expiry_cutoff': now}):
        _interrupt_run(s, run)
        if claim is not None:
            s.delete(claim)


def interrupt(s,run_id):
    _interrupt_run(s,s.get(ai_runs.AIRun,run_id))


def _interrupt_run(s,run):
    if run and run.state=='running':
        run.state='interrupted';run.finished=time.time();run.stage='interrupted'
        run.message='Investigation lease was lost or expired. No stale result can be accepted; existing retry limits apply and sent calls may still be billable.'
        s.add(ai_runs.AIEvent(run_id=run.id,stage=run.stage,message=run.message))


def abandon_owner(owner):
    """Fence assigned work immediately when the scheduler loses its identity."""
    with Lock('ai-triage'),Session() as s:
        owned=(Claim.worker_id==owner[0],Claim.boot_id==owner[1])
        # Fence before reading: a live lease may release its own claim without
        # this lock (Lease._release_live), so update rows that still exist
        # instead of rewriting ORM copies that could already be gone.
        s.execute(update(Claim).where(*owned).values(expires=0).execution_options(synchronize_session=False))
        for run_id in s.scalars(select(Claim.run_id).where(*owned)).all():interrupt(s,run_id)
        s.commit()


def _legacy_allowance_reached(s,limit,now):
    # The dashboard needs exact totals. Admission only needs a row at the limit.
    threshold=ceil(limit)
    if threshold<=0:return True
    cutoff=now-3600
    attempts=(select(Behavior.attempted).where(Behavior.attempted>cutoff)
              .offset(threshold-1).limit(1).exists())
    runs=(select(ai_runs.AIRun.started).where(ai_runs.AIRun.purpose=='triage',ai_runs.AIRun.started>cutoff)
          .offset(threshold-1).limit(1).exists())
    return s.scalar(select(or_(attempts,runs)))


def record_turn(s,host_id):
    """Assign the next durable turn while the distributed admission lock is held."""
    turn = (s.scalar(select(func.max(HostTurn.last_turn))) or 0) + 1
    # Keep rowcount reliable on SQLite by avoiding RETURNING for synchronization.
    written = s.execute(update(HostTurn).where(HostTurn.host_id == host_id)
                        .values(last_turn=turn).execution_options(synchronize_session='evaluate'))
    if written.rowcount == 0:
        s.add(HostTurn(host_id=host_id, last_turn=turn))


FREE_HIT_SCAN=50
# Where the previous closed-gate pass stopped without a hit, as (first_seen, id).
# Per process; admission runs under the distributed ``ai-triage`` lock, so
# passes in one process never overlap. ``None`` starts from the oldest subject.
_free_hit_cursor=None
# Fleet candidate rows that existed when the state below was recorded. Candidates
# are never deleted or reactivated, so a larger count means a newly published
# one. Revocation removes hits and never needs a restart.
_free_hit_candidates=None
# After a publication, ``(last swept, stop)``: subjects from the oldest up to the
# rotation cursor ``stop`` are re-probed oldest-first, ``FREE_HIT_SCAN`` per pass,
# before the rotation resumes after the cursor. ``None`` when no sweep is due.
_free_hit_sweep=None


def _elect_host(s,election_filters,live_counts,signature,now):
    # Balance live occupancy first. Ties use the durable least-recent host
    # turn; a host with no turn sorts ahead of one already served. Project each
    # eligible verdict as its own equality range so host election reads the
    # admission index instead of scanning retained completed history.
    eligible=union_all(*(select(Behavior.host_id,Behavior.first_seen).outerjoin(
        ai_retry.TriageRetry,ai_retry.TriageRetry.subject==Behavior.id).where(
        *election_filters,Behavior.verdict==verdict) for verdict in ('pending','error'))).subquery()
    return s.scalar(select(eligible.c.host_id).outerjoin(
        live_counts,live_counts.c.host_id==eligible.c.host_id).outerjoin(
        HostTurn,HostTurn.host_id==eligible.c.host_id).group_by(
        eligible.c.host_id,live_counts.c.live_count,HostTurn.last_turn).order_by(
        func.coalesce(live_counts.c.live_count,0),func.coalesce(HostTurn.last_turn,0),
        func.min(eligible.c.first_seen),eligible.c.host_id).limit(1))


def _oldest_subject(s,host_id,signature,now):
    # Within the elected host, keep each verdict as an equality range so the
    # admission index can skip retained completed history and satisfy
    # oldest-first ordering; the oldest member of either range is the host's
    # oldest eligible pending/error candidate.
    filters=(Behavior.host_id==host_id,Behavior.approved==False,
        Behavior.id.not_in(select(Claim.subject)),ai_retry.eligible(signature,now))
    oldest=[]
    for verdict in ('pending','error'):
        candidate=select(Behavior.id,Behavior.first_seen).outerjoin(
            ai_retry.TriageRetry,ai_retry.TriageRetry.subject==Behavior.id).where(
            *filters,Behavior.verdict==verdict).order_by(Behavior.first_seen,Behavior.id).limit(1).subquery()
        oldest.append(select(candidate.c.id,candidate.c.first_seen))
    candidates=union_all(*oldest).subquery()
    # The selected row is loaded with fresh evidence under the host queue gate.
    return s.scalar(select(candidates.c.id).order_by(candidates.c.first_seen,candidates.c.id).limit(1))


def _free_hit(s,model,election_filters):
    """Oldest eligible subject, within a bounded rotating window, with an exact known-good hit.

    Used while a shared provider start gate is closed. The same pause, lifecycle,
    saturation, claim and retry filters as normal election apply. Each pass probes
    at most ``FREE_HIT_SCAN`` subjects. A pass without a hit records where it
    stopped, and the next pass resumes after that subject and wraps to the oldest,
    so a hit behind any number of older paid subjects is reached in a bounded
    number of passes (#1241). A hit restarts the next pass from the oldest.

    A candidate published since the cursor was recorded can turn subjects behind
    the cursor into exact hits ahead of newer ones. The following passes then
    sweep from the oldest subject up to the cursor, still ``FREE_HIT_SCAN`` probes
    per pass, before the rotation resumes after the cursor, so a newly reusable
    older subject is always claimed first (#1291). The cursor is never moved back,
    and another publication during the sweep restarts it from the oldest.
    """
    global _free_hit_cursor,_free_hit_candidates,_free_hit_sweep
    from . import known_good
    key=lambda row:(row.first_seen,row.id)

    def after(position):
        seen,subject=position
        if seen is None:
            return or_(Behavior.first_seen.is_not(None),
                and_(Behavior.first_seen.is_(None),Behavior.id>subject))
        return or_(Behavior.first_seen>seen,and_(Behavior.first_seen==seen,Behavior.id>subject))

    def window(*bounds,limit):
        ranges=[]
        for verdict in ('pending','error'):
            ranked=select(Behavior.id,Behavior.first_seen).outerjoin(
                ai_retry.TriageRetry,ai_retry.TriageRetry.subject==Behavior.id).where(
                *election_filters,*bounds,Behavior.verdict==verdict).order_by(
                    Behavior.first_seen,Behavior.id).limit(limit).subquery()
            ranges.append(select(ranked.c.id,ranked.c.first_seen))
        # Rank the narrow ranges together before fetching any full evidence.
        # Python keeps the existing cross-range tie break on both databases.
        selected=sorted(s.execute(union_all(*ranges)),key=key)[:limit]
        subjects=[row.id for row in selected]
        if not subjects:return []
        rows={row.id:row for row in s.scalars(select(Behavior).where(Behavior.id.in_(subjects)))}
        return [rows[subject] for subject in subjects if subject in rows]

    candidates=s.scalar(select(func.count()).select_from(known_good.Entry))
    cursor=_free_hit_cursor
    if cursor is not None and cursor[0] is None:cursor=None
    sweep=_free_hit_sweep if cursor is not None else None
    if (cursor is not None and _free_hit_candidates is not None
            and candidates>_free_hit_candidates):
        # Everything up to the cursor was probed against fewer candidates.
        sweep=(None,cursor)
    probe=[]
    swept_pass=sweep is not None
    if sweep is not None:
        swept,stop=sweep
        bounds=[or_(Behavior.first_seen.is_(None),~after(stop))]
        if swept is not None:bounds.append(after(swept))
        probe=window(*bounds,limit=FREE_HIT_SCAN)
        if len(probe)==FREE_HIT_SCAN and key(probe[-1])!=stop:
            sweep=(key(probe[-1]),stop)
        elif len(probe)==FREE_HIT_SCAN:
            sweep=None  # the full window ended exactly at the cursor
        else:
            # The sweep reached the cursor: the rotation resumes after it in the
            # same pass, without wrapping into the subjects just swept.
            sweep=None
            probe+=window(after(cursor),limit=FREE_HIT_SCAN-len(probe))
    elif cursor is None:
        probe=window(limit=FREE_HIT_SCAN)
    else:
        probe=window(after(cursor),limit=FREE_HIT_SCAN)
        if len(probe)<FREE_HIT_SCAN:
            # The queue end was reached: wrap to the oldest subjects not probed yet.
            probe+=window(or_(Behavior.first_seen.is_(None),~after(cursor)),limit=FREE_HIT_SCAN-len(probe))
    for row in probe:
        if known_good.exact_hit_available(s,row,model):
            _free_hit_cursor=_free_hit_candidates=_free_hit_sweep=None
            return row
    if swept_pass:
        # A sweep never rewinds the rotation cursor; once it reaches the cursor,
        # the rotation probes that followed in this pass advance it.
        rotated=[row for row in probe if row.first_seen is not None and key(row)>cursor]
        last=key(rotated[-1]) if rotated else cursor
    else:
        last=key(probe[-1]) if probe else None
    _free_hit_cursor=last
    _free_hit_sweep=sweep if last is not None else None
    _free_hit_candidates=candidates if last is not None else None
    return None


def _eligible_host_filters():
    return (
        Behavior.host_id.not_in(ai_policy.paused_ids()),
        Behavior.host_id.not_in(host_lifecycle.inactive_ids()),
    )


def _needs_admission_lock(s, now):
    """One read probes for possible work or recovery without selecting evidence."""
    pending = select(Behavior.id).where(
        Behavior.approved == False, Behavior.verdict.in_(('pending', 'error')),
        *_eligible_host_filters(),
    )
    expired = select(Claim.subject).where(Claim.expires <= now)
    runs = ai_runs.AIRun
    has_claim = select(Claim.subject).where(Claim.run_id == runs.id).exists()
    orphaned = select(runs.id).where(runs.purpose == 'triage', runs.state == 'running', ~has_claim)
    # An in-flight investigation can still have a pending or retry verdict.
    # Its claim already excludes it from election. Expiry is checked separately.
    unclaimed = pending.where(Behavior.id.not_in(select(Claim.subject)))
    return s.scalar(select(or_(unclaimed.exists(), expired.exists(), orphaned.exists())))


def acquire(owner=None):
    # Close the preflight snapshot before taking the distributed lock. A positive
    # answer only enters the normal election and recovery path in a fresh session.
    with Session() as s:
        if not _needs_admission_lock(s, time.time()):
            return None
    lock=Lock('ai-triage')
    lock_started=perf_counter()
    if not lock.acquire():return None
    lock_acquired = perf_counter()
    claim_lock_wait = lock_acquired - lock_started
    lease = None
    try:
        with Session() as s:
            now=time.time();reconcile(s,now);s.commit()
            from . import ai_connection_inventory as routes
            keys = ('config', 'openai_key', routes.ACTIVE_ROUTES_KEY)
            if owner is not None:
                from .worker_registry import control_key, record_key
                keys += (record_key(owner[0]), control_key(owner[0]))
            rows = s.scalars(select(Setting).where(Setting.key.in_(keys)))
            settings = {row.key: row for row in rows}
            cfg = config_from_setting(settings.get('config'))
            secret = settings.get('openai_key')
            if not cfg['ai_enabled'] or not cfg['ai_model'] or not secret:
                return None
            # One routed model per investigation (#1939): an unsendable route
            # (such as an unpriced override) admits nothing. Every later use,
            # including the claim signature the lease revalidates before each
            # provider call, binds this model.
            active = settings.get(routes.ACTIVE_ROUTES_KEY)
            model = ai_retry.triage_model(cfg, active.value if active else None)
            if not model:
                return None
            cfg = {**cfg, 'ai_model': model}
            if not owner_valid(s, owner, admission_settings=settings):
                return None
            if cfg['ai_control_mode']=='legacy' and _legacy_allowance_reached(s,cfg['ai_hourly_limit'],now):
                return None
            from . import ai_admission,ai_budget,known_good
            # A local exact cache hit needs no provider admission. Keep paid
            # work queued while any shared provider start gate is closed.
            free_only=bool(ai_admission.shared_start_waiting(s,now,settings=cfg)
                or ai_budget.waiting(s,now,settings=cfg))
            if free_only and s.scalar(select(known_good.Entry.fingerprint).where(
                    known_good.Entry.active.is_(True),known_good.Entry.model==cfg['ai_model'].strip()).limit(1)) is None:
                return None
            signature=ai_retry.configuration_signature(cfg['ai_model'],secret.value)
            # Active claims are globally bounded by worker capacity. Resolve
            # each occupied host's revisioned policy under this admission lock
            # so a settings change and the next claim cannot cross.
            live_counts=(select(Claim.host_id,func.count().label('live_count')).where(
                Claim.expires>now).group_by(Claim.host_id).subquery())
            occupancy=s.execute(select(live_counts.c.host_id,live_counts.c.live_count,Setting.key,Setting.value)
                .select_from(live_counts).outerjoin(Setting,Setting.key==ai_policy.PREFIX+live_counts.c.host_id)).all()
            saturated_hosts=[host_id for host_id,count,key,policy in occupancy
                if count>=ai_policy.investigation_limit_value(policy if key is not None else {})]
            election_filters=(Behavior.approved==False,*_eligible_host_filters(),
                Behavior.host_id.not_in(saturated_hosts),
                Behavior.id.not_in(select(Claim.subject)),ai_retry.eligible(signature,now))
            # At most two elections: the normal one, then, only when the elected
            # paid subject's own quote cannot fit a positive remaining balance,
            # one bounded exact-hit probe. A free hit spends nothing, so an
            # unfundable paid head must not hold it back (#1490).
            for _ in range(2):
                if free_only:
                    row=_free_hit(s,cfg['ai_model'],election_filters)
                    if not row:return None
                    subject=row.id;host_id=row.host_id
                else:
                    host_id=_elect_host(s,election_filters,live_counts,signature,now)
                    if not host_id:return None
                    subject=_oldest_subject(s,host_id,signature,now)
                    if subject is None:return None
                admitted=_admit(s,subject,host_id,cfg,secret,owner,signature,now,free_only,claim_lock_wait)
                if admitted is not _UNFUNDED:
                    # Only a real lease carries the measured lock hold time.
                    lease=admitted
                    return lease
                # The paid subject stays queued, untouched. Its host queue gate
                # is already released; any hit is rechecked under its own gate.
                s.rollback();free_only=True
                if s.scalar(select(known_good.Entry.fingerprint).where(
                        known_good.Entry.active.is_(True),known_good.Entry.model==cfg['ai_model'].strip()).limit(1)) is None:
                    return None
            return None
    finally:
        if lease is not None:
            lease.claim_lock_hold = perf_counter() - lock_acquired
        lock.release()


# Sentinel: the elected paid subject's own quote does not fit the remaining
# daily balance, which is still positive, and it has no exact hit.
_UNFUNDED=object()


def _subject_with_lifecycle(s, subject, host_id):
    return s.execute(
        select(Behavior, Host.id.label('managed_host_id'), Host.enabled, Host.deleted_at)
        .outerjoin(Host, Host.id == Behavior.host_id)
        .where(Behavior.id == subject, Behavior.host_id == host_id)
    ).one_or_none()


def _admission_subject(s, subject, host_id):
    """Read the candidate, its server lifecycle and its retry row together.

    Admission writes the retry row on every claim. Loading it here, under the
    host queue gate, saves `ai_retry.begin` a separate read (#2162). A missing
    row comes back as None, which the retry helpers treat as "no state yet".
    """
    return s.execute(
        select(Behavior, ai_retry.TriageRetry, Host.id.label('managed_host_id'), Host.enabled, Host.deleted_at)
        .outerjoin(Host, Host.id == Behavior.host_id)
        .outerjoin(ai_retry.TriageRetry, ai_retry.TriageRetry.subject == Behavior.id)
        .where(Behavior.id == subject, Behavior.host_id == host_id)
    ).one_or_none()


def _admit(s,subject,host_id,cfg,secret,owner,signature,now,free_only,claim_lock_wait):
    from . import ai_budget,ai_pricing,known_good
    # Approval writes use this host queue gate. Re-read after acquiring
    # it, including on MySQL repeatable-read connections.
    try:
        with host_lifecycle.activity([host_id],'queue'):
            s.rollback()
            # The candidate must still belong to the server whose queue we locked.
            selected = _admission_subject(s, subject, host_id)
            if selected is None:return None
            row = selected.Behavior
            retry = selected.TriageRetry
            if row.approved or row.verdict not in ('pending','error'):return None
            # Legacy/test behavior rows may predate a retained Host row;
            # only a present host can carry a lifecycle transition.
            if selected.managed_host_id is not None and not host_lifecycle.active(selected):return None
            if free_only:
                # Re-check under the host queue gate. A subsequent cache
                # miss still goes through paid admission at the provider boundary.
                if not known_good.exact_hit_available(s,row,cfg['ai_model']):return None
            elif cfg['ai_control_mode'] in ai_pricing.CAP_MODES:
                try:payload=ai.investigation_payload(row.evidence,cfg['ai_model'])
                except ai.AIError as error:
                    # This subject's own evidence cannot be shared (for
                    # example over the 64 KB limit). Record the outcome an
                    # uncapped attempt records instead of leaving it at the
                    # head of the queue, where it would stall every host.
                    # Nothing is reserved or sent.
                    retry=ai_retry.begin(s,row,signature,now,retry)
                    retry=ai_retry.failed(s,row,error,now,retry)
                    row.verdict='error';row.attempted=now
                    row.analysis='Investigation failed. '+retry.reason+' '+ai_runs.safe_error(error)
                    s.commit();return None
                # A subject whose own conservative reservation exceeds the
                # whole cap can never be admitted, even after a reset.
                # Block it with an explained reason instead of leaving it at
                # the head of the queue, where it would stall every host
                # (#1003). Nothing is reserved or sent; ordinary exhaustion
                # below still defers the whole fleet until the reset.
                # An exact known-good hit spends nothing, so neither refusal
                # holds it back (#1030).
                quote=ai_pricing.reservation(payload)
                cap=Decimal(str(cfg['ai_daily_cap_usd']))
                over=quote['ok'] and quote['amount_usd']>cap
                if ((over or ai_budget.waiting(s,now,quote=quote)) and
                    not known_good.exact_hit_available(s,row,cfg['ai_model'])):
                    if over:ai_retry.over_cap(s,row,signature,quote['amount_usd'],cap,retry);s.commit();return None
                    # Leave it queued and unchanged; the caller probes for a free hit.
                    return _UNFUNDED
            row.attempted=now;ai_retry.begin(s,row,signature,now,retry)
            run=ai_runs.AIRun(id=str(uuid.uuid4()),purpose='triage',model=cfg['ai_model'],host_id=host_id,subject=subject)
            s.add(run);s.add(ai_runs.AIRunHost(run_id=run.id,host_id=host_id))
            claim=Claim(subject=subject,host_id=host_id,token=str(uuid.uuid4()),worker_id=owner[0] if owner else 'process-'+str(os.getpid()),
                boot_id=owner[1] if owner else PROCESS_BOOT,run_id=run.id,revision=ai_assessments.lease_revision(row),
                configuration=signature,created=now,renewed=now,expires=now+LEASE_SECONDS)
            s.add(claim);record_turn(s,host_id);s.commit()
            work=SimpleNamespace(**{key:copy.deepcopy(getattr(row,key)) for key in ('id','host_id','evidence','verdict','analysis','approved','attempted','first_seen')})
            return Lease(claim,work,copy.deepcopy(cfg),copy.deepcopy(secret.value),owner,claim_lock_wait)
    except host_lifecycle.Inactive:return None


def _lease_read(lease, now):
    """The claim, with its subject and server lifecycle only while the claim is live.

    One statement replaces separate claim and subject reads (#2164). The
    behavior and host join matches only this lease's token, an unexpired claim
    and the lease's server, so a fenced lease loads no evidence or host fields.
    """
    live = and_(Behavior.id == Claim.subject, Behavior.host_id == lease.host_id,
                Claim.token == lease.token, Claim.expires > now)
    return (select(Claim, Behavior, Host.id.label('managed_host_id'), Host.enabled, Host.deleted_at)
            .outerjoin(Behavior, live).outerjoin(Host, Host.id == Behavior.host_id)
            .where(Claim.subject == lease.subject))


class Lease:
    def __init__(self,claim,work,cfg,secret,owner,claim_lock_wait):
        self.subject=claim.subject;self.token=claim.token;self.run_id=claim.run_id;self.host_id=claim.host_id
        self.work=work;self.cfg=cfg;self.secret=SimpleNamespace(value=secret);self.owner=owner
        self.claim_lock_wait=claim_lock_wait
        self.stopped=threading.Event();self.lost=threading.Event()

    def validate(self,s):
        if self.lost.is_set():raise Lost()
        selected=s.execute(_lease_read(self,time.time())).one_or_none()
        claim=selected.Claim if selected is not None else None
        if not claim or claim.token!=self.token or claim.expires<=time.time():
            self.lost.set();raise Lost()
        row=selected.Behavior
        if (not row or row.host_id!=self.host_id or ai_assessments.lease_revision(row)!=claim.revision or
            (selected.managed_host_id is not None and not host_lifecycle.active(selected))):
            self.lost.set();raise Lost()
        # The model, the credential and this worker's registration together.
        keys=('config','openai_key')
        if self.owner is not None:
            from .worker_registry import record_key
            keys+=(record_key(self.owner[0]),)
        settings={item.key:item for item in s.scalars(select(Setting).where(Setting.key.in_(keys)))}
        # Keep ai_retry.configuration the one definition of the claim signature.
        # The credential row loaded above is in this session's identity map, so
        # its lookup there issues no further statement.
        configuration=ai_retry.configuration(s,settings=config_from_setting(settings.get('config')))
        # Recheck expiry and the heartbeat fence after database I/O.
        if (self.lost.is_set() or claim.expires<=time.time() or configuration!=claim.configuration or
            not _lease_owner_valid(settings.get(keys[-1]) if self.owner is not None else None,self.owner)):
            self.lost.set();raise Lost()
        return claim,row

    def check(self):
        with Session() as s:self.validate(s)

    @contextmanager
    def mutation(self):
        with Lock('ai-triage'),host_lifecycle.activity([self.host_id],'queue'),Session() as s:
            claim,row=self.validate(s)
            yield s,row
            # Native JSON may normalize numeric representation on write. Bind
            # the actual stored row, not a stale ORM copy, without relaxing any
            # equality check or tolerating changed evidence on the next read.
            s.flush();s.refresh(row)
            claim.revision=ai_assessments.lease_revision(row);s.commit()

    @contextmanager
    def own_mutation(self):
        """Mutate only this lease's own subject without the fleet admission lock.

        For writes confined to this claimed subject's row (no shared trust,
        known-good, notification or budget state). The first statement fences
        this lease's own live claim: a conditional ``UPDATE`` matching the
        same subject and token at least ``RELEASE_MARGIN_SECONDS`` from expiry.
        That holds the claim row (MySQL row lock, SQLite write lock) until the
        commit, so recovery under ``ai-triage`` (``expires <= now``) and
        ``abandon_owner`` fencing serialize against it as they did against the
        lock. Every ``validate`` check then runs on current state and the new
        revision commits with the change. A fenced, replaced or near-expiry
        claim falls back to the locked ``mutation`` before the body runs.
        """
        with host_lifecycle.activity([self.host_id],'queue'),Session() as s:
            if self.lost.is_set():raise Lost()
            now=time.time()
            fenced=s.execute(update(Claim).where(Claim.subject==self.subject,Claim.token==self.token,
                Claim.expires>now+RELEASE_MARGIN_SECONDS).values(renewed=Claim.renewed)
                .execution_options(synchronize_session=False)).rowcount
            if fenced==1:
                claim,row=self.validate(s)
                yield s,row
                s.flush();s.refresh(row)
                claim.revision=ai_assessments.lease_revision(row);s.commit()
                return
            s.rollback()
        with self.mutation() as (s,row):yield s,row

    def renew(self):
        if self._renew_live():return
        lock=Lock('ai-triage')
        if not lock.acquire(False):return
        try:
            with Session() as s:
                claim,_=self.validate(s);claim.renewed=time.time();claim.expires=claim.renewed+LEASE_SECONDS;s.commit()
        finally:lock.release()

    def _renew_live(self):
        """Extend this lease's own live claim without the fleet admission lock.

        Every ``validate`` check still runs first and marks the lease lost on
        failure. The update matches only a claim that still carries this
        token and is at least ``RELEASE_MARGIN_SECONDS`` from expiry, which
        recovery under ``ai-triage`` (``expires <= now``) never selects, and
        it writes only ``renewed``/``expires`` so a revision committed by a
        concurrent ``mutation`` is kept. A fenced, replaced or near-expiry
        claim falls back to the locked path.
        """
        with Session() as s:
            self.validate(s)
            now=time.time()
            renewed=s.execute(update(Claim).where(Claim.subject==self.subject,Claim.token==self.token,
                Claim.expires>now+RELEASE_MARGIN_SECONDS).values(renewed=now,expires=now+LEASE_SECONDS)
                .execution_options(synchronize_session=False)).rowcount
            s.commit()
        return renewed==1

    def heartbeat(self):
        while not self.stopped.wait(RENEW_SECONDS):
            try:self.renew()
            except Exception:self.lost.set();return

    def __enter__(self):
        self.context=current.set(self)
        self.thread=threading.Thread(target=self.heartbeat,name='triage-lease',daemon=True);self.thread.start()
        return self

    def __exit__(self,*args):
        self.stopped.set();self.thread.join();current.reset(self.context)
        if not self.lost.is_set() and self._release_live():return
        with Lock('ai-triage'),Session() as s:
            claim=s.get(Claim,self.subject)
            if claim and claim.token==self.token:
                if self.lost.is_set():interrupt(s,self.run_id)
                s.delete(claim);s.commit()


    def _release_live(self):
        """Delete this lease's own live claim without the fleet admission lock.

        Recovery under ``ai-triage`` only touches claims with
        ``expires <= now``. Deleting only a claim that still carries this
        token and is at least ``RELEASE_MARGIN_SECONDS`` from expiry can never
        race it. Anything else (replaced, recovered or near-expiry) falls back
        to the locked path, which keeps the existing interrupt behavior.
        """
        with Session() as s:
            deleted=s.execute(delete(Claim).where(Claim.subject==self.subject,Claim.token==self.token,
                Claim.expires>time.time()+RELEASE_MARGIN_SECONDS)).rowcount
            s.commit()
        return deleted==1


def check_current():
    lease=current.get()
    if lease:lease.check()
