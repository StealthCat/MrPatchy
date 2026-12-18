"""Durable shared daily AI spend reservations, independent of diagnostic pruning."""
from contextlib import contextmanager
from datetime import datetime, time as day_time, timedelta, timezone
from decimal import Decimal, InvalidOperation
import hashlib
import time
import uuid
from time import perf_counter
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import String, Text, Double, LargeBinary, Numeric, and_, case, cast, func, or_, select, update
from sqlalchemy.orm import Mapped, mapped_column

from .coordination import Lock
from .db import Base, Session, config
from . import ai_pricing


class BudgetEntry(Base):
    __tablename__='ai_budget_entries'
    id: Mapped[str]=mapped_column(String(36),primary_key=True)
    run_id: Mapped[str]=mapped_column(String(36),default='',index=True)
    call_id: Mapped[str]=mapped_column(String(36),default='')
    created: Mapped[float]=mapped_column(Double,default=time.time,index=True)
    updated: Mapped[float]=mapped_column(Double,default=time.time)
    reset_at: Mapped[float]=mapped_column(Double,index=True)
    timezone: Mapped[str]=mapped_column(String(64))
    model: Mapped[str]=mapped_column(String(100))
    status: Mapped[str]=mapped_column(String(20),default='reserved')
    reservation_usd: Mapped[Decimal]=mapped_column(Numeric(18,6))
    actual_usd: Mapped[Decimal|None]=mapped_column(Numeric(18,9),nullable=True)
    pricing_version: Mapped[str]=mapped_column(String(30))
    pricing_source: Mapped[str]=mapped_column(String(200))
    reason: Mapped[str]=mapped_column(Text,default='Reserved before provider transmission.')


def valid_timezone(value):
    if not isinstance(value,str) or not 1<=len(value)<=64:return False
    try:ZoneInfo(value);return True
    except (ZoneInfoNotFoundError,ValueError):return False


def _window(now, name):
    zone=ZoneInfo(name)
    local=datetime.fromtimestamp(now,timezone.utc).astimezone(zone)
    start=datetime.combine(local.date(),day_time.min,tzinfo=zone).timestamp()
    reset=datetime.combine(local.date()+timedelta(days=1),day_time.min,tzinfo=zone).timestamp()
    return start,reset


def _money(value):
    value=Decimal(value or 0)
    rendered=format(value,'f')
    if '.' in rendered:rendered=rendered.rstrip('0').rstrip('.')
    return rendered if rendered and rendered!='-0' else '0'


def _aggregate(session,value):
    """Return an exact SQL aggregate without materializing ledger entries."""
    return (func.mrpatchy_money_sum(value,type_=String) if session.get_bind().dialect.name=='sqlite'
        else func.sum(value,type_=Numeric(38,9)))


def _window_start(reset_at,name):
    try:
        zone=ZoneInfo(name)
        reset_date=datetime.fromtimestamp(reset_at,timezone.utc).astimezone(zone).date()
        return datetime.combine(reset_date-timedelta(days=1),day_time.min,tzinfo=zone).timestamp()
    except (ZoneInfoNotFoundError,ValueError,OverflowError,OSError):
        # Keep a malformed retained group visible without inventing its local boundary.
        return None


def _state(session,cfg,now,*,include_reconciliation=False):
    mode=cfg['ai_control_mode'];enabled=mode in ai_pricing.CAP_MODES
    name=cfg['ai_budget_timezone'];start,reset=_window(now,name)
    groups={key:Decimal(0) for key in ('reserved','sent','settled','uncertain')};counted=Decimal(0)
    unreconciled_count=0
    oldest_reservation=None
    overlapping=False
    if enabled:
        # SQLite's exact aggregate preserves the previous nine-place Numeric reader;
        # MySQL performs the sum in native DECIMAL without a float intermediate.
        amount=case((and_(BudgetEntry.status=='settled',BudgetEntry.actual_usd.is_not(None)),BudgetEntry.actual_usd),else_=BudgetEntry.reservation_usd)
        # A row also counts while the window it was admitted under (its own reset_at) is still
        # open, so changing the reset timezone cannot hand back spend from that window.
        query=select(_aggregate(session,amount)).where(or_(and_(BudgetEntry.created>=start,BudgetEntry.created<reset),
            and_(BudgetEntry.reset_at>now,BudgetEntry.created<=now)),BudgetEntry.status!='released')
        if include_reconciliation:
            bucket=case((BudgetEntry.status.in_(tuple(groups)),BudgetEntry.status),else_='other')
            # Carryover is a subset of the counted rows. Computing it in this query
            # keeps the reset guidance on the same snapshot as the displayed spend.
            detail=query.add_columns(bucket,func.count(),func.min(BudgetEntry.created),
                func.max(case((_survives_reset(now,reset,amount),1),else_=0))).group_by(bucket)
            for value,key,call_count,oldest,survives_reset in session.execute(detail):
                total=Decimal(value or 0);counted+=total
                if key in groups:groups[key]=total
                overlapping=overlapping or bool(survives_reset)
                if key in ('sent','uncertain'):
                    unreconciled_count+=call_count
                    if oldest is not None and (oldest_reservation is None or oldest<oldest_reservation):
                        oldest_reservation=oldest
        else:
            # Callers using only the counted total can skip grouping the ledger.
            counted=Decimal(session.execute(query).scalar_one() or 0)
    # Settled rows count actual cost; every other unreleased row, including an unrecognized
    # status, counts its safe ceiling so unknown durable state never becomes zero spend.
    cap=Decimal(str(cfg['ai_daily_cap_usd']))
    return enabled,name,start,reset,groups,counted,cap,(unreconciled_count,oldest_reservation,overlapping)


def waiting(session,now,payload=None,*,settings=None,quote=None):
    """Read current headroom, optionally using the caller's preflight quote.

    Only the final atomic reserve prices and authorizes an outbound request.
    """
    if settings is None:settings=config(session)
    enabled,_name,_start,reset,_groups,counted,cap,_reconciliation=_state(session,settings,now)
    if not enabled:return 0
    if counted>=cap:return reset
    if quote is None and payload is not None:
        quote=ai_pricing.reservation(payload)
    if quote is not None and (not quote['ok'] or counted+quote['amount_usd']>cap):
        return reset
    return 0


@contextmanager
def _timed_budget_lock(operation):
    from . import ai_runs

    started = perf_counter()
    acquired = None
    outcome = 'error'
    try:
        with Lock('ai-shared-budget'):
            acquired = perf_counter()
            yield
        outcome = 'complete'
    finally:
        finished = perf_counter()
        wait_stage = f'budget_{operation}_lock_wait'
        # Timing may flush a diagnostic batch. Keep that write outside the ledger lock.
        if acquired is None:
            ai_runs.timing(wait_stage, finished - started, 'error')
        else:
            ai_runs.timing(wait_stage, acquired - started)
            ai_runs.timing(f'budget_{operation}_lock_hold', finished - acquired, outcome)


# Only the structured requests made by the corresponding feature are eligible.
_SCHEMA_ROUTES = {
    'process_investigation': ('triage_first', 'triage_followup'),
    'security_plan': ('incident_plan',),
    'startup_plan': ('startup_plan',),
    'update_importance': ('update_scoring',),
    'release_configuration': ('release_configuration',),
}


def unpriced_override(session, quote, payload):
    """Only explicitly activated routes can run without a dollar estimate."""
    model = quote.get('unpriced_model')
    if not model:
        return False
    text = payload.get('text')
    fmt = text.get('format') if isinstance(text, dict) else None
    if not isinstance(fmt, dict) or fmt.get('type') != 'json_schema':
        return False
    features = _SCHEMA_ROUTES.get(fmt.get('name')) if isinstance(fmt.get('name'), str) else None
    if not features:
        return False
    from . import ai_connection_inventory as routes
    active = routes.active_routes(session)
    overrides = active.get('overrides') or {}
    return any(overrides.get(key) == model and key not in active.get('disabled', ())
               for key in features)


def reserve(payload):
    """Atomically retain a conservative per-call amount before rate admission."""
    from .ai import AIError
    with Session() as session:
        if config(session)['ai_control_mode'] not in ai_pricing.CAP_MODES:
            return None
    # The input bound depends only on this payload, so measure it before waiting:
    # serializing large evidence no longer extends the fleet-wide hold (#2183).
    ceiling=ai_pricing.input_ceiling(payload)

    with _timed_budget_lock('reserve'):
        # Read again after waiting: the preflight does not authorize a capped reservation.
        with Session() as session:
            cfg=config(session)
            if cfg['ai_control_mode'] not in ai_pricing.CAP_MODES:return None
            # Bind this call's price snapshot at admission, under the budget lock:
            # a confirmation that completed while this call waited is used (#1488 review).
            # It is read through this session, so the hold opens no second connection.
            ai_pricing.pin_call_catalog(session=session)
            with ai_pricing.measured_input(payload,ceiling):
                quote=ai_pricing.reservation(payload)
            unpriced = unpriced_override(session, quote, payload)
            if not quote['ok'] and not unpriced:
                raise AIError(quote['reason']+' Capped AI admission was blocked; no provider request was sent.')
            now=time.time();enabled,name,start,reset,groups,counted,cap,_reconciliation=_state(session,cfg,now)
            # Preserve the shared stop when known charges already exhausted the cap.
            # Never write a zero-dollar estimate for an unpriced request.
            if unpriced and counted < cap:
                return None
            amount = None if unpriced else quote['amount_usd']
            if unpriced or counted+amount>cap:
                error=AIError('The configured daily AI spend cap has no remaining safe reservation. No provider request was sent.',
                    policy_wait=True,retry_after=max(0,reset-now))
                # Persist the reset observed at admission even if the caller records the wait later.
                error.budget_wait_until=reset
                # A quote above the whole cap can never fit in any window (#2730). Callers
                # that can block the subject read this; the wait itself is unchanged.
                error.cap_exceeded=(amount,cap) if amount is not None and amount>cap else None
                # A quote within the cap waits only for headroom (#2733); callers may explain it.
                error.headroom_wait=None if amount is None or amount>cap else dict(
                    quote=amount,remaining=max(cap-counted,Decimal(0)),cap=cap,timezone=name,reset=reset)
                raise error
            from . import ai_runs
            row=BudgetEntry(id=str(uuid.uuid4()),run_id=ai_runs.active.get() or '',created=now,updated=now,
                reset_at=reset,timezone=name,model=quote['model'],reservation_usd=amount,
                pricing_version=quote['pricing_version'],pricing_source=quote['pricing_source'])
            session.add(row);session.commit();return row.id


# reserve() holds the fleet ai-shared-budget lock while it reads the counted daily
# total and inserts against it. Only a transition that can RAISE that total could
# make a concurrent reserve() over-admit. These transitions cannot, so they skip
# the lock, which would otherwise add a wait behind every reserve() and, on MySQL,
# a lock connection to each provider call:
# - reserved -> sent and sent -> uncertain keep counting the full reservation (#2171);
# - release_unsent removes a row from the counted total (#2176);
# - reconcile to uncertain keeps the full reservation, and reconcile to settled with
#   an actual cost no greater than the row's write-once reservation_usd can only
#   lower the row's counted amount (#2176).
# A racing reserve() therefore sees the old (higher or equal) total or the new one.
# Each transition is one exact-status UPDATE by primary key, so the row write
# orders it against the others. A settlement above the reservation raises the
# total and keeps the lock.


def mark_sent(identifier,call_id):
    if not identifier:return
    with Session() as session:
        ledger = BudgetEntry.__table__
        # Preserve the exact Python status check with MySQL's case-insensitive text collation.
        status = ledger.c.status
        if session.get_bind().dialect.name == 'mysql':
            reserved = cast(status, LargeBinary) == b'reserved'
        else:
            reserved = status.collate('BINARY') == 'reserved'
        changed = session.execute(
            update(ledger).where(
                ledger.c.id == identifier,
                reserved,
            ).values(
                status='sent',
                call_id=call_id or '',
                updated=time.time(),
                reason='Provider transmission began; the reserved ceiling remains counted until reconciliation.',
            )
        )
        if changed.rowcount != 1:
            raise RuntimeError('AI budget reservation changed before provider transmission')
        session.commit()


def release_unsent(identifier,reason,*,pool_timeout_call_id=None):
    """Release before transmission, or after a matching pool acquisition failure."""
    if not identifier:return
    ledger = BudgetEntry.__table__
    expected = [(ledger.c.status, 'reserved')]
    if pool_timeout_call_id is not None:
        if not isinstance(pool_timeout_call_id, str):
            return
        expected = [(ledger.c.status, 'sent'), (ledger.c.call_id, pool_timeout_call_id)]
    # Only lowers the counted total: no fleet budget lock (see above).
    with Session() as session:
        # Preserve Python's exact comparisons for both status and receipt.
        if session.get_bind().dialect.name in ('mysql', 'mariadb'):
            matches = [cast(column, LargeBinary) == value.encode('utf-8') for column, value in expected]
        else:
            matches = [column.collate('BINARY') == value for column, value in expected]
        result = session.execute(ledger.update().where(ledger.c.id == identifier, *matches).values(
            status='released', updated=time.time(), reason=str(reason)[:500],
        ))
        if result.rowcount == 1:
            session.commit()


def reconcile(identifier,values):
    if not identifier:return
    pricing = values.get('pricing')
    actual = None
    if values.get('status') == 'estimated' and isinstance(pricing, dict):
        try:
            actual = Decimal(str(pricing.get('estimated_usd')))
        except (InvalidOperation, TypeError, ValueError):
            pass
    if actual is not None and actual.is_finite() and 0 <= actual <= Decimal('1000000'):
        settlement = dict(status='settled', actual_usd=actual,
            reason='Reconciled to provider-reported usage using the retained public price snapshot; not an invoice.')
    else:
        settlement = dict(status='uncertain',
            reason=str(values.get('reason') or 'Provider usage or pricing was unavailable; the full reservation remains counted.')[:500])
    if settlement['status'] == 'uncertain':
        # Counted-total neutral: no fleet budget lock (see above).
        _settle(identifier, settlement)
        return
    # Settle at or below the row's write-once reservation without the lock: one
    # guarded UPDATE that can only lower the counted total (see above). A row it
    # does not match (above the reservation, ineligible or missing) takes the
    # locked path, which keeps the previous single-UPDATE behaviour.
    if _settle(identifier, settlement, at_most_reservation=actual):
        return
    with _timed_budget_lock('reconcile'):
        _settle(identifier, settlement)


def _settle(identifier, settlement, *, at_most_reservation=None):
    ledger = BudgetEntry.__table__
    with Session() as session:
        # Match the stored state exactly, including on MySQL's default collation.
        state = ledger.c.status
        if session.get_bind().dialect.name in ('mysql', 'mariadb'):
            eligible = cast(state, LargeBinary).in_((b'sent', b'uncertain'))
        else:
            eligible = state.collate('BINARY').in_(('sent', 'uncertain'))
        conditions = [ledger.c.id == identifier, eligible]
        if at_most_reservation is not None:
            # Compare with the value the actual_usd column stores, as an exact
            # DECIMAL on MySQL rather than a string or float coercion.
            conditions.append(ledger.c.reservation_usd >= cast(at_most_reservation, ledger.c.actual_usd.type))
        result = session.execute(ledger.update().where(*conditions).values(
            **settlement, updated=time.time(),
        ))
        if result.rowcount == 1:
            session.commit()
            return True
        return False


def mark_uncertain(identifier,reason):
    if not identifier:return
    ledger = BudgetEntry.__table__
    # Counted-total neutral: no fleet budget lock (see above).
    with Session() as session:
        state = ledger.c.status
        # Only an exact sent state can transition, even on MySQL's default collation.
        if session.get_bind().dialect.name in ('mysql', 'mariadb'):
            sent = cast(state, LargeBinary) == b'sent'
        else:
            sent = state.collate('BINARY') == 'sent'
        result = session.execute(ledger.update().where(ledger.c.id == identifier, sent).values(
            status='uncertain', updated=time.time(), reason=str(reason)[:500],
        ))
        if result.rowcount == 1:
            session.commit()


def _survives_reset(now,reset,amount):
    """Match observed positive spend whose original window outlives this reset."""
    return and_(BudgetEntry.created<=now,BudgetEntry.reset_at>reset,amount>0)


def status(session, now=None, *, settings=None):
    now = time.time() if now is None else now
    cfg = config(session) if settings is None else settings
    enabled,name,start,reset,groups,counted,cap,reconciliation=_state(session,cfg,now,include_reconciliation=True)
    unreconciled_count,oldest,overlapping=reconciliation
    # A transmitted call without a receipt is already uncertain, including after
    # another controller/worker observes it following a restart.
    uncertain=groups['sent']+groups['uncertain'];reserved=groups['reserved'];settled=groups['settled']
    return {'mode':cfg['ai_control_mode'],'enabled':enabled,'timezone':name,'cap_usd':_money(cap),
        'counted_usd':_money(counted),'settled_usd':_money(settled),'reserved_usd':_money(reserved),
        'uncertain_usd':_money(uncertain),'sent_usd':_money(groups['sent']),
        'uncertain_outcome_usd':_money(groups['uncertain']),'remaining_usd':_money(max(Decimal(0),cap-counted)),
        'unreconciled_call_count':unreconciled_count,'oldest_unreconciled_reservation_at':oldest,
        'next_reset':reset if enabled else None,'next_reset_authoritative':enabled and not overlapping,
        'pricing_catalog':(catalog:=ai_pricing.catalog_status(now)),
        'pricing_version':catalog['version'],'pricing_source':catalog['source']}


DAILY_CAP_NOTIFICATION=dict(source='ai-budget',kind='daily-cap',subject_type='daily-cap',subject_id='shared-daily-ai-spend')
DAILY_CAP_WARNING_NOTIFICATION=dict(source='ai-budget',kind='daily-cap-warning',subject_type='daily-cap',subject_id='shared-daily-ai-spend')
UNCERTAIN_CHARGE_NOTIFICATION=dict(source='ai-budget',kind='uncertain-charge',subject_type='daily-cap',subject_id='shared-daily-ai-spend')
# Default advance-warning percent of the cap. Administrators can change it with
# `ai_daily_cap_warning_percent` (0 turns the warning off, #810).
DAILY_CAP_WARNING_DEFAULT_PERCENT=80
DAILY_CAP_WARNING_FRACTION=Decimal(DAILY_CAP_WARNING_DEFAULT_PERCENT)/100


def warning_percent(cfg):
    """Return the configured advance-warning percent, or 0 when it is off.

    A stored value outside 0-99 or of the wrong type (for example a hand-edited
    row) falls back to the documented default rather than silencing the warning.
    """
    value=cfg.get('ai_daily_cap_warning_percent',DAILY_CAP_WARNING_DEFAULT_PERCENT)
    if isinstance(value,bool) or not isinstance(value,int) or not 0<=value<=99:
        return DAILY_CAP_WARNING_DEFAULT_PERCENT
    return value


def _resolve_notification(session,notices,spec,reason,now):
    from . import notifications
    stored=notices.get(spec['kind'])
    if stored is not None and (stored[1] is None or stored[1].lifecycle!='resolved'):
        notifications.publish(session,**spec,subject_revision='resolved',severity='info',reason=reason,
            deep_link='#settings/ai/limits',minimum_role='admin',lifecycle='resolved',now=now)


def _publish_uncertain_charge_notification(session, notices, active, now):
    from . import notifications

    if active:
        notifications.publish(session, **UNCERTAIN_CHARGE_NOTIFICATION,
            subject_revision='retained-uncertain', severity='low', deep_link='#settings/ai/limits',
            minimum_role='admin', now=now,
            reason='An AI provider call ended without a confirmed charge. Its reserved amount is still counted '
                   'toward the daily cap. Review uncertain charges in AI Settings. Counted spend is a local estimate.')
    else:
        _resolve_notification(session, notices, UNCERTAIN_CHARGE_NOTIFICATION,
            'The daily cap no longer has both a counted uncertain charge and remaining headroom. '
            'AI Settings shows the current budget.', now)


def publish_cap_notification(session,cfg,now):
    """Publish admin attention while the current capped window has no remaining spend.

    A separate advance warning is active while counted spend is at least the
    configured warning percent of the cap (default 80, 0 turns it off) but below
    it, and resolves once the cap is reached so only the exhausted notification
    remains active.

    The revision is bound to the budget window (timezone and reset) and cap. The
    warning records counted and remaining amounts when it is raised and is not
    republished while active for the same window and cap, so further
    reservations or reconciliation in that window do not create new revisions.
    This reads the same conservative total that admission uses but neither
    reserves, releases nor authorizes anything. It runs in the
    caller's transaction and adds no SMTP/webhook alert.
    """
    from . import notifications
    from .notifications import NotificationEvent, NotificationRevision
    # Check all three cap notices in one read even when AI or the cap has been disabled:
    # an existing notice still needs to resolve, but an absent notice needs no write.
    cap_kinds=(DAILY_CAP_NOTIFICATION['kind'],DAILY_CAP_WARNING_NOTIFICATION['kind'],
        UNCERTAIN_CHARGE_NOTIFICATION['kind'])
    existing=session.execute(select(NotificationEvent,NotificationRevision).outerjoin(
        NotificationRevision,and_(NotificationRevision.event_id==NotificationEvent.id,
            NotificationRevision.revision==NotificationEvent.revision)).where(
        NotificationEvent.source==DAILY_CAP_NOTIFICATION['source'],
        NotificationEvent.subject_type==DAILY_CAP_NOTIFICATION['subject_type'],
        NotificationEvent.subject_id==DAILY_CAP_NOTIFICATION['subject_id'],
        NotificationEvent.host_id=='',NotificationEvent.kind.in_(cap_kinds)))
    notices={event.kind:(event,current) for event,current in existing}
    capped=bool(cfg.get('ai_enabled')) and cfg['ai_control_mode'] in ai_pricing.CAP_MODES
    warning=False
    uncertain_charge = False
    if capped:
        _enabled,name,_start,reset,groups,counted,cap,_reconciliation=_state(
            session,cfg,now,include_reconciliation=True)
        # Sent reservations may still complete normally. Exhaustion already has its own notice.
        uncertain_charge = groups['uncertain'] > 0 and counted < cap
        reset_text=datetime.fromtimestamp(reset,timezone.utc).isoformat().replace('+00:00','Z')
        percent=warning_percent(cfg)
        if percent and counted<cap and counted>=cap*Decimal(percent)/100:
            # Advance warning only: admission is unchanged and still decides each call.
            warning=True
            subject_revision='nearing:'+name+':'+repr(float(reset))+':'+_money(cap)
            # The default keeps the pre-#810 fingerprint so upgrading does not
            # republish an active warning; another threshold is a new observation.
            if percent!=DAILY_CAP_WARNING_DEFAULT_PERCENT:subject_revision+=':threshold:'+str(percent)
            _event,current=notices.get(DAILY_CAP_WARNING_NOTIFICATION['kind'],(None,None))
            # The amounts are captured when spend first crosses the threshold for this
            # window and cap. The reason is part of the revision fingerprint, so an
            # active warning for the same window and cap is left unchanged rather than
            # republished with live amounts; Settings shows current totals.
            if current is None or current.lifecycle!='active' or current.subject_revision!=subject_revision:
                remaining=max(cap-counted,Decimal(0))
                message=('Counted AI spend reached $'+_money(counted)+' of the shared daily cap of $'+_money(cap)+
                    ' ('+name+' day), at least '+str(percent)+'% of the cap, leaving $'+
                    _money(remaining)+' before the reset at '+reset_text+'. These amounts were recorded when the '
                    'warning was raised; Settings shows current totals. When a call\'s conservative reservation no longer fits, new paid AI work, including triage, scoring '
                    'and plans, is deferred, not discarded. Review the cap or mode in Settings if that is not intended. Counted spend '
                    'conservatively includes reserved and uncertain charges; it is a local estimate, not a provider invoice.')
                notifications.publish(session,**DAILY_CAP_WARNING_NOTIFICATION,
                    subject_revision=subject_revision,
                    severity='low',reason=message,deep_link='#settings/ai/limits',minimum_role='admin',now=now)
    _publish_uncertain_charge_notification(session, notices, uncertain_charge, now)
    if not warning:
        _resolve_notification(session,notices,DAILY_CAP_WARNING_NOTIFICATION,
            'Shared daily AI spend is no longer approaching the cap: the window reset, the cap, mode or warning threshold '
            'changed, AI was disabled, or the cap was reached and its own notification applies.',now)
    if capped:
        if counted>=cap:
            message=('The shared daily AI spend cap of $'+_money(cap)+' ('+name+' day) has no remaining safe reservation. '
                'Queued paid triage, scoring and plans wait for available budget. Recheck the budget at '+reset_text+'. '
                'Spend from an earlier budget window can still count after this time. '
                'Counted spend is a local estimate that includes reserved and uncertain charges. Provider invoices can differ.')
            notifications.publish(session,**DAILY_CAP_NOTIFICATION,
                subject_revision='exhausted:'+name+':'+repr(float(reset))+':'+_money(cap),
                severity='medium',reason=message,deep_link='#settings/ai/limits',minimum_role='admin',now=now)
            return True
    _resolve_notification(session,notices,DAILY_CAP_NOTIFICATION,
        'The shared daily AI spend cap no longer blocks new paid AI work.',now)
    return False


UNPRICED_MODEL_NOTIFICATION=dict(source='ai-budget',kind='unpriced-model',subject_type='pricing-model',subject_id='saved-ai-model')


def publish_unpriced_model_notification(session,cfg,now):
    """Publish admin attention while capped admission cannot price the saved model.

    The revision is bound to the catalog version and a digest of the saved model
    ID, never to counts or times, so repeated collection publishes nothing new.
    An invalid or expired catalog is left to the separate pricing-catalog alert
    and neither publishes nor resolves this event. Read-only: it never reserves,
    releases or authorizes spend and adds no SMTP/webhook alert.
    """
    from . import notifications
    from .notifications import NotificationEvent, NotificationRevision
    model=cfg.get('ai_model') or ''
    if cfg.get('ai_enabled') and model and cfg['ai_control_mode'] in ai_pricing.CAP_MODES:
        result=ai_pricing.model_status(model,now)
        if not result['ok'] and result['code']=='catalog':return False
        if not result['ok']:
            name=('model '+result['model']) if result['model'] else 'model ID'
            message=('Capped AI admission cannot price the saved '+name+': it is not in the current public-price catalog '+
                result['version']+'. Every paid AI call, including triage, scoring and plans, is refused before sending '
                'while a daily spend cap applies. Choose a catalogued model or change the AI control mode in Settings. '
                'No provider request is sent and no spend is reserved.')
            notifications.publish(session,**UNPRICED_MODEL_NOTIFICATION,
                subject_revision='unpriced:'+result['version']+':model-sha256:'+hashlib.sha256(model.encode('utf-8')).hexdigest(),
                severity='high',reason=message,deep_link='#settings/ai/limits',minimum_role='admin',now=now)
            return True
    event=session.scalar(select(NotificationEvent).where(*(getattr(NotificationEvent,key)==value
        for key,value in UNPRICED_MODEL_NOTIFICATION.items())))
    if event is not None:
        current=session.get(NotificationRevision,(event.id,event.revision))
        if current is None or current.lifecycle!='resolved':
            notifications.publish(session,**UNPRICED_MODEL_NOTIFICATION,subject_revision='resolved',
                severity='info',reason='Capped AI admission no longer refuses calls because the saved model is unpriced.',
                deep_link='#settings/ai/limits',minimum_role='admin',lifecycle='resolved',now=now)
    return False


def history(session,days=30,now=None,*,timezone_name=None):
    """Return bounded aggregate spend windows from the retained accounting ledger."""
    if isinstance(days,bool) or not isinstance(days,int) or not 1<=days<=90:
        raise ValueError('AI spend history must cover 1 to 90 days')
    now=time.time() if now is None else now
    cutoff=now-days*86400
    # Four persisted reset/timezone combinations per requested day keeps configuration
    # churn bounded while still surfacing it. The explicit flag prevents silent omission.
    max_windows=min(360,days*4)
    amount=case((and_(BudgetEntry.status=='settled',BudgetEntry.actual_usd.is_not(None)),BudgetEntry.actual_usd),
        else_=BudgetEntry.reservation_usd)
    zero=Decimal(0)
    def bucket(*statuses):
        return _aggregate(session,case((BudgetEntry.status.in_(statuses),amount),else_=zero))
    recognized=('reserved','sent','settled','uncertain')
    other=_aggregate(session,case((~BudgetEntry.status.in_(recognized),amount),else_=zero))
    filters=[BudgetEntry.reset_at>cutoff,BudgetEntry.created<=now,BudgetEntry.status!='released']
    if timezone_name is not None:
        # Compare encoded bytes so MySQL's text collation cannot fold case.
        filters.append(func.hex(BudgetEntry.timezone)==timezone_name.encode('utf-8').hex().upper())
    query=(select(BudgetEntry.timezone,BudgetEntry.reset_at,func.count(BudgetEntry.id).label('call_count'),
        bucket('settled').label('settled_usd'),bucket('reserved').label('reserved_usd'),
        bucket('sent').label('sent_usd'),bucket('uncertain').label('uncertain_usd'),
        other.label('other_usd'),_aggregate(session,amount).label('counted_usd'))
        .where(*filters)
        .group_by(BudgetEntry.timezone,BudgetEntry.reset_at)
        .order_by(BudgetEntry.reset_at.desc(),BudgetEntry.timezone.asc()).limit(max_windows+1))
    rows=session.execute(query).mappings().all()
    truncated=len(rows)>max_windows
    windows=[]
    for row in rows[:max_windows]:
        windows.append({'timezone':row['timezone'],'window_start':_window_start(row['reset_at'],row['timezone']),
            'reset_at':row['reset_at'],'call_count':row['call_count'],'settled_usd':_money(row['settled_usd']),
            'reserved_usd':_money(row['reserved_usd']),'sent_usd':_money(row['sent_usd']),
            'uncertain_usd':_money(row['uncertain_usd']),'other_usd':_money(row['other_usd']),
            'counted_usd':_money(row['counted_usd'])})
    return {'days':days,'generated_at':now,'cutoff':cutoff,'max_windows':max_windows,
        'truncated':truncated,'windows':windows}


# Fixed activity codes for the current-window breakdown. They mirror the purposes
# ai_runs.track() records; anything else retained in run history is "other".
SPEND_PURPOSES=('triage','update_scoring','security_plan','release_configuration','connection_test')
SPEND_PURPOSE_ORDER=SPEND_PURPOSES+('other','unattributed')
SPEND_PURPOSE_LIMITATIONS=[
    'Amounts are local public-price estimates and conservative reservations, not provider invoices.',
    'Attribution follows each call\'s link to retained AI run history. Calls whose run was pruned or '
    'that had no run are counted under "Not attributed" and are never guessed.',
]


def by_purpose(session,now=None):
    """Split the spend capped admission currently counts by AI activity.

    Read-only and bounded: one grouped aggregate over exactly the rows
    ``_state`` counts, joined to retained run history for the purpose only.
    At most ``len(SPEND_PURPOSE_ORDER)`` result rows; no ledger entry, model,
    subject, host or identifier is loaded or returned.
    """
    from .ai_runs import AIRun
    now=time.time() if now is None else now;cfg=config(session)
    mode=cfg['ai_control_mode'];enabled=mode in ai_pricing.CAP_MODES
    name=cfg['ai_budget_timezone'];start,reset=_window(now,name)
    result={'generated_at':now,'mode':mode,'enabled':enabled,'timezone':name if enabled else None,
        'window_start':start if enabled else None,'next_reset':reset if enabled else None,
        'next_reset_authoritative':False,'call_count':0,'counted_usd':'0','groups':[],
        'limitations':SPEND_PURPOSE_LIMITATIONS}
    if not enabled:return result
    amount=case((and_(BudgetEntry.status=='settled',BudgetEntry.actual_usd.is_not(None)),BudgetEntry.actual_usd),
        else_=BudgetEntry.reservation_usd)
    zero=Decimal(0)
    def bucket(*statuses):
        return _aggregate(session,case((BudgetEntry.status.in_(statuses),amount),else_=zero))
    purpose=case((AIRun.id.is_(None),'unattributed'),(AIRun.purpose.in_(SPEND_PURPOSES),AIRun.purpose),else_='other')
    retained_spend=func.max(case((_survives_reset(now,reset,amount),1),else_=0))
    query=(select(purpose,func.count(BudgetEntry.id),bucket('settled'),bucket('reserved'),
        bucket('sent'),bucket('uncertain'),_aggregate(session,amount),retained_spend)
        .select_from(BudgetEntry).outerjoin(AIRun,AIRun.id==BudgetEntry.run_id)
        # Same predicate as _state so the groups sum to the counted total.
        .where(or_(and_(BudgetEntry.created>=start,BudgetEntry.created<reset),
            and_(BudgetEntry.reset_at>now,BudgetEntry.created<=now)),BudgetEntry.status!='released')
        .group_by(purpose))
    groups={};total=Decimal(0);calls=0;overlapping=False
    for key,count,settled,reserved,sent,uncertain,counted,survives_reset in session.execute(query):
        counted=Decimal(counted or 0);total+=counted;calls+=count
        overlapping=overlapping or bool(survives_reset)
        sent=Decimal(sent or 0);uncertain=Decimal(uncertain or 0)
        groups[key]={'purpose':key,'call_count':count,'settled_usd':_money(Decimal(settled or 0)),
            'reserved_usd':_money(Decimal(reserved or 0)),'uncertain_usd':_money(sent+uncertain),
            'sent_usd':_money(sent),'uncertain_outcome_usd':_money(uncertain),
            'counted_usd':_money(counted)}
    result.update(call_count=calls,counted_usd=_money(total),next_reset_authoritative=not overlapping,
        groups=[groups[key] for key in SPEND_PURPOSE_ORDER if key in groups])
    return result


HISTORY_CSV_COLUMNS=('window_start_utc','reset_at_utc','timezone','calls','settled_usd','reserved_usd',
    'sent_usd','uncertain_usd','other_usd','counted_usd')


def _csv_time(value):
    if value is None:return ''
    try:return datetime.fromtimestamp(value,timezone.utc).isoformat().replace('+00:00','Z')
    except (ValueError,OverflowError,OSError):return ''


def _csv_cell(value):
    text='' if value is None else str(value)
    # Retained timezone names are persisted text. Neutralise spreadsheet formulas.
    if text and text[0] in '=+-@\t\r':text="'"+text
    return text


def history_csv(result):
    """Serialize a history() result without reading the ledger again."""
    import csv
    import io
    buffer=io.StringIO()
    writer=csv.writer(buffer,lineterminator='\r\n')
    writer.writerow(HISTORY_CSV_COLUMNS)
    for row in result['windows']:
        writer.writerow([_csv_cell(value) for value in (_csv_time(row['window_start']),_csv_time(row['reset_at']),
            row['timezone'],row['call_count'],row['settled_usd'],row['reserved_usd'],row['sent_usd'],
            row['uncertain_usd'],row['other_usd'],row['counted_usd'])])
    return buffer.getvalue()


def plan_cap_exceeded(error):
    """Return an explanation when an AI plan's own reservation exceeds the whole cap (#2734).

    Admission refuses that call as a wait until the reset (#2730), but no window can
    ever admit it, so planning callers stop instead of deferring it every day.
    """
    from .ai import AIError
    exceeded=getattr(error,'cap_exceeded',None) if isinstance(error,AIError) else None
    if not (isinstance(exceeded,tuple) and len(exceeded)==2):return None
    quote,cap=exceeded
    return (f'The daily spend cap (${cap:.4f}) is smaller than this AI plan\'s conservative reservation '
        f'(${quote:.4f}), so it can never be admitted. Nothing was reserved or sent. Raise the cap or change the '
        'model, then queue the plan again.')


PURPOSE_CSV_COLUMNS=('purpose','calls','settled_usd','reserved_usd','sent_usd','uncertain_usd','counted_usd',
    'window_start_utc','reset_at_utc','timezone','reset_authoritative')


def by_purpose_csv(result):
    """Serialize a by_purpose() result without reading the ledger again.

    One row per activity group in the API order, then an ``all`` total row.
    A mode without a daily cap counts nothing, so only the header is written.
    """
    import csv
    import io
    buffer=io.StringIO()
    writer=csv.writer(buffer,lineterminator='\r\n')
    writer.writerow(PURPOSE_CSV_COLUMNS)
    if result['enabled']:
        window=(_csv_time(result['window_start']),_csv_time(result['next_reset']),result['timezone'],
            'true' if result['next_reset_authoritative'] else 'false')
        for row in result['groups']:
            writer.writerow([_csv_cell(value) for value in (row['purpose'],row['call_count'],row['settled_usd'],
                row['reserved_usd'],row['sent_usd'],row['uncertain_outcome_usd'],row['counted_usd'])+window])
        writer.writerow([_csv_cell(value) for value in ('all',result['call_count'],'','','','',
            result['counted_usd'])+window])
    return buffer.getvalue()
