from decimal import Decimal
import pytest

from app import ai_budget
from app.db import Session, config
from tests.budget_clock import pin_midday_utc
from test_ai_budget import configure


@pytest.fixture(autouse=True)
def midday_clock():
    """Seeded ledger rows, reservations and status reads share one UTC daily-cap window (#2559)."""
    # A private MonkeyPatch is torn down after the test's own `monkeypatch`, so a test
    # that sets the clock itself still overrides this shift.
    with pytest.MonkeyPatch.context() as patch:
        pin_midday_utc(patch)
        yield


@pytest.mark.parametrize('count', [1000, 10000])
def test_distinct_receipts_return_bounded_totals(admin, monkeypatch, capsys, count):
    import json
    import time
    from sqlalchemy import and_, case, func, select
    from app.coordination import Lock
    configure(cap=Decimal('100'))
    now=time.time()
    with Session() as session:
        session.add_all(ai_budget.BudgetEntry(id=str(i), created=now, updated=now,
            reset_at=now+3600, timezone='UTC', model='fixture', status='settled',
            reservation_usd=Decimal('1'), actual_usd=Decimal(i+1)/Decimal('1000000000'),
            pricing_version='fixture', pricing_source='fixture') for i in range(count))
        session.commit()
    # Retain a measured reference to main db535f43's grouped-by-amount query.
    # No speed threshold: CI records the actual SQLite/MySQL result and lock costs.
    with Lock('ai-shared-budget'):
        start_time=time.perf_counter()
        with Session() as session:
            cfg=config(session); start, reset=ai_budget._window(now, cfg['ai_budget_timezone'])
            entry=ai_budget.BudgetEntry
            amount=case((and_(entry.status=='settled', entry.actual_usd.is_not(None)), entry.actual_usd), else_=entry.reservation_usd)
            baseline=list(session.execute(select(entry.status,amount,func.count()).where(
                entry.created>=start, entry.created<reset, entry.status!='released').group_by(entry.status,amount)))
            baseline_total=sum((Decimal(v or 0)*n for _,v,n in baseline), Decimal(0))
        baseline_seconds=time.perf_counter()-start_time
    rows=[]
    with Lock('ai-shared-budget'), Session() as session:
        execute=session.execute
        def observed(statement, *args, **kwargs):
            result=execute(statement, *args, **kwargs)
            if 'ai_budget_entries' in str(statement):
                assert len(statement.selected_columns)==1
                snapshot=result.freeze()
                rows.extend(snapshot().all())
                return snapshot()
            return result
        monkeypatch.setattr(session, 'execute', observed)
        start_time=time.perf_counter()
        state=ai_budget._state(session, config(session), now)
        candidate_seconds=time.perf_counter()-start_time
        dialect=session.get_bind().dialect.name
    assert state[5]==baseline_total==Decimal(count*(count+1)//2)/10**9
    assert len(rows)==1
    with capsys.disabled():
        print('\nBudget aggregation acceptance: '+json.dumps({'database':dialect,
            'distinct_receipts':count, 'baseline_result_rows':len(baseline),
            'candidate_result_rows':len(rows), 'baseline_locked_seconds':baseline_seconds,
            'candidate_locked_seconds':candidate_seconds}))


def test_mixed_and_unknown_totals_match_retained_numeric_values(admin):
    import time
    from sqlalchemy import event, select
    configure(cap=Decimal('1000000'))
    now=time.time()
    statuses=['reserved', 'sent', 'settled', 'uncertain', 'released']
    with Session() as session:
        session.add_all(ai_budget.BudgetEntry(id=str(i), created=now, updated=now,
            reset_at=now+3600, timezone='UTC', model='fixture',
            status=statuses[i%7] if i%7<5 else 'unknown-'+str(i),
            reservation_usd=Decimal('0.123456'),
            actual_usd=(None if i%3==0 else Decimal('1000000.123456789')+Decimal(i)/10**9),
            pricing_version='fixture', pricing_source='fixture') for i in range(700))
        session.commit()
        # Independent reference uses the old Numeric reader, including SQLite's
        # storage precision; summation must not introduce further float error.
        expected={k:Decimal(0) for k in statuses}; counted=Decimal(0)
        for row in session.scalars(select(ai_budget.BudgetEntry)):
            if row.status=='released':continue
            value=row.actual_usd if row.status=='settled' and row.actual_usd is not None else row.reservation_usd
            counted+=value
            if row.status in expected:expected[row.status]+=value
    loaded=[]
    def observe(*args):loaded.append(1)
    event.listen(ai_budget.BudgetEntry, 'load', observe)
    try:
        with Session() as session:
            state=ai_budget._state(session, config(session), now, include_reconciliation=True)
    finally:event.remove(ai_budget.BudgetEntry, 'load', observe)
    assert not loaded
    assert state[5]==counted
    assert state[4]=={k:expected[k] for k in ('reserved','sent','settled','uncertain')}


def test_cap_decisions_use_one_ungrouped_exact_total(admin, monkeypatch):
    from datetime import datetime, timezone
    from types import SimpleNamespace

    from sqlalchemy import event

    from app import ai
    from app.db import engine
    from test_ai_budget import payload

    now=datetime(2026,3,9,0,30,tzinfo=timezone.utc).timestamp()
    configure(cap=Decimal('1'))
    monkeypatch.setattr(ai_budget, 'time', SimpleNamespace(time=lambda: now))
    monkeypatch.setattr(ai_budget.ai_pricing, 'reservation', lambda _: {
        'ok': True, 'amount_usd': Decimal('0.000001')})
    entries=[
        ('settled', now, now+3600, '0.1', '0.000000003'),
        ('reserved', now, now+3600, '0.3', None),
        ('sent', now, now+3600, '0.2', None),
        ('uncertain', now, now+3600, '0.25', None),
        ('unknown_prior', now-7200, now+3600, '0.249999', None),
        ('released', now, now+3600, '9', None),
        ('settled', now-7200, now-3600, '9', None),
    ]
    with Session() as session:
        session.add_all(ai_budget.BudgetEntry(id=str(i),created=created,updated=created,
            reset_at=reset,timezone='UTC',model='fixture',status=status,
            reservation_usd=Decimal(reserved),actual_usd=Decimal(actual) if actual is not None else None,
            pricing_version='fixture',pricing_source='fixture')
            for i,(status,created,reset,reserved,actual) in enumerate(entries))
        session.commit()
        result=ai_budget.status(session,now)
    assert result['counted_usd']=='0.999999003'
    assert result['remaining_usd']=='0.000000997'
    assert result['unreconciled_call_count']==2

    selects=[]
    def capture(_connection,_cursor,statement,*_args):
        sql=' '.join(statement.lower().split())
        if sql.startswith('select') and ' from ai_budget_entries ' in sql:
            selects.append(sql)

    event.listen(engine,'before_cursor_execute',capture)
    try:
        with Session() as session:
            assert ai_budget.waiting(session,now)==0
            assert ai_budget.waiting(session,now,payload())==result['next_reset']
        with pytest.raises(ai.AIError,match='safe reservation'):
            ai_budget.reserve(payload())
    finally:
        event.remove(engine,'before_cursor_execute',capture)
    assert len(selects)==3
    assert all(' group by ' not in statement for statement in selects)


def test_large_ledger_parallel_cap_admission_is_still_atomic(admin, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading
    import time
    from app import ai
    from test_ai_budget import payload
    configure(cap=Decimal('1'))
    now=time.time()
    with Session() as session:
        session.add_all(ai_budget.BudgetEntry(id=str(i), created=now, updated=now,
            reset_at=now+3600, timezone='UTC', model='fixture', status='settled',
            reservation_usd=Decimal('0.01'), actual_usd=Decimal('0.00099'),
            pricing_version='fixture', pricing_source='fixture') for i in range(1000))
        session.commit()
    quote={'ok':True,'amount_usd':Decimal('0.01'),'model':'fixture',
        'pricing_version':'fixture','pricing_source':'fixture'}
    monkeypatch.setattr(ai_budget.ai_pricing, 'reservation', lambda _:quote)
    barrier=threading.Barrier(8)
    def attempt(_):
        barrier.wait(timeout=10)
        try:return ai_budget.reserve(payload())
        except ai.AIError:return None
    with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt, range(8)))
    assert sum(x is not None for x in results)==1
    with Session() as session:
        state=ai_budget.status(session, now)
    assert state['counted_usd']=='1'
    assert state['remaining_usd']=='0'
