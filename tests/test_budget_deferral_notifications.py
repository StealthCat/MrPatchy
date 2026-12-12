"""A queued process investigation whose own quote exceeds the remaining daily-cap headroom (#2721)."""
from decimal import Decimal
import json
import uuid

import pytest

from app import (ai, ai_budget, ai_claims, ai_policy, ai_pricing, budget_deferral_notifications as deferral,
                 budget_headroom_notifications as headroom, known_good, notifications, operations)
from app.db import Behavior, Host, Session, Setting, config
from app.security import seal

DAY = 1793404800.0  # 2026-10-31T00:00:00Z, inside the bundled catalog window
MODEL = 'gpt-6-astra'
BIG = {'executable': '/srv/big', 'sha256': 'a' * 64, 'uid': '1000', 'identity_verified': True,
       'service': 'x' * 20000}
SMALL = {'executable': '/srv/small', 'sha256': 'b' * 64, 'uid': '1000', 'identity_verified': True}


def configure(mode='daily_cap', cap='1', model=MODEL, enabled=True):
    with Session() as session:
        session.merge(Setting(key='config', value={
            'ai_enabled': enabled, 'ai_model': model, 'ai_control_mode': mode, 'ai_rate_per_hour': 20,
            'ai_daily_cap_usd': float(Decimal(cap)), 'ai_budget_timezone': 'UTC', 'ai_updates_enabled': False}))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture')}))
        session.commit()


def ledger(amount, *, created=DAY + 60, status='reserved', reset=DAY + 86400):
    with Session() as session:
        session.add(ai_budget.BudgetEntry(id=str(uuid.uuid4()), created=created, updated=created,
            reset_at=reset, timezone='UTC', model=MODEL, status=status,
            reservation_usd=Decimal(amount), pricing_version='fixture', pricing_source='fixture'))
        session.commit()


def add_subject(host, evidence, **host_fields):
    with Session() as session:
        if session.get(Host, host) is None:
            session.add(Host(id=host, name=host, address='203.0.113.79', fingerprint='SHA256:fixture',
                             state='online', **host_fields))
        session.add(Behavior(id='subject-' + host, host_id=host, evidence=json.loads(json.dumps(evidence)),
                             first_seen=DAY))
        session.commit()


def quote(evidence):
    return ai_pricing.reservation(ai.investigation_payload(evidence, MODEL), DAY + 120)['amount_usd']


def leave(headroom_usd, cap='1'):
    """Record spend so exactly ``headroom_usd`` of ``cap`` remains."""
    ledger(str(Decimal(cap) - headroom_usd))


def event(session, kind='daily-cap-deferred'):
    return session.query(notifications.NotificationEvent).filter_by(source='ai-budget', kind=kind).one_or_none()


def revision(session, item):
    return session.get(notifications.NotificationRevision, (item.id, item.revision))


@pytest.fixture
def big_between(client):
    """A big subject whose quote is above the headroom, while the headroom fits the #819 floor."""
    configure()
    big, small = quote(BIG), quote(SMALL)
    floor = headroom.minimum_call_reservation(MODEL, DAY + 120)['amount_usd']
    assert floor <= small < big < Decimal('1')
    leave(small)
    add_subject('host-big', BIG)
    return big, small


def test_quote_above_headroom_notifies_admins_once_per_window(admin, big_between):
    from app.identity import User
    big, small = big_between
    with Session() as session:
        session.add(User(username='viewer', password='x', role='viewer'));session.commit()
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        item = event(session);current = revision(session, item)
        assert item.minimum_role == 'admin' and item.host_id == ''
        assert current.lifecycle == 'active' and current.severity == 'low'
        assert current.deep_link == '#settings/ai/limits'
        assert ('needs a conservative reservation of $' + ai_budget._money(big) + ', more than the $' +
                ai_budget._money(small) + ' that remains of the shared daily AI spend cap of $1 (UTC day)') \
            in current.reason
        assert '2026-11-01T00:00:00Z' in current.reason and 'not a provider invoice' in current.reason
        assert MODEL not in current.reason and '/srv/big' not in current.reason
        # The #819 floor fits, so its notice stays silent.
        assert event(session, 'daily-cap-headroom') is None
        assert notifications.list_for_user(session, 'viewer') == []
        notifications.mark_read(session, 'admin', item.id, item.revision, now=DAY + 130);session.commit()
    # Repeated collection in the same window leaves the read revision alone.
    operations.collect_alerts(DAY + 180)
    with Session() as session:
        item = event(session)
        assert item.revision == 1
        assert notifications.list_for_user(session, 'admin', unread_only=True) == [] or all(
            entry['kind'] != 'daily-cap-deferred'
            for entry in notifications.list_for_user(session, 'admin', unread_only=True))
        assert not session.query(operations.Alert).filter(operations.Alert.kind.like('%cap%')).count()
    # The same deferral in a later window resurfaces as unread.
    ledger(str(Decimal(1) - small), created=DAY + 86400 + 100, reset=DAY + 2 * 86400)
    operations.collect_alerts(DAY + 86400 + 130)
    with Session() as session:
        item = event(session)
        assert item.revision == 2 and revision(session, item).lifecycle == 'active'
        assert '2026-11-02T00:00:00Z' in revision(session, item).reason


def test_quote_that_fits_the_headroom_is_silent(admin, client):
    configure()
    leave(quote(BIG))
    add_subject('host-big', BIG)
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        assert event(session) is None


def test_quote_above_the_whole_cap_is_left_to_the_over_cap_reason(admin, client):
    configure(cap='0.5')
    big = quote(BIG)
    assert big > Decimal('0.1')
    configure(cap=str(big - Decimal('0.01')))
    add_subject('host-big', BIG)
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        assert event(session) is None


def test_headroom_below_every_call_is_left_to_the_819_notice(admin, client):
    configure()
    leave(Decimal('0.01'))
    add_subject('host-big', BIG)
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        assert event(session) is None
        assert revision(session, event(session, 'daily-cap-headroom')).lifecycle == 'active'


@pytest.mark.parametrize('excluded', ['paused', 'disabled', 'deleted', 'claimed', 'approved', 'cached',
                                      'uncapped', 'ai-disabled'])
def test_subjects_admission_cannot_elect_or_would_not_pay_for_are_ignored(admin, big_between, monkeypatch, excluded):
    with Session() as session:
        host = session.get(Host, 'host-big');row = session.get(Behavior, 'subject-host-big')
        if excluded == 'paused':
            session.add(Setting(key=ai_policy.PREFIX + 'host-big', value={'paused': True}))
        elif excluded == 'disabled':host.enabled = False
        elif excluded == 'deleted':host.deleted_at = DAY
        elif excluded == 'approved':row.approved = True
        elif excluded == 'claimed':
            session.add(ai_claims.Claim(subject=row.id, host_id='host-big', token='t', worker_id='w', boot_id='b',
                run_id='r', revision='rev', configuration='c', created=DAY, renewed=DAY, expires=DAY + 9999))
        session.commit()
    if excluded == 'cached':
        monkeypatch.setattr(known_good, 'exact_hit_available', lambda session, row, model: True)
    elif excluded == 'uncapped':configure(mode='unthrottled')
    elif excluded == 'ai-disabled':configure(enabled=False)
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        assert event(session) is None


@pytest.mark.parametrize('change', ['fits', 'handled', 'reset', 'raise_cap', 'unthrottled', 'disabled',
                                    'reached', 'below_floor'])
def test_deferral_notice_resolves(admin, big_between, change):
    big, _small = big_between
    operations.collect_alerts(DAY + 120)
    now = DAY + 180
    if change == 'fits':
        # Settling below the reservation releases headroom.
        with Session() as session:
            session.query(ai_budget.BudgetEntry).delete();session.commit()
        ledger(str(Decimal(1) - big))
    elif change == 'handled':
        with Session() as session:
            session.get(Behavior, 'subject-host-big').verdict = 'low';session.commit()
    elif change == 'reset':now = DAY + 86400 + 10
    elif change == 'raise_cap':configure(cap='5')
    elif change == 'unthrottled':configure(mode='unthrottled')
    elif change == 'disabled':configure(enabled=False)
    elif change == 'reached':ledger('1')
    else:ledger(str(_small - Decimal('0.01')))
    operations.collect_alerts(now)
    operations.collect_alerts(now + 60)
    with Session() as session:
        item = event(session)
        assert item.revision == 2 and revision(session, item).lifecycle == 'resolved'
        if change == 'reached':
            assert revision(session, event(session, 'daily-cap')).lifecycle == 'active'
        if change == 'below_floor':
            assert revision(session, event(session, 'daily-cap-headroom')).lifecycle == 'active'


def test_oversized_evidence_is_left_to_admission(admin, client):
    configure()
    leave(Decimal('0.2'))
    add_subject('host-huge', {'executable': '/srv/huge', 'service': 'x' * 70000})
    with Session() as session:
        assert deferral.publish(session, config(session), DAY + 120) is False


def test_producer_never_reserves_or_changes_queue_state(admin, big_between):
    with Session() as session:
        before = sorted((row.id, row.status, row.reservation_usd) for row in session.query(ai_budget.BudgetEntry))
        subject = session.get(Behavior, 'subject-host-big')
        queued = (subject.verdict, subject.attempted, subject.analysis)
        assert deferral.publish(session, config(session), DAY + 120) is True
        session.commit()
    with Session() as session:
        after = sorted((row.id, row.status, row.reservation_usd) for row in session.query(ai_budget.BudgetEntry))
        subject = session.get(Behavior, 'subject-host-big')
        assert before == after and (subject.verdict, subject.attempted, subject.analysis) == queued
        assert session.query(ai_claims.Claim).count() == 0
        from app import ai_retry
        assert session.get(ai_retry.TriageRetry, 'subject-host-big') is None


def test_collect_alerts_reads_both_headroom_notices_in_one_query(admin, client):
    from sqlalchemy import event as sa_event
    from app.db import engine
    configure(mode='rate')
    seen = []
    def observe(conn, cursor, statement, *args):seen.append(statement)
    sa_event.listen(engine, 'before_cursor_execute', observe)
    try:
        with Session() as session:
            assert deferral.lookup(session) == (None, None)
            settings = config(session);seen.clear()
            headroom_notice, deferral_notice = deferral.lookup(session)
            assert headroom.publish(session, settings, DAY, headroom_notice) is False
            assert deferral.publish(session, settings, DAY, deferral_notice) is False
    finally:
        sa_event.remove(engine, 'before_cursor_execute', observe)
    # Uncapped and with no notices: the shared lookup is the only read.
    assert len(seen) == 1, seen


def break_key(state):
    with Session() as session:
        if state == 'missing':
            row = session.get(Setting, 'openai_key')
            if row is not None:session.delete(row)
        elif state == 'malformed':session.merge(Setting(key='openai_key', value={'encrypted': ''}))
        else:session.merge(Setting(key='openai_key', value={'encrypted': 'not-a-sealed-token'}))
        session.commit()


@pytest.mark.parametrize('state', ['missing', 'malformed', 'undecryptable'])
def test_unusable_key_is_not_reported_as_a_budget_wait(admin, big_between, state):
    """Admission stops before quoting without a usable key, so a reset would not release the work."""
    break_key(state)
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        assert event(session) is None
        credential = session.query(notifications.NotificationEvent).filter_by(source='ai-credential').one()
        assert revision(session, credential).lifecycle == 'active'
        # Direct callers that pass no key state get the same answer.
        assert deferral.publish(session, config(session), DAY + 120) is False
        assert event(session) is None


@pytest.mark.parametrize('state', ['missing', 'malformed', 'undecryptable'])
def test_deferral_notice_resolves_when_the_key_becomes_unusable(admin, big_between, state):
    operations.collect_alerts(DAY + 120)
    with Session() as session:
        assert revision(session, event(session)).lifecycle == 'active'
    break_key(state)
    operations.collect_alerts(DAY + 180)
    with Session() as session:
        item = event(session);current = revision(session, item)
        assert item.revision == 2 and current.lifecycle == 'resolved'
        assert 'the saved API key is unusable' in current.reason
    # Saving a usable key again re-raises the budget explanation.
    configure()
    operations.collect_alerts(DAY + 240)
    with Session() as session:
        item = event(session)
        assert item.revision == 3 and revision(session, item).lifecycle == 'active'


def test_explicit_key_state_skips_the_key_read(admin, big_between):
    with Session() as session:
        settings = config(session)
        assert deferral.publish(session, settings, DAY + 120, key_usable=False) is False
        assert event(session) is None
        assert deferral.publish(session, settings, DAY + 120, key_usable=True) is True
