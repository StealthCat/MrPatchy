"""In-app notification when an incident case passes its response deadline (#2357)."""
import copy
import time

import pytest
from sqlalchemy import select

from app import incident_deadline_notifications as producer
from app import incidents, notifications, operations
from app.db import Host, Session

REPORT = {'state': 'completed_with_findings',
          'findings': [{'path': '/tmp/fixture', 'sha256': 'a' * 64, 'evidence': 'fixture rule <b>endpoint text</b>'}]}
HOST = 'a'


@pytest.fixture
def case(admin):
    with Session() as s:
        for host in (HOST, 'b'):
            s.add(Host(id=host, name=host, address='192.0.2.1', fingerprint='test'))
        s.commit()
        incidents.record(s, HOST, 'scan-1', REPORT)
        s.commit()
        return s.scalar(select(incidents.Incident)).id


def prioritize(identifier, severity, deadline):
    with Session() as s:
        row = s.get(incidents.Incident, identifier)
        revision = incidents.case_state(s, row)['revision']
        incidents.update_case_priority(s, row, severity, deadline, 'Set the response deadline', 'admin', revision)
        s.commit()


def set_state(identifier, state):
    with Session() as s:
        s.get(incidents.Incident, identifier).state = state
        s.commit()


def events(s):
    return s.scalars(select(notifications.NotificationEvent).where(
        notifications.NotificationEvent.source == producer.SOURCE,
        notifications.NotificationEvent.kind == producer.KIND)).all()


def state():
    """Return (revision, lifecycle, severity, reason) of the single case event, or None."""
    with Session() as s:
        found = events(s)
        if not found:
            return None
        [event] = found
        revision = s.get(notifications.NotificationRevision, (event.id, event.revision))
        return event.revision, revision.lifecycle, revision.severity, revision.reason


def test_no_deadline_or_future_deadline_publishes_nothing(case):
    now = time.time()
    operations.collect_alerts(now=now)
    assert state() is None
    prioritize(case, 'high', now + 3600)
    operations.collect_alerts(now=now)
    assert state() is None


def test_overdue_case_publishes_once_with_fixed_text(case):
    now = time.time()
    prioritize(case, 'critical', now - 60)
    with Session() as s:
        row = s.get(incidents.Incident, case)
        original = (row.state, row.updated, row.scan_id, copy.deepcopy(row.evidence))
        timeline = s.scalar(select(incidents.IncidentEvent.id).where(
            incidents.IncidentEvent.incident_id == case).order_by(incidents.IncidentEvent.created.desc()))
    operations.collect_alerts(now=now)
    operations.collect_alerts(now=now + 120)  # repeated passes are no-ops
    with Session() as s:
        [event] = events(s)
        revision = s.get(notifications.NotificationRevision, (event.id, event.revision))
        assert (event.subject_type, event.subject_id, event.host_id, event.revision) == ('incident', case, HOST, 1)
        assert event.minimum_role == 'admin'
        assert (revision.severity, revision.lifecycle) == ('critical', 'active')
        assert revision.deep_link == '#servers/' + HOST + '/security'
        assert revision.reason == producer.message('critical')
        assert 'does not change the incident or authorize any response' in revision.reason
        assert 'fixture' not in revision.reason and 'endpoint' not in revision.reason
        # Advisory only: the incident, its evidence and its timeline are unchanged.
        row = s.get(incidents.Incident, case)
        assert (row.state, row.updated, row.scan_id, row.evidence) == original
        assert s.scalar(select(incidents.IncidentEvent.id).where(
            incidents.IncidentEvent.incident_id == case).order_by(incidents.IncidentEvent.created.desc())) == timeline
        # Notification-only: no SMTP/webhook outbox alert.
        assert not s.scalars(select(operations.Alert).where(operations.Alert.host_id == HOST,
                                                            operations.Alert.kind.like('%case%'))).all()


def test_deadline_passes_between_checks(case):
    now = time.time()
    prioritize(case, 'medium', now + 30)
    operations.collect_alerts(now=now)
    assert state() is None
    operations.collect_alerts(now=now + 31)
    assert state()[:3] == (1, 'active', 'medium')


def test_moved_or_cleared_deadline_resolves_and_new_period_is_unread(case):
    now = time.time()
    prioritize(case, 'high', now - 60)
    operations.collect_alerts(now=now)
    prioritize(case, 'high', now + 3600)
    operations.collect_alerts(now=now)
    operations.collect_alerts(now=now)
    assert state() == (2, 'resolved', 'info', producer.RESOLVED_REASON)
    operations.collect_alerts(now=now + 3601)
    assert state()[:3] == (3, 'active', 'high')
    prioritize(case, 'low', None)
    operations.collect_alerts(now=now + 3602)
    assert state()[:2] == (4, 'resolved')


def test_changed_severity_appends_a_revision(case):
    now = time.time()
    prioritize(case, 'medium', now - 60)
    operations.collect_alerts(now=now)
    prioritize(case, 'critical', now - 60)
    operations.collect_alerts(now=now)
    assert state() == (2, 'active', 'critical', producer.message('critical'))


@pytest.mark.parametrize('closed', incidents.CLOSED_STATES)
def test_closed_case_resolves_and_reopened_case_raises_again(case, closed):
    now = time.time()
    prioritize(case, 'high', now - 60)
    operations.collect_alerts(now=now)
    set_state(case, closed)
    operations.collect_alerts(now=now)
    assert state()[:2] == (2, 'resolved')
    set_state(case, 'open')
    operations.collect_alerts(now=now)
    assert state()[:2] == (3, 'active')


def test_acknowledged_case_stays_overdue(case):
    now = time.time()
    prioritize(case, 'high', now - 60)
    set_state(case, 'acknowledged')
    operations.collect_alerts(now=now)
    assert state()[:2] == (1, 'active')


@pytest.mark.parametrize('change', ['disabled', 'deleted'])
def test_inactive_server_resolves(case, change):
    now = time.time()
    prioritize(case, 'high', now - 60)
    operations.collect_alerts(now=now)
    with Session() as s:
        host = s.get(Host, HOST)
        if change == 'disabled':
            host.enabled = False
        else:
            host.deleted_at = now
        s.commit()
    operations.collect_alerts(now=now)
    assert state()[:2] == (2, 'resolved')


def test_only_overdue_cases_publish(case):
    now = time.time()
    with Session() as s:
        incidents.record(s, 'b', 'scan-2', REPORT)
        s.commit()
        other = s.scalar(select(incidents.Incident.id).where(incidents.Incident.host_id == 'b'))
    prioritize(case, 'high', now - 60)
    prioritize(other, 'high', now + 60)
    operations.collect_alerts(now=now)
    with Session() as s:
        assert [(e.subject_id, e.host_id) for e in events(s)] == [(case, HOST)]
    with Session() as s:
        assert set(producer.overdue_cases(s, now + 61)) == {(case, HOST), (other, 'b')}



def test_one_statement_without_deadlines_and_one_per_case(case):
    """The pass shares the leader's 30 s budget (#181): one read, plus one projection per case."""
    from sqlalchemy import event
    from app.db import engine
    statements = []

    def observe(conn, cursor, statement, *args):
        statements.append(statement)
    now = time.time()
    event.listen(engine, 'before_cursor_execute', observe)
    try:
        with Session() as s:
            producer.publish(s, now)
            assert len(statements) == 1, statements
            s.rollback()
        prioritize(case, 'high', now + 3600)
        statements.clear()
        with Session() as s:
            producer.publish(s, now)
            assert len(statements) == 2, statements
            s.rollback()
    finally:
        event.remove(engine, 'before_cursor_execute', observe)
