"""In-app notifications for incident cases past their response deadline (#2357).

An administrator sets a case severity and response deadline through
``incidents.update_case_priority``; ``incidents.case_state`` projects whether
the case is overdue. This producer publishes one admin-only event for each
open case on an enabled server once that deadline passes, and resolves it when
the case closes, the deadline is cleared or moved later, or the server is
disabled or deleted.

The text is fixed and names only the case severity, never endpoint evidence.
The subject revision binds the deadline and severity, so repeated passes are
no-ops while a new deadline, severity or reopened case appends a revision that
is unread again. Advisory only: nothing here changes an incident, its plans,
evidence, ownership or any response authorization.
"""
from types import SimpleNamespace

from sqlalchemy import literal, select, union_all

from . import incidents, notifications
from .db import Host

SOURCE = 'incident-case'
KIND = 'case-overdue'
SEVERITIES = ('low', 'medium', 'high', 'critical')
RESOLVED_REASON = 'This incident case is no longer past its response deadline.'


def message(severity):
    label = severity if severity in SEVERITIES else 'unrated'
    return (f'A {label}-severity incident case has passed its response deadline. Review the case on the '
            "server's Security tab, then record progress, move the deadline or close the case. This notification "
            'does not change the incident or authorize any response.')


def _observe(s):
    """Return (candidate incidents, active event keys) in one statement.

    Candidates are non-closed incidents on enabled, non-deleted servers that
    have a case-priority event; active keys are (incident_id, host_id) of this
    producer's events whose current revision is active.
    """
    I = incidents.Incident
    N = notifications.NotificationEvent
    R = notifications.NotificationRevision
    with_priority = select(incidents.IncidentEvent.incident_id).where(
        incidents.IncidentEvent.kind == 'case-priority').distinct()
    candidates = select(literal('case').label('tag'), I.id.label('subject_id'), I.host_id.label('host_id'),
                        I.state.label('state')).join(Host, Host.id == I.host_id).where(
        I.id.in_(with_priority), I.state.not_in(incidents.CLOSED_STATES),
        Host.enabled == True,  # noqa: E712 - SQL expression
        Host.deleted_at == 0)
    active = select(literal('event').label('tag'), N.subject_id, N.host_id, literal('').label('state')).join(
        R, (R.event_id == N.id) & (R.revision == N.revision)).where(
        N.source == SOURCE, N.kind == KIND, R.lifecycle == 'active')
    cases, events = [], set()
    for tag, subject_id, host_id, state in s.execute(union_all(candidates, active)):
        if tag == 'case':
            cases.append(SimpleNamespace(id=subject_id, host_id=host_id, state=state))
        else:
            events.add((subject_id, host_id))
    return sorted(cases, key=lambda row: row.id), events


def overdue_cases(s, now, cases=None):
    """Return {(incident_id, host_id): case_state} for open overdue cases on enabled servers."""
    found = {}
    for row in _observe(s)[0] if cases is None else cases:
        # case_state reads only the incident ID and state, which the candidate read already holds.
        state = incidents.case_state(s, row, now=now)
        if state['overdue']:
            found[(row.id, row.host_id)] = state
    return found


def publish(s, now):
    """Publish overdue cases and resolve events whose case is no longer overdue.

    The caller owns the transaction.
    """
    cases, active = _observe(s)
    overdue = overdue_cases(s, now, cases)
    for (incident_id, host_id), state in overdue.items():
        severity = state['severity'] if state['severity'] in SEVERITIES else 'high'
        notifications.publish(
            s, source=SOURCE, kind=KIND, subject_type=incidents.NOTIFICATION_SUBJECT,
            subject_id=incident_id, host_id=host_id,
            subject_revision='overdue:' + repr(state['deadline']) + ':' + severity,
            severity=severity, reason=message(state['severity']),
            deep_link='#servers/' + host_id + '/security', minimum_role='admin', now=now)
    for incident_id, host_id in sorted(active - set(overdue)):
        notifications.publish(
            s, source=SOURCE, kind=KIND, subject_type=incidents.NOTIFICATION_SUBJECT,
            subject_id=incident_id, host_id=host_id, subject_revision='resolved',
            severity='info', reason=RESOLVED_REASON,
            deep_link='#servers/' + host_id + '/security', minimum_role='admin',
            lifecycle='resolved', now=now)
