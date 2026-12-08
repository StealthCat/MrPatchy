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
from sqlalchemy import select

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


def overdue_cases(s, now):
    """Return {(incident_id, host_id): case_state} for open overdue cases on enabled servers."""
    with_priority = select(incidents.IncidentEvent.incident_id).where(
        incidents.IncidentEvent.kind == 'case-priority').distinct()
    rows = s.scalars(select(incidents.Incident).join(Host, Host.id == incidents.Incident.host_id).where(
        incidents.Incident.id.in_(with_priority),
        incidents.Incident.state.not_in(incidents.CLOSED_STATES),
        Host.enabled == True,  # noqa: E712 - SQL expression
        Host.deleted_at == 0,
    ).order_by(incidents.Incident.id)).all()
    found = {}
    for row in rows:
        state = incidents.case_state(s, row, now=now)
        if state['overdue']:
            found[(row.id, row.host_id)] = state
    return found


def _active(s):
    N = notifications.NotificationEvent
    R = notifications.NotificationRevision
    return set(s.execute(select(N.subject_id, N.host_id).join(
        R, (R.event_id == N.id) & (R.revision == N.revision)).where(
        N.source == SOURCE, N.kind == KIND, R.lifecycle == 'active')).all())


def publish(s, now):
    """Publish overdue cases and resolve events whose case is no longer overdue.

    The caller owns the transaction.
    """
    overdue = overdue_cases(s, now)
    for (incident_id, host_id), state in overdue.items():
        severity = state['severity'] if state['severity'] in SEVERITIES else 'high'
        notifications.publish(
            s, source=SOURCE, kind=KIND, subject_type=incidents.NOTIFICATION_SUBJECT,
            subject_id=incident_id, host_id=host_id,
            subject_revision='overdue:' + repr(state['deadline']) + ':' + severity,
            severity=severity, reason=message(state['severity']),
            deep_link='#servers/' + host_id + '/security', minimum_role='admin', now=now)
    for incident_id, host_id in sorted(_active(s) - set(overdue)):
        notifications.publish(
            s, source=SOURCE, kind=KIND, subject_type=incidents.NOTIFICATION_SUBJECT,
            subject_id=incident_id, host_id=host_id, subject_revision='resolved',
            severity='info', reason=RESOLVED_REASON,
            deep_link='#servers/' + host_id + '/security', minimum_role='admin',
            lifecycle='resolved', now=now)
