"""In-app notifications for significant AI process-triage verdicts.

The producer runs inside the transaction that persists the verdict, so a
rolled-back save never announces anything. Payloads carry only fixed text and
identifiers: executable paths and model output stay on the Investigations
page, where they are rendered with escaping and full context.

Significance policy (advisory only):

- ``high`` and ``medium`` provider verdicts publish an active event with the
  matching severity. An unchanged risk adds no revision; a change in risk adds
  one, so escalations resurface as unread.
- ``low`` (provider or exact known-good reuse) resolves an existing active
  event and otherwise publishes nothing, so safe cache hits cause no storm.
- ``unknown`` and any other state leave the event unchanged.
- An administrator approval resolves an active event in the approval's own
  transaction. Revoking that approval while the verdict is still significant
  re-publishes the event as active.
- Deleting a server resolves its still-active triage events, because a
  deleted server is never investigated again.

Notifications never approve a behavior, acknowledge anything or authorize a
response.
"""

from urllib.parse import quote

from . import notifications

SOURCE = 'ai-triage'
KIND = 'process-verdict'
SUBJECT_TYPE = 'behavior'
SIGNIFICANT = {'high': 'high', 'medium': 'medium'}


def _link(host_id, behavior_id):
    # Open the exact finding, not the paged server list (#1979).
    return ('#servers/' + quote(host_id, safe='') + '/investigations/finding/'
            + quote(behavior_id, safe=''))


def current_link(event, stored_link):
    """Return the deep link to serve for a retained triage revision.

    Revisions published before #1979 stored only the generic server
    Investigations route. Rewrite exactly that legacy value to the finding
    link derived from the event's own subject; any other stored link is
    returned unchanged.
    """
    if (event.source == SOURCE and event.kind == KIND and event.subject_type == SUBJECT_TYPE
            and event.host_id and stored_link == '#servers/' + event.host_id + '/investigations'):
        return _link(event.host_id, event.subject_id)
    return stored_link


def _publish_link(session, host_id, behavior_id):
    """Link to store on a new revision without churning legacy events.

    The link is part of the notification fingerprint. An event whose current
    revision still holds the legacy generic link keeps it, so an unchanged
    verdict adds no revision just because the link format changed; readers get
    the exact link from ``current_link`` either way.
    """
    exact = _link(host_id, behavior_id)
    event = session.get(notifications.NotificationEvent, notifications._event_id(
        SOURCE, KIND, SUBJECT_TYPE, behavior_id, host_id))
    if event:
        current = session.get(notifications.NotificationRevision, (event.id, event.revision))
        if current and current.deep_link != exact and current_link(event, current.deep_link) == exact:
            return current.deep_link
    return exact


def _active(session, behavior):
    event = session.get(notifications.NotificationEvent, notifications._event_id(
        SOURCE, KIND, SUBJECT_TYPE, behavior.id, behavior.host_id))
    if not event:
        return None
    current = session.get(notifications.NotificationRevision, (event.id, event.revision))
    return current if current and current.lifecycle == 'active' else None


def publish_verdict(session, behavior, *, now=None):
    """Publish or resolve the triage notification for ``behavior``'s verdict.

    The caller owns the surrounding transaction. Returns ``True`` when a new
    notification revision was added.
    """
    risk = behavior.verdict
    common = dict(source=SOURCE, kind=KIND, subject_type=SUBJECT_TYPE,
                  subject_id=behavior.id, host_id=behavior.host_id,
                  deep_link=_publish_link(session, behavior.host_id, behavior.id), minimum_role='viewer', now=now)
    if risk in SIGNIFICANT:
        _, created = notifications.publish(
            session, subject_revision='risk:' + risk, severity=SIGNIFICANT[risk],
            reason=('AI triage rated an observed process behavior as ' + risk
                    + ' risk. The assessment is advisory: review the evidence on the '
                    'server Investigations tab. It does not approve the behavior or '
                    'authorize any response.'),
            **common)
        return created
    if risk == 'low' and _active(session, behavior):
        _, created = notifications.publish(
            session, subject_revision='risk:low', severity='info',
            reason=('A later AI triage rated this behavior as low risk. The earlier '
                    'significant verdict no longer needs attention; the assessment '
                    'remains advisory.'),
            lifecycle='resolved', **common)
        return created
    return False


def publish_approval(session, behavior, *, now=None):
    """Reflect an administrator approval change in the triage notification.

    The approval itself is the source of the change; the notification never
    grants or withdraws it. The caller owns the surrounding transaction.
    Returns ``True`` when a new notification revision was added.
    """
    if not behavior.approved:
        return publish_verdict(session, behavior, now=now)
    if not _active(session, behavior):
        return False
    _, created = notifications.publish(
        session, source=SOURCE, kind=KIND, subject_type=SUBJECT_TYPE,
        subject_id=behavior.id, host_id=behavior.host_id,
        deep_link=_publish_link(session, behavior.host_id, behavior.id), minimum_role='viewer', now=now,
        subject_revision='approved', severity='info',
        reason=('An administrator approved this exact behavior. The earlier '
                'significant AI verdict no longer needs attention; the assessment '
                'remains advisory and this notification authorizes nothing.'),
        lifecycle='resolved')
    return created


def resolve_host_notifications(session, host_id, *, now=None):
    """Resolve still-active triage notifications for a deleted server.

    Behavior rows, verdicts and approvals are untouched. The caller owns the
    surrounding transaction. Returns the number of revisions added.
    """
    from sqlalchemy import select
    event, revision = notifications.NotificationEvent, notifications.NotificationRevision
    subjects = session.execute(
        select(event.subject_id)
        .join(revision, (revision.event_id == event.id) & (revision.revision == event.revision))
        .where(event.source == SOURCE, event.kind == KIND, event.subject_type == SUBJECT_TYPE,
               event.host_id == host_id, revision.lifecycle == 'active')).scalars().all()
    added = 0
    for subject in subjects:
        _, created = notifications.publish(
            session, source=SOURCE, kind=KIND, subject_type=SUBJECT_TYPE,
            subject_id=subject, host_id=host_id, deep_link=_publish_link(session, host_id, subject),
            minimum_role='viewer', now=now, subject_revision='server-deleted', severity='info',
            reason=('The server was deleted, so this AI triage verdict no longer needs '
                    'attention here. Investigation history is retained; the assessment '
                    'remains advisory.'),
            lifecycle='resolved')
        added += created
    return added
