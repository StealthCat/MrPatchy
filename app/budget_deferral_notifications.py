"""In-app notice when a queued process investigation does not fit the remaining daily-cap headroom (#2721).

#819 explains headroom below the smallest possible paid call. Headroom that fits
that floor can still be smaller than a particular investigation's own quote, for
example one with large evidence. Capped admission (``ai_claims._admit``) then
leaves that subject queued until the reset, and a quote that does not exceed the
whole cap records no ``over_cap`` retry reason, so nothing explained the wait.

This producer quotes a bounded, oldest-first window of the queued process
investigations that admission could otherwise elect. That covers unpaused active
servers, unclaimed subjects and subjects with no retry wait under the current
configuration. Each one is quoted from its own stored evidence with the request
that admission uses. It publishes while one of them needs more than the
remaining headroom, no more than the cap, and is not an exact known-good hit,
which spends nothing.

It stays silent while the saved provider key is missing or unreadable.
Admission stops before quoting without a usable key, so a reset or more headroom
would not release the work; the credential notice explains that blocker instead.

Read-only: this never reserves, releases or authorizes spend. It never changes
admission, election or retry state, and it adds no SMTP/webhook alert. It runs
in the caller's transaction.
"""
from datetime import datetime, timezone
from decimal import Decimal
import hashlib

from sqlalchemy import and_, select

from . import ai_budget, ai_credential_notifications, ai_policy, ai_pricing, ai_retry, budget_headroom_notifications, host_lifecycle, notifications
from .db import Behavior
from .notifications import NotificationEvent, NotificationRevision

NOTIFICATION = dict(source='ai-budget', kind='daily-cap-deferred', subject_type='daily-cap',
                    subject_id='shared-daily-ai-spend')
# Bounds evidence decoding and pricing per collection. Older subjects are
# elected first within each server, so the window favours the ones nearest admission.
WINDOW = 50
RESOLVED = ('No queued process investigation in the checked window is waiting only because its own reservation '
            'exceeds the remaining shared daily AI spend headroom: it fits, it was handled, the window reset, the '
            'cap or mode changed, AI was disabled, the saved API key is unusable, or another budget notice now '
            'applies.')


_UNREAD = object()


def lookup(session):
    """Read this notice and the #819 headroom notice in one query.

    Returns ``(headroom, deferred)`` current revisions, each None when absent, so
    ``collect_alerts`` adds no lookup for this producer.
    """
    kinds = (budget_headroom_notifications.NOTIFICATION['kind'], NOTIFICATION['kind'])
    rows = session.execute(select(NotificationEvent.kind, NotificationRevision).outerjoin(
        NotificationRevision, and_(NotificationRevision.event_id == NotificationEvent.id,
                                   NotificationRevision.revision == NotificationEvent.revision)).where(
        NotificationEvent.source == NOTIFICATION['source'],
        NotificationEvent.subject_type == NOTIFICATION['subject_type'],
        NotificationEvent.subject_id == NOTIFICATION['subject_id'],
        NotificationEvent.kind.in_(kinds))).all()
    found = {kind: revision for kind, revision in rows}
    return found.get(kinds[0]), found.get(kinds[1])


def _current(session):
    return lookup(session)[1]


def _queued(session, now):
    from .ai_claims import Claim
    signature = ai_retry.configuration(session)
    return session.scalars(select(Behavior).outerjoin(
        ai_retry.TriageRetry, ai_retry.TriageRetry.subject == Behavior.id).where(
        Behavior.approved == False, Behavior.verdict.in_(('pending', 'error')),  # noqa: E712
        Behavior.host_id.not_in(ai_policy.paused_ids()),
        Behavior.host_id.not_in(host_lifecycle.inactive_ids()),
        Behavior.id.not_in(select(Claim.subject)),
        ai_retry.eligible(signature, now)).order_by(Behavior.first_seen, Behavior.id).limit(WINDOW)).all()


def deferred_quote(session, cfg, now, headroom, cap):
    """Return the largest quote in the window above ``headroom`` and within ``cap``, or None."""
    from . import ai, known_good
    largest = None
    for row in _queued(session, now):
        try:
            payload = ai.investigation_payload(row.evidence, cfg['ai_model'])
        except ai.AIError:
            # Admission records its own failure for evidence it cannot share.
            continue
        quote = ai_pricing.reservation(payload, now)
        if not quote['ok'] or not headroom < quote['amount_usd'] <= cap:
            continue
        if largest is not None and quote['amount_usd'] <= largest:
            continue
        if known_good.exact_hit_available(session, row, cfg['ai_model']):
            continue
        largest = quote['amount_usd']
    return largest


def publish(session, cfg, now, current=_UNREAD, key_usable=None):
    """Publish or resolve the deferral notice. Returns True while it is active.

    ``current`` is this notice's current revision (or None) when already read with ``lookup``.
    ``key_usable`` is the saved-key state already computed by the caller (the
    credential notice's producer); None reads it here.
    """
    if current is _UNREAD:
        current = _current(session)
    model = cfg.get('ai_model') or ''
    active = cfg.get('ai_enabled') and model and cfg['ai_control_mode'] in ai_pricing.CAP_MODES
    if active and key_usable is None:
        key_usable = ai_credential_notifications.state(session)[0] == 'ok'
    # Without a usable key, admission stops before quoting, so neither a reset nor
    # more headroom would release the work; the credential notice explains it.
    if active and key_usable:
        floor = budget_headroom_notifications.minimum_call_reservation(model, now)
        enabled, name, _start, reset, _groups, counted, cap, _rec = ai_budget._state(session, cfg, now)
        # A reached cap (#694), headroom below every call (#819) and an unpriced
        # model each have their own notice.
        if enabled and floor['ok'] and counted < cap and cap - counted >= floor['amount_usd']:
            remaining = cap - counted
            largest = deferred_quote(session, cfg, now, remaining, cap)
            if largest is not None:
                binding = '\n'.join((name, repr(float(reset)), ai_budget._money(cap), floor['pricing_version'],
                                     hashlib.sha256(model.encode('utf-8')).hexdigest()))
                subject_revision = 'deferred:' + hashlib.sha256(binding.encode('utf-8')).hexdigest()
                # Amounts are recorded when the notice is raised; an active notice for the
                # same window, cap, catalog and model is left unchanged rather than republished.
                if current is None or current.lifecycle != 'active' or current.subject_revision != subject_revision:
                    reset_text = datetime.fromtimestamp(reset, timezone.utc).isoformat().replace('+00:00', 'Z')
                    message = ('At least one queued process investigation needs a conservative reservation of $' +
                        ai_budget._money(largest) + ', more than the $' + ai_budget._money(max(remaining, Decimal(0))) +
                        ' that remains of the shared daily AI spend cap of $' + ai_budget._money(cap) + ' (' + name +
                        ' day). It stays queued, deferred and not discarded, until the reset at ' + reset_text +
                        ', until enough headroom is released, or until an administrator raises the cap or changes '
                        'the mode. These amounts were recorded when this notice was raised; Settings shows current '
                        'totals. Counted spend conservatively includes reserved and uncertain charges; it is a local '
                        'estimate, not a provider invoice.')
                    notifications.publish(session, **NOTIFICATION, subject_revision=subject_revision,
                                          severity='low', reason=message, deep_link='#settings/ai/limits',
                                          minimum_role='admin', now=now)
                return True
    if current is not None and current.lifecycle != 'resolved':
        notifications.publish(session, **NOTIFICATION, subject_revision='resolved', severity='info',
                              reason=RESOLVED, deep_link='#settings/ai/limits', minimum_role='admin',
                              lifecycle='resolved', now=now)
    return False
