"""Admin-only observations. Nothing here contacts a host or authorizes firmware work."""
import hashlib
import json
import logging
import time

from . import firmware_policy_store as policies, notifications
from .db import Session

SOURCE = 'firmware'
log = logging.getLogger(__name__)


def _publish(s, kind, subject, evidence, reason, severity, now, host_id=''):
    scope = 'firmware-inventory' if host_id else 'firmware-policy'
    if not evidence:
        event = s.get(notifications.NotificationEvent,
                      notifications._event_id(SOURCE, kind, scope, subject, host_id))
        current = s.get(notifications.NotificationRevision, (event.id, event.revision)) if event else None
        if not current or current.lifecycle != 'active':
            return False
    revision = hashlib.sha256(json.dumps(sorted(evidence), sort_keys=True).encode()).hexdigest()
    _, created = notifications.publish(
        s, source=SOURCE, kind=kind, subject_type=scope, subject_id=subject,
        subject_revision=revision, host_id=host_id, minimum_role='admin', deep_link='#servers',
        lifecycle='active' if evidence else 'resolved', severity=severity if evidence else 'info',
        reason=reason, now=now)
    return created


def snapshot(s, host, row, now):
    from .firmware_evidence import describe
    if not host.enabled or host.deleted_at or describe(host, row, now)['stale']:
        return
    report = row.evidence
    devices = report['classification']['devices']
    uncertain = bool(report.get('missing_since_previous'))
    offers, pending = [], []
    for device in devices:
        state = device['status']
        identifier = device['device_id']
        if state == 'pending_activation':
            pending.append((identifier, str(device.get('version') or '')))
        elif state not in ('update_available', 'verified_current', 'no_matching_release'):
            uncertain = True
        if state in ('update_available', 'blocked_requirements'):
            for release in device.get('available_releases', []):
                urgency = (release.get('urgency') or '').lower()
                if urgency in ('high', 'critical'):
                    offers.append((identifier, urgency, state, str(release.get('release_id') or ''),
                                   str(release.get('version') or ''), str(release.get('remote') or '')))
    if offers or (not uncertain and not pending):
        reason = (f'Saved firmware inventory reported {len(offers)} high or critical update offers. '
                  'Review device requirements and blocked offers in Servers → Fleet firmware → View saved. '
                  'An offer does not verify trust or authorize installation.' if offers else
                  'The latest complete inventory no longer lists high or critical offers. This does not prove installation.')
        _publish(s, 'important-offers', row.scope, offers, reason,
                 'critical' if any(o[1] == 'critical' for o in offers) else 'high', now, host.id)
    if pending or not uncertain:
        reason = (f'Saved inventory reported {len(pending)} devices awaiting firmware activation. '
                  'Review manual steps and reboot requirements in Servers → Fleet firmware → View saved.' if pending else
                  'The latest complete inventory no longer reports pending activation. Verify the running firmware separately.')
        _publish(s, 'pending-activation', row.scope, pending, reason, 'medium', now, host.id)


def record_safely(s, host, row):
    try:
        with s.begin_nested():
            snapshot(s, host, row, time.time())
    except Exception:
        log.exception('Firmware notification failed for host %s', host.id)


def tick(now=None):
    """One bounded fleet event. Never put exceptions' free text in the bell."""
    now = time.time() if now is None else now
    with Session() as s:
        expired = []
        for layer in policies.load(s):
            exception = layer['policy'].get('exception')
            if exception is None:
                continue
            if not isinstance(exception, dict) or not policies._num(exception.get('expires_at')):
                raise ValueError('Invalid firmware exception expiry')
            if exception['expires_at'] <= now:
                expired.append((policies.layer_key(layer), exception['expires_at']))
        reason = (f'Expired firmware policy exceptions: {len(expired)}. Review dates in Servers → Fleet firmware '
                  '→ Manage policies. Use the policy API to remove or replace expired exceptions.' if expired else
                  'The saved firmware policy no longer contains expired exceptions.')
        _publish(s, 'expired-exceptions', 'fleet', expired, reason, 'medium', now)
        s.commit()
