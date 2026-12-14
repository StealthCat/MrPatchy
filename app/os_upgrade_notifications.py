"""Administrator notification when a distribution upgrade is available for a server (#1935, part of #96).

``os_upgrade`` stores a bounded, report-only ``os-upgrade:<host>`` snapshot at
inventory ingestion, and the server Overview shows an upgrade notice while it
reports ``available``. This producer adds the fleet-level signal: one
admin-only in-app event per server whose stored snapshot is ``available``.

* The event identity (subject revision) carries the distribution and the from
  and to versions, so an unchanged status never notifies again, and a changed
  target version appends a revision to the same event.
* The event resolves when the status leaves ``available`` (``supported``,
  ``unsupported``, ``unknown``, a missing or malformed snapshot), when the
  inventory goes stale, or when the server is disabled, deleted or
  re-enrolling.
* A server that is merely not online keeps its current state while its stored
  snapshot would otherwise still be fresh and ``available``: a connectivity gap
  is not evidence that the server was upgraded. Staleness still resolves it.

It reads only the stored snapshot rows (the alert loop's existing settings
preload, or one bounded query per chunk of server IDs), never ``Host.inventory``, and makes no SSH or provider calls. Reason text uses only the distribution and numeric versions validated by
``os_upgrade.status``, including the offered Ubuntu point release. It
starts, schedules and authorizes nothing.
"""
from types import SimpleNamespace

from sqlalchemy import select

from . import notifications, os_upgrade
from .db import Setting

SOURCE = 'os-upgrade'
KIND = 'upgrade-available'
SUBJECT = 'server'
SEVERITY = 'low'
HOLD = object()
CHUNK = 500
LABELS = {'debian': 'Debian', 'ubuntu': 'Ubuntu'}
RESOLVED = 'A distribution upgrade is no longer reported as available for this server.'


def snapshots(session, host_ids):
    """Return ``{host_id: stored snapshot}`` for the given servers; no inventory is loaded."""
    found, ids = {}, list(host_ids)
    for start in range(0, len(ids), CHUNK):
        keys = [os_upgrade.PREFIX + host_id for host_id in ids[start:start + CHUNK]]
        for key, value in session.execute(select(Setting.key, Setting.value).where(Setting.key.in_(keys))):
            found[key[len(os_upgrade.PREFIX):]] = value
    return found


def classify(host, saved, now):
    """Return ``status`` when an upgrade is available, ``HOLD`` to keep the current state, else ``None``."""
    if host.deleted_at or not host.enabled or host.state == 'enrolling':
        return None
    if host.state != 'online':
        # Evaluate freshness and validity as if online: only a still-available snapshot holds.
        probe = SimpleNamespace(deleted_at=0, enabled=True, state='online', inventory=None)
        return HOLD if os_upgrade.status(probe, now, saved=saved).get('status') == 'available' else None
    status = os_upgrade.status(host, now, saved=saved)
    if status.get('status') != 'available' or status.get('distribution') not in LABELS:
        return None
    return status


def target_version(status):
    # Only use versions validated against the reviewed path by os_upgrade.status.
    return status.get('offered_version') or status['to_version']


def message(status):
    """Include the validated point release when Ubuntu offered one."""
    label = LABELS[status['distribution']]
    return (label + ' ' + status['from_version'] + ' can move to ' + label + ' ' + target_version(status) +
            '. Detection only reports availability; nothing is started automatically. Review it on the server '
            'Overview and use Servers → Manage → Plan distribution upgrade to prepare a reviewed plan.')


def _link(host_id):
    return '#servers/' + host_id + '/overview'


def publish(session, hosts, now, saved=None):
    """Publish or resolve upgrade-availability events in the caller's transaction. Returns the available host IDs.

    ``saved`` is an optional ``{host_id: snapshot}`` map the caller already read (``collect_alerts`` folds the
    snapshot keys into its existing settings preload); a server missing from it has no stored snapshot.
    """
    hosts = list(hosts)
    if saved is None:
        saved = snapshots(session, [host.id for host in hosts])
    available, held = {}, set()
    for host in hosts:
        status = classify(host, saved.get(host.id), now)
        if status is HOLD:
            held.add(host.id)
        elif status:
            available[host.id] = status
    for host_id, status in available.items():
        revision = ':'.join(('available', status['distribution'], status['from_version'], target_version(status)))
        notifications.publish(session, source=SOURCE, kind=KIND, subject_type=SUBJECT, subject_id=host_id,
                              host_id=host_id, subject_revision=revision, severity=SEVERITY,
                              reason=message(status), deep_link=_link(host_id), minimum_role='admin', now=now)
    N, R = notifications.NotificationEvent, notifications.NotificationRevision
    active = session.execute(select(N.subject_id).join(R, (R.event_id == N.id) & (R.revision == N.revision)).where(
        N.source == SOURCE, N.kind == KIND, N.subject_type == SUBJECT, R.lifecycle == 'active')).scalars().all()
    for host_id in active:
        if host_id in available or host_id in held:
            continue
        notifications.publish(session, source=SOURCE, kind=KIND, subject_type=SUBJECT, subject_id=host_id,
                              host_id=host_id, subject_revision='resolved', severity='info', reason=RESOLVED,
                              deep_link=_link(host_id), minimum_role='admin', lifecycle='resolved', now=now)
    return set(available)
