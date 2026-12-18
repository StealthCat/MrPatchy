"""Current server policy conflicts, independent of run history and dispatch."""
import hashlib
import json
import time

from sqlalchemy import select

from . import install_times, notifications, operations, scheduling
from .db import Host, Session

SOURCE = 'patch-schedules'
KIND = 'settings-conflict'


def _conflicts(policy, hosts, recovery, windows, now):
    selected = set(policy['host_ids'])
    intervals = None
    compatibility = {}
    for host in hosts:
        if not host.enabled or not (policy['all_hosts'] or host.id in selected):
            continue
        reasons = []
        for key, label in (('reboot', 'Automatic reboot'), ('rollback', 'Snapshot rollback')):
            expected = policy['recovery'][key]
            if recovery[host.id][key] != expected:
                reasons.append(f"{label} is {'on' if expected else 'off'} for the schedule "
                               f"and {'off' if expected else 'on'} for the server.")
        rules = windows[host.id]
        if rules:
            # UTC maintenance windows repeat weekly. Check each distinct UTC
            # weekday/time once, including changes across DST transitions.
            if intervals is None:
                intervals = {t % (7*86400): t for t in scheduling.occurrences(policy, now, now+62*86400)}
            key = tuple((tuple(w['days']), w['start'], w['end']) for w in rules)
            if key not in compatibility:
                compatibility[key] = not intervals or any(
                    install_times.next_window(rules, t, t+policy['window_minutes']*60) is not None
                    for t in intervals.values())
            if not compatibility[key]:
                reasons.append('No regular start fits the server maintenance windows in the next 62 days.')
        if reasons:
            yield {'host_id': host.id, 'name': host.name, 'reason': ' '.join(reasons)}


def snapshot(s, now, *, for_editor=True):
    schedules = [scheduling.serialize(row) for row in s.scalars(
        select(scheduling.PatchSchedule).order_by(scheduling.PatchSchedule.updated.desc()))]
    enabled = [p for p in schedules if p['enabled']]
    if not for_editor and not enabled:
        return {'schedules': [], 'host_policies': {}, 'settings_conflicts': {}}
    hosts = s.execute(select(Host.id, Host.name, Host.enabled).where(
        Host.deleted_at == 0).order_by(Host.name, Host.id)).all()
    recovery = operations.recovery_policies(s, [h.id for h in hosts])
    conflicts = {}
    if enabled:
        windows = scheduling.window_settings(s, [h.id for h in hosts if h.enabled])
        for policy in enabled:
            items = list(_conflicts(policy, hosts, recovery, windows, now))
            if items:
                conflicts[policy['id']] = items
    return {'schedules': schedules, 'host_policies': recovery, 'settings_conflicts': conflicts}


def tick(now=None):
    now = time.time() if now is None else now
    event, revision = notifications.NotificationEvent, notifications.NotificationRevision
    with Session() as s:
        active = dict(s.execute(select(event.subject_id, revision.reason)
            .join(revision, (revision.event_id == event.id) & (revision.revision == event.revision))
            .where(event.source == SOURCE, event.kind == KIND, revision.lifecycle == 'active')).all())
        data = snapshot(s, now, for_editor=False)
        common = {'source': SOURCE, 'kind': KIND, 'subject_type': 'patch-schedule',
                      'minimum_role': 'admin', 'deep_link': '#schedules', 'now': now}
        for policy in data['schedules']:
            items = data['settings_conflicts'].get(policy['id'])
            if not items:
                continue
            active.pop(policy['id'], None)
            first = items[0]
            more = f" {len(items)-1} other server(s) affected." if len(items) > 1 else ''
            reason = (f"{policy['name']} conflicts with settings on {first['name']}. "
                      f"{first['reason']}{more} Review Patch schedules.")
            digest = hashlib.sha256(json.dumps(items, sort_keys=True).encode()).hexdigest()
            notifications.publish(s, **common, subject_id=policy['id'], subject_revision=digest,
                                  severity='high', reason=' '.join(reason.split()))
        for schedule_id, previous in active.items():
            notifications.publish(s, **common, subject_id=schedule_id, subject_revision='clear',
                                  lifecycle='resolved', severity='info',
                                  reason='No active conflict remains. Previous warning: ' + previous[:1800])
        s.commit()
