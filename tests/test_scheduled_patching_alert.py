"""The scheduled patching alert stays open until a later run or patch completes (#3366)."""
import time

import pytest

from sqlalchemy import select

from app import notifications, operations
from app.db import Session, Host, Job
from app.scheduling import PatchRun, PatchSchedule

REFUSAL = ('Pre-patch health failed: automatic reboot/rollback requires clean service health; '
           'no package changes attempted: ["logrotate.service"]')


def state():
    with Session() as s:
        alerts = [a.state for a in s.scalars(select(operations.Alert).where(operations.Alert.kind == 'scheduled patching'))]
        event = s.scalars(select(notifications.NotificationEvent).where(notifications.NotificationEvent.kind == 'scheduled-patching')).first()
        revision = s.get(notifications.NotificationRevision, (event.id, event.revision)) if event else None
        return alerts, revision.lifecycle if revision else None, revision.reason if revision else ''


def collect(now):
    with Session() as s:
        s.get(Host, 'web').last_seen = now
        s.commit()
    operations.collect_alerts(now=now)
    return state()


def test_a_failed_weekly_run_stays_open_until_a_later_run_completes(client):
    now = time.time()
    with Session() as s:
        s.add(Host(id='web', name='web', address='192.0.2.1', fingerprint='t', state='online', last_seen=now, created_at=now))
        s.add(PatchSchedule(id='weekly', policy={'name': 'Weekly', 'enabled': True}))
        s.add(Job(id='j1', host_id='web', action='patch', state='failed', created=now-3600, output=REFUSAL, payload={'_schedule': {'run_id': 'r1'}}))
        s.add(PatchRun(id='r1', schedule_id='weekly', revision=1, host_id='web', trigger='window', due=now-3600, expires=now, state='failed', detail=REFUSAL, job_id='j1'))
        s.commit()
    alerts, lifecycle, reason = collect(now)
    assert alerts == ['open'] and lifecycle == 'active' and 'in the last 24 hours' in reason
    # Three days later nothing was fixed and no run has succeeded.
    later = now+3*86400
    alerts, lifecycle, reason = collect(later)
    assert alerts == ['open'] and lifecycle == 'active'
    assert '24 hours' not in reason and reason.startswith('The most recent scheduled run failed')
    # The next weekly run is still pending: an unfinished run neither raises nor clears.
    with Session() as s:
        s.add(PatchRun(id='r2', schedule_id='weekly', revision=1, host_id='web', trigger='window', due=later, expires=later+3600, state='pending'))
        s.commit()
    assert collect(later)[:2] == (['open'], 'active')
    with Session() as s:
        s.get(PatchRun, 'r2').state = 'complete'
        s.commit()
    assert collect(later+60)[:2] == (['resolved'], 'resolved')


def test_a_later_manual_patch_clears_an_old_failed_run(client):
    now = time.time()
    with Session() as s:
        s.add(Host(id='web', name='web', address='192.0.2.1', fingerprint='t', state='online', last_seen=now, created_at=now))
        s.add(PatchRun(id='r1', schedule_id='weekly', revision=1, host_id='web', trigger='window', due=now-3*86400, expires=now-3*86400+3600, state='skipped'))
        s.commit()
    assert collect(now)[:2] == (['open'], 'active')
    with Session() as s:
        s.add(Job(id='j2', host_id='web', action='patch', state='complete', created=now-60, payload={}))
        s.commit()
    assert collect(now+60)[:2] == (['resolved'], 'resolved')


@pytest.mark.parametrize("outcome", ["complete", "no_updates"])
def test_same_day_recovery_resolves_scheduled_alert(client, outcome):
    now = time.time()
    with Session() as s:
        s.add(Host(id='web', name='web', address='192.0.2.1', fingerprint='t', state='online', last_seen=now, created_at=now))
        s.add(PatchRun(id='r1', schedule_id='daily', revision=1, host_id='web', trigger='window', due=now-3600, expires=now-1800, state='failed'))
        s.commit()
    assert collect(now)[:2] == (['open'], 'active')
    with Session() as s:
        s.add(PatchRun(id='r2', schedule_id='daily', revision=1, host_id='web', trigger='window', due=now, expires=now+3600, state=outcome))
        s.commit()
    assert collect(now+60)[:2] == (['resolved'], 'resolved')
