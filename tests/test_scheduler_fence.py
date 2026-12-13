"""Exercise persisted scheduler authority with real, distinct MySQL sessions."""
import logging

import pytest
from sqlalchemy import select, text

from app import db, scheduler_fence as fence, worker
from app.coordination import Lock
from app.execution_scans import Trigger
from app.scheduling import PatchRun
from app.service_monitor import Watch

mysql = pytest.mark.skipif(db.engine.dialect.name != 'mysql', reason='two MySQL sessions required')


def seed():
    with db.Session() as s:
        s.add(db.Host(id='host', name='test', address='192.0.2.1', fingerprint='fixture', state='online'))
        s.add(db.Job(id='running', host_id='host', action='refresh', state='running'))
        s.add(PatchRun(id='run', schedule_id='s', revision=1, host_id='host', trigger='regular', due=1, expires=3))
        s.add(Trigger(id='trigger', host_id='host', revision='r', host_revision='h', observed=1, expires=3, evidence={}))
        s.add(Watch(id='watch', host_id='host', actor='admin', reason='test', revision='r'))
        s.commit()


@mysql
def test_takeover_rejects_paused_scheduler_and_all_bookkeeping(client, caplog):
    seed()
    caplog.set_level(logging.INFO, logger=fence.__name__)
    former = Lock('scheduler')
    with former:
        stale = former.scheduler_token
        assert former.owned()
        former.renew_at = 0
        assert former.owned() and former.scheduler_token == stale
        assert not Lock('scheduler').acquire(False)
    with Lock('scheduler') as current:
        token = current.scheduler_token
        assert token.epoch > stale.epoch and token.connection_id != stale.connection_id
        assert str(token.epoch) in caplog.text and token.owner not in caplog.text
        with db.Session() as s, fence.producing(stale):
            assert s.scalar(text('SELECT CONNECTION_ID()')) != token.connection_id
            s.get(PatchRun, 'run').job_id = 'denied'
            s.get(Trigger, 'trigger').state = 'queued'
            s.get(Watch, 'watch').last_attempt = 55
            s.add(db.Job(id='denied', host_id='host', action='refresh'))
            db.audit(s, 'denied', 'stale')
            s.flush()
            with pytest.raises(fence.LeadershipLost):
                s.commit()
        with db.Session() as s:
            assert s.get(PatchRun, 'run').job_id == ''
            assert s.get(Trigger, 'trigger').state == 'pending'
            assert s.get(Watch, 'watch').last_attempt == 0
            assert s.scalar(select(db.Job.id)) == 'running'
            assert s.get(db.Job, 'running').state == 'running'
            assert not s.scalar(select(db.Audit).where(db.Audit.detail == 'stale'))
        with db.Session() as s, fence.producing(token):
            job = worker.enqueue(s, 'host', 'refresh')
        with db.Session() as s:
            assert s.get(db.Job, job).state == 'queued'


@mysql
def test_expiry_blocks_renewal_and_jobs_without_affecting_manual_requests(client):
    seed()
    with Lock('scheduler') as leader:
        token = leader.scheduler_token
        with db.Session() as s:
            row = s.get(db.SchedulerOwnership, 'scheduler')
            row.record = {**row.record, 'expires_at': 1}
            s.commit()
        leader.renew_at = 0
        with pytest.raises(fence.LeadershipLost):
            leader.owned()
        with pytest.raises(fence.LeadershipLost), db.Session() as s, fence.producing(token):
            worker.enqueue(s, 'host', 'refresh')
        with db.Session() as s:
            assert worker.enqueue(s, 'host', 'refresh')
    with Lock('scheduler') as leader:
        assert leader.scheduler_token.epoch > token.epoch


@mysql
def test_lock_loss_and_missing_ownership_deny_new_work(client):
    seed()
    with Lock('scheduler') as leader:
        old = leader.scheduler_token
    with pytest.raises(fence.LeadershipLost), db.Session() as s, fence.producing(old):
        worker.enqueue(s, 'host', 'refresh')
    with db.Session() as s:
        s.delete(s.get(db.SchedulerOwnership, 'scheduler'))
        s.commit()
    with pytest.raises(fence.LeadershipLost):
        Lock('scheduler').acquire(False)


def test_schema_upgrade_preserves_existing_work_and_authority(client):
    seed()
    db.SchedulerOwnership.__table__.drop(db.engine)
    db.init()
    with Lock('scheduler') as leader:
        db.init()
        with db.Session() as s:
            assert s.get(db.Job, 'running').state == 'running'
            row = s.get(db.SchedulerOwnership, 'scheduler')
            if db.engine.dialect.name == 'sqlite':
                assert row is None and leader.scheduler_token is None
            else:
                assert row.record['epoch'] == leader.scheduler_token.epoch
            with fence.producing(leader.scheduler_token):
                assert worker.enqueue(s, 'host', 'refresh')


@mysql
def test_loss_during_flush_rolls_back_before_successor_acquires_epoch(client):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from sqlalchemy import event

    seed()
    former = Lock('scheduler')
    assert former.acquire(False)
    old = former.scheduler_token
    acquired_lock = Event()

    def takeover():
        with Lock('scheduler') as leader:
            return leader.scheduler_token.epoch

    def observe_lock(conn, cursor, statement, parameters, context, many):
        if 'GET_LOCK(' in statement:
            acquired_lock.set()

    from app.coordination import lock_engine
    event.listen(lock_engine, 'after_cursor_execute', observe_lock)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            with db.Session() as s, fence.producing(old):
                s.add(db.Job(id='blocked', host_id='host', action='refresh'))
                successor = []

                @event.listens_for(s, 'after_flush', once=True)
                def lose_during_flush(session, context):
                    former.release()
                    successor.append(pool.submit(takeover))
                    assert acquired_lock.wait(5)
                    assert not successor[0].done()

                with pytest.raises(fence.LeadershipLost):
                    s.commit()
            assert successor[0].result(timeout=10) > old.epoch
        with db.Session() as s:
            assert s.get(db.Job, 'blocked') is None
    finally:
        event.remove(lock_engine, 'after_cursor_execute', observe_lock)
        if former.resource is not None:
            former.release()


def test_periodic_job_producers_share_authority_without_fencing_notifications(monkeypatch):
    from app import (execution_scans, incidents, persistence, plan_notifications,
                     release_notifications, repository_verification, response_monitor,
                     scheduling, service_monitor)

    marker = object()
    seen = []
    for module, method in ((scheduling, 'tick'), (incidents, 'schedule_tick'),
                           (persistence, 'schedule_tick'), (incidents, 'auto_plan_tick'),
                           (response_monitor, 'schedule_tick'), (service_monitor, 'schedule_tick'),
                           (execution_scans, 'schedule_tick'), (repository_verification, 'tick'),
                           (plan_notifications, 'tick'), (release_notifications, 'tick')):
        monkeypatch.setattr(module, method, lambda now: seen.append(fence.LOCAL.active))
    with fence.producing(marker):
        worker.periodic_ticks(1, {'next_metrics': 2})
    assert seen == [(marker,)] * 7 + [None] * 3
    assert fence.LOCAL.active is None
