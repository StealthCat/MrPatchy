import json
import threading
import time
from hashlib import sha256
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import ai, controller_registry, update_scores, worker, worker_registry
from app.coordination import Lock
from app.db import Host, Package, Session, Setting
from tests.test_ai_scoring_deferral import seed, success


@pytest.mark.parametrize('value', ['0', '3', '01', 'invalid'])
def test_scoring_concurrency_cannot_exceed_the_worker_ai_pool(monkeypatch, value):
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '2')
    monkeypatch.setenv('MRPATCHY_AI_SCORING_CONCURRENCY', value)
    with pytest.raises(ValueError, match='MRPATCHY_AI_SCORING_CONCURRENCY'):
        worker_registry.Registration()


def test_scheduler_overlaps_disjoint_scoring_and_keeps_fence_during_drain(admin, monkeypatch):
    seed()
    with Session.begin() as session:
        settings = session.get(Setting, 'config')
        settings.value = {**settings.value, 'ai_control_mode': 'unthrottled'}
    monkeypatch.setattr(update_scores, '_MEMO', {})
    # Prevent a possible per-run bucket collision in the two controlled calls.
    import uuid
    ids = iter([uuid.UUID(int=1), uuid.UUID(int=2)])
    assert len({sha256(str(uuid.UUID(int=n)).encode()).hexdigest()[0] for n in (1, 2)}) == 2
    monkeypatch.setattr(update_scores, 'uuid', SimpleNamespace(uuid4=lambda: next(ids)))
    for module, name in [
        (worker, 'periodic_ticks'), (worker, 'poll_host'),
        (worker, 'reconcile_interrupted_advisory_jobs'), (worker, 'investigate_one'),
        (worker.worker_health, 'touch'), (worker.operations, 'collect_alerts'),
        (worker.operations, 'deliver_one'), (worker.ai_transport, 'close'),
        (worker_registry, 'publish_notifications'), (controller_registry, 'publish_notifications'),
    ]:
        monkeypatch.setattr(module, name, lambda *_args, **_kwargs: None)

    started = {'fixture': threading.Event(), 'independent': threading.Event()}
    release = threading.Event()
    requests = []

    def post(*args, **kwargs):
        items = json.loads(kwargs['json']['input'])
        names = [item['package'] for item in items]
        assert names in (['fixture'], ['independent'])
        requests.append(names[0])
        started[names[0]].set()
        assert release.wait(20)
        return success(*args, **kwargs)

    monkeypatch.setattr(ai.transport, 'post', post)
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '2')
    monkeypatch.setenv('MRPATCHY_AI_SCORING_CONCURRENCY', '2')
    monkeypatch.setenv('MRPATCHY_AI_RESERVE_SCORING_SLOT', '0')
    tick = 0
    now = time.time()
    monkeypatch.setattr(worker, 'time', SimpleNamespace(time=lambda: now + tick * 6, monotonic=lambda: now + tick * 6, sleep=time.sleep))

    def step(_):
        nonlocal tick
        tick += 1
        try:
            if tick == 2:
                assert started['fixture'].wait(10)
                with Session.begin() as session:
                    session.add(Host(id='independent-host', name='Fixture B', address='192.0.2.2',
                                     fingerprint='', state='online', last_repo=time.time()))
                    session.add_all([
                        Package(id='score-host:same-host', host_id='score-host', name='same-host',
                                installed='1', candidate='2', available_since=now - 50),
                        Package(id='independent-host:independent', host_id='independent-host',
                                name='independent', installed='1', candidate='2', available_since=now - 10),
                    ])
            elif tick == 3:
                assert started['independent'].wait(10)
                assert requests == ['fixture', 'independent']
            elif tick == 4:
                # The prior tick drained and yielded scheduling leadership,
                # but a legacy scoring contender must still be fenced out.
                leader = Lock('scheduler')
                assert leader.acquire(False)
                leader.release()
                fence = Lock('ai-update-scoring')
                available = fence.acquire(False)
                if available:
                    fence.release()
                assert not available
                report = worker_registry.page()['items'][0]
                assert report['state'] == 'draining' and report['coordinator'] is False
                assert report['active_ai_tasks'] == 2
                assert report['active_scoring_tasks'] == 2 and report['scoring_capacity'] == 2
                release.set()
        except BaseException:
            release.set()
            raise
        return tick >= 3

    monkeypatch.setattr(worker.stop, 'wait', step)
    with worker_registry.Registration() as node:
        worker._loop(node)

    fence = Lock('ai-update-scoring')
    assert fence.acquire(False)
    fence.release()
    with Session() as session:
        scores = {row.name: (row.state, row.score) for row in session.scalars(select(update_scores.UpdateScore))}
        assert scores == {'fixture': ('complete', 50), 'independent': ('complete', 50)}
