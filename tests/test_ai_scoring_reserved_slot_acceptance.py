"""Exercise reserved scoring capacity with the real scheduler and provider admission."""

import json
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import datetime, timezone

import httpx
import pytest
from sqlalchemy import select

from app import ai, ai_budget, ai_runs, controller_registry, update_scores, worker, worker_registry
from app.coordination import Lock
from app.db import Behavior, Host, Package, Session
from tests.test_ai_claims import result as triage_response
from tests.test_ai_rate_throttle_acceptance import PRICED, USAGE, clock as clock, configure
from tests.test_ai_scoring_deferral import success as scoring_response


def score_completed():
    with Session() as session:
        return session.scalar(select(update_scores.UpdateScore.state)) == 'complete'


def triage_completed():
    with Session() as session:
        return list(session.scalars(select(Behavior.verdict))) == ['low', 'low']


@pytest.mark.parametrize('capacity_mode', ['shared', 'reserved', 'promoted'])
def test_new_scoring_batch_can_use_only_available_executor_capacity(admin, clock, monkeypatch, capacity_mode):
    promoted = capacity_mode == 'promoted'
    reserved = capacity_mode != 'shared'
    former_coordinator = Lock('scheduler') if promoted else None
    now = datetime.now(timezone.utc)
    clock.advance(now.replace(hour=12, minute=0, second=0, microsecond=0).timestamp() - now.timestamp())
    configure('daily_cap', ai_updates_enabled=True)
    with Session() as session:
        for index in range(2):
            host_id = f'triage-{index}'
            session.add(Host(id=host_id, name=host_id, address='192.0.2.1', fingerprint=''))
            session.add(Behavior(id=host_id, host_id=host_id, evidence={
                'executable': f'/srv/{host_id}', 'sha256': 'a' * 64, 'uid': '1000',
                'identity_verified': True,
            }))
        session.commit()

    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '2')
    monkeypatch.setenv('MRPATCHY_AI_RESERVE_SCORING_SLOT', '1' if reserved else '0')
    monkeypatch.setattr(update_scores, '_MEMO', {})
    tick = 0
    leadership_ticks = []
    monkeypatch.setattr(worker, 'periodic_ticks', lambda *_: leadership_ticks.append(tick))
    monkeypatch.setattr(worker, 'poll_host', lambda *_: None)
    monkeypatch.setattr(worker, 'reconcile_interrupted_advisory_jobs', lambda: None)
    monkeypatch.setattr(worker.worker_health, 'touch', lambda: None)
    monkeypatch.setattr(worker.operations, 'collect_alerts', lambda **_: None)
    monkeypatch.setattr(worker.operations, 'deliver_one', lambda: None)
    monkeypatch.setattr(worker_registry, 'publish_notifications', lambda: None)
    monkeypatch.setattr(controller_registry, 'publish_notifications', lambda: None)
    monkeypatch.setattr(worker.ai_transport, 'close', lambda **_: None)
    monkeypatch.setattr(worker.ssh, 'call', lambda *_args, **_kwargs: {
        'identity_verified': True, 'sha256': 'a' * 64,
    })

    release_triage = threading.Event()
    release_first_triage = threading.Event()
    score_started = threading.Event()
    triage_saturated = threading.Event()
    guard = threading.Lock()
    entries = []
    in_flight = 0
    peak = 0
    triage_starts = 0
    initial_triage_slots = 1 if capacity_mode == 'reserved' else 2
    scoring_tick = 4 if promoted else 3

    def release_all_triage():
        release_first_triage.set()
        release_triage.set()

    def post(*args, **kwargs):
        nonlocal in_flight, peak, triage_starts
        payload = kwargs['json']
        is_scoring = payload['text']['format']['name'] == 'update_importance'
        release = release_triage
        with guard:
            in_flight += 1
            peak = max(peak, in_flight)
            entries.append((ai_runs.active.get(), is_scoring, payload))
            if is_scoring:
                score_started.set()
            else:
                triage_starts += 1
                if promoted and triage_starts == 1:
                    release = release_first_triage
                if triage_starts == initial_triage_slots:
                    triage_saturated.set()
        try:
            if is_scoring:
                response = scoring_response(*args, **kwargs)
            else:
                assert release.wait(timeout=60 if promoted else 30), 'Triage fixture was not released'
                response = triage_response()
            return httpx.Response(200, request=response.request, json={
                **response.json(), 'model': PRICED, 'service_tier': 'default', 'usage': USAGE,
            })
        finally:
            with guard:
                in_flight -= 1

    monkeypatch.setattr(ai.transport, 'post', post)
    submitted = []

    class ObservedExecutor(ThreadPoolExecutor):
        # Keep the scheduler's real executor and futures. Retain the handles
        # so the fixture can advance time only after the expected task returns.
        def submit(self, fn, *args, **kwargs):
            future = super().submit(fn, *args, **kwargs)
            if fn in (worker.investigate_one, update_scores.run_one):
                submitted.append((fn, future))
            return future

    monkeypatch.setattr(worker.concurrent.futures, 'ThreadPoolExecutor', ObservedExecutor)

    def step(_):
        nonlocal tick
        tick += 1
        clock.advance(6)
        try:
            if tick == 2:
                assert triage_saturated.wait(timeout=20)
                assert len(submitted) == initial_triage_slots
                with Session() as session:
                    session.add(Host(id='score-host', name='Score host', address='192.0.2.2', fingerprint='',
                                     state='online', inventory={'os': 'ID=debian'}, last_repo=time.time()))
                    session.add(Package(id='score-host:fixture', host_id='score-host', name='fixture',
                                        installed='1', candidate='2', available_since=time.time() - 30))
                    session.commit()
                if former_coordinator is not None:
                    assert leadership_ticks == []
                    former_coordinator.release()
            elif promoted and tick == 3:
                assert leadership_ticks == [2]
                assert len(submitted) == 2 and all(fn is worker.investigate_one and not future.done()
                                                   for fn, future in submitted)
                assert not score_started.is_set() and not score_completed()
                release_first_triage.set()
                completed, pending = wait([future for _, future in submitted], timeout=20, return_when=FIRST_COMPLETED)
                assert len(completed) == len(pending) == 1
                next(iter(completed)).result()
            elif tick == scoring_tick:
                scoring = [future for fn, future in submitted if fn is update_scores.run_one]
                if reserved:
                    assert len(scoring) == 1
                    assert score_started.wait(timeout=20), 'Scoring did not start in the reserved slot'
                    scoring[0].result(timeout=20)
                    assert score_completed() and not triage_completed()
                    if promoted:
                        assert len(submitted) == 3
                else:
                    assert not scoring and not score_started.is_set()
                release_all_triage()
                for fn, future in submitted:
                    if fn is worker.investigate_one:
                        future.result(timeout=20)
            elif tick == scoring_tick + 1:
                for _, future in submitted:
                    future.result(timeout=20)
                assert triage_completed() and score_completed()
        except BaseException:
            release_all_triage()
            raise
        return tick >= scoring_tick + 1

    monkeypatch.setattr(worker.stop, 'wait', step)
    if former_coordinator is not None:
        assert former_coordinator.acquire(blocking=False)
    try:
        with worker_registry.Registration() as node:
            worker._loop(node)
            assert node.last_state == 'drained'
    finally:
        release_all_triage()
        if former_coordinator is not None and former_coordinator.owned():
            former_coordinator.release()

    assert peak == 2
    assert len(entries) == 3
    assert all(payload['model'] == PRICED for _, _, payload in entries)
    scored = [json.loads(payload['input']) for _, is_scoring, payload in entries if is_scoring]
    assert len(scored) == 1 and len(scored[0]) == 1
    assert (scored[0][0]['package'], scored[0][0]['installed'], scored[0][0]['candidate']) == ('fixture', ['1'], '2')
    triage_inputs = [payload['input'] for _, is_scoring, payload in entries if not is_scoring]
    assert all(any(f'/srv/triage-{n}' in evidence for evidence in triage_inputs) for n in range(2))
    assert triage_completed() and score_completed()
    with Session() as session:
        runs = list(session.scalars(select(ai_runs.AIRun)))
        assert sorted((run.purpose, run.state, run.calls) for run in runs) == [
            ('triage', 'complete', 1), ('triage', 'complete', 1), ('update_scoring', 'complete', 1),
        ]
        charges = list(session.scalars(select(ai_budget.BudgetEntry)))
        assert len(charges) == 3 and {row.run_id for row in charges} == {run_id for run_id, _, _ in entries}
        assert all(row.status == 'settled' and row.actual_usd > 0 for row in charges)
        assert len({row.reset_at for row in charges}) == 1
        calls = list(session.scalars(select(ai_runs.AICall)))
        assert len(calls) == 3 and {call.id for call in calls} == {row.call_id for row in charges}
        assert all((call.usage['input_tokens'], call.usage['output_tokens'])
                   == (USAGE['input_tokens'], USAGE['output_tokens']) for call in calls)
        assert session.scalar(select(update_scores.UpdateScore.score)) == 50
        assert all(not row.approved for row in session.scalars(select(Behavior)))
