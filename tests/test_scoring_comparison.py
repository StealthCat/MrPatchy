"""Compare serial and parallel update scoring under the same capped workload.

Run with `python -m pytest -q -s tests/test_scoring_comparison.py`. The usual
test database selection controls whether this runs on SQLite or MySQL.
Timing records describe this fixture and never determine whether it passes.
"""
from decimal import Decimal
from hashlib import sha256
import json
import threading
import time
from types import SimpleNamespace
import uuid

import pytest
from sqlalchemy import select

from app import ai, ai_runs, controller_registry, update_scores, worker, worker_registry
from app.db import Host, Package, Session, engine
from tests.test_ai_daily_cap_billable_paths import (
    MODEL, RESET, clock as clock, configure, ledger_rows, respond, scores, seed_scoring,
)

PROVIDER_DELAY_SECONDS = 0.4
ASSESSMENT = (
    'complete', 40, 'low', 'Bounded fixture assessment.',
    'Metadata-only estimate; CVE/advisory applicability and changelogs are not verified. No advisory evidence.',
)


@pytest.mark.parametrize('concurrency', (1, 2), ids=('serial', 'parallel'))
def test_capped_scoring_comparison(admin, clock, monkeypatch, capsys, concurrency):
    configure(1)
    seed_scoring()
    with Session.begin() as session:
        session.get(Host, 'cap-score').last_repo = clock.value

    # Keep the two scoring run IDs in separate lock buckets.
    fixture_run_ids = iter([uuid.UUID(int=1), uuid.UUID(int=2)])
    monkeypatch.setattr(update_scores, 'uuid', SimpleNamespace(uuid4=lambda: next(fixture_run_ids)))
    monkeypatch.setattr(update_scores, '_MEMO', {})
    for module, name in (
        (worker, 'periodic_ticks'), (worker, 'poll_host'), (worker, 'investigate_one'),
        (worker, 'reconcile_interrupted_advisory_jobs'), (worker.worker_health, 'touch'),
        (worker.operations, 'collect_alerts'), (worker.operations, 'deliver_one'),
        (worker.ai_transport, 'close'), (worker_registry, 'publish_notifications'),
        (controller_registry, 'publish_notifications'),
    ):
        monkeypatch.setattr(module, name, lambda *_args, **_kwargs: None)

    def reject_jobs(*_args, **_kwargs):
        pytest.fail('Scoring comparison unexpectedly submitted a managed-host job')

    monkeypatch.setattr(worker, 'submit_job', reject_jobs)
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '2')
    monkeypatch.setenv('MRPATCHY_AI_SCORING_CONCURRENCY', str(concurrency))
    monkeypatch.setenv('MRPATCHY_AI_RESERVE_SCORING_SLOT', '0')

    events = {}
    payloads = {}
    first_started = threading.Event()
    reply = respond(scores)

    def provider(*args, **kwargs):
        body = kwargs['json']
        [name] = [item['package'] for item in json.loads(body['input'])]
        assert body['model'] == MODEL and name not in events
        assert name in ('fixture', 'independent')
        payloads[name] = sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        timestamps = events[name] = [time.monotonic()]
        if name == 'fixture':
            first_started.set()
        time.sleep(PROVIDER_DELAY_SECONDS)
        timestamps.append(time.monotonic())
        return reply(*args, **kwargs)

    monkeypatch.setattr(ai.transport, 'post', provider)
    tick = 0
    eligible = None
    published = None
    deadline = time.monotonic() + 45
    # Advance scheduler eligibility without measuring virtual sleep as wall time.
    monkeypatch.setattr(worker, 'time', SimpleNamespace(
        time=lambda: clock.value + tick * 6, monotonic=lambda: clock.value + tick * 6, sleep=time.sleep,
    ))

    def step(_wait):
        nonlocal tick, eligible, published
        tick += 1
        if published is not None:
            return True
        if eligible is None and first_started.is_set():
            with Session.begin() as session:
                session.add(Host(
                    id='cap-independent', name='Independent scoring fixture',
                    address='192.0.2.12', fingerprint='', state='online', last_repo=clock.value,
                ))
                session.add(Package(
                    id='cap-independent:independent', host_id='cap-independent',
                    name='independent', installed='1', candidate='2', available_since=clock.value - 10,
                ))
            eligible = time.monotonic()
        if len(events.get('independent', ())) == 2:
            with Session() as session:
                completed = session.scalars(select(update_scores.UpdateScore.id).where(
                    update_scores.UpdateScore.state == 'complete',
                )).all()
            if len(completed) == 2:
                published = time.monotonic()
                return True
        assert time.monotonic() < deadline, 'Both fixture scores did not complete'
        time.sleep(0.02)
        return False

    monkeypatch.setattr(worker.stop, 'wait', step)
    with worker_registry.Registration() as node:
        worker._loop(node)

    with Session() as session:
        results = {
            row.name: (row.state, row.score, row.confidence, row.explanation, row.limitations)
            for row in session.scalars(select(update_scores.UpdateScore))
        }
        assert results == {'fixture': ASSESSMENT, 'independent': ASSESSMENT}
        runs = session.scalars(select(ai_runs.AIRun).where(ai_runs.AIRun.purpose == 'update_scoring')).all()
        assert len(runs) == 2
        assert all((row.state, row.model, row.calls) == ('complete', MODEL, 1) for row in runs)
        run_ids = {row.id for row in runs}
        calls = session.scalars(select(ai_runs.AICall).where(ai_runs.AICall.run_id.in_(run_ids))).all()
        assert len(calls) == 2 and all(row.requested_model == MODEL for row in calls)
        timings = ai_runs.triage_timing_summary(session, 2, purpose='update_scoring')['stages']

    settled = ledger_rows()
    assert len(settled) == 2
    assert {row.call_id for row in settled} == {row.id for row in calls}
    assert all(row.status == 'settled' and row.reset_at == RESET for row in settled)
    assert all(0 < row.actual_usd <= row.reservation_usd for row in settled)
    charge = sum(row.actual_usd for row in settled)
    assert charge == Decimal('0.000012')

    first, second = events['fixture'], events['independent']
    assert set(events) == {'fixture', 'independent'}
    if concurrency == 1:
        assert second[0] >= first[1]
    stages = {name: timings[name] for name in ('admission', 'provider_admission', 'result_persistence')}
    assert all(stage['samples'] == 2 and stage['errors'] == 0 for stage in stages.values())
    record = {
        'database': engine.dialect.name,
        'scoring_concurrency': concurrency,
        'provider_fixture_ms': round(PROVIDER_DELAY_SECONDS * 1000),
        'provider_observed_ms': [round((end - start) * 1000, 2) for start, end in (first, second)],
        'second_batch_wait_ms': round((second[0] - eligible) * 1000, 2),
        'first_request_to_published_ms': round((published - first[0]) * 1000, 2),
        'overlapped': second[0] < first[1],
        'request_digests': payloads,
        'settled_usd': str(charge),
        'stages': stages,
    }
    with capsys.disabled():
        print('\nScoring comparison: ' + json.dumps(record, sort_keys=True), flush=True)
