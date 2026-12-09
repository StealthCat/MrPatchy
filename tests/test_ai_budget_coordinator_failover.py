"""Roadmap A milestone 4: capped update scoring after scheduler coordinator loss."""
from concurrent.futures import Future
from contextlib import contextmanager
from decimal import Decimal
import json
import subprocess
import sys
import time

import httpx
import pytest
from sqlalchemy import select

from app import ai, ai_budget, ai_pricing, ai_runs, update_scores, worker, worker_registry
from app.coordination import Lock
from app.db import Behavior, Host, Package, Session
from tests.test_ai_daily_cap_billable_paths import (
    MODEL,
    NOW,
    RESET,
    clock as clock,
    configure,
    ledger_rows,
    respond,
    scoring_quote,
    scores,
    seed_scoring,
)

EVIDENCE = {'executable': '/srv/fixture', 'sha256': 'a' * 64, 'uid': '1000', 'identity_verified': True}
HOLD_SCHEDULER = """
from pathlib import Path
import sys

from app.coordination import Lock

with Lock('scheduler'):
    Path(sys.argv[1]).touch()
    sys.stdin.read(1)
"""


HOLD_SCORING = """
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
import threading
import time

import pytest

from app import ai, update_scores
from app.coordination import Lock
from tests.pricing_catalog import pin_fresh_pricing_catalog
from tests.test_ai_daily_cap_billable_paths import respond, scores

ready = Path(sys.argv[1])
now = float(sys.argv[2])
sent = threading.Event()
finish = threading.Event()
respond_score = respond(scores)

def post(*args, **kwargs):
    ready.touch()
    sent.set()
    assert finish.wait(timeout=60), 'The scoring response was never released'
    return respond_score(*args, **kwargs)

with pytest.MonkeyPatch.context() as patch:
    patch.setattr(time, 'time', lambda: now)
    patch.setattr(ai.transport, 'post', post)
    pin_fresh_pricing_catalog(patch)
    with ThreadPoolExecutor(max_workers=1) as executor:
        try:
            with Lock('scheduler'):
                scoring = executor.submit(update_scores.run_one)
                assert sent.wait(timeout=25), 'The predecessor did not reach the provider'
                assert sys.stdin.buffer.read(1) == b'r'
            ready.with_suffix('.released').touch()
            assert sys.stdin.buffer.read(1) == b'f'
        finally:
            finish.set()
        scoring.result(timeout=20)
"""


def wait_for_marker(process, marker):
    deadline = time.monotonic() + 30
    while not marker.exists() and time.monotonic() < deadline and process.poll() is None:
        time.sleep(0.025)
    if process.poll() is not None:
        pytest.fail(f'Scheduler fixture exited: {process.stderr.read().decode(errors="replace")}')
    assert marker.exists(), f'The former coordinator did not reach {marker.name}'


@contextmanager
def former_coordinator(ready, program=HOLD_SCHEDULER, *arguments):
    """Start a disposable process holding the real scheduler lock."""
    with subprocess.Popen(
        [sys.executable, '-c', program, str(ready), *arguments],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    ) as process:
        try:
            wait_for_marker(process, ready)
            yield process
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=15)


class InlinePool:
    """Make dispatch deterministic while still running the real AI work."""

    def __init__(self, **_options):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_):
        pass

    def submit(self, fn, *args):
        future = Future()
        result = fn(*args) if fn in (worker.investigate_one, update_scores.run_one) else None
        future.set_result(result)
        return future


@pytest.mark.parametrize('has_headroom', [True, False], ids=['score-fits', 'score-deferred'])
def test_replacement_coordinator_keeps_shared_budget(admin, monkeypatch, clock, tmp_path, has_headroom):
    triage_quote = ai_pricing.reservation(ai.investigation_payload(EVIDENCE, MODEL))['amount_usd']
    score_floor = scoring_quote()
    cap = Decimal('10') if has_headroom else max(triage_quote, score_floor) + min(triage_quote, score_floor) / 2
    configure(cap)
    seed_scoring()
    with Session() as session:
        session.add(Host(id='triage-host', name='Triage fixture', address='192.0.2.1', fingerprint=''))
        session.add(Behavior(id='triage-subject', host_id='triage-host', evidence=EVIDENCE))
        session.commit()

    sent = []
    quotes = []
    leadership_ticks = []

    def post(*args, **kwargs):
        if isinstance(json.loads(kwargs['json']['input']), list):
            sent.append('update_scoring')
            return respond(scores)(*args, **kwargs)
        sent.append('triage')
        result = respond(lambda _: {'risk': 'low', 'explanation': 'Fixture result',
            'recommended_checks': 'Review the fixture', 'requested_checks': []})(*args, **kwargs)
        body = result.json()
        # Without a usage receipt, the triage charge keeps its conservative ceiling.
        del body['usage']
        return httpx.Response(200, json=body, request=result.request)

    reserve = ai_budget.reserve

    def record_quote(payload):
        quotes.append(ai_pricing.reservation(payload)['amount_usd'])
        return reserve(payload)

    monkeypatch.setattr(ai.transport, 'post', post)
    monkeypatch.setattr(ai_budget, 'reserve', record_quote)
    monkeypatch.setattr(update_scores, '_MEMO', {})
    monkeypatch.setattr(worker.concurrent.futures, 'ThreadPoolExecutor', InlinePool)
    monkeypatch.setattr(worker, 'periodic_ticks', lambda now, _: leadership_ticks.append(now))
    monkeypatch.setattr(worker, 'reconcile_interrupted_advisory_jobs', lambda: None)
    monkeypatch.setattr(worker.operations, 'collect_alerts', lambda **_: None)
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '1')

    ticks = 0
    earlier_charge = None
    with former_coordinator(tmp_path / 'scheduler-ready') as former, worker_registry.Registration() as node:
        def wait(_):
            nonlocal ticks, earlier_charge
            ticks += 1
            clock.value = NOW + ticks * 6
            if ticks == 2:
                assert sent == ['triage'] and leadership_ticks == []
                with Session() as session:
                    assert session.scalar(select(update_scores.UpdateScore)) is None
                [earlier_charge] = ledger_rows()
                assert earlier_charge.status == 'uncertain' and earlier_charge.reset_at == RESET
                former.kill()
                assert former.wait(timeout=15) != 0
            return ticks >= 3

        monkeypatch.setattr(worker.stop, 'wait', wait)
        worker._loop(node)

    assert leadership_ticks == [NOW + 12]
    admitted_quote, successor_quote = quotes
    rows = ledger_rows()
    with Session() as session:
        assert session.get(Behavior, 'triage-subject').verdict == 'low'
        score = session.scalar(select(update_scores.UpdateScore))
        run = session.get(ai_runs.AIRun, score.run_id)
        assert run.purpose == 'update_scoring'
        triage_entries = [row for row in rows if session.get(ai_runs.AIRun, row.run_id).purpose == 'triage']
        [triage] = triage_entries
        assert triage.status == 'uncertain' and triage.reset_at == RESET and triage.call_id
        assert triage.id == earlier_charge.id and triage.call_id == earlier_charge.call_id
        assert triage.reservation_usd == earlier_charge.reservation_usd == admitted_quote
        counted = Decimal(ai_budget.status(session)['counted_usd'])

        if has_headroom:
            assert sent == ['triage', 'update_scoring'] and len(rows) == 2
            assert score.state == run.state == 'complete' and score.score == 40 and run.calls == 1
            [scoring] = [row for row in rows if row.run_id == run.id]
            assert scoring.status == 'settled' and scoring.reset_at == RESET and scoring.call_id
            assert counted == triage.reservation_usd + scoring.actual_usd
        else:
            # The score fits on its own. Only the retained charge makes it wait.
            assert successor_quote <= cap < admitted_quote + successor_quote
            assert sent == ['triage'] and len(rows) == 1
            assert score.state == run.state == 'deferred' and score.score is None and run.calls == 0
            assert score.next_at == pytest.approx(RESET, abs=1)
            assert counted == triage.reservation_usd


def seed_replacement_score():
    with Session() as session:
        session.get(Host, 'cap-score').last_repo = NOW
        session.add(Host(id='cap-score-later', name='Later score', address='192.0.2.11',
                         fingerprint='', state='online', last_repo=NOW, inventory={'os': 'ID=debian'}))
        session.add(Package(id='cap-score-later:later', host_id='cap-score-later', name='later',
                            installed='1', candidate='2', available_since=NOW - 30))
        session.commit()


def test_replacement_waits_for_the_predecessors_in_flight_score(admin, monkeypatch, clock, tmp_path):
    configure(Decimal('10'))
    seed_scoring()
    sent = []
    scoring_ticks = []
    leadership_ticks = []
    score = update_scores.run_one
    respond_score = respond(scores)

    def post(*args, **kwargs):
        sent.extend(item['package'] for item in json.loads(kwargs['json']['input']))
        return respond_score(*args, **kwargs)

    def run_scoring():
        scoring_ticks.append(time.time())
        return score()

    monkeypatch.setattr(ai.transport, 'post', post)
    monkeypatch.setattr(update_scores, 'run_one', run_scoring)
    monkeypatch.setattr(update_scores, '_MEMO', {})
    monkeypatch.setattr(worker.concurrent.futures, 'ThreadPoolExecutor', InlinePool)
    monkeypatch.setattr(worker, 'periodic_ticks', lambda now, _: leadership_ticks.append(now))
    monkeypatch.setattr(worker, 'reconcile_interrupted_advisory_jobs', lambda: None)
    monkeypatch.setattr(worker.operations, 'collect_alerts', lambda **_: None)
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '1')

    ticks = 0
    ready = tmp_path / 'scoring-ready'
    with former_coordinator(ready, HOLD_SCORING, str(NOW)) as former:
        [held_charge] = ledger_rows()
        assert held_charge.status == 'sent' and held_charge.call_id
        seed_replacement_score()
        former.stdin.write(b'r')
        former.stdin.flush()
        wait_for_marker(former, ready.with_suffix('.released'))

        def step(_):
            nonlocal ticks
            ticks += 1
            clock.value = NOW + ticks * 6
            if ticks == 2:
                assert leadership_ticks == scoring_ticks == [NOW + 6]
                assert sent == []
                with Session() as session:
                    observed = session.execute(select(update_scores.UpdateScore.name, update_scores.UpdateScore.state)).all()
                    assert observed == [('fixture', 'running')]
                [still_held] = ledger_rows()
                assert (still_held.id, still_held.status, still_held.call_id) == (held_charge.id, 'sent', held_charge.call_id)
                former.stdin.write(b'f')
                former.stdin.flush()
                assert former.wait(timeout=25) == 0, former.stderr.read().decode(errors='replace')
            # A serial worker can give triage the first tick after scoring.
            return ticks >= 4 or (ticks >= 3 and bool(sent))

        monkeypatch.setattr(worker.stop, 'wait', step)
        with worker_registry.Registration() as node:
            worker._loop(node)

    assert len(scoring_ticks) == 2
    assert sent == ['later']
    with Session() as session:
        score_rows = session.scalars(select(update_scores.UpdateScore)).all()
        assert sorted((row.name, row.state, row.score) for row in score_rows) == [
            ('fixture', 'complete', 40), ('later', 'complete', 40),
        ]
        runs = session.scalars(select(ai_runs.AIRun)).all()
        assert len(runs) == 2 and all((run.purpose, run.state, run.calls) == ('update_scoring', 'complete', 1) for run in runs)
        calls = session.scalars(select(ai_runs.AICall)).all()
    charges = ledger_rows()
    assert len(charges) == len(calls) == 2
    assert {row.call_id for row in charges} == {call.id for call in calls}
    assert {row.run_id for row in charges} == {run.id for run in runs} == {row.run_id for row in score_rows}
    assert held_charge.id in {row.id for row in charges}
    assert all(row.status == 'settled' and row.actual_usd > 0 and row.reset_at == RESET for row in charges)


@pytest.mark.parametrize('has_headroom', [True, False], ids=['score-fits', 'score-deferred'])
def test_replacement_keeps_the_budget_charge_from_a_crashed_scorer(admin, monkeypatch, clock, tmp_path, has_headroom):
    cap = Decimal('10') if has_headroom else scoring_quote() * Decimal('1.75')
    configure(cap)
    seed_scoring()

    sent = []
    quotes = []
    leadership = []
    score_response = respond(scores)
    reserve = ai_budget.reserve

    def post(*args, **kwargs):
        sent.extend(item['package'] for item in json.loads(kwargs['json']['input']))
        return score_response(*args, **kwargs)

    def reserve_score(payload):
        quotes.append(ai_pricing.reservation(payload)['amount_usd'])
        return reserve(payload)

    monkeypatch.setattr(ai.transport, 'post', post)
    monkeypatch.setattr(ai_budget, 'reserve', reserve_score)
    monkeypatch.setattr(update_scores, '_MEMO', {})
    monkeypatch.setattr(worker.concurrent.futures, 'ThreadPoolExecutor', InlinePool)
    monkeypatch.setattr(worker, 'periodic_ticks', lambda now, _: leadership.append(now))
    monkeypatch.setattr(worker, 'reconcile_interrupted_advisory_jobs', lambda: None)
    monkeypatch.setattr(worker.operations, 'collect_alerts', lambda **_: None)
    monkeypatch.setenv('MRPATCHY_AI_CONCURRENCY', '1')

    with former_coordinator(tmp_path / 'outbound', HOLD_SCORING, str(NOW)) as former:
        [transmitted] = ledger_rows()
        assert transmitted.status == 'sent' and transmitted.call_id and transmitted.reset_at == RESET
        with Session() as session:
            first = session.scalars(select(update_scores.UpdateScore)).one()
            assert first.state == 'running' and first.run_id == transmitted.run_id
        seed_replacement_score()
        former.kill()
        assert former.wait(timeout=15) != 0

    clock.value = NOW + 6
    ticks = 0

    def step(_):
        nonlocal ticks
        ticks += 1
        assert ticks < 5, 'Replacement worker did not drain'
        return ticks >= 2

    monkeypatch.setattr(worker.stop, 'wait', step)
    with worker_registry.Registration() as node:
        worker._loop(node)

    assert set(leadership) == {NOW + 6}
    [quote] = quotes
    with Session() as session:
        results = {row.name: row for row in session.scalars(select(update_scores.UpdateScore))}
        first, later = results['fixture'], results['later']
        stopped_run = session.get(ai_runs.AIRun, first.run_id)
        previous_call = session.get(ai_runs.AICall, transmitted.call_id)
        assert (first.state, first.score, first.attempted) == ('error', None, NOW)
        assert (stopped_run.id, stopped_run.state, stopped_run.calls) == (transmitted.run_id, 'interrupted', 1)
        assert previous_call.run_id == stopped_run.id and previous_call.status == 'unavailable'
        retained = session.get(ai_budget.BudgetEntry, transmitted.id)
        assert (retained.status, retained.reservation_usd, retained.call_id, retained.reset_at) == (
            'sent', transmitted.reservation_usd, transmitted.call_id, RESET,
        )
        budget = ai_budget.status(session)
        assert budget['unreconciled_call_count'] == 1
        assert Decimal(budget['uncertain_usd']) == transmitted.reservation_usd
        restarted_run = session.get(ai_runs.AIRun, later.run_id)
        new_receipts = session.scalars(select(ai_runs.AICall).where(ai_runs.AICall.run_id == restarted_run.id)).all()
    charges = ledger_rows()

    if has_headroom:
        assert sent == ['later']
        assert (later.state, later.score, restarted_run.state, restarted_run.calls) == ('complete', 40, 'complete', 1)
        [new_charge] = [row for row in charges if row.run_id == restarted_run.id]
        [new_receipt] = new_receipts
        assert new_receipt.id == new_charge.call_id and new_receipt.status == 'estimated'
        assert new_charge.status == 'settled' and new_charge.actual_usd > 0 and new_charge.reset_at == RESET
        assert Decimal(budget['counted_usd']) == transmitted.reservation_usd + new_charge.actual_usd
    else:
        assert quote <= cap < transmitted.reservation_usd + quote
        assert sent == [] and new_receipts == []
        assert [row.id for row in charges] == [transmitted.id]
        assert (later.state, later.score, restarted_run.state, restarted_run.calls) == ('deferred', None, 'deferred', 0)
        assert later.next_at == pytest.approx(RESET, abs=1)
        assert Decimal(budget['counted_usd']) == transmitted.reservation_usd


HOLD_PARALLEL_SCORING = """
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
import sys
import threading
import time
import uuid

import pytest

from app import ai, update_scores
from app.coordination import Lock
from tests.pricing_catalog import pin_fresh_pricing_catalog
from tests.test_ai_daily_cap_billable_paths import respond, scores

ready = Path(sys.argv[1])
now = float(sys.argv[2])
first_sent = threading.Event()
finish = threading.Event()
sent = 0
guard = threading.Lock()
reply = respond(scores)

def post(*args, **kwargs):
    global sent
    with guard:
        sent += 1
        if sent == 1:
            first_sent.set()
        elif sent == 2:
            ready.touch()
    assert finish.wait(timeout=60), 'Scoring fixture did not receive a release'
    return reply(*args, **kwargs)

with pytest.MonkeyPatch.context() as patch, Lock('scheduler'):
    patch.setattr(time, 'time', lambda: now)
    patch.setattr(ai.transport, 'post', post)
    # Use distinct run-lock buckets so a synthetic collision cannot
    # serialize the two fixture calls.
    run_ids = iter([uuid.UUID(int=1), uuid.UUID(int=2)])
    patch.setattr(update_scores, 'uuid', SimpleNamespace(uuid4=lambda: next(run_ids)))
    pin_fresh_pricing_catalog(patch)
    group = update_scores.ScoringGroup()
    assert group.acquire()
    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(update_scores.run_one, group=group)
            try:
                assert first_sent.wait(timeout=25), 'First score did not reach the provider'
                second = executor.submit(update_scores.run_one, group=group)
                assert sys.stdin.buffer.read(1) == b'f'
            finally:
                finish.set()
            first.result(timeout=20)
            second.result(timeout=20)
    finally:
        group.release()
"""


def test_recovering_parallel_scoring_keeps_both_transmitted_charges(admin, monkeypatch, clock, tmp_path):
    configure(Decimal('10'))
    seed_scoring()
    with Session.begin() as session:
        # The older host fills the first batch, leaving the second host
        # available to its sibling while that first request is held.
        session.add_all([
            Package(id=f'cap-score:fixture-{n}', host_id='cap-score', name=f'fixture-{n}',
                    installed='1', candidate='2', available_since=NOW - 3500)
            for n in range(4)
        ])
        session.add(Host(id='cap-score-parallel', name='Parallel fixture', address='192.0.2.12',
                         fingerprint='', state='online', inventory={'os': 'ID=debian'}))
        session.add(Package(id='cap-score-parallel:parallel', host_id='cap-score-parallel', name='parallel',
                            installed='1', candidate='2', available_since=NOW - 60))

    response = respond(scores)
    sent = []

    def post(*args, **kwargs):
        sent.extend(item['package'] for item in json.loads(kwargs['json']['input']))
        return response(*args, **kwargs)

    monkeypatch.setattr(ai.transport, 'post', post)
    monkeypatch.setattr(update_scores, '_MEMO', {})
    with former_coordinator(tmp_path / 'parallel-ready', HOLD_PARALLEL_SCORING, str(NOW)) as former:
        transmitted = {row.id: row for row in ledger_rows()}
        assert len(transmitted) == 2
        assert all(row.status == 'sent' and row.call_id and row.reset_at == RESET
                   for row in transmitted.values())
        with Session() as session:
            rows = list(session.scalars(select(update_scores.UpdateScore)))
            assert len(rows) == 6
            assert all(row.state == 'running' for row in rows)
            assert {row.run_id for row in rows} == {row.run_id for row in transmitted.values()}
        seed_replacement_score()
        former.kill()
        assert former.wait(timeout=15) != 0

    clock.value = NOW + 6
    with Lock('scheduler'):
        update_scores.run_one()

    assert sent == ['later']
    with Session() as session:
        rows = {row.name: row for row in session.scalars(select(update_scores.UpdateScore))}
        later = rows.pop('later')
        assert (later.state, later.score) == ('complete', 40)
        assert len(rows) == 6
        assert all((row.state, row.score, row.attempted) == ('error', None, NOW) for row in rows.values())
        for receipt in transmitted.values():
            run = session.get(ai_runs.AIRun, receipt.run_id)
            assert (run.state, run.calls) == ('interrupted', 1)
            prior = session.get(ai_budget.BudgetEntry, receipt.id)
            assert (prior.status, prior.call_id, prior.reservation_usd) == (
                'sent', receipt.call_id, receipt.reservation_usd,
            )
        [settled] = session.scalars(select(ai_budget.BudgetEntry).where(
            ai_budget.BudgetEntry.run_id == later.run_id,
        )).all()
        assert settled.status == 'settled' and settled.actual_usd > 0
        budget = ai_budget.status(session)
        retained = sum((row.reservation_usd for row in transmitted.values()), Decimal(0))
        assert budget['unreconciled_call_count'] == 2
        assert Decimal(budget['uncertain_usd']) == retained
        assert Decimal(budget['counted_usd']) == retained + settled.actual_usd
