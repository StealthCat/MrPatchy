"""Transient provider failures stop update scoring and AI plan jobs after a bounded number of attempts (#3431)."""
import time

import httpx
from sqlalchemy import select

from app import ai, ai_retry, scoring_block_notifications, update_scores, worker
from app.db import Job, Session, config
from test_ai_live_routing import queue
from test_ai_live_routing_update_scoring import capture, scores, seed
from test_startup_ai import setup_incident


def timeouts(monkeypatch):
    """Every provider request is transmitted and then times out; the clock is controlled."""
    calls = []

    def post(url, **kwargs):
        calls.append(1)
        raise httpx.ReadTimeout('read timed out', request=httpx.Request('POST', ai.URL))
    monkeypatch.setattr(ai.transport, 'post', post)
    clock = [time.time()]
    monkeypatch.setattr(time, 'time', lambda: clock[0])
    return calls, clock


def test_scoring_blocks_after_the_transient_limit(admin, monkeypatch):
    seed()
    calls, clock = timeouts(monkeypatch)
    for _ in range(24 * 60):  # One scheduler pass per simulated minute for a day.
        update_scores.run_one()
        clock[0] += 60
    state, _model, explanation = scores()['one']
    assert len(calls) == ai_retry.MAX_ATTEMPTS
    assert state == 'blocked' and explanation.startswith(update_scores.TRANSIENT_LIMIT_EXPLANATION)
    with Session() as s:
        assert scoring_block_notifications.blocked_count(s, config(s))[0] == 1

    # An administrator retry starts a new bounded series.
    with Session() as s:
        assert scoring_block_notifications.retry(s, config(s)) == 1
        s.commit()
    for _ in range(24 * 60):
        update_scores.run_one()
        clock[0] += 60
    assert len(calls) == 2 * ai_retry.MAX_ATTEMPTS and scores()['one'][0] == 'blocked'


def test_successful_score_clears_transient_count(admin, monkeypatch):
    seed()
    calls, clock = timeouts(monkeypatch)
    update_scores.run_one()
    with Session() as s:
        row = s.scalars(select(update_scores.UpdateScore)).one()
        assert len(calls) == 1 and update_scores.transient_count(row) == 1
        clock[0] = max(clock[0], row.next_at) + 1
    successful = capture(monkeypatch)
    update_scores.run_one()
    with Session() as s:
        row = s.scalars(select(update_scores.UpdateScore)).one()
        assert len(successful) == 1 and row.state == 'complete'
        assert row.configuration == '' and row.next_at == 0


def test_scoring_policy_waits_are_not_counted(admin, monkeypatch):
    seed()
    calls, clock = timeouts(monkeypatch)

    def waiting(*args, **kwargs):
        raise ai.AIError('Shared wait.', policy_wait=True, retry_after=60)
    monkeypatch.setattr(ai, 'request', waiting)
    for _ in range(3 * ai_retry.MAX_ATTEMPTS):
        update_scores.run_one()
        clock[0] += 120
    assert calls == [] and scores()['one'][0] == 'deferred'
    with Session() as s:
        assert s.scalars(select(update_scores.UpdateScore.configuration)).all() == ['']


def test_plan_job_fails_after_the_transient_limit(admin, monkeypatch):
    identifier = setup_incident(admin)
    job_id = queue(admin, identifier).json()['job_id']
    calls, clock = timeouts(monkeypatch)
    for _ in range(40):
        with Session() as s:
            job = s.get(Job, job_id)
            if job.state != 'queued':
                break
            clock[0] = max(clock[0], job.next_at) + 1
        worker.execute(job_id)
    with Session() as s:
        job = s.get(Job, job_id)
        assert job.state == 'failed' and '_ai_deferred' not in job.payload
        assert job.output.startswith('AI planning stopped after 5 transient provider failures in a row.')
    assert len(calls) == ai_retry.MAX_ATTEMPTS
