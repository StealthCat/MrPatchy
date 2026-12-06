"""#2214: score writes are fenced to the exact scoring attempt.

A successor attempt (or recovery) that takes over a package score after this
pass reserved it must not be overwritten by the stale pass's linkage, result,
supersession or error outcome.
"""
import httpx
import pytest
from sqlalchemy import select

from app import ai, ai_runs, update_scores
from app.db import Package, Session
from tests.test_ai_scoring_deferral import seed, success

SUCCESSOR = dict(state='running', run_id='successor-run', score=None, next_at=0.0,
                 configuration='', explanation='successor owns this attempt')


def take_over():
    """Commit a successor attempt from a separate session."""
    with Session() as session:
        row = session.scalars(select(update_scores.UpdateScore).where(update_scores.UpdateScore.name == 'fixture')).one()
        for key, value in SUCCESSOR.items():
            setattr(row, key, value)
        row.attempted = row.attempted + 5
        session.commit()
        return row.attempted


def assert_successor_intact(attempted):
    with Session() as session:
        row = session.scalars(select(update_scores.UpdateScore).where(update_scores.UpdateScore.name == 'fixture')).one()
        assert {key: getattr(row, key) for key in SUCCESSOR} == SUCCESSOR
        assert row.attempted == attempted
        assert row.completed == 0


def test_stale_result_after_evidence_read_does_not_overwrite_successor(admin, monkeypatch):
    seed()
    monkeypatch.setattr(ai.transport, 'post', success)
    taken = {}
    original = update_scores.scoring_inventory_rows

    def read_then_take_over(session, host_ids):
        # Second barrier: the persistence pass has already read the score rows
        # and is reading package evidence when a successor commits.
        rows = list(original(session, host_ids))
        if 'linked' in taken and 'attempted' not in taken:
            taken['attempted'] = take_over()
        return rows

    original_request = ai.request

    def request(*args, **kwargs):
        taken['linked'] = True
        return original_request(*args, **kwargs)

    monkeypatch.setattr(update_scores, 'scoring_inventory_rows', read_then_take_over)
    monkeypatch.setattr(update_scores.ai, 'request', request)
    update_scores.run_one()
    assert 'attempted' in taken
    assert_successor_intact(taken['attempted'])


def test_stale_supersession_does_not_overwrite_successor(admin, monkeypatch):
    seed()
    monkeypatch.setattr(ai.transport, 'post', success)
    taken = {}

    original_identity = update_scores.identity

    def identity(host, package, index=None):
        # Selection computes the real identity; persistence sees changed evidence
        # after a successor has committed.
        if 'linked' in taken:
            if 'attempted' not in taken:
                taken['attempted'] = take_over()
            return 'changed-identity'
        return original_identity(host, package, index)

    original_request = ai.request

    def request(*args, **kwargs):
        taken['linked'] = True
        return original_request(*args, **kwargs)

    monkeypatch.setattr(update_scores, 'identity', identity)
    monkeypatch.setattr(update_scores.ai, 'request', request)
    update_scores.run_one()
    assert 'attempted' in taken
    assert_successor_intact(taken['attempted'])


@pytest.mark.parametrize('status', [400, 503])
def test_stale_provider_error_does_not_overwrite_successor(admin, monkeypatch, status):
    seed()
    taken = {}

    def fail(*_args, **_kwargs):
        taken['attempted'] = take_over()
        return httpx.Response(status, json={'error': {'message': 'fixture'}},
                              request=httpx.Request('POST', ai.URL))

    monkeypatch.setattr(ai.transport, 'post', fail)
    update_scores.run_one()
    assert 'attempted' in taken
    assert_successor_intact(taken['attempted'])


def test_successor_before_linkage_is_not_linked_or_sent(admin, monkeypatch):
    seed()
    calls = []
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: calls.append(1) or success(*a, **k))
    original_unseal = update_scores.unseal
    taken = {}

    def unseal(value):
        taken['attempted'] = take_over()
        return original_unseal(value)

    monkeypatch.setattr(update_scores, 'unseal', unseal)
    update_scores.run_one()
    assert calls == []
    assert_successor_intact(taken['attempted'])


def test_owned_attempt_still_completes(admin, monkeypatch):
    seed()
    monkeypatch.setattr(ai.transport, 'post', success)
    update_scores.run_one()
    with Session() as session:
        row = session.scalars(select(update_scores.UpdateScore)).one()
        assert (row.state, row.score) == ('complete', 50)
        assert row.run_id and row.completed > 0


def test_first_visible_scoring_run_already_owns_its_scores(admin, monkeypatch):
    seed()
    original_event = ai_runs.event
    observed = []

    def event(stage, message, **kwargs):
        if stage == 'starting':
            with Session() as session:
                run = session.get(ai_runs.AIRun, ai_runs.active.get())
                score = session.scalars(select(update_scores.UpdateScore)).one()
                hosts = session.scalars(select(ai_runs.AIRunHost.host_id).where(ai_runs.AIRunHost.run_id == run.id)).all()
                observed.append((run.state, score.state, score.run_id == run.id, hosts))
        return original_event(stage, message, **kwargs)

    monkeypatch.setattr(ai_runs, 'event', event)
    monkeypatch.setattr(ai.transport, 'post', success)
    update_scores.run_one()

    assert observed == [('running', 'running', True, ['score-host'])]


def test_partial_linkage_never_publishes_run_or_sends_request(admin, monkeypatch):
    seed()
    with Session() as session:
        session.add(Package(id='score-host:second', host_id='score-host', name='second',
                            installed='1', candidate='2'))
        session.commit()
    calls = []
    taken = []
    original_unseal = update_scores.unseal

    def unseal(value):
        taken.append(take_over())
        return original_unseal(value)

    monkeypatch.setattr(update_scores, 'unseal', unseal)
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: calls.append(1) or success(*a, **k))
    update_scores.run_one()

    assert calls == []
    assert_successor_intact(taken[0])
    with Session() as session:
        assert session.scalar(select(ai_runs.AIRun.id).where(ai_runs.AIRun.purpose == 'update_scoring')) is None
        second = session.scalars(select(update_scores.UpdateScore).where(update_scores.UpdateScore.name == 'second')).one()
        assert second.state == 'error'
        assert not second.run_id
