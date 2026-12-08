"""Live scoring attempts stay reserved even after their nominal retry time."""
from hashlib import sha256
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import event, select

from app import ai, ai_runs, update_scores
from app.coordination import Lock
from app.db import Host, Package, Session, engine
from tests.test_ai_scoring_deferral import seed, success


LIVE_RUN = 'fixture-old-run'
NEW_RUN = 'f12c842e-7f4e-4400-abc4-3c50f99b77c1'


def bucket(run_id):
    return sha256(run_id.encode()).hexdigest()[0]


@pytest.mark.parametrize('link', ['live', 'older_attempt', 'missing'])
def test_retry_distinguishes_a_live_attempt_from_an_old_or_missing_link(admin, monkeypatch, link):
    seed()
    assert bucket(LIVE_RUN) != bucket(NEW_RUN)
    monkeypatch.setattr(update_scores, 'uuid', SimpleNamespace(uuid4=lambda: NEW_RUN))
    attempted = time.time() - 7200
    with Session.begin() as session:
        host = session.get(Host, 'score-host')
        package = session.get(Package, 'score-host:fixture')
        key = update_scores.identity(host, package)
        session.add(ai_runs.AIRun(
            id=LIVE_RUN, purpose='update_scoring',
            started=attempted - 1 if link == 'older_attempt' else attempted + 1,
        ))
        session.add(update_scores.UpdateScore(
            id=key, host_id=host.id, name=package.name, installed=package.installed,
            candidate=package.candidate, state='running', attempted=attempted,
            run_id='missing-run' if link == 'missing' else LIVE_RUN,
        ))

    received = []

    def post(*args, **kwargs):
        received.append(1)
        return success(*args, **kwargs)

    monkeypatch.setattr(ai.transport, 'post', post)
    with Lock('ai-update-scoring-run:' + bucket(LIVE_RUN)):
        update_scores.run_one()
        with Session() as session:
            old_run = session.get(ai_runs.AIRun, LIVE_RUN)
            score = session.get(update_scores.UpdateScore, key)
            assert old_run.state == 'running'
            if link == 'live':
                assert received == []
                assert (score.state, score.run_id, score.attempted) == ('running', LIVE_RUN, attempted)
            else:
                assert received == [1]
                assert (score.state, score.run_id, score.score) == ('complete', NEW_RUN, 50)
    if link == 'live':
        update_scores.run_one()
        assert received == [1]
        with Session() as session:
            assert session.get(ai_runs.AIRun, LIVE_RUN).state == 'interrupted'
            score = session.get(update_scores.UpdateScore, key)
            assert (score.state, score.run_id, score.score) == ('complete', NEW_RUN, 50)


def test_live_links_use_one_read_for_the_candidate_page(admin, monkeypatch):
    seed()
    attempted = time.time() - 7200
    with Session.begin() as session:
        host = session.get(Host, 'score-host')
        packages = [session.get(Package, 'score-host:fixture')]
        for index in range(19):
            name = f'live-package-{index}'
            package = Package(id=f'{host.id}:{name}', host_id=host.id, name=name, installed='1', candidate='2')
            packages.append(package)
            session.add(package)
        session.flush()
        session.add(ai_runs.AIRun(id=LIVE_RUN, purpose='update_scoring', started=attempted + 1))
        for package in packages:
            session.add(update_scores.UpdateScore(
                id=update_scores.identity(host, package), host_id=host.id, name=package.name,
                installed=package.installed, candidate=package.candidate, state='running',
                attempted=attempted, run_id=LIVE_RUN,
            ))

    reads = []

    def observe(_conn, _cursor, statement, *_args):
        sql = statement.lower().lstrip()
        if sql.startswith('select') and 'update_scores' in sql and 'ai_runs' in sql:
            reads.append(statement)

    def unexpected_request(*_args, **_kwargs):
        pytest.fail('A live scoring attempt must not call the provider again')

    monkeypatch.setattr(ai.transport, 'post', unexpected_request)
    with Lock('ai-update-scoring-run:' + bucket(LIVE_RUN)):
        event.listen(engine, 'before_cursor_execute', observe)
        try:
            update_scores.run_one()
        finally:
            event.remove(engine, 'before_cursor_execute', observe)

    assert len(reads) == 1
    with Session() as session:
        scores = list(session.scalars(select(update_scores.UpdateScore)))
        assert len(scores) == 20
        assert all((row.state, row.run_id, row.attempted) == ('running', LIVE_RUN, attempted) for row in scores)
