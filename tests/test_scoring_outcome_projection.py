"""Outcome persistence reads identities, not retained scoring explanation text (#2168)."""
import json
import time

import pytest
from sqlalchemy import event, inspect, select
from sqlalchemy.exc import InvalidRequestError

from app import ai, update_scores
from app.db import Base, Host, Package, Session, Setting, engine, init
from app.security import seal


OLD_EXPLANATION = 'retained explanation ' * 600
OLD_LIMITATIONS = 'retained limitations ' * 600


@pytest.fixture
def database(monkeypatch):
    Base.metadata.drop_all(engine)
    init()
    monkeypatch.setattr(update_scores, "_MEMO", {})


def seed():
    with Session.begin() as session:
        host = Host(id='projection-host', name='Fixture', address='192.0.2.1', fingerprint='',
                    inventory={'os': 'ID=debian\nVERSION_ID=12'})
        session.add(host)
        session.merge(Setting(key='config', value={'ai_enabled': True, 'ai_updates_enabled': True,
                                                  'ai_model': 'fixture', 'ai_control_mode': 'unthrottled'}))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        for index in range(5):
            package = Package(id=f'projection-host:pkg{index}', host_id=host.id, name=f'pkg{index}',
                              installed='1', candidate='2', available_since=time.time() - 1000 + index)
            session.add(package)
            session.flush()
            session.add(update_scores.UpdateScore(
                id=update_scores.identity(host, package), host_id=host.id, name=package.name,
                installed='1', candidate='2', state='error', attempted=0,
                explanation=OLD_EXPLANATION, limitations=OLD_LIMITATIONS,
            ))


@pytest.mark.parametrize('outcome', ['complete', 'changed', 'missing', 'malformed', 'blocked', 'transient', 'policy'])
def test_outcome_persistence_projects_only_identity_and_preserves_results(database, monkeypatch, outcome):
    seed()
    monkeypatch.setattr(update_scores, '_MEMO', {})
    after_provider = False
    reads = []
    sent = []

    def observe(connection, cursor, statement, parameters, context, executemany):
        if after_provider and statement.startswith('SELECT update_scores.'):
            reads.append(statement.split('\nFROM', 1)[0].strip())

    def provider(payload, key):
        nonlocal after_provider
        batch = json.loads(payload['input'])
        sent.extend(batch)
        if outcome in ('changed', 'missing'):
            with Session.begin() as session:
                package = session.get(Package, 'projection-host:pkg0')
                if outcome == 'changed':
                    package.candidate = '3'
                else:
                    session.delete(package)
        after_provider = True
        if outcome == 'blocked':
            raise ai.AIError('Fixture refusal', cause='model_refusal')
        if outcome in ('transient', 'policy'):
            raise ai.AIError('Fixture wait', transient=outcome == 'transient',
                             policy_wait=outcome == 'policy', retry_after=60)
        if outcome == 'malformed':
            return {'assessments': []}
        return {'assessments': [{'id': item['id'], 'score': 42, 'confidence': 'high',
                                 'explanation': 'New assessment', 'limitations': 'No advisory evidence'}
                                for item in batch]}

    monkeypatch.setattr(ai, 'request', provider)
    event.listen(engine, 'before_cursor_execute', observe)
    try:
        update_scores.run_one()
    finally:
        event.remove(engine, 'before_cursor_execute', observe)

    assert len(sent) == 5
    expected_reads = (['SELECT update_scores.id, update_scores.host_id, update_scores.name']
                      if outcome in ('complete', 'changed', 'missing') else [])
    assert reads == expected_reads
    with Session() as session:
        rows = list(session.scalars(select(update_scores.UpdateScore).order_by(update_scores.UpdateScore.name)))
        states = [row.state for row in rows]
        if outcome in ('complete', 'changed', 'missing'):
            assert states == (['complete'] * 5 if outcome == 'complete' else ['superseded'] + ['complete'] * 4)
            for row in rows[(0 if outcome == 'complete' else 1):]:
                assert row.score == 42 and row.confidence == 'low'
                assert row.explanation == 'New assessment'
                assert row.limitations.endswith('No advisory evidence')
        else:
            assert states == ['deferred' if outcome in ('transient', 'policy') else 'blocked'] * 5
            assert all(row.limitations == OLD_LIMITATIONS for row in rows)
            assert all(row.explanation != OLD_EXPLANATION for row in rows)
            if outcome in ('transient', 'policy'):
                assert all(row.next_at > row.attempted for row in rows)
            else:
                assert all(row.configuration and row.next_at == 0 for row in rows)
        assert all(row.installed == '1' and row.candidate == '2' for row in rows)


def test_omitted_outcome_fields_refuse_lazy_reads_but_allow_updates(database):
    seed()
    with Session.begin() as session:
        ids = list(session.scalars(select(update_scores.UpdateScore.id)))
        rows = update_scores._batch_scores(session, ids)
        assert set(rows) == set(ids)
        for row in rows.values():
            assert set(inspect(row).dict) - {'_sa_instance_state'} == {'id', 'host_id', 'name'}
            with pytest.raises(InvalidRequestError):
                _ = row.explanation
            row.state = 'error'
            row.explanation = 'Updated without loading old text'
    with Session() as session:
        assert all(row.explanation == 'Updated without loading old text' and row.limitations == OLD_LIMITATIONS
                   for row in session.scalars(select(update_scores.UpdateScore)))
