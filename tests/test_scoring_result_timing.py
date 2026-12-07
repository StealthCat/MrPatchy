"""Update scoring records one result-persistence timing per revalidated reply (#1159)."""
from contextlib import contextmanager
import json
import re
import time
from types import SimpleNamespace
import pytest
import sqlalchemy.orm
from sqlalchemy import event, select
from app import ai, ai_runs, scoring_queue_status, update_scores
from app.db import Session, Host, Package, Setting
from app.security import seal


TIMING = re.compile(r'result persistence: [0-9]+\.[0-9]{3} ms; outcome=(complete|error)')


def seed(count=2):
    now = time.time()
    with Session() as s:
        s.add(Host(id='persist-host', name='Fixture', address='192.0.2.1', fingerprint='',
                   inventory={'os': 'ID=debian\nVERSION_ID=12'}))
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_updates_enabled': True,
                                             'ai_model': 'fixture', 'ai_control_mode': 'unthrottled'}))
        s.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        s.add_all(Package(id='persist-host:pkg' + str(i), host_id='persist-host', name='pkg' + str(i),
                          installed='1', candidate='2', available_since=now - 1000 + i) for i in range(count))
        s.commit()


def reply(payload, key):
    return {'assessments': [{'id': r['id'], 'score': 40, 'confidence': 'low', 'explanation': 'Fixture',
                             'limitations': 'No advisory verification'} for r in json.loads(payload['input'])]}


def outcomes():
    """Return (run, result-persistence outcomes, all timing stages) for the only scoring run."""
    with Session() as s:
        run = s.scalar(select(ai_runs.AIRun).where(ai_runs.AIRun.purpose == 'update_scoring'))
        events = list(s.scalars(select(ai_runs.AIEvent).where(
            ai_runs.AIEvent.run_id == run.id, ai_runs.AIEvent.stage.like('timing_%')).order_by(ai_runs.AIEvent.id)))
        persisted = [TIMING.fullmatch(e.message)[1] for e in events if e.stage == 'timing_result_persistence']
        return run, persisted, [e.stage.removeprefix('timing_') for e in events]


def score_states():
    with Session() as s:
        return sorted(row.state for row in s.scalars(select(update_scores.UpdateScore)))


def test_admission_timing_tracks_batch_selection_and_commit_before_provider(admin, monkeypatch):
    seed()
    elapsed = 10.0
    candidates = update_scores.scoring_candidates

    def select_batch(session):
        nonlocal elapsed
        elapsed += 0.1
        yield from candidates(session)

    def write_batch(session, context, instances):
        nonlocal elapsed
        # Charge the initial score inserts. The worker links them to a run later.
        if any(isinstance(row, update_scores.UpdateScore) for row in session.new):
            elapsed += 0.025

    def delayed_provider(payload, key):
        nonlocal elapsed
        elapsed += 8
        return reply(payload, key)

    monkeypatch.setattr(update_scores, 'scoring_candidates', select_batch)
    monkeypatch.setattr(update_scores, 'perf_counter', lambda: elapsed, raising=False)
    monkeypatch.setattr(ai, 'request', delayed_provider)
    event.listen(sqlalchemy.orm.Session, 'before_flush', write_batch)
    try:
        update_scores.run_one()
    finally:
        event.remove(sqlalchemy.orm.Session, 'before_flush', write_batch)

    run, _, stages = outcomes()
    assert run.state == 'complete' and stages.count('admission') == 1
    assert score_states() == ['complete', 'complete']
    result = admin.get('/api/ai/triage/timings', params={'purpose': 'update_scoring'})
    assert result.status_code == 200
    assert result.json()['stages']['admission'] == {
        'samples': 1, 'errors': 0, 'p50_ms': 125.0, 'p95_ms': 125.0,
    }


@pytest.mark.parametrize('refused', [False, True])
def test_host_activity_wait_excludes_provider_and_guard_release(admin, monkeypatch, refused):
    seed()
    elapsed = 10.0
    held = False
    provider_calls = []

    @contextmanager
    def activity(host_ids, kind):
        nonlocal elapsed, held
        assert host_ids == {'persist-host'} and kind == 'ai'
        elapsed += 1.25
        if refused:
            raise update_scores.host_lifecycle.Inactive('Fixture host is disabled')
        held = True
        try:
            yield
        finally:
            held = False
            elapsed += 5

    def provider(payload, key):
        nonlocal elapsed
        assert held
        elapsed += 9
        provider_calls.append(1)
        return reply(payload, key)

    monkeypatch.setattr(update_scores.host_lifecycle, 'activity', activity)
    monkeypatch.setattr(ai_runs.time, 'perf_counter', lambda: elapsed)
    monkeypatch.setattr(ai, 'request', provider)
    update_scores.run_one()

    assert provider_calls == ([] if refused else [1])
    assert not held
    run, persisted, _ = outcomes()
    assert run.state == ('error' if refused else 'complete')
    assert persisted == ([] if refused else ['complete'])
    scoring = admin.get('/api/ai/triage/timings', params={'purpose': 'update_scoring'})
    assert scoring.status_code == 200
    assert scoring.json()['stages']['host_activity_wait'] == {
        'samples': 1, 'errors': int(refused), 'p50_ms': 1250.0, 'p95_ms': 1250.0,
    }
    assert 'host_activity_wait' not in admin.get('/api/ai/triage/timings').json()['stages']


@pytest.mark.parametrize(('offsets', 'expected'), [
    ((-80, -20), 80_000.0),
    ((0, 0), 0.0),
    ((None, -20), None),
    ((1, -20), None),
])
def test_oldest_update_age_only_uses_the_admitted_batch(admin, monkeypatch, offsets, expected):
    seed(count=3)
    now = int(time.time())
    monkeypatch.setattr(update_scores, 'time', SimpleNamespace(time=lambda: now))
    with Session.begin() as s:
        # The oldest package already has an exact completed score and is skipped.
        oldest = s.get(Package, 'persist-host:pkg0')
        oldest.available_since = now - 2000
        key = update_scores.identity(s.get(Host, oldest.host_id), oldest)
        s.add(update_scores.UpdateScore(id=key, host_id=oldest.host_id, name=oldest.name,
                                        installed='1', candidate='2', state='complete', score=40))
        for index, offset in enumerate(offsets, 1):
            s.get(Package, f'persist-host:pkg{index}').available_since = 0 if offset is None else now + offset

    requests = []

    def record_request(payload, key):
        requests.extend(json.loads(payload['input']))
        return reply(payload, key)

    monkeypatch.setattr(ai, 'request', record_request)
    update_scores.run_one()
    assert len(requests) == 2 and {item['package'] for item in requests} == {'pkg1', 'pkg2'}
    assert all('available_since' not in item and 'oldest_update_age' not in item for item in requests)
    assert score_states() == ['complete', 'complete', 'complete']
    summary = admin.get('/api/ai/triage/timings', params={'purpose': 'update_scoring'})
    assert summary.status_code == 200
    assert summary.json()['stages']['oldest_update_age'] == {
        'samples': int(expected is not None), 'errors': 0, 'p50_ms': expected, 'p95_ms': expected,
    }
    assert 'oldest_update_age' not in admin.get('/api/ai/triage/timings').json()['stages']


def test_idle_scoring_does_not_record_an_admission_sample(admin, monkeypatch):
    seed(count=0)
    monkeypatch.setattr(ai, 'request', lambda *_: pytest.fail('idle scoring called the provider'))
    update_scores.run_one()

    with Session() as session:
        assert session.scalar(select(ai_runs.AIRun.id).where(ai_runs.AIRun.purpose == 'update_scoring')) is None


def test_committed_reply_records_one_complete_result_persistence(admin, monkeypatch):
    seed()
    monkeypatch.setattr(ai, 'request', reply)
    update_scores.run_one()
    run, persisted, stages = outcomes()
    assert run.state == 'complete'
    assert persisted == ['complete']
    assert stages.count('run') == 1
    assert score_states() == ['complete', 'complete']


def test_superseded_revalidation_is_still_one_complete_persistence(admin, monkeypatch):
    seed()
    def changed(payload, key):
        # Evidence changes while the provider call is outstanding.
        with Session() as s:
            s.get(Package, 'persist-host:pkg0').candidate = '3'
            s.commit()
        return reply(payload, key)
    monkeypatch.setattr(ai, 'request', changed)
    update_scores.run_one()
    _, persisted, _ = outcomes()
    assert persisted == ['complete']
    assert score_states() == ['complete', 'superseded']


def test_failed_result_write_records_error_and_keeps_retry_behavior(admin, monkeypatch):
    seed()
    monkeypatch.setattr(ai, 'request', reply)
    write_owned = update_scores._write_owned

    def refuse_completion(session, ids, attempted, owner, /, **values):
        # Fail the attempt-fenced completion write (#2214) before it reaches the database.
        if values.get('state') == 'complete':
            raise RuntimeError('fixture database write failure')
        return write_owned(session, ids, attempted, owner, **values)
    monkeypatch.setattr(update_scores, '_write_owned', refuse_completion)
    update_scores.run_one()
    run, persisted, _ = outcomes()
    assert run.state == 'error'
    assert persisted == ['error']
    # Unchanged failure handling: the batch is retried under normal timing, not blocked.
    assert score_states() == ['error', 'error']


@pytest.mark.parametrize('failure', [
    ai.AIError('The model refused this request.', cause='model_refusal'),
    ai.AIError('Model output reached max_output_tokens.', cause='token_budget'),
])
def test_provider_refusals_record_no_result_persistence(admin, monkeypatch, failure):
    seed()
    def refuse(payload, key):
        raise failure
    monkeypatch.setattr(ai, 'request', refuse)
    update_scores.run_one()
    run, persisted, stages = outcomes()
    assert run.state == 'error' and persisted == [] and stages.count('run') == 1
    assert stages.count('admission') == 1
    assert 'complete' not in score_states()


@pytest.mark.parametrize('malformed', [
    lambda batch: {'assessments': batch[:1]},
    lambda batch: {'assessments': [dict(r, id='other') for r in batch]},
    lambda batch: {'assessments': [dict(r, score=101) for r in batch]},
    lambda batch: {'not_assessments': []},
])
def test_malformed_replies_record_no_result_persistence(admin, monkeypatch, malformed):
    seed()
    monkeypatch.setattr(ai, 'request', lambda payload, key: malformed(reply(payload, key)['assessments']))
    update_scores.run_one()
    run, persisted, _ = outcomes()
    assert run.state == 'error' and persisted == []
    assert 'complete' not in score_states()


def test_queue_summary_parses_distribution_once_across_pages(admin, monkeypatch):
    seed(count=11)
    monkeypatch.setattr(scoring_queue_status, 'CHUNK', 2)
    parsed = []
    parse = update_scores._inventory_scoring_context

    def observe(inventory):
        parsed.append(inventory['os'])
        return parse(inventory)

    monkeypatch.setattr(update_scores, '_inventory_scoring_context', observe)
    result = admin.get('/api/update-scores/status')
    assert result.status_code == 200
    assert result.json()['counts']['eligible'] == 11
    assert parsed == ['ID=debian\nVERSION_ID=12']


@pytest.mark.parametrize('manager', ['apt', 'rpm'])
@pytest.mark.parametrize('changed', [False, True])
def test_scoring_reuses_distribution_until_fresh_revalidation(admin, monkeypatch, manager, changed):
    seed(count=5)
    initial_os = 'ID=fixture\nVERSION_ID="1"\nPRETTY_NAME="Fixture Linux"'
    fresh_os = initial_os.replace('VERSION_ID="1"', 'VERSION_ID="2"') if changed else initial_os
    with Session.begin() as session:
        host = session.get(Host, 'persist-host')
        packages = list(session.scalars(select(Package).order_by(Package.available_since)))
        host.inventory = {'os': initial_os, 'package_manager': manager}
        if manager == 'rpm':
            host.inventory = {**host.inventory, 'rpm_packages': [
                {'name': 'pkg0', 'arch': 'noarch', 'evr': evr} for evr in ('0.9-1', '1.0-2')
            ]}
            packages[0].name = 'pkg0:noarch'
            packages[0].id = 'persist-host:pkg0:noarch'
        expected = [{'id': update_scores.identity(host, package), **update_scores.evidence(host, package)}
                    for package in packages]
    assert expected[0]['installed'] == (['0.9-1', '1.0-2'] if manager == 'rpm' else ['1'])

    parsed = []
    parse = update_scores._inventory_scoring_context

    def observe(inventory):
        parsed.append(inventory['os'])
        return parse(inventory)

    def provider(payload, key):
        assert json.loads(payload['input']) == expected
        if changed:
            with Session.begin() as session:
                host = session.get(Host, 'persist-host')
                host.inventory = {**host.inventory, 'os': fresh_os}
        return reply(payload, key)

    monkeypatch.setattr(update_scores, '_MEMO', {})
    monkeypatch.setattr(update_scores, '_inventory_scoring_context', observe)
    monkeypatch.setattr(ai, 'request', provider)
    update_scores.run_one()

    assert score_states() == (['superseded'] if changed else ['complete']) * 5
    assert parsed == [initial_os, fresh_os]
