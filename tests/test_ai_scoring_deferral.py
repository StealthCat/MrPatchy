import json
import time
from contextlib import contextmanager
from hashlib import sha256

import httpx
import pytest
from sqlalchemy import event, select

from app import ai, ai_admission, ai_policy, ai_provider_backoff, ai_runs, host_lifecycle, scoring_queue_status, update_scores
from app.coordination import Lock
from app.db import Host, Package, Session, Setting, config, engine
from app.security import seal


def seed():
    with Session() as session:
        session.add(Host(id='score-host', name='Score host', address='192.0.2.1',
            fingerprint='', state='online', inventory={'os':'ID=debian\nVERSION_ID=12'}))
        session.add(Package(id='score-host:fixture', host_id='score-host', name='fixture',
            installed='1', candidate='2', available_since=time.time()-3600))
        session.merge(Setting(key='config', value={'ai_enabled':True,
            'ai_updates_enabled':True, 'ai_model':'fixture-model',
            'ai_control_mode':'rate', 'ai_rate_per_hour':20}))
        session.merge(Setting(key='openai_key', value={'encrypted':seal('fixture-key')}))
        session.commit()


def success(*args, **kwargs):
    items=json.loads(kwargs['json']['input'])
    result={'assessments':[{'id':item['id'], 'score':50, 'confidence':'low',
        'explanation':'Bounded fixture assessment.', 'limitations':'No advisory evidence.'}
        for item in items]}
    return httpx.Response(200, json={'status':'completed', 'output':[{'content':[
        {'type':'output_text', 'text':json.dumps(result)}]}]},
        request=httpx.Request('POST', ai.URL))


def seed_interrupted_scoring():
    seed()
    attempted = time.time() - 60
    with Session() as session:
        host = session.get(Host, 'score-host')
        package = session.get(Package, 'score-host:fixture')
        key = update_scores.identity(host, package)
        session.add(ai_runs.AIRun(id='old-run', purpose='update_scoring', started=attempted + 1))
        for identifier, state, when, run_id in (
            (key, 'running', attempted, 'old-run'),
            ('a' * 64, 'running', attempted + 2, 'old-run'),  # previous link on a newer attempt
            ('b' * 64, 'complete', attempted, 'old-run'),
            ('c' * 64, 'running', attempted, ''),            # no reliable link
        ):
            session.add(update_scores.UpdateScore(
                id=identifier, host_id=host.id, name=package.name, installed='1', candidate='2',
                state=state, attempted=when, run_id=run_id,
            ))
        session.commit()
    return key, attempted


def test_scoring_recovery_updates_exact_scores_even_while_disabled(admin, monkeypatch):
    key, attempted = seed_interrupted_scoring()
    with Session() as session:
        setting = session.get(Setting, 'config')
        setting.value = {**setting.value, 'ai_updates_enabled': False}
        session.commit()
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('recovery sent a provider request'))

    update_scores.run_one()

    with Session() as session:
        assert session.get(ai_runs.AIRun, 'old-run').state == 'interrupted'
        recovered = session.get(update_scores.UpdateScore, key)
        assert (recovered.state, recovered.attempted, recovered.run_id) == ('error', attempted, 'old-run')
        assert 'interrupted' in recovered.explanation.lower()
        for identifier, state in (('a', 'running'), ('b', 'complete'), ('c', 'running')):
            assert session.get(update_scores.UpdateScore, identifier * 64).state == state
        setting = session.get(Setting, 'config')
        setting.value = {**setting.value, 'ai_updates_enabled': True}
        session.commit()

    monkeypatch.setattr(update_scores.time, 'time', lambda: attempted + 3599)
    update_scores.run_one()
    monkeypatch.setattr(update_scores.time, 'time', lambda: attempted + 3600)
    monkeypatch.setattr(ai.transport, 'post', success)
    update_scores.run_one()
    with Session() as session:
        recovered = session.get(update_scores.UpdateScore, key)
        assert recovered.state == 'complete' and recovered.run_id != 'old-run'


def test_scoring_recovery_rolls_back_run_if_score_update_fails(admin):
    key, _ = seed_interrupted_scoring()

    def fail_score_update(_conn, _cursor, statement, _parameters, _context, _many):
        if statement.lstrip().upper().startswith('UPDATE UPDATE_SCORES'):
            raise RuntimeError('fixture rejects score update')

    event.listen(engine, 'before_cursor_execute', fail_score_update)
    try:
        with pytest.raises(RuntimeError, match='fixture rejects score update'):
            update_scores.run_one()
    finally:
        event.remove(engine, 'before_cursor_execute', fail_score_update)

    with Session() as session:
        assert session.get(ai_runs.AIRun, 'old-run').state == 'running'
        assert session.get(update_scores.UpdateScore, key).state == 'running'


@pytest.mark.parametrize('stop_at', ['before-run', 'before-link', 'before-commit', 'after-commit', 'host-wait'])
def test_scoring_waits_to_retry_when_worker_stops_around_publication(admin, monkeypatch, stop_at):
    seed()
    attempted = time.time()
    monkeypatch.setattr(time, 'time', lambda: attempted)
    calls = []

    class WorkerStopped(BaseException):
        '''Stop outside the worker's handled error path.'''

    def stop(*_args, **_kwargs):
        raise WorkerStopped

    def post(*args, **kwargs):
        calls.append(1)
        return success(*args, **kwargs)

    monkeypatch.setattr(ai.transport, 'post', post)
    with monkeypatch.context() as stopping_worker:
        if stop_at == 'before-run':
            stopping_worker.setattr(ai_policy, 'require', stop)
        elif stop_at == 'before-link':
            stopping_worker.setattr(update_scores, 'unseal', stop)
        elif stop_at == 'before-commit':
            stopping_worker.setattr(ai_runs, 'stage_run', stop)
        elif stop_at == 'host-wait':
            stopping_worker.setattr(host_lifecycle, 'activity', stop)
        else:
            stopping_worker.setattr(ai_runs, 'event', stop)
        with pytest.raises(WorkerStopped):
            update_scores.run_one()

    update_scores.run_one()

    with Session() as session:
        row = session.scalars(select(update_scores.UpdateScore)).one()
        runs = session.scalars(select(ai_runs.AIRun)).all()
        if stop_at in ('after-commit', 'host-wait'):
            assert [run.state for run in runs] == ['interrupted']
            assert (row.state, row.attempted, row.run_id) == ('error', attempted, runs[0].id)
        else:
            assert not runs
            assert (row.state, row.attempted, row.run_id) == ('pending', attempted, '')
        status = scoring_queue_status.status(session, config(session), now=attempted)
        assert status['counts']['running'] == 0
        assert status['counts']['retry_wait'] == 1
        assert status['next_eligible_at'] == attempted + 3600
        assert session.scalars(select(ai_runs.AICall)).all() == []
    assert calls == []

    monkeypatch.setattr(time, 'time', lambda: attempted + 3599)
    update_scores.run_one()
    assert calls == []

    monkeypatch.setattr(time, 'time', lambda: attempted + 3600)
    update_scores.run_one()
    with Session() as session:
        row = session.scalars(select(update_scores.UpdateScore)).one()
        assert (row.state, row.score) == ('complete', 50)
        run = session.get(ai_runs.AIRun, row.run_id)
        assert (run.state, run.calls) == ('complete', 1)
    assert calls == [1]


def test_scoring_links_running_attempt_before_entering_host_activity(admin, monkeypatch):
    seed()
    original_activity = host_lifecycle.activity
    observed = []

    @contextmanager
    def inspect_before_acquiring(host_ids, kind):
        with Session() as session:
            score = session.scalars(select(update_scores.UpdateScore)).one()
            run = session.get(ai_runs.AIRun, score.run_id)
            observed.append((score.state, run.state if run else None))
        with original_activity(host_ids, kind):
            yield

    monkeypatch.setattr(host_lifecycle, 'activity', inspect_before_acquiring)
    monkeypatch.setattr(ai.transport, 'post', success)
    update_scores.run_one()

    assert observed == [('running', 'running')]
    with Session() as session:
        score = session.scalars(select(update_scores.UpdateScore)).one()
        assert (score.state, score.score) == ('complete', 50)


def test_scoring_rejects_host_disabled_after_publication(admin, monkeypatch):
    seed()
    original_activity = host_lifecycle.activity

    @contextmanager
    def disable_before_acquiring(host_ids, kind):
        with Session.begin() as session:
            session.get(Host, 'score-host').enabled = False
        with original_activity(host_ids, kind):
            yield

    monkeypatch.setattr(host_lifecycle, 'activity', disable_before_acquiring)
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('Disabled host reached the provider'))
    update_scores.run_one()

    with Session() as session:
        score = session.scalars(select(update_scores.UpdateScore)).one()
        run = session.get(ai_runs.AIRun, score.run_id)
        assert (score.state, run.state, run.calls) == ('error', 'error', 0)
        assert session.scalar(select(ai_runs.AICall.id)) is None


def test_rate_refusal_is_durably_deferred_and_resumes_at_exact_eligibility(admin, monkeypatch):
    seed();floor=time.time()+120
    with Session() as session:
        session.add(ai_admission.Admission(id='global', next_at=floor, admitted=1,
            updated=time.time(), model='fixture-model'))
        session.commit()
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('rate-deferred scoring reached transport'))
    update_scores.run_one()
    with Session() as session:
        row=session.scalar(select(update_scores.UpdateScore))
        assert row.state=='deferred' and row.next_at==pytest.approx(floor, abs=1)
        assert row.score is None and 'queued' in row.explanation.lower()
        first=session.get(ai_runs.AIRun, row.run_id)
        assert first.state=='deferred' and first.calls==0
        session.get(ai_admission.Admission, 'global').next_at=0
        session.commit()
    package=admin.get('/api/hosts/score-host/packages').json()[0]['assessment']
    assert package['state']=='deferred' and package['next_at']==pytest.approx(floor,abs=1)
    ai_runs.heartbeat();status=admin.get('/api/investigation-status').json()
    assert status['scoring_deferred']==1 and status['scoring_next_at']==pytest.approx(floor,abs=1)
    with Session() as session:
        row=session.scalar(select(update_scores.UpdateScore))
        row.next_at=time.time()-1
        session.commit()
    status=admin.get('/api/investigation-status').json()
    assert status['scoring_deferred']==1 and status['reason']=='ready'
    with Session() as session:
        session.scalar(select(update_scores.UpdateScore)).next_at=floor
        session.commit()
    monkeypatch.setattr(update_scores.time, 'time', lambda:floor+1)
    monkeypatch.setattr(ai.transport, 'post', success)
    update_scores.run_one()
    with Session() as session:
        row=session.scalar(select(update_scores.UpdateScore))
        assert row.state=='complete' and row.score==50 and row.next_at==0


def test_transient_sent_failure_uses_shared_floor_without_one_hour_delay(admin, monkeypatch):
    seed();calls=[]
    def provider(*args, **kwargs):
        calls.append(1)
        if len(calls)==1:
            return httpx.Response(503, json={'error':{'code':'server_error'}},
                headers={'retry-after':'90'}, request=httpx.Request('POST', ai.URL))
        return success(*args, **kwargs)
    monkeypatch.setattr(ai.transport, 'post', provider)
    update_scores.run_one()
    with Session() as session:
        row=session.scalar(select(update_scores.UpdateScore))
        shared=session.get(ai_provider_backoff.ProviderBackoff, 'global')
        assert row.state=='deferred' and row.next_at==pytest.approx(shared.blocked_until, abs=1)
        assert row.next_at < row.attempted+3600
        shared.blocked_until=0
        session.get(ai_admission.Admission, 'global').next_at=0
        eligible=row.next_at
        session.commit()
    monkeypatch.setattr(update_scores.time, 'time', lambda:eligible+1)
    update_scores.run_one()
    with Session() as session:
        row=session.scalar(select(update_scores.UpdateScore))
        assert row.state=='complete' and row.score==50 and row.next_at==0
    assert len(calls)==2


def test_changed_evidence_supersedes_deferred_identity(admin, monkeypatch):
    seed();floor=time.time()+120
    with Session() as session:
        session.add(ai_admission.Admission(id='global', next_at=floor, admitted=1,
            updated=time.time(), model='fixture-model'))
        session.commit()
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('rate-deferred scoring reached transport'))
    update_scores.run_one()
    with Session() as session:
        old=session.scalar(select(update_scores.UpdateScore))
        old_id=old.id
        host=session.get(Host, 'score-host')
        host.inventory={'os':'ID=debian\nVERSION_ID=13'}
        session.get(ai_admission.Admission, 'global').next_at=0
        session.commit()
    monkeypatch.setattr(update_scores.time, 'time', lambda:floor+1)
    monkeypatch.setattr(ai.transport, 'post', success)
    update_scores.run_one()
    with Session() as session:
        rows=list(session.scalars(select(update_scores.UpdateScore).order_by(update_scores.UpdateScore.id)))
        stale=next(row for row in rows if row.id==old_id)
        current=next(row for row in rows if row.id!=old_id)
        assert stale.state=='superseded' and stale.next_at==0
        assert current.state=='complete' and current.score==50
        stale.state='deferred';stale.next_at=floor+600
        session.commit()
    update_scores.run_one()
    with Session() as session:
        stale=session.get(update_scores.UpdateScore, old_id)
        assert stale.state=='superseded' and stale.next_at==0
    ai_runs.heartbeat();status=admin.get('/api/investigation-status').json()
    assert status['scoring_deferred']==0 and status['scoring_next_at'] is None



def test_scoring_recovery_preserves_live_run_until_lock_is_released(admin, monkeypatch):
    key, _ = seed_interrupted_scoring()
    with Session() as session:
        setting = session.get(Setting, 'config')
        setting.value = {**setting.value, 'ai_updates_enabled': False}
        session.commit()

    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('recovery sent a provider request'))
    bucket = sha256(b'old-run').hexdigest()[0]
    with Lock('ai-update-scoring-run:' + bucket):
        update_scores.run_one()
        with Session() as session:
            assert session.get(ai_runs.AIRun, 'old-run').state == 'running'
            assert session.get(update_scores.UpdateScore, key).state == 'running'
            assert session.scalar(select(ai_runs.AIEvent).where(ai_runs.AIEvent.run_id == 'old-run')) is None

    update_scores.run_one()
    with Session() as session:
        assert session.get(ai_runs.AIRun, 'old-run').state == 'interrupted'
        assert session.get(update_scores.UpdateScore, key).state == 'error'



def test_scoring_holds_run_ownership_during_provider_work_and_releases_on_stop(admin, monkeypatch):
    seed()
    attempts = []

    class WorkerStopped(BaseException):
        """Simulate process loss before a result or failure is persisted."""

    def stop(_payload, _key):
        run_id = ai_runs.active.get()
        with Session() as session:
            assert session.get(ai_runs.AIRun, run_id).state == 'running'
            score = session.scalar(select(update_scores.UpdateScore))
            assert (score.run_id, score.state) == (run_id, 'running')
        competing_owner = Lock('ai-update-scoring-run:' + sha256(run_id.encode()).hexdigest()[0])
        acquired = competing_owner.acquire(False)
        if acquired:
            competing_owner.release()
        assert not acquired
        attempts.append(run_id)
        raise WorkerStopped

    monkeypatch.setattr(ai, 'request', stop)
    with pytest.raises(WorkerStopped):
        update_scores.run_one()

    assert len(attempts) == 1
    update_scores.run_one()
    with Session() as session:
        assert session.get(ai_runs.AIRun, attempts[0]).state == 'interrupted'
        assert session.scalar(select(update_scores.UpdateScore)).state == 'error'
