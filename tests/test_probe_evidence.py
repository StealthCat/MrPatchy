import pytest

from app import app_probes
from app.db import Job, Session
from tests.test_app_probes import probe, result, run, seed


@pytest.mark.parametrize('after', [None, {}, result(('web', False), ('web', False)),
                                  {'results': [{'name': 'web', 'ok': False, 'detail': 'timeout'}]}])
def test_unknown_after_cannot_hide_behind_preexisting_failure(admin, monkeypatch, after):
    seed('gap', [probe()])
    run(monkeypatch, 'gap', [result(('web', False)), after])
    with Session() as s:
        job = s.get(Job, 'gap-job')
        assert job.state == 'failed'
        comparison = job.payload['_probe_comparison']
        assert comparison['unavailable_required'] == ['web']
        assert not comparison['pre_existing_probe_failures'] and not comparison['passed']


def test_probe_data_is_bounded_and_bound_to_review(admin, monkeypatch):
    seed('privacy', [probe()])
    def sample(ok):
        return {'results': [{'name': 'web', 'ok': ok, 'detail': 'SECRET', 'body': 'SECRET'}], 'debug': 'SECRET'}
    run(monkeypatch, 'privacy', [sample(True), sample(False)])
    with Session() as s:
        job = s.get(Job, 'privacy-job')
        assert 'SECRET' not in repr(job.payload) + job.output
        for phase in ('_probes_before', '_probes_after'):
            receipt = job.payload[phase]
            assert receipt['job_id'] == job.id and receipt['host_id'] == job.host_id
            assert receipt['revision'] == app_probes.revision(app_probes.normalize([probe()]))
            assert receipt['received_at'] > 0


def test_baseline_error_omits_remote_text(admin, monkeypatch):
    seed('private', [probe()])
    assert 'patch' not in run(monkeypatch, 'private', [RuntimeError('SECRET')])
    with Session() as s:
        job = s.get(Job, 'private-job')
        assert job.state == 'failed' and 'SECRET' not in job.output


def test_timeout_blocks_only_the_unavailable_required_probe(admin, monkeypatch):
    seed('two', [probe(), probe(name='other')])
    before = result(('web', True), ('other', False))
    after = result(('web', True), ('other', False))
    after['results'][1]['detail'] = 'timeout'
    run(monkeypatch, 'two', [before, after])
    with Session() as s:
        job = s.get(Job, 'two-job')
        assert job.state == 'failed' and job.payload['_probe_attention'] == ['other']


def test_expired_baseline_never_reaches_installation(admin, monkeypatch):
    seed('expired', [probe()])
    monkeypatch.setattr(app_probes, 'BASELINE_SECONDS', -1)
    assert 'patch' not in run(monkeypatch, 'expired', [result(('web', True))])
    with Session() as s:
        assert 'baseline expired' in s.get(Job, 'expired-job').output


def test_collection_deadline_and_revision():
    from types import SimpleNamespace
    probes = app_probes.normalize([probe()])
    assert app_probes.revision(probes) != app_probes.revision(app_probes.normalize([probe(port=9000)]))
    from unittest.mock import patch
    with patch.object(app_probes, 'time', SimpleNamespace(monotonic=iter([0, 201]).__next__, time=lambda: 201)):
        receipt = app_probes.collect(SimpleNamespace(id='j'), SimpleNamespace(id='h'), probes,
                                     lambda *a, **kw: result(('web', True)))
        assert not app_probes.baseline_trusted(probes, receipt)


@pytest.mark.parametrize('case', ['fresh', 'old', 'future', 'reversed', 'wrong_host', 'wrong_job',
                                  'missing', 'changed', 'removed', 'empty', 'regressed', 'unavailable',
                                  'no_probes', 'preexisting', 'optional'])
def test_rollout_checks_predecessor_at_installation(admin, monkeypatch, case):
    from app.db import Setting
    definitions = [] if case == 'no_probes' else [probe(required=case != 'optional')]
    seed('canary', definitions)
    seed('next', [])
    ok = case != 'preexisting'
    run(monkeypatch, 'canary', [result(('web', ok)), result(('web', ok))] if definitions else [])
    with Session() as s:
        previous = s.get(Job, 'canary-job')
        assert previous.state == 'complete'
        job = s.get(Job, 'next-job')
        job.payload = {**job.payload, '_depends_on': [previous.id]}
        if definitions:
            payload = dict(previous.payload)
            before, after = dict(payload['_probes_before']), dict(payload['_probes_after'])
            if case in ('old', 'optional'):
                before['received_at'] -= 601
                after['received_at'] -= 600
            if case == 'future':
                after['received_at'] += 600
            if case == 'reversed':
                before['received_at'] += 2
            if case == 'wrong_job':
                after['job_id'] = job.id
            if case == 'wrong_host':
                before['host_id'] = job.host_id
            if case == 'empty':
                after['results'] = []
            if case == 'unavailable':
                after['results'] = [{'name':'web', 'ok':False, 'detail':'timeout'}]
            if case == 'regressed':
                after['results'] = result(('web', False))['results']
            if case in ('changed', 'removed'):
                setting = s.get(Setting, app_probes.key(previous.host_id))
                setting.value = {'probes':app_probes.normalize([probe(port=9)]) if case == 'changed' else []}
            previous.payload = {**payload, '_probes_before':before, '_probes_after':after}
            if case == 'missing':
                previous.payload = {k:v for k,v in previous.payload.items() if k != '_probes_after'}
        s.commit()
    calls = run(monkeypatch, 'next', [])
    with Session() as s:
        following = s.get(Job, 'next-job')
        if case in ('fresh', 'no_probes', 'preexisting', 'optional'):
            assert following.state == 'complete' and calls.count('patch') == 1
        else:
            assert 'patch' not in calls and 'protected-patch' not in calls
            assert following.state == 'failed' and 'Previous rollout' in following.output
