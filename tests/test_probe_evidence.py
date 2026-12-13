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
