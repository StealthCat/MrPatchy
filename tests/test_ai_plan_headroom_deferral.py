"""A release plan deferred by daily-cap headroom stores the explanation as its error (#2743).

#2745 explains the wait in the plan job's output. ``releases.build`` also keeps
the plan ``planning`` with an ``error`` the release page shows; before this
change that stayed the generic capped-admission refusal.
"""
from decimal import Decimal
from pathlib import Path
import time
import uuid

import pytest

from app import ai, releases, ssh, worker
from app.db import Host, Job, Session, Setting
from app.security import seal
from target import release
from tests.test_releases import inventory

REFUSAL = 'The configured daily AI spend cap has no remaining safe reservation.'


@pytest.fixture
def release_plan(monkeypatch, tmp_path):
    path = '/etc/nginx/nginx.conf'
    inv = inventory()
    target = release.transition(inv)
    inspection = {'inventory': inv, 'fingerprint': release.fingerprint(inv), 'target': target, 'blockers': [],
        'custom_validator': True, 'execution_files': {}, 'services': ['nginx.service'],
        'runner_sha256': release.digest(Path(release.__file__).read_bytes())}
    configs = {path: {'package': 'nginx', 'content': 'old\n', 'sha256': release.digest(b'old\n'),
        'uid': 0, 'gid': 0, 'mode': 0o644}}
    monkeypatch.setattr(releases.apt, 'DATA', tmp_path)
    monkeypatch.setattr(releases, 'simulate', lambda *a: (tmp_path, tmp_path / 'apt.conf',
        {'/etc/apt/sources.list': 'deb https://deb.debian.org/debian trixie main\n'}, [],
        [{'action': 'install', 'package': 'nginx', 'version': '2'}]))
    monkeypatch.setattr(releases, 'vendor_files', lambda *a: {path: 'vendor\n'})
    monkeypatch.setattr(ssh, 'call', lambda host, request, **kwargs:
        inspection if request['action'] == 'release-inspect' else {'configs': configs})
    with Session() as session:
        host = Host(id='release-headroom-host', name='Release headroom host', address='192.0.2.42',
                    fingerprint='fixture')
        row = releases.ReleasePlan(id=str(uuid.uuid4()), host_id=host.id)
        job = Job(id=str(uuid.uuid4()), host_id=host.id, action='release-plan', payload={'plan_id': row.id})
        session.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model'}))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        row.job_id = job.id
        session.add_all([host, row, job])
        session.commit()
        return job.id, row.id


def run(monkeypatch, release_plan, error):
    monkeypatch.setattr(releases.ai, 'request', lambda *a, **k: (_ for _ in ()).throw(error))
    job_id, plan_id = release_plan
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        row = session.get(releases.ReleasePlan, plan_id)
        assert job.state == 'queued' and job.payload['_ai_deferred'] is True
        assert row.state == 'planning'
        return job.next_at, job.output, row.error


def test_release_plan_deferred_by_headroom_stores_the_job_explanation_as_its_error(admin, monkeypatch, release_plan):
    reset = time.time() + 90
    error = ai.AIError(REFUSAL, policy_wait=True, retry_after=90)
    error.budget_wait_until = reset
    error.cap_exceeded = None
    error.headroom_wait = {'quote': Decimal('0.4'), 'remaining': Decimal('0.05'), 'cap': Decimal('1'),
                           'timezone': 'UTC', 'reset': reset}
    next_at, output, stored = run(monkeypatch, release_plan, error)
    assert next_at == reset
    assert stored == output
    assert stored.startswith('AI planning is waiting for the daily AI spend cap')
    assert 'This plan needs $0.4000; $0.0500 of the $1.0000 daily cap (UTC day) remained at admission.' in stored


def test_release_plan_rate_wait_keeps_the_refusal_as_its_error(admin, monkeypatch, release_plan):
    error = ai.AIError('Waiting for the shared AI rate throttle.', policy_wait=True, retry_after=60)
    error.rate_wait_until = time.time() + 60
    _next_at, output, stored = run(monkeypatch, release_plan, error)
    assert stored == 'Waiting for the shared AI rate throttle.'
    assert output == 'AI planning remains queued until the saved shared eligibility time.'
