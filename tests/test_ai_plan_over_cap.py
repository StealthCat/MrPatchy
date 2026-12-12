"""AI plans whose own reservation exceeds the whole daily cap stop once (#2734).

Capped admission refuses such a call as a wait until the reset, but no window
can ever admit it. Before this fix security, startup and release planning
re-queued at every reset forever and reported the work as deferred.
"""
from decimal import Decimal
import json
from pathlib import Path
import time
import uuid

import pytest
from sqlalchemy import func, select

from app import ai, ai_budget, ai_runs, incidents, releases, ssh, worker
from app.db import Host, Job, Session, Setting
from app.security import seal
from target import release
from tests.test_ai_daily_cap_billable_paths import (
    NOW,
    RESET,
    Clock,
    configure,
    ledger_rows,
    refuse_transport,
    seed_security_plan,
    spend,
)
from tests.test_releases import inventory


@pytest.fixture
def clock(monkeypatch):
    value = Clock(NOW)
    monkeypatch.setattr(time, 'time', value)
    return value


def test_security_plan_larger_than_the_whole_cap_fails_once_without_spend(admin, clock, monkeypatch):
    configure(Decimal('0.000001'))
    job_id, _incident_id = seed_security_plan()
    refuse_transport(monkeypatch)
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'failed' and job.next_at == 0
        assert '_ai_deferred' not in job.payload
        assert 'daily spend cap ($0.0000)' in job.output
        assert 'can never be admitted' in job.output
        assert 'Nothing was reserved or sent' in job.output
        assert 'queue the plan again' in job.output
        run = session.scalar(select(ai_runs.AIRun).where(ai_runs.AIRun.purpose == 'security_plan'))
        assert run.state == 'error' and run.calls == 0
        assert ai_runs.status(session)['plan_deferred'] == 0
        assert session.scalar(select(func.count()).select_from(incidents.Plan)) == 0
    # The next window does not pick it up again.
    clock.value = RESET + 5
    worker.execute(job_id)
    with Session() as session:
        assert session.get(Job, job_id).state == 'failed'
    assert ledger_rows() == []


def test_security_plan_over_remaining_headroom_only_still_waits_for_the_reset(admin, clock, monkeypatch):
    configure(Decimal(1))
    spend('0.999999')
    job_id, _incident_id = seed_security_plan()
    refuse_transport(monkeypatch)
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.next_at == RESET
        assert job.payload['_ai_deferred'] is True
    assert ledger_rows() == []


def test_plan_cap_exceeded_reads_only_a_whole_cap_refusal():
    assert ai_budget.plan_cap_exceeded(ValueError('cap')) is None
    headroom = ai.AIError('cap', policy_wait=True, retry_after=5)
    assert ai_budget.plan_cap_exceeded(headroom) is None
    headroom.cap_exceeded = None
    assert ai_budget.plan_cap_exceeded(headroom) is None
    headroom.cap_exceeded = 'malformed'
    assert ai_budget.plan_cap_exceeded(headroom) is None
    whole = ai.AIError('cap', policy_wait=True, retry_after=5)
    whole.cap_exceeded = (Decimal('0.25'), Decimal('0.1'))
    message = ai_budget.plan_cap_exceeded(whole)
    assert '($0.1000)' in message and '($0.2500)' in message


def test_release_plan_review_larger_than_the_whole_cap_blocks_the_plan(admin, monkeypatch, tmp_path):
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
    inspections = []

    def call(host, request, **kwargs):
        inspections.append(request['action'])
        return inspection if request['action'] == 'release-inspect' else {'configs': configs}

    monkeypatch.setattr(ssh, 'call', call)

    def over_cap(payload, *args, **kwargs):
        assert json.loads(payload['input'])['path'] == path
        error = ai.AIError('The configured daily AI spend cap has no remaining safe reservation.',
            policy_wait=True, retry_after=90)
        error.budget_wait_until = time.time() + 90
        error.cap_exceeded = (Decimal('0.4'), Decimal('0.05'))
        raise error

    monkeypatch.setattr(releases.ai, 'request', over_cap)
    with Session() as session:
        host = Host(id='release-cap-host', name='Release cap host', address='192.0.2.41', fingerprint='fixture')
        row = releases.ReleasePlan(id=str(uuid.uuid4()), host_id=host.id)
        job = Job(id=str(uuid.uuid4()), host_id=host.id, action='release-plan', payload={'plan_id': row.id})
        session.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model'}))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        row.job_id = job.id
        session.add_all([host, row, job])
        session.commit()
        job_id, plan_id = job.id, row.id
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        row = session.get(releases.ReleasePlan, plan_id)
        plan = releases.body(row)
        assert job.state == 'complete' and '_ai_deferred' not in job.payload
        assert row.state == 'blocked' and 'review_progress' not in plan
        [blocker] = plan['blockers']
        assert blocker.startswith('The daily spend cap ($0.0500) is smaller than this AI plan')
        assert '($0.4000)' in blocker and 'Nothing was reserved or sent' in blocker
        assert ai_runs.status(session)['plan_deferred'] == 0
    # One inspection only: the plan is not re-run at every reset.
    assert inspections.count('release-inspect') == 1
