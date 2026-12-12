"""AI plans deferred by daily-cap headroom explain the wait (#2743).

A plan whose conservative reservation fits the whole cap but not the headroom
left in the window is correctly re-queued until the reset. Before this change
its output was the generic "remains queued until the saved shared eligibility
time", the same as a rate or provider wait.
"""
from decimal import Decimal
from pathlib import Path
import time
import uuid

import pytest

from app import ai, ai_budget, releases, ssh, worker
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

GENERIC = 'AI planning remains queued until the saved shared eligibility time.'


@pytest.fixture
def clock(monkeypatch):
    value = Clock(NOW)
    monkeypatch.setattr(time, 'time', value)
    return value


def test_security_plan_deferred_by_headroom_names_the_quote_cap_and_reset(admin, clock, monkeypatch):
    configure(Decimal(1))
    spend('0.999999')
    job_id, _incident_id = seed_security_plan()
    refuse_transport(monkeypatch)
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        # The deferral itself is unchanged.
        assert job.state == 'queued' and job.next_at == RESET
        assert job.payload['_ai_deferred'] is True
        output = job.output
    assert output != GENERIC
    assert output.startswith('This AI plan needs a conservative reservation of $')
    assert 'more than the $0.000001 that remained of the shared daily AI spend cap of $1 (UTC day)' in output
    assert 'Nothing was reserved or sent' in output
    assert 'until the reset at 2026-11-01T00:00:00Z' in output
    assert 'not a provider invoice' in output
    assert ledger_rows() == []


def test_rate_style_plan_wait_keeps_the_generic_output(admin, clock, monkeypatch):
    configure(Decimal(1))
    job_id, _incident_id = seed_security_plan()

    def rate_wait(*args, **kwargs):
        error = ai.AIError('Waiting for the shared AI rate throttle.', policy_wait=True, retry_after=60)
        error.rate_wait_until = NOW + 60
        raise error

    monkeypatch.setattr(ai, 'request', rate_wait)
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.next_at == NOW + 60
        assert job.output == GENERIC


def test_plan_headroom_explanation_reads_only_well_formed_headroom_details():
    assert ai_budget.plan_headroom_explanation(ValueError('cap')) is None
    error = ai.AIError('cap', policy_wait=True, retry_after=5)
    assert ai_budget.plan_headroom_explanation(error) is None
    for malformed in (None, 'text', {}, {'quote': Decimal('0.2')},
                      {'quote': Decimal('0.2'), 'remaining': Decimal('0.1'), 'cap': Decimal(1),
                       'timezone': 'UTC', 'reset': float('inf')}):
        error.headroom_wait = malformed
        assert ai_budget.plan_headroom_explanation(error) is None
    error.headroom_wait = {'quote': Decimal('0.25'), 'remaining': Decimal('0.1'), 'cap': Decimal('2'),
                           'timezone': 'Europe/London', 'reset': RESET}
    valid = error.headroom_wait
    for bad in ({'quote': Decimal('NaN')}, {'remaining': Decimal('-1')}, {'remaining': Decimal('1')},
                {'cap': Decimal('0.1')}, {'timezone': ''}, {'reset': True}):
        error.headroom_wait = {**valid, **bad}
        assert ai_budget.plan_headroom_explanation(error) is None
    error.headroom_wait = valid
    message = ai_budget.plan_headroom_explanation(error)
    assert '$0.25' in message and '$0.1 ' in message and '$2 (Europe/London day)' in message
    assert '2026-11-01T00:00:00Z' in message


def test_release_plan_deferred_by_headroom_stores_the_explanation(admin, monkeypatch, tmp_path):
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
    reset = time.time() + 90

    def headroom(*args, **kwargs):
        error = ai.AIError('The configured daily AI spend cap has no remaining safe reservation.',
            policy_wait=True, retry_after=90)
        error.budget_wait_until = reset
        error.cap_exceeded = None
        error.headroom_wait = {'quote': Decimal('0.4'), 'remaining': Decimal('0.05'), 'cap': Decimal('1'),
                               'timezone': 'UTC', 'reset': reset}
        raise error

    monkeypatch.setattr(releases.ai, 'request', headroom)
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
        job_id, plan_id = job.id, row.id
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        row = session.get(releases.ReleasePlan, plan_id)
        assert job.state == 'queued' and job.next_at == reset and job.payload['_ai_deferred'] is True
        assert row.state == 'planning'
        assert row.error == job.output
        for text in (row.error, job.output):
            assert text.startswith('This AI plan needs a conservative reservation of $0.4, more than the $0.05')
            assert 'shared daily AI spend cap of $1 (UTC day)' in text
