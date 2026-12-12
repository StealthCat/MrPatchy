"""AI plan jobs deferred by daily-cap headroom explain the cap and its reset (#2745).

Before this change a plan job that capped admission re-queued because its
reservation exceeded the remaining headroom stored the same generic text as a
rate or provider wait: "AI planning remains queued until the saved shared
eligibility time."
"""
from decimal import Decimal
import time
import uuid

import pytest

from app import ai, ai_admission, plan_deferral, releases, startup_ai, worker
from app.db import Host, Job, Session, Setting
from app.security import seal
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

RESET_TEXT = '2026-11-01 00:00:00 UTC'


@pytest.fixture
def clock(monkeypatch):
    value = Clock(NOW)
    monkeypatch.setattr(time, 'time', value)
    return value


def budget_refusal(reset=RESET, **attributes):
    error = ai.AIError('The configured daily AI spend cap has no remaining safe reservation. '
        'No provider request was sent.', policy_wait=True, retry_after=max(0, reset - NOW))
    error.budget_wait_until = reset
    error.cap_exceeded = None
    for key, value in attributes.items():
        setattr(error, key, value)
    return error


def assert_headroom_output(output):
    assert 'waiting for the daily AI spend cap' in output
    assert "does not cover this plan's conservative reservation" in output
    assert 'Nothing was reserved or sent' in output
    assert 'queued, not discarded' in output
    assert RESET_TEXT in output
    assert 'not a provider invoice' in output
    assert 'saved shared eligibility time' not in output


def assert_detailed_output(output):
    assert 'conservative reservation of $' in output
    assert 'shared daily AI spend cap' in output
    assert 'Nothing was reserved or sent' in output
    assert 'stays queued until the reset at 2026-11-01T00:00:00Z' in output
    assert 'not a provider invoice' in output
    assert 'saved shared eligibility time' not in output


def test_security_plan_headroom_deferral_names_the_cap_and_reset(admin, clock, monkeypatch):
    configure(Decimal(1))
    spend('0.999999')
    job_id, _incident_id = seed_security_plan()
    refuse_transport(monkeypatch)
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.next_at == pytest.approx(RESET, abs=1)
        assert job.payload['_ai_deferred'] is True
        assert_detailed_output(job.output)
    assert ledger_rows() == []
    # The job read API returns the stored explanation unchanged.
    result = admin.get('/api/jobs/' + job_id + '?host_id=cap-plan').json()
    assert result['ai_deferred'] is True
    assert_detailed_output(result['output'])


def seed_startup_plan():
    now = time.time()
    with Session() as session:
        session.add(Host(id='startup-cap-host', name='Startup cap host', address='192.0.2.21',
            fingerprint='', state='online'))
        from app import incidents
        session.add(incidents.PersistenceIncident(id='startup-cap-incident', host_id='startup-cap-host',
            baseline_id='baseline', updated=now, evidence={'changes': []}))
        session.commit()
        return worker.enqueue(session, 'startup-cap-host', 'startup-plan',
            {'incident_id': 'startup-cap-incident', 'expected_updated': repr(now)})


def test_startup_plan_headroom_deferral_names_the_cap_and_reset(admin, clock, monkeypatch):
    job_id = seed_startup_plan()
    monkeypatch.setattr(startup_ai, 'generate', lambda *a, **k: (_ for _ in ()).throw(budget_refusal()))
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.next_at == RESET
        assert job.payload['_ai_deferred'] is True
        assert_headroom_output(job.output)


def seed_release_plan():
    with Session() as session:
        host = Host(id='release-cap-host', name='Release cap host', address='192.0.2.22', fingerprint='fixture')
        row = releases.ReleasePlan(id=str(uuid.uuid4()), host_id=host.id)
        job = Job(id=str(uuid.uuid4()), host_id=host.id, action='release-plan', payload={'plan_id': row.id})
        session.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model'}))
        session.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        row.job_id = job.id
        session.add_all([host, row, job])
        session.commit()
        return job.id


def test_release_plan_headroom_deferral_names_amounts_when_admission_reports_them(admin, clock, monkeypatch):
    job_id = seed_release_plan()
    detail = dict(quote=Decimal('0.0420'), remaining=Decimal('0.0100'), cap=Decimal('1'),
        timezone='Europe/Paris', reset=RESET)
    monkeypatch.setattr(releases, 'build', lambda *a, **k: (_ for _ in ()).throw(budget_refusal(headroom_wait=detail)))
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.next_at == RESET
        assert job.payload['_ai_deferred'] is True
        assert_detailed_output(job.output)
        assert '$0.042, more than the $0.01 that remained of the shared daily AI spend cap of $1 (Europe/Paris day)' in job.output


def test_rate_wait_keeps_the_generic_output(admin, monkeypatch):
    from tests.test_ai_plan_deferral import seed_security_plan as seed_rate_plan
    job_id, _incident_id = seed_rate_plan()
    with Session() as session:
        session.add(ai_admission.Admission(id='global', next_at=time.time() + 120, admitted=1,
            updated=time.time(), model='fixture-model'))
        session.commit()
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('deferred plan reached provider transport'))
    worker.execute(job_id)
    with Session() as session:
        job = session.get(Job, job_id)
        assert job.state == 'queued' and job.payload['_ai_deferred'] is True
        assert job.output == plan_deferral.GENERIC_TIMED


def test_output_reads_only_headroom_refusals():
    assert plan_deferral.output(budget_refusal(), RESET).startswith('AI planning is waiting for the daily AI spend cap')
    # Pauses and provider or rate waits keep the generic texts.
    assert plan_deferral.output(budget_refusal(), 0) == plan_deferral.GENERIC_PAUSED
    assert plan_deferral.output(ai.AIError('wait', policy_wait=True, retry_after=5), NOW + 5) == plan_deferral.GENERIC_TIMED
    provider = ai.AIError('busy', policy_wait=True, retry_after=5)
    provider.provider_wait_until = NOW + 5
    assert plan_deferral.output(provider, NOW + 5) == plan_deferral.GENERIC_TIMED
    transient = ai.AIError('timeout', transient=True, retry_after=5)
    transient.budget_wait_until = RESET
    assert plan_deferral.output(transient, NOW + 5) == plan_deferral.GENERIC_TIMED
    assert plan_deferral.output(ValueError('x'), NOW + 5) == plan_deferral.GENERIC_TIMED
    # A quote above the whole cap is never described as a headroom wait (#2734).
    whole = budget_refusal(cap_exceeded=(Decimal('2'), Decimal('1')))
    assert plan_deferral.output(whole, RESET) == plan_deferral.GENERIC_TIMED
    for bad in (float('inf'), float('nan'), -1, 0, '1', None, True):
        assert plan_deferral.output(budget_refusal(reset=1, budget_wait_until=bad), RESET) == plan_deferral.GENERIC_TIMED


@pytest.mark.parametrize('detail', [
    None, 'malformed', {}, dict(quote='x', remaining=0, cap=1, timezone='UTC'),
    dict(quote=1, remaining=-1, cap=1, timezone='UTC'), dict(quote=1, remaining=0, cap=1, timezone=''),
    dict(quote=float('nan'), remaining=0, cap=1, timezone='UTC'), dict(quote=1, remaining=0, cap=1, timezone=5),
])
def test_malformed_headroom_detail_omits_amounts(detail):
    text = plan_deferral.output(budget_refusal(headroom_wait=detail), RESET)
    assert_headroom_output(text)
    assert 'This plan needs' not in text
