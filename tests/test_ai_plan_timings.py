"""Stage-timing summaries for security plans and release configuration reviews (#2748)."""
import json

import httpx
import pytest

from app import advisory_plans, ai, ai_runs
from app.db import Host, Session, Setting
from app.security import seal

PLAN_STAGES = {
    'provider_admission', 'provider', 'receipt_persistence', 'usage_persistence', 'result_persistence', 'run',
    'budget_reserve_lock_wait', 'budget_reserve_lock_hold', 'budget_reconcile_lock_wait', 'budget_reconcile_lock_hold',
}
TRIAGE_STAGES = {
    'provider_admission', 'provider', 'receipt_persistence', 'usage_persistence', 'ssh_evidence',
    'evidence_persistence', 'result_persistence', 'run', 'admission', 'queue_age', 'file_provenance',
    'trusted_verification', 'known_good_lookup', 'claim_lock', 'claim_lock_hold',
    'budget_reserve_lock_wait', 'budget_reserve_lock_hold', 'budget_reconcile_lock_wait', 'budget_reconcile_lock_hold',
}


def _seed():
    with Session() as s:
        for identifier, purpose, state, finished in (
            ('plan-good', 'security_plan', 'complete', 10),
            ('plan-failed', 'security_plan', 'error', 11),
            ('plan-running', 'security_plan', 'running', 0),
            ('release-good', 'release_configuration', 'complete', 12),
            ('triage-run', 'triage', 'complete', 13),
            ('scoring-run', 'update_scoring', 'complete', 14),
        ):
            s.add(ai_runs.AIRun(id=identifier, purpose=purpose, state=state, started=finished,
                                finished=finished, subject='/private/plan-subject'))
        for identifier, stage, created, message in (
            ('plan-good', 'provider', 20, 'provider: 100.000 ms; outcome=complete'),
            ('plan-good', 'budget_reserve_lock_wait', 21, 'budget reserve lock wait: 1.500 ms; outcome=complete'),
            ('plan-failed', 'provider', 22, 'provider: 300.000 ms; outcome=error'),
            ('plan-failed', 'run', 23, 'run: 310.000 ms; outcome=error'),
            ('plan-running', 'provider', 24, 'provider: 999.000 ms; outcome=complete'),
            ('release-good', 'provider', 30, 'provider: 5000.000 ms; outcome=complete'),
            ('release-good', 'result_persistence', 31, 'result persistence: 4.000 ms; outcome=complete'),
            ('triage-run', 'provider', 40, 'provider: 7.000 ms; outcome=complete'),
            ('triage-run', 'ssh_evidence', 41, 'ssh evidence: 8.000 ms; outcome=complete'),
            ('scoring-run', 'provider', 50, 'provider: 9.000 ms; outcome=complete'),
        ):
            s.add(ai_runs.AIEvent(run_id=identifier, stage='timing_' + stage, created=created, message=message))
        s.commit()


def test_security_plan_summary_samples_only_plan_runs_and_plan_stages(admin):
    _seed()
    response = admin.get('/api/ai/triage/timings', params={'purpose': 'security_plan'})
    assert response.status_code == 200
    data = response.json()
    assert data['purpose'] == 'security_plan'
    assert set(data['stages']) == PLAN_STAGES
    assert data['sampled_runs'] == 2 and data['runs_without_samples'] == 0 and data['discarded_events'] == 0
    assert data['first_sample_at'] == 20 and data['last_sample_at'] == 23
    assert data['stages']['provider'] == {'samples': 2, 'errors': 1, 'p50_ms': 100.0, 'p95_ms': 300.0}
    assert data['stages']['budget_reserve_lock_wait'] == {'samples': 1, 'errors': 0, 'p50_ms': 1.5, 'p95_ms': 1.5}
    assert data['stages']['run'] == {'samples': 1, 'errors': 1, 'p50_ms': 310.0, 'p95_ms': 310.0}
    assert '/private/plan-subject' not in response.text


def test_release_configuration_summary_samples_only_release_runs(admin):
    _seed()
    response = admin.get('/api/ai/triage/timings', params={'purpose': 'release_configuration'})
    assert response.status_code == 200
    data = response.json()
    assert data['purpose'] == 'release_configuration' and set(data['stages']) == PLAN_STAGES
    assert data['sampled_runs'] == 1
    assert data['stages']['provider'] == {'samples': 1, 'errors': 0, 'p50_ms': 5000.0, 'p95_ms': 5000.0}
    assert data['stages']['result_persistence']['samples'] == 1
    assert '/private/plan-subject' not in response.text


def test_existing_activity_stage_keys_are_unchanged(admin):
    _seed()
    triage = admin.get('/api/ai/triage/timings').json()
    scoring = admin.get('/api/ai/triage/timings', params={'purpose': 'update_scoring'}).json()
    assert set(triage['stages']) == TRIAGE_STAGES
    assert set(scoring['stages']) == TRIAGE_STAGES | {'oldest_update_age', 'host_activity_wait'}
    assert triage['stages']['provider']['p50_ms'] == 7.0 and scoring['stages']['provider']['p50_ms'] == 9.0


@pytest.mark.parametrize('purpose', ['connection_test', 'worker', 'Security_plan', 'release_configuration '])
def test_other_activities_remain_rejected(admin, purpose):
    assert admin.get('/api/ai/triage/timings', params={'purpose': purpose}).status_code == 400


@pytest.mark.parametrize('purpose', ['security_plan', 'release_configuration'])
def test_plan_summaries_remain_admin_only(client, purpose):
    assert client.get('/api/ai/triage/timings', params={'purpose': purpose}).status_code in (401, 403)


def test_real_security_plan_run_is_summarized(admin, monkeypatch):
    with Session() as s:
        s.add(Host(id='plan-host', name='Plan fixture', address='192.0.2.40', fingerprint=''))
        s.add(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model'}))
        s.add(Setting(key='openai_key', value={'encrypted': seal('private-key')}))
        s.commit()
    result = {'summary': 'bounded plan'}
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: httpx.Response(
        200, json={'status': 'completed', 'output': [{'content': [{'type': 'output_text', 'text': json.dumps(result)}]}]},
        request=httpx.Request('POST', ai.URL)))
    saved = []
    schema = {'type': 'object', 'properties': {'summary': {'type': 'string'}}, 'required': ['summary'],
              'additionalProperties': False}
    advisory_plans.generate(model='fixture-model', host_id='plan-host', subject='/private/plan-subject',
                            schema_name='security_plan', instructions='fixture', evidence={'private': 'evidence'},
                            schema=schema, secret=lambda: 'private-key', validate=lambda content: None,
                            persist=lambda content, run_id: saved.append(run_id))
    assert len(saved) == 1
    response = admin.get('/api/ai/triage/timings', params={'purpose': 'security_plan'})
    data = response.json()
    assert data['sampled_runs'] == 1 and data['runs_without_samples'] == 0
    for stage in ('provider_admission', 'provider', 'receipt_persistence', 'usage_persistence',
                  'result_persistence', 'run'):
        assert data['stages'][stage]['samples'] == 1 and data['stages'][stage]['errors'] == 0, stage
    for secret in ('private-key', '/private/plan-subject', 'evidence'):
        assert secret not in response.text
