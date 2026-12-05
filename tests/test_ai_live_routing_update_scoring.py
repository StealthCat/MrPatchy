"""Explicitly activated per-feature model routing for update-importance scoring (#1939)."""
import json

import httpx
import pytest
from sqlalchemy import select

from app import ai, ai_policy, ai_pricing, ai_runs, scoring_block_notifications, scoring_queue_status, update_scores
from app.db import Session, Setting, config
from test_ai_live_routing import ACTIVE, OVERRIDE, STAGE, activate, stage
from test_scoring_block_notifications import seed, states


def capture(monkeypatch, status=200):
    """Record each scoring request's model and answer with a valid batch (or a rejected key)."""
    calls = []

    def post(url, **kwargs):
        calls.append(kwargs['json']['model'])
        if status != 200:
            return httpx.Response(status, json={'error': {'code': 'invalid_api_key', 'message': 'rejected'}},
                                  request=httpx.Request('POST', ai.URL))
        items = json.loads(kwargs['json']['input'])
        result = {'assessments': [{'id': item['id'], 'score': 50, 'confidence': 'low',
                                   'explanation': 'Bounded fixture assessment.', 'limitations': 'None.'}
                                  for item in items]}
        return httpx.Response(200, json={'status': 'completed', 'output': [{'content': [
            {'type': 'output_text', 'text': json.dumps(result)}]}]}, request=httpx.Request('POST', ai.URL))
    monkeypatch.setattr(ai.transport, 'post', post)
    return calls


def refuse_calls(monkeypatch):
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('No provider call for this route'))


def scores():
    with Session() as s:
        return {row.host_id: (row.state, row.model, row.explanation)
                for row in s.scalars(select(update_scores.UpdateScore))}


def run_models():
    with Session() as s:
        return [row.model for row in s.scalars(select(ai_runs.AIRun).where(ai_runs.AIRun.purpose == 'update_scoring'))]


def blocked_count():
    with Session() as s:
        return scoring_block_notifications.blocked_count(s, config(s))[0]


def activate_override(admin):
    staged = stage(admin, {'update_scoring': OVERRIDE})
    activated = activate(admin, ['update_scoring'], staged)
    assert activated.status_code == 200, activated.text
    return staged


def change_during_admission(monkeypatch, change):
    """Apply a settings change after the batch is admitted and before it is sent."""
    require = ai_policy.require

    def changed(host_ids):
        change()
        return require(host_ids)
    monkeypatch.setattr(ai_policy, 'require', changed)


def test_no_active_override_sends_the_default_model_unchanged(admin, monkeypatch):
    seed()
    stage(admin, {'update_scoring': OVERRIDE})  # Staged only: never live.
    calls = capture(monkeypatch)
    update_scores.run_one()
    assert calls == ['fixture-model']
    assert scores()['one'][:2] == ('complete', 'fixture-model') and run_models() == ['fixture-model']
    features = {row['id']: row for row in admin.get(STAGE).json()['features']}
    assert features['update_scoring']['live_routing'] is True
    assert (features['update_scoring']['model'], features['update_scoring']['model_source']) == (
        'fixture-model', 'default')


def test_activated_override_is_recorded_and_sent(admin, monkeypatch):
    seed()
    activate_override(admin)
    view = admin.get(STAGE).json()
    features = {row['id']: row for row in view['features']}
    assert (features['update_scoring']['model'], features['update_scoring']['model_source']) == (OVERRIDE, 'feature')
    assert features['triage_first']['model_source'] == 'default'
    assert 'update_scoring' in view['live_routing_features']
    calls = capture(monkeypatch)
    update_scores.run_one()
    # The score, its AI run and the provider request all name the routed model.
    assert calls == [OVERRIDE]
    assert scores()['one'][:2] == ('complete', OVERRIDE) and run_models() == [OVERRIDE]


def test_route_change_after_admission_fails_the_batch_without_provider_call(admin, monkeypatch):
    seed()
    staged = activate_override(admin)
    # Deactivate after admission: the batch must not silently fall back to the default model.
    change_during_admission(monkeypatch, lambda: activate(admin, [], staged, revision=1))
    refuse_calls(monkeypatch)
    update_scores.run_one()
    state, model, explanation = scores()['one']
    assert (state, model) == ('error', OVERRIDE) and 'route changed' in explanation
    assert run_models() == []


def test_default_model_change_after_admission_fails_the_batch(admin, monkeypatch):
    seed()

    def change():
        with Session() as s:
            row = s.get(Setting, 'config')
            row.value = {**row.value, 'ai_model': 'other-model'}
            s.commit()
    change_during_admission(monkeypatch, change)
    refuse_calls(monkeypatch)
    update_scores.run_one()
    state, _, explanation = scores()['one']
    assert state == 'error' and 'route changed' in explanation and run_models() == []


def test_unpriced_override_admits_nothing_and_sends_nothing(admin, monkeypatch):
    seed()
    activate_override(admin)
    monkeypatch.setattr(ai_pricing, 'model_status', lambda model: {'ok': False, 'reason': 'Catalog expired.'})
    refuse_calls(monkeypatch)
    update_scores.run_one()
    assert states() == {} and run_models() == []


def test_override_becoming_unpriced_after_admission_fails_safe(admin, monkeypatch):
    seed()
    activate_override(admin)
    change_during_admission(monkeypatch, lambda: monkeypatch.setattr(
        ai_pricing, 'model_status', lambda model: {'ok': False, 'reason': 'Catalog expired.'}))
    refuse_calls(monkeypatch)
    update_scores.run_one()
    state, _, explanation = scores()['one']
    assert state == 'error' and 'cannot be priced' in explanation and run_models() == []


def test_activating_another_feature_does_not_fail_an_admitted_batch(admin, monkeypatch):
    seed()
    staged = stage(admin, {'update_scoring': OVERRIDE, 'startup_plan': OVERRIDE})
    assert activate(admin, ['update_scoring'], staged).status_code == 200
    # An unrelated activation bumps the shared revision but leaves this route unchanged.
    change_during_admission(monkeypatch, lambda: activate(admin, ['update_scoring', 'startup_plan'],
                                                          staged, revision=1))
    calls = capture(monkeypatch)
    update_scores.run_one()
    assert calls == [OVERRIDE] and scores()['one'][0] == 'complete'


def test_blocked_signature_follows_the_routed_model(admin, monkeypatch):
    seed()
    staged = activate_override(admin)
    calls = capture(monkeypatch, status=401)
    update_scores.run_one()
    assert calls == [OVERRIDE] and states() == {'one': 'blocked'}
    # Notification, retry and queue-status predicates use the same routed-model signature.
    assert blocked_count() == 1
    with Session() as s:
        assert scoring_queue_status._signature(s, config(s)) == scores_configuration()
    # Removing the override changes the scoring model, so the score is no longer
    # blocked under the current configuration and the next pass retries it.
    assert activate(admin, [], staged, revision=1).status_code == 200
    assert blocked_count() == 0
    calls = capture(monkeypatch)
    update_scores.run_one()
    assert calls == ['fixture-model'] and scores()['one'][:2] == ('complete', 'fixture-model')


def scores_configuration():
    with Session() as s:
        return s.scalar(select(update_scores.UpdateScore.configuration))


def test_update_scoring_activation_stays_admin_only(client):
    assert client.put(ACTIVE, json={'expected_revision': 0, 'staged_revision': 0,
                                    'features': ['update_scoring']}).status_code == 401
