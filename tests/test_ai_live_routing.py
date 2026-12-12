"""Explicitly activated per-feature model routing for startup plans (#1939)."""
import json

import pytest
from sqlalchemy import select

from app import ai, ai_pricing, worker
from app.db import Audit, Job, Session, Setting
from app.identity import User
from app.security import password_hash
from test_startup_ai import BASE, response, setup_incident

STAGE = '/api/settings/ai-connections'
ACTIVE = STAGE + '/active'
OVERRIDE = 'gpt-4.1-mini'


def stage(admin, overrides, revision=0):
    saved = admin.put(STAGE, json={'expected_revision': revision, 'overrides': overrides})
    assert saved.status_code == 200, saved.text
    return saved.json()['staged_feature_routes']['revision']


def activate(admin, features, staged_revision, revision=0):
    return admin.put(ACTIVE, json={'expected_revision': revision, 'staged_revision': staged_revision,
                                   'features': features})


def queue(admin, identifier):
    path = BASE + '/persistence-incidents/' + identifier
    row = admin.get(BASE + '/persistence-incidents').json()['items'][0]
    return admin.post(path + '/plan', json={'expected_updated': row['updated']})


def capture(monkeypatch, identifier):
    calls = []

    def request(payload, key):
        calls.append(payload['model'])
        return response(identifier)
    monkeypatch.setattr(ai, 'request', request)
    return calls


def test_no_active_override_sends_the_default_model_unchanged(admin, monkeypatch):
    identifier = setup_incident(admin)
    stage(admin, {'startup_plan': OVERRIDE})  # Staged only: never live.
    calls = capture(monkeypatch, identifier)
    queued = queue(admin, identifier)
    assert queued.status_code == 200
    with Session() as s:
        route = s.get(Job, queued.json()['job_id']).payload['ai_route']
        assert (route['source'], route['model']) == ('default', 'test-model')
    worker.execute(queued.json()['job_id'])
    with Session() as s:
        assert s.get(Job, queued.json()['job_id']).state == 'complete'
    assert calls == ['test-model']
    features = {row['id']: row for row in admin.get(STAGE).json()['features']}
    assert features['startup_plan']['model'] == 'test-model'
    assert features['startup_plan']['model_source'] == 'default'


def test_activated_override_is_frozen_audited_and_sent(admin, monkeypatch):
    identifier = setup_incident(admin)
    staged = stage(admin, {'startup_plan': OVERRIDE, 'triage_first': OVERRIDE})
    activated = activate(admin, ['startup_plan'], staged)
    assert activated.status_code == 200, activated.text
    assert activated.json()['active_feature_routes'] == {'revision': 1, 'overrides': {'startup_plan': OVERRIDE}}
    inventory = admin.get(STAGE).json()
    features = {row['id']: row for row in inventory['features']}
    assert (features['startup_plan']['model'], features['startup_plan']['model_source']) == (OVERRIDE, 'feature')
    # Features without live routing keep the default even when staged.
    assert (features['triage_first']['model'], features['triage_first']['model_source']) == ('test-model', 'default')
    assert inventory['live_routing_features'] == ['startup_plan', 'incident_plan', 'release_configuration', 'update_scoring',
                                                'triage_first', 'triage_followup']
    calls = capture(monkeypatch, identifier)
    queued = queue(admin, identifier)
    assert queued.status_code == 200
    with Session() as s:
        route = s.get(Job, queued.json()['job_id']).payload['ai_route']
        assert (route['source'], route['model'], route['revision']) == ('feature', OVERRIDE, 1)
        audits = s.scalars(select(Audit).where(Audit.action == 'activate AI feature models')).all()
        assert len(audits) == 1 and 'startup_plan (inherit → gpt-4.1-mini)' in audits[0].detail
    worker.execute(queued.json()['job_id'])
    assert calls == [OVERRIDE]
    # Activation is idempotent and does not change the revision.
    again = activate(admin, ['startup_plan'], staged, revision=1)
    assert again.json()['active_feature_routes']['revision'] == 1


def test_route_change_after_queueing_fails_safe_without_provider_call(admin, monkeypatch):
    identifier = setup_incident(admin)
    staged = stage(admin, {'startup_plan': OVERRIDE})
    assert activate(admin, ['startup_plan'], staged).status_code == 200
    queued = queue(admin, identifier)
    assert queued.status_code == 200
    # Deactivate: the job must not silently fall back to the default model.
    assert activate(admin, [], staged, revision=1).status_code == 200
    monkeypatch.setattr(ai, 'request', lambda *a: pytest.fail('No provider call after a route change'))
    worker.execute(queued.json()['job_id'])
    with Session() as s:
        job = s.get(Job, queued.json()['job_id'])
        assert job.state == 'failed'
        assert 'route changed' in job.output


def test_unpriced_override_is_blocked_before_transmission(admin, monkeypatch):
    identifier = setup_incident(admin)
    staged = stage(admin, {'startup_plan': OVERRIDE})
    assert activate(admin, ['startup_plan'], staged).status_code == 200
    queued = queue(admin, identifier)
    assert queued.status_code == 200
    monkeypatch.setattr(ai_pricing, 'model_status', lambda model: {'ok': False, 'reason': 'Catalog expired.'})
    monkeypatch.setattr(ai, 'request', lambda *a: pytest.fail('No provider call for an unpriced model'))
    worker.execute(queued.json()['job_id'])
    with Session() as s:
        job = s.get(Job, queued.json()['job_id'])
        assert job.state == 'failed' and 'cannot be priced' in job.output
    # A new request is refused before queueing.
    assert queue(admin, identifier).status_code == 409
    # Activation also rechecks pricing.
    assert activate(admin, ['startup_plan'], staged, revision=1).status_code == 400


def test_legacy_job_without_frozen_route_resolves_at_dispatch(admin, monkeypatch):
    identifier = setup_incident(admin)
    calls = capture(monkeypatch, identifier)
    queued = queue(admin, identifier)
    with Session() as s:
        job = s.get(Job, queued.json()['job_id'])
        job.payload = {key: value for key, value in job.payload.items() if key != 'ai_route'}
        s.commit()
    worker.execute(queued.json()['job_id'])
    assert calls == ['test-model']


def test_activation_validation_and_conflicts(admin):
    setup_incident(admin)
    assert activate(admin, ['startup_plan'], 0).status_code == 400  # Nothing staged.
    staged = stage(admin, {'startup_plan': OVERRIDE, 'triage_followup': OVERRIDE})
    assert activate(admin, ['unknown_feature'], staged).status_code in (400, 422)
    assert activate(admin, ['startup_plan'], staged - 1).status_code == 409
    assert activate(admin, ['startup_plan'], staged, revision=3).status_code == 409
    assert admin.put(ACTIVE, json={'expected_revision': 0, 'staged_revision': staged,
                                   'features': ['startup_plan'], 'extra': 1}).status_code == 422
    with Session() as s:
        assert s.get(Setting, 'ai_active_feature_models') is None


def test_activation_requires_admin_and_csrf(client):
    payload = {'expected_revision': 0, 'staged_revision': 0, 'features': []}
    assert client.put(ACTIVE, json=payload).status_code == 401
    with Session() as s:
        s.add(User(username='operator', password=password_hash('operator-password'), role='operator'))
        s.commit()
    login = client.post('/api/login', json={'username': 'operator', 'password': 'operator-password'})
    assert client.put(ACTIVE, json=payload, headers={'X-CSRF-Token': login.json()['csrf']}).status_code == 403
    assert client.get(STAGE).status_code == 403
    assert json.dumps(payload)  # Payload shape stays JSON-serializable.
