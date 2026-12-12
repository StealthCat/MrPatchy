"""Explicitly activated per-feature model routing for incident (security) plans (#1939)."""
import pytest

from app import ai, ai_connection_inventory, ai_pricing, incidents, worker
from app.db import Job, Session, Setting
from app.security import seal
from test_ai_live_routing import ACTIVE, OVERRIDE, STAGE, activate, stage
from tests.test_incidents import content, recorded  # noqa: F401  (fixture)


@pytest.fixture
def configured(admin, recorded):  # noqa: F811
    identifier, _ = recorded
    with Session() as s:
        s.add(Setting(key='openai_key', value={'encrypted': seal('fixture')}))
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model'}))
        s.commit()
    return identifier


def queue(admin, identifier):
    return admin.post(f'/api/hosts/a/security/incidents/{identifier}/plan', json={})


def capture(monkeypatch, identifier):
    calls = []

    def request(payload, key):
        calls.append(payload['model'])
        return content(identifier)
    monkeypatch.setattr(ai, 'request', request)
    return calls


def job(job_id):
    with Session() as s:
        return s.get(Job, job_id)


def test_no_active_override_sends_the_default_model_unchanged(admin, configured, monkeypatch):
    stage(admin, {'incident_plan': OVERRIDE})  # Staged only: never live.
    calls = capture(monkeypatch, configured)
    queued = queue(admin, configured)
    assert queued.status_code == 200, queued.text
    route = job(queued.json()['job_id']).payload['ai_route']
    assert (route['feature'], route['source'], route['model']) == ('incident_plan', 'default', 'fixture-model')
    worker.execute(queued.json()['job_id'])
    assert job(queued.json()['job_id']).state == 'complete'
    assert calls == ['fixture-model']
    features = {row['id']: row for row in admin.get(STAGE).json()['features']}
    assert (features['incident_plan']['model'], features['incident_plan']['model_source']) == ('fixture-model', 'default')
    assert features['incident_plan']['live_routing'] is True


def test_activated_override_is_frozen_and_sent(admin, configured, monkeypatch):
    staged = stage(admin, {'incident_plan': OVERRIDE, 'startup_plan': OVERRIDE})
    activated = activate(admin, ['incident_plan'], staged)
    assert activated.status_code == 200, activated.text
    assert activated.json()['active_feature_routes']['overrides'] == {'incident_plan': OVERRIDE}
    inventory = admin.get(STAGE).json()
    features = {row['id']: row for row in inventory['features']}
    assert (features['incident_plan']['model'], features['incident_plan']['model_source']) == (OVERRIDE, 'feature')
    # Activating one feature leaves the other inheriting the default.
    assert features['startup_plan']['model_source'] == 'default'
    assert inventory['live_routing_features'] == ['startup_plan', 'incident_plan', 'release_configuration', 'update_scoring',
                                                'triage_first', 'triage_followup']
    calls = capture(monkeypatch, configured)
    queued = queue(admin, configured)
    assert queued.status_code == 200, queued.text
    route = job(queued.json()['job_id']).payload['ai_route']
    assert (route['source'], route['model'], route['revision']) == ('feature', OVERRIDE, 1)
    worker.execute(queued.json()['job_id'])
    assert job(queued.json()['job_id']).state == 'complete'
    assert calls == [OVERRIDE]


def test_related_evidence_scope_records_the_routed_model(admin, configured, monkeypatch):
    staged = stage(admin, {'incident_plan': OVERRIDE})
    assert activate(admin, ['incident_plan'], staged).status_code == 200
    capture(monkeypatch, configured)
    with Session() as s:
        plan = incidents.generate(s, s.get(incidents.Incident, configured), include_related=True)
        assert plan.content['evidence_scope']['model'] == OVERRIDE


def test_route_change_after_queueing_fails_safe_without_provider_call(admin, configured, monkeypatch):
    staged = stage(admin, {'incident_plan': OVERRIDE})
    assert activate(admin, ['incident_plan'], staged).status_code == 200
    queued = queue(admin, configured)
    assert queued.status_code == 200
    # Deactivate: the job must not silently fall back to the default model.
    assert activate(admin, [], staged, revision=1).status_code == 200
    monkeypatch.setattr(ai, 'request', lambda *a: pytest.fail('No provider call after a route change'))
    worker.execute(queued.json()['job_id'])
    row = job(queued.json()['job_id'])
    assert row.state == 'failed' and 'route changed' in row.output


def test_default_model_change_after_queueing_fails_safe(admin, configured, monkeypatch):
    queued = queue(admin, configured)
    assert queued.status_code == 200
    with Session() as s:
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'other-model'}))
        s.commit()
    monkeypatch.setattr(ai, 'request', lambda *a: pytest.fail('No provider call after a route change'))
    worker.execute(queued.json()['job_id'])
    row = job(queued.json()['job_id'])
    assert row.state == 'failed' and 'route changed' in row.output


def test_unpriced_override_is_blocked_before_transmission(admin, configured, monkeypatch):
    staged = stage(admin, {'incident_plan': OVERRIDE})
    assert activate(admin, ['incident_plan'], staged).status_code == 200
    queued = queue(admin, configured)
    assert queued.status_code == 200
    monkeypatch.setattr(ai_pricing, 'model_status', lambda model: {'ok': False, 'reason': 'Catalog expired.'})
    monkeypatch.setattr(ai, 'request', lambda *a: pytest.fail('No provider call for an unpriced model'))
    worker.execute(queued.json()['job_id'])
    row = job(queued.json()['job_id'])
    assert row.state == 'failed' and 'cannot be priced' in row.output
    # A new manual request is refused before queueing.
    assert queue(admin, configured).status_code == 409


def test_legacy_job_without_frozen_route_resolves_at_dispatch(admin, configured, monkeypatch):
    calls = capture(monkeypatch, configured)
    queued = queue(admin, configured)
    with Session() as s:
        row = s.get(Job, queued.json()['job_id'])
        row.payload = {key: value for key, value in row.payload.items() if key != 'ai_route'}
        s.commit()
    worker.execute(queued.json()['job_id'])
    assert calls == ['fixture-model']


def enable_automatic(host='a'):
    with Session() as s:
        s.add(Setting(key='security-policy:' + host, value={'auto_ai_plan': True}))
        s.commit()


def test_automatic_plans_freeze_the_active_route(admin, configured, monkeypatch):
    staged = stage(admin, {'incident_plan': OVERRIDE})
    assert activate(admin, ['incident_plan'], staged).status_code == 200
    enable_automatic()
    incidents.auto_plan_tick()
    with Session() as s:
        jobs = s.query(Job).filter(Job.action == 'security-plan').all()
        assert len(jobs) == 1 and jobs[0].payload['automatic'] is True
        assert (jobs[0].payload['ai_route']['source'], jobs[0].payload['ai_route']['model']) == ('feature', OVERRIDE)
        job_id = jobs[0].id
    calls = capture(monkeypatch, configured)
    worker.execute(job_id)
    assert calls == [OVERRIDE]


def test_automatic_tick_queues_nothing_for_an_unpriced_override(admin, configured, monkeypatch):
    staged = stage(admin, {'incident_plan': OVERRIDE})
    assert activate(admin, ['incident_plan'], staged).status_code == 200
    enable_automatic()
    monkeypatch.setattr(ai_pricing, 'model_status', lambda model: {'ok': False, 'reason': 'Catalog expired.'})
    incidents.auto_plan_tick()
    with Session() as s:
        assert s.query(Job).filter(Job.action == 'security-plan').count() == 0


def test_activation_route_stays_admin_only(client):
    payload = {'expected_revision': 0, 'staged_revision': 0, 'features': ['incident_plan']}
    assert client.put(ACTIVE, json=payload).status_code == 401


def test_activating_another_feature_does_not_fail_a_queued_plan(admin, configured, monkeypatch):
    staged = stage(admin, {'incident_plan': OVERRIDE, 'startup_plan': OVERRIDE})
    assert activate(admin, ['incident_plan'], staged).status_code == 200
    queued = queue(admin, configured)
    assert queued.status_code == 200
    # An unrelated activation bumps the shared revision but leaves this route unchanged.
    assert activate(admin, ['incident_plan', 'startup_plan'], staged, revision=1).status_code == 200
    calls = capture(monkeypatch, configured)
    worker.execute(queued.json()['job_id'])
    assert job(queued.json()['job_id']).state == 'complete'
    assert calls == [OVERRIDE]


CONFIG = {'ai_model': 'fixture-model'}


def frozen_default_route(revision=0):
    active = {'revision': revision, 'overrides': {}}
    return ai_connection_inventory.resolve(CONFIG, active, 'incident_plan')['route']


@pytest.mark.parametrize('frozen', ['incident_plan', ['incident_plan'], 7, 0.5, True])
def test_non_object_frozen_route_is_a_controlled_no_call_error(frozen):
    active = {'revision': 0, 'overrides': {}}
    with pytest.raises(ValueError, match='no AI call sent'):
        ai_connection_inventory.check_transmission(CONFIG, active, 'incident_plan', frozen)


def test_unchanged_route_survives_a_revision_only_change_at_the_helper():
    route = frozen_default_route(revision=0)
    active = {'revision': 3, 'overrides': {}}
    assert ai_connection_inventory.check_transmission(CONFIG, active, 'incident_plan', route)['model'] == 'fixture-model'


@pytest.mark.parametrize('stored', ['tampered', ['incident_plan'], 42])
def test_queued_plan_with_non_object_route_fails_without_provider_call(admin, configured, monkeypatch, stored):
    queued = queue(admin, configured)
    assert queued.status_code == 200, queued.text
    job_id = queued.json()['job_id']
    with Session() as s:
        row = s.get(Job, job_id)
        row.payload = {**row.payload, 'ai_route': stored}
        s.commit()
    monkeypatch.setattr(ai, 'request', lambda *a: pytest.fail('No provider call for an invalid stored route'))
    worker.execute(job_id)
    row = job(job_id)
    assert row.state == 'failed' and 'route changed' in row.output
    assert 'AttributeError' not in row.output
