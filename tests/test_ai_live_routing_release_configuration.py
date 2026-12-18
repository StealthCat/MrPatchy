"""Explicitly activated per-feature model routing for release configuration reviews (#1939)."""
import json
from pathlib import Path

import httpx
import pytest

from app import ai, ai_pricing, releases, ssh
from app.db import Host, Job, Session, Setting
from app.security import seal
from target import release
from test_ai_live_routing import ACTIVE, OVERRIDE, STAGE, activate, stage
from tests.test_releases import inventory, saved

CONFIG = '/etc/nginx/nginx.conf'


@pytest.fixture
def host(admin, monkeypatch, tmp_path):
    """A release-ready host whose plan build needs exactly one AI review."""
    inv = inventory()
    inspect = {'inventory': inv, 'fingerprint': release.fingerprint(inv), 'target': release.transition(inv),
               'blockers': [], 'custom_validator': True, 'execution_files': {}, 'services': [],
               'runner_sha256': release.digest(Path(release.__file__).read_bytes())}

    def call(target, request, **kwargs):
        if request['action'] == 'release-inspect':
            return inspect
        assert request['action'] == 'release-configs'
        return {'configs': {CONFIG: {'package': 'nginx', 'content': 'old\n', 'sha256': release.digest(b'old\n'),
                                     'uid': 0, 'gid': 0, 'mode': 0o644}}}
    monkeypatch.setattr(ssh, 'call', call)
    monkeypatch.setattr(releases.apt, 'DATA', tmp_path)
    monkeypatch.setattr(releases, 'simulate', lambda *a: (tmp_path, tmp_path / 'apt.conf', {}, [],
                                                           [{'action': 'install', 'package': 'nginx', 'version': '2'}]))
    monkeypatch.setattr(releases, 'vendor_files', lambda *a: {CONFIG: 'vendor\n'})
    with Session() as s:
        h, row = saved(s, 'planning')
        s.delete(row)
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model'}))
        s.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        s.commit()
        return h.id


def capture(monkeypatch):
    calls = []
    result = {'content': 'merged\n', 'reason': 'Preserve local intent', 'blockers': []}

    def post(url, **kwargs):
        calls.append(kwargs['json']['model'])
        return httpx.Response(200, json={'status': 'completed', 'output': [{'content': [
            {'type': 'output_text', 'text': json.dumps(result)}]}]}, request=httpx.Request('POST', ai.URL))
    monkeypatch.setattr(ai.transport, 'post', post)
    return calls


def refuse_calls(monkeypatch):
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('No provider call after a route change'))


def queue(admin, host_id):
    return admin.post(f'/api/hosts/{host_id}/releases')


def build(queued, *, drop_route=False):
    """Run the release-plan job body as the worker does, with its frozen route."""
    with Session() as s:
        job = s.get(Job, queued.json()['job_id'])
        payload = job.payload
        if drop_route:
            payload = {key: value for key, value in payload.items() if key != 'ai_route'}
        outcome = releases.build(s, s.get(Host, job.host_id), payload['plan_id'], payload.get('ai_route'))
        return outcome, releases.body(s.get(releases.ReleasePlan, payload['plan_id']))


def job_route(queued):
    with Session() as s:
        return s.get(Job, queued.json()['job_id']).payload.get('ai_route')


def test_no_active_override_sends_the_default_model_unchanged(admin, host, monkeypatch):
    stage(admin, {'release_configuration': OVERRIDE})  # Staged only: never live.
    calls = capture(monkeypatch)
    queued = queue(admin, host)
    assert queued.status_code == 200, queued.text
    route = job_route(queued)
    assert (route['feature'], route['source'], route['model']) == ('release_configuration', 'default', 'fixture-model')
    outcome, plan = build(queued)
    assert outcome['state'] == 'ready', outcome
    assert calls == ['fixture-model'] and plan['ai_model'] == 'fixture-model'
    features = {row['id']: row for row in admin.get(STAGE).json()['features']}
    assert features['release_configuration']['model_source'] == 'default'
    assert features['release_configuration']['live_routing'] is True


def test_unpriced_release_model_can_run_under_a_daily_cap(admin, host, monkeypatch):
    from app import ai_budget

    with Session.begin() as session:
        row = session.get(Setting, 'config')
        row.value = {**row.value, 'ai_control_mode': 'daily_cap', 'ai_daily_cap_usd': 1}
    model = 'gpt-6.3-astra'
    staged = stage(admin, {'release_configuration': model})
    assert activate(admin, ['release_configuration'], staged).status_code == 200
    calls = capture(monkeypatch)
    with pytest.raises(ai.AIError, match='no verified price'):
        ai.request({'model': model, 'input': 'unrelated', 'max_output_tokens': 10}, 'fixture-key')
    queued = queue(admin, host)
    assert queued.status_code == 200, queued.text
    outcome, plan = build(queued)
    assert outcome['state'] == 'ready', outcome
    assert calls == [model] and plan['ai_model'] == model
    with Session() as session:
        assert session.query(ai_budget.BudgetEntry).count() == 0


def test_activated_override_is_frozen_recorded_and_sent(admin, host, monkeypatch):
    staged = stage(admin, {'release_configuration': OVERRIDE, 'incident_plan': OVERRIDE})
    activated = activate(admin, ['release_configuration'], staged)
    assert activated.status_code == 200, activated.text
    assert activated.json()['active_feature_routes']['overrides'] == {'release_configuration': OVERRIDE}
    inventory_view = admin.get(STAGE).json()
    features = {row['id']: row for row in inventory_view['features']}
    assert (features['release_configuration']['model'], features['release_configuration']['model_source']) == (
        OVERRIDE, 'feature')
    assert features['incident_plan']['model_source'] == 'default'
    assert 'release_configuration' in inventory_view['live_routing_features']
    calls = capture(monkeypatch)
    queued = queue(admin, host)
    assert queued.status_code == 200, queued.text
    route = job_route(queued)
    assert (route['source'], route['model'], route['revision']) == ('feature', OVERRIDE, 1)
    outcome, plan = build(queued)
    assert outcome['state'] == 'ready', outcome
    # The plan digest binds the model that actually reviewed the configuration.
    assert calls == [OVERRIDE] and plan['ai_model'] == OVERRIDE


def test_route_change_after_queueing_blocks_without_provider_call(admin, host, monkeypatch):
    staged = stage(admin, {'release_configuration': OVERRIDE})
    assert activate(admin, ['release_configuration'], staged).status_code == 200
    queued = queue(admin, host)
    assert queued.status_code == 200
    # Deactivate: the plan must not silently fall back to the default model.
    assert activate(admin, [], staged, revision=1).status_code == 200
    refuse_calls(monkeypatch)
    outcome, plan = build(queued)
    assert outcome['state'] == 'blocked'
    assert any('route changed' in blocker for blocker in plan['blockers'])
    assert plan['edits'] == []


def test_default_model_change_after_queueing_blocks(admin, host, monkeypatch):
    queued = queue(admin, host)
    assert queued.status_code == 200
    with Session() as s:
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'other-model'}))
        s.commit()
    refuse_calls(monkeypatch)
    outcome, plan = build(queued)
    assert outcome['state'] == 'blocked'
    assert any('route changed' in blocker for blocker in plan['blockers'])


def test_unpriced_override_is_blocked_before_transmission_and_queueing(admin, host, monkeypatch):
    staged = stage(admin, {'release_configuration': OVERRIDE})
    assert activate(admin, ['release_configuration'], staged).status_code == 200
    queued = queue(admin, host)
    assert queued.status_code == 200
    monkeypatch.setattr(ai_pricing, 'model_status', lambda model: {'ok': False, 'reason': 'Catalog expired.'})
    monkeypatch.setattr(ai.transport, 'post', lambda *a, **k: pytest.fail('No provider call for an unpriced model'))
    outcome, plan = build(queued)
    assert outcome['state'] == 'blocked'
    assert any('cannot be priced' in blocker for blocker in plan['blockers'])
    with Session() as s:
        s.query(Job).delete()
        s.commit()
    # A new request is refused before a plan or job is created.
    refused = queue(admin, host)
    assert refused.status_code == 409 and 'cannot be priced' in refused.json()['detail']
    with Session() as s:
        assert s.query(Job).count() == 0
        assert s.query(releases.ReleasePlan).count() == 1


def test_legacy_job_without_frozen_route_resolves_at_dispatch(admin, host, monkeypatch):
    calls = capture(monkeypatch)
    queued = queue(admin, host)
    outcome, plan = build(queued, drop_route=True)
    assert outcome['state'] == 'ready'
    assert calls == ['fixture-model'] and plan['ai_model'] == 'fixture-model'


def test_activating_another_feature_does_not_fail_a_queued_plan(admin, host, monkeypatch):
    staged = stage(admin, {'release_configuration': OVERRIDE, 'startup_plan': OVERRIDE})
    assert activate(admin, ['release_configuration'], staged).status_code == 200
    queued = queue(admin, host)
    assert queued.status_code == 200
    # An unrelated activation bumps the shared revision but leaves this route unchanged.
    assert activate(admin, ['release_configuration', 'startup_plan'], staged, revision=1).status_code == 200
    calls = capture(monkeypatch)
    outcome, _ = build(queued)
    assert outcome['state'] == 'ready'
    assert calls == [OVERRIDE]


def test_worker_dispatch_passes_the_frozen_route(admin, host, monkeypatch):
    seen = []
    monkeypatch.setattr(releases, 'build', lambda s, h, identifier, frozen=None: seen.append(frozen) or {
        'plan_id': identifier, 'state': 'ready', 'blockers': []})
    staged = stage(admin, {'release_configuration': OVERRIDE})
    assert activate(admin, ['release_configuration'], staged).status_code == 200
    queued = queue(admin, host)
    from app import worker
    worker.execute(queued.json()['job_id'])
    assert len(seen) == 1 and seen[0]['model'] == OVERRIDE and seen[0]['feature'] == 'release_configuration'


def test_release_plan_route_stays_admin_only(client):
    assert client.post('/api/hosts/release-host/releases').status_code == 401
    assert client.put(ACTIVE, json={'expected_revision': 0, 'staged_revision': 0,
                                    'features': ['release_configuration']}).status_code == 401
