from concurrent.futures import ThreadPoolExecutor
import os
from threading import Barrier

from sqlalchemy import select

from app import ai, ai_pricing, main
from app.db import Audit, Session, Setting
from app.identity import User
from app.security import password_hash


PATH = '/api/settings/ai-connections'


def test_inventory_requires_administrator(client):
    assert client.get(PATH).status_code == 401
    with Session() as session:
        session.add(User(username='viewer', password=password_hash('viewer-password'), role='viewer'))
        session.commit()
    assert client.post('/api/login', json={'username': 'viewer', 'password': 'viewer-password'}).status_code == 200
    assert client.get(PATH).status_code == 403


def test_staging_requires_admin_and_csrf(client):
    payload = {'expected_revision': 0, 'overrides': {'triage_first': 'gpt-4.1-mini'}}
    assert client.put(PATH, json=payload).status_code == 401
    with Session() as session:
        session.add(User(username='viewer', password=password_hash('viewer-password'), role='viewer'))
        session.commit()
    login = client.post('/api/login', json={'username': 'viewer', 'password': 'viewer-password'})
    assert login.status_code == 200
    assert client.put(PATH, json=payload, headers={'X-CSRF-Token': login.json()['csrf']}).status_code == 403
    assert client.post('/api/login', json={'password': os.environ['ADMIN_PASSWORD']}).status_code == 200
    assert client.put(PATH, json=payload).status_code == 403


def test_missing_saved_configuration(admin):
    response = admin.get(PATH)
    assert response.status_code == 200
    assert response.headers['cache-control'] == 'no-store'
    data = response.json()
    assert data['connections'] == [{'id': 'legacy-openai', 'provider': 'openai',
                                    'credential_saved': False, 'default_model': None}]
    assert all(not feature['configuration_complete'] for feature in data['features'])
    assert all(not feature['enabled_by_settings'] for feature in data['features'] if feature['scope'] == 'host')


def test_inventory_reflects_saved_selection_without_contacting_provider(admin, monkeypatch):
    with Session() as session:
        session.merge(Setting(key='config', value={'ai_enabled': True, 'ai_updates_enabled': False,
                                                   'ai_model': 'ft:private:model'}))
        session.merge(Setting(key='openai_key', value={'encrypted': 'credential-canary'}))
        session.commit()

    def forbidden(*args, **kwargs):
        raise AssertionError('A settings inventory read must not decrypt credentials or contact a provider')

    monkeypatch.setattr(main, 'unseal', forbidden)
    monkeypatch.setattr(ai, 'request', forbidden)
    monkeypatch.setattr(ai, 'list_models', forbidden)
    response = admin.get(PATH)
    assert response.status_code == 200
    assert 'credential-canary' not in response.text
    data = response.json()
    assert data['connections'][0]['credential_saved'] is True
    features = {row['id']: row for row in data['features']}
    assert set(features) == {'triage_first', 'triage_followup', 'update_scoring', 'incident_plan',
                             'startup_plan', 'release_configuration', 'connection_test', 'model_discovery'}
    assert all(row['connection'] == 'legacy-openai' for row in features.values())
    assert all(row['configuration_complete'] for row in features.values())
    assert not features['update_scoring']['enabled_by_settings']
    assert features['triage_first']['enabled_by_settings']
    assert features['connection_test']['billable']
    assert features['model_discovery']['model'] is None
    assert not features['model_discovery']['billable']
    assert all(row['model'] == 'ft:private:model' for key, row in features.items() if key != 'model_discovery')


def test_staged_replacement_is_revision_checked_and_does_not_activate_routing(admin, monkeypatch):
    with Session() as session:
        session.merge(Setting(key='config', value={'ai_model': 'gpt-5-mini'}))
        session.commit()

    def forbidden(*args, **kwargs):
        raise AssertionError('Staging a route must not contact a provider')

    monkeypatch.setattr(ai, 'request', forbidden)
    monkeypatch.setattr(ai, 'list_models', forbidden)
    initial = admin.get(PATH).json()
    assert initial['staged_feature_routes'] == {'revision': 0, 'overrides': {}}
    payload = {'expected_revision': 0, 'overrides': {'triage_first': ' gpt-4.1-mini ', 'startup_plan': ' '}}
    saved = admin.put(PATH, json=payload)
    assert saved.status_code == 200
    assert saved.json()['staged_feature_routes'] == {'revision': 1, 'overrides': {'triage_first': 'gpt-4.1-mini'}}
    assert admin.get(PATH).json() == initial | saved.json()
    assert admin.put(PATH, json=payload).status_code == 409
    assert admin.get(PATH).json() == initial | saved.json()
    unchanged = admin.put(PATH, json=payload | {'expected_revision': 1})
    assert unchanged.status_code == 200
    assert unchanged.json() == saved.json()

    cleared = admin.put(PATH, json={'expected_revision': 1, 'overrides': {}})
    assert cleared.status_code == 200
    assert cleared.json()['staged_feature_routes'] == {'revision': 2, 'overrides': {}}
    assert admin.put(PATH, json=payload).status_code == 409
    with Session() as session:
        edits = list(session.scalars(select(Audit).where(Audit.action == 'stage AI feature models').order_by(Audit.id)))
    assert len(edits) == 2
    assert 'admin' in edits[0].detail and 'triage_first (inherit → gpt-4.1-mini)' in edits[0].detail
    assert 'triage_first (gpt-4.1-mini → inherit)' in edits[1].detail


def test_concurrent_first_stage_has_one_winner(admin):
    ready = Barrier(2)

    def stage(model):
        ready.wait(timeout=10)
        return admin.put(PATH, json={'expected_revision': 0, 'overrides': {'triage_first': model}})

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(stage, ['gpt-4.1-mini', 'gpt-5-mini']))
    assert sorted(response.status_code for response in results) == [200, 409]
    winner = next(response.json()['staged_feature_routes'] for response in results if response.status_code == 200)
    assert winner['revision'] == 1
    assert admin.get(PATH).json()['staged_feature_routes'] == winner
    with Session() as session:
        edits = list(session.scalars(select(Audit).where(Audit.action == 'stage AI feature models')))
    assert len(edits) == 1


def test_staged_replacement_validates_features_and_verified_model_prices(admin, monkeypatch):
    for overrides in ({'connection_test': 'gpt-4.1-mini'}, {'startup_plan': 'bad model'},
                      {'startup_plan': 'unknown-model'}):
        assert admin.put(PATH, json={'expected_revision': 0, 'overrides': overrides}).status_code == 400

    monkeypatch.setattr(ai_pricing, 'model_status', lambda model: {'ok': False, 'reason': 'Catalog expired.'})
    response = admin.put(PATH, json={'expected_revision': 0, 'overrides': {'triage_first': 'gpt-4.1-mini'}})
    assert response.status_code == 400
    assert 'Catalog expired.' in response.json()['detail']
    assert admin.get(PATH).json()['staged_feature_routes'] == {'revision': 0, 'overrides': {}}


def test_feature_switches_are_independent_and_fenced(admin):
    import pytest
    from app import ai_connection_inventory as routes

    path = PATH + '/feature'
    revision = 0
    cfg = {'ai_model': 'gpt-4.1', 'ai_enabled': True, 'ai_updates_enabled': True}
    for feature in routes.HOST_FEATURES:
        payload = {'feature': feature, 'enabled': False, 'expected_revision': revision}
        saved = admin.put(path, json=payload).json()['active_feature_routes']
        assert saved['disabled'] == [feature]
        assert admin.put(path, json=payload).status_code == 409
        assert admin.get(PATH).json()['active_feature_routes'] == saved
        with pytest.raises(ValueError, match='disabled'):
            routes.check_transmission(cfg, saved, feature)
        if feature == 'triage_followup':
            assert routes.triage_models(cfg, saved)[0] == cfg['ai_model']
        if feature == 'triage_first':
            assert routes.triage_models(cfg, saved) == (None, None)
        payload.update(enabled=True, expected_revision=revision + 1)
        assert admin.put(path, json=payload).json()['active_feature_routes']['disabled'] == []
        revision += 2
    payload.update(feature='connection_test', expected_revision=revision)
    assert admin.put(path, json=payload).status_code == 400


def test_enable_ai_can_resume_previous_workspace_pause_only_after_review(admin):
    with Session() as s:
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_model':'gpt-5-mini',
            'ai_integration_paused':True,'ai_pause_revision':'original','ai_control_mode':'rate'}))
        s.merge(Setting(key='openai_key',value={'encrypted':'fixture'}))
        s.commit()
    url='/api/settings/ai'
    body={'ai_enabled':True,'resume_ai_revision':'original'}
    assert admin.put(url,json={'ai_daily_cap_warning_percent':75}).status_code==200
    assert admin.get(PATH).json()['ai_integration_paused']
    assert admin.put(url,json=body).status_code==409
    preview=admin.post(url+'/preview',json=body).json()
    assert preview['expands']
    body['confirm_ai_expansion']=preview['expansion_confirmation']
    assert admin.put(url,json=body|{'resume_ai_revision':'stale'}).status_code==409
    assert admin.get(PATH).json()['ai_integration_paused']
    assert admin.put(url,json=body).status_code==200
    data=admin.get(PATH).json()
    assert data['server_ai_enabled'] and not data['ai_integration_paused']
    assert admin.put(url,json=body).status_code==409
