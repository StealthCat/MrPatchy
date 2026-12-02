import pytest
from sqlalchemy import select
from app import ai, ai_policy
from app.db import Audit, Session, Setting, config, configured_settings
from app.identity import User


PATH = '/api/settings/ai-pause'


def test_pause_covers_workers_diagnostics_and_discovery_and_preserves_preferences(admin, monkeypatch):
    def unexpected_send(*args, **kwargs):
        pytest.fail('A paused request reached the provider transport')

    monkeypatch.setattr(ai.transport, 'get', unexpected_send)
    monkeypatch.setattr(ai.transport, 'post', unexpected_send)
    saved = {'ai_enabled': True, 'ai_updates_enabled': True, 'ai_model': 'original',
             'ai_control_mode': 'rate', 'ai_rate_per_hour': 13}
    with Session() as session:
        session.merge(Setting(key='config', value=saved))
        session.merge(Setting(key='openai_key', value={'encrypted':'preserved-ciphertext'}))
        session.merge(Setting(key='server-ai:one', value={'paused':True}))
        session.commit()
    result = admin.put(PATH, json={'paused':True, 'expected_revision':''})
    assert result.status_code == 200
    revision = result.json()['revision']
    assert revision and result.json()['paused'] is True
    with Session() as session:
        assert not config(session)['ai_enabled']
        assert configured_settings(session)['ai_enabled']
    assert admin.get('/api/settings/ai-models').status_code == 409
    assert admin.post('/api/settings/ai-test').status_code == 409
    inventory = admin.get('/api/settings/ai-connections').json()
    assert all(not feature['enabled_by_settings'] for feature in inventory['features'])
    with pytest.raises(ai.AIError, match='paused'):
        ai.list_models('fixture')
    for hosts in [[], ['one'], ['one', 'two']]:
        token = ai_policy.scope.set(tuple(hosts))
        try:
            with pytest.raises(ai.AIError, match='paused') as exc:
                ai.request({'model':'original'}, 'fixture')
            assert exc.value.policy_wait
        finally:
            ai_policy.scope.reset(token)
    assert admin.put(PATH, json={'paused':False, 'expected_revision':''}).status_code == 409
    assert admin.put('/api/settings/ai', json={'ai_model':'edited'}).status_code == 200
    state = admin.get('/api/settings').json()
    assert state['ai_integration_paused'] and state['ai_enabled'] and state['ai_pause_revision'] == revision
    assert admin.put(PATH, json={'paused':False, 'expected_revision':revision}).status_code == 200
    with Session() as session:
        resumed = config(session)
        assert resumed['ai_enabled'] and resumed['ai_updates_enabled']
        assert resumed['ai_model'] == 'edited' and resumed['ai_rate_per_hour'] == 13
        assert session.get(Setting,'server-ai:one').value == {'paused':True}
        assert session.get(Setting,'openai_key').value == {'encrypted':'preserved-ciphertext'}
        assert set(session.scalars(select(Audit.action).where(Audit.action.like('global AI %')))) == {
            'global AI paused','global AI resumed'}
    ai_policy.require([])


def test_pause_does_not_require_credentials_or_enable_previously_disabled_ai(admin):
    result = admin.put(PATH, json={'paused':True, 'expected_revision':''})
    assert result.status_code == 200
    assert admin.put(PATH, json={'paused':False, 'expected_revision':result.json()['revision']}).status_code == 200
    with Session() as session:
        assert not config(session)['ai_enabled']
        assert session.get(Setting,'openai_key') is None
        session.get(User,'admin').role = 'viewer'
        session.commit()
    assert admin.put(PATH, json={'paused':True,'expected_revision':''}).status_code == 403
