"""Display-only controller serving eligibility in deployment health (#1972)."""
import json
import time

import pytest

from app import controller_eligibility as eligibility
from app import controller_registry
from app.db import Audit, Job, Session, Setting
from app.identity import User
from app.worker_registry import FRESH_SECONDS, source_version


@pytest.fixture(autouse=True)
def _clean(admin, monkeypatch):
    # The app lifespan registers the test controller; start each case from an empty registry.
    monkeypatch.delenv('MRPATCHY_EXPECTED_CONTROLLER_IDS', raising=False)
    with Session() as s:
        for row in s.query(Setting).filter(Setting.key.startswith(controller_registry.PREFIX)).all():
            s.delete(row)
        s.commit()


def store(identity, now, key=None, **overrides):
    value = {'id': identity, 'boot_id': 'b' * 32, 'state': 'reporting', 'started': now - 600, 'heartbeat': now - 5,
             'version': source_version(), 'deployment_type': 'docker', **eligibility.evidence()}
    for name, item in overrides.items():
        if item is None:
            value.pop(name, None)
        else:
            value[name] = item
    with Session() as s:
        s.merge(Setting(key=key or controller_registry.record_key(identity), value=value))
        s.commit()


def states(now):
    return {item['id']: item for item in eligibility.summary(now)['items']}


def test_fresh_compatible_controller_is_eligible():
    now = time.time()
    store('c1', now)
    data = eligibility.summary(now)
    assert data['display_only'] is True and data['eligible'] == 1
    assert data['items'][0]['state'] == 'eligible'
    assert 'promoted' in data['notice'] and 'not host redundancy' in data['notice']


@pytest.mark.parametrize('overrides,state,detail', [
    ({'heartbeat_age': FRESH_SECONDS + 5}, 'stale', None),
    ({'heartbeat_age': -60}, 'stale', None),
    ({'state': 'stopped'}, 'stopped', None),
    ({'version': '0.0.1'}, 'incompatible', 'version'),
    ({'protocol': eligibility.PROTOCOL + 1}, 'incompatible', 'protocol'),
    ({'schema': 12345}, 'incompatible', 'schema'),
])
def test_each_ineligible_state_has_a_fixed_reason(overrides, state, detail):
    now = time.time()
    age = overrides.pop('heartbeat_age', None)
    if age is not None:
        overrides['heartbeat'] = now - age
    store('c1', now, **overrides)
    item = states(now)['c1']
    assert item['state'] == state and item['incompatibility'] == detail
    assert item['reason'] in eligibility.REASONS.values()
    assert eligibility.summary(now)['eligible'] == 0


@pytest.mark.parametrize('overrides', [
    {'heartbeat': None}, {'heartbeat': 'soon'}, {'heartbeat': True}, {'started': None},
    {'protocol': 'one'}, {'schema': -1}, {'version': 'latest'}, {'state': 'warming'}, {'protocol': None},
])
def test_malformed_or_missing_evidence_is_never_eligible(overrides):
    now = time.time()
    store('c1', now, **overrides)
    item = states(now)['c1']
    assert item['state'] == 'invalid'


@pytest.mark.parametrize('field', ['heartbeat', 'started'])
def test_out_of_range_registration_does_not_hide_healthy_controllers(admin, field):
    with Session() as s:
        if s.get_bind().dialect.name != 'sqlite':
            pytest.skip('The out-of-range JSON value can only be retained in SQLite')
    now = time.time()
    store('healthy', now)
    store('invalid', now, **{field: 10**400})

    response = admin.get('/api/operations/deployment-health')
    assert response.status_code == 200, response.text
    items = {item['id']: item for item in response.json()['controller_eligibility']['items']}
    assert items['healthy']['state'] == 'eligible'
    assert items['invalid']['state'] == 'invalid'


def test_registration_without_membership_evidence_is_legacy_invalid():
    now = time.time()
    store('c1', now, protocol=None, schema=None)
    item = states(now)['c1']
    assert item['state'] == 'invalid' and item['reason'] == eligibility.REASONS['legacy']


def test_non_dict_and_mismatched_key_records_are_invalid():
    now = time.time()
    with Session() as s:
        s.merge(Setting(key=controller_registry.record_key('junk'), value=['not', 'a', 'record']))
        s.commit()
    store('c2', now, key=controller_registry.record_key('elsewhere'))
    data = eligibility.summary(now)
    assert {item['state'] for item in data['items']} == {'invalid'}
    assert data['eligible'] == 0


def test_two_records_claiming_one_identity_are_a_collision():
    now = time.time()
    store('c1', now)
    store('c1', now, key=controller_registry.record_key('imposter'))
    data = eligibility.summary(now)
    assert [item['state'] for item in data['items']] == ['identity_collision', 'identity_collision']
    assert data['counts']['identity_collision'] == 2 and data['eligible'] == 0


def test_expected_but_missing_controllers_stay_listed(monkeypatch):
    now = time.time()
    monkeypatch.setenv('MRPATCHY_EXPECTED_CONTROLLER_IDS', 'c1,c2')
    store('c1', now)
    data = eligibility.summary(now)
    assert states(now)['c2']['state'] == 'missing' and states(now)['c1']['state'] == 'eligible'
    assert data['counts']['missing'] == 1


def test_invalid_expected_configuration_is_reported_not_guessed(monkeypatch):
    now = time.time()
    monkeypatch.setenv('MRPATCHY_EXPECTED_CONTROLLER_IDS', 'bad id!')
    data = eligibility.summary(now)
    assert data['expectation_error'] and data['counts']['missing'] == 0


def test_schema_fingerprint_is_stable_and_reported_by_live_presence():
    assert eligibility.schema_fingerprint() == eligibility.schema_fingerprint() > 0
    presence = controller_registry.Presence(False)
    presence.write('reporting')
    with Session() as s:
        value = s.get(Setting, controller_registry.record_key(presence.id)).value
    assert value['protocol'] == eligibility.PROTOCOL and value['schema'] == eligibility.schema_fingerprint()
    assert states(time.time())[presence.id]['state'] == 'eligible'


def test_api_includes_eligibility_read_only_and_redacted(admin):
    now = time.time()
    store('c1', now)
    with Session() as s:
        before = (s.query(Audit).count(), s.query(Job).count(), {r.key: r.value for r in s.query(Setting).all()})
    response = admin.get('/api/operations/deployment-health')
    assert response.status_code == 200
    data = response.json()['controller_eligibility']
    assert data['display_only'] is True and data['items'][0]['state'] == 'eligible'
    assert 'bbbb' not in json.dumps(data) and 'docker' not in json.dumps(data)
    with Session() as s:
        after = (s.query(Audit).count(), s.query(Job).count(), {r.key: r.value for r in s.query(Setting).all()})
    assert before == after


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_non_administrators_cannot_view_eligibility(admin, role):
    store('c1', time.time())
    with Session() as s:
        s.get(User, 'admin').role = role
        s.commit()
    assert admin.get('/api/operations/deployment-health').status_code == 403
