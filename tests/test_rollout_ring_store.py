"""Revisioned rollout-ring definitions remain separate from patch execution."""

from copy import deepcopy

import pytest
from sqlalchemy import func, select

from app.db import Audit, Job, Session
from app.rollout_rings import validate
from tests.test_route_roles import session_for


API = '/api/operations/rollout-ring-definitions'
DEFINITION = {
    'version': 1,
    'rings': [{'name': 'canary', 'canary': True, 'hosts': ['alpha'],
               'max_parallel': 1, 'soak_seconds': 900, 'max_failures': 0},
              {'name': 'stable', 'hosts': ['beta', 'gamma'],
               'max_parallel': 2, 'soak_seconds': 1800, 'max_failures': 1}],
    'limits': [{'scope': 'service', 'name': 'web', 'max_unavailable': 1},
               {'scope': 'site', 'name': 'east', 'max_unavailable': 2}],
}


def test_admin_can_save_and_load_named_rollout_rings(admin):
    response = admin.post(API, json={'name': 'production', 'definition': DEFINITION})
    assert response.status_code == 201, response.text
    record = response.json()
    assert admin.get(API + '/' + record['id']).json() == record


def create(admin, name='production'):
    response = admin.post(API, json={'name': name, 'definition': DEFINITION})
    assert response.status_code == 201, response.text
    return response.json()


def test_updates_and_deletes_reject_stale_revisions_and_are_audited(admin, monkeypatch):
    monkeypatch.setattr('app.worker.enqueue', lambda *args, **kwargs: pytest.fail('catalog writes must not queue jobs'))
    created = create(admin)
    url = f"{API}/{created['id']}"
    updated = deepcopy(DEFINITION)
    updated['rings'][1]['soak_seconds'] = 3000
    body = {'name': 'production-next', 'definition': updated, 'expected_revision': 1}
    saved = admin.put(url, json=body)
    assert saved.status_code == 200
    assert saved.json()['revision'] == 2
    assert saved.json()['definition'] == validate(updated)
    assert admin.put(url, json=body).status_code == 409
    assert admin.delete(url, params={'expected_revision': 1}).status_code == 409
    assert admin.get(url).json() == saved.json()
    assert admin.delete(url, params={'expected_revision': 2}).status_code == 204
    assert admin.get(url).status_code == 404
    assert admin.delete(url, params={'expected_revision': 2}).status_code == 404
    assert admin.get(API).json() == []
    with Session() as s:
        assert s.scalar(select(func.count()).select_from(Job)) == 0
        audit = list(s.scalars(select(Audit).where(Audit.action.like('rollout ring definition%')).order_by(Audit.id)))
        assert [row.action for row in audit] == ['rollout ring definition created',
                                                 'rollout ring definition updated',
                                                 'rollout ring definition deleted']
        assert all('admin' in row.detail and created['id'] in row.detail for row in audit)
        assert [row.detail.split(' revision ')[1].split()[0] for row in audit] == ['1', '2', '2']


def test_definitions_preserve_ring_order_and_unique_names(admin):
    saved = create(admin, 'Production')
    assert saved['name'] == 'production'
    assert saved['definition'] == validate(DEFINITION)
    assert [ring['name'] for ring in saved['definition']['rings']] == ['canary', 'stable']
    duplicate = admin.post(API, json={'name': 'PRODUCTION', 'definition': DEFINITION})
    assert duplicate.status_code == 409
    second = create(admin, 'staging')
    result = admin.put(f"{API}/{second['id']}", json={
        'name': 'production', 'definition': DEFINITION, 'expected_revision': 1})
    assert result.status_code == 409
    assert admin.get(f"{API}/{second['id']}").json() == second
    assert admin.get(API, params={'limit': 1, 'offset': 1}).json() == [
        {'id': second['id'], 'name': 'staging', 'revision': 1}]


@pytest.mark.parametrize('field,value', [('canary', False), ('max_parallel', True),
                                         ('soak_seconds', -1), ('max_failures', 1001)])
def test_rejects_missing_canary_or_invalid_ring_contract(admin, field, value):
    definition = deepcopy(DEFINITION)
    definition['rings'][0][field] = value
    result = admin.post(API, json={'name': 'invalid', 'definition': definition})
    assert result.status_code == 422
    assert admin.get(API).json() == []


def test_reader_roles_and_browser_csrf(admin):
    saved = create(admin)
    url = f"{API}/{saved['id']}"
    update = {'name': 'same', 'definition': DEFINITION, 'expected_revision': 1}
    for role in ('viewer', 'operator'):
        reader = session_for(admin, role)
        assert len(reader.get(API).json()) == 1
        assert reader.get(url).json() == saved
        assert reader.post(API, json={'name': 'denied', 'definition': DEFINITION}).status_code == 403
        assert reader.put(url, json=update).status_code == 403
        assert reader.delete(url, params={'expected_revision': 1}).status_code == 403
    headers = {'X-CSRF-Token': ''}
    assert admin.post(API, json={'name': 'csrf', 'definition': DEFINITION}, headers=headers).status_code == 403
    assert admin.put(url, json=update, headers=headers).status_code == 403
    assert admin.delete(url, params={'expected_revision': 1}, headers=headers).status_code == 403
    assert admin.get(url).json() == saved


def test_recreated_name_cannot_be_modified_using_deleted_id(admin):
    before = create(admin)
    path = f"{API}/{before['id']}"
    assert admin.delete(path, params={'expected_revision': 1}).status_code == 204
    after = create(admin)
    assert after['id'] != before['id']
    stale = admin.put(path, json={'name': 'production', 'definition': DEFINITION, 'expected_revision': 1})
    assert stale.status_code == 404
    assert admin.get(f"{API}/{after['id']}").json() == after