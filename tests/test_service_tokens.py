"""Service credentials are restricted independently of browser sessions."""
import json
import secrets
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app import route_roles, service_tokens
from app.db import Audit, Host, Session
from app.main import ROLE_DEPENDENCIES, app
from app.security import token_hash
from tests.test_route_roles import session_for

PATH = '/api/settings/service-tokens'


def issue(admin, **fields):
    payload = {'name': 'Fleet inventory', 'expires_in_seconds': 3600, **fields}
    result = admin.post(PATH, json=payload)
    assert result.status_code == 201, result.text
    assert result.headers['cache-control'] == 'no-store'
    return result.json()


def bearer(token):
    return {'Authorization': 'Bearer ' + token}


def test_issued_token_can_read_three_allowed_routes(admin):
    with Session() as s:
        s.add(Host(id='service-fixture', name='Service fixture', address='192.0.2.50', fingerprint='test'))
        s.commit()
    issued = issue(admin)
    admin.cookies.clear()
    for path in ('/api/hosts', '/api/hosts/service-fixture/packages', '/api/hosts/service-fixture/spool-health'):
        result = admin.get(path, headers=bearer(issued['token']))
        assert result.status_code == 200, result.text
    with Session() as s:
        row = s.get(service_tokens.ServiceToken, issued['id'])
        assert row.last_used >= row.created
        used = list(s.scalars(select(Audit).where(Audit.action == 'service token used')))
        assert len(used) == 3
        assert all(issued['id'] in a.detail for a in used)


def test_hash_only_storage_one_time_return_and_revocation(admin):
    issued = issue(admin)
    secret = issued['token'].split('.')[1]
    with Session() as s:
        row = s.get(service_tokens.ServiceToken, issued['id'])
        assert row.secret_hash == token_hash(secret)
        assert secret not in row.secret_hash
    listed = admin.get(PATH).json()[0]
    assert listed['id'] == issued['id']
    assert 'token' not in listed and 'secret_hash' not in listed
    assert admin.get('/api/hosts', headers=bearer(issued['token'])).status_code == 200
    revoked = admin.delete(f"{PATH}/{issued['id']}")
    assert revoked.status_code == 200
    assert revoked.json()['revoked'] is not None
    repeated = admin.delete(f"{PATH}/{issued['id']}")
    assert repeated.json() == revoked.json()
    assert admin.get('/api/hosts', headers=bearer(issued['token'])).status_code == 401
    assert secret not in json.dumps([listed, revoked.json(), repeated.json()])
    with Session() as s:
        records = list(s.scalars(select(Audit).where(Audit.action.like('service token%'))))
        assert [a.action for a in records].count('service token revoked') == 1
        assert [a.action for a in records].count('service token rejected') == 1
        assert all(secret not in a.detail and issued['token'] not in a.detail for a in records)


@pytest.mark.parametrize('ttl', [0, -1, service_tokens.MAX_LIFETIME + 1, True, '10', 1.5, None])
def test_expiry_is_required_and_bounded(admin, ttl):
    response = admin.post(PATH, json={'name': 'Invalid lifetime', 'expires_in_seconds': ttl})
    assert response.status_code == 422
    assert admin.post(PATH, json={'name': 'Missing lifetime'}).status_code == 422


def test_expiry_is_immediate_and_digest_compared_in_constant_time(admin, monkeypatch):
    clock = SimpleNamespace(time=lambda: 1_800_000_000.0)
    monkeypatch.setattr(service_tokens, 'time', clock)
    issued = issue(admin, expires_in_seconds=60)
    expected = secrets.compare_digest
    comparisons = []
    monkeypatch.setattr(service_tokens.secrets, 'compare_digest',
                        lambda a, b: comparisons.append((len(a), len(b))) or expected(a, b))
    bad = issued['token'][:-1] + ('A' if issued['token'][-1] != 'A' else 'B')
    assert admin.get('/api/hosts', headers=bearer(bad)).status_code == 401
    assert admin.get('/api/hosts', headers=bearer(issued['token'])).status_code == 200
    assert comparisons == [(64, 64), (64, 64)]
    clock.time = lambda: issued['expires']
    assert admin.get('/api/hosts', headers=bearer(issued['token'])).status_code == 401


def test_bearer_takes_no_authority_from_admin_cookie_or_csrf(admin):
    issued = issue(admin)
    with Session() as s:
        s.add(Host(id='deleted-service-fixture', name='Retained fixture', address='192.0.2.51',
                   fingerprint='test', deleted_at=100, enabled=False))
        s.commit()
    headers = bearer(issued['token'])
    for method, path in (
        ('HEAD', '/api/hosts'), ('GET', '/api/dashboard'), ('GET', '/healthz'),
        ('GET', '/api/audit'), ('GET', '/api/settings/service-tokens'),
        ('POST', '/api/hosts'), ('PUT', '/api/hosts/x/asset'),
        ('DELETE', f"{PATH}/{issued['id']}"), ('GET', '/api/hosts?deleted=true'),
        ('GET', '/api/hosts/deleted-service-fixture/spool-health'),
        ('GET', '/api/hosts/deleted-service-fixture/packages'),
    ):
        result = admin.request(method, path, headers=headers)
        assert result.status_code == 403, (method, path, result.text)
    assert admin.get(PATH).status_code == 200


def test_token_management_is_admin_and_csrf_protected(admin):
    issued = issue(admin)
    body = {'name': 'Missing CSRF', 'expires_in_seconds': 30}
    assert admin.post(PATH, json=body, headers={'X-CSRF-Token': ''}).status_code == 403
    assert admin.delete(f"{PATH}/{issued['id']}", headers={'X-CSRF-Token': ''}).status_code == 403
    for role in ('viewer', 'operator'):
        client = session_for(admin, role)
        assert client.get(PATH).status_code == 403
        assert client.post(PATH, json=body).status_code == 403
        assert client.delete(f"{PATH}/{issued['id']}").status_code == 403


def test_service_allowlist_is_a_reviewed_subset_of_viewer_get_routes():
    expected = {'/api/hosts', '/api/hosts/{host_id}/packages', '/api/hosts/{host_id}/spool-health'}
    assert service_tokens.READ_ROUTES == expected
    roles = route_roles.inventory(app, ROLE_DEPENDENCIES)
    assert all(roles['GET', path] == 'viewer' for path in expected)

def test_revocation_between_identification_and_use_is_enforced(admin, monkeypatch):
    issued = issue(admin)
    original = service_tokens.identify

    def identify_then_revoke(session, headers):
        token_id = original(session, headers)
        assert token_id == issued['id']
        with Session() as other:
            service_tokens.revoke(other, token_id, 'test-revoker')
            other.commit()
        return token_id

    monkeypatch.setattr(service_tokens, 'identify', identify_then_revoke)
    assert admin.get('/api/hosts', headers=bearer(issued['token'])).status_code == 401
    with Session() as s:
        row = s.get(service_tokens.ServiceToken, issued['id'])
        assert row.revoked is not None and row.last_used is None


def test_duplicate_bearer_headers_cannot_fall_back_to_cookie(admin):
    issued = issue(admin)
    headers = [('Authorization', 'Bearer ' + issued['token']), ('Authorization', 'Bearer invalid')]
    assert admin.get('/api/hosts', headers=headers).status_code == 401
    assert admin.get(PATH).status_code == 200

def test_listing_paginates_with_bounded_arguments(admin):
    first, second = issue(admin, name='First'), issue(admin, name='Second')
    rows = admin.get(PATH).json()
    assert {row['id'] for row in rows} == {first['id'], second['id']}
    assert admin.get(PATH, params={'limit': 1, 'offset': 1}).json() == rows[1:]
    assert admin.get(PATH, params={'limit': 101}).status_code == 422
    assert admin.get(PATH, params={'offset': 2**63}).status_code == 422


def test_concurrent_use_does_not_move_last_used_backwards(admin, monkeypatch):
    clock = SimpleNamespace(time=lambda: 1_800_000_000.0)
    monkeypatch.setattr(service_tokens, 'time', clock)
    issued = issue(admin)
    headers = bearer(issued['token'])
    clock.time = lambda: issued['created'] + 20
    assert admin.get('/api/hosts', headers=headers).status_code == 200
    # A worker whose clock is behind must not reverse the timestamp.
    clock.time = lambda: issued['created'] + 10
    assert admin.get('/api/hosts', headers=headers).status_code == 200
    assert admin.get(PATH).json()[0]['last_used'] == issued['created'] + 20
