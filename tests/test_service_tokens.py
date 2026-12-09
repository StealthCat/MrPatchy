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


# Rotation and effective-permission preview (#2475, part of #337).

def rotate(admin, token_id, expect=201, **fields):
    payload = {'expires_in_seconds': 7200, 'overlap_seconds': 0, **fields}
    result = admin.post(f'{PATH}/{token_id}/rotate', json=payload)
    assert result.status_code == expect, result.text
    return result.json()


def frozen_clock(monkeypatch, start=1_800_000_000.0):
    clock = SimpleNamespace(time=lambda: start)
    monkeypatch.setattr(service_tokens, 'time', clock)
    return clock


def test_scope_preview_matches_the_enforced_allowlist(admin):
    expected = {'role': 'viewer', 'methods': ['GET'], 'routes': sorted(service_tokens.READ_ROUTES)}
    preview = admin.get(f'{PATH}/scope')
    assert preview.status_code == 200 and preview.json() == expected
    issued = issue(admin)
    assert issued['scope'] == expected and issued['state'] == 'active'
    assert rotate(admin, issued['id'])['scope'] == expected


def test_rotation_without_overlap_revokes_the_predecessor_at_once(admin, monkeypatch):
    clock = frozen_clock(monkeypatch)
    old = issue(admin)
    new = rotate(admin, old['id'], expires_in_seconds=600)
    assert new['name'] == old['name'] and new['id'] != old['id']
    assert new['expires'] == clock.time() + 600 and new['state'] == 'active'
    assert new['replaces']['id'] == old['id'] and new['replaces']['revoked'] == clock.time()
    assert 'token' not in new['replaces']
    clock.time = lambda: 1_800_000_001.0
    assert admin.get('/api/hosts', headers=bearer(old['token'])).status_code == 401
    assert admin.get('/api/hosts', headers=bearer(new['token'])).status_code == 200
    states = {row['id']: row['state'] for row in admin.get(PATH).json()}
    assert states == {old['id']: 'revoked', new['id']: 'active'}


def test_predecessor_works_only_during_the_overlap(admin, monkeypatch):
    clock = frozen_clock(monkeypatch)
    start = clock.time()
    old = issue(admin, expires_in_seconds=86400)
    new = rotate(admin, old['id'], overlap_seconds=300)
    assert new['replaces']['revoked'] == start + 300 and new['replaces']['state'] == 'rotating'
    assert new['replaces']['expires'] == old['expires']
    clock.time = lambda: start + 299
    assert admin.get('/api/hosts', headers=bearer(old['token'])).status_code == 200
    clock.time = lambda: start + 300
    assert admin.get('/api/hosts', headers=bearer(old['token'])).status_code == 401
    assert admin.get('/api/hosts', headers=bearer(new['token'])).status_code == 200


def test_rotation_never_extends_the_predecessor(admin, monkeypatch):
    clock = frozen_clock(monkeypatch)
    start = clock.time()
    old = issue(admin, expires_in_seconds=60)
    new = rotate(admin, old['id'], overlap_seconds=service_tokens.MAX_OVERLAP)
    assert new['replaces']['revoked'] == start + 60 == new['replaces']['expires']
    clock.time = lambda: start + 60
    assert admin.get('/api/hosts', headers=bearer(old['token'])).status_code == 401


def test_a_token_has_at_most_one_successor(admin, monkeypatch):
    frozen_clock(monkeypatch)
    old = issue(admin)
    first = rotate(admin, old['id'], overlap_seconds=600)
    second = admin.post(f"{PATH}/{old['id']}/rotate", json={'expires_in_seconds': 60, 'overlap_seconds': 0})
    assert second.status_code == 409
    # The successor itself can be rotated; only the predecessor is spent.
    assert rotate(admin, first['id'])['replaces']['id'] == first['id']
    assert len(admin.get(PATH).json()) == 3


def test_stale_concurrent_rotation_creates_nothing(admin):
    old = issue(admin)
    body = service_tokens.RotateToken(expires_in_seconds=60, overlap_seconds=120)
    with Session() as first, Session() as second:
        assert service_tokens.rotate(first, old['id'], body, 'first')[0] == 201
        first.commit()
        assert service_tokens.rotate(second, old['id'], body, 'second') == (409, None)
        second.commit()
    with Session() as s:
        rows = list(s.scalars(select(service_tokens.ServiceToken)))
        successor = next(row.id for row in rows if row.id != old['id'])
        assert len(rows) == 2
        details = [a.detail for a in s.scalars(select(Audit).where(Audit.action == 'service token rotated'))]
        assert details == [f"{old['id']} -> {successor} by first"]

def test_revoked_expired_unknown_and_malformed_tokens_cannot_rotate(admin, monkeypatch):
    clock = frozen_clock(monkeypatch)
    revoked, expiring = issue(admin), issue(admin, expires_in_seconds=10)
    admin.delete(f"{PATH}/{revoked['id']}")
    clock.time = lambda: expiring['expires']
    rotate(admin, revoked['id'], expect=409)
    rotate(admin, expiring['id'], expect=409)
    rotate(admin, secrets.token_hex(16), expect=404)
    rotate(admin, 'not-a-token-id', expect=404)
    assert len(admin.get(PATH).json()) == 2
    with Session() as s:
        assert not list(s.scalars(select(Audit).where(Audit.action == 'service token rotated')))


def test_explicit_revocation_ends_the_overlap_early_and_never_postpones_it(admin, monkeypatch):
    clock = frozen_clock(monkeypatch)
    start = clock.time()
    old = issue(admin)
    rotate(admin, old['id'], overlap_seconds=600)
    clock.time = lambda: start + 10
    revoked = admin.delete(f"{PATH}/{old['id']}").json()
    assert revoked['revoked'] == start + 10 and revoked['state'] == 'revoked'
    assert admin.get('/api/hosts', headers=bearer(old['token'])).status_code == 401
    clock.time = lambda: start + 20
    assert admin.delete(f"{PATH}/{old['id']}").json()['revoked'] == start + 10


@pytest.mark.parametrize('fields', [
    {'overlap_seconds': -1}, {'overlap_seconds': service_tokens.MAX_OVERLAP + 1}, {'overlap_seconds': '5'},
    {'overlap_seconds': True}, {'overlap_seconds': 1.5}, {'expires_in_seconds': 0},
    {'expires_in_seconds': service_tokens.MAX_LIFETIME + 1}, {'name': 'Renamed'},
])
def test_rotation_arguments_are_bounded(admin, fields):
    old = issue(admin)
    rotate(admin, old['id'], expect=422, **fields)
    assert admin.post(f"{PATH}/{old['id']}/rotate", json={'expires_in_seconds': 60}).status_code == 422
    assert admin.get(PATH).json()[0]['state'] == 'active'


def test_rotation_is_admin_csrf_protected_and_never_leaks_secrets(admin):
    old = issue(admin)
    body = {'expires_in_seconds': 60, 'overlap_seconds': 0}
    assert admin.post(f"{PATH}/{old['id']}/rotate", json=body, headers={'X-CSRF-Token': ''}).status_code == 403
    for role in ('viewer', 'operator'):
        client = session_for(admin, role)
        assert client.get(f'{PATH}/scope').status_code == 403
        assert client.post(f"{PATH}/{old['id']}/rotate", json=body).status_code == 403
    for method, path in (('GET', f'{PATH}/scope'), ('POST', f"{PATH}/{old['id']}/rotate")):
        assert admin.request(method, path, headers=bearer(old['token']), json=body).status_code == 403
    new = rotate(admin, old['id'])
    secrets_ = [t.split('.')[1] for t in (old['token'], new['token'])]
    listed = json.dumps(admin.get(PATH).json())
    assert not any(secret in listed or secret in json.dumps(new['replaces']) for secret in secrets_)
    with Session() as s:
        records = list(s.scalars(select(Audit).where(Audit.action.like('service token%'))))
        assert all(secret not in a.detail for a in records for secret in secrets_)
        rotated = next(a for a in records if a.action == 'service token rotated')
        assert rotated.detail == f"{old['id']} -> {new['id']} by admin"
