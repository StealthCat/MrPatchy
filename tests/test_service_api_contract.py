"""docs/SERVICE_API.md is the version 1 contract for service-token callers (#2481).

These guards read the document, so a route or field change that is not reflected
there fails here instead of silently breaking an external integration.
"""
import re
import time
from pathlib import Path

import pytest

from app import service_tokens
from app.db import Host, Package, Session

DOC = Path(__file__).resolve().parents[1] / 'docs' / 'SERVICE_API.md'
ROUTE = re.compile(r'^### GET (/api/\S+)\s*$')
ROW = re.compile(r'^\| `([a-z_]+)` \| ([a-z ]+) \| ([^|]+) \|')
JSON_TYPES = {'string': (str,), 'number': (int, float), 'boolean': (bool,),
              'array': (list,), 'object': (dict,), 'null': (type(None),)}


def contract():
    """Map each documented route to its rows of (field, allowed types, always)."""
    routes, current = {}, None
    for line in DOC.read_text(encoding='utf-8').splitlines():
        if line.startswith('## '):
            current = None
        if match := ROUTE.match(line):
            current = routes.setdefault(match[1], [])
        elif current is not None and (match := ROW.match(line)):
            kinds = tuple(t for kind in match[2].split(' or ') for t in JSON_TYPES[kind])
            current.append((match[1], kinds, match[3].strip() == 'always'))
    return routes


def test_documented_routes_match_the_service_token_allowlist():
    assert set(contract()) == set(service_tokens.READ_ROUTES)


def test_every_documented_route_lists_fields_and_types_parse():
    for route, rows in contract().items():
        assert rows, route
        names = [name for name, _, _ in rows]
        assert len(names) == len(set(names)), route
        assert any(always for _, _, always in rows), route


def check(item, rows, route):
    assert isinstance(item, dict), route
    for name, kinds, always in rows:
        if always:
            assert name in item, f'{route} is missing documented field {name}'
        if name in item:
            value = item[name]
            # bool is an int subclass; a documented number must not be a boolean.
            ok = isinstance(value, kinds) and not (bool not in kinds and isinstance(value, bool))
            assert ok, f'{route} field {name} is {type(value).__name__}'


@pytest.fixture
def token(admin):
    with Session() as s:
        s.add(Host(id='contract-host', name='Contract host', address='192.0.2.60',
                   fingerprint='SHA256:contract', state='online'))
        s.add(Package(id='contract-host:bash', host_id='contract-host', name='bash', installed='5.1'))
        s.add(Package(id='contract-host:openssl', host_id='contract-host', name='openssl',
                      installed='3.0.1', candidate='3.0.2', available_since=time.time()))
        s.commit()
    issued = admin.post('/api/settings/service-tokens',
                        json={'name': 'Contract check', 'expires_in_seconds': 600})
    assert issued.status_code == 201, issued.text
    admin.cookies.clear()
    admin.headers.pop('X-CSRF-Token', None)
    admin.headers['Authorization'] = 'Bearer ' + issued.json()['token']
    return admin


def test_service_token_responses_keep_documented_fields_and_types(token):
    for route, rows in contract().items():
        path = route.replace('{host_id}', 'contract-host')
        response = token.get(path)
        assert response.status_code == 200, (route, response.text)
        assert response.headers['cache-control'] == 'no-store'
        body = response.json()
        items = body if isinstance(body, list) else [body]
        assert items, route
        for item in items:
            check(item, rows, route)
    packages = token.get('/api/hosts/contract-host/packages').json()
    assert {p['name']: p['candidate'] for p in packages} == {'bash': '', 'openssl': '3.0.2'}


def test_documented_errors_are_returned(token):
    assert token.get('/api/hosts/missing-host/packages').json() == {'detail': 'Server not found'}
    denied = token.get('/api/settings')
    assert (denied.status_code, denied.json()) == (403, {'detail': 'Service token cannot access that route'})
    deleted = token.get('/api/hosts', params={'deleted': 'true'})
    assert (deleted.status_code, deleted.json()) == (403, {'detail': 'Administrator access required'})
    token.headers['Authorization'] = 'Bearer mpst_' + '0' * 32 + '.' + 'a' * 43
    rejected = token.get('/api/hosts')
    assert (rejected.status_code, rejected.json()) == (401, {'detail': 'Invalid service token'})


def test_a_missing_or_retyped_field_fails_the_guard():
    rows = contract()['/api/hosts']
    sample = {str: '', int: 0, bool: False, list: [], dict: {}}
    good = {name: sample[kinds[0]] for name, kinds, always in rows if always}
    check(good, rows, '/api/hosts')
    with pytest.raises(AssertionError, match='missing documented field port'):
        check({k: v for k, v in good.items() if k != 'port'}, rows, '/api/hosts')
    with pytest.raises(AssertionError, match='field enabled is str'):
        check(good | {'enabled': 'yes'}, rows, '/api/hosts')
    with pytest.raises(AssertionError, match='field port is bool'):
        check(good | {'port': True}, rows, '/api/hosts')
