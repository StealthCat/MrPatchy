"""Draft asset group preview reads stored metadata and writes nothing (#2523, part of #334)."""
import time

import pytest
from sqlalchemy import func, select

from app.db import Audit, Host, Job, Session
from tests.test_route_roles import session_for

PATH = '/api/asset-groups/preview'
EMPTY = {'tags': [], 'site': '', 'owner': '', 'environment': '', 'criticality': ''}
WEB = {'tags': ['web'], 'site': 'lon1', 'owner': 'payments', 'environment': 'production', 'criticality': 'high'}
DB = {'tags': ['db'], 'site': 'lon1', 'owner': 'payments', 'environment': 'production', 'criticality': 'critical'}
STAGE = {'tags': ['web'], 'site': 'fra1', 'owner': 'payments', 'environment': 'staging', 'criticality': 'low'}

GROUPS = [
    {'id': 'prod', 'kind': 'rule', 'conditions': [{'field': 'environment', 'value': 'production'}],
     'policy': {'reboot_window': 'sun-02', 'auto_patch': True}},
    {'id': 'prod-critical', 'kind': 'rule', 'parent': 'prod',
     'conditions': [{'field': 'criticality', 'op': 'min', 'value': 'critical'}],
     'policy': {'auto_patch': False}},
    {'id': 'web', 'kind': 'rule', 'conditions': [{'field': 'tag', 'op': 'has', 'value': 'web'}],
     'policy': {'reboot_window': 'sat-03'}},
    {'id': 'pinned', 'kind': 'static', 'hosts': ['h-stage', 'h-gone', 'h-off', 'no-such-host'],
     'priority': 5, 'policy': {'freeze': 'yes'}},
]


def seed():
    rows = [('h-web', 'Web 1', WEB, True, 0), ('h-db', 'DB 1', DB, True, 0),
            ('h-stage', 'Stage', STAGE, True, 0), ('h-blank', 'Blank', EMPTY, True, 0),
            ('h-off', 'Disabled', WEB, False, 0), ('h-gone', 'Deleted', DB, True, time.time())]
    with Session() as s:
        for hid, name, asset, enabled, deleted in rows:
            s.add(Host(id=hid, name=name, address='192.0.2.1', fingerprint='', asset=asset,
                       enabled=enabled, deleted_at=deleted))
        s.commit()


def counts():
    with Session() as s:
        return (s.scalar(select(func.count()).select_from(Audit).where(Audit.action != 'request')),
                s.scalar(select(func.count()).select_from(Job)),
                [(h.id, h.asset, h.asset_revision, h.enabled, h.lifecycle_revision)
                 for h in s.scalars(select(Host).order_by(Host.id))])


def test_membership_excludes_inactive_servers_and_writes_nothing(admin):
    seed()
    before = counts()
    response = admin.post(PATH, json={'groups': GROUPS})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body['read_only'] is True and body['host'] is None
    assert body['servers_evaluated'] == 4 and body['unreadable_servers'] == []
    groups = {g['id']: g for g in body['groups']}
    assert [m['id'] for m in groups['prod']['members']] == ['h-db', 'h-web']
    assert [m['id'] for m in groups['prod-critical']['members']] == ['h-db']
    assert [m['id'] for m in groups['web']['members']] == ['h-stage', 'h-web']
    # Static members that are disabled, deleted or unknown never appear.
    assert groups['pinned']['members'] == [{'id': 'h-stage', 'name': 'Stage'}]
    assert groups['pinned']['member_count'] == 1 and not groups['pinned']['members_truncated']
    assert counts() == before
    with Session() as s:  # only the generic request record every admin POST already gets
        assert s.scalars(select(Audit.detail).where(Audit.action == 'request')).all()[-1] \
            == 'admin POST /api/asset-groups/preview 200'


def test_effective_policy_child_override_and_conflict(admin):
    seed()
    db = admin.post(PATH, json={'groups': GROUPS, 'host_id': 'h-db'}).json()['host']
    assert db['groups'] == ['prod', 'prod-critical']
    assert db['policy']['auto_patch'] == {'value': False, 'source': 'prod-critical', 'priority': 0}
    assert db['policy']['reboot_window']['value'] == 'sun-02' and db['conflicts'] == []
    web = admin.post(PATH, json={'groups': GROUPS, 'host_id': 'h-web'}).json()['host']
    # prod and web both claim reboot_window at priority 0 with different values: unset, reported.
    assert 'reboot_window' not in web['policy']
    assert web['conflicts'] == [{'key': 'reboot_window', 'priority': 0, 'groups': ['prod', 'web'],
                                 'values': ["'sat-03'", "'sun-02'"]}]
    stage = admin.post(PATH, json={'groups': GROUPS, 'host_id': 'h-stage'}).json()['host']
    assert stage['policy'] == {'freeze': {'value': 'yes', 'source': 'pinned', 'priority': 5},
                               'reboot_window': {'value': 'sat-03', 'source': 'web', 'priority': 0}}


@pytest.mark.parametrize('host_id', ['h-off', 'h-gone', 'missing'])
def test_inactive_or_unknown_preview_server_is_404(admin, host_id):
    seed()
    assert admin.post(PATH, json={'groups': GROUPS, 'host_id': host_id}).status_code == 404


def test_invalid_stored_metadata_is_reported_not_matched(admin):
    seed()
    with Session() as s:
        s.get(Host, 'h-blank').asset = {'environment': 'moon'}
        s.commit()
    body = admin.post(PATH, json={'groups': GROUPS}).json()
    assert body['unreadable_servers'] == ['h-blank'] and body['servers_evaluated'] == 3
    assert admin.post(PATH, json={'groups': GROUPS, 'host_id': 'h-blank'}).status_code == 409


@pytest.mark.parametrize('groups,reason', [
    ([{'id': 'a', 'kind': 'rule', 'conditions': [{'field': 'colour', 'value': 'red'}]}], 'condition field'),
    ([{'id': 'a', 'kind': 'rule', 'conditions': [{'field': 'site', 'op': 'min', 'value': 'x'}]}], 'operator'),
    ([{'id': 'a', 'kind': 'rule', 'conditions': []}], 'at least one condition'),
    ([{'id': 'a', 'kind': 'static'}, {'id': 'a', 'kind': 'static'}], 'duplicate group id'),
    ([{'id': 'a', 'kind': 'static', 'parent': 'nope'}], 'unknown parent'),
    ([{'id': 'a', 'kind': 'static', 'parent': 'b'}, {'id': 'b', 'kind': 'static', 'parent': 'a'}], 'cycle'),
    ([{'id': 'Bad Id', 'kind': 'static'}], 'group id'),
    ([{'id': 'a', 'kind': 'static', 'conditions': [{'field': 'site', 'value': 'x'}]}], 'not conditions'),
    ([{'id': 'a', 'kind': 'rule', 'hosts': ['h-web'],
       'conditions': [{'field': 'site', 'value': 'x'}]}], 'not hosts'),
])
def test_invalid_definitions_are_422_with_reason(admin, groups, reason):
    seed()
    response = admin.post(PATH, json={'groups': groups})
    assert response.status_code == 422 and reason in response.text


@pytest.mark.parametrize('payload', [
    {'groups': []},
    {'groups': [{'id': f'g{i}', 'kind': 'static'} for i in range(51)]},
    {'groups': [{'id': 'a', 'kind': 'static', 'policy': {'k': {'nested': 1}}}]},
    {'groups': [{'id': 'a', 'kind': 'static', 'policy': {'k': 1.5}}]},
    {'groups': [{'id': 'a', 'kind': 'static', 'policy': {f'k{i}': 1 for i in range(33)}}]},
    {'groups': [{'id': 'a', 'kind': 'static', 'policy': {'Bad Key': 1}}]},
    {'groups': [{'id': 'a', 'kind': 'static', 'hosts': ['h'] * 501}]},
    {'groups': [{'id': 'a', 'kind': 'static', 'extra': 1}]},
    {'groups': [{'id': 'a', 'kind': 'rule', 'conditions': [{'field': 'site', 'op': 'in',
                                                             'value': ['x'] * 51}]}]},
    {'groups': [{'id': 'a', 'kind': 'static'}], 'unexpected': True},
])
def test_unbounded_or_malformed_input_is_422(admin, payload):
    assert admin.post(PATH, json=payload).status_code == 422


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_non_admin_roles_are_forbidden(admin, role):
    seed()
    assert session_for(admin, role).post(PATH, json={'groups': GROUPS}).status_code == 403


def test_csrf_is_required(admin):
    seed()
    admin.headers.pop('X-CSRF-Token')
    assert admin.post(PATH, json={'groups': GROUPS}).status_code == 403
