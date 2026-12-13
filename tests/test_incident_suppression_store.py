"""Stored incident suppressions and their administrator routes (#2377)."""
import time

import pytest
from sqlalchemy import select

from app import incident_suppression, incident_suppression_store as store, incidents, notifications
from app.db import Audit, Host, Session
from app.identity import User
from app.main import password_hash
from tests.test_incidents import recorded  # noqa: F401  (fixture)

REASON = 'Approved vendor test file; reviewed with the owner'


def base(identifier, host='a'):
    return f'/api/hosts/{host}/security/incidents/{identifier}/suppressions'


def body(**changes):
    value = {'server_ids': ['a'], 'owner': 'admin', 'reason': REASON, 'expires_at': int(time.time()) + 86400}
    value.update(changes)
    return value


def snapshot(identifier):
    with Session() as s:
        row = s.get(incidents.Incident, identifier)
        plans = sorted((p.id, p.state) for p in s.scalars(select(incidents.Plan).where(incidents.Plan.incident_id == identifier)))
        events = s.scalars(select(notifications.NotificationRevision)).all()
        return row.state, row.updated, dict(row.evidence), row.scan_id, plans, len(events)


def stored(identifier):
    with Session() as s:
        return s.scalars(select(store.IncidentSuppression).where(store.IncidentSuppression.incident_id == identifier)).all()


def test_reviewed_detection_must_still_match_at_creation(admin, recorded):
    identifier, _ = recorded
    url = base(identifier)
    review = admin.get(url + '?include_evidence=true').json()
    assert review['items'] == [] and review['finding']['sha256']
    with Session() as s:
        row = s.get(incidents.Incident, identifier)
        row.evidence = {**row.evidence, 'rule_ids': ['changed-rule']}
        s.commit()
    stale = admin.post(url, json=body(expected_fingerprint=review['fingerprint_digest']))
    assert stale.status_code == 409 and not stored(identifier)
    current = admin.get(url + '?include_evidence=true').json()
    assert current['finding']['rule_ids'] == ['changed-rule']
    assert admin.post(url, json=body(expected_fingerprint=current['fingerprint_digest'])).status_code == 200


def test_create_list_and_revoke_leave_the_incident_untouched(admin, recorded):
    identifier, _ = recorded
    before = snapshot(identifier)
    assert admin.get(base(identifier)).json() == {'items': []}
    created = admin.post(base(identifier), json=body())
    assert created.status_code == 200, created.text
    view = created.json()
    assert view['verified'] is True and view['state'] == 'active' and view['server_ids'] == ['a']
    assert view['evaluation']['outcome'] == 'suppressed' and view['evaluation']['authorizes_execution'] is False
    assert view['created_by'] == 'admin' and view['owner'] == 'admin' and len(view['history']) == 1
    listed = admin.get(base(identifier)).json()['items']
    assert listed == [view]
    assert snapshot(identifier) == before

    revoked = admin.post(base(identifier) + '/' + view['id'] + '/revoke',
                         json={'expected_digest': view['digest'], 'note': 'Vendor file was removed today'})
    assert revoked.status_code == 200, revoked.text
    result = revoked.json()
    assert result['state'] == 'revoked' and result['evaluation']['outcome'] == 'revoked'
    assert [entry['action'] for entry in result['history']] == ['created', 'revoked']
    assert snapshot(identifier) == before

    with Session() as s:
        kinds = [e.kind for e in s.scalars(select(incidents.IncidentEvent).where(
            incidents.IncidentEvent.incident_id == identifier).order_by(incidents.IncidentEvent.created))]
        actions = [a.action for a in s.scalars(select(Audit))]
    assert kinds[-2:] == ['suppression-created', 'suppression-revoked']
    assert 'security incident suppression created' in actions and 'security incident suppression revoked' in actions
    timeline = admin.get(f'/api/hosts/a/security/incidents/{identifier}/timeline').json()['items']
    assert {'suppression-created', 'suppression-revoked'} <= {item['kind'] for item in timeline}
    # Suppression edits are not case-metadata edits.
    assert admin.get(f'/api/hosts/a/security/incidents/{identifier}/case').json()['revision'] == 0


def test_stored_record_is_bound_to_the_exact_detection(admin, recorded):
    identifier, report = recorded
    view = admin.post(base(identifier), json=body()).json()
    with Session() as s:
        row = s.get(store.IncidentSuppression, view['id'])
        assert incident_suppression.verify(row.record) and row.record['digest'] == view['digest']
        assert row.host_id == 'a' and row.state == 'active' and row.expires_at == view['expires_at']
    changed = {'findings': [{**report['findings'][0], 'size': 99}]}
    with Session() as s:
        row = s.get(incidents.Incident, identifier)
        row.evidence = {**row.evidence, **changed['findings'][0]}
        s.commit()
    evaluation = admin.get(base(identifier)).json()['items'][0]['evaluation']
    assert evaluation['outcome'] == 'resurfaced' and 'size' in evaluation['reason']


@pytest.mark.parametrize('changes,detail', [
    ({'server_ids': ['b']}, "incident's server"),
    ({'server_ids': ['a', 'missing']}, 'existing server'),
    ({'server_ids': ['a', '*']}, 'existing server'),
    ({'owner': 'nobody'}, 'enabled administrator'),
    ({'expires_at': int(time.time()) - 1}, 'future'),
    ({'expires_at': int(time.time()) + 31 * 86400}, '30 days'),
])
def test_refused_writes_store_nothing(admin, recorded, changes, detail):
    identifier, _ = recorded
    result = admin.post(base(identifier), json=body(**changes))
    assert result.status_code == 422 and detail in result.json()['detail']
    assert stored(identifier) == []


@pytest.mark.parametrize('changes', [
    {'reason': 'short'}, {'expires_at': 1.5}, {'expires_at': '9999999999'}, {'server_ids': []}, {'extra': True},
])
def test_malformed_requests_are_rejected(admin, recorded, changes):
    identifier, _ = recorded
    assert admin.post(base(identifier), json=body(**changes)).status_code == 422
    assert stored(identifier) == []


def test_deleted_and_disabled_scope_servers(admin, recorded):
    identifier, _ = recorded
    with Session() as s:
        s.add(Host(id='gone', name='gone', address='192.0.2.9', fingerprint='test', deleted_at=time.time()))
        s.add(Host(id='off', name='off', address='192.0.2.10', fingerprint='test', enabled=False))
        s.commit()
    assert admin.post(base(identifier), json=body(server_ids=['a', 'gone'])).status_code == 422
    result = admin.post(base(identifier), json=body(server_ids=['off', 'a', 'a']))
    assert result.status_code == 200 and result.json()['server_ids'] == ['a', 'off']


def test_one_active_suppression_per_incident(admin, recorded):
    identifier, _ = recorded
    first = admin.post(base(identifier), json=body()).json()
    second = admin.post(base(identifier), json=body())
    assert second.status_code == 409 and len(stored(identifier)) == 1
    admin.post(base(identifier) + '/' + first['id'] + '/revoke',
               json={'expected_digest': first['digest'], 'note': 'Replacing it with a wider scope'})
    assert admin.post(base(identifier), json=body(server_ids=['a', 'b'])).status_code == 200
    assert len(stored(identifier)) == 2


def test_an_expired_suppression_does_not_block_a_new_one(admin, recorded):
    identifier, _ = recorded
    now = int(time.time())
    with Session() as s:
        row = s.get(incidents.Incident, identifier)
        store.create(s, row, store.SuppressionInput(**body(expires_at=now - 10)), 'admin', ('admin',), now=now - 100)
        s.commit()
    listed = admin.get(base(identifier)).json()['items']
    assert listed[0]['evaluation']['outcome'] == 'expired'
    assert admin.post(base(identifier), json=body()).status_code == 200


def test_stale_and_repeated_revocation(admin, recorded):
    identifier, _ = recorded
    view = admin.post(base(identifier), json=body()).json()
    url = base(identifier) + '/' + view['id'] + '/revoke'
    assert admin.post(url, json={'expected_digest': '0' * 64, 'note': 'Revoking a stale copy'}).status_code == 409
    first = admin.post(url, json={'expected_digest': view['digest'], 'note': 'Revoking the current copy'})
    assert first.status_code == 200
    assert admin.post(url, json={'expected_digest': view['digest'], 'note': 'Revoking the current copy'}).status_code == 409
    again = admin.post(url, json={'expected_digest': first.json()['digest'], 'note': 'Revoking it a second time'})
    assert again.status_code == 422
    with Session() as s:
        assert len(s.get(store.IncidentSuppression, view['id']).record['history']) == 2


def test_tampered_record_never_suppresses_and_does_not_block(admin, recorded):
    identifier, _ = recorded
    view = admin.post(base(identifier), json=body()).json()
    with Session() as s:
        row = s.get(store.IncidentSuppression, view['id'])
        row.record = {**row.record, 'server_ids': ['a', 'b']}
        s.commit()
    listed = admin.get(base(identifier)).json()['items'][0]
    assert listed['verified'] is False and listed['evaluation']['outcome'] == 'invalid'
    assert 'server_ids' not in listed
    assert admin.post(base(identifier) + '/' + view['id'] + '/revoke',
                      json={'expected_digest': view['digest'], 'note': 'Revoking a tampered row'}).status_code == 422
    assert admin.post(base(identifier), json=body()).status_code == 200


def test_cross_server_and_unknown_ids_are_not_found(admin, recorded):
    identifier, _ = recorded
    view = admin.post(base(identifier), json=body()).json()
    assert admin.get(base(identifier, 'b')).status_code == 404
    assert admin.post(base(identifier, 'b'), json=body(server_ids=['b'])).status_code == 404
    revoke = {'expected_digest': view['digest'], 'note': 'Revoking from the wrong server'}
    assert admin.post(base(identifier, 'b') + '/' + view['id'] + '/revoke', json=revoke).status_code == 404
    assert admin.post(base(identifier) + '/unknown/revoke', json=revoke).status_code == 404
    with Session() as s:
        s.add(incidents.Incident(id='other', host_id='a', scan_id='scan-1', evidence={'path': '/x', 'sha256': 'b' * 64}))
        s.commit()
    assert admin.post(base('other') + '/' + view['id'] + '/revoke', json=revoke).status_code == 404
    assert stored(identifier)[0].state == 'active'


@pytest.mark.parametrize('role', ['operator', 'viewer'])
def test_non_administrators_are_refused(client, recorded, role):
    identifier, _ = recorded
    with Session() as s:
        s.add(User(username='limited', password=password_hash('limited-password-long'), role=role))
        s.commit()
    client.cookies.clear()
    login = client.post('/api/login', json={'username': 'limited', 'password': 'limited-password-long'})
    assert login.status_code == 200
    client.headers['X-CSRF-Token'] = login.json()['csrf']
    assert client.get(base(identifier)).status_code == 403
    assert client.get(base(identifier) + '?include_evidence=true').status_code == 403
    assert client.post(base(identifier), json=body()).status_code == 403
    assert client.post(base(identifier) + '/x/revoke', json={'expected_digest': '0' * 64, 'note': 'Not allowed here'}).status_code == 403
    assert stored(identifier) == []


def test_contract_still_requires_the_admin_role(admin, recorded):
    identifier, _ = recorded
    with Session() as s:
        row = s.get(incidents.Incident, identifier)
        with pytest.raises(incident_suppression.SuppressionRefused):
            store.create(s, row, store.SuppressionInput(**body()), 'admin', ('operator',))
        s.rollback()
    assert stored(identifier) == []


def test_csrf_is_required(admin, recorded):
    identifier, _ = recorded
    token = admin.headers.pop('X-CSRF-Token')
    assert admin.post(base(identifier), json=body()).status_code == 403
    admin.headers['X-CSRF-Token'] = token
    assert stored(identifier) == []
