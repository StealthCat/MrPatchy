"""Stored package patch deferrals and their administrator API (#2457, part of #340)."""
import datetime as dt
import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import patch_deferral_store as store, patch_deferrals
from app.db import Audit, Host, Session, Setting
from app.identity import User
from app.main import app
from app.security import password_hash

URL = '/api/operations/deferrals'


def iso(epoch):
    return dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat()


def add_hosts(*ids, deleted=()):
    with Session() as s:
        for host_id in ids:
            s.add(Host(id=host_id, name='srv-'+host_id, address='192.0.2.1', fingerprint='', state='online',
                       deleted_at=time.time() if host_id in deleted else 0))
        s.commit()


def revision(client):
    return client.get(URL).json()['revision']


def create(client, **fields):
    body = {'package': 'openssl', 'reason': 'Vendor certification pending', 'expires_at': iso(time.time()+7*86400),
            'expected_revision': revision(client), **fields}
    return client.post(URL, json=body)


def login(username, role='admin'):
    with Session() as s:
        s.add(User(username=username, password=password_hash(username+'-password'), role=role))
        s.commit()
    other = TestClient(app)
    result = other.post('/api/login', json={'username': username, 'password': username+'-password'})
    assert result.status_code == 200
    other.headers['X-CSRF-Token'] = result.json()['csrf']
    return other


def audits(action):
    with Session() as s:
        return [json.loads(row.detail) for row in s.scalars(select(Audit).where(Audit.action == action))]


# ---- Pure store helpers ----

def test_store_create_revise_remove_keep_ids_history_and_bounds():
    now = 1_000_000.0
    rows, row = store.create([], 'curl', None, [], 'alice', 'r', now, now+3600)
    assert len(rows) == 1 and len(row['id']) == store.ID_LENGTH and row['history'][0]['action'] == 'created'
    revised, changed = store.revise(rows, row['id'], 'reviewed', 'bob', now+1)
    assert changed['id'] == row['id'] and [item['action'] for item in changed['history']] == ['created', 'reviewed']
    assert changed['history'][1]['before'] == row['deferral']['digest'] == changed['history'][0]['after']
    assert store.revise(rows, 'missing', 'revoked', 'bob', now) == (None, None)
    assert store.revise(rows, row['id'], 'reviewed', 'ALICE', now+1)[0] is None
    # An active deferral cannot be deleted; a revoked or expired one can.
    assert store.remove(revised, row['id'], now+2)[0] is None
    assert store.remove(revised, row['id'], now+3600)[0] == []
    revoked, _ = store.revise(revised, row['id'], 'revoked', 'alice', now+2)
    assert store.remove(revoked, row['id'], now+2)[0] == []
    full = [{'id': str(i).zfill(32), 'deferral': {}, 'history': []} for i in range(store.MAX_DEFERRALS)]
    assert store.create(full, 'curl', None, [], 'alice', 'r', now, now+60) == (None, f'At most {store.MAX_DEFERRALS} deferrals can be stored; delete ended deferrals first')
    # The last history slot is reserved for revocation (#2461).
    regular_full = [{**row, 'history': [row['history'][0]]*(store.MAX_HISTORY-1)}]
    assert store.revise(regular_full, row['id'], 'reviewed', 'bob', now+1)[0] is None
    ended, last = store.revise(regular_full, row['id'], 'revoked', 'alice', now+1)
    assert len(last['history']) == store.MAX_HISTORY and last['history'][-1]['action'] == 'revoked'
    assert store.revise(ended, row['id'], 'revoked', 'alice', now+2)[0] is None


def test_load_rejects_malformed_containers_but_keeps_tampered_rows_as_invalid(client):
    rows, row = store.create([], 'curl', None, [], 'alice', 'r', time.time(), time.time()+3600)
    tampered = {**row, 'deferral': {**row['deferral'], 'reason': 'changed'}}
    with Session() as s:
        store.save(s, [tampered]); s.commit()
        assert store.view(store.load(s), time.time(), {})[0]['state'] == 'invalid'
        for value in ({'deferrals': 'x'}, [], {'deferrals': [{'id': 'short', 'deferral': {}, 'history': []}]},
                      {'deferrals': [row, row]}, {'deferrals': [{**row, 'history': None}]}):
            s.merge(Setting(key=store.KEY, value=value)); s.commit()
            with pytest.raises(ValueError):
                store.load(s)


# ---- API ----

def test_create_list_review_revoke_and_delete_with_audit(admin):
    add_hosts('db1', 'web1')
    response = create(admin, version='3.0.13-1', server_ids=['db1', 'db1'])
    assert response.status_code == 200
    body = response.json()
    assert body['authorizes_dispatch'] is False and body['applied_by_scheduler'] is False and body['policy_valid'] is True
    item = body['deferrals'][0]
    assert item['id'] == body['id'] and item['state'] == 'active' and item['scope'] == 'server'
    assert item['deferral']['owner'] == 'admin' and item['deferral']['server_ids'] == ['db1']
    assert item['deferral']['created_at'] == pytest.approx(time.time(), abs=5)
    assert body['servers'] == {'db1': 'srv-db1'} and item['missing_servers'] == []
    assert patch_deferrals.valid(item['deferral'])

    # The owner cannot review their own deferral.
    own = admin.post(f"{URL}/{item['id']}/revise", json={'action': 'reviewed', 'expected_revision': body['revision']})
    assert own.status_code == 400 and 'someone other' in own.json()['detail']

    bob = login('bob')
    reviewed = bob.post(f"{URL}/{item['id']}/revise", json={'action': 'reviewed', 'expected_revision': revision(bob)})
    assert reviewed.status_code == 200
    history = reviewed.json()['deferrals'][0]['history']
    assert [entry['action'] for entry in history] == ['created', 'reviewed'] and history[1]['actor'] == 'bob'

    # An active deferral cannot be deleted before it is revoked.
    rev = revision(admin)
    assert admin.delete(f"{URL}/{item['id']}", params={'expected_revision': rev}).status_code == 400
    revoked = admin.post(f"{URL}/{item['id']}/revise", json={'action': 'revoked', 'expected_revision': rev})
    assert revoked.status_code == 200 and revoked.json()['deferrals'][0]['state'] == 'revoked'
    again = admin.post(f"{URL}/{item['id']}/revise", json={'action': 'extended', 'expires_at': iso(time.time()+86400),
                                                           'expected_revision': revision(admin)})
    assert again.status_code == 400 and 'revoked' in again.json()['detail']
    deleted = admin.delete(f"{URL}/{item['id']}", params={'expected_revision': revision(admin)})
    assert deleted.status_code == 200 and deleted.json()['deferrals'] == []

    assert audits('package deferral created')[0]['after']['id'] == item['id']
    assert audits('package deferral reviewed')[0]['actor'] == 'bob'
    assert audits('package deferral revoked')[0]['before']['deferral']['revoked'] is False
    removed = audits('package deferral deleted')[0]
    assert removed['before']['deferral']['revoked'] is True and removed['after'] is None


def test_create_refuses_bad_input_unknown_servers_and_long_expiry(admin):
    add_hosts('db1', 'old', deleted={'old'})
    for fields, status, text in (
            ({'server_ids': ['missing']}, 400, 'Unknown or deleted server'),
            ({'server_ids': ['old']}, 400, 'Unknown or deleted server'),
            ({'expires_at': '2027-01-01T00:00:00'}, 400, 'explicit UTC offset'),
            ({'expires_at': iso(time.time()+91*86400)}, 400, 'at most 90 days'),
            ({'expires_at': iso(time.time()-60)}, 400, 'expire after'),
            ({'package': 'bad name'}, 400, 'package name'),
            ({'version': 'bad version'}, 400, 'version'),
            ({'reason': '   '}, 400, 'reason'),
    ):
        response = create(admin, **fields)
        assert response.status_code == status and text in response.json()['detail'], fields
    assert create(admin, owner='mallory').status_code == 422
    assert admin.get(URL).json()['deferrals'] == [] and audits('package deferral created') == []


def test_extension_must_move_later_and_stay_within_90_days(admin):
    item = create(admin).json()['deferrals'][0]
    url = f"{URL}/{item['id']}/revise"
    earlier = admin.post(url, json={'action': 'extended', 'expires_at': iso(time.time()+86400), 'expected_revision': revision(admin)})
    assert earlier.status_code == 400 and 'later' in earlier.json()['detail']
    too_long = admin.post(url, json={'action': 'extended', 'expires_at': iso(time.time()+91*86400), 'expected_revision': revision(admin)})
    assert too_long.status_code == 400
    assert admin.post(url, json={'action': 'extended', 'expected_revision': revision(admin)}).status_code == 400
    assert admin.post(url, json={'action': 'revoked', 'expires_at': iso(time.time()+86400),
                                 'expected_revision': revision(admin)}).status_code == 400
    assert admin.post(url, json={'action': 'created', 'expected_revision': revision(admin)}).status_code == 422
    longer = admin.post(url, json={'action': 'extended', 'expires_at': iso(time.time()+30*86400), 'expected_revision': revision(admin)})
    assert longer.status_code == 200
    extended = longer.json()['deferrals'][0]
    assert extended['deferral']['expires_at'] == pytest.approx(time.time()+30*86400, abs=5)
    assert [entry['action'] for entry in extended['history']] == ['created', 'extended']
    assert admin.post(f'{URL}/{"0"*32}/revise', json={'action': 'revoked', 'expected_revision': revision(admin)}).status_code == 404
    assert admin.delete(f'{URL}/{"0"*32}', params={'expected_revision': revision(admin)}).status_code == 404


def test_concurrent_writes_require_the_current_revision(admin):
    rev = revision(admin)

    def save(index):
        return admin.post(URL, json={'package': f'pkg{index}', 'reason': 'r', 'expires_at': iso(time.time()+3600),
                                     'expected_revision': rev})
    with ThreadPoolExecutor(max_workers=2) as pool:
        responses = list(pool.map(save, range(2)))
    assert sorted(response.status_code for response in responses) == [200, 409]
    assert len(admin.get(URL).json()['deferrals']) == 1 and len(audits('package deferral created')) == 1
    # A stale revision is still rejected for revise and delete.
    item = admin.get(URL).json()['deferrals'][0]
    assert admin.post(f"{URL}/{item['id']}/revise", json={'action': 'revoked', 'expected_revision': rev}).status_code == 409
    assert admin.delete(f"{URL}/{item['id']}", params={'expected_revision': rev}).status_code == 409


def test_tampered_rows_report_invalid_can_be_deleted_and_never_revise(admin):
    item = create(admin).json()['deferrals'][0]
    with Session() as s:
        rows = store.load(s)
        rows[0]['deferral']['reason'] = 'quietly changed'
        store.save(s, rows); s.commit()
    listed = admin.get(URL).json()['deferrals'][0]
    assert listed['state'] == 'invalid'
    refused = admin.post(f"{URL}/{item['id']}/revise", json={'action': 'revoked', 'expected_revision': revision(admin)})
    assert refused.status_code == 400 and 'digest' in refused.json()['detail']
    assert admin.delete(f"{URL}/{item['id']}", params={'expected_revision': revision(admin)}).status_code == 200


def test_malformed_container_is_reported_and_blocks_writes(admin):
    with Session() as s:
        s.merge(Setting(key=store.KEY, value={'deferrals': 'broken'})); s.commit()
    body = admin.get(URL).json()
    assert body['policy_valid'] is False and body['deferrals'] == [] and 'malformed' in body['error']
    assert create(admin).status_code == 409


def test_deleted_server_is_reported_missing(admin):
    add_hosts('db1')
    create(admin, server_ids=['db1'])
    with Session() as s:
        s.get(Host, 'db1').deleted_at = time.time(); s.commit()
    body = admin.get(URL).json()
    assert body['servers'] == {} and body['deferrals'][0]['missing_servers'] == ['db1']


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_non_admins_cannot_read_or_change_deferrals(admin, role):
    item = create(admin).json()['deferrals'][0]
    other = login('user-'+role, role)
    assert other.get(URL).status_code == 403
    assert other.put(URL+'/enforcement', json={'enabled': True, 'expected_revision': revision(admin)}).status_code == 403
    assert other.post(URL, json={'package': 'curl', 'reason': 'r', 'expires_at': iso(time.time()+60)}).status_code == 403
    assert other.post(f"{URL}/{item['id']}/revise", json={'action': 'revoked'}).status_code == 403
    assert other.delete(f"{URL}/{item['id']}").status_code == 403


def test_full_review_history_still_allows_an_audited_revocation(admin):
    """Regression for #2461: filling the regular history must not trap an active deferral."""
    item = create(admin).json()['deferrals'][0]
    bob = login('bob')
    url = f"{URL}/{item['id']}/revise"
    for _ in range(store.MAX_HISTORY-2):
        assert bob.post(url, json={'action': 'reviewed', 'expected_revision': revision(bob)}).status_code == 200
    listed = admin.get(URL).json()['deferrals'][0]
    assert len(listed['history']) == store.MAX_HISTORY-1 and listed['state'] == 'active'
    full = bob.post(url, json={'action': 'reviewed', 'expected_revision': revision(bob)})
    assert full.status_code == 400 and 'revoke' in full.json()['detail']
    rev = revision(admin)
    assert admin.delete(f"{URL}/{item['id']}", params={'expected_revision': rev}).status_code == 400
    revoked = admin.post(url, json={'action': 'revoked', 'expected_revision': rev})
    assert revoked.status_code == 200
    ended = revoked.json()['deferrals'][0]
    assert ended['state'] == 'revoked' and len(ended['history']) == store.MAX_HISTORY
    assert ended['history'][-1]['action'] == 'revoked' and ended['history'][-1]['actor'] == 'admin'
    assert len(audits('package deferral reviewed')) == store.MAX_HISTORY-2
    assert audits('package deferral revoked')[0]['after']['deferral']['revoked'] is True
    assert admin.delete(f"{URL}/{item['id']}", params={'expected_revision': revision(admin)}).status_code == 200


def test_stored_times_survive_a_database_json_round_trip():
    """MySQL JSON can perturb 17-digit doubles; stored times are milliseconds so digests survive."""
    now = 1796244021.8401465  # a 17-significant-digit epoch like the one MySQL altered in #1942
    rows, row = store.create([], 'curl', None, [], 'alice', 'r', now, now+3600.1234567)
    rows, row = store.revise(rows, row['id'], 'reviewed', 'bob', now+1.9876543)
    deferral = row['deferral']
    for value in (deferral['created_at'], deferral['expires_at'], deferral['review']['at']):
        assert value == round(value, 3) and float(repr(value)) == value
    assert deferral['created_at'] == 1796244021.84
    # A whole-number time read back as an integer keeps the same digest.
    whole = store.create([], 'curl', None, [], 'alice', 'r', 1796244021.0, 1796247621.0)[1]['deferral']
    as_int = {**whole, 'created_at': 1796244021, 'expires_at': 1796247621}
    assert patch_deferrals.valid(whole) and patch_deferrals.valid(as_int)
    assert patch_deferrals.digest(as_int) == whole['digest']


def test_enforcement_at_selection_and_worker_validation(admin):
    from app import scheduling, worker
    from app.db import Package
    add_hosts('db1', 'web1')
    record = create(admin, version='2', server_ids=['db1']).json()
    mode = {'enabled': True, 'expected_revision': record['revision']}
    endpoint = URL+'/enforcement'
    with Session() as s:
        host = s.get(Host, 'db1')
        host.last_repo = time.time()
        s.add(Package(id='db1:openssl', host_id='db1', name='openssl', installed='1', candidate='2', priority='high'))
        s.commit()
        worker.validate_patch(s, host, ['openssl=2'], {'repo_minutes': 60})
    response = admin.put(endpoint, json=mode).json()
    assert response['applied_by_scheduler'] and not response['authorizes_dispatch']
    with Session() as s:
        s.add(Package(id='db1:curl', host_id='db1', name='curl', installed='1', candidate='2'))
        s.commit()
    blocked = admin.post('/api/hosts/db1/patch', json={'packages': ['curl', 'openssl']})
    assert blocked.status_code == 400 and 'Active package deferral for openssl' in blocked.text
    assert admin.put(endpoint, json=mode).status_code == 409
    assert admin.put(endpoint, json={**mode, 'enabled': 'false'}).status_code == 422
    assert audits('package deferral enforcement')[0]['previous_revision'] == record['revision']
    expiry = record['deferrals'][0]['deferral']['expires_at']
    with Session() as s:
        host = s.get(Host, 'db1')
        package = s.get(Package, 'db1:openssl')
        rules = {'priorities': ['high', 'critical'], 'high': {'after_minutes': 0}}
        package.available_since = time.time()-100
        assert not scheduling.candidates(s, 'db1', rules, 'regular', expiry-1)
        assert not scheduling.candidates(s, 'db1', rules, 'high', expiry-1, [package])
        assert scheduling.candidates(s, 'db1', rules, 'regular', expiry) == [package]
        assert not store.blocked(store.policy(s), [package], 'web1', expiry-1)
        with pytest.raises(ValueError, match='Active package deferral'):
            worker.validate_patch(s, host, ['openssl=2'], {'repo_minutes': 60})
        package.candidate = '3'
        worker.validate_patch(s, host, ['openssl=3'], {'repo_minutes': 60})
        package.candidate = '2'
        package.priority = 'critical'
        worker.validate_patch(s, host, ['openssl=2'], {'repo_minutes': 60})
        s.commit()
    result = login('reviewer').post(URL+'/'+record['id']+'/revise',
                                    json={'action': 'reviewed', 'expected_revision': response['revision']}).json()
    assert result['applied_by_scheduler']
    with Session() as s:
        with pytest.raises(ValueError, match='Active package deferral'):
            worker.validate_patch(s, s.get(Host, 'db1'), ['openssl=2'], {'repo_minutes': 60})
    disabled = admin.put(endpoint, json={'enabled': False, 'expected_revision': result['revision']}).json()
    assert not disabled['applied_by_scheduler'] and disabled['deferrals'] == result['deferrals']


def test_bad_enforcement_flag_blocks_dispatch(admin):
    with Session() as s:
        s.add(Setting(key=store.KEY, value={'deferrals': [], 'enforce': 'false'}))
        s.commit()
        with pytest.raises(ValueError, match='malformed'):
            store.blocked(store.policy(s), [], 'db1', time.time())
    assert not admin.get(URL).json()['policy_valid']
