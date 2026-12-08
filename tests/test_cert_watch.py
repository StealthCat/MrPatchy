"""Administrator certificate watch list API (#2439, part of #342)."""
import json

import pytest

from app import cert_expiry, cert_watch
from app.db import Audit, Session, Setting
from app.identity import User

URL = '/api/settings/certificate-watch'


def set_role(name):
    with Session() as s:
        s.get(User, 'admin').role = name
        s.commit()


def stored():
    with Session() as s:
        row = s.get(Setting, cert_watch.KEY)
        return None if row is None else row.value


def audits():
    with Session() as s:
        return [json.loads(a.detail) for a in s.query(Audit).filter_by(action='update certificate watch list')
                .order_by(Audit.id)]


def test_default_is_empty_with_contract_thresholds(admin):
    body = admin.get(URL).json()
    assert body['paths'] == []
    assert (body['warn_days'], body['critical_days']) == (cert_expiry.DEFAULT_WARN_DAYS, cert_expiry.DEFAULT_CRITICAL_DAYS)
    assert body['limits']['max_paths'] == cert_expiry.MAX_PATHS
    assert body['limits']['roots'] == ['/etc/']
    assert body['collection'] == 'not_implemented' and body['authorizes_change'] is False
    assert len(body['revision']) == 64


def test_valid_save_round_trips_normalized_list_and_audits(admin):
    before = admin.get(URL).json()['revision']
    r = admin.put(URL, json={'paths': ['/etc/ssl/certs/web.pem', '/etc/nginx/tls.crt', '/etc/ssl/certs/web.pem'],
                             'warn_days': 45, 'critical_days': 10, 'expected_revision': before})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body['paths'] == ['/etc/ssl/certs/web.pem', '/etc/nginx/tls.crt']
    assert (body['warn_days'], body['critical_days']) == (45, 10)
    assert body['revision'] != before
    assert admin.get(URL).json() == body
    [entry] = audits()
    assert entry['actor'] == 'admin'
    assert entry['added'] == ['/etc/ssl/certs/web.pem', '/etc/nginx/tls.crt'] and entry['removed'] == []
    assert entry['warn_days'] == [30, 45] and entry['critical_days'] == [7, 10]

    r = admin.put(URL, json={'paths': ['/etc/nginx/tls.crt', '/etc/pki/tls/certs/new.pem'], 'warn_days': 45,
                             'critical_days': 10, 'expected_revision': body['revision']})
    assert r.status_code == 200
    entry = audits()[-1]
    assert entry['added'] == ['/etc/pki/tls/certs/new.pem'] and entry['removed'] == ['/etc/ssl/certs/web.pem']


def test_unchanged_save_writes_no_audit(admin):
    payload = {'paths': ['/etc/ssl/a.pem'], 'warn_days': 30, 'critical_days': 7}
    first = admin.put(URL, json=payload).json()
    second = admin.put(URL, json=payload | {'expected_revision': first['revision']}).json()
    assert second['revision'] == first['revision']
    assert len(audits()) == 1


@pytest.mark.parametrize('paths, reason', [
    (['etc/ssl/a.pem'], '0:not_absolute'),
    (['/etc/ssl/../shadow'], '0:parent_reference'),
    (['/etc//ssl/a.pem'], '0:not_normalized'),
    (['/etc/ssl/a.pem/'], '0:not_normalized'),
    (['/etc/ssl/a\n.pem'], '0:control_character'),
    (['/root/cert.pem'], '0:outside_roots'),
    (['/etc'], '0:outside_roots'),
    (['/etc/' + 'a' * 1100], '0:too_long'),
    ([''], '0:not_a_string'),
    ([7], '0:not_a_string'),
    (['/etc/ok.pem', '/var/bad.pem'], '1:outside_roots'),
    ([f'/etc/c{i}.pem' for i in range(cert_expiry.MAX_PATHS + 1)], 'too_many_paths'),
])
def test_invalid_path_lists_are_refused_whole_and_store_nothing(admin, paths, reason):
    admin.put(URL, json={'paths': ['/etc/keep.pem']})
    r = admin.put(URL, json={'paths': paths})
    assert r.status_code == 400
    assert reason in r.json()['detail']['reasons']
    assert stored()['paths'] == ['/etc/keep.pem']
    assert len(audits()) == 1


@pytest.mark.parametrize('warn, critical', [(7, 7), (7, 10), (30, -1), (cert_expiry.MAX_THRESHOLD_DAYS + 1, 7)])
def test_invalid_thresholds_are_refused(admin, warn, critical):
    r = admin.put(URL, json={'paths': ['/etc/a.pem'], 'warn_days': warn, 'critical_days': critical})
    assert r.status_code == 400
    assert r.json()['detail']['reasons'] == ['invalid_thresholds']
    assert stored() is None


@pytest.mark.parametrize('payload', [
    {'paths': ['/etc/a.pem'], 'warn_days': True},
    {'paths': ['/etc/a.pem'], 'warn_days': 30.0},
    {'paths': ['/etc/a.pem'], 'critical_days': '7'},
    {'paths': '/etc/a.pem'},
    {'paths': ['/etc/a.pem'], 'unexpected': 1},
    {'paths': ['/etc/a.pem'], 'expected_revision': 'stale'},
    {'paths': ['/etc/x.pem'] * (cert_expiry.MAX_PATHS * 4 + 1)},
])
def test_malformed_bodies_are_rejected_before_saving(admin, payload):
    assert admin.put(URL, json=payload).status_code == 422
    assert stored() is None


def test_stale_revision_is_refused_without_overwriting(admin):
    original = admin.get(URL).json()['revision']
    assert admin.put(URL, json={'paths': ['/etc/first.pem'], 'expected_revision': original}).status_code == 200
    r = admin.put(URL, json={'paths': ['/etc/second.pem'], 'expected_revision': original})
    assert r.status_code == 409
    assert stored()['paths'] == ['/etc/first.pem']


def test_invalid_stored_value_reads_as_empty_not_partially_trusted(admin):
    with Session() as s:
        s.merge(Setting(key=cert_watch.KEY, value={'paths': ['/etc/ok.pem', '/root/x.pem'], 'warn_days': 60,
                                                    'critical_days': 14}))
        s.commit()
    body = admin.get(URL).json()
    assert body['paths'] == [] and (body['warn_days'], body['critical_days']) == (30, 7)
    with Session() as s:
        s.merge(Setting(key=cert_watch.KEY, value={'paths': ['/etc/ok.pem'], 'warn_days': 5, 'critical_days': 9}))
        s.commit()
    body = admin.get(URL).json()
    assert body['paths'] == [] and body['warn_days'] == cert_expiry.DEFAULT_WARN_DAYS


@pytest.mark.parametrize('role', ['operator', 'viewer'])
def test_non_administrators_cannot_read_or_save(admin, role):
    set_role(role)
    assert admin.get(URL).status_code == 403
    assert admin.put(URL, json={'paths': ['/etc/a.pem']}).status_code == 403
    assert stored() is None


def test_save_requires_csrf_token(admin):
    csrf = admin.headers.pop('X-CSRF-Token')
    try:
        assert admin.put(URL, json={'paths': ['/etc/a.pem']}).status_code == 403
    finally:
        admin.headers['X-CSRF-Token'] = csrf
    assert stored() is None


def test_long_audit_details_are_summarized():
    old = {'paths': [], 'warn_days': 30, 'critical_days': 7}
    new = {'paths': ['/etc/' + f'{i:02d}' + 'a' * 1000 for i in range(cert_expiry.MAX_PATHS)],
           'warn_days': 30, 'critical_days': 7}
    detail = cert_watch._audit_detail(old, new, 'admin')
    assert len(detail) <= cert_watch.MAX_AUDIT_DETAIL
    parsed = json.loads(detail)
    assert parsed['added'] == cert_expiry.MAX_PATHS and parsed['removed'] == 0
    assert parsed['path_count'] == cert_expiry.MAX_PATHS and 'paths_omitted' in parsed
