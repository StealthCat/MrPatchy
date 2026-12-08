"""Contract tests for the pure certificate-expiry classifier (#2337, part of #342)."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import cert_expiry as ce

NOW = 1_800_000_000.0
NOW_DT = datetime.fromtimestamp(NOW, tz=timezone.utc)
KEY = ec.generate_private_key(ec.SECP256R1())


def make_cert(days_left, *, started_days_ago=10, name='host.example'):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    return (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject)
        .public_key(KEY.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW_DT - timedelta(days=started_days_ago))
        .not_valid_after(NOW_DT + timedelta(days=days_left))
        .sign(KEY, hashes.SHA256())
    )


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def record(content, **kw):
    r = {'path': '/etc/ssl/certs/site.pem', 'status': 'read', 'collected_at': NOW - 60, 'content': content}
    r.update(kw)
    return r


def classify(r, **kw):
    return ce.classify(r, now=NOW, **kw)


# -- watch list --------------------------------------------------------------

def test_watch_paths_accept_normalized_paths_under_etc_and_deduplicate():
    out = ce.normalize_watch_paths(['/etc/ssl/a.pem', '/etc/nginx/b.crt', '/etc/ssl/a.pem'])
    assert out == {'ok': True, 'paths': ['/etc/ssl/a.pem', '/etc/nginx/b.crt'], 'reasons': []}


@pytest.mark.parametrize('path,reason', [
    ('etc/ssl/a.pem', 'not_absolute'),
    ('/etc/../root/a.pem', 'parent_reference'),
    ('/etc//ssl/a.pem', 'not_normalized'),
    ('/etc/ssl/a.pem/', 'not_normalized'),
    ('/etc/ssl/a\n.pem', 'control_character'),
    ('/etc/ssl/a\x00.pem', 'control_character'),
    ('/root/a.pem', 'outside_roots'),
    ('/etcetera/a.pem', 'outside_roots'),
    ('/etc/', 'not_normalized'),
    ('/etc', 'outside_roots'),
    ('', 'not_a_string'),
    (7, 'not_a_string'),
    ('/etc/' + 'a' * 1100, 'too_long'),
])
def test_watch_paths_fail_closed_with_reason(path, reason):
    out = ce.normalize_watch_paths(['/etc/ok.pem', path])
    assert out['ok'] is False and out['paths'] == []
    assert out['reasons'] == [f'1:{reason}']


def test_watch_paths_bound_count_and_type_and_roots():
    many = [f'/etc/c{i}.pem' for i in range(ce.MAX_PATHS + 1)]
    assert 'too_many_paths' in ce.normalize_watch_paths(many)['reasons']
    assert ce.normalize_watch_paths(many[:ce.MAX_PATHS])['ok'] is True
    assert ce.normalize_watch_paths('/etc/a.pem')['reasons'] == ['not_a_list']
    assert ce.normalize_watch_paths(['/etc/a.pem'], roots=('/',))['reasons'] == ['invalid_roots']
    assert ce.normalize_watch_paths(['/srv/tls/a.pem'], roots=('/srv/tls/',))['ok'] is True


# -- classification ----------------------------------------------------------

@pytest.mark.parametrize('days,state', [
    (200, 'valid'), (31, 'valid'), (30, 'expiring'), (8, 'expiring'),
    (7, 'critical'), (1, 'critical'), (0, 'expired'), (-1, 'expired'),
])
def test_thresholds_classify_by_remaining_time(days, state):
    out = classify(record(pem(make_cert(days))))
    assert out['state'] == state
    assert out['authorizes_change'] is False
    assert out['path'] == '/etc/ssl/certs/site.pem'
    assert out['collected_at'] == NOW - 60


def test_valid_result_carries_dates_days_and_leaf_fingerprint():
    cert = make_cert(100)
    out = classify(record(pem(cert)))
    assert out['days_remaining'] == 100
    assert out['not_after'] == cert.not_valid_after_utc.isoformat()
    assert out['not_before'] == cert.not_valid_before_utc.isoformat()
    assert out['fingerprint_sha256'] == cert.fingerprint(hashes.SHA256()).hex()


def test_not_yet_valid_and_der_input():
    future = make_cert(400, started_days_ago=-3)
    assert classify(record(pem(future)))['state'] == 'not_yet_valid'
    der = make_cert(100).public_bytes(serialization.Encoding.DER)
    assert classify(record(der))['state'] == 'valid'


def test_chain_uses_first_certificate_as_leaf():
    leaf, other = make_cert(5, name='leaf'), make_cert(900, name='ca')
    out = classify(record(pem(leaf) + pem(other)))
    assert out['state'] == 'critical'
    assert out['fingerprint_sha256'] == leaf.fingerprint(hashes.SHA256()).hex()


def test_custom_thresholds_and_invalid_thresholds():
    assert classify(record(pem(make_cert(50))), warn_days=60, critical_days=10)['state'] == 'expiring'
    for kw in ({'warn_days': 7, 'critical_days': 7}, {'warn_days': True},
               {'critical_days': -1}, {'max_age': 0}, {'warn_days': 99999}):
        out = classify(record(pem(make_cert(200))), **kw)
        assert (out['state'], out['reason']) == ('unknown', 'invalid_thresholds')


@pytest.mark.parametrize('status', ['missing', 'permission_denied', 'timeout', 'collection_failed'])
def test_collector_failures_stay_unknown(status):
    out = classify(record(None, status=status))
    assert (out['state'], out['reason']) == ('unknown', status)
    assert out['fingerprint_sha256'] is None


def test_stale_future_and_missing_collection_time_are_unknown():
    good = pem(make_cert(200))
    assert classify(record(good, collected_at=NOW - ce.DEFAULT_MAX_AGE - 1))['reason'] == 'stale'
    assert classify(record(good, collected_at=NOW - ce.DEFAULT_MAX_AGE))['state'] == 'valid'
    assert classify(record(good, collected_at=NOW + 3600))['reason'] == 'collection_time_in_future'
    assert classify(record(good, collected_at=None))['reason'] == 'missing_collection_time'
    assert classify(record(good, collected_at=True))['reason'] == 'missing_collection_time'


BAD_TIMES = [float('nan'), float('inf'), float('-inf'), 1e100, -1.0, 10**400, -(10**400),
             ce.MAX_TIMESTAMP + 1, '1800000000', None, True]


def strict_json(out):
    return json.dumps(out, allow_nan=False)


@pytest.mark.parametrize('bad', BAD_TIMES, ids=repr)
def test_unusable_collection_time_is_unknown_and_never_echoed(bad):
    # #2369: NaN made both freshness comparisons false and returned 'valid'.
    out = classify(record(pem(make_cert(200)), collected_at=bad))
    assert (out['state'], out['reason']) == ('unknown', 'missing_collection_time')
    assert out['collected_at'] is None and out['fingerprint_sha256'] is None
    strict_json(out)


@pytest.mark.parametrize('bad', BAD_TIMES, ids=repr)
def test_unusable_now_is_unknown_without_raising(bad):
    out = ce.classify(record(pem(make_cert(200))), now=bad)
    assert (out['state'], out['reason']) == ('unknown', 'invalid_now')
    assert out['fingerprint_sha256'] is None
    strict_json(out)


@pytest.mark.parametrize('value', [1e100, 10**400, float('inf')], ids=repr)
def test_equal_out_of_range_now_and_collection_time_fail_closed(value):
    out = ce.classify(record(pem(make_cert(200)), collected_at=value), now=value)
    assert out['state'] == 'unknown'
    strict_json(out)


@pytest.mark.parametrize('bad', [float('nan'), float('inf'), float('-inf'), 10**400], ids=repr)
def test_early_unknown_results_do_not_echo_unusable_times(bad):
    timeout = classify(record(None, status='timeout', collected_at=bad))
    assert timeout['state'] == 'unknown' and timeout['collected_at'] is None
    thresholds = classify(record(pem(make_cert(200)), collected_at=bad), warn_days=True)
    assert thresholds['reason'] == 'invalid_thresholds' and thresholds['collected_at'] is None
    strict_json(timeout)
    strict_json(thresholds)


def test_finite_control_and_range_edges_still_classify():
    good = pem(make_cert(200))
    out = classify(record(good))
    assert (out['state'], out['collected_at']) == ('valid', NOW - 60)
    strict_json(out)
    assert classify(record(None, status='timeout'))['collected_at'] == NOW - 60
    as_int = ce.classify(record(good, collected_at=int(NOW)), now=int(NOW))
    assert as_int['state'] == 'valid' and as_int['collected_at'] == NOW
    far = ce.classify(record(good, collected_at=ce.MAX_TIMESTAMP), now=ce.MAX_TIMESTAMP)
    assert (far['state'], far['reason']) == ('expired', 'past_not_after')
    strict_json(far)


def test_private_key_is_refused_and_not_echoed():
    key = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    out = classify(record(pem(make_cert(200)) + key))
    assert (out['state'], out['reason']) == ('unknown', 'private_key_present')
    assert 'PRIVATE' not in repr(out) and 'content' not in out


@pytest.mark.parametrize('content,reason', [
    (b'not a certificate', 'unparseable'),
    (b'-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n', 'unparseable'),
    (b'', 'empty_content'),
    ('text', 'empty_content'),
    (b'x' * (ce.MAX_CONTENT_BYTES + 1), 'too_large'),
])
def test_bad_content_is_unknown(content, reason):
    out = classify(record(content))
    assert (out['state'], out['reason']) == ('unknown', reason)


@pytest.mark.parametrize('bad', [
    None, [], {'status': 'read'},
    {'path': 'relative.pem', 'status': 'read', 'collected_at': NOW},
    {'path': '/etc/a.pem', 'status': 'weird', 'collected_at': NOW},
])
def test_malformed_records_fail_closed(bad):
    out = classify(bad)
    assert (out['state'], out['reason']) == ('unknown', 'malformed_record')
    assert out['authorizes_change'] is False


# -- rotation ----------------------------------------------------------------

def test_compare_reports_rotation_when_fingerprint_changes():
    old = classify(record(pem(make_cert(3))))
    new = classify(record(pem(make_cert(365))))
    assert compare_change(old, new) == 'rotated'
    out = ce.compare(old, new)
    assert (out['previous_state'], out['state']) == ('critical', 'valid')
    assert out['authorizes_change'] is False


def test_compare_same_certificate_and_unknown_and_unrelated():
    cert = make_cert(40)
    first = classify(record(pem(cert)))
    assert compare_change(first, classify(record(pem(cert)))) == 'unchanged'
    later = ce.classify(record(pem(cert), collected_at=NOW + 20 * 86400), now=NOW + 20 * 86400)
    assert compare_change(first, later) == 'state_changed'
    assert compare_change(first, classify(record(None, status='timeout'))) == 'unknown'
    other_path = classify(record(pem(cert), path='/etc/other.pem'))
    assert compare_change(first, other_path) == 'unrelated'
    assert compare_change(None, first) == 'unrelated'


def compare_change(a, b):
    return ce.compare(a, b)['change']
