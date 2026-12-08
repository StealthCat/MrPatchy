"""Read-only certificate-file collection through the bridge (#2451, part of #342)."""
import base64
import json
import os
import signal
import time
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from app import cert_expiry
from target import bridge

NOW = time.time()


def make_cert(days=90, name='leaf'):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    start = now - timedelta(days=1)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(start)
            .not_valid_after(now + timedelta(days=days, hours=1)).sign(key, hashes.SHA256()))
    return cert, key


def pem(cert):
    return cert.public_bytes(serialization.Encoding.PEM)


def key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


@pytest.fixture
def root(tmp_path, monkeypatch):
    base = tmp_path / 'etc'
    base.mkdir()
    monkeypatch.setattr(bridge, 'CERT_ROOTS', (str(base) + '/',))
    monkeypatch.setattr(cert_expiry, 'DEFAULT_ROOTS', (str(base) + '/',))
    # normalize_watch_paths binds its default at definition time; rebind it for these tests.
    original = cert_expiry.normalize_watch_paths
    monkeypatch.setattr(cert_expiry, 'normalize_watch_paths', lambda paths, roots=(str(base) + '/',): original(paths, roots=roots))
    return base


def collect(paths):
    return bridge.handle({'action': 'cert-read', 'paths': [str(p) for p in paths]})


def one(path):
    [record] = collect([path])['certificates']
    return record


def classify(payload, paths):
    return cert_expiry.classify_bridge(payload, [str(p) for p in paths], now=time.time())


def test_pem_returns_only_the_leaf_and_classifies(root):
    leaf, _ = make_cert(90, 'leaf')
    chain, _ = make_cert(900, 'chain')
    target = root / 'site.pem'
    target.write_bytes(b'comment secret-text\n' + pem(leaf) + pem(chain))
    payload = collect([target])
    record = payload['certificates'][0]
    sent = base64.b64decode(record['content_b64'])
    assert sent == pem(leaf) and b'secret-text' not in sent and pem(chain) not in sent
    [result] = classify(payload, [target])
    assert result['state'] == 'valid' and result['path'] == str(target)
    assert result['fingerprint_sha256'] == leaf.fingerprint(hashes.SHA256()).hex()
    assert result['authorizes_change'] is False


def test_der_certificate_is_sent_and_classified(root):
    cert, _ = make_cert(5)
    target = root / 'site.der'
    target.write_bytes(cert.public_bytes(serialization.Encoding.DER))
    [result] = classify(collect([target]), [target])
    assert result['state'] == 'critical' and result['days_remaining'] == 5


def test_combined_pem_with_private_key_sends_no_bytes(root):
    cert, key = make_cert()
    target = root / 'combined.pem'
    target.write_bytes(pem(cert) + key_pem(key))
    payload = collect([target])
    record = payload['certificates'][0]
    assert record['private_key_present'] is True and 'content_b64' not in record
    text = json.dumps(payload)
    assert 'PRIVATE' not in text and base64.b64encode(key_pem(key)[30:60]).decode() not in text
    [result] = classify(payload, [target])
    assert (result['state'], result['reason']) == ('unknown', 'private_key_present')


@pytest.mark.parametrize('form', ['pkcs8', 'pkcs1', 'sec1', 'encrypted'])
def test_der_private_keys_are_never_sent(root, form):
    if form == 'pkcs1':
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        data = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    else:
        key = ec.generate_private_key(ec.SECP256R1())
        fmt = serialization.PrivateFormat.TraditionalOpenSSL if form == 'sec1' else serialization.PrivateFormat.PKCS8
        enc = serialization.BestAvailableEncryption(b'pw') if form == 'encrypted' else serialization.NoEncryption()
        data = key.private_bytes(serialization.Encoding.DER, fmt, enc)
    target = root / 'key.der'
    target.write_bytes(data)
    record = one(target)
    assert record == {'path': str(target), 'collected_at': record['collected_at'], 'status': 'read', 'not_certificate': True}
    [result] = classify({'version': 1, 'certificates': [record]}, [target])
    assert (result['state'], result['reason']) == ('unknown', 'unparseable')


def test_writerless_fifo_is_refused_without_waiting(root):
    fifo = root / 'pipe.pem'
    os.mkfifo(fifo)
    previous = signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError('blocked on FIFO')))
    signal.alarm(5)
    try:
        record = one(fifo)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    assert (record['status'], record['detail']) == ('collection_failed', 'not_regular_file')


def test_directory_is_not_a_regular_file(root):
    (root / 'dir.pem').mkdir()
    assert one(root / 'dir.pem')['detail'] == 'not_regular_file'


def test_symlink_inside_roots_is_followed_and_outside_is_refused(root, tmp_path):
    cert, _ = make_cert()
    archive = root / 'archive'
    archive.mkdir()
    (archive / 'cert1.pem').write_bytes(pem(cert))
    (root / 'live.pem').symlink_to(archive / 'cert1.pem')
    outside = tmp_path / 'outside.pem'
    outside.write_bytes(pem(cert))
    (root / 'escape.pem').symlink_to(outside)
    inside, escape = collect([root / 'live.pem', root / 'escape.pem'])['certificates']
    assert inside['status'] == 'read' and 'content_b64' in inside
    assert (escape['status'], escape['detail']) == ('collection_failed', 'symlink_outside_roots')
    assert 'content_b64' not in escape


def test_missing_oversized_and_empty_files(root):
    (root / 'big.pem').write_bytes(b'A' * (bridge.CERT_MAX_BYTES + 1))
    (root / 'empty.pem').write_bytes(b'')
    (root / 'half.pem').write_bytes(bridge.CERT_PEM_BEGIN + b'\nAAAA\n')
    paths = [root / 'none.pem', root / 'big.pem', root / 'empty.pem', root / 'half.pem']
    payload = collect(paths)
    missing, big, empty, half = payload['certificates']
    assert missing['status'] == 'missing'
    assert (big['status'], big['detail']) == ('collection_failed', 'too_large') and 'content_b64' not in big
    assert empty['empty'] is True and half['not_certificate'] is True
    reasons = [item['reason'] for item in classify(payload, paths)]
    assert reasons == ['missing', 'too_large', 'empty_content', 'unparseable']


def test_errors_are_fixed_codes_without_os_text(root, monkeypatch):
    target = root / 'site.pem'
    target.write_bytes(b'x')
    def denied(*args, **kwargs):
        raise PermissionError('private denied text')
    monkeypatch.setattr(bridge.os, 'open', denied)
    assert one(target)['status'] == 'permission_denied'
    def failed(*args, **kwargs):
        raise OSError(5, 'private io text')
    monkeypatch.setattr(bridge.os, 'open', failed)
    record = one(target)
    assert (record['status'], record['detail']) == ('collection_failed', 'read_error')
    assert 'private' not in json.dumps(record)


def test_open_is_read_only_nofollow_and_nonblocking(root, monkeypatch):
    cert, _ = make_cert()
    target = root / 'site.pem'
    target.write_bytes(pem(cert))
    flags = []
    real_open = os.open
    def spy(path, flag, *args, **kwargs):
        flags.append(flag)
        return real_open(path, flag, *args, **kwargs)
    monkeypatch.setattr(bridge.os, 'open', spy)
    one(target)
    [flag] = flags
    assert flag & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND) == 0
    assert flag & os.O_NOFOLLOW and flag & os.O_NONBLOCK


@pytest.mark.parametrize('paths', [
    'not-a-list', ['relative.pem'], ['{root}/../x.pem'], ['{root}//x.pem'], ['{root}/./x.pem'],
    ['/var/x.pem'], ['{root}/'], ['{root}/a\nb'], ['{root}/x.pem', '{root}/x.pem'], [1],
    ['{root}/%d.pem' % i for i in range(bridge.CERT_MAX_PATHS + 1)],
])
def test_invalid_path_lists_are_rejected_before_any_open(root, monkeypatch, paths):
    def never(*args, **kwargs):
        raise AssertionError('opened a file')
    monkeypatch.setattr(bridge.os, 'open', never)
    monkeypatch.setattr(bridge.os, 'stat', never)
    if isinstance(paths, list):
        paths = [p.format(root=root) if isinstance(p, str) else p for p in paths]
    with pytest.raises(ValueError):
        bridge.handle({'action': 'cert-read', 'paths': paths})


def test_action_accepts_only_a_path_list(root):
    with pytest.raises(ValueError):
        bridge.handle({'action': 'cert-read', 'paths': [], 'command': 'touch /tmp/no'})
    with pytest.raises(ValueError):
        bridge.handle({'action': 'cert-read'})
    assert bridge.handle({'action': 'cert-read', 'paths': []}) == {'version': 1, 'certificates': []}


def test_real_etc_root_is_the_contract_root():
    assert bridge.CERT_ROOTS == cert_expiry.DEFAULT_ROOTS == ('/etc/',)
    assert bridge.CERT_MAX_PATHS == cert_expiry.MAX_PATHS
    assert bridge.CERT_MAX_BYTES == cert_expiry.MAX_CONTENT_BYTES
    assert bridge.CERT_MAX_PATH_LENGTH == cert_expiry.MAX_PATH_LENGTH


# Controller adapter: malformed or partial bridge output is unknown, never valid.

def good_record(path, cert=None):
    cert = cert or make_cert()[0]
    return {'path': path, 'collected_at': time.time(), 'status': 'read',
            'content_b64': base64.b64encode(pem(cert)).decode()}


@pytest.mark.parametrize('payload', [None, [], {}, {'version': 2, 'certificates': []}, {'version': 1},
                                     {'version': 1, 'certificates': 'x'},
                                     {'version': 1, 'certificates': [{}] * (cert_expiry.MAX_PATHS + 1)}])
def test_malformed_payload_is_unknown_for_every_path(payload):
    results = cert_expiry.classify_bridge(payload, ['/etc/a.pem', '/etc/b.pem'], now=time.time())
    assert [(r['path'], r['state'], r['reason']) for r in results] == [
        ('/etc/a.pem', 'unknown', 'malformed_collection'), ('/etc/b.pem', 'unknown', 'malformed_collection')]


def test_missing_duplicate_and_unrequested_records():
    a, b = '/etc/a.pem', '/etc/b.pem'
    payload = {'version': 1, 'certificates': [good_record(b), good_record(b), good_record('/etc/extra.pem')]}
    results = cert_expiry.classify_bridge(payload, [a, b], now=time.time())
    assert [r['reason'] for r in results] == ['missing_from_collection', 'duplicate_in_collection']
    assert all(r['state'] == 'unknown' for r in results)


def test_invalid_watch_list_yields_nothing():
    assert cert_expiry.classify_bridge({'version': 1, 'certificates': []}, ['relative.pem'], now=time.time()) == []


@pytest.mark.parametrize('change,reason', [
    ({'content_b64': '***'}, 'malformed_record'),
    ({'content_b64': ''}, 'malformed_record'),
    ({'content_b64': 'A' * (cert_expiry._MAX_B64 + 1)}, 'malformed_record'),
    ({'content_b64': None}, 'malformed_record'),
    ({'status': 'collection_failed', 'detail': 'invented private text'}, 'collection_failed'),
    ({'status': 'collection_failed', 'detail': 'not_regular_file'}, 'not_regular_file'),
    ({'status': 'timeout'}, 'timeout'),
    ({'status': 'exploded'}, 'malformed_record'),
    ({'collected_at': 10 ** 400}, 'missing_collection_time'),
    ({'collected_at': time.time() - cert_expiry.DEFAULT_MAX_AGE - 60, 'private_key_present': True}, 'stale'),
    ({'private_key_present': True}, 'private_key_present'),
    ({'private_key_present': 'yes', 'content_b64': None}, 'malformed_record'),
])
def test_record_problems_stay_unknown(change, reason):
    record = dict(good_record('/etc/a.pem'), **change)
    [result] = cert_expiry.classify_bridge({'version': 1, 'certificates': [record]}, ['/etc/a.pem'], now=time.time())
    assert (result['state'], result['reason']) == ('unknown', reason)
    assert 'invented' not in json.dumps(result)


def test_content_is_classified_by_the_existing_contract():
    cert, _ = make_cert(20)
    record = good_record('/etc/a.pem', cert)
    [result] = cert_expiry.classify_bridge({'version': 1, 'certificates': [record]}, ['/etc/a.pem'],
                                           now=time.time(), warn_days=30, critical_days=7)
    assert (result['state'], result['days_remaining']) == ('expiring', 20)
    direct = cert_expiry.classify({'path': '/etc/a.pem', 'status': 'read', 'collected_at': record['collected_at'],
                                   'content': pem(cert)}, now=time.time(), warn_days=30, critical_days=7)
    assert result == direct


def test_fifo_and_oversized_files_are_refused_before_open(root, monkeypatch):
    os.mkfifo(root / 'pipe.pem')
    (root / 'big.pem').write_bytes(b'A' * (bridge.CERT_MAX_BYTES + 1))
    def never(*args, **kwargs):
        raise AssertionError('opened a refused file')
    monkeypatch.setattr(bridge.os, 'open', never)
    fifo, big = collect([root / 'pipe.pem', root / 'big.pem'])['certificates']
    assert fifo['detail'] == 'not_regular_file' and big['detail'] == 'too_large'


def test_file_growing_after_stat_is_still_capped(root, monkeypatch):
    target = root / 'grow.pem'
    target.write_bytes(b'A' * (bridge.CERT_MAX_BYTES + 1))
    real_stat = os.stat
    def small(path, *args, **kwargs):
        values = list(real_stat(path, *args, **kwargs))
        values[6] = 1
        return os.stat_result(values)
    monkeypatch.setattr(bridge.os, 'stat', small)
    record = one(target)
    assert (record['status'], record['detail']) == ('collection_failed', 'too_large') and 'content_b64' not in record


def test_file_replaced_between_stat_and_open_is_refused(root, monkeypatch):
    cert, _ = make_cert()
    target = root / 'swap.pem'
    target.write_bytes(pem(cert))
    real_stat = os.stat
    def other_inode(path, *args, **kwargs):
        values = list(real_stat(path, *args, **kwargs))
        values[1] += 1
        return os.stat_result(values)
    monkeypatch.setattr(bridge.os, 'stat', other_inode)
    record = one(target)
    assert (record['status'], record['detail']) == ('collection_failed', 'not_regular_file') and 'content_b64' not in record
