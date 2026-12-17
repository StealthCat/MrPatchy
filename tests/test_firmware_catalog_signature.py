"""Exercise real detached CMS verification, with no fleet keys or network."""
import gzip
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile

import pytest

from app import firmware_bundle_reader as reader
from app import firmware_catalog_signature as check
from tests.test_firmware_bundle import FW, META, manifest, sha

pytestmark = pytest.mark.skipif(not hasattr(os, 'memfd_create') or not Path('/usr/bin/openssl').exists(),
                                reason='Linux with OpenSSL')


def openssl(*args, source=None):
    return subprocess.run(['/usr/bin/openssl', *args], input=source, capture_output=True,
                          check=True, timeout=15).stdout


def cert(tmp, name, ca='FALSE'):
    pem, key = tmp / (name + '.pem'), tmp / (name + '.key')
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=Example',
            '-addext', 'basicConstraints=critical,CA:' + ca, '-addext', 'keyUsage=critical,digitalSignature',
            '-days', '1', '-keyout', key, '-out', pem)
    return pem, key


@pytest.fixture(scope='module')
def keys(tmp_path_factory):
    tmp = tmp_path_factory.mktemp('catalog')
    pem, key = cert(tmp, 'signer')
    signature = openssl('smime', '-sign', '-binary', '-outform', 'PEM', '-md', 'sha256',
                        '-signer', pem, '-inkey', key, source=META)
    return pem, signature.decode(), cert(tmp, 'other')[0], cert(tmp, 'ca', 'TRUE')[0]


def jcat(signature, name='firmware.xml', **options):
    blob = dict(Kind=3, Flags=1, Data=signature)
    blob.update(options)
    item = {'Id': name, 'Blobs': [blob]}
    return gzip.compress(json.dumps({'JcatVersionMajor': 0, 'JcatVersionMinor': 1, 'Items': [item]}).encode())


def archive(tmp_path, catalog, metadata, image=FW):
    path = tmp_path / 'bundle.zip'
    data = manifest()
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:
        for role, content in [('metadata', metadata), ('signature', catalog)]:
            data[role].update(size=len(content), sha256=sha(content))
            z.writestr(data[role]['path'], content)
        data['artifacts'][0].update(size=len(image), sha256=sha(image))
        z.writestr(data['artifacts'][0]['path'], image)
        z.writestr('manifest.json', json.dumps(data))
    return path


@pytest.mark.parametrize('case', ['valid', 'changed_manifest', 'wrong_key', 'ca', 'wrong_item'])
def test_preview_pins_signer_and_content(case, keys, tmp_path, monkeypatch, capsys):
    signer, sig, other, ca = keys
    catalog = jcat(sig, 'other' if case == 'wrong_item' else 'firmware.xml')
    path = archive(tmp_path, catalog, b'altered' if case == 'changed_manifest' else META)
    pin = {'wrong_key': other, 'ca': ca}.get(case, signer)
    monkeypatch.setattr(sys, 'argv', ['preview', str(path), '--metadata-signer', str(pin)])
    assert reader.main() == (0 if case == 'valid' else 2)
    result = json.loads(capsys.readouterr().out)
    assert result['state'] == 'valid'
    evidence = result['metadata_signature']
    if case == 'valid':
        assert evidence == {'status': 'verified', 'metadata_sha256': sha(META), 'jcat_sha256': sha(catalog),
                            'signer_sha256': sha(openssl('x509', '-in', signer, '-outform', 'DER'))}
    else:
        assert evidence['status'] in ('verification_failed', 'invalid_jcat', 'invalid_signer')
    assert not result['signature_verified'] and not result['staging_authorized']
    assert list(tmp_path.iterdir()) == [path]


def test_bounded_single_direct_signature(keys):
    pin, sig, _, _ = keys
    for raw in [b'invalid', jcat(sig)[:-1], jcat(sig) * 2, jcat(sig, Target=1),
                jcat(sig, Kind=1), jcat(sig, Flags=True), gzip.compress(b'x' * (check.MAX_SIGNATURE + 1)),
                gzip.compress(b'{"Items":[],"Items":[]}'), gzip.compress(b'[]')]:
        assert check.verify(META, raw, 'firmware.xml', pin) == {'status': 'invalid_jcat'}


def test_expired_signer(tmp_path):
    from datetime import datetime, timedelta, timezone
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    pem, key = cert(tmp_path, 'expired')
    leaf = x509.load_pem_x509_certificate(pem.read_bytes())
    private = serialization.load_pem_private_key(key.read_bytes(), password=None)
    now = datetime.now(timezone.utc)
    expired = (x509.CertificateBuilder().subject_name(leaf.subject).issuer_name(leaf.issuer)
               .public_key(private.public_key()).serial_number(leaf.serial_number)
               .not_valid_before(now - timedelta(days=2)).not_valid_after(now - timedelta(days=1)))
    for extension in leaf.extensions:
        expired = expired.add_extension(extension.value, extension.critical)
    pem.write_bytes(expired.sign(private, hashes.SHA256()).public_bytes(serialization.Encoding.PEM))
    sig = openssl('smime', '-sign', '-binary', '-outform', 'PEM', '-md', 'sha256',
                  '-signer', pem, '-inkey', key, source=META).decode()
    assert check.verify(META, jcat(sig), 'firmware.xml', pem) == {'status': 'verification_failed'}


def test_tampered_signature_and_duplicate_pins(keys, tmp_path):
    pin, sig, _, _ = keys
    pos = sig.rindex('-----END') - 12
    altered = sig[:pos] + ('A' if sig[pos] != 'A' else 'B') + sig[pos+1:]
    assert check.verify(META, jcat(altered), 'firmware.xml', pin) == {'status': 'verification_failed'}
    pem = tmp_path / 'multiple.pem'
    pem.write_bytes(pin.read_bytes() * 2)
    assert check.verify(META, jcat(sig), 'firmware.xml', pem) == {'status': 'invalid_signer'}


def test_unavailable_verifier_fails_closed(keys, monkeypatch):
    pin, sig, _, _ = keys

    def timeout(*args, **kwargs):
        raise subprocess.TimeoutExpired('openssl', 10)

    monkeypatch.setattr(subprocess, 'run', timeout)
    assert check.verify(META, jcat(sig), 'firmware.xml', pin) == {'status': 'verifier_unavailable'}


@pytest.mark.parametrize('reason,status', [
    (b':CMS_SignerInfo_verify_content:messagedigest attribute wrong length:', 'invalid_signed_digest_length'),
    (b':unrelated:messagedigest attribute wrong length:', 'verification_failed'),
    (b'', 'verification_failed'),
])
def test_preview_limits_openssl_diagnostics(keys, tmp_path, monkeypatch, capsys, reason, status):
    signer, sig, _, _ = keys
    path = archive(tmp_path, jcat(sig), META)
    monkeypatch.setattr(sys, 'argv', ['preview', str(path), '--metadata-signer', str(signer)])
    monkeypatch.setattr(subprocess, 'run', lambda cmd, **kw: subprocess.CompletedProcess(
        cmd, 4, stderr=b'private diagnostic' + reason))
    assert reader.main() == 2
    captured = capsys.readouterr()
    assert 'private diagnostic' not in captured.out + captured.err
    result = json.loads(captured.out)
    assert result['metadata_signature'] == {'status': status}
    assert not result['signature_verified'] and not result['staging_authorized']


def dual(first, second, digest=sha(META)):
    blobs = [{'Kind': 4, 'Flags': 1, 'Data': 'a' * 40},
             {'Kind': 1, 'Flags': 1, 'Data': digest},
             {'Kind': 3, 'Flags': 1, 'Data': first},
             {'Kind': 3, 'Flags': 1, 'Data': second}]
    item = {'Id': 'versioned.xml', 'AliasIds': ['firmware.xml'], 'Blobs': blobs}
    return gzip.compress(json.dumps({'JcatVersionMajor': 0, 'JcatVersionMinor': 1, 'Items': [item]}).encode()) + b'IHATECDN'


@pytest.mark.parametrize('case', ['valid', 'one_pin', 'duplicate_pin', 'duplicate_signature', 'swapped_data',
                                  'bad_digest', 'extra_footer'])
def test_every_signature_needs_its_own_pin(keys, case, tmp_path, monkeypatch, capsys):
    pin, first, other, _ = keys
    second = openssl('smime', '-sign', '-binary', '-outform', 'PEM', '-md', 'sha256',
                     '-signer', other, '-inkey', other.with_suffix('.key'),
                     source=b'other' if case == 'swapped_data' else META).decode()
    catalog = dual(first, first if case == 'duplicate_signature' else second,
                   '0' * 64 if case == 'bad_digest' else sha(META))
    if case == 'extra_footer':
        catalog += b'x'
    args = ['preview', str(archive(tmp_path, catalog, META)), '--metadata-signer', str(other)]
    if case != 'one_pin':
        args.extend(['--metadata-signer', str(other if case == 'duplicate_pin' else pin)])
    monkeypatch.setattr(sys, 'argv', args)
    assert reader.main() == (0 if case == 'valid' else 2)
    result = json.loads(capsys.readouterr().out)
    evidence = result['metadata_signature']
    if case == 'valid':
        assert evidence['status'] == 'verified'
        assert len(set(evidence['signers_sha256'])) == 2
    else:
        assert evidence == {'status': {'one_pin': 'signer_count_mismatch', 'duplicate_pin': 'duplicate_signer',
                                       'bad_digest': 'invalid_jcat', 'extra_footer': 'invalid_jcat'}.get(
                                           case, 'verification_failed')}
    assert not result['signature_verified'] and not result['staging_authorized']
