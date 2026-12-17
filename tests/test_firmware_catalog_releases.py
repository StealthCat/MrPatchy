import gzip
import json
import sys

import pytest

from app import firmware_catalog_releases as catalog
from app import firmware_bundle_reader as reader
from tests.test_firmware_bundle import FW, manifest, sha
from tests.test_firmware_catalog_signature import archive, cert, jcat, openssl, pytestmark


TARGET = 'a7cf715c-0a5b-490c-b559-23f6789ba235'
OTHER = 'bbec3e08-202a-4e0f-ac68-022ef925cc12'
CHECK = f'<checksum type="sha256" target="container">{sha(FW)}</checksum>'
RELEASE = f'<release id="acme-1.2" version="1.2">{CHECK}</release>'
XML = f"""<components><component type="firmware">
<provides><firmware type="flashed">{TARGET}</firmware></provides>
<requires><firmware compare="ge" version="3.2">{OTHER}</firmware><id>org.freedesktop.fwupd</id></requires>
<releases>{RELEASE}</releases></component></components>"""


@pytest.mark.parametrize('case', ['match', 'substitute', 'wrong_target', 'bad_signature', 'no_pin'])
def test_signed_preview_links_exact_artifact(case, tmp_path, monkeypatch, capsys):
    pem, key = cert(tmp_path, 'signer')
    raw = XML.encode()
    sig = openssl('smime', '-sign', '-binary', '-outform', 'PEM', '-md', 'sha256',
                  '-signer', pem, '-inkey', key, source=raw).decode()
    if case == 'bad_signature':
        raw += b' '
    path = archive(tmp_path, jcat(sig), raw, b'other-image' if case == 'substitute' else FW)
    args = ['preview', str(path), '--target-guid', OTHER if case == 'wrong_target' else TARGET.upper()]
    if case != 'no_pin':
        args.extend(['--metadata-signer', str(pem)])
    monkeypatch.setattr(sys, 'argv', args)
    code = reader.main()
    result = json.loads(capsys.readouterr().out)
    assert not result['staging_authorized'] and not result['signature_verified']
    if case in ('no_pin', 'bad_signature'):
        assert code == (1 if case == 'no_pin' else 2)
        assert 'catalog_releases' not in result
        return
    assert result['metadata_signature']['status'] == 'verified'
    row, = result['catalog_releases']['artifacts']
    if case == 'match':
        assert code == 0 and row['status'] == 'matched'
        assert row['firmware_requirements'] == [{'guid': OTHER, 'version': '3.2', 'compare': 'ge'}]
        assert row['other_requirements'] and not row['requirements_evaluated']
    else:
        assert code == 3 and row['status'] == ('target_mismatch' if case == 'wrong_target' else 'unconfirmed_container')


@pytest.mark.parametrize('old,new,status', [
    (RELEASE, RELEASE * 2, 'ambiguous_release'),
    ('id="acme-1.2"', 'id="other"', 'missing_release'),
    ('version="1.2"', 'version="2.0"', 'version_mismatch'),
    ('type="flashed"', 'type="other"', 'target_mismatch'),
    ('target="container"', 'target="content"', 'unconfirmed_container'),
    (CHECK, CHECK * 2, 'unconfirmed_container'),
    (CHECK, CHECK + '<artifacts/>', 'unconfirmed_container'),
    ('type="sha256"', 'type="sha1"', 'unconfirmed_container'),
])
def test_no_guessing_release_or_checksum(old, new, status):
    result = catalog.compare(XML.replace(old, new).encode(), manifest()['artifacts'], TARGET)
    assert result['status'] == 'unconfirmed'
    assert result['artifacts'][0]['status'] == status


@pytest.mark.parametrize('raw', [
    b'<!DOCTYPE components SYSTEM "file:///etc/passwd"><components/>',
    b'<components xmlns="unknown"/>', b'<a>' * 25 + b'</a>' * 25,
    b'<components>' + b'<a/>' * 50000 + b'</components>', b'invalid',
    b'<?xml version="1.0" encoding="bad-encoding"?><components/>',
])
def test_malformed_metadata(raw):
    assert catalog.compare(raw, manifest()['artifacts'], TARGET) == {'status': 'invalid_metadata'}


def test_bounded_gzip_and_invalid_target(monkeypatch):
    raw = gzip.compress(XML.encode())
    items = manifest()['artifacts']
    assert catalog.compare(raw, items, TARGET)['status'] == 'matched'
    assert catalog.compare(raw, items, 'dev-a')['status'] == 'invalid_target'
    for data in (raw[:-1], raw + raw, raw + b'extra', b'\x1f\x8binvalid'):
        assert catalog.compare(data, items, TARGET)['status'] == 'invalid_metadata'
    monkeypatch.setattr(catalog, 'MAX_XML', len(XML) - 1)
    assert catalog.compare(raw, items, TARGET)['status'] == 'invalid_metadata'


BINARY = ('<artifact type="binary"><filename>file.cab</filename>'
          f'<checksum type="sha256">{sha(FW)}</checksum></artifact>')


@pytest.mark.parametrize('entry', [
    BINARY * 2, BINARY.replace('.cab', '.bin'), BINARY.replace('binary', 'source'),
    BINARY.replace('sha256', 'sha1'), BINARY.replace('checksum type', 'checksum target="content" type'),
    BINARY.replace('</filename>', '</filename><filename>other.cab</filename>'),
])
def test_unsupported_binary_layout(entry):
    data = XML.replace(CHECK, '<artifacts>' + entry + '</artifacts>').encode()
    assert catalog.compare(data, manifest()['artifacts'], TARGET)['status'] == 'unconfirmed'


def test_large_zstd_catalog(monkeypatch):
    zstd = pytest.importorskip('compression.zstd')
    xml = XML.replace(CHECK, '<artifacts>' + BINARY + '</artifacts>')
    data = xml.replace('<components>', '<components>' + '<component type="firmware"><id>x</id></component>' * 26000)
    compressed = zstd.compress(data.encode())
    items = manifest()['artifacts']
    assert catalog.compare(compressed, items, TARGET)['status'] == 'matched'
    for raw in (compressed + compressed, compressed[:-1], compressed + b'x'):
        assert catalog.compare(raw, items, TARGET)['status'] == 'invalid_metadata'
    monkeypatch.setattr(catalog, 'MAX_XML', 1024)
    assert catalog.compare(compressed, items, TARGET)['status'] == 'invalid_metadata'


def test_component_and_total_bounds(monkeypatch):
    data = XML.replace(CHECK, '<artifacts>' + BINARY + '</artifacts>').encode()
    assert catalog.compare(data, manifest()['artifacts'], TARGET)['status'] == 'matched'
    monkeypatch.setattr(catalog, 'MAX_COMPONENT_ELEMENTS', 4)
    assert catalog.compare(data, manifest()['artifacts'], TARGET)['status'] == 'invalid_metadata'
    monkeypatch.setattr(catalog, 'MAX_ELEMENTS', 3)
    assert catalog.compare(b'<components><component/><component/><component/></components>',
                           manifest()['artifacts'], TARGET)['status'] == 'invalid_metadata'
