"""Offline inspection using real archive bytes and the existing firmware manifest."""
import json
import os
import stat
import struct
import sys
import zipfile

import pytest

from app import firmware_bundle_reader as reader
from tests.test_firmware_bundle import FW, META, SIG, manifest


pytestmark = pytest.mark.skipif(not hasattr(os, 'O_NOFOLLOW'), reason='Linux archive reader')


def make(tmp_path, method=zipfile.ZIP_DEFLATED, *, image=FW, extra=None):
    path = tmp_path / 'bundle.zip'
    with zipfile.ZipFile(path, 'w', compression=method) as archive:
        archive.writestr('metadata/', b'')
        archive.writestr('manifest.json', json.dumps(manifest()))
        archive.writestr('metadata/firmware.xml', META)
        archive.writestr('metadata/firmware.xml.jcat', SIG)
        archive.writestr('artifacts/acme-1.2.cab', image)
        if extra:
            archive.writestr(*extra)
    return path


@pytest.mark.parametrize('method', [zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED])
def test_valid_bundle_never_extracts_or_trusts(tmp_path, method, monkeypatch, capsys):
    path = make(tmp_path, method)
    monkeypatch.setattr(sys, 'argv', ['reader', str(path), '--device', 'dev-a', '--device', 'dev-z'])
    assert reader.main() == 0
    result = json.loads(capsys.readouterr().out)
    assert result['state'] == 'valid'
    assert result['contents'][2]['compatible_targets'] == ['dev-a']
    assert not result['signature_verified'] and not result['staging_authorized']
    assert list(tmp_path.iterdir()) == [path]


def test_valid_zip_with_changed_artifact_is_rejected(tmp_path):
    path = make(tmp_path, image=b'X' + FW[1:])
    assert 'member_digest_mismatch' in reader.inspect_file(path)['reasons']


@pytest.mark.parametrize('name', ['../outside', '/tmp/file', 'METAdata/FIRMWARE.xml', 'extra', 'metadata/firmware.xml/file'])
def test_paths_and_unlisted_members(tmp_path, name):
    assert reader.inspect_file(make(tmp_path, extra=(name,b'x')))['state'] == 'rejected'


def test_link_member_and_input_symlink(tmp_path):
    link = zipfile.ZipInfo('link')
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    assert reader.inspect_file(make(tmp_path, extra=(link,b'elsewhere')))['reasons'] == ['special_member']
    path = make(tmp_path)
    alias = tmp_path / 'alias'
    alias.symlink_to(path)
    assert reader.inspect_file(alias)['state'] == 'rejected'


def test_directory_and_ratio_limits_precede_streaming(tmp_path, monkeypatch):
    monkeypatch.setattr(reader, '_digest', lambda *args: pytest.fail('unexpected decompression'))
    path = make(tmp_path, image=b'A'*500000)
    assert reader.inspect_file(path)['reasons'] == ['compression_ratio_exceeded']
    monkeypatch.setattr(reader, 'MAX_DIRECTORY', 10)
    assert reader.inspect_file(path)['reasons'] == ['archive_directory_limit']


@pytest.mark.parametrize('damage', ['crc','length','header','tail','encrypted','directory'])
def test_archive_inconsistency_is_rejected(tmp_path, damage):
    path = make(tmp_path, zipfile.ZIP_STORED)
    data = bytearray(path.read_bytes())
    central = data.index(b'PK\x01\x02')
    if damage == 'crc':
        data[data.index(FW)] ^= 1
    elif damage == 'length':
        struct.pack_into('<I', data, 22, 100)
    elif damage == 'header':
        data[30] ^= 1
    elif damage == 'tail':
        data.extend(b'extra')
    elif damage == 'encrypted':
        data[central+8] |= 1
    else:
        data[-12] ^= 1
    path.write_bytes(data)
    result = reader.inspect_file(path)
    assert result['state'] == 'rejected' and not result['staging_authorized']


def test_multiple_stream_chunks(tmp_path, monkeypatch):
    monkeypatch.setattr(reader, 'CHUNK', 47)
    path = make(tmp_path, image=os.urandom(200000))
    assert reader.inspect_file(path)['reasons'] == ['member_size_mismatch']


def test_input_size_checked_before_zip_parser(tmp_path, monkeypatch):
    path = make(tmp_path)
    monkeypatch.setattr(reader, 'MAX_ARCHIVE', 50)
    monkeypatch.setattr(zipfile, 'ZipFile', lambda *a, **kw: pytest.fail('must reject before parsing'))
    assert reader.inspect_file(path)['reasons'] == ['archive_size']


def test_oversized_timestamp_has_stable_manifest_error():
    raw = json.dumps(manifest(created_at=10**500)).encode()
    assert reader.contract.parse_manifest(raw) == (None, ['manifest_created_at_invalid'])


def test_single_stream_does_not_trust_understated_length(tmp_path):
    path = make(tmp_path)
    data = bytearray(path.read_bytes())
    with zipfile.ZipFile(path) as archive:
        info = archive.getinfo('artifacts/acme-1.2.cab')
    # The final member has consistent headers but expands beyond both declared lengths.
    struct.pack_into('<I', data, info.header_offset+22, len(FW)-1)
    struct.pack_into('<I', data, data.rindex(b'PK\x01\x02')+24, len(FW)-1)
    path.write_bytes(data)
    assert reader.inspect_file(path)['reasons'] == ['expanded_size_mismatch']
