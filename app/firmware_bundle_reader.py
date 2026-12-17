"""Read-only, bounded inspection of offline firmware ZIPs. No extraction or staging."""
import argparse
import hashlib
import json
import os
import stat
import struct
import zipfile
import zlib

from . import firmware_bundle as contract

MAX_ARCHIVE = 512 * 1024 * 1024
MAX_DIRECTORY = 512 * 1024
CHUNK = 64 * 1024
_END = struct.Struct('<4s4H2LH')
_LOCAL = struct.Struct('<4s5H3L2H')


class InvalidBundle(ValueError):
    pass


def _require(condition, reason='invalid_archive'):
    if not condition:
        raise InvalidBundle(reason)


def _directory(stream, length):
    # Bound the central directory before ZipFile can allocate its per-entry objects.
    _require(_END.size <= length <= MAX_ARCHIVE, 'archive_size')
    stream.seek(length - _END.size)
    sig, disk, start, count, total, size, offset, comment = _END.unpack(stream.read(_END.size))
    _require(sig == b'PK\x05\x06' and not disk and not start and count == total and not comment)
    _require(0 < total <= contract.MAX_MEMBERS and size <= MAX_DIRECTORY, 'archive_directory_limit')
    _require(offset + size == length - _END.size)
    stream.seek(offset)
    data = stream.read(size)
    _require(len(data) == size and data[-20:-16] != b'PK\x06\x07')
    pos = 0
    for _ in range(total):
        _require(data[pos:pos+4] == b'PK\x01\x02' and pos + 46 <= size)
        name, extra, note, volume = struct.unpack_from('<4H', data, pos + 28)
        _require(not volume and name <= contract.MAX_PATH_BYTES + 1)
        pos += 46 + name + extra + note
    _require(pos == size)
    return total, offset


def _members(entries):
    members = []
    for item in entries:
        _require(item.filename == item.orig_filename and not item.filename.endswith('//'), 'invalid_filename')
        _require(item.extract_version < 45, 'unsupported_encoding')
        _require(not item.flag_bits & ~0x806 and item.compress_type in (0, 8), 'unsupported_encoding')
        kind = 'dir' if item.is_dir() else 'file'
        mode = stat.S_IFMT(item.external_attr >> 16)
        _require(mode in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG), 'special_member')
        _require(not item.is_dir() or item.file_size == 0, 'directory_data')
        if item.filename == contract.MANIFEST_NAME:
            _require(item.file_size <= contract.MAX_MANIFEST_SIZE, 'manifest_too_large')
        members.append({'name': item.filename, 'type': kind, 'size': item.file_size,
                        'compressed_size': item.compress_size})
    reasons = set()
    files, _ = contract._check_members(members, reasons)
    if reasons:
        raise InvalidBundle(sorted(reasons)[0])
    _require(contract.MANIFEST_NAME in files, 'manifest_member_missing')
    folded = {name.casefold() for name in files}
    for item in entries:
        parts = item.filename.rstrip('/').split('/')
        _require(not any('/'.join(parts[:i]).casefold() in folded for i in range(1, len(parts))),
                 'path_collision')
    return members


def _digest(stream, item, boundary, *, capture=False):
    # Verify the local and central descriptions independently. Reject truncated
    # deflate streams even if their declared prefix happens to match the manifest.
    _require(stream.tell() == item.header_offset)
    sig, _, flags, method, _, _, crc, packed, size, namesize, extra = _LOCAL.unpack(stream.read(_LOCAL.size))
    _require(sig == b'PK\x03\x04' and flags == item.flag_bits and method == item.compress_type)
    _require((crc, packed, size) == (item.CRC, item.compress_size, item.file_size))
    _require(stream.read(namesize) == item.filename.encode('utf-8' if flags & 0x800 else 'cp437'))
    stream.seek(extra, os.SEEK_CUR)
    _require(stream.tell() + packed == boundary)
    inflater = zlib.decompressobj(-15) if method == 8 else None
    digest, observed_crc, observed = hashlib.sha256(), 0, 0
    content = bytearray() if capture or item.filename == contract.MANIFEST_NAME else None
    while packed:
        data = stream.read(min(packed, CHUNK))
        _require(data)
        packed -= len(data)
        while data:
            if inflater:
                block = inflater.decompress(data, CHUNK)
                _require(not inflater.unused_data)
                data = inflater.unconsumed_tail
            else:
                block, data = data, b''
            observed += len(block)
            _require(observed <= size, 'expanded_size_mismatch')
            digest.update(block)
            observed_crc = zlib.crc32(block, observed_crc)
            if content is not None:
                content.extend(block)
    _require(not inflater or inflater.eof, 'truncated_stream')
    _require(observed == size and observed_crc == crc, 'integrity_mismatch')
    return digest.hexdigest(), content


def _verify_metadata(stream, entries, directory, preview, signer, target_guid):
    from . import firmware_catalog_signature as verifier
    metadata, signature = preview['contents'][:2]
    if metadata['size'] > verifier.MAX_METADATA or signature['size'] > verifier.MAX_SIGNATURE:
        return {'status': 'size_limit'}
    captured = {}
    for i, item in enumerate(entries):
        if item.filename not in (metadata['path'], signature['path']):
            continue
        end = entries[i+1].header_offset if i+1 < len(entries) else directory
        stream.seek(item.header_offset)
        digest, content = _digest(stream, item, end, capture=True)
        expected = metadata if item.filename == metadata['path'] else signature
        _require(digest == expected['sha256'], 'archive_changed')
        captured[item.filename] = content
    raw = captured[metadata['path']]
    evidence = verifier.verify(raw, captured[signature['path']], metadata['path'].rsplit('/', 1)[-1], signer)
    if target_guid is not None and evidence['status'] == 'verified':
        from . import firmware_catalog_releases
        preview['catalog_releases'] = firmware_catalog_releases.compare(raw, preview['contents'][2:], target_guid)
    return evidence


def inspect_file(path, device_ids=(), *, metadata_signer=None, target_guid=None):
    """Return a manifest preview. Invalid archives never produce trust inputs."""
    try:
        _require(target_guid is None or metadata_signer is not None, 'metadata_signer_required')
        _require(hasattr(os, 'O_NOFOLLOW') and hasattr(os, 'O_CLOEXEC'), 'unsupported_platform')
        _require(len(device_ids) <= contract.MAX_DEVICE_IDS and all(
            isinstance(d, str) and 0 < len(d) <= contract.MAX_TEXT for d in device_ids), 'invalid_targets')
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        with os.fdopen(os.open(path, flags), 'rb') as stream:
            before = os.fstat(stream.fileno())
            _require(stat.S_ISREG(before.st_mode), 'not_regular_file')
            count, directory = _directory(stream, before.st_size)
            with zipfile.ZipFile(stream) as archive:
                entries = sorted(archive.infolist(), key=lambda i: i.header_offset)
                _require(len(entries) == count and archive.start_dir == directory)
                members = _members(entries)
                stream.seek(0)
                digests, manifest = {}, None
                for i, item in enumerate(entries):
                    end = entries[i+1].header_offset if i+1 < count else directory
                    digest, content = _digest(stream, item, end)
                    if not item.is_dir():
                        digests[item.filename] = digest
                    if content is not None:
                        manifest = content
            result = contract.inspect(members, digests, manifest, device_ids)
            if metadata_signer is not None and result['state'] == 'valid':
                result['metadata_signature'] = _verify_metadata(stream, entries, directory, result, metadata_signer, target_guid)
            after = os.fstat(stream.fileno())
            _require((before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                     (after.st_size, after.st_mtime_ns, after.st_ctime_ns), 'archive_changed')
        return result
    except InvalidBundle as exc:
        reason = str(exc)
    except (OSError, ValueError, OverflowError, struct.error, zlib.error, zipfile.BadZipFile,
            NotImplementedError, EOFError):
        reason = 'invalid_archive'
    return {'state': 'rejected', 'reasons': [reason], 'signature_verified': False,
            'staging_authorized': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive')
    parser.add_argument('--device', action='append', default=[])
    parser.add_argument('--metadata-signer', help='Verify the metadata against a separately reviewed PEM signer certificate')
    parser.add_argument('--target-guid', help='Compare each artifact with a signed release for this device GUID')
    args = parser.parse_args()
    result = inspect_file(args.archive, args.device, metadata_signer=args.metadata_signer, target_guid=args.target_guid)
    print(json.dumps(result, sort_keys=True))
    if result['state'] != 'valid':
        return 1
    if args.metadata_signer is not None and result['metadata_signature']['status'] != 'verified':
        return 2
    if args.target_guid is not None and result['catalog_releases']['status'] != 'matched':
        return 3
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
