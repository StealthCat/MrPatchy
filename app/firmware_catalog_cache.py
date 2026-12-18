"""One private offline catalog slot. A receipt is an integrity check, never installation authority."""
import argparse
import fcntl
import hashlib
import json
import os
import re
import stat
import time
from contextlib import contextmanager

from . import firmware_catalog_signature as signatures

CURRENT = 'catalog.v1'
PENDING = '.catalog.v1.pending'
HEADER = 4096
MAX_SLOT = HEADER + signatures.MAX_METADATA + signatures.MAX_SIGNATURE
READ = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK


class Rejected(ValueError):
    pass


def _require(ok, reason):
    if not ok:
        raise Rejected(reason)


def _read(path, limit, directory=None):
    with os.fdopen(os.open(path, READ, dir_fd=directory), 'rb') as stream:
        info = os.fstat(stream.fileno())
        _require(stat.S_ISREG(info.st_mode), 'not_regular')
        if directory is not None:
            _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077 and info.st_nlink == 1,
                     'unsafe_slot')
        _require(0 < info.st_size <= limit, 'size_limit')
        data = stream.read(limit + 1)
        _require(len(data) == info.st_size, 'input_changed')
        return data


@contextmanager
def _locked(directory):
    fd = os.open(directory, READ | os.O_DIRECTORY)
    try:
        info = os.fstat(fd)
        _require(info.st_uid == os.geteuid() and not info.st_mode & 0o077, 'private_directory_required')
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Rejected('cache_busy') from None
        yield fd
    finally:
        os.close(fd)


def _verified(metadata, catalog, name, pins):
    result = signatures.verify(metadata, catalog, name, pins)
    _require(result['status'] == 'verified', result['status'])
    return result


def _receipt(data):
    return hashlib.sha256(data).hexdigest()


def _previous(fd, expected):
    try:
        data = _read(CURRENT, MAX_SLOT, fd)
    except FileNotFoundError:
        _require(expected is None, 'missing_slot')
        return None
    _require(_receipt(data) == expected, 'receipt_mismatch')
    return data


def _write(fd, data):
    # Only reclaim this protocol's staging file, after acquiring the directory lock.
    try:
        info = os.stat(PENDING, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                 and not info.st_mode & 0o077, 'unsafe_pending')
        os.unlink(PENDING, dir_fd=fd)
    out = os.open(PENDING, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        with os.fdopen(out, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        _require(_read(PENDING, MAX_SLOT, fd) == data, 'write_mismatch')
        os.replace(PENDING, CURRENT, src_dir_fd=fd, dst_dir_fd=fd)
    finally:
        try:
            os.unlink(PENDING, dir_fd=fd)
        except FileNotFoundError:
            pass
    os.fsync(fd)


def _binding(source, trust_revision, name):
    for value in (source, trust_revision):
        _require(isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}', value),
                 'invalid_binding')
    _require(isinstance(name, str) and re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._-]{0,254}', name),
             'invalid_name')
    return {'source': source, 'trust_revision': trust_revision, 'name': name}


def _encode(binding, proof, metadata, catalog, stored):
    header = {**binding, 'proof': proof, 'stored_at': stored, 'length': len(metadata)}
    prefix = json.dumps(header, sort_keys=True).encode() + b'\n'
    _require(len(prefix) <= HEADER, 'header_size')
    return prefix + metadata + catalog


def store(directory, metadata_path, catalog_path, *, source, trust_revision, name, pins, expected=None):
    """Verify a new pair first. Only the holder of the current receipt may replace it."""
    binding = _binding(source, trust_revision, name)
    metadata = _read(metadata_path, signatures.MAX_METADATA)
    catalog = _read(catalog_path, signatures.MAX_SIGNATURE)
    proof = _verified(metadata, catalog, name, pins)
    with _locked(directory) as fd:
        previous = _previous(fd, expected)
        if previous:
            header = _header(previous)
            _require(header['source'] == source, 'source_mismatch')
            if header['proof']['metadata_sha256'] == proof['metadata_sha256']:
                _require(previous == _encode(binding, proof, metadata, catalog, header['stored_at']),
                         'same_metadata_changed_binding')
                return {'status':'unchanged', 'receipt':expected, **header}
        stored = int(time.time())
        data = _encode(binding, proof, metadata, catalog, stored)
        _write(fd, data)
        return {'status':'stored', 'receipt':_receipt(data), **_header(data)}


def _header(data):
    end = data.find(b'\n', 0, HEADER)
    _require(end > 0, 'invalid_header')
    try:
        header = json.loads(data[:end])
        _require(isinstance(header, dict) and isinstance(header.get('proof'), dict)
                 and isinstance(header['proof'].get('metadata_sha256'), str)
                 and isinstance(header.get('source'), str)
                 and type(header.get('stored_at')) is int and header['stored_at'] > 0
                 and type(header.get('length')) is int and 0 < header['length'] <= signatures.MAX_METADATA,
                 'invalid_header')
        return header
    except (json.JSONDecodeError, UnicodeError, RecursionError):
        raise Rejected('invalid_header') from None


def load(directory, *, source, trust_revision, name, pins, expected, max_age):
    """Return only the bytes verified in this call. Age is local retention, not source freshness."""
    binding = _binding(source, trust_revision, name)
    _require(type(max_age) is int and 0 < max_age <= 30 * 86400, 'invalid_max_age')
    with _locked(directory) as fd:
        data = _previous(fd, expected)
        _require(data is not None, 'missing_slot')
        header = _header(data)
        _require(all(header.get(key) == value for key, value in binding.items()), 'binding_changed')
        start = data.index(b'\n') + 1
        end = start + header['length']
        metadata, catalog = data[start:end], data[end:]
        proof = _verified(metadata, catalog, name, pins)
        _require(data == _encode(binding, proof, metadata, catalog, header['stored_at']), 'proof_changed')
        age = time.time() - header['stored_at']
        _require(0 <= age <= max_age, 'outside_retention')
        return metadata, {'status':'checked', 'receipt':expected, 'age_seconds':int(age), **header}


def compare_artifact(artifact_path, *, release_id, release_version, target_guid, **options):
    """Check one local file against the exact catalog receipt, without staging it."""
    from . import firmware_catalog_releases as releases
    from .firmware_bundle import MAX_MEMBER_SIZE, MAX_TEXT

    _require(isinstance(release_id, str) and 0 < len(release_id) <= MAX_TEXT and
             release_id.isprintable() and release_id == release_id.strip(), 'invalid_release_id')
    _require(isinstance(release_version, str) and releases.VERSION.fullmatch(release_version),
             'invalid_release_version')
    _require(isinstance(target_guid, str) and releases.GUID.fullmatch(target_guid), 'invalid_target')
    digest = hashlib.sha256()
    with os.fdopen(os.open(artifact_path, READ), 'rb') as stream:
        before = os.fstat(stream.fileno())
        _require(stat.S_ISREG(before.st_mode), 'not_regular')
        _require(0 < before.st_size <= MAX_MEMBER_SIZE, 'artifact_size_limit')
        remaining = before.st_size
        while remaining:
            chunk = stream.read(min(remaining, 1024 * 1024))
            _require(chunk, 'artifact_changed')
            digest.update(chunk)
            remaining -= len(chunk)
        after = os.fstat(stream.fileno())
        _require(not stream.read(1) and before.st_size == after.st_size and
                 before.st_mtime_ns == after.st_mtime_ns and before.st_ctime_ns == after.st_ctime_ns,
                 'artifact_changed')
    # Revalidate the catalog after the potentially long file read. Do not reopen
    # either input to report the evidence, or disclose the operator's local path.
    raw, checked = load(**options)
    item = {'release_id':release_id, 'release_version':release_version,
            'sha256':digest.hexdigest(), 'size':before.st_size}
    result = releases.compare(raw, [dict(item, path='artifact')], target_guid)
    _require(result['status'] != 'invalid_metadata', 'invalid_metadata')
    match, = result['artifacts']
    _require(match['status'] == 'matched', match['status'])
    return {'status':'matched', 'catalog':checked, 'artifact':item, 'target_guid':result['target_guid'],
            'firmware_requirements':match['firmware_requirements'], 'other_requirements':match['other_requirements'],
            'requirements_evaluated':False, 'staging_authorized':False, 'authorizes_installation':False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    for option in ('source', 'trust-revision', 'name'):
        parser.add_argument('--'+option, required=True)
    parser.add_argument('--metadata-signer', dest='pins', action='append', required=True)
    commands = parser.add_subparsers(dest='command', required=True)
    write = commands.add_parser('store')
    write.add_argument('metadata_path')
    write.add_argument('catalog_path')
    write.add_argument('--expected')
    check = commands.add_parser('check')
    compare = commands.add_parser('compare', help='Compare a firmware file with a signed catalog release')
    compare.add_argument('artifact_path')
    for option in ('release-id', 'release-version', 'target-guid'):
        compare.add_argument('--'+option, required=True)
    for command in (check, compare):
        command.add_argument('--expected', required=True)
        command.add_argument('--max-age', required=True, type=int)
    options = vars(parser.parse_args())
    command = options.pop('command')
    try:
        if command == 'store':
            result = store(**options)
        elif command == 'compare':
            result = compare_artifact(**options)
        else:
            _, result = load(**options)
    except Rejected as error:
        result = {'status':'rejected', 'reason':str(error)}
    except (OSError, ValueError):
        result = {'status':'rejected', 'reason':'cache_or_input_error'}
    print(json.dumps({**result, 'authorizes_installation':False}, sort_keys=True))
    return int(result['status'] == 'rejected')


if __name__ == '__main__':
    raise SystemExit(main())
