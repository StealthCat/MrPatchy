"""Pure offline firmware bundle inspection contract (#2488, part of #398).

A future reader lists an archive's members, computes each regular member's
SHA-256 and passes the manifest bytes here. This module performs no file,
archive, network or database I/O and nothing imports it yet. Inspecting a
bundle never extracts, stages, installs or changes source trust. A ``valid``
result means only that the listed contents exactly match a well-formed
manifest within bounded limits; it carries no signature trust and no staging
or installation authorization.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata

VERSION = 1
MANIFEST_NAME = 'manifest.json'
MAX_MEMBERS = 1024
MAX_MEMBER_SIZE = 512 * 1024 * 1024
MAX_TOTAL_SIZE = 2 * 1024 * 1024 * 1024
MAX_RATIO = 100
MAX_MANIFEST_SIZE = 1024 * 1024
MAX_PATH_BYTES = 255
MAX_SEGMENT_BYTES = 128
MAX_DEPTH = 8
MAX_ARTIFACTS = 256
MAX_DEVICE_IDS = 256
MAX_TEXT = 256
MAX_JSON_DEPTH = 8

HEX64 = re.compile(r'[0-9a-f]{64}')
SOURCE_KINDS = ('lvfs', 'vendor', 'private', 'local_import')
MEMBER_TYPES = ('file', 'dir')
MANIFEST_KEYS = {'version', 'source', 'created_at', 'metadata', 'signature', 'artifacts'}
SOURCE_KEYS = {'id', 'kind'}
FILE_KEYS = {'path', 'sha256', 'size'}
ARTIFACT_KEYS = FILE_KEYS | {'release_id', 'release_version', 'compatible_device_ids'}


class _Reject(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise _Reject('manifest_duplicate_key')
        result[key] = value
    return result


def _invalid_constant(value):
    raise _Reject('manifest_non_finite_number')


def _size(value):
    """Return a non-negative integer size, or None. Booleans are not sizes."""
    if type(value) is not int or value < 0:
        return None
    return value


def path_problem(path) -> str | None:
    """Reason code for an unsafe or non-normalized member path, else None."""
    if not isinstance(path, str) or not path:
        return 'path_invalid'
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return 'path_control_character'
    if '\\' in path:
        return 'path_backslash'
    if path.startswith('/'):
        return 'path_absolute'
    if unicodedata.normalize('NFC', path) != path:
        return 'path_not_normalized'
    try:
        encoded = path.encode('utf-8')
    except UnicodeEncodeError:
        return 'path_invalid'
    if len(encoded) > MAX_PATH_BYTES:
        return 'path_too_long'
    segments = path.split('/')
    if any(segment in ('', '.', '..') for segment in segments):
        return 'path_traversal' if '..' in segments else 'path_not_normalized'
    if any(len(segment.encode('utf-8')) > MAX_SEGMENT_BYTES for segment in segments):
        return 'path_too_long'
    if len(segments) > MAX_DEPTH:
        return 'path_too_deep'
    return None


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= MAX_TEXT and value.isprintable()


def _file_entry(value, keys, reasons, code):
    if not isinstance(value, dict) or set(value) != keys:
        reasons.add(code)
        return None
    path, digest, size = value['path'], value['sha256'], _size(value['size'])
    if path_problem(path) or path == MANIFEST_NAME:
        reasons.add(code)
        return None
    if not isinstance(digest, str) or not HEX64.fullmatch(digest) or size is None:
        reasons.add(code)
        return None
    return {'path': path, 'sha256': digest, 'size': size}


def _json_depth_exceeded(text, limit=MAX_JSON_DEPTH):
    """Whether array/object nesting exceeds ``limit``, ignoring string content.

    Checked before parsing so the result never depends on the interpreter's
    JSON parser recursion behavior.
    """
    depth, in_string, escaped = 0, False, False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == '\\':
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in '[{':
            depth += 1
            if depth > limit:
                return True
        elif char in ']}':
            depth -= 1
    return False


def parse_manifest(raw) -> tuple[dict | None, list[str]]:
    """Parse strict manifest bytes. Returns ``(manifest, reasons)``."""
    if not isinstance(raw, (bytes, bytearray)):
        return None, ['manifest_missing']
    if len(raw) > MAX_MANIFEST_SIZE:
        return None, ['manifest_too_large']
    try:
        text = bytes(raw).decode('utf-8')
        if _json_depth_exceeded(text):
            return None, ['manifest_too_deep']
        data = json.loads(text, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except _Reject as error:
        return None, [error.code]
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None, ['manifest_invalid_json']
    if not isinstance(data, dict) or set(data) != MANIFEST_KEYS:
        return None, ['manifest_schema_invalid']
    if type(data['version']) is not int or data['version'] != VERSION:
        return None, ['manifest_version_unsupported']
    reasons = set()
    source = data['source']
    if (not isinstance(source, dict) or set(source) != SOURCE_KEYS or not _text(source['id'])
            or source['kind'] not in SOURCE_KINDS):
        reasons.add('manifest_source_invalid')
    created = data['created_at']
    if (not isinstance(created, (int, float)) or isinstance(created, bool)
            or not math.isfinite(created) or created < 0):
        reasons.add('manifest_created_at_invalid')
    metadata = _file_entry(data['metadata'], FILE_KEYS, reasons, 'manifest_metadata_invalid')
    signature = _file_entry(data['signature'], FILE_KEYS, reasons, 'manifest_signature_invalid')
    artifacts = []
    items = data['artifacts']
    if not isinstance(items, list) or not items or len(items) > MAX_ARTIFACTS:
        reasons.add('manifest_artifacts_invalid')
        items = []
    for item in items:
        entry = _file_entry(item, ARTIFACT_KEYS, reasons, 'manifest_artifact_invalid')
        if entry is None:
            continue
        devices = item['compatible_device_ids']
        if (not _text(item['release_id']) or not _text(item['release_version'])
                or not isinstance(devices, list) or not devices or len(devices) > MAX_DEVICE_IDS
                or not all(_text(device) for device in devices) or len(set(devices)) != len(devices)):
            reasons.add('manifest_artifact_invalid')
            continue
        artifacts.append({**entry, 'release_id': item['release_id'],
                          'release_version': item['release_version'],
                          'compatible_device_ids': sorted(devices)})
    listed = [entry['path'] for entry in [metadata, signature, *artifacts] if entry]
    if len(set(listed)) != len(listed):
        reasons.add('manifest_path_duplicate')
    if reasons:
        return None, sorted(reasons)
    return {'version': VERSION, 'source': {'id': source['id'], 'kind': source['kind']},
            'created_at': created, 'metadata': metadata, 'signature': signature,
            'artifacts': artifacts}, []


def _check_members(members, reasons):
    """Validate the member listing; return ``{path: member}`` for regular files."""
    if not isinstance(members, list):
        reasons.add('members_invalid')
        return {}, 0
    if len(members) > MAX_MEMBERS:
        reasons.add('too_many_members')
        return {}, 0
    files, folded, total = {}, set(), 0
    for member in members:
        if not isinstance(member, dict):
            reasons.add('members_invalid')
            continue
        name, kind = member.get('name'), member.get('type')
        problem = path_problem(name.rstrip('/') if isinstance(name, str) and kind == 'dir' else name)
        if problem:
            reasons.add(problem)
            continue
        if kind not in MEMBER_TYPES:
            reasons.add('link_member' if kind in ('symlink', 'hardlink') else 'special_member')
            continue
        key = unicodedata.normalize('NFC', name.rstrip('/').casefold())
        if key in folded:
            reasons.add('path_collision')
            continue
        folded.add(key)
        if kind == 'dir':
            continue
        size, packed = _size(member.get('size')), _size(member.get('compressed_size'))
        if size is None or packed is None:
            reasons.add('member_size_invalid')
            continue
        if size > MAX_MEMBER_SIZE:
            reasons.add('member_too_large')
        if size and (packed == 0 or size > packed * MAX_RATIO):
            reasons.add('compression_ratio_exceeded')
        total += size
        files[name] = {'size': size}
    if total > MAX_TOTAL_SIZE:
        reasons.add('bundle_too_large')
    return files, total


def _observed(digests, path):
    value = digests.get(path) if isinstance(digests, dict) else None
    return value if isinstance(value, str) and HEX64.fullmatch(value) else None


def inspect(members, digests, manifest_bytes, device_ids=()) -> dict:
    """Inspect an offline bundle listing without any side effect.

    ``members`` lists archive entries as ``{name, type, size, compressed_size}``
    where ``type`` is the reader's member kind (``file``, ``dir``, ``symlink``,
    ``hardlink``, or anything else for special files). ``digests`` maps a
    regular member path to its observed lowercase SHA-256. ``manifest_bytes``
    is the content of the ``manifest.json`` member. ``device_ids`` are the
    target device IDs to preview compatibility against.
    """
    reasons = set()
    files, total = _check_members(members, reasons)
    manifest, manifest_reasons = parse_manifest(manifest_bytes)
    reasons.update(manifest_reasons)
    if MANIFEST_NAME not in files:
        reasons.add('manifest_member_missing')
    elif isinstance(manifest_bytes, (bytes, bytearray)) and (
            files[MANIFEST_NAME]['size'] != len(manifest_bytes)
            or _observed(digests, MANIFEST_NAME) != hashlib.sha256(bytes(manifest_bytes)).hexdigest()):
        # The parsed bytes must be exactly the listed member's content.
        reasons.add('manifest_member_mismatch')
    targets = sorted({str(device) for device in device_ids or ()})
    contents = []
    if manifest:
        entries = [('metadata', manifest['metadata']), ('signature', manifest['signature'])]
        entries += [('artifact', artifact) for artifact in manifest['artifacts']]
        for role, entry in entries:
            member = files.get(entry['path'])
            observed = _observed(digests, entry['path'])
            status = 'verified'
            if member is None:
                status = 'missing'
            elif member['size'] != entry['size']:
                status = 'size_mismatch'
            elif observed is None:
                status = 'digest_not_computed'
            elif observed != entry['sha256']:
                status = 'digest_mismatch'
            if status != 'verified':
                reasons.add('member_' + status)
            item = {'role': role, 'path': entry['path'], 'sha256': entry['sha256'],
                    'size': entry['size'], 'status': status}
            if role == 'artifact':
                item.update(release_id=entry['release_id'], release_version=entry['release_version'],
                            compatible_device_ids=entry['compatible_device_ids'],
                            compatible_targets=sorted(set(targets) & set(entry['compatible_device_ids'])))
            contents.append(item)
        listed = {entry['path'] for _, entry in entries} | {MANIFEST_NAME}
        unlisted = sorted(set(files) - listed)
        if unlisted:
            reasons.add('unlisted_member')
    else:
        unlisted = sorted(set(files) - {MANIFEST_NAME})
    state = 'rejected' if reasons else 'valid'
    summary = {
        'version': VERSION,
        'state': state,
        'reasons': sorted(reasons),
        'origin': manifest['source'] if manifest else None,
        'created_at': manifest['created_at'] if manifest else None,
        'manifest_sha256': (hashlib.sha256(bytes(manifest_bytes)).hexdigest()
                            if isinstance(manifest_bytes, (bytes, bytearray)) else None),
        'member_count': len(members) if isinstance(members, list) else 0,
        'total_size': total,
        'contents': contents,
        'unlisted_members': unlisted[:MAX_MEMBERS],
        'target_device_ids': targets,
        # Inspection never grants trust, staging or installation.
        'signature_verified': False,
        'staging_authorized': False,
    }
    summary['inspection_sha256'] = hashlib.sha256(
        json.dumps(summary, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return summary


def trust_inputs(inspection: dict, artifact_path: str) -> dict | None:
    """Map one verified artifact of a valid inspection to ``firmware_artifact_trust`` input.

    Native signature verification is out of scope, so ``signature_verified``
    stays false; ``firmware_artifact_trust.evaluate`` therefore refuses it
    unless a separate verified check replaces that field.
    """
    if not isinstance(inspection, dict) or inspection.get('state') != 'valid':
        return None
    for item in inspection.get('contents') or []:
        if item.get('role') == 'artifact' and item.get('path') == artifact_path and item.get('status') == 'verified':
            return {'sha256': item['sha256'], 'observed_sha256': item['sha256'],
                    'complete': True, 'signature_verified': False}
    return None
