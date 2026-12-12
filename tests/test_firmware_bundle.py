import copy
import hashlib
import json

import pytest

from app import firmware_artifact_trust as ft
from app import firmware_bundle as fb


def sha(data):
    return hashlib.sha256(data).hexdigest()


META, SIG, FW = b'<metadata/>', b'signature', b'firmware-image'


def manifest(**changes):
    data = {
        'version': 1,
        'source': {'id': 'vendor-acme', 'kind': 'vendor'},
        'created_at': 1_700_000_000,
        'metadata': {'path': 'metadata/firmware.xml', 'sha256': sha(META), 'size': len(META)},
        'signature': {'path': 'metadata/firmware.xml.jcat', 'sha256': sha(SIG), 'size': len(SIG)},
        'artifacts': [{'path': 'artifacts/acme-1.2.cab', 'sha256': sha(FW), 'size': len(FW),
                       'release_id': 'acme-1.2', 'release_version': '1.2',
                       'compatible_device_ids': ['dev-b', 'dev-a']}],
    }
    data.update(changes)
    return data


def bundle(data=None):
    raw = json.dumps(manifest() if data is None else data).encode()
    files = {'manifest.json': raw, 'metadata/firmware.xml': META,
             'metadata/firmware.xml.jcat': SIG, 'artifacts/acme-1.2.cab': FW}
    members = [{'name': 'metadata/', 'type': 'dir', 'size': 0, 'compressed_size': 0},
               {'name': 'artifacts', 'type': 'dir', 'size': 0, 'compressed_size': 0}]
    members += [{'name': name, 'type': 'file', 'size': len(content), 'compressed_size': len(content)}
                for name, content in files.items()]
    digests = {name: sha(content) for name, content in files.items()}
    return members, digests, raw


def run(members, digests, raw, devices=('dev-a', 'dev-z')):
    return fb.inspect(members, digests, raw, devices)


def test_valid_bundle_previews_origin_contents_and_compatibility():
    result = run(*bundle())
    assert result['state'] == 'valid' and result['reasons'] == []
    assert result['origin'] == {'id': 'vendor-acme', 'kind': 'vendor'}
    assert [(c['role'], c['status']) for c in result['contents']] == [
        ('metadata', 'verified'), ('signature', 'verified'), ('artifact', 'verified')]
    artifact = result['contents'][2]
    assert artifact['compatible_device_ids'] == ['dev-a', 'dev-b']
    assert artifact['compatible_targets'] == ['dev-a']
    assert result['unlisted_members'] == []
    assert result['signature_verified'] is False and result['staging_authorized'] is False
    assert len(result['inspection_sha256']) == 64


def test_inspection_digest_is_stable_and_order_independent():
    members, digests, raw = bundle()
    first = run(members, digests, raw)
    second = run(list(reversed(members)), dict(reversed(list(digests.items()))), raw, ('dev-z', 'dev-a'))
    assert first['inspection_sha256'] == second['inspection_sha256']
    changed = run(members, digests, raw, ('dev-b',))
    assert changed['inspection_sha256'] != first['inspection_sha256']


def test_inspection_has_no_side_effects_on_inputs():
    members, digests, raw = bundle()
    before = copy.deepcopy((members, digests, raw))
    run(members, digests, raw)
    assert (members, digests, raw) == before


@pytest.mark.parametrize('name,code', [
    ('/etc/passwd', 'path_absolute'),
    ('../escape', 'path_traversal'),
    ('a/../../b', 'path_traversal'),
    ('a/./b', 'path_not_normalized'),
    ('a//b', 'path_not_normalized'),
    ('a\\b', 'path_backslash'),
    ('a\x00b', 'path_control_character'),
    ('a\nb', 'path_control_character'),
    ('café', 'path_not_normalized'),
    ('x' * 129, 'path_too_long'),
    ('/'.join(['d'] * 9), 'path_too_deep'),
    ('', 'path_invalid'),
    (None, 'path_invalid'),
])
def test_hostile_member_paths_reject_the_bundle(name, code):
    members, digests, raw = bundle()
    members.append({'name': name, 'type': 'file', 'size': 1, 'compressed_size': 1})
    result = run(members, digests, raw)
    assert result['state'] == 'rejected' and code in result['reasons']


def test_case_folded_collision_rejects():
    members, digests, raw = bundle()
    members.append({'name': 'Artifacts/ACME-1.2.cab', 'type': 'file', 'size': 1, 'compressed_size': 1})
    assert 'path_collision' in run(members, digests, raw)['reasons']


@pytest.mark.parametrize('kind,code', [
    ('symlink', 'link_member'), ('hardlink', 'link_member'),
    ('device', 'special_member'), ('fifo', 'special_member'), (None, 'special_member'),
])
def test_links_and_special_members_reject(kind, code):
    members, digests, raw = bundle()
    members.append({'name': 'extra', 'type': kind, 'size': 0, 'compressed_size': 0})
    result = run(members, digests, raw)
    assert result['state'] == 'rejected' and code in result['reasons']


def test_archive_bomb_ratio_and_oversize_reject():
    members, digests, raw = bundle()
    fw = next(m for m in members if m['name'] == 'artifacts/acme-1.2.cab')
    fw['compressed_size'] = 0
    assert 'compression_ratio_exceeded' in run(members, digests, raw)['reasons']
    fw['size'], fw['compressed_size'] = fb.MAX_MEMBER_SIZE + 1, fb.MAX_MEMBER_SIZE
    reasons = run(members, digests, raw)['reasons']
    assert 'member_too_large' in reasons and 'member_size_mismatch' in reasons
    fw['size'], fw['compressed_size'] = 101 * 1000, 1000
    assert 'compression_ratio_exceeded' in run(members, digests, raw)['reasons']


def test_total_size_and_member_count_limits():
    members, digests, raw = bundle()
    for i in range(5):
        members.append({'name': f'big{i}', 'type': 'file', 'size': fb.MAX_MEMBER_SIZE,
                        'compressed_size': fb.MAX_MEMBER_SIZE})
    assert 'bundle_too_large' in run(members, digests, raw)['reasons']
    many = [{'name': f'f{i}', 'type': 'file', 'size': 0, 'compressed_size': 0}
            for i in range(fb.MAX_MEMBERS + 1)]
    result = run(many, {}, raw)
    assert result['state'] == 'rejected' and 'too_many_members' in result['reasons']


@pytest.mark.parametrize('size', [None, -1, True, 1.5, '10'])
def test_missing_or_invalid_sizes_are_never_zero(size):
    members, digests, raw = bundle()
    next(m for m in members if m['name'] == 'artifacts/acme-1.2.cab')['size'] = size
    result = run(members, digests, raw)
    assert 'member_size_invalid' in result['reasons'] and result['state'] == 'rejected'


@pytest.mark.parametrize('raw,code', [
    (b'{"version":1,"version":1}', 'manifest_duplicate_key'),
    (b'{"version":NaN}', 'manifest_non_finite_number'),
    (b'{"version":Infinity}', 'manifest_non_finite_number'),
    (b'not json', 'manifest_invalid_json'),
    (b'\xff\xfe', 'manifest_invalid_json'),
    (b' ' * (fb.MAX_MANIFEST_SIZE + 1), 'manifest_too_large'),
    (b'[]', 'manifest_schema_invalid'),
    (None, 'manifest_missing'),
], ids=lambda value: value if isinstance(value, str) else None)
def test_hostile_manifest_bytes_reject(raw, code):
    members, digests, _ = bundle()
    result = run(members, digests, raw)
    assert result['state'] == 'rejected' and code in result['reasons']


def test_deeply_nested_manifest_under_size_limit_rejects():
    raw = b'[' * 50000 + b']' * 50000
    assert fb.parse_manifest(raw) == (None, ['manifest_too_deep'])
    assert fb.parse_manifest(b'{"a":' * 9 + b'1' + b'}' * 9) == (None, ['manifest_too_deep'])
    # Brackets inside strings and escaped quotes do not count as nesting.
    data = manifest(source={'id': '[[[[[[[[[[\\"{{{{{{{{{{', 'kind': 'vendor'})
    assert fb.parse_manifest(json.dumps(data).encode())[1] == []


@pytest.mark.parametrize('change,code', [
    ({'version': 2}, 'manifest_version_unsupported'),
    ({'version': True}, 'manifest_version_unsupported'),
    ({'extra': 1}, 'manifest_schema_invalid'),
    ({'source': {'id': 'x', 'kind': 'testing'}}, 'manifest_source_invalid'),
    ({'source': {'id': 'x', 'kind': 'vendor', 'trusted': True}}, 'manifest_source_invalid'),
    ({'created_at': -1}, 'manifest_created_at_invalid'),
    ({'created_at': 1e400}, 'manifest_created_at_invalid'),
    ({'metadata': {'path': '../x', 'sha256': '0' * 64, 'size': 1}}, 'manifest_metadata_invalid'),
    ({'signature': {'path': 'sig', 'sha256': 'ABC', 'size': 1}}, 'manifest_signature_invalid'),
    ({'artifacts': []}, 'manifest_artifacts_invalid'),
    ({'artifacts': [{'path': 'manifest.json', 'sha256': '0' * 64, 'size': 1, 'release_id': 'r',
                     'release_version': '1', 'compatible_device_ids': ['d']}]}, 'manifest_artifact_invalid'),
])
def test_manifest_schema_violations_reject(change, code):
    data = manifest(**change)
    if 'extra' in change:
        data['extra'] = 1
    raw = json.dumps(data).encode().replace(b'Infinity', b'1e400')
    members, digests, _ = bundle(data)
    result = run(members, digests, raw)
    assert result['state'] == 'rejected' and code in result['reasons']


@pytest.mark.parametrize('field,value', [
    ('compatible_device_ids', []), ('compatible_device_ids', ['a', 'a']),
    ('compatible_device_ids', [1]), ('release_id', ''), ('release_version', 'v\n1'),
    ('size', True), ('unexpected', 1),
])
def test_artifact_field_violations_reject(field, value):
    data = manifest()
    data['artifacts'][0][field] = value
    members, digests, raw = bundle(data)
    assert 'manifest_artifact_invalid' in run(members, digests, raw)['reasons']


def test_duplicate_manifest_paths_reject():
    data = manifest()
    data['signature']['path'] = data['metadata']['path']
    members, digests, raw = bundle(data)
    assert 'manifest_path_duplicate' in run(members, digests, raw)['reasons']


def test_digest_size_missing_and_unlisted_members_reject():
    members, digests, raw = bundle()
    tampered = dict(digests, **{'artifacts/acme-1.2.cab': sha(b'tampered')})
    result = run(members, tampered, raw)
    assert result['contents'][2]['status'] == 'digest_mismatch' and 'member_digest_mismatch' in result['reasons']

    missing = {k: v for k, v in digests.items() if k != 'artifacts/acme-1.2.cab'}
    result = run(members, missing, raw)
    assert result['contents'][2]['status'] == 'digest_not_computed' and result['state'] == 'rejected'

    upper = dict(digests, **{'artifacts/acme-1.2.cab': sha(FW).upper()})
    assert run(members, upper, raw)['contents'][2]['status'] == 'digest_not_computed'

    sized = copy.deepcopy(members)
    next(m for m in sized if m['name'] == 'metadata/firmware.xml')['size'] += 1
    assert 'member_size_mismatch' in run(sized, digests, raw)['reasons']

    absent = [m for m in members if m['name'] != 'metadata/firmware.xml.jcat']
    assert 'member_missing' in run(absent, digests, raw)['reasons']

    extra = members + [{'name': 'artifacts/extra.cab', 'type': 'file', 'size': 1, 'compressed_size': 1}]
    result = run(extra, dict(digests, **{'artifacts/extra.cab': sha(b'x')}), raw)
    assert result['unlisted_members'] == ['artifacts/extra.cab'] and 'unlisted_member' in result['reasons']


def test_manifest_member_must_exist_and_match():
    members, digests, raw = bundle()
    without = [m for m in members if m['name'] != 'manifest.json']
    assert 'manifest_member_missing' in run(without, digests, raw)['reasons']
    assert 'manifest_member_mismatch' in run(members, digests, raw + b' ')['reasons']
    swapped = dict(digests, **{'manifest.json': sha(b'other')})
    assert 'manifest_member_mismatch' in run(members, swapped, raw)['reasons']
    unhashed = {k: v for k, v in digests.items() if k != 'manifest.json'}
    assert 'manifest_member_mismatch' in run(members, unhashed, raw)['reasons']


def test_dir_member_cannot_hide_a_file_listed_in_manifest():
    members, digests, raw = bundle()
    members = [m if m['name'] != 'artifacts/acme-1.2.cab' else {**m, 'type': 'dir'} for m in members]
    result = run(members, digests, raw)
    assert result['contents'][2]['status'] == 'missing' and result['state'] == 'rejected'


def test_trust_inputs_never_claim_signature_and_trust_contract_refuses():
    members, digests, raw = bundle()
    result = run(members, digests, raw)
    artifact = fb.trust_inputs(result, 'artifacts/acme-1.2.cab')
    assert artifact == {'sha256': sha(FW), 'observed_sha256': sha(FW), 'complete': True,
                        'signature_verified': False}
    evaluated = ft.evaluate(
        {'id': 'dev-a'}, {'id': 'acme-1.2', 'version': '1.2', 'compatible_device_ids': ['dev-a']},
        {'id': 'vendor-acme', 'kind': 'vendor', 'trusted': True, 'trust_revision': 't1',
         'metadata_verified_at': 1_000_000 - 10}, artifact, None, 1_000_000)
    assert evaluated['state'] == 'not_installable' and 'signature_not_verified' in evaluated['reasons']
    assert fb.trust_inputs(result, 'metadata/firmware.xml') is None
    assert fb.trust_inputs(run(members, {}, raw), 'artifacts/acme-1.2.cab') is None


def test_module_has_no_io_or_runtime_imports():
    source = open(fb.__file__, encoding='utf-8').read()
    for forbidden in ('import os', 'open(', 'tarfile', 'zipfile', 'subprocess', 'socket',
                      'httpx', 'requests', 'from .', 'import app', 'Session'):
        assert forbidden not in source
