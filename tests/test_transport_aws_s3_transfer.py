import ast
import hashlib
import itertools
import pathlib

import pytest

from app import transport_aws_s3_transfer as s3t
from app import transport_aws_ssm as ssm
from app import transport_envelope as te

TARGET = ssm.Target(account_id='123456789012', region='us-east-1', instance_id='i-0123456789abcdef0', generation=2)
NOW = 1000
BODY = b'{"packages":["openssl"]}'
SHA = hashlib.sha256(BODY).hexdigest()
KEY_ARN = 'arn:aws:kms:us-east-1:123456789012:key/0123abcd-0123-4567-89ab-0123456789ab'


def make_request(target=TARGET, **over):
    args = {'host_id': 7, 'resource_id': target.resource_id, 'generation': target.generation, 'agent_version': '1.4',
            'action': 'inventory', 'payload': {'scope': 'packages'}, 'job_id': 9, 'nonce': 'n-1', 'now': NOW,
            'lifetime': 1800}
    args.update(over)
    return te.build_request(**args)


REQUEST = make_request()


def bind(request=REQUEST, target=TARGET, **over):
    args = {'bucket': 'mrpatchy-transfer', 'prefix': 'mp/out', 'direction': s3t.DOWNLOAD, 'sha256': SHA,
            'size': len(BODY), 'created_at': NOW, 'lifetime': 600, 'kms_key_id': KEY_ARN}
    args.update(over)
    return s3t.bind_object(request, target, **args)


def head(binding, **over):
    value = {'Bucket': binding['bucket'], 'Key': binding['key'], 'BucketRegion': binding['region'],
             'BucketOwner': binding['expected_owner'], 'ContentLength': binding['size'],
             'ServerSideEncryption': 'aws:kms', 'SSEKMSKeyId': KEY_ARN}
    value.update(over)
    return value


def verify(binding=None, request=REQUEST, target=TARGET, hd=None, body=BODY, now=NOW + 60):
    binding = binding or bind()
    return s3t.verify_object(binding, request, target, head(binding) if hd is None else hd, body, now=now)


def test_key_binds_target_generation_job_request_direction_and_digest():
    b = bind()
    assert b['key'] == '/'.join(('mp/out', 'v1', '123456789012', 'us-east-1', 'i-0123456789abcdef0', 'g2', '9',
                                 REQUEST['binding'], 'download', SHA))
    assert b['region'] == 'us-east-1' and b['expected_owner'] == '123456789012'
    assert b['expires_at'] == NOW + 600
    assert bind() == b  # deterministic


@pytest.mark.parametrize('change', [
    {'target': ssm.Target('123456789012', 'us-east-1', 'i-0123456789abcdef0', 3)},
    {'target': ssm.Target('123456789012', 'us-west-2', 'i-0123456789abcdef0', 2)},
    {'target': ssm.Target('210987654321', 'us-east-1', 'i-0123456789abcdef0', 2)},
    {'target': ssm.Target('123456789012', 'us-east-1', 'i-0fedcba9876543210', 2)},
])
def test_bind_refuses_a_request_built_for_another_target(change):
    with pytest.raises(ValueError, match='not bound to this target'):
        bind(**change)


def test_every_key_component_changes_the_key():
    base = bind()['key']
    variants = [
        bind(request=make_request(job_id=10)), bind(request=make_request(nonce='n-2')),
        bind(direction=s3t.UPLOAD), bind(sha256='0' * 64), bind(prefix='mp/other'),
        bind(request=make_request(target=TARGET.__class__('123456789012', 'us-east-1', 'i-0123456789abcdef0', 3)),
             target=TARGET.__class__('123456789012', 'us-east-1', 'i-0123456789abcdef0', 3)),
    ]
    keys = [v['key'] for v in variants]
    assert base not in keys and len(set(keys)) == len(keys)


@pytest.mark.parametrize('over, message', [
    ({'bucket': 'Bad_Bucket'}, 'bucket'),
    ({'bucket': '192.168.1.1'}, 'bucket'),
    ({'bucket': 'a..b'}, 'bucket'),
    ({'bucket': 'xn--bucket'}, 'bucket'),
    ({'bucket': 'name-s3alias'}, 'bucket'),
    ({'prefix': '../escape'}, 'prefix'),
    ({'prefix': '/abs'}, 'prefix'),
    ({'prefix': 'a//b'}, 'prefix'),
    ({'prefix': 'a/b/c/d/e'}, 'prefix'),
    ({'prefix': ''}, 'prefix'),
    ({'direction': 'both'}, 'direction'),
    ({'sha256': 'ABC'}, 'sha256'),
    ({'sha256': SHA.upper()}, 'sha256'),
    ({'size': -1}, 'size'),
    ({'size': s3t.MAX_OBJECT_BYTES + 1}, 'size'),
    ({'size': True}, 'size'),
    ({'lifetime': 0}, 'lifetime'),
    ({'lifetime': s3t.MAX_LIFETIME + 1}, 'lifetime'),
    ({'created_at': NOW + 1500}, 'outlive'),
    ({'lifetime': 1801}, 'lifetime|outlive'),
    ({'kms_key_id': 'alias/mine'}, 'KMS key ARN'),
    ({'kms_key_id': KEY_ARN.replace('us-east-1', 'eu-west-1')}, 'target region'),
])
def test_bind_rejects_invalid_inputs(over, message):
    with pytest.raises(ValueError, match=message):
        bind(**over)


def test_bind_rejects_unsafe_job_id_and_missing_binding():
    with pytest.raises(ValueError, match='job_id'):
        bind(request=make_request(job_id='a/b'))
    broken = dict(REQUEST, binding='x')
    with pytest.raises(ValueError, match='binding'):
        bind(request=broken)
    with pytest.raises(ValueError, match='Target'):
        s3t.bind_object(REQUEST, object(), bucket='b-1', prefix='p', direction=s3t.UPLOAD, sha256=SHA, size=1,
                        created_at=NOW)


def test_bind_allows_exact_request_expiry_and_max_size():
    assert bind(created_at=NOW + 1200, lifetime=600)['expires_at'] == REQUEST['expires_at']
    assert bind(size=s3t.MAX_OBJECT_BYTES)['size'] == s3t.MAX_OBJECT_BYTES
    assert bind(kms_key_id=None)['kms_key_id'] is None


def test_matching_object_verifies():
    result = verify()
    assert result.ok and result.reason == ''
    assert not result.replay_allowed and not result.transport_switch_allowed


def test_expiry_boundary_is_inclusive():
    b = bind()
    assert verify(b, now=b['expires_at']).ok
    assert verify(b, now=b['expires_at'] + 1).reason == 'expired'
    assert verify(b, now=True).reason == 'expired'


@pytest.mark.parametrize('field, value, reason', [
    ('Bucket', 'other-bucket', 'location_mismatch'),
    ('Key', 'mp/out/other', 'location_mismatch'),
    ('BucketRegion', 'us-west-2', 'region_mismatch'),
    ('BucketOwner', '210987654321', 'owner_mismatch'),
    ('BucketOwner', None, 'owner_mismatch'),
    ('ServerSideEncryption', 'AES256', 'not_kms_encrypted'),
    ('ServerSideEncryption', None, 'not_kms_encrypted'),
    ('SSEKMSKeyId', KEY_ARN.replace('0123abcd', 'ffffffff'), 'kms_key_mismatch'),
    ('ContentLength', len(BODY) + 1, 'size_mismatch'),
    ('ContentLength', str(len(BODY)), 'size_mismatch'),
])
def test_head_mismatches_are_refused(field, value, reason):
    b = bind()
    assert verify(b, hd=head(b, **{field: value})).reason == reason


def test_any_kms_key_is_accepted_when_none_is_configured():
    b = bind(kms_key_id=None)
    assert verify(b, hd=head(b, SSEKMSKeyId='arn:aws:kms:us-east-1:123456789012:key/other')).ok
    assert verify(b, hd=head(b, ServerSideEncryption='AES256')).reason == 'not_kms_encrypted'


def test_body_tampering_is_refused():
    b = bind()
    tampered = BODY.replace(b'openssl', b'opensss')
    assert len(tampered) == len(BODY)
    assert verify(b, body=tampered).reason == 'digest_mismatch'
    assert verify(b, body=BODY + b' ').reason == 'size_mismatch'
    assert verify(b, body=BODY.decode()).reason == 'size_mismatch'
    assert verify(b, body=bytearray(BODY)).ok


def test_missing_object_is_refused():
    b = bind()
    assert s3t.verify_object(b, REQUEST, TARGET, None, BODY, now=NOW).reason == 'object_missing'


@pytest.mark.parametrize('other', [
    ssm.Target('123456789012', 'us-east-1', 'i-0123456789abcdef0', 3),
    ssm.Target('123456789012', 'us-west-2', 'i-0123456789abcdef0', 2),
    ssm.Target('210987654321', 'us-east-1', 'i-0123456789abcdef0', 2),
    ssm.Target('123456789012', 'us-east-1', 'i-0fedcba9876543210', 2),
])
def test_object_for_one_target_never_verifies_for_another(other):
    other_request = make_request(target=other)
    assert verify(request=other_request, target=other).reason == 'target_mismatch'
    assert verify(request=REQUEST, target=other).reason == 'target_mismatch'


def test_object_for_another_request_never_verifies():
    assert verify(request=make_request(nonce='n-2')).reason == 'target_mismatch'
    assert verify(request=make_request(job_id=10)).reason == 'target_mismatch'


@pytest.mark.parametrize('field, value', [
    ('key', 'mp/out/v1/elsewhere'), ('prefix', 'mp/other'), ('direction', 'upload'), ('sha256', '0' * 64),
    ('region', 'us-west-2'), ('expected_owner', '210987654321'),
])
def test_edited_binding_is_refused(field, value):
    b = dict(bind(), **{field: value})
    assert verify(b).reason in ('target_mismatch', 'binding_invalid')
    assert not verify(b).ok


def test_malformed_binding_is_refused():
    assert verify(dict(bind(), version=2)).reason == 'unsupported_version'
    assert verify(dict(bind(), prefix=None)).reason == 'binding_invalid'
    b = bind()
    del b['sha256']
    assert verify(b).reason == 'binding_invalid'


def test_reasons_never_echo_object_content():
    secret = 'SECRET-TOKEN-123'
    b = bind()
    for hd in (head(b, Key=secret), head(b, BucketOwner=secret), head(b, SSEKMSKeyId=secret)):
        assert secret not in verify(b, hd=hd).reason
    assert secret not in verify(b, body=secret.encode()).reason


def test_no_input_permits_replay_or_ssh_switch():
    b = bind()
    heads = [head(b), head(b, ServerSideEncryption='AES256'), None]
    bodies = [BODY, b'x']
    for hd, body, now in itertools.product(heads, bodies, (NOW, b['expires_at'] + 1)):
        result = s3t.verify_object(b, REQUEST, TARGET, hd, body, now=now)
        assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_cleanup_after_verification_or_expiry():
    b = bind()
    assert not s3t.cleanup_due(b, now=b['expires_at'], verified=False)
    assert s3t.cleanup_due(b, now=b['expires_at'] + 1, verified=False)
    assert s3t.cleanup_due(b, now=NOW, verified=True)
    with pytest.raises(ValueError):
        s3t.cleanup_due(b, now='soon', verified=False)


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(s3t.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or '').split('.')[0])
            imported.update(f'{node.module}.{alias.name}' for alias in node.names if node.module == 'app')
    assert imported <= {'hashlib', 'hmac', 're', 'dataclasses', 'app', 'app.transport_aws_ssm'}
