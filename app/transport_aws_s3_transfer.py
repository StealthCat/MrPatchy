"""Pure S3 transfer-object binding contract for AWS SSM transport (#2520, part of #360).

SSM Run Command output and parameters are size-limited, so inventory, spool and
evidence that do not fit travel as S3 objects. This module only names and checks
those objects. No AWS SDK, credentials, network calls, storage, routes or runtime
wiring live here: the caller supplies an already-fetched ``HeadObject``-shaped
mapping and the body bytes.

* ``bind_object`` derives a deterministic key from a #359 request envelope and the
  enrolled ``transport_aws_ssm.Target``. The key carries the account, region,
  instance, enrollment generation, job, request binding, direction and content
  SHA-256, so an object can never be reused for another host, job or payload.
* ``verify_object`` accepts an object only when bucket, key, region, bucket owner,
  KMS encryption, exact size and SHA-256 all match the binding, before expiry.
* ``cleanup_due`` says when the object must be deleted: after verification or
  after expiry, whichever comes first.

Reasons are fixed strings and never echo object content. Nothing here permits a
replay or a switch to SSH.
"""
import hashlib
import hmac
import re
from dataclasses import dataclass

from app import transport_aws_ssm

VERSION = 1
UPLOAD = 'upload'      # controller -> agent payload
DOWNLOAD = 'download'  # agent -> controller output
DIRECTIONS = (UPLOAD, DOWNLOAD)

MAX_OBJECT_BYTES = 64 * 1024 * 1024
MAX_LIFETIME = 3600
KMS = 'aws:kms'

_BUCKET = re.compile(r'^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$')
_PREFIX = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,62}(?:/[A-Za-z0-9][A-Za-z0-9_-]{0,62}){0,3}$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_KMS_KEY = re.compile(r'^arn:aws(?:-[a-z]+)*:kms:([a-z0-9-]+):([0-9]{12}):key/[0-9a-f-]{36}$')


@dataclass(frozen=True)
class Verification:
    ok: bool
    reason: str
    # Fixed False: this contract never authorizes a resubmission or a transport switch.
    replay_allowed: bool = False
    transport_switch_allowed: bool = False


def _positive_int(name, value, upper=None):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or (upper is not None and value > upper):
        raise ValueError(f'{name} is outside the allowed range')
    return value


def _bucket(bucket):
    if not isinstance(bucket, str) or not _BUCKET.match(bucket) or '..' in bucket \
            or re.match(r'^\d+\.\d+\.\d+\.\d+$', bucket) or bucket.startswith('xn--') or bucket.endswith('-s3alias'):
        raise ValueError('bucket is not a valid S3 bucket name')
    return bucket


def _kms_key(kms_key_id, target):
    if kms_key_id is None:
        return None
    match = isinstance(kms_key_id, str) and _KMS_KEY.match(kms_key_id)
    if not match:
        raise ValueError('kms_key_id must be a KMS key ARN')
    if match.group(1) != target.region:
        raise ValueError('kms_key_id must be in the target region')
    return kms_key_id


def object_key(prefix, target, request, direction, sha256):
    """Deterministic key; every component is validated and slash-free."""
    if not isinstance(prefix, str) or not _PREFIX.match(prefix):
        raise ValueError('prefix is not an allowed S3 key prefix')
    if direction not in DIRECTIONS:
        raise ValueError('direction must be upload or download')
    if not isinstance(sha256, str) or not _SHA256.match(sha256):
        raise ValueError('sha256 must be a lowercase hex SHA-256 digest')
    job = str(request['job_id'])
    if not re.match(r'^[A-Za-z0-9_-]{1,64}$', job):
        raise ValueError('job_id cannot be used in an object key')
    return '/'.join((prefix, f'v{VERSION}', target.account_id, target.region, target.instance_id,
                     f'g{target.generation}', job, request['binding'], direction, sha256))


def bind_object(request, target, *, bucket, prefix, direction, sha256, size, created_at,
                lifetime=900, kms_key_id=None):
    """Return the binding for one transfer object, or raise ValueError.

    ``request`` is a ``transport_envelope.build_request`` envelope already bound to
    ``target``. The object cannot outlive the request. Times are epoch seconds.
    """
    if not isinstance(target, transport_aws_ssm.Target):
        raise ValueError('target must be a transport_aws_ssm.Target')
    if not isinstance(request, dict) or request.get('resource_id') != target.resource_id \
            or request.get('generation') != target.generation:
        raise ValueError('request is not bound to this target')
    if not isinstance(request.get('binding'), str) or not _SHA256.match(request['binding']):
        raise ValueError('request has no valid binding')
    _positive_int('size', size, MAX_OBJECT_BYTES)
    _positive_int('created_at', created_at)
    _positive_int('lifetime', lifetime, MAX_LIFETIME)
    if lifetime == 0:
        raise ValueError('lifetime is outside the allowed range')
    expires_at = created_at + lifetime
    if expires_at > request['expires_at']:
        raise ValueError('object cannot outlive its request')
    return {
        'version': VERSION,
        'bucket': _bucket(bucket),
        'prefix': prefix,
        'key': object_key(prefix, target, request, direction, sha256),
        'region': target.region,
        'expected_owner': target.account_id,
        'kms_key_id': _kms_key(kms_key_id, target),
        'direction': direction,
        'sha256': sha256,
        'size': size,
        'expires_at': expires_at,
        'request_binding': request['binding'],
    }


def _refuse(reason):
    return Verification(ok=False, reason=reason)


def verify_object(binding, request, target, head, body, *, now):
    """Accept a fetched object only when it matches ``binding`` exactly.

    ``head`` is a ``HeadObject``-shaped mapping with ``Bucket``, ``Key``,
    ``BucketRegion``, ``BucketOwner``, ``ContentLength``, ``ServerSideEncryption``
    and, for KMS, ``SSEKMSKeyId``. ``body`` is the downloaded bytes.
    """
    if not isinstance(binding, dict) or binding.get('version') != VERSION:
        return _refuse('unsupported_version')
    if not isinstance(request, dict) or request.get('resource_id') != target.resource_id \
            or request.get('generation') != target.generation \
            or not hmac.compare_digest(str(binding.get('request_binding', '')), str(request.get('binding', ''))):
        return _refuse('target_mismatch')
    try:
        expected_key = object_key(binding.get('prefix'), target, request,
                                  binding.get('direction'), binding.get('sha256'))
    except (KeyError, ValueError):
        return _refuse('binding_invalid')
    if binding.get('key') != expected_key or binding.get('region') != target.region \
            or binding.get('expected_owner') != target.account_id:
        return _refuse('target_mismatch')
    if not isinstance(now, int) or isinstance(now, bool) or now > binding.get('expires_at', -1):
        return _refuse('expired')
    if not isinstance(head, dict):
        return _refuse('object_missing')
    if head.get('Bucket') != binding['bucket'] or head.get('Key') != binding['key']:
        return _refuse('location_mismatch')
    if head.get('BucketRegion') != binding['region']:
        return _refuse('region_mismatch')
    if head.get('BucketOwner') != binding['expected_owner']:
        return _refuse('owner_mismatch')
    if head.get('ServerSideEncryption') != KMS:
        return _refuse('not_kms_encrypted')
    if binding.get('kms_key_id') is not None and head.get('SSEKMSKeyId') != binding['kms_key_id']:
        return _refuse('kms_key_mismatch')
    length = head.get('ContentLength')
    if not isinstance(length, int) or isinstance(length, bool) or length != binding['size']:
        return _refuse('size_mismatch')
    if not isinstance(body, (bytes, bytearray)) or len(body) != binding['size']:
        return _refuse('size_mismatch')
    if not hmac.compare_digest(hashlib.sha256(bytes(body)).hexdigest(), binding['sha256']):
        return _refuse('digest_mismatch')
    return Verification(ok=True, reason='')


def cleanup_due(binding, *, now, verified):
    """True once the object has been verified or has expired; it must then be deleted."""
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError('now must be epoch seconds')
    return bool(verified) or now > binding['expires_at']
