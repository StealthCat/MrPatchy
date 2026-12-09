"""Pure Azure Blob transfer-object binding contract for Managed Run Command transport (#2528, part of #362).

Managed Run Command output is size-limited, so inventory, spool and evidence that do
not fit travel as Azure Blob Storage block blobs. This module only names and checks
those blobs. No Azure SDK, credentials, SAS tokens, network calls, storage, routes or
runtime wiring live here: the caller supplies already-fetched blob properties, the
storage account's ARM resource, and the body bytes.

* ``bind_blob`` derives a deterministic blob name from a #359 request envelope and the
  enrolled ``transport_azure_run_command.Target``. The name carries the tenant,
  subscription, immutable VM ID, enrollment generation, job, request binding,
  direction and content SHA-256, so a blob can never be reused for another tenant,
  subscription, VM, re-created VM, re-enrolled host, job or payload.
* ``verify_blob`` accepts a blob only when the storage account (by full ARM resource
  ID), container, blob name, region, blob type, server-side encryption (and the
  configured encryption scope), exact size and SHA-256 all match the binding,
  before expiry.
* ``cleanup_due`` says when the blob must be deleted: after verification or after
  expiry, whichever comes first.

Azure resource IDs and locations compare case-insensitively, so their canonical form
is lower case. Reasons are fixed strings and never echo blob content. Nothing here
permits a replay or a switch to SSH.
"""
import hashlib
import hmac
import re
from dataclasses import dataclass

from app import transport_azure_run_command

VERSION = 1
UPLOAD = 'upload'      # controller -> agent payload
DOWNLOAD = 'download'  # agent -> controller output
DIRECTIONS = (UPLOAD, DOWNLOAD)

MAX_BLOB_BYTES = 64 * 1024 * 1024
MAX_LIFETIME = 3600
BLOCK_BLOB = 'BlockBlob'

_ACCOUNT = re.compile(r'^[a-z0-9]{3,24}$')
# 3-63 characters; lowercase letters, digits and single hyphens; no leading or trailing hyphen.
_CONTAINER = re.compile(r'^[a-z0-9](?:[a-z0-9]|-(?!-)){1,61}[a-z0-9]$')
_STORAGE_ACCOUNT = re.compile(
    r'^/subscriptions/(?P<subscription>[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})'
    r'/resourcegroups/[-\w._()]{1,90}/providers/microsoft\.storage/storageaccounts/(?P<name>[a-z0-9]{3,24})$')
_REGION = re.compile(r'^[a-z][a-z0-9]{2,39}$')
_SCOPE = re.compile(r'^[A-Za-z0-9]{3,63}$')
_PREFIX = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,62}(?:/[A-Za-z0-9][A-Za-z0-9_-]{0,62}){0,3}$')
_SHA256 = re.compile(r'^[0-9a-f]{64}$')
_JOB = re.compile(r'^[A-Za-z0-9_-]{1,64}$')


@dataclass(frozen=True)
class Verification:
    ok: bool
    reason: str
    # Fixed False: this contract never authorizes a resubmission or a transport switch.
    replay_allowed: bool = False
    transport_switch_allowed: bool = False


def _int(name, value, upper=None):
    if not isinstance(value, int) or isinstance(value, bool) or value < 0 or (upper is not None and value > upper):
        raise ValueError(f'{name} is outside the allowed range')
    return value


def _account(account):
    if not isinstance(account, str) or not _ACCOUNT.match(account):
        raise ValueError('account is not a valid storage account name')
    return account


def _container(container):
    if not isinstance(container, str) or not _CONTAINER.match(container):
        raise ValueError('container is not a valid blob container name')
    return container


def storage_account_id(account, resource):
    """Canonical (lower-case) storage account ARM resource ID whose name is ``account``."""
    match = isinstance(resource, str) and _STORAGE_ACCOUNT.match(resource.lower())
    if not match:
        raise ValueError('storage_account_id is not a full storage account resource ID')
    if match.group('name') != account:
        raise ValueError('storage_account_id names a different storage account')
    return resource.lower()


def _region(region):
    if not isinstance(region, str) or not _REGION.match(region.lower()):
        raise ValueError('region is not a valid Azure region name')
    return region.lower()


def _scope(encryption_scope):
    if encryption_scope is None:
        return None
    if not isinstance(encryption_scope, str) or not _SCOPE.match(encryption_scope):
        raise ValueError('encryption_scope is not a valid encryption scope name')
    return encryption_scope


def _target_parts(target):
    """Tenant, subscription and immutable VM ID, read from the canonical resource identity."""
    _, tenant, rest = target.resource_id.split(':', 2)
    vm_resource, vm_id = rest.rsplit(':', 1)
    subscription = vm_resource.split('/')[2]
    return tenant, subscription, vm_id


def blob_name(prefix, target, request, direction, sha256):
    """Deterministic blob name; every component is validated and slash-free."""
    if not isinstance(prefix, str) or not _PREFIX.match(prefix):
        raise ValueError('prefix is not an allowed blob name prefix')
    if direction not in DIRECTIONS:
        raise ValueError('direction must be upload or download')
    if not isinstance(sha256, str) or not _SHA256.match(sha256):
        raise ValueError('sha256 must be a lowercase hex SHA-256 digest')
    job = str(request['job_id'])
    if not _JOB.match(job):
        raise ValueError('job_id cannot be used in a blob name')
    binding = request.get('binding')
    if not isinstance(binding, str) or not _SHA256.match(binding):
        raise ValueError('request has no valid binding')
    tenant, subscription, vm_id = _target_parts(target)
    return '/'.join((prefix, f'v{VERSION}', tenant, subscription, vm_id, f'g{target.generation}', job,
                     binding, direction, sha256))


def _bound(request, target):
    return isinstance(request, dict) and request.get('resource_id') == target.resource_id \
        and request.get('generation') == target.generation


def bind_blob(request, target, *, account, storage_account, container, region, prefix, direction, sha256, size,
              created_at, lifetime=900, encryption_scope=None):
    """Return the binding for one transfer blob, or raise ValueError.

    ``request`` is a ``transport_envelope.build_request`` envelope already bound to
    ``target``. ``storage_account`` is the account's full ARM resource ID and
    ``region`` the administrator-chosen placement region. The blob cannot outlive the
    request. Times are epoch seconds.
    """
    if not isinstance(target, transport_azure_run_command.Target):
        raise ValueError('target must be a transport_azure_run_command.Target')
    if not _bound(request, target):
        raise ValueError('request is not bound to this target')
    account = _account(account)
    _int('size', size, MAX_BLOB_BYTES)
    _int('created_at', created_at)
    _int('lifetime', lifetime, MAX_LIFETIME)
    if lifetime == 0:
        raise ValueError('lifetime is outside the allowed range')
    expires_at = created_at + lifetime
    if not isinstance(request.get('expires_at'), int) or expires_at > request['expires_at']:
        raise ValueError('blob cannot outlive its request')
    return {
        'version': VERSION,
        'account': account,
        'storage_account_id': storage_account_id(account, storage_account),
        'container': _container(container),
        'region': _region(region),
        'prefix': prefix,
        'name': blob_name(prefix, target, request, direction, sha256),
        'encryption_scope': _scope(encryption_scope),
        'direction': direction,
        'sha256': sha256,
        'size': size,
        'expires_at': expires_at,
        'request_binding': request['binding'],
    }


def _refuse(reason):
    return Verification(ok=False, reason=reason)


def _binding_valid(binding, target, request):
    try:
        account = _account(binding.get('account'))
        return (binding.get('name') == blob_name(binding.get('prefix'), target, request,
                                                 binding.get('direction'), binding.get('sha256'))
                and binding.get('storage_account_id') == storage_account_id(account, binding.get('storage_account_id'))
                and binding.get('container') == _container(binding.get('container'))
                and binding.get('region') == _region(binding.get('region'))
                and binding.get('encryption_scope') == _scope(binding.get('encryption_scope'))
                and isinstance(binding.get('size'), int) and not isinstance(binding.get('size'), bool)
                and isinstance(binding.get('expires_at'), int) and not isinstance(binding.get('expires_at'), bool))
    except (KeyError, ValueError, TypeError):
        return False


def verify_blob(binding, request, target, blob, storage, body, *, now):
    """Accept a fetched blob only when it matches ``binding`` exactly.

    ``blob`` is a Get Blob Properties-shaped mapping with ``account``, ``container``,
    ``name``, ``blob_type``, ``size``, ``server_encrypted`` and, when a scope is used,
    ``encryption_scope``. ``storage`` is the storage account's ARM resource mapping with
    ``id`` and ``location``. ``body`` is the downloaded bytes.
    """
    if not isinstance(binding, dict) or binding.get('version') != VERSION:
        return _refuse('unsupported_version')
    if not isinstance(target, transport_azure_run_command.Target) or not _bound(request, target) \
            or not hmac.compare_digest(str(binding.get('request_binding', '')), str(request.get('binding', ''))):
        return _refuse('target_mismatch')
    if not _binding_valid(binding, target, request):
        return _refuse('binding_invalid')
    if not isinstance(now, int) or isinstance(now, bool) or now > binding['expires_at'] \
            or binding['expires_at'] > request.get('expires_at', -1):
        return _refuse('expired')
    if not isinstance(blob, dict) or not isinstance(storage, dict):
        return _refuse('blob_missing')
    if blob.get('account') != binding['account'] or blob.get('container') != binding['container'] \
            or blob.get('name') != binding['name']:
        return _refuse('location_mismatch')
    storage_id = storage.get('id')
    if not isinstance(storage_id, str) or storage_id.lower() != binding['storage_account_id']:
        return _refuse('account_mismatch')
    location = storage.get('location')
    if not isinstance(location, str) or location.lower() != binding['region']:
        return _refuse('region_mismatch')
    if blob.get('blob_type') != BLOCK_BLOB:
        return _refuse('not_block_blob')
    if blob.get('server_encrypted') is not True:
        return _refuse('not_encrypted')
    if binding['encryption_scope'] is not None and blob.get('encryption_scope') != binding['encryption_scope']:
        return _refuse('encryption_scope_mismatch')
    length = blob.get('size')
    if not isinstance(length, int) or isinstance(length, bool) or length != binding['size']:
        return _refuse('size_mismatch')
    if not isinstance(body, (bytes, bytearray)) or len(body) != binding['size']:
        return _refuse('size_mismatch')
    if not hmac.compare_digest(hashlib.sha256(bytes(body)).hexdigest(), binding['sha256']):
        return _refuse('digest_mismatch')
    return Verification(ok=True, reason='')


def cleanup_due(binding, *, now, verified):
    """True once the blob has been verified or has expired; it must then be deleted."""
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError('now must be epoch seconds')
    return bool(verified) or now > binding['expires_at']
