"""Pure firmware artifact staging and trust contract (first slice of #398).

Read-only helpers: no database, network, route, UI or runtime-authorization
effects. The planner uses these checks before binding a request. Evaluating or re-checking a
binding never installs, stages or changes source trust; installation needs a
separate explicit authorization that this contract only gates, never grants.
"""
from __future__ import annotations

import hashlib
import json
import re

HEX64 = re.compile(r'^[0-9a-f]{64}$')
SOURCE_KINDS = {'lvfs', 'vendor', 'private', 'local_import'}
MAX_METADATA_AGE = 7 * 86400


def _digest(value) -> str:
    return value.lower() if isinstance(value, str) else ''


def _identifier(value):
    return isinstance(value, str) and 0 < len(value) <= 256 and value.strip() == value and value.isprintable()


def _identifiers(values):
    return isinstance(values, list) and len(values) <= 4096 and all(_identifier(v) for v in values)


def _seconds(value):
    # Reject booleans, nonfinite values and unrepresentable epoch times before arithmetic.
    return type(value) in (int, float) and 0 <= value < 253402300800


def _valid_policy(policy):
    switches = {'allow_testing', 'allow_unsigned'}
    lists = {'allowed_sources', 'blocked_releases', 'approved_checksums'}
    return (isinstance(policy, dict) and not set(policy) - switches - lists - {'max_metadata_age'}
            and all(type(policy[k]) is bool for k in switches if k in policy)
            and all(_identifiers(policy[k]) for k in lists if k in policy)
            and all(HEX64.fullmatch(_digest(v)) for v in policy.get('approved_checksums', []))
            and _seconds(policy.get('max_metadata_age', MAX_METADATA_AGE)))


def binding(device: dict, release: dict, source: dict, artifact: dict) -> dict:
    """Exact device/release/source/trust-revision/digest binding for a staged artifact."""
    fields = {
        'device_id': str(device.get('id') or ''),
        'release_id': str(release.get('id') or ''),
        'release_version': str(release.get('version') or ''),
        'source_id': str(source.get('id') or ''),
        'trust_revision': str(source.get('trust_revision') or ''),
        'sha256': _digest(artifact.get('sha256')),
    }
    fields['binding_sha256'] = hashlib.sha256(
        json.dumps(fields, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return fields


def evaluate(device: dict, release: dict, source: dict, artifact: dict,
             policy: dict | None, now: float) -> dict:
    """Decide whether an artifact may appear installable.

    Returns ``state`` of ``installable`` or ``not_installable`` with the
    ``reasons``. Partial, unsigned, digest-mismatched, incompatible, stale-source,
    blocked, testing-remote or unreviewed-source artifacts are never installable.
    A positive result is eligibility evidence only, never authorization.
    """
    if policy is None:
        policy = {}
    if not _valid_policy(policy):
        return {'state': 'not_installable', 'reasons': ['invalid_trust_policy']}
    if not all(isinstance(item, dict) for item in (device, release, source, artifact)):
        return {'state': 'not_installable', 'reasons': ['invalid_trust_inputs']}
    declared = _digest(artifact.get('sha256'))
    observed = _digest(artifact.get('observed_sha256'))
    reasons = []
    if not all(_identifier(v) for v in (device.get('id'), release.get('id'), release.get('version'),
                                         source.get('id'), source.get('trust_revision'))):
        reasons.append('invalid_binding_identity')
    if not isinstance(source.get('kind'), str) or source.get('kind') not in SOURCE_KINDS:
        reasons.append('unknown_source_kind')
    if source.get('trusted') is not True:
        reasons.append('source_not_trusted')
    if type(source.get('testing', False)) is not bool:
        reasons.append('invalid_testing_flag')
    if source.get('testing') is True and policy.get('allow_testing') is not True:
        reasons.append('testing_source_not_enabled')
    verified_at = source.get('metadata_verified_at')
    max_age = policy.get('max_metadata_age', MAX_METADATA_AGE)
    if type(verified_at) in (int, float) and -62135596800 <= verified_at < 0:
        reasons.append('metadata_stale')
    elif not _seconds(verified_at) or not _seconds(now):
        reasons.append('metadata_unverified')
    elif verified_at > now or now - verified_at > max_age:
        reasons.append('metadata_stale')
    if artifact.get('complete') is not True:
        reasons.append('artifact_incomplete')
    if type(artifact.get('signature_verified')) is not bool or (
            not artifact['signature_verified'] and policy.get('allow_unsigned') is not True):
        reasons.append('signature_not_verified')
    if not HEX64.fullmatch(declared):
        reasons.append('declared_digest_invalid')
    elif not HEX64.fullmatch(observed):
        reasons.append('digest_not_computed')
    elif declared != observed:
        reasons.append('digest_mismatch')
    devices = release.get('compatible_device_ids')
    if not _identifiers(devices) or device.get('id') not in devices:
        reasons.append('device_incompatible')
    if release.get('id') in policy.get('blocked_releases', []):
        reasons.append('release_blocked')
    approved = {_digest(x) for x in policy.get('approved_checksums') or []}
    if 'approved_checksums' in policy and declared not in approved:
        reasons.append('checksum_not_approved')
    allowed = policy.get('allowed_sources')
    if allowed is not None and source.get('id') not in allowed:
        reasons.append('source_not_allowed')
    result = {'state': 'not_installable' if reasons else 'installable', 'reasons': reasons}
    if not reasons:
        result['binding'] = binding(device, release, source, artifact)
    return result


def recheck(bound: dict, device: dict, release: dict, source: dict, artifact: dict,
            policy: dict | None, now: float) -> dict:
    """Re-verify at use. Any drift from the staged binding requires replanning."""
    current = evaluate(device, release, source, artifact, policy, now)
    if current['state'] != 'installable':
        return {'state': 'replan', 'reasons': current['reasons']}
    if not isinstance(bound, dict):
        return {'state': 'replan', 'reasons': ['invalid_binding']}
    drift = [k for k in ('device_id', 'release_id', 'release_version', 'source_id',
                         'trust_revision', 'sha256')
             if bound.get(k) != current['binding'][k]]
    if drift:
        return {'state': 'replan', 'reasons': [f'{k}_changed' for k in drift]}
    if bound.get('binding_sha256') != current['binding']['binding_sha256']:
        return {'state': 'replan', 'reasons': ['invalid_binding']}
    return {'state': 'installable', 'reasons': [], 'binding': current['binding']}
