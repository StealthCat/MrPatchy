"""Pure firmware install-plan builder (#1958, part of #396).

Composes the existing pure contracts into one decision: either a bound
operation request or the complete list of named blockers.

- ``firmware_inventory`` supplies the device's collection classification.
- ``firmware_artifact_trust.evaluate`` decides artifact and source trust.
- ``firmware_policy.resolve_effective_policy`` and ``authorize_unattended``
  supply the effective policy and the unattended opt-in.
- ``firmware_operation.preflight_blockers`` and ``bind_operation`` evaluate
  preflight facts and bind the request.

It performs no collection, persistence, transport, scheduling or execution.
A plan is eligibility evidence only. It never authorizes a firmware change,
never adds force or ignore flags, and never substitutes another device,
release or artifact. Missing or malformed input is a named blocker, never
treated as safe.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from . import firmware_artifact_trust, firmware_inventory, firmware_operation, firmware_policy

CONTRACT_VERSION = 2

# Inventory classifications that mean the device state is stale, unknown or
# unusable, so nothing can be planned from it.
_INVENTORY_BLOCKING = frozenset(firmware_inventory.STATUSES) - {
    'update_available', 'verified_current', 'no_matching_release'}
# Actions that only make sense when the fresh update listing offers a release.
_NEEDS_OFFERED_UPDATE = frozenset({'upgrade', 'install', 'stage'})


def _inventory_blockers(device: Any, action: Any) -> list[str]:
    if not isinstance(device, dict) or not isinstance(device.get('device_id'), str) \
            or not device['device_id'].strip():
        return ['inventory_unknown_device']
    status = device.get('status')
    if not isinstance(status, str) or status not in firmware_inventory.STATUSES:
        return ['inventory_unclassified']
    if status in _INVENTORY_BLOCKING:
        return [f'inventory_{status}']
    if isinstance(action, str) and action in _NEEDS_OFFERED_UPDATE and status != 'update_available':
        return ['inventory_no_offered_update']
    return []


def _policy_blockers(policy: dict[str, Any], release: dict[str, Any], now: float) -> list[str]:
    """Blockers from the effective policy for installing this exact release.

    The release version is checked with the policy module's own parser and
    rules: a release the policy would report noncompliant once installed is
    blocked, as is an excluded, deferred or conflicting policy.
    """
    blockers = [f'policy_conflict_{c}' for c in policy.get('conflicts') or []]
    if policy.get('excluded'):
        blockers.append('policy_excluded')
    if policy.get('deferred_until') is not None and policy['deferred_until'] > now:
        blockers.append('policy_deferred')
    if policy.get('reboot_rule') == 'forbid' and release.get('requires_reboot') is True:
        blockers.append('policy_reboot_forbidden')
    if policy.get('min_version') or policy.get('pin_version'):
        # Judge the release as if it were installed, ignoring exceptions and
        # deferral (handled above): an exception never licenses a bad target.
        target = firmware_policy.evaluate_device(
            {**policy, 'exception': None, 'deferred_until': None, 'conflicts': []},
            release.get('version'), now)
        for reason in target['reasons']:
            if reason in ('below_minimum', 'differs_from_pin', 'installed_version_unrecognized'):
                blockers.append({'below_minimum': 'policy_release_below_minimum',
                                 'differs_from_pin': 'policy_release_differs_from_pin',
                                 'installed_version_unrecognized': 'policy_release_version_unrecognized',
                                 }[reason])
    return blockers


def policy_digest(policy: dict[str, Any], trust_binding: dict[str, Any], *,
                  device, release, artifact, source, trust_policy, preflight, unattended) -> str:
    """Bind the reviewed inputs without copying inventory or policy into a dispatch request.

    A new observation, changed trust decision or reordered prerequisite list
    requires a new review. Wall clock time itself is not a planning input.
    """
    body = {'v': CONTRACT_VERSION, 'policy': policy, 'trust_binding': trust_binding['binding_sha256'],
            'device': device, 'release': release, 'artifact': artifact, 'source': source,
            'trust_policy': trust_policy or {}, 'preflight': preflight, 'unattended': unattended}
    encoded = json.dumps(body, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def recheck_plan(approved_operation_id, **current):
    """Rebuild from current facts before dispatch or use. Never return a stale request."""
    plan = build_plan(**current)
    if not plan['ok']:
        return plan
    if not firmware_operation.approval_valid(approved_operation_id, plan['request']):
        return {'ok': False, 'blockers': ['reviewed_plan_changed'], 'request': None,
                'operation_id': None, 'policy_digest': None}
    return plan


def build_plan(*, host_id: Any, enrollment_id: Any, action: Any, device: Any,
               release: Any, source: Any, artifact: Any, policy_layers: Any,
               preflight: Any, now: float, trust_policy: Any = None,
               unattended: bool = False) -> dict[str, Any]:
    """Return a bound operation request, or every named blocker.

    ``device`` is a ``firmware_inventory`` device carrying its classified
    ``status`` and fresh ``available_releases`` for offered updates. ``release`` is a normalized release with its catalog ``id``
    and ``compatible_device_ids``. ``source``, ``artifact`` and
    ``trust_policy`` are the ``firmware_artifact_trust.evaluate`` inputs.
    ``policy_layers`` are passed to ``firmware_policy.resolve_effective_policy``
    and ``preflight`` to ``firmware_operation.preflight_blockers``.
    ``unattended=True`` additionally requires the policy's unattended opt-in
    to cover exactly this device, action and release.

    Result: ``{'ok', 'blockers', 'request', 'operation_id', 'policy_digest'}``.
    ``ok`` is True only with no blockers; the request then has no flags.
    """
    blockers: list[str] = []
    if type(unattended) is not bool:
        blockers.append('unattended_malformed')
    if action not in firmware_operation.ACTIONS:
        blockers.append('unsupported_action')
    inventory_errors = _inventory_blockers(device, action)
    blockers += inventory_errors
    inputs_ok = True
    for name, value in (('release', release), ('source', source), ('artifact', artifact)):
        if not isinstance(value, dict):
            blockers.append(f'{name}_malformed')
            inputs_ok = False
    if trust_policy is not None and not isinstance(trust_policy, dict):
        blockers.append('trust_policy_malformed')
        inputs_ok = False
    device_id = device.get('device_id') if isinstance(device, dict) else None
    device_id = device_id.strip() if isinstance(device_id, str) else ''

    if isinstance(device, dict):
        version = device.get('version')
        if not isinstance(version, str) or not version.strip():
            blockers.append('inventory_version_unknown')
    if inputs_ok:
        for name, value in (('release_id', release.get('id')), ('source_id', source.get('id')),
                            ('trust_revision', source.get('trust_revision'))):
            if not isinstance(value, str) or not value.strip():
                blockers.append(name + '_missing')

    policy = firmware_policy.resolve_effective_policy(policy_layers, now)
    trust: dict[str, Any] = {'state': 'not_installable', 'reasons': []}
    if inputs_ok:
        if not inventory_errors and isinstance(action, str) and action in _NEEDS_OFFERED_UPDATE:
            blockers += firmware_inventory.offer_blockers(device, release, source, artifact)
        trust = firmware_artifact_trust.evaluate(
            {'id': device_id}, release, source, artifact, trust_policy, now)
        blockers += [f'trust_{reason}' for reason in trust['reasons']]
        blockers += _policy_blockers(policy, release, now)
        if unattended:
            decision = firmware_policy.authorize_unattended(
                policy, device_id, action, str(release.get('id') or ''), now)
            blockers += [f'unattended_{b}' for b in decision['blockers']]
    blockers += [f'preflight_{b}' for b in firmware_operation.preflight_blockers(preflight)]

    request = digest = operation_id = None
    if not blockers and trust.get('state') == 'installable':
        try:
            digest = policy_digest(policy, trust['binding'], device=device, release=release,
                                   artifact=artifact, source=source, trust_policy=trust_policy,
                                   preflight=preflight, unattended=unattended)
        except (TypeError, ValueError, RecursionError):
            return {'ok': False, 'blockers': ['review_evidence_malformed'], 'request': None,
                    'operation_id': None, 'policy_digest': None}
        request = {
            'host_id': host_id, 'enrollment_id': enrollment_id, 'device_id': device_id,
            'action': action, 'release_version': release.get('version'),
            'artifact_sha256': trust['binding']['sha256'], 'policy_digest': digest,
        }
        bound = firmware_operation.bind_operation(request)
        if bound['ok']:
            operation_id = bound['operation_id']
        else:
            blockers += [f'request_{e}' for e in bound['errors']]
    elif not blockers:
        blockers.append('trust_not_installable')
    if blockers:
        return {'ok': False, 'blockers': sorted(set(blockers)), 'request': None,
                'operation_id': None, 'policy_digest': None}
    return {'ok': True, 'blockers': [], 'request': request,
            'operation_id': operation_id, 'policy_digest': digest}
