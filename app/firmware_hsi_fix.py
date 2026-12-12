"""Pure fwupd security-fix/undo preview and re-check contract (#2336, part of #401).

``fwupdmgr security-fix <appstream-id>`` and ``security-undo <appstream-id>``
change a platform setting so that one host security attribute passes, or
revert that change. fwupd advertises which attributes it can change with the
``can-fix`` and ``can-undo`` flags.

This module takes a report from :func:`app.firmware_hsi.classify_collection`
and decides whether one proposed fix or undo is eligible for administrator
review. A ready preview is bound to the evidence it was computed from, and
:func:`recheck` requires re-review when that evidence, the caller's privileges
or the binding itself changed.

It performs no collection, persistence, approval or execution, and it never
authorizes a change: ``authorizes_change`` is always false. AI advice and a
failed posture check are not inputs here. Mocked fwupd output does not prove
that a platform supports the change.
"""
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

from app import firmware_hsi

CONTRACT_VERSION = 1
ACTIONS = ('fix', 'undo')
_FLAG_FOR_ACTION = {'fix': 'can-fix', 'undo': 'can-undo'}

# Attributes whose change can stop a host from booting, clear sealed TPM
# secrets or alter firmware write protection. They need recovery prerequisites
# (out-of-band console, recovery keys, a tested restore path) confirmed first.
HIGH_IMPACT_PREFIXES = (
    'org.fwupd.hsi.Uefi.',
    'org.fwupd.hsi.Tpm.',
    'org.fwupd.hsi.Spi.',
    'org.fwupd.hsi.IntelBootguard.',
    'org.fwupd.hsi.Mei.',
    'org.fwupd.hsi.PlatformDebug',
    'org.fwupd.hsi.Amd.SpiWriteProtection',
    'org.fwupd.hsi.Amd.SpiReplayProtection',
    'org.fwupd.hsi.Amd.RollbackProtection',
)

REASONS = (
    'unsupported_action', 'invalid_collection', 'evidence_unavailable',
    'evidence_stale', 'attribute_not_reported', 'attribute_unknown',
    'action_not_supported', 'missing_privileges', 'recovery_prerequisites_missing',
    'already_passing', 'nothing_to_undo', 'binding_invalid', 'attribute_changed',
)

_BOUND_ATTRIBUTE_FIELDS = ('appstream_id', 'result', 'flags', 'hsi_level', 'plugin')


def is_high_impact(appstream_id: str) -> bool:
    return any(appstream_id.startswith(prefix) for prefix in HIGH_IMPACT_PREFIXES)


def _digest(fields: dict[str, Any]) -> str:
    encoded = json.dumps(fields, sort_keys=True, separators=(',', ':'), default=str)
    return hashlib.sha256(encoded.encode('utf-8')).hexdigest()


def _base(action: Any, appstream_id: Any) -> dict[str, Any]:
    return {
        'contract_version': CONTRACT_VERSION,
        'action': action if action in ACTIONS else None,
        'appstream_id': appstream_id if isinstance(appstream_id, str) else None,
        'authorizes_change': False,
        'lowers_protection': action == 'undo',
        'reboot_may_be_required': True,
        'verification': 'reread_after_reboot',
        'disclaimer': firmware_hsi.DISCLAIMER,
    }


def _fresh(collection: dict[str, Any], now: float, max_age: int) -> bool:
    observed = collection.get('observed_at')
    if isinstance(observed, bool) or not isinstance(observed, (int, float)):
        return False
    return 0 <= now - observed <= max_age


def _find(collection: dict[str, Any], appstream_id: str) -> dict[str, Any] | None:
    attributes = collection.get('attributes')
    if not isinstance(attributes, list):
        return None
    matches = [a for a in attributes
               if isinstance(a, dict) and a.get('appstream_id') == appstream_id]
    # A duplicated ID is ambiguous evidence; refuse to pick one.
    return matches[0] if len(matches) == 1 else None


def preview(collection: Any, appstream_id: Any, action: Any, *, privileged: bool,
            recovery_ready: bool = False, now: float | None = None,
            max_age: int = firmware_hsi.DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Preview one fwupd security fix or undo.

    Returns ``state`` ``ready`` or ``blocked`` with every applicable reason.
    ``ready`` is eligibility for administrator review, never authorization.
    """
    now = time.time() if now is None else now
    result = _base(action, appstream_id)
    reasons: list[str] = []
    if action not in ACTIONS:
        reasons.append('unsupported_action')
    if not isinstance(appstream_id, str) or not appstream_id:
        reasons.append('attribute_not_reported')
        return {**result, 'state': 'blocked', 'reasons': reasons, 'high_impact': False}
    result['high_impact'] = is_high_impact(appstream_id)
    if not isinstance(collection, dict):
        reasons.append('invalid_collection')
        return {**result, 'state': 'blocked', 'reasons': reasons}
    if collection.get('status') != 'reported':
        reasons.append('evidence_stale' if collection.get('status') == 'stale'
                       else 'evidence_unavailable')
    elif not _fresh(collection, now, max_age):
        reasons.append('evidence_stale')
    attribute = _find(collection, appstream_id)
    if attribute is None:
        reasons.append('attribute_not_reported')
    else:
        status = attribute.get('reported_status', attribute.get('status'))
        flags = attribute.get('flags') if isinstance(attribute.get('flags'), list) else []
        if status not in ('passed', 'failed'):
            reasons.append('attribute_unknown')
        if action in ACTIONS and _FLAG_FOR_ACTION[action] not in flags:
            reasons.append('action_not_supported')
        if action == 'fix' and status == 'passed':
            reasons.append('already_passing')
        if action == 'undo' and status == 'failed':
            reasons.append('nothing_to_undo')
    if privileged is not True:
        reasons.append('missing_privileges')
    if result['high_impact'] and recovery_ready is not True:
        reasons.append('recovery_prerequisites_missing')
    result['current'] = (
        {k: attribute.get(k) for k in (*_BOUND_ATTRIBUTE_FIELDS, 'status', 'name')}
        if attribute is not None else None)
    if reasons:
        return {**result, 'state': 'blocked', 'reasons': reasons}
    fields = {
        'action': action,
        'attribute': {k: attribute.get(k) for k in _BOUND_ATTRIBUTE_FIELDS},
        'hsi': collection.get('hsi'),
        'fwupd_version': collection.get('fwupd_version'),
    }
    binding = {**fields, 'binding_sha256': _digest(fields)}
    return {**result, 'state': 'ready', 'reasons': [], 'binding': binding}


def recheck(bound: Any, collection: Any, *, privileged: bool, recovery_ready: bool = False,
            now: float | None = None,
            max_age: int = firmware_hsi.DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Re-verify a ready preview at use against fresh evidence.

    Returns ``ready`` with the same binding, or ``rereview`` with reasons.
    """
    binding = bound.get('binding') if isinstance(bound, dict) else None
    if not isinstance(binding, dict):
        return {**_base(None, None), 'state': 'rereview', 'reasons': ['binding_invalid']}
    fields = {k: binding.get(k) for k in ('action', 'attribute', 'hsi', 'fwupd_version')}
    attribute = fields['attribute'] if isinstance(fields['attribute'], dict) else {}
    action, appstream_id = fields['action'], attribute.get('appstream_id')
    if binding.get('binding_sha256') != _digest(fields):
        return {**_base(action, appstream_id), 'state': 'rereview',
                'reasons': ['binding_invalid']}
    current = preview(collection, appstream_id, action, privileged=privileged,
                      recovery_ready=recovery_ready, now=now, max_age=max_age)
    base = {k: v for k, v in current.items() if k not in ('state', 'reasons', 'binding')}
    if current['state'] != 'ready':
        return {**base, 'state': 'rereview', 'reasons': current['reasons']}
    if current['binding']['binding_sha256'] != binding['binding_sha256']:
        return {**base, 'state': 'rereview', 'reasons': ['attribute_changed']}
    return {**base, 'state': 'ready', 'reasons': [], 'binding': current['binding']}
