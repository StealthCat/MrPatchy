"""Pure approved firmware integrity baseline (#2327, part of #401).

Compares the firmware checksums fwupd reports for a device
(``fwupdmgr get-devices --json``, device ``Checksums``) with an
administrator-approved baseline that Mr Patchy holds. fwupd keeps its own
verification checksums, but ``fwupdmgr verify-update`` replaces them with
whatever the device reports now, so they are never treated as the approved
baseline here.

- Creating a baseline needs a named actor, a fresh successful collection, one
  unambiguous device and at least one valid SHA-1 or SHA-256 checksum. It
  returns the baseline and a separate ``firmware_integrity_baseline_created``
  audit record.
- Evaluation is read-only. A changed checksum is reported as drift and is never
  learned: evaluation never returns a new baseline, and ``baseline_updated`` is
  always false. Anything short of comparable, fresh evidence is ``unknown``.
- Resetting needs a named actor, a reason and verified current evidence that
  differs from the baseline. It returns the next revision and a
  ``firmware_integrity_baseline_reset`` audit record with the before and after
  evidence.

The contract only reads evidence collected without changing the platform; it
never asks for a protection to be disabled to obtain a measurement. It performs
no collection, persistence, transport or scheduling, and it never authorizes a
firmware change.
"""
from __future__ import annotations

import time
from typing import Any

from . import firmware_verification

CONTRACT_VERSION = 1
MAX_DEVICES = firmware_verification.MAX_DEVICES
MAX_ACTOR = 128
MAX_REASON = 1024
DEFAULT_MAX_AGE = 24 * 3600

STATUSES = ('matches', 'changed', 'missing', 'unknown')
CREATED_EVENT = 'firmware_integrity_baseline_created'
RESET_EVENT = 'firmware_integrity_baseline_reset'
# Hex length of each accepted digest.
ALGORITHMS = {40: 'sha1', 64: 'sha256'}


def _text(value: Any, limit: int) -> str | None:
    return firmware_verification._text(value, limit)


def _by_algorithm(checksums: Any) -> dict[str, frozenset[str]]:
    """Group valid checksums by digest algorithm."""
    if isinstance(checksums, (set, frozenset, tuple)):
        checksums = sorted(c for c in checksums if isinstance(c, str))
    groups: dict[str, set[str]] = {}
    for checksum in firmware_verification._checksums(checksums):
        groups.setdefault(ALGORITHMS[len(checksum)], set()).add(checksum)
    return {name: frozenset(values) for name, values in groups.items()}


def compare_checksums(approved: Any, current: Any) -> tuple[str, str | None]:
    """Return ``(status, reason)`` for two checksum lists.

    Only algorithms present on both sides are compared. Every shared algorithm
    must give the same checksum set; no shared algorithm is ``unknown``.
    """
    approved_groups = _by_algorithm(approved)
    current_groups = _by_algorithm(current)
    if not approved_groups:
        return 'unknown', 'baseline_checksum_missing'
    if not current_groups:
        return 'unknown', 'checksum_unavailable'
    shared = sorted(approved_groups.keys() & current_groups.keys())
    if not shared:
        return 'unknown', 'no_comparable_checksum'
    if any(approved_groups[name] != current_groups[name] for name in shared):
        return 'changed', 'checksum_changed'
    return 'matches', None


def _collection(result: Any, *, now: float, max_age: int
                ) -> tuple[list[dict[str, Any]] | None, float | None, str | None]:
    """Return ``(devices, observed_at, reason)`` for a passive collection.

    ``result`` keys: ``exit_code`` (``0`` only), ``devices`` (the parsed
    ``--json`` payload) and ``observed_at`` (epoch seconds). Malformed device
    entries make the whole listing ``unknown``, because a dropped entry could be
    the baselined device.
    """
    if not isinstance(result, dict):
        return None, None, 'collection_missing'
    exit_code = result.get('exit_code')
    if isinstance(exit_code, bool) or exit_code != 0:
        return None, None, 'collection_failed'
    observed = result.get('observed_at')
    if isinstance(observed, bool) or not isinstance(observed, (int, float)):
        return None, None, 'collection_time_unknown'
    if not 0 <= now - observed <= max_age:
        return None, observed, 'collection_stale'
    payload = result.get('devices')
    if not isinstance(payload, dict) or not isinstance(payload.get('Devices'), list):
        return None, observed, 'collection_malformed'
    raw_devices = payload['Devices']
    if len(raw_devices) > MAX_DEVICES:
        return None, observed, 'collection_truncated'
    devices = []
    for raw in raw_devices:
        device = firmware_verification._device(raw)
        if device is None:
            return None, observed, 'collection_malformed'
        device['checksums'] = firmware_verification._checksums(raw.get('Checksums'))
        devices.append(device)
    return devices, observed, None


def _identity(selector: Any) -> dict[str, Any] | None:
    """The device identity a selector or stored baseline names."""
    if not isinstance(selector, dict):
        return None
    device_id = _text(selector.get('device_id'), firmware_verification.MAX_TEXT)
    guids = firmware_verification._string_set(
        selector.get('guids'), firmware_verification.MAX_GUIDS)
    plugin = _text(selector.get('plugin'), firmware_verification.MAX_TEXT)
    if not device_id and not (guids and plugin):
        return None
    return {'device_id': device_id, 'guids': guids, 'plugin': plugin}


def _baseline(raw: Any) -> dict[str, Any] | None:
    """A stored baseline, or None when it cannot be compared safely."""
    if not isinstance(raw, dict) or raw.get('contract_version') != CONTRACT_VERSION:
        return None
    identity = _identity(raw)
    revision = raw.get('revision')
    if identity is None or isinstance(revision, bool) or not isinstance(revision, int) \
            or revision < 1:
        return None
    checksums = sorted(firmware_verification._checksums(raw.get('checksums')))
    if not checksums:
        return None
    return {**identity, 'revision': revision, 'checksums': checksums,
            'version': _text(raw.get('version'), firmware_verification.MAX_TEXT)}


def _locate(identity: dict[str, Any], devices: list[dict[str, Any]]
            ) -> tuple[dict[str, Any] | None, str]:
    return firmware_verification.match_device(identity, devices)


def _actor(value: Any) -> str | None:
    return _text(value, MAX_ACTOR)


def _now(now: float | None) -> float:
    return time.time() if now is None else now


def _evidence(device: dict[str, Any], observed_at: float) -> dict[str, Any]:
    return {
        'device_id': device['device_id'],
        'guids': sorted(device['guids']),
        'plugin': device['plugin'],
        'name': device['name'],
        'version': device['version'],
        'checksums': sorted(device['checksums']),
        'can_verify': 'can-verify' in device['flags'],
        'observed_at': observed_at,
    }


def create_baseline(selector: Any, collection: Any, *, actor: Any,
                    now: float | None = None,
                    max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Approve the current checksums of one device as its baseline.

    Returns ``{'ok': True, 'baseline': ..., 'audit': ...}`` or
    ``{'ok': False, 'error': code}``.
    """
    now = _now(now)
    name = _actor(actor)
    if name is None:
        return _refused('actor_missing')
    identity = _identity(selector)
    if identity is None:
        return _refused('device_selector_invalid')
    devices, observed, reason = _collection(collection, now=now, max_age=max_age)
    if reason:
        return _refused(reason)
    device, method = _locate(identity, devices)
    if device is None:
        return _refused(f'device_{method}')
    if not device['checksums']:
        return _refused('checksum_unavailable')
    evidence = _evidence(device, observed)
    baseline = {
        'contract_version': CONTRACT_VERSION,
        'revision': 1,
        'device_id': evidence['device_id'],
        'guids': evidence['guids'],
        'plugin': evidence['plugin'],
        'version': evidence['version'],
        'checksums': evidence['checksums'],
        'approved_by': name,
        'approved_at': now,
        'evidence_observed_at': observed,
    }
    audit = {'event': CREATED_EVENT, 'actor': name, 'at': now, 'revision': 1,
             'after': evidence, 'authorization': False}
    return {'ok': True, 'baseline': baseline, 'audit': audit, 'authorization': False}


def _refused(error: str) -> dict[str, Any]:
    return {'ok': False, 'error': error, 'authorization': False}


def _result(baseline: dict[str, Any] | None, status: str, reason: str | None, *,
            device: dict[str, Any] | None = None, observed: float | None = None,
            method: str | None = None) -> dict[str, Any]:
    current = _evidence(device, observed) if device is not None else None
    version_changed = bool(
        baseline and current and current['version'] != baseline['version'])
    return {
        'status': status,
        'reason': reason,
        'revision': baseline['revision'] if baseline else None,
        'device_id': baseline['device_id'] if baseline else None,
        'match_method': method,
        'approved_checksums': baseline['checksums'] if baseline else None,
        'approved_version': baseline['version'] if baseline else None,
        'current': current,
        'version_changed': version_changed,
    }


def evaluate_baseline(baseline: Any, collection: Any, *, now: float | None = None,
                      max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Compare one stored baseline with a collection. Never updates the baseline."""
    now = _now(now)
    stored = _baseline(baseline)
    if stored is None:
        return _result(None, 'unknown', 'baseline_invalid')
    devices, observed, reason = _collection(collection, now=now, max_age=max_age)
    if reason:
        return _result(stored, 'unknown', reason)
    device, method = _locate(stored, devices)
    if device is None:
        if method == 'missing':
            return _result(stored, 'missing', 'device_missing', method=method)
        return _result(stored, 'unknown', f'device_{method}', method=method)
    status, reason = compare_checksums(stored['checksums'], device['checksums'])
    return _result(stored, status, reason, device=device, observed=observed,
                   method=method)


def evaluate(baselines: Any, collection: Any, *, now: float | None = None,
             max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Evaluate every baseline against one host collection.

    ``complete`` is true only when every baseline has a ``matches`` or
    ``changed`` result. ``baseline_updated`` and ``authorization`` are always
    false: drift is reported for review and never accepted here.
    """
    now = _now(now)
    if not isinstance(baselines, list):
        baselines = []
    results = [evaluate_baseline(item, collection, now=now, max_age=max_age)
               for item in baselines[:MAX_DEVICES]]
    summary = {status: 0 for status in STATUSES}
    for result in results:
        summary[result['status']] += 1
    return {
        'contract_version': CONTRACT_VERSION,
        'results': results,
        'summary': summary,
        'truncated': len(baselines) > MAX_DEVICES,
        'complete': bool(results) and len(baselines) <= MAX_DEVICES
        and summary['unknown'] == 0 and summary['missing'] == 0,
        'baseline_updated': False,
        'authorization': False,
    }


def reset_baseline(baseline: Any, collection: Any, *, actor: Any, reason: Any,
                   now: float | None = None,
                   max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Replace a baseline with current evidence after an explicit review.

    Only verified, comparable evidence that differs from the baseline can reset
    it. Unchanged, missing or unknown evidence is refused, so a reset is never
    a way to accept evidence that could not be checked.
    """
    now = _now(now)
    name = _actor(actor)
    if name is None:
        return _refused('actor_missing')
    why = _text(reason, MAX_REASON)
    if why is None:
        return _refused('reason_missing')
    stored = _baseline(baseline)
    if stored is None:
        return _refused('baseline_invalid')
    result = evaluate_baseline(baseline, collection, now=now, max_age=max_age)
    if result['status'] == 'matches':
        return _refused('unchanged')
    if result['status'] != 'changed':
        return _refused(result['reason'] or result['status'])
    after = result['current']
    revision = stored['revision'] + 1
    new_baseline = {
        'contract_version': CONTRACT_VERSION,
        'revision': revision,
        'device_id': after['device_id'],
        'guids': after['guids'],
        'plugin': after['plugin'],
        'version': after['version'],
        'checksums': after['checksums'],
        'approved_by': name,
        'approved_at': now,
        'evidence_observed_at': after['observed_at'],
    }
    audit = {
        'event': RESET_EVENT, 'actor': name, 'at': now, 'reason': why,
        'previous_revision': stored['revision'], 'revision': revision,
        'before': {'checksums': stored['checksums'], 'version': stored['version']},
        'after': after, 'version_changed': result['version_changed'],
        'authorization': False,
    }
    return {'ok': True, 'baseline': new_baseline, 'audit': audit, 'authorization': False}
