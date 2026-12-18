"""Pure firmware activation verification from fwupd evidence (#2308, part of #399).

Derives the observation that ``firmware_operation.classify_outcome`` reads
from evidence collected after a firmware operation:

- the pre-operation fwupd device record (``fwupdmgr get-devices --json``);
- a post-operation device collection (``fwupdmgr get-devices --json``);
- a post-operation history collection (``fwupdmgr get-history --json``).

fwupd's history database stores one row per device. ``Version`` on a history
device is the version it had before the install, and its single release
carries the installed ``Version``, the payload's SHA-1 ``Checksum`` and the
``UpdateState`` (``FwupdUpdateState``, serialized as the enum integer and
omitted when unknown). ``Modified`` is set in epoch seconds just before the
write begins, on the target's clock.

Only positive, fresh, unambiguous evidence verifies. A missing, failed,
malformed, stale or pre-submission collection, an unreachable or ambiguous
device, and a history row from an earlier install of the same version never
confirm success. After a write began, anything short of verification is
recovery-required through ``classify_outcome``.

This module performs no collection, persistence, transport, scheduling or
execution, and it never authorizes a firmware change.
"""
from __future__ import annotations

import re
import time
from typing import Any

from . import firmware_operation

CONTRACT_VERSION = 1
MAX_DEVICES = 512
MAX_GUIDS = 32
MAX_FLAGS = 64
MAX_CHECKSUMS = 8
MAX_TEXT = 256
MAX_ERROR = 512
DEFAULT_MAX_AGE = 24 * 3600

# fwupd ``FwupdUpdateState`` (libfwupd/fwupd-enums.h), in enum order.
UPDATE_STATES = ('unknown', 'pending', 'success', 'failed', 'needs-reboot',
                 'failed-transient')
PENDING_HISTORY_STATES = frozenset({'pending', 'needs-reboot'})
FAILED_HISTORY_STATES = frozenset({'failed', 'failed-transient'})
# The device flag that means staged firmware still needs an explicit
# ``fwupdmgr activate``. ``needs-reboot`` and ``needs-shutdown`` are not used:
# fwupd documents them as how a device applies firmware, and UEFI capsule
# devices carry ``needs-reboot`` permanently. A reboot still pending for this
# install shows as the history ``UpdateState`` ``needs-reboot`` instead.
PENDING_DEVICE_FLAGS = frozenset({'needs-activation'})
# fwupd records SHA-1 in history; SHA-256 is accepted where a source has it.
_CHECKSUM = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})')


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    """Stripped text, or None when absent or overlong.

    Overlong values are never truncated: two distinct values sharing a prefix
    must not match the same device or verify as the same version.
    """
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > limit:
        return None
    return value


def _string_set(value: Any, limit: int) -> frozenset[str]:
    if not isinstance(value, list):
        return frozenset()
    out = set()
    for item in value[:limit]:
        text = _text(item)
        if text:
            out.add(text.lower())
    return frozenset(out)


def _checksums(value: Any) -> frozenset[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or len(value) > MAX_CHECKSUMS:
        return frozenset()
    if any(not isinstance(c, str) or not _CHECKSUM.fullmatch(c.lower()) for c in value):
        return frozenset()
    checksums = _string_set(value, MAX_CHECKSUMS)
    return checksums if _consistent_checksums(checksums) else frozenset()


def _consistent_checksums(checksums):
    # A matching legacy digest must not mask two conflicting SHA-256 values.
    return len({len(c) for c in checksums}) == len(checksums)


def update_state(value: Any) -> str | None:
    """Return the fwupd update-state name, or None when absent or unknown."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value < len(UPDATE_STATES):
        return UPDATE_STATES[value]
    if isinstance(value, str) and value.strip().lower() in UPDATE_STATES:
        return value.strip().lower()
    return None


def _device(raw: Any) -> dict[str, Any] | None:
    """The identity and state fields of one fwupd device object."""
    if not isinstance(raw, dict):
        return None
    for key, bound in (('Guid', MAX_GUIDS), ('Flags', MAX_FLAGS)):
        if key in raw:
            values = raw[key]
            if not isinstance(values, list) or len(values) > bound or any(not _text(v) for v in values):
                return None
    for key in ('DeviceId', 'Plugin'):
        if raw.get(key) is not None and not _text(raw[key]):
            return None
    device_id = _text(raw.get('DeviceId'))
    guids = _string_set(raw.get('Guid'), MAX_GUIDS)
    if not device_id and not guids:
        return None
    return {
        'device_id': device_id,
        'guids': guids,
        'plugin': _text(raw.get('Plugin')),
        'name': _text(raw.get('Name')),
        'version': _text(raw.get('Version')),
        'flags': _string_set(raw.get('Flags'), MAX_FLAGS),
    }


def _history_entry(raw: Any) -> dict[str, Any] | None:
    device = _device(raw)
    if device is None:
        return None
    releases = raw.get('Releases')
    release = releases[0] if isinstance(releases, list) and len(releases) == 1 else None
    if not isinstance(release, dict):
        release = {}
    modified = raw.get('Modified')
    if isinstance(modified, bool) or not isinstance(modified, int) or modified <= 0:
        modified = None
    return {
        **device,
        'update_state': update_state(raw.get('UpdateState', 0)),
        'update_error': _text(raw.get('UpdateError'), MAX_ERROR),
        'error_reported': raw.get('UpdateError') not in (None, ''),
        'modified': modified,
        'release_version': _text(release.get('Version')),
        'release_checksums': _checksums(release.get('Checksum')),
    }


def _collection(result: Any, *, submitted_at: float, now: float,
                max_age: int) -> tuple[list[Any] | None, str | None]:
    """Return the raw device list of a usable collection, or a reason code.

    ``result`` keys: ``exit_code`` (``0`` only), ``devices`` (the parsed
    ``--json`` payload) and ``observed_at`` (epoch seconds).
    """
    if not isinstance(result, dict):
        return None, 'missing'
    exit_code = result.get('exit_code')
    if isinstance(exit_code, bool) or exit_code != 0:
        return None, 'failed'
    observed = result.get('observed_at')
    if type(observed) not in (int, float) or not 0 < observed < 2**63:
        return None, 'time_unknown'
    if observed < submitted_at:
        return None, 'predates_submission'
    if not 0 <= now - observed <= max_age:
        return None, 'stale'
    payload = result.get('devices')
    if not isinstance(payload, dict) or not isinstance(payload.get('Devices'), list):
        return None, 'malformed'
    rows = payload['Devices']
    if len(rows) > MAX_DEVICES:
        return None, 'output_limit'
    if any(_device(row) is None for row in rows):
        return None, 'malformed'
    return rows, None


def _same_device(before: dict[str, Any], candidate: dict[str, Any]) -> bool:
    """A different native ID is the same device only on a shared GUID and plugin."""
    return bool(before['guids'] & candidate['guids'] and before['plugin']
                and before['plugin'] == candidate['plugin'])


def _conflicts(a, b):
    return bool((a['plugin'] and b['plugin'] and a['plugin'] != b['plugin'])
                or (a['guids'] and b['guids'] and a['guids'].isdisjoint(b['guids'])))


def match_device(before: dict[str, Any], candidates: list[dict[str, Any]]
                 ) -> tuple[dict[str, Any] | None, str]:
    """Return ``(device, method)``; method is device_id, guid, conflict, ambiguous or missing.

    The native ID is tried first. When it changed, for example in bootloader
    mode or after a re-enumeration, exactly one device sharing a GUID and the
    plugin may stand in for it. Two or more candidates are ambiguous, and an
    approval is never transferred to an arbitrary device.
    """
    if before.get('device_id'):
        by_id = [c for c in candidates if c['device_id'] == before['device_id']]
        if len(by_id) == 1:
            if _conflicts(before, by_id[0]):
                return None, 'conflict'
            return by_id[0], 'device_id'
        if len(by_id) > 1:
            return None, 'ambiguous'
    by_guid = [c for c in candidates if _same_device(before, c)]
    if len(by_guid) == 1:
        return by_guid[0], 'guid'
    return None, 'ambiguous' if by_guid else 'missing'


def _public(record: dict[str, Any] | None) -> dict[str, Any] | None:
    if record is None:
        return None
    return {key: sorted(value) if isinstance(value, frozenset) else value
            for key, value in record.items()}


def _operation(operation: Any) -> tuple[dict[str, Any] | None, list[str]]:
    if not isinstance(operation, dict):
        return None, ['operation_malformed']
    errors = []
    expected = _text(operation.get('expected_version'))
    if expected is None:
        errors.append('expected_version_missing')
    checksums = _checksums(operation.get('artifact_checksums'))
    if not checksums:
        errors.append('artifact_checksum_missing')
    submitted = operation.get('submitted_at')
    if type(submitted) not in (int, float) or not 0 < submitted < 2**63:
        errors.append('submitted_at_missing')
    write_started = operation.get('write_started')
    if not isinstance(write_started, bool):
        errors.append('write_started_unknown')
        write_started = None
    return {
        'expected_version': expected,
        'artifact_checksums': checksums,
        'submitted_at': submitted,
        'write_started': write_started,
        'receipt_valid': operation.get('receipt_valid') is True,
    }, errors


def verify_activation(operation: Any, before: Any, after: Any, history: Any, *,
                      now: float | None = None,
                      max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Return the verified outcome of one firmware operation with its evidence.

    ``operation`` keys: ``expected_version``, ``artifact_checksums`` (hex
    SHA-1 or SHA-256), ``submitted_at`` (epoch seconds on the target's clock,
    from the target-side receipt), ``write_started`` (bool) and
    ``receipt_valid`` (bool, from the durable receipt a later slice persists).
    ``before`` is the raw fwupd device object approved for the operation.
    ``after`` and ``history`` are collection results (see ``_collection``).

    Returns ``{'outcome', 'observation', 'reasons', 'evidence'}``.
    ``outcome`` comes from ``firmware_operation.classify_outcome``.
    """
    now = time.time() if now is None else now
    op, reasons = _operation(operation)
    if op is None:
        observation = {'receipt_valid': False, 'write_started': True}
        return {'outcome': firmware_operation.classify_outcome(observation),
                'observation': observation, 'reasons': reasons,
                'evidence': {'before': None, 'after': None, 'history': None,
                             'after_match': None, 'history_match': None}}
    submitted = op['submitted_at'] if 'submitted_at_missing' not in reasons else float('inf')
    before_device = _device(before)
    if before_device is None:
        reasons.append('before_device_malformed')

    after_device, after_match = None, None
    after_flags: frozenset[str] = frozenset()
    raw_after, problem = _collection(after, submitted_at=submitted, now=now, max_age=max_age)
    if problem:
        reasons.append(f'after_collection_{problem}')
    elif before_device is not None:
        candidates = [d for d in (_device(x) for x in raw_after) if d]
        after_device, after_match = match_device(before_device, candidates)
        if after_device is None:
            reasons.append(f'after_device_{after_match}')
        else:
            after_flags = after_device['flags']
            if 'unreachable' in after_flags:
                reasons.append('after_device_unreachable')

    entry, history_match = None, None
    raw_history, problem = _collection(history, submitted_at=submitted, now=now, max_age=max_age)
    if problem:
        reasons.append(f'history_collection_{problem}')
    elif before_device is not None:
        entries = [e for e in (_history_entry(x) for x in raw_history) if e]
        ids = {before_device['device_id']}
        if after_device is not None:
            ids.add(after_device['device_id'])
        ids.discard(None)
        for_device = [e for e in entries
                      if e['device_id'] in ids or _same_device(before_device, e)]
        # Only a row written by this install counts; an earlier install of
        # the same version is not evidence for this one.
        current = [e for e in for_device
                   if e['modified'] is not None and e['modified'] >= submitted]
        if any(e['modified'] is None for e in for_device):
            history_match = 'ambiguous'
            reasons.append('history_time_unknown')
        elif len(current) == 1:
            entry, history_match = current[0], 'current'
        elif current:
            history_match = 'ambiguous'
            reasons.append('history_ambiguous')
        else:
            history_match = 'missing'
            reasons.append('history_entry_missing' if not for_device
                           else 'history_entry_predates_submission')

    history_confirms = False
    history_pending = False
    if entry is not None:
        state = entry['update_state']
        if _conflicts(before_device, entry) or (after_device and _conflicts(after_device, entry)):
            reasons.append('history_identity_conflict')
        elif entry['modified'] > history['observed_at']:
            reasons.append('history_timestamp_conflict')
        elif state in PENDING_HISTORY_STATES:
            history_pending = True
            reasons.append(f'history_{state}')
        elif state in FAILED_HISTORY_STATES:
            reasons.append(f'history_{state}')
        elif state != 'success':
            reasons.append('history_state_unknown')
        elif entry['error_reported']:
            reasons.append('history_error_reported')
        elif not before_device['version'] or entry['version'] != before_device['version']:
            reasons.append('history_previous_version_mismatch')
        elif entry['release_version'] != op['expected_version']:
            reasons.append('history_version_mismatch')
        elif (not entry['release_checksums'] & op['artifact_checksums']
              or not _consistent_checksums(entry['release_checksums'] | op['artifact_checksums'])):
            reasons.append('history_checksum_mismatch')
        else:
            # A device read preceding the confirmed write cannot prove activation,
            # even on a reinstall where the version string already matched.
            if after_device and entry['modified'] > after['observed_at']:
                reasons.append('device_read_predates_write')
            else:
                history_confirms = True

    device_pending = sorted(after_flags & PENDING_DEVICE_FLAGS)
    for flag in device_pending:
        reasons.append(f'after_device_{flag}')
    running = after_device['version'] if after_device is not None else None
    if after_device is not None and running != op['expected_version'] and not (
            history_pending or device_pending):
        reasons.append('running_version_mismatch')

    observation = {
        'receipt_valid': op['receipt_valid'],
        'write_started': op['write_started'],
        'device_present': after_device is not None and 'unreachable' not in after_flags,
        'activation_pending': bool(history_pending or device_pending),
        'expected_version': op['expected_version'],
        'running_version': running,
        'history_confirms': history_confirms,
    }
    if not op['receipt_valid']:
        reasons.append('receipt_missing_or_malformed')
    outcome = firmware_operation.classify_outcome(observation)
    return {
        'outcome': outcome,
        'observation': observation,
        'reasons': sorted(set(reasons)),
        'evidence': {
            'before': _public(before_device),
            'after': _public(after_device),
            'history': _public(entry),
            'after_match': after_match,
            'history_match': history_match,
        },
    }
