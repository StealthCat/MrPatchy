"""Pure fwupd BIOS/UEFI settings inventory contract (#2318, part of #401).

Normalizes one passive ``fwupdmgr get-bios-settings --json`` collection into
the typed setting records that ``firmware_bios_settings`` already redacts,
diffs and binds. fwupd prints ``{"BiosSettings": [...]}``; each entry carries
``Name`` (the native attribute name ``set-bios-setting`` accepts),
``BiosSettingId``, ``BiosSettingType`` (1 enumeration, 2 integer, 3 string),
``BiosSettingCurrentValue`` (always a string), ``BiosSettingReadOnly``,
``BiosSettingPossibleValues`` for enumerations and ``BiosSettingLowerBound`` /
``BiosSettingUpperBound`` (value range for integers, length range for strings).

The contract fails closed. Only a fresh, successful, non-empty collection
yields settings. Sensitive settings keep no value at all. ``locked`` means the
setting is not eligible for a change preview: fwupd reports it read-only, its
read-only flag is missing, or its evidence is malformed or unsupported.
fwupd's ``pending_reboot`` attribute becomes a host-level ``reboot_pending``
value; fwupd exposes no per-setting pending value, so none is reported. More
than one ``pending_reboot`` entry that disagrees or does not parse makes it
unknown. A ``BiosSettings`` entry that is not an object or has no usable
``Name`` is counted in ``malformed_entries`` and disclosed in ``reason``; it
never disappears silently.

This module performs no collection, persistence or BIOS change and never
authorizes one.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

from .firmware_bios_settings import SECRET_NAME

CONTRACT_VERSION = 1
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_SETTINGS = 512
MAX_POSSIBLE_VALUES = 128
MAX_TEXT = 256
MAX_VALUE = 1024
DEFAULT_MAX_AGE = 7 * 24 * 3600
PENDING_REBOOT = 'pending_reboot'

DISCLAIMER = (
    'BIOS settings are what the firmware exposes to fwupd through the kernel. '
    'A setting that is absent here is not known to be unset, and pending values '
    'are not reported per setting.'
)
COLLECTION_STATUSES = (
    'reported', 'stale', 'unsupported', 'missing_tool', 'permission_denied',
    'empty_output', 'invalid_output', 'too_large', 'collection_failed',
)
SETTING_REASONS = (
    'read_only', 'read_only_unknown', 'unsupported_type', 'malformed_value',
    'malformed_bounds', 'current_out_of_range', 'current_not_allowed',
    'no_possible_values', 'duplicate_id', 'sensitive',
)
_KINDS = {1: 'enumeration', 2: 'integer', 3: 'string'}
_INTEGER = re.compile(r'^(?:0x[0-9a-fA-F]+|[0-9]+)\n?$')
_UNSUPPORTED_MARKERS = (
    "doesn't support firmware settings", 'does not support firmware settings',
)
_PERMISSION_MARKERS = (
    'permission denied', 'not authorized', 'not authorised', 'authentication is required',
    'polkit', 'operation not permitted', 'access denied',
)


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _uint(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def parse_integer(value: Any) -> int | None:
    """Parse an integer setting value as fwupd does (decimal or ``0x`` hex)."""
    if not isinstance(value, str) or len(value) > 32 or not _INTEGER.match(value):
        return None
    text = value.rstrip('\n')
    return int(text, 16) if text.startswith('0x') else int(text, 10)


def is_sensitive(raw: dict[str, Any]) -> bool:
    """True when any identifier of the setting names a secret-bearing value."""
    for key in ('Name', 'BiosSettingId', 'AppstreamId'):
        value = raw.get(key)
        if isinstance(value, str) and SECRET_NAME.search(value):
            return True
    return False


def normalize_setting(raw: Any) -> dict[str, Any] | None:
    """Return one typed setting record, or None when it has no usable name."""
    if not isinstance(raw, dict):
        return None
    name = _text(raw.get('Name'))
    if name is None:
        return None
    kind = raw.get('BiosSettingType')
    kind = _KINDS.get(kind) if isinstance(kind, int) and not isinstance(kind, bool) else None
    record: dict[str, Any] = {
        'id': name,
        'setting_id': _text(raw.get('BiosSettingId')),
        'appstream_id': _text(raw.get('AppstreamId')),
        'description': _text(raw.get('Description')),
        'type': kind or 'unknown',
        'read_only': None,
        'locked': False,
        'sensitive': is_sensitive(raw),
        'reasons': [],
    }
    reasons: list[str] = record['reasons']
    read_only = raw.get('BiosSettingReadOnly')
    if isinstance(read_only, bool):
        record['read_only'] = read_only
        if read_only:
            reasons.append('read_only')
    else:
        reasons.append('read_only_unknown')
    if kind is None:
        reasons.append('unsupported_type')
    if record['sensitive']:
        # No value, possible value or hash of either leaves this function.
        reasons.append('sensitive')
        record['redacted'] = True
        record['locked'] = True
        return record
    current = raw.get('BiosSettingCurrentValue')
    if not isinstance(current, str) or len(current) > MAX_VALUE:
        current = None
    if kind == 'integer':
        lower, upper = _uint(raw.get('BiosSettingLowerBound')), _uint(raw.get('BiosSettingUpperBound'))
        if lower is None or upper is None or lower > upper:
            reasons.append('malformed_bounds')
        else:
            record.update(min=lower, max=upper)
            step = _uint(raw.get('BiosSettingScalarIncrement'))
            if step:
                record['step'] = step
        parsed = parse_integer(current)
        if parsed is None:
            reasons.append('malformed_value')
        else:
            record['current'] = parsed
            if 'min' in record and not record['min'] <= parsed <= record['max']:
                reasons.append('current_out_of_range')
    elif kind == 'enumeration':
        values = raw.get('BiosSettingPossibleValues')
        allowed = None
        if isinstance(values, list) and len(values) <= MAX_POSSIBLE_VALUES and all(
                isinstance(v, str) and 0 < len(v) <= MAX_VALUE for v in values):
            allowed = list(dict.fromkeys(values))
        if not allowed:
            reasons.append('no_possible_values' if values in (None, []) else 'malformed_bounds')
        else:
            record['allowed'] = allowed
        if current is None:
            reasons.append('malformed_value')
        else:
            record['current'] = current
            if allowed and current not in allowed:
                reasons.append('current_not_allowed')
    elif kind == 'string':
        lower, upper = _uint(raw.get('BiosSettingLowerBound')), _uint(raw.get('BiosSettingUpperBound'))
        if lower is None or upper is None or lower > upper:
            reasons.append('malformed_bounds')
        else:
            record.update(min_length=lower, max_length=upper)
        if current is None:
            reasons.append('malformed_value')
        else:
            record['current'] = current
            if 'min_length' in record and not lower <= len(current) <= upper:
                reasons.append('current_out_of_range')
    record['locked'] = bool(set(reasons) - {'current_not_allowed', 'current_out_of_range'})
    return record


def _pending_reboot(raw: dict[str, Any]) -> bool | None:
    value = raw.get('BiosSettingCurrentValue')
    if isinstance(value, str):
        value = value.strip()
        if value in ('0', '1'):
            return value == '1'
    return None


def _reboot_state(values: list[bool | None]) -> tuple[bool | None, bool]:
    """Combine every ``pending_reboot`` entry: ``(value, conflicting)``.

    No entry is unknown, and one entry keeps its own value (``None`` when it
    does not parse). With more than one entry, matching parseable values keep
    their value; any unparseable entry, or entries that disagree, are unknown
    and conflicting: a conflict must never lower the reported state to ``False``.
    """
    if not values:
        return None, False
    if len(values) == 1:
        return values[0], False
    if None not in values and len(set(values)) == 1:
        return values[0], False
    return None, True


def summarize(settings: list[dict[str, Any]], malformed_entries: int = 0) -> dict[str, Any]:
    reasons = {reason: 0 for reason in SETTING_REASONS}
    for setting in settings:
        for reason in setting['reasons']:
            reasons[reason] += 1
    return {'total': len(settings), 'locked': sum(1 for s in settings if s['locked']),
            'sensitive': sum(1 for s in settings if s['sensitive']), 'reasons': reasons,
            'malformed_entries': malformed_entries, 'disclaimer': DISCLAIMER}


def _empty(status: str, reason: str, base: dict[str, Any], *, malformed_entries: int = 0,
           reboot_pending_conflict: bool = False, **extra: Any) -> dict[str, Any]:
    return {**base, 'status': status, 'reason': reason, 'settings': [],
            'reboot_pending': None, 'reboot_pending_conflict': reboot_pending_conflict,
            'truncated': False, 'malformed_entries': malformed_entries,
            'summary': summarize([], malformed_entries), **extra}


def _evidence_gaps(malformed: int, conflict: bool) -> str | None:
    gaps = []
    if malformed:
        gaps.append(f'{malformed} malformed BIOS settings '
                    f"{'entry was' if malformed == 1 else 'entries were'} not reported")
    if conflict:
        gaps.append('pending_reboot entries conflict or do not parse')
    return '; '.join(gaps) or None


def classify_collection(result: Any, *, now: float | None = None,
                        max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Classify one passive ``fwupdmgr get-bios-settings --json`` collection.

    ``result`` keys match ``firmware_hsi.classify_collection``: ``tool_present``,
    ``exit_code`` (anything but ``0`` is a failed collection),
    ``permission_denied``, ``output`` (str or bytes), ``observed_at`` (epoch
    seconds) and ``error``.

    Returns ``{'contract_version', 'status', 'reason', 'observed_at',
    'settings', 'reboot_pending', 'reboot_pending_conflict', 'truncated',
    'malformed_entries', 'summary', 'authorization'}``. Only ``reported``
    carries settings; ``stale`` reports how many it withheld. A ``reported``
    collection with malformed entries or conflicting ``pending_reboot``
    evidence keeps its valid settings and names the gap in ``reason``.
    """
    now = time.time() if now is None else now
    base: dict[str, Any] = {'contract_version': CONTRACT_VERSION, 'observed_at': None,
                            'authorization': False}
    if not isinstance(result, dict):
        return _empty('collection_failed', 'invalid result', base)
    observed = result.get('observed_at')
    if isinstance(observed, (int, float)) and not isinstance(observed, bool):
        base['observed_at'] = observed
    else:
        observed = None
    if result.get('tool_present') is False:
        return _empty('missing_tool', 'fwupdmgr is not installed', base)
    error = _text(result.get('error'))
    lowered = (error or '').lower()
    if result.get('permission_denied') is True or any(m in lowered for m in _PERMISSION_MARKERS):
        return _empty('permission_denied', 'BIOS settings query was not permitted', base)
    exit_code = result.get('exit_code')
    if isinstance(exit_code, bool) or exit_code != 0:
        if any(m in lowered for m in _UNSUPPORTED_MARKERS):
            return _empty('unsupported', 'fwupd reports no firmware settings support', base)
        reason = error or ('collection exit status missing' if exit_code is None
                           else 'collection exited unsuccessfully')
        return _empty('collection_failed', reason, base)
    output = result.get('output')
    if isinstance(output, (bytes, bytearray)):
        if len(output) > MAX_OUTPUT_BYTES:
            return _empty('too_large', 'BIOS settings output exceeds the size limit', base)
        try:
            output = bytes(output).decode('utf-8')
        except UnicodeDecodeError:
            return _empty('invalid_output', 'BIOS settings output is not UTF-8', base)
    if output is not None and not isinstance(output, str):
        return _empty('invalid_output', 'BIOS settings output has an unexpected type', base)
    if output is not None and len(output.encode('utf-8')) > MAX_OUTPUT_BYTES:
        return _empty('too_large', 'BIOS settings output exceeds the size limit', base)
    if output is None or not output.strip():
        return _empty('empty_output', 'fwupdmgr returned no BIOS settings output', base)
    try:
        payload = json.loads(output)
    except (ValueError, RecursionError):
        return _empty('invalid_output', 'BIOS settings output is not valid JSON', base)
    raw_settings = payload.get('BiosSettings') if isinstance(payload, dict) else None
    if not isinstance(raw_settings, list):
        return _empty('invalid_output', 'BiosSettings list missing or malformed', base)
    if not raw_settings:
        return _empty('unsupported', 'fwupd reports no firmware settings', base)
    reboot_values: list[bool | None] = []
    malformed = 0
    settings: list[dict[str, Any]] = []
    for raw in raw_settings[:MAX_SETTINGS]:
        if isinstance(raw, dict) and _text(raw.get('Name')) == PENDING_REBOOT:
            reboot_values.append(_pending_reboot(raw))
            continue
        record = normalize_setting(raw)
        if record is None:
            malformed += 1
        else:
            settings.append(record)
    reboot_pending, conflict = _reboot_state(reboot_values)
    gaps = _evidence_gaps(malformed, conflict)
    gap_extra = {'malformed_entries': malformed, 'reboot_pending_conflict': conflict}
    counts: dict[str, int] = {}
    for setting in settings:
        counts[setting['id']] = counts.get(setting['id'], 0) + 1
    for setting in settings:
        if counts[setting['id']] > 1:
            # Either copy could be the real one: keep neither value.
            for key in ('current', 'allowed', 'min', 'max', 'step', 'min_length', 'max_length'):
                setting.pop(key, None)
            setting['reasons'].append('duplicate_id')
            setting['locked'] = True
    truncated = len(raw_settings) > MAX_SETTINGS
    if not settings:
        reason = 'no usable BIOS settings reported'
        return _empty('empty_output', f'{reason}; {gaps}' if gaps else reason, base,
                      truncated=truncated, reboot_pending=reboot_pending, **gap_extra)
    fresh = observed is not None and 0 <= now - observed <= max_age
    if not fresh:
        return _empty('stale', 'BIOS settings evidence is stale or has no collection time',
                      base, truncated=truncated, withheld=len(settings), **gap_extra)
    settings.sort(key=lambda s: s['id'])
    return {**base, 'status': 'reported', 'reason': gaps, 'settings': settings,
            'reboot_pending': reboot_pending, 'reboot_pending_conflict': conflict,
            'truncated': truncated, 'malformed_entries': malformed,
            'summary': summarize(settings, malformed)}
