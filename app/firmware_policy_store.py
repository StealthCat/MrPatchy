"""Persisted firmware policy layers and effective-policy preview (#1962, part of #400).

Administrators save fleet, device-class, host and host-device-class layers.
The pure ``app.firmware_policy`` contract validates and resolves them. The
layers live under one ``Setting`` key with a content revision, as change
freezes do, so this slice adds no table or migration.

Nothing here schedules, dispatches or authorizes a firmware operation. The
preview reports what the contract would decide. Package schedules, maintenance
windows and package approvals are never read and never grant firmware actions.
Unattended authorization stays off unless a layer sets ``unattended.enabled``
to ``true`` explicitly with a bounded, unexpired scope.

Layers apply broadest first, and the narrower scope wins each field:
fleet -> device class -> host -> host and device class. Exclusion is sticky,
and an unattended opt-in counts only on the narrowest matching layer.

Size limits (#2458): every accepted write keeps its complete before and after
documents in one ``Audit.detail`` row, which is a MySQL ``TEXT`` column of at
most 65,535 bytes. The saved layer document is therefore limited to
``MAX_POLICY_BYTES`` (28,000 bytes of audit JSON), so a full replacement of
one maximal document by another still fits. ``audit_detail()`` measures the
exact record before anything is written and rejects a change whose record
would exceed ``AUDIT_DETAIL_MAX_BYTES`` with a field error, never a truncated
audit entry or a database error.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from . import firmware_policy
from .db import Setting

KEY = 'firmware_policy:layers'
MAX_LAYERS = 200
SCOPES = ('fleet', 'device_class', 'host', 'host_device_class')
ORDER = {scope: index for index, scope in enumerate(SCOPES)}
POLICY_FIELDS = ('min_version', 'pin_version', 'approved_channels', 'reboot_rule',
                 'deferred_until', 'exception', 'excluded', 'unattended')
UNATTENDED_FIELDS = ('enabled', 'devices', 'releases', 'actions', 'expires_at')
LAYER_FIELDS = ('scope', 'host_id', 'device_class', 'policy', 'note')
_CLASS = re.compile(r'^[a-z0-9][a-z0-9._:-]{0,63}$')
_HOST = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,35}$')
MALFORMED = 'Saved firmware policy is malformed'
MAX_POLICY_BYTES = 28_000
AUDIT_DETAIL_MAX_BYTES = 65_535


class FieldErrors(ValueError):
    """Validation failure carrying one message per offending field."""

    def __init__(self, errors: list[dict[str, str]]):
        super().__init__('; '.join(f"{e['field']}: {e['message']}" for e in errors))
        self.errors = errors


def _num(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:  # an int beyond float range is invalid (#2423)
        return False


def layer_key(layer: dict[str, Any]) -> str:
    scope = layer['scope']
    if scope == 'fleet':
        return 'fleet'
    if scope == 'device_class':
        return 'class:' + layer['device_class']
    if scope == 'host':
        return 'host:' + layer['host_id']
    return 'host:' + layer['host_id'] + '/class:' + layer['device_class']


def _text_list(value: Any, field: str, errors: list) -> list[str] | None:
    items, problem = firmware_policy._checked_text_list(value)
    if problem:
        errors.append({'field': field, 'message': {
            'malformed_ids': 'must be a list of non-empty strings',
            'overlong_id': f'items must be at most {firmware_policy.MAX_TEXT} characters',
            'too_many_ids': f'at most {firmware_policy.MAX_ITEMS} items are allowed',
        }[problem]})
        return None
    return items


def clean_policy(raw: Any, now: float, prefix: str = 'policy') -> dict[str, Any]:
    """Validate one layer's policy and return its stored form; raises FieldErrors.

    Rejects what the contract would only report as a conflict, so a saved
    layer never carries an unparseable version, an expired exception or a
    non-explicit unattended opt-in.
    """
    errors: list[dict[str, str]] = []
    if not isinstance(raw, dict):
        raise FieldErrors([{'field': prefix, 'message': 'must be an object'}])
    for name in sorted(set(raw) - set(POLICY_FIELDS)):
        errors.append({'field': f'{prefix}.{name}', 'message': 'is not a firmware policy field'})
    out: dict[str, Any] = {}
    parsed = {}
    for name in ('min_version', 'pin_version'):
        value = raw.get(name)
        if value is None:
            continue
        version = firmware_policy.parse_version(value)
        if version is None or len(value) > firmware_policy.MAX_TEXT:
            errors.append({'field': f'{prefix}.{name}',
                           'message': 'must be a dotted numeric version such as 1.2.3'})
            continue
        out[name] = value.strip()
        parsed[name] = version
    if len(parsed) == 2 and parsed['pin_version'] < parsed['min_version']:
        errors.append({'field': f'{prefix}.pin_version', 'message': 'is below min_version'})
    if raw.get('approved_channels') is not None:
        items = _text_list(raw['approved_channels'], f'{prefix}.approved_channels', errors)
        if items is not None:
            out['approved_channels'] = items
    rule = raw.get('reboot_rule')
    if rule is not None:
        if rule not in firmware_policy.REBOOT_RULES:
            errors.append({'field': f'{prefix}.reboot_rule',
                           'message': 'must be one of ' + ', '.join(firmware_policy.REBOOT_RULES)})
        else:
            out['reboot_rule'] = rule
    deferred = raw.get('deferred_until')
    if deferred is not None:
        if not _num(deferred):
            errors.append({'field': f'{prefix}.deferred_until', 'message': 'must be epoch seconds'})
        else:
            out['deferred_until'] = float(deferred)
    exc = raw.get('exception')
    if exc is not None:
        field = f'{prefix}.exception'
        if not isinstance(exc, dict) or set(exc) - {'expires_at', 'reason'}:
            errors.append({'field': field, 'message': 'must be an object with expires_at and reason'})
        else:
            reason = exc.get('reason')
            if not _num(exc.get('expires_at')):
                errors.append({'field': field + '.expires_at', 'message': 'is required as epoch seconds'})
            elif float(exc['expires_at']) <= now:
                errors.append({'field': field + '.expires_at', 'message': 'has already expired'})
            if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > firmware_policy.MAX_TEXT:
                errors.append({'field': field + '.reason',
                               'message': f'is required, at most {firmware_policy.MAX_TEXT} characters'})
            if not any(e['field'].startswith(field) for e in errors):
                out['exception'] = {'expires_at': float(exc['expires_at']), 'reason': reason.strip()}
    excluded = raw.get('excluded')
    if excluded is not None:
        if not isinstance(excluded, bool):
            errors.append({'field': f'{prefix}.excluded', 'message': 'must be true or false'})
        elif excluded:
            out['excluded'] = True
    unattended = raw.get('unattended')
    if unattended is not None:
        field = f'{prefix}.unattended'
        if not isinstance(unattended, dict) or set(unattended) - set(UNATTENDED_FIELDS):
            errors.append({'field': field, 'message': 'must be an object with ' + ', '.join(UNATTENDED_FIELDS)})
        elif not isinstance(unattended.get('enabled'), bool):
            errors.append({'field': field + '.enabled', 'message': 'must be set explicitly to true or false'})
        elif unattended['enabled'] is False:
            # An explicit opt-out is stored: on the narrowest layer it blocks
            # a broader opt-in (which is never inherited anyway).
            out['unattended'] = {'enabled': False}
        else:
            for name in ('devices', 'releases', 'actions'):
                if name not in unattended:
                    errors.append({'field': f'{field}.{name}', 'message': 'is required to bound the opt-in'})
                else:
                    _text_list(unattended[name], f'{field}.{name}', errors)
            actions = unattended.get('actions')
            if isinstance(actions, list) and any(a not in firmware_policy.UNATTENDED_ACTIONS for a in actions):
                errors.append({'field': field + '.actions',
                               'message': 'may only contain ' + ', '.join(firmware_policy.UNATTENDED_ACTIONS)})
            if not _num(unattended.get('expires_at')):
                errors.append({'field': field + '.expires_at', 'message': 'is required as epoch seconds'})
            elif float(unattended['expires_at']) <= now:
                errors.append({'field': field + '.expires_at', 'message': 'has already expired'})
            if not any(e['field'].startswith(field) for e in errors):
                normal = firmware_policy.normalize_unattended(unattended, now)
                if not normal['enabled']:
                    errors.append({'field': field, 'message': 'scope is not bounded: ' + normal['reason']})
                else:
                    out['unattended'] = {key: normal[key] for key in UNATTENDED_FIELDS}
    if errors:
        raise FieldErrors(errors)
    return out


def clean_layers(items: Any, owner: str, now: float, live_host_ids: set[str] | None = None) -> list[dict[str, Any]]:
    """Validate a submitted layer list and return stored rows; raises FieldErrors.

    ``live_host_ids`` is the set of existing, non-deleted servers among those
    named; any other named server is rejected.
    """
    if not isinstance(items, list):
        raise FieldErrors([{'field': 'layers', 'message': 'must be a list'}])
    if len(items) > MAX_LAYERS:
        raise FieldErrors([{'field': 'layers', 'message': f'at most {MAX_LAYERS} layers are allowed'}])
    errors: list[dict[str, str]] = []
    rows, seen = [], set()
    for index, item in enumerate(items):
        at = f'layers[{index}]'
        if not isinstance(item, dict):
            errors.append({'field': at, 'message': 'must be an object'})
            continue
        for name in sorted(set(item) - set(LAYER_FIELDS)):
            errors.append({'field': f'{at}.{name}', 'message': 'is not a layer field'})
        scope = item.get('scope')
        if scope not in SCOPES:
            errors.append({'field': at + '.scope', 'message': 'must be one of ' + ', '.join(SCOPES)})
            continue
        row: dict[str, Any] = {'scope': scope}
        wants_host = scope in ('host', 'host_device_class')
        wants_class = scope in ('device_class', 'host_device_class')
        host_id, device_class = item.get('host_id'), item.get('device_class')
        if wants_host:
            if not isinstance(host_id, str) or not _HOST.match(host_id):
                errors.append({'field': at + '.host_id', 'message': 'is required for this scope'})
            elif live_host_ids is None or host_id not in live_host_ids:
                errors.append({'field': at + '.host_id', 'message': 'is an unknown or deleted server'})
            else:
                row['host_id'] = host_id
        elif host_id is not None:
            errors.append({'field': at + '.host_id', 'message': 'is not allowed for this scope'})
        if wants_class:
            value = device_class.strip().lower() if isinstance(device_class, str) else None
            if not value or not _CLASS.match(value):
                errors.append({'field': at + '.device_class',
                               'message': 'is required: letters, digits and . _ : - (at most 64)'})
            else:
                row['device_class'] = value
        elif device_class is not None:
            errors.append({'field': at + '.device_class', 'message': 'is not allowed for this scope'})
        note = item.get('note', '')
        if not isinstance(note, str) or len(note.strip()) > 200:
            errors.append({'field': at + '.note', 'message': 'must be text of at most 200 characters'})
        elif note.strip():
            row['note'] = note.strip()
        try:
            row['policy'] = clean_policy(item.get('policy'), now, at + '.policy')
        except FieldErrors as error:
            errors.extend(error.errors)
            continue
        if wants_host and 'host_id' not in row or wants_class and 'device_class' not in row:
            continue
        key = layer_key(row)
        if key in seen:
            errors.append({'field': at, 'message': 'duplicates another layer for ' + key})
            continue
        seen.add(key)
        row['owner'] = owner
        rows.append(row)
    if errors:
        raise FieldErrors(errors)
    rows.sort(key=lambda r: (ORDER[r['scope']], r.get('host_id', ''), r.get('device_class', '')))
    size = _json_bytes(rows)
    if size > MAX_POLICY_BYTES:
        raise FieldErrors([{'field': 'layers', 'message': (
            f'the saved policy would be {size} bytes; the limit is {MAX_POLICY_BYTES} bytes so each '
            'change keeps its complete before and after audit record. Use fewer or shorter layers.')}])
    return rows


def _json_bytes(value: Any) -> int:
    """Byte length of ``value`` as the audit record encodes it."""
    return len(json.dumps(value, sort_keys=True).encode())


def audit_detail(actor: str, before: list[dict[str, Any]], after: list[dict[str, Any]], previous_revision: str) -> str:
    """The complete audit record for one write; raises FieldErrors when it cannot be stored whole."""
    detail = json.dumps({'actor': actor, 'before': before, 'after': after,
                         'changes': changes(before, after),
                         'previous_revision': previous_revision}, sort_keys=True)
    size = len(detail.encode())
    if size > AUDIT_DETAIL_MAX_BYTES:
        raise FieldErrors([{'field': 'layers', 'message': (
            f'the audit record for this change would be {size} bytes; the limit is '
            f'{AUDIT_DETAIL_MAX_BYTES} bytes. Save the change in smaller steps.')}])
    return detail


def named_host_ids(items: Any) -> set[str]:
    """Every server ID a submission names, for one existence lookup before clean_layers()."""
    found = set()
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict) and isinstance(item.get('host_id'), str):
            found.add(item['host_id'])
    return found


def load(s) -> list[dict[str, Any]]:
    """Stored layers; raises ValueError when the saved document is malformed."""
    row = s.get(Setting, KEY)
    if not row:
        return []
    value = row.value
    if not isinstance(value, dict) or not isinstance(value.get('layers'), list) or len(value['layers']) > MAX_LAYERS:
        raise ValueError(MALFORMED)
    seen = set()
    for layer in value['layers']:
        if (not isinstance(layer, dict) or layer.get('scope') not in SCOPES
                or not isinstance(layer.get('policy'), dict) or not isinstance(layer.get('owner'), str)):
            raise ValueError(MALFORMED)
        wants_host = layer['scope'] in ('host', 'host_device_class')
        wants_class = layer['scope'] in ('device_class', 'host_device_class')
        if (wants_host != isinstance(layer.get('host_id'), str)
                or wants_class != isinstance(layer.get('device_class'), str)):
            raise ValueError(MALFORMED)
        key = layer_key(layer)
        if key in seen:
            raise ValueError(MALFORMED)
        seen.add(key)
    return value['layers']


def revision(s) -> str:
    row = s.get(Setting, KEY)
    if not row:
        return ''
    return hashlib.sha256(json.dumps(row.value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def changes(before: list[dict[str, Any]], after: list[dict[str, Any]]) -> dict[str, list[str]]:
    """Layer keys added, changed and removed between two stored lists."""
    old = {layer_key(r): r for r in before if isinstance(r, dict) and r.get('scope') in SCOPES}
    new = {layer_key(r): r for r in after}
    return {'added': sorted(set(new) - set(old)), 'removed': sorted(set(old) - set(new)),
            'changed': sorted(k for k in set(new) & set(old) if new[k] != old[k])}


def matching(layers: list[dict[str, Any]], host_id: str, device_class: str | None) -> list[dict[str, Any]]:
    """Layers that apply to this server and device class, broadest first."""
    out = []
    for layer in layers:
        scope = layer['scope']
        if scope in ('host', 'host_device_class') and layer.get('host_id') != host_id:
            continue
        if scope in ('device_class', 'host_device_class') and layer.get('device_class') != device_class:
            continue
        out.append(layer)
    return sorted(out, key=lambda r: ORDER[r['scope']])


def preview(layers: list[dict[str, Any]] | None, host_id: str, device_class: str | None,
            installed_version: str | None, now: float) -> dict[str, Any]:
    """Effective policy for one server and device class, with its inheritance.

    ``layers`` is None when the saved document is malformed: the preview then
    reports a blocking conflict and never authorizes unattended work.
    """
    if layers is None:
        effective = firmware_policy.resolve_effective_policy([], now)
        effective['conflicts'] = ['stored_policy_malformed']
        effective['unattended'] = {'enabled': False, 'reason': 'stored_policy_malformed',
                                   'devices': [], 'actions': [], 'releases': []}
        applied = []
    else:
        applied = matching(layers, host_id, device_class)
        contract_layers = [{**layer['policy'], 'scope': layer_key(layer)} for layer in applied]
        effective = firmware_policy.resolve_effective_policy(contract_layers, now)
    inheritance = [{'layer': layer_key(layer), 'scope': layer['scope'],
                    'fields': sorted(layer['policy']),
                    'won': sorted(field for field, source in effective['sources'].items()
                                  if source == layer_key(layer))}
                   for layer in applied]
    result = {
        'host_id': host_id,
        'device_class': device_class,
        'precedence': list(SCOPES),
        'layers_applied': inheritance,
        'effective': effective,
        'conflicts': effective['conflicts'],
        'unattended_authorized_by_policy': bool(effective['unattended'].get('enabled')),
        'note': ('A preview never schedules or authorizes a firmware operation. Package schedules, '
                 'windows and approvals never grant firmware actions.'),
    }
    if installed_version is not None:
        result['installed_version'] = installed_version
        if layers is None or not applied:
            reason = 'stored_policy_malformed' if layers is None else 'no_policy'
            result['evaluation'] = {'state': 'noncompliant' if layers is None else 'no_policy',
                                    'compliant': False, 'reasons': [reason]}
        else:
            result['evaluation'] = firmware_policy.evaluate_device(effective, installed_version, now)
    return result
