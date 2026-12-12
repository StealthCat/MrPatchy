"""Pure ticket/SIEM field-mapping contract (#2462, part of #337).

Describes how one durable outbox alert becomes the payload a ticketing or SIEM
receiver expects. An administrator mapping names each receiver field and says
where its value comes from: an allowlisted alert field or a bounded literal
string. Rendering always carries the stable event ID that webhook delivery
already sends, so retries and a later switch to mapped delivery cannot create
duplicate remote records, plus a fixed origin marker that no mapping can
override, so an inbound adapter can drop Mr Patchy's own events.

This module performs no storage, delivery, network access or authorization,
and never reads settings or secrets. Invalid input fails closed: a rejected
mapping or alert yields no payload, and reasons never echo submitted values.
"""
from __future__ import annotations

import datetime
import hashlib
import math
import re
from typing import Any

CONTRACT_VERSION = 1
MAX_FIELDS = 32
MAX_LITERAL_LENGTH = 256
MAX_MESSAGE_LENGTH = 4000
MAX_ALERT_ID_LENGTH = 64
MAX_HOST_ID_LENGTH = 36
MAX_KIND_LENGTH = 40
# Latest instant datetime can represent (9999-12-31T23:59:59Z).
MAX_TIMESTAMP = 253402300799

ORIGIN_FIELD = 'x_mr_patchy_origin'
ORIGIN_VALUE = 'mr-patchy-alert-outbox'
REQUIRED_SOURCE = 'event_id'
# Alert fields a mapping may read. Delivery configuration (URL, token, SMTP
# password), raw evidence and attempt/error bookkeeping are never sources.
SOURCES = ('event_id', 'alert_id', 'host_id', 'kind', 'message', 'created', 'created_iso')

_TARGET = re.compile(r'[A-Za-z][A-Za-z0-9_.-]{0,63}')


def event_id(alert_id: str, created: float) -> str:
    """Stable event ID; identical to the one webhook delivery has always sent."""
    return hashlib.sha256((alert_id + str(created)).encode()).hexdigest()


def validate_mapping(mapping: Any) -> dict[str, Any]:
    """Validate an administrator mapping. Any bad entry rejects the whole list.

    Each entry is ``{'target': name, 'source': <allowlisted field>}`` or
    ``{'target': name, 'literal': <string>}``.
    """
    if not isinstance(mapping, (list, tuple)):
        return {'ok': False, 'fields': [], 'reasons': ['not_a_list']}
    reasons: list[str] = []
    if not mapping:
        reasons.append('empty')
    if len(mapping) > MAX_FIELDS:
        reasons.append('too_many_fields')
    fields: list[dict[str, str]] = []
    targets: set[str] = set()
    for index, entry in enumerate(mapping[:MAX_FIELDS + 1]):
        reason = _entry_problem(entry)
        if reason:
            reasons.append(f'{index}:{reason}')
            continue
        target = entry['target']
        if target in targets:
            reasons.append(f'{index}:duplicate_target')
            continue
        targets.add(target)
        if 'source' in entry:
            fields.append({'target': target, 'source': entry['source']})
        else:
            fields.append({'target': target, 'literal': entry['literal']})
    if not reasons and not any(field.get('source') == REQUIRED_SOURCE for field in fields):
        reasons.append('missing_event_id')
    if reasons:
        return {'ok': False, 'fields': [], 'reasons': reasons}
    return {'ok': True, 'fields': fields, 'reasons': []}


def _entry_problem(entry: Any) -> str | None:
    if not isinstance(entry, dict):
        return 'not_an_object'
    keys = set(entry)
    if keys not in ({'target', 'source'}, {'target', 'literal'}):
        return 'invalid_keys'
    target = entry['target']
    if not isinstance(target, str) or not _TARGET.fullmatch(target):
        return 'invalid_target'
    if target.casefold() == ORIGIN_FIELD:
        return 'reserved_target'
    if 'source' in entry:
        if not isinstance(entry['source'], str) or entry['source'] not in SOURCES:
            return 'unknown_source'
        return None
    literal = entry['literal']
    if not isinstance(literal, str):
        return 'invalid_literal'
    if len(literal) > MAX_LITERAL_LENGTH:
        return 'literal_too_long'
    if any(ord(char) < 32 or ord(char) == 127 for char in literal):
        return 'literal_control_character'
    return None


def _alert_values(alert: Any) -> dict[str, Any] | None:
    if not isinstance(alert, dict):
        return None
    alert_id, host_id, kind, message, created = (
        alert.get('id'), alert.get('host_id'), alert.get('kind'), alert.get('message'), alert.get('created'))
    if not isinstance(alert_id, str) or not alert_id or len(alert_id) > MAX_ALERT_ID_LENGTH:
        return None
    if not isinstance(host_id, str) or len(host_id) > MAX_HOST_ID_LENGTH:
        return None
    if not isinstance(kind, str) or not kind or len(kind) > MAX_KIND_LENGTH:
        return None
    if not isinstance(message, str):
        return None
    if isinstance(created, bool) or not isinstance(created, (int, float)):
        return None
    try:
        created_float = float(created)
    except OverflowError:
        return None
    if not math.isfinite(created_float) or not 0 <= created_float <= MAX_TIMESTAMP:
        return None
    # Platform time libraries can reject valid UTC timestamps near year 9999.
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)
    created_iso = (epoch + datetime.timedelta(seconds=created_float)).isoformat().replace('+00:00', 'Z')
    return {
        # Delivery stores ``created`` as a float column, so hash its float form.
        'event_id': event_id(alert_id, created_float),
        'alert_id': alert_id,
        'host_id': host_id,
        'kind': kind,
        'message': message[:MAX_MESSAGE_LENGTH],
        'created': created_float,
        'created_iso': created_iso,
    }


def render(mapping: Any, alert: Any) -> dict[str, Any]:
    """Render one alert through a mapping. Returns ``{'ok', 'payload', 'event_id', 'reasons'}``."""
    checked = validate_mapping(mapping)
    if not checked['ok']:
        return {'ok': False, 'payload': None, 'event_id': None, 'reasons': ['invalid_mapping']}
    values = _alert_values(alert)
    if values is None:
        return {'ok': False, 'payload': None, 'event_id': None, 'reasons': ['invalid_alert']}
    payload: dict[str, Any] = {}
    for field in checked['fields']:
        payload[field['target']] = values[field['source']] if 'source' in field else field['literal']
    payload[ORIGIN_FIELD] = ORIGIN_VALUE
    return {'ok': True, 'payload': payload, 'event_id': values['event_id'], 'reasons': []}


def is_own_event(payload: Any) -> bool:
    """True when an inbound payload carries Mr Patchy's origin marker (drop it to avoid loops)."""
    if not isinstance(payload, dict):
        return False
    return any(isinstance(key, str) and key.casefold() == ORIGIN_FIELD and value == ORIGIN_VALUE
               for key, value in payload.items())
