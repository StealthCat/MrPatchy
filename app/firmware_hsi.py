"""Pure fwupd host security (HSI) attribute contract (#1963, part of #401).

Normalizes ``fwupdmgr security --json`` output into typed attribute records and
classifies each attribute without ever treating a missing tool, empty output,
malformed JSON, a permission failure or stale evidence as a pass.

fwupd 1.7 wraps attributes in ``HostSecurityAttributes``; 1.8 and later use
``SecurityAttributes``. Both are accepted. The JSON carries no overall HSI
string, so a collector supplies it (and the fwupd version) alongside the
output. Unknown fields are ignored.

This module performs no collection, persistence, CVE mapping, security fix,
undo or BIOS change, and never authorizes one.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any

CONTRACT_VERSION = 1
MAX_OUTPUT_BYTES = 1024 * 1024
MAX_ATTRIBUTES = 256
MAX_FLAGS = 32
MAX_TEXT = 256
MAX_HSI_LEVEL = 5
DEFAULT_MAX_AGE = 7 * 24 * 3600

DISCLAIMER = (
    'An HSI score summarizes platform firmware protections reported by fwupd. '
    'It is not proof that a host is clean, uncompromised or attested.'
)

ATTRIBUTE_STATUSES = (
    'passed', 'failed', 'not_applicable', 'unsupported', 'unknown', 'stale',
)
COLLECTION_STATUSES = (
    'reported', 'stale', 'missing_tool', 'permission_denied', 'empty_output',
    'invalid_output', 'too_large', 'collection_failed',
)

ATTRIBUTE_KEYS = ('SecurityAttributes', 'HostSecurityAttributes')

# HsiResult values fwupd emits for a known measurement. An absent value is
# fwupd's "unknown" result; anything unrecognized is also unknown.
KNOWN_RESULTS = frozenset({
    'valid', 'not-valid', 'enabled', 'not-enabled', 'locked', 'not-locked',
    'encrypted', 'not-encrypted', 'tainted', 'not-tainted', 'found',
    'not-found', 'supported', 'not-supported',
})

_HSI_RE = re.compile(r'^HSI:(?:[0-5]|INVALID)[!UA*]*(?::[A-Za-z0-9._-]+)*(?: \(v\d+(?:\.\d+){1,3}\))?$')
_VERSION_RE = re.compile(r'^\d+(?:\.\d+){1,3}$')
_PERMISSION_MARKERS = (
    'permission denied', 'not authorized', 'not authorised', 'authentication is required',
    'polkit', 'operation not permitted', 'access denied',
)


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _flags(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    out: set[str] = set()
    for item in value[:MAX_FLAGS]:
        item = _text(item, 64)
        if item:
            out.add(item.lower())
    return sorted(out)


def classify_attribute(record: dict[str, Any]) -> str:
    """Status of one normalized attribute from fwupd's own flags and result."""
    flags = set(record.get('flags') or ())
    result = record.get('result')
    if 'obsoleted' in flags:
        return 'not_applicable'  # superseded by another attribute; not scored
    if 'success' in flags:
        return 'passed'
    if 'missing-data' in flags or result not in KNOWN_RESULTS:
        return 'unknown'
    if result == 'not-supported':
        return 'unsupported'
    return 'failed'


def normalize_attribute(raw: Any, *, collected_at: float | None = None) -> dict[str, Any] | None:
    """Normalize one fwupd security attribute; returns None without an ID."""
    if not isinstance(raw, dict):
        return None
    appstream_id = _text(raw.get('AppstreamId'))
    if not appstream_id:
        return None
    level = _int(raw.get('HsiLevel'))
    if level is not None and not 0 <= level <= MAX_HSI_LEVEL:
        level = None
    result = _text(raw.get('HsiResult'), 64)
    record = {
        'appstream_id': appstream_id,
        'name': _text(raw.get('Name')),
        'hsi_level': level,
        'result': result.lower() if result else None,
        'result_success': _text(raw.get('HsiResultSuccess'), 64),
        'flags': _flags(raw.get('Flags')),
        'plugin': _text(raw.get('Plugin'), 64),
        'created_at': _int(raw.get('Created')),
        'collected_at': collected_at,
    }
    record['status'] = classify_attribute(record)
    return record


def parse_hsi(value: Any) -> str | None:
    """Return a well-formed host security ID such as ``HSI:2!`` or None."""
    text = _text(value, 96)
    return text if text and _HSI_RE.match(text) else None


def _fwupd_version(value: Any) -> str | None:
    text = _text(value, 32)
    if text and text.startswith('v'):
        text = text[1:]
    return text if text and _VERSION_RE.match(text) else None


def _looks_like_permission_failure(error: str | None) -> bool:
    lowered = (error or '').lower()
    return any(marker in lowered for marker in _PERMISSION_MARKERS)


def _empty(status: str, reason: str, base: dict[str, Any]) -> dict[str, Any]:
    return {**base, 'status': status, 'reason': reason, 'attributes': [],
            'truncated': False, 'summary': summarize([])}


def summarize(attributes: list[dict[str, Any]]) -> dict[str, Any]:
    counts = {status: 0 for status in ATTRIBUTE_STATUSES}
    for attr in attributes:
        counts[attr['status']] = counts.get(attr['status'], 0) + 1
    return {'total': len(attributes), 'counts': counts, 'disclaimer': DISCLAIMER}


def classify_collection(result: Any, *, now: float | None = None,
                        max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Classify one passive ``fwupdmgr security --json`` collection.

    ``result`` keys: ``tool_present`` (bool), ``exit_code`` (int; anything but
    ``0``, including a missing value, is a failed collection),
    ``permission_denied`` (bool, optional), ``output`` (raw stdout, str or
    bytes), ``hsi`` (host security ID string from the collector, optional),
    ``fwupd_version`` (optional), ``observed_at`` (epoch seconds) and ``error``.

    Returns ``{'contract_version', 'status', 'reason', 'hsi', 'fwupd_version',
    'observed_at', 'attributes', 'truncated', 'summary'}``. There is deliberately no overall
    pass: callers read per-attribute statuses alongside ``summary['disclaimer']``.
    """
    now = time.time() if now is None else now
    base: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'hsi': None, 'fwupd_version': None,
        'observed_at': None,
    }
    if not isinstance(result, dict):
        return _empty('collection_failed', 'invalid result', base)
    observed = result.get('observed_at')
    observed = observed if isinstance(observed, (int, float)) and not isinstance(observed, bool) else None
    base.update(hsi=parse_hsi(result.get('hsi')),
                fwupd_version=_fwupd_version(result.get('fwupd_version')),
                observed_at=observed)
    if result.get('tool_present') is False:
        return _empty('missing_tool', 'fwupdmgr is not installed', base)
    error = _text(result.get('error'))
    if result.get('permission_denied') is True or _looks_like_permission_failure(error):
        return _empty('permission_denied', 'host security query was not permitted', base)
    exit_code = result.get('exit_code')
    if isinstance(exit_code, bool) or exit_code != 0:
        reason = error or ('collection exit status missing' if exit_code is None
                           else 'collection exited unsuccessfully')
        return _empty('collection_failed', reason, base)
    output = result.get('output')
    if isinstance(output, (bytes, bytearray)):
        if len(output) > MAX_OUTPUT_BYTES:
            return _empty('too_large', 'security output exceeds the size limit', base)
        try:
            output = bytes(output).decode('utf-8')
        except UnicodeDecodeError:
            return _empty('invalid_output', 'security output is not UTF-8', base)
    if output is not None and not isinstance(output, str):
        return _empty('invalid_output', 'security output has an unexpected type', base)
    if output is not None and len(output.encode('utf-8')) > MAX_OUTPUT_BYTES:
        return _empty('too_large', 'security output exceeds the size limit', base)
    if output is None or not output.strip():
        return _empty('empty_output', 'fwupdmgr returned no security output', base)
    try:
        payload = json.loads(output)
    except (ValueError, RecursionError):
        return _empty('invalid_output', 'security output is not valid JSON', base)
    raw_attrs = None
    if isinstance(payload, dict):
        for key in ATTRIBUTE_KEYS:
            if key in payload:
                raw_attrs = payload[key]
                break
    if not isinstance(raw_attrs, list):
        return _empty('invalid_output', 'security attribute list missing or malformed', base)
    attributes = [a for a in (normalize_attribute(x, collected_at=observed)
                              for x in raw_attrs[:MAX_ATTRIBUTES]) if a]
    if not attributes:
        return _empty('empty_output', 'no security attributes reported', base)
    fresh = observed is not None and 0 <= now - observed <= max_age
    status, reason = 'reported', None
    if not fresh:
        status, reason = 'stale', 'security evidence is stale or has no collection time'
        attributes = [{**a, 'reported_status': a['status'], 'status': 'stale'}
                      for a in attributes]
    return {**base, 'status': status, 'reason': reason, 'attributes': attributes,
            'truncated': len(raw_attrs) > MAX_ATTRIBUTES, 'summary': summarize(attributes)}
