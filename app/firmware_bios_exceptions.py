"""Pure scoped, expiring BIOS setting drift exception contract (#2331, part of #401).

``firmware_bios_settings.drift`` reports each baseline setting as ``ok``,
``drifted`` or ``unknown``. This module lets an administrator accept one
observed drift on one host, for one exact value, for a bounded time, without
resetting the approved baseline.

The contract fails closed:

* An exception must expire, no later than ``MAX_TTL_SECONDS`` after creation.
* It applies only to the same host and setting and the exact current value.
  A changed value, an expired exception or a tampered digest leaves the row
  ``drifted``.
* ``ok`` and ``unknown`` rows are never changed: an exception never hides
  missing evidence.
* Sensitive settings cannot be excepted, because storing the accepted value,
  or a hash of a low-entropy secret, would leak it.

It performs no I/O, persistence, collection or BIOS change, and
``authorizes_change`` is always false.
"""
from __future__ import annotations

import hashlib
import json
import math
from typing import Any

from app.firmware_bios_settings import _is_sensitive

CONTRACT_VERSION = 1
MAX_TTL_SECONDS = 90 * 86400
EXPIRY_WARNING_SECONDS = 7 * 86400
MAX_TEXT = 512
_SCOPE_FIELDS = ('contract_version', 'host_id', 'setting_id', 'accepted_value', 'created_at', 'expires_at')


def _num(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value if value and len(value) <= MAX_TEXT else None


def _digest(record: dict[str, Any]) -> str:
    content = {k: record.get(k) for k in _SCOPE_FIELDS}
    return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _scalar(value: Any) -> bool:
    return isinstance(value, (str, int, bool))


def _same(a: Any, b: Any) -> bool:
    # Type-strict: True must not match 1, nor 1 match "1".
    return type(a) is type(b) and a == b


def create_exception(raw: Any, setting: Any) -> dict[str, Any]:
    """Build one exception from an administrator request and the observed setting.

    ``raw`` carries host_id, setting_id, accepted_value, actor, reason,
    created_at and expires_at (epoch seconds). ``setting`` is the observed
    setting record, used to refuse sensitive settings and values that are not
    the current observation. Nothing is persisted.
    """
    if not isinstance(raw, dict):
        return {'ok': False, 'reason': 'malformed_request'}
    if not isinstance(setting, dict):
        return {'ok': False, 'reason': 'setting_not_observed'}
    host_id, setting_id = _text(raw.get('host_id')), _text(raw.get('setting_id'))
    if host_id is None:
        return {'ok': False, 'reason': 'missing_host'}
    if setting_id is None:
        return {'ok': False, 'reason': 'missing_setting'}
    if str(setting.get('id')) != setting_id:
        return {'ok': False, 'reason': 'setting_mismatch'}
    if _is_sensitive(setting):
        return {'ok': False, 'reason': 'sensitive_setting_not_exceptable'}
    actor, reason = _text(raw.get('actor')), _text(raw.get('reason'))
    if actor is None:
        return {'ok': False, 'reason': 'missing_actor'}
    if reason is None:
        return {'ok': False, 'reason': 'missing_reason'}
    if 'accepted_value' not in raw or not _scalar(raw.get('accepted_value')):
        return {'ok': False, 'reason': 'malformed_value'}
    if 'current' not in setting or not _same(setting.get('current'), raw['accepted_value']):
        return {'ok': False, 'reason': 'value_not_observed'}
    created, expires = raw.get('created_at'), raw.get('expires_at')
    if not _num(created):
        return {'ok': False, 'reason': 'malformed_created_at'}
    if not _num(expires):
        return {'ok': False, 'reason': 'missing_expiry'}
    if expires <= created:
        return {'ok': False, 'reason': 'expiry_not_after_creation'}
    if expires - created > MAX_TTL_SECONDS:
        return {'ok': False, 'reason': 'expiry_too_far'}
    record = {'contract_version': CONTRACT_VERSION, 'host_id': host_id, 'setting_id': setting_id,
              'accepted_value': raw['accepted_value'], 'created_at': created, 'expires_at': expires,
              'actor': actor, 'reason': reason}
    record['digest'] = _digest(record)
    return {'ok': True, 'exception': record,
            'audit': {'action': 'bios_drift_exception_created', 'host_id': host_id,
                      'setting_id': setting_id, 'actor': actor, 'reason': reason,
                      'expires_at': expires, 'digest': record['digest']},
            'authorizes_change': False}


def _verify(record: Any) -> str | None:
    """Return a reason when a stored exception cannot be trusted, else None."""
    if not isinstance(record, dict):
        return 'malformed'
    if record.get('contract_version') != CONTRACT_VERSION:
        return 'contract_version_mismatch'
    if not (_text(record.get('host_id')) and _text(record.get('setting_id'))
            and _text(record.get('actor')) and _text(record.get('reason'))):
        return 'malformed'
    created, expires = record.get('created_at'), record.get('expires_at')
    if not (_num(created) and _num(expires)) or not (0 < expires - created <= MAX_TTL_SECONDS):
        return 'malformed'
    if not _scalar(record.get('accepted_value')):
        return 'malformed'
    if record.get('digest') != _digest(record):
        return 'digest_mismatch'
    return None


def apply(drift_rows: Any, settings: Any, exceptions: Any, host_id: str, now: float) -> dict[str, Any]:
    """Overlay stored exceptions on one host's drift rows. Read-only.

    ``drift_rows`` come from ``firmware_bios_settings.drift``; ``settings`` are
    the same observed setting records, so a sensitive value never needs to be
    in a drift row.
    """
    if not _num(now) or not _text(host_id):
        return {'state': 'not_evaluable', 'rows': [], 'requires_review': True,
                'authorizes_change': False}
    by_id = {str(s.get('id')): s for s in settings or [] if isinstance(s, dict)}
    invalid, scoped = [], {}
    for record in exceptions or []:
        bad = _verify(record)
        if bad:
            invalid.append({'setting_id': record.get('setting_id') if isinstance(record, dict) else None,
                            'reason': bad})
            continue
        if record['host_id'] != host_id:
            continue
        scoped.setdefault(record['setting_id'], []).append(record)

    rows, used = [], set()
    for row in drift_rows or []:
        out = dict(row)
        sid = str(row.get('id'))
        candidates = scoped.get(sid, [])
        if row.get('state') != 'drifted' or not candidates:
            rows.append(out)
            continue
        setting = by_id.get(sid)
        reasons = []
        if setting is None or 'current' not in setting:
            reasons.append('current_value_unavailable')
        elif _is_sensitive(setting):
            reasons.append('sensitive_setting_not_exceptable')
        else:
            matching = [r for r in candidates if _same(r['accepted_value'], setting['current'])]
            active = [r for r in matching if r['created_at'] <= now < r['expires_at']]
            if active:
                chosen = max(active, key=lambda r: r['expires_at'])
                used.add(chosen['digest'])
                out.update(state='excepted', exception_digest=chosen['digest'],
                           exception_expires_at=chosen['expires_at'])
                if chosen['expires_at'] - now <= EXPIRY_WARNING_SECONDS:
                    out['exception_expiring'] = True
                rows.append(out)
                continue
            if matching and all(r['expires_at'] <= now for r in matching):
                reasons.append('exception_expired')
            elif matching:
                reasons.append('exception_not_yet_valid')
            else:
                reasons.append('exception_value_mismatch')
        out['exception_reasons'] = reasons
        rows.append(out)

    stale = sorted(r['digest'] for records in scoped.values() for r in records
                   if r['digest'] not in used and r['expires_at'] > now)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row.get('state')] = counts.get(row.get('state'), 0) + 1
    expiring = any(row.get('exception_expiring') for row in rows)
    review = bool(counts.get('drifted') or counts.get('unknown') or invalid or stale or expiring)
    return {'state': 'evaluated', 'host_id': host_id, 'rows': rows, 'counts': counts,
            'invalid_exceptions': invalid, 'unused_exceptions': stale,
            'requires_review': review, 'authorizes_change': False}
