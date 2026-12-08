"""Pure certificate-expiry contract (#2337, part of #342).

Decides which administrator-listed certificate paths may be watched, and
classifies the certificate a collector read from one of them. A missing file,
permission denial, timeout, unparseable or oversized content, private-key
material and stale evidence all stay ``unknown``; none is ever reported as a
valid certificate.

This module performs no collection, persistence, alerting or remediation, and
never authorizes a change.
"""
from __future__ import annotations

import hashlib
import posixpath
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

CONTRACT_VERSION = 1
MAX_PATHS = 32
MAX_PATH_LENGTH = 1024
MAX_CONTENT_BYTES = 64 * 1024
DEFAULT_ROOTS = ('/etc/',)
DEFAULT_WARN_DAYS = 30
DEFAULT_CRITICAL_DAYS = 7
DEFAULT_MAX_AGE = 2 * 24 * 3600
MAX_THRESHOLD_DAYS = 3650
# Latest instant datetime can represent (9999-12-31T23:59:59Z). Anything outside
# [0, MAX_TIMESTAMP], non-finite, boolean or non-numeric is not a usable time.
MAX_TIMESTAMP = 253402300799

STATES = ('valid', 'expiring', 'critical', 'expired', 'not_yet_valid', 'unknown')
COLLECTOR_STATUSES = ('read', 'missing', 'permission_denied', 'timeout', 'collection_failed')

_PEM_CERT = b'-----BEGIN CERTIFICATE-----'
_PRIVATE_KEY = b'PRIVATE KEY-----'


def normalize_watch_paths(paths: Any, *, roots: tuple[str, ...] = DEFAULT_ROOTS) -> dict[str, Any]:
    """Validate an administrator watch list. Any bad entry rejects the list."""
    reasons: list[str] = []
    if not isinstance(roots, tuple) or not roots or any(
        not isinstance(root, str) or not root.startswith('/') or not root.endswith('/') or root == '/'
        for root in roots
    ):
        return {'ok': False, 'paths': [], 'reasons': ['invalid_roots']}
    if not isinstance(paths, (list, tuple)):
        return {'ok': False, 'paths': [], 'reasons': ['not_a_list']}
    if len(paths) > MAX_PATHS:
        reasons.append('too_many_paths')
    accepted: list[str] = []
    for index, path in enumerate(paths[:MAX_PATHS + 1]):
        reason = _path_problem(path, roots)
        if reason:
            reasons.append(f'{index}:{reason}')
        elif path not in accepted:
            accepted.append(path)
    if reasons:
        return {'ok': False, 'paths': [], 'reasons': reasons}
    return {'ok': True, 'paths': accepted, 'reasons': []}


def _path_problem(path: Any, roots: tuple[str, ...]) -> str | None:
    if not isinstance(path, str) or not path:
        return 'not_a_string'
    if len(path) > MAX_PATH_LENGTH:
        return 'too_long'
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in path):
        return 'control_character'
    if not path.startswith('/'):
        return 'not_absolute'
    if '..' in path.split('/'):
        return 'parent_reference'
    if posixpath.normpath(path) != path or path.startswith('//'):
        return 'not_normalized'
    if not any(path.startswith(root) and len(path) > len(root) for root in roots):
        return 'outside_roots'
    return None


def _result(record_path: Any, state: str, reason: str, collected_at: Any = None, **extra: Any) -> dict[str, Any]:
    result = {
        'contract_version': CONTRACT_VERSION,
        'path': record_path if isinstance(record_path, str) else None,
        'state': state,
        'reason': reason,
        'collected_at': collected_at,
        'not_before': None,
        'not_after': None,
        'days_remaining': None,
        'fingerprint_sha256': None,
        'authorizes_change': False,
    }
    result.update(extra)
    return result


def _timestamp(value: Any) -> float | None:
    """Return a usable POSIX time as float, or None. Never raises.

    Integers are bounded before conversion, so huge values such as ``10**400``
    cannot overflow; NaN and infinities fail the range check.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return float(value) if 0 <= value <= MAX_TIMESTAMP else None
    if isinstance(value, float) and 0.0 <= value <= MAX_TIMESTAMP:
        return value
    return None


def _thresholds_problem(warn_days: Any, critical_days: Any, max_age: Any) -> str | None:
    for value in (warn_days, critical_days, max_age):
        if isinstance(value, bool) or not isinstance(value, int):
            return 'invalid_thresholds'
    if not 0 <= critical_days < warn_days <= MAX_THRESHOLD_DAYS or max_age <= 0:
        return 'invalid_thresholds'
    return None


def _load(content: bytes) -> x509.Certificate:
    if _PEM_CERT in content:
        return x509.load_pem_x509_certificate(content)
    return x509.load_der_x509_certificate(content)


def classify(
    record: Any,
    *,
    now: float,
    warn_days: int = DEFAULT_WARN_DAYS,
    critical_days: int = DEFAULT_CRITICAL_DAYS,
    max_age: int = DEFAULT_MAX_AGE,
) -> dict[str, Any]:
    """Classify one collector record ``{path, status, collected_at, content}``.

    ``content`` is the raw file bytes; the first certificate (the leaf) is used.
    """
    if not isinstance(record, dict):
        return _result(None, 'unknown', 'malformed_record')
    path = record.get('path')
    # Only a usable time is ever echoed, so every result stays JSON-safe.
    collected_at = _timestamp(record.get('collected_at'))
    problem = _thresholds_problem(warn_days, critical_days, max_age)
    if problem:
        return _result(path, 'unknown', problem, collected_at)
    if not isinstance(path, str) or _path_problem(path, ('/',)) is not None:
        return _result(None, 'unknown', 'malformed_record', collected_at)
    status = record.get('status')
    if status not in COLLECTOR_STATUSES:
        return _result(path, 'unknown', 'malformed_record', collected_at)
    if collected_at is None:
        return _result(path, 'unknown', 'missing_collection_time', None)
    current_time = _timestamp(now)
    if current_time is None:
        return _result(path, 'unknown', 'invalid_now', collected_at)
    if collected_at > current_time + 300:
        return _result(path, 'unknown', 'collection_time_in_future', collected_at)
    if current_time - collected_at > max_age:
        return _result(path, 'unknown', 'stale', collected_at)
    if status != 'read':
        return _result(path, 'unknown', status, collected_at)
    content = record.get('content')
    if not isinstance(content, (bytes, bytearray)) or not content:
        return _result(path, 'unknown', 'empty_content', collected_at)
    content = bytes(content)
    if len(content) > MAX_CONTENT_BYTES:
        return _result(path, 'unknown', 'too_large', collected_at)
    if _PRIVATE_KEY in content:
        return _result(path, 'unknown', 'private_key_present', collected_at)
    try:
        cert = _load(content)
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
        fingerprint = hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    except Exception:  # noqa: BLE001 - any parse failure is unknown, never valid
        return _result(path, 'unknown', 'unparseable', collected_at)
    current = datetime.fromtimestamp(current_time, tz=timezone.utc)
    remaining = (not_after - current).total_seconds()
    days = int(remaining // 86400)
    if current < not_before:
        state, reason = 'not_yet_valid', 'before_not_before'
    elif remaining <= 0:
        state, reason = 'expired', 'past_not_after'
    elif remaining <= critical_days * 86400:
        state, reason = 'critical', 'within_critical_days'
    elif remaining <= warn_days * 86400:
        state, reason = 'expiring', 'within_warn_days'
    else:
        state, reason = 'valid', 'outside_warn_days'
    return _result(
        path, state, reason, collected_at,
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        days_remaining=days,
        fingerprint_sha256=fingerprint,
    )


def compare(previous: Any, current: Any) -> dict[str, Any]:
    """Relate two classifications of the same path.

    A changed fingerprint is ``rotated``: the prior expiry state belongs to the
    old certificate and must not carry over to the new one.
    """
    def usable(item: Any) -> bool:
        return isinstance(item, dict) and isinstance(item.get('fingerprint_sha256'), str)

    if not isinstance(current, dict) or not isinstance(previous, dict) or previous.get('path') != current.get('path'):
        return {'change': 'unrelated', 'authorizes_change': False}
    if not usable(previous) or not usable(current):
        return {'change': 'unknown', 'authorizes_change': False}
    if previous['fingerprint_sha256'] != current['fingerprint_sha256']:
        return {
            'change': 'rotated',
            'previous_state': previous.get('state'),
            'state': current.get('state'),
            'authorizes_change': False,
        }
    change = 'unchanged' if previous.get('state') == current.get('state') else 'state_changed'
    return {
        'change': change,
        'previous_state': previous.get('state'),
        'state': current.get('state'),
        'authorizes_change': False,
    }

