"""Administrator certificate watch list (#2439, part of #342).

Stores which certificate paths an administrator wants watched, and the warning
and critical thresholds, in one ``Setting`` row. Validation reuses the pure
``cert_expiry`` contract so the stored list is exactly what a future collector
may read: absolute, normalized paths below ``/etc/`` with no parent references
or control characters, at most ``cert_expiry.MAX_PATHS`` entries.

This module only stores the list. It reads no server, collects nothing,
raises no alert and never authorizes a change.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, Field, StrictInt, StrictStr

from . import cert_expiry
from .db import Setting, audit

KEY = 'cert_watch'
# Audit detail is a TEXT column; very long path lists are summarized instead.
MAX_AUDIT_DETAIL = 16000


class WatchInput(BaseModel):
    model_config = {'extra': 'forbid'}
    # Bounded above the contract limit so the contract, not the parser, explains a long list.
    paths: list[Any] = Field(max_length=cert_expiry.MAX_PATHS * 4)
    warn_days: StrictInt = cert_expiry.DEFAULT_WARN_DAYS
    critical_days: StrictInt = cert_expiry.DEFAULT_CRITICAL_DAYS
    expected_revision: StrictStr | None = Field(default=None, pattern=r'^[0-9a-f]{64}$')


def _default() -> dict[str, Any]:
    return {'paths': [], 'warn_days': cert_expiry.DEFAULT_WARN_DAYS,
            'critical_days': cert_expiry.DEFAULT_CRITICAL_DAYS}


def _stored(session) -> dict[str, Any]:
    row = session.get(Setting, KEY)
    value = _default()
    if row and isinstance(row.value, dict):
        paths = cert_expiry.normalize_watch_paths(row.value.get('paths', []))
        warn, critical = row.value.get('warn_days'), row.value.get('critical_days')
        # A stored value that no longer validates is shown as empty, never partially trusted.
        if paths['ok'] and cert_expiry._thresholds_problem(warn, critical, cert_expiry.DEFAULT_MAX_AGE) is None:
            value = {'paths': paths['paths'], 'warn_days': warn, 'critical_days': critical}
    return value


def revision(value: dict[str, Any]) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


def view(value: dict[str, Any]) -> dict[str, Any]:
    return {
        **value,
        'revision': revision(value),
        'contract_version': cert_expiry.CONTRACT_VERSION,
        'limits': {'max_paths': cert_expiry.MAX_PATHS, 'max_path_length': cert_expiry.MAX_PATH_LENGTH,
                   'roots': list(cert_expiry.DEFAULT_ROOTS), 'max_threshold_days': cert_expiry.MAX_THRESHOLD_DAYS},
        'collection': 'not_implemented',
        'authorizes_change': False,
    }


def current(session) -> dict[str, Any]:
    return view(_stored(session))


def save(session, body: WatchInput, actor: str) -> dict[str, Any]:
    """Validate the whole list, then replace it. Callers hold the settings lock and commit."""
    normalized = cert_expiry.normalize_watch_paths(body.paths)
    if not normalized['ok']:
        raise HTTPException(400, {'message': 'Certificate watch list rejected; nothing was saved.',
                                  'reasons': normalized['reasons'][:cert_expiry.MAX_PATHS + 1]})
    if cert_expiry._thresholds_problem(body.warn_days, body.critical_days, cert_expiry.DEFAULT_MAX_AGE):
        raise HTTPException(400, {'message': 'Critical days must be at least 0 and lower than warning days, '
                                             f'which must be at most {cert_expiry.MAX_THRESHOLD_DAYS}.',
                                  'reasons': ['invalid_thresholds']})
    previous = _stored(session)
    if body.expected_revision is not None and body.expected_revision != revision(previous):
        raise HTTPException(409, 'The certificate watch list changed. Reload before saving again.')
    value = {'paths': normalized['paths'], 'warn_days': body.warn_days, 'critical_days': body.critical_days}
    if value != previous:
        session.merge(Setting(key=KEY, value=value))
        audit(session, 'update certificate watch list', _audit_detail(previous, value, actor))
    return view(value)


def _audit_detail(previous: dict[str, Any], value: dict[str, Any], actor: str) -> str:
    added = [path for path in value['paths'] if path not in previous['paths']]
    removed = [path for path in previous['paths'] if path not in value['paths']]
    detail = {'actor': actor, 'added': added, 'removed': removed, 'path_count': len(value['paths']),
              'warn_days': [previous['warn_days'], value['warn_days']],
              'critical_days': [previous['critical_days'], value['critical_days']],
              'revision': revision(value)}
    text = json.dumps(detail, ensure_ascii=True, sort_keys=True)
    if len(text) > MAX_AUDIT_DETAIL:
        detail['added'], detail['removed'] = len(added), len(removed)
        detail['paths_omitted'] = 'too long for the audit record; counts shown'
        text = json.dumps(detail, ensure_ascii=True, sort_keys=True)
    return text
