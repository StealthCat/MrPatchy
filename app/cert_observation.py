"""On-demand certificate observations. Persist reduced metadata only, never bridge payloads."""
from __future__ import annotations

import hashlib
import re
import time
from collections import Counter
from datetime import datetime

from fastapi import HTTPException
from pydantic import BaseModel, Field, StrictStr

from . import cert_expiry as expiry
from . import cert_watch
from .db import Setting, audit

HISTORY = 8


class Check(BaseModel):
    model_config = {'extra': 'forbid'}
    expected_revision: StrictStr = Field(pattern=r'^[0-9a-f]{64}$')


def key(host):
    return 'cert-check:' + host.id


def binding(host, watch):
    return hashlib.sha256(repr((host.id, host.address, host.port, host.fingerprint, host.lifecycle_revision, watch['revision'])).encode()).hexdigest()


def saved(session, host, watch):
    row = session.get(Setting, key(host))
    if row and isinstance(row.value, dict) and row.value.get('binding') == binding(host, watch):
        return row.value
    return {}


def read(session, host, watch, now=None):
    now = time.time() if now is None else now
    data = saved(session, host, watch)
    items = []
    for index, path in enumerate(watch['paths']):
        records = data.get('items', [])
        record = records[index] if index < len(records) else {}
        observed = expiry._timestamp(record.get('collected_at'))
        result = expiry._result(path, 'unknown', record.get('reason', 'not_checked'), observed)
        if observed is not None:
            if now - observed > expiry.DEFAULT_MAX_AGE or observed > now + 300:
                result['reason'] = 'stale'
            elif record.get('fingerprint_sha256'):
                try:
                    digest = record['fingerprint_sha256']
                    start, end = (datetime.fromisoformat(record[k]) for k in ('not_before', 'not_after'))
                    if (not re.fullmatch('[0-9a-f]{64}', digest) or not start.tzinfo or not end.tzinfo
                            or start >= end):
                        raise ValueError
                    result = expiry.validity(path, observed, now, start, end, digest,
                                              watch['warn_days'], watch['critical_days'])
                except (ValueError, TypeError, KeyError, OverflowError):
                    result['reason'] = 'invalid_record'
        items.append({**result, 'change': record.get('change', 'unknown')})
    return {'items': items, 'revision': watch['revision'], 'checked_at': data.get('checked_at'),
            'history': data.get('history', []), 'max_age_seconds': expiry.DEFAULT_MAX_AGE,
            'evaluated_at': now, 'authorizes_change': False}


def require_watch(session, expected):
    watch = cert_watch.current(session)
    if watch['revision'] != expected:
        raise HTTPException(409, 'Certificate watch changed. Reload before checking.')
    if not watch['paths']:
        raise HTTPException(409, 'Save at least one certificate path first.')
    return watch


def record(session, host, watch, payload, actor):
    now = time.time()
    paths = watch['paths']
    previous = saved(session, host, watch)
    classified = expiry.classify_bridge(payload, paths, now=now, warn_days=watch['warn_days'],
                                        critical_days=watch['critical_days'])
    old = previous.get('items', [])
    items = []
    for index, item in enumerate(classified):
        prior = dict(old[index], path=item['path']) if index < len(old) else None
        change = expiry.compare(prior, item)['change']
        items.append({k: item[k] for k in ('state', 'reason', 'collected_at', 'fingerprint_sha256',
                                            'not_before', 'not_after')} | {'change': change})
    summary = {'checked_at': now, 'counts': dict(Counter(item['state'] for item in items)),
               'rotations': sum(i['change'] == 'rotated' for i in items)}
    data = {'binding': binding(host, watch), 'checked_at': now, 'items': items,
            'history': [summary, *previous.get('history', [])[:HISTORY-1]]}
    session.merge(Setting(key=key(host), value=data))
    audit(session, 'check watched certificates', f'{actor} {host.id} {watch["revision"]} {summary["counts"]}')
    session.flush()
    return read(session, host, watch, now)
