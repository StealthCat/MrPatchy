"""Stored package patch deferrals (slice of #340, issue #2457).

Persists the deferrals defined by the pure contract in ``patch_deferrals``
under one ``Setting`` key, with a stable ID per deferral and a bounded review
history. Enforcement requires explicit admin opt-in and never authorizes dispatch.
"""
from __future__ import annotations

import hashlib
import json
import uuid

from . import patch_deferrals
from .db import Setting

KEY = 'patch-deferrals'
MAX_DEFERRALS = 200
MAX_HISTORY = 50
MALFORMED = 'Saved package deferrals are malformed'
ID_LENGTH = 32


def _ms(value):
    """Round a time to milliseconds so it survives a database JSON round trip exactly.

    MySQL JSON can change the last bits of a double with 17 significant digits,
    which would break the deferral digest after storage. Non-numbers pass
    through for the contract to refuse.
    """
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return round(value, 3)
    return value


def _row_ok(row):
    return (isinstance(row, dict) and isinstance(row.get('id'), str) and len(row['id']) == ID_LENGTH
            and isinstance(row.get('deferral'), dict) and isinstance(row.get('history'), list)
            and len(row['history']) <= MAX_HISTORY)


def load(s):
    """Stored rows ``[{'id', 'deferral', 'history'}]``; raises ValueError when the container is malformed.

    A single tampered deferral does not make the container malformed: the pure
    contract reports it as ``invalid`` and it never applies.
    """
    row = s.get(Setting, KEY)
    if not row:
        return []
    value = row.value
    if not isinstance(value, dict) or not isinstance(value.get('deferrals'), list):
        raise ValueError(MALFORMED)
    rows = value['deferrals']
    if len(rows) > MAX_DEFERRALS or not all(_row_ok(item) for item in rows):
        raise ValueError(MALFORMED)
    if len({item['id'] for item in rows}) != len(rows):
        raise ValueError(MALFORMED)
    return rows


def revision(s):
    row = s.get(Setting, KEY)
    if not row:
        return ''
    return hashlib.sha256(json.dumps(row.value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def state(deferral, now):
    """``active``, ``pending``, ``expired``, ``revoked`` or ``invalid`` (from the pure contract)."""
    return patch_deferrals.state(deferral, now)


def enabled(s):
    row = s.get(Setting, KEY)
    if row is None:
        return False
    if not isinstance(row.value, dict) or type(row.value.get('enforce', False)) is not bool:
        raise ValueError(MALFORMED)
    return row.value.get('enforce', False)


def save(s, rows, enforce=None):
    value = {'deferrals': rows}
    if enforce is None:
        enforce = enabled(s)
    if enforce:
        value['enforce'] = True
    s.merge(Setting(key=KEY, value=value))


def policy(s):
    try:
        if not enabled(s):
            return []
        return [row['deferral'] for row in load(s)]
    except ValueError:
        return None


def blocked(records, packages, host_id, now):
    if records is None:
        raise ValueError(MALFORMED)
    if not records or not packages:
        return set()
    updates = [dict(name=p.name, candidate=p.candidate, priority=p.priority) for p in packages]
    result = patch_deferrals.apply(updates, records, host_id, now)
    return {entry['package']['name'] for entry in result['deferred']}


def find(rows, deferral_id):
    for index, item in enumerate(rows):
        if item['id'] == deferral_id:
            return index
    return None


def create(rows, package, version, server_ids, owner, reason, now, expires_at):
    """New rows with one created deferral, or ``(None, reason)``."""
    if len(rows) >= MAX_DEFERRALS:
        return None, f'At most {MAX_DEFERRALS} deferrals can be stored; delete ended deferrals first'
    result = patch_deferrals.create_deferral(package, version, server_ids, owner, reason, _ms(now), _ms(expires_at))
    if not result['ok']:
        return None, result['reason']
    deferral = result['deferral']
    row = {'id': uuid.uuid4().hex, 'deferral': deferral, 'history': [patch_deferrals.created_history(deferral)]}
    return rows+[row], row


def revise(rows, deferral_id, action, actor, now, expires_at=None):
    """New rows with one revised deferral, or ``(None, reason)``. Unknown IDs return ``(None, None)``."""
    index = find(rows, deferral_id)
    if index is None:
        return None, None
    row = rows[index]
    # The last history entry is reserved for revocation, so a deferral whose
    # regular history is full can still be ended before it expires (#2461).
    limit = MAX_HISTORY if action == 'revoked' else MAX_HISTORY-1
    if len(row['history']) >= limit:
        return None, (f'A deferral can record at most {MAX_HISTORY-1} revisions before revocation; '
                      'revoke it and create a new deferral instead')
    result = patch_deferrals.revise(row['deferral'], action, actor, _ms(now), _ms(expires_at))
    if not result['ok']:
        return None, result['reason']
    updated = {'id': row['id'], 'deferral': result['deferral'], 'history': row['history']+[result['history']]}
    return rows[:index]+[updated]+rows[index+1:], updated


def remove(rows, deferral_id, now):
    """New rows without one ended deferral, or ``(None, reason)``. Unknown IDs return ``(None, None)``.

    Only an expired, revoked or invalid deferral can be deleted; an active or
    pending deferral must be revoked first so its end is on the review history.
    """
    index = find(rows, deferral_id)
    if index is None:
        return None, None
    current = state(rows[index]['deferral'], now)
    if current not in ('expired', 'revoked', 'invalid'):
        return None, 'Only an expired, revoked or invalid deferral can be deleted; revoke it first'
    return rows[:index]+rows[index+1:], rows[index]


def view(rows, now, servers):
    """Display rows with state and the live server names in scope."""
    out = []
    for row in rows:
        deferral = row['deferral']
        ids = deferral.get('server_ids') if isinstance(deferral.get('server_ids'), list) else []
        out.append({'id': row['id'], 'state': state(deferral, now), 'deferral': deferral, 'history': row['history'],
                    'scope': 'server' if ids else 'fleet',
                    'missing_servers': sorted(item for item in ids if isinstance(item, str) and item not in servers)})
    return out
