"""Administrator-managed change freezes (blackout intervals).

A freeze is an absolute interval with an owner and reason. It blocks every
patch, repair and release-upgrade dispatch, including urgent/bypass triggers,
and expires on its own at its end time. Nothing here grants execution: when no
freeze is active the existing windows, holds and approvals decide as before.

A freeze may list ``server_ids``. Without that key (or with an empty list on
input) it applies to the whole fleet, so freezes saved before scoping existed
keep their meaning. A scoped freeze applies only to the listed servers. A
deleted server drops out of the scope, and a scoped freeze whose servers are
all deleted ends: it never widens to the whole fleet.
"""
import datetime
import time
import math
import json
import hashlib
from .db import Setting

KEY = 'freeze:global'
MAX_FREEZES = 50
MAX_SCOPE = 500
MALFORMED = 'Saved change freeze policy is malformed'


def parse_instant(text):
    """Epoch seconds for an ISO-8601 timestamp that carries an explicit UTC offset."""
    if not isinstance(text, str) or len(text) > 40: raise ValueError('timestamp must be an ISO-8601 string')
    try: value = datetime.datetime.fromisoformat(text)
    except ValueError: raise ValueError('timestamp must be ISO-8601') from None
    if value.tzinfo is None or value.utcoffset() is None: raise ValueError('timestamp requires an explicit UTC offset')
    return value.timestamp()


def _scope(value):
    """Validated, sorted, de-duplicated server IDs; raises ValueError."""
    if not isinstance(value, list) or len(value) > MAX_SCOPE: raise ValueError(f'A freeze can list at most {MAX_SCOPE} servers')
    if any(not isinstance(item, str) or not item or len(item) > 36 for item in value): raise ValueError('Server IDs must be non-empty strings')
    return sorted(set(value))


def clean(items, owner, live_ids=None):
    """Validate submitted freezes and return stored rows (start/end as epoch seconds).

    ``live_ids`` is the set of existing, non-deleted server IDs among those the
    submission names; any other named ID is rejected.
    """
    if not isinstance(items, list) or len(items) > MAX_FREEZES: raise ValueError(f'At most {MAX_FREEZES} freezes are allowed')
    rows = []
    for item in items:
        if not isinstance(item, dict) or set(item) - {'start', 'end', 'reason', 'server_ids'} or not {'start', 'end', 'reason'} <= set(item):
            raise ValueError('Each freeze requires start, end and reason')
        start, end = parse_instant(item['start']), parse_instant(item['end'])
        reason = item['reason']
        if end <= start: raise ValueError('A freeze must end after it starts')
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 200: raise ValueError('A freeze requires a reason of at most 200 characters')
        row = {'start': start, 'end': end, 'reason': reason.strip(), 'owner': owner}
        ids = _scope(item.get('server_ids', []))
        if ids:
            unknown = [value for value in ids if live_ids is None or value not in live_ids]
            if unknown: raise ValueError('Unknown or deleted server: '+unknown[0])
            row['server_ids'] = ids
        rows.append(row)
    return sorted(rows, key=lambda row: (row['start'], row['end']))


def named_ids(items):
    """Every server ID a submission names, for one existence lookup before clean()."""
    found = set()
    for item in items if isinstance(items, list) else []:
        value = item.get('server_ids') if isinstance(item, dict) else None
        if isinstance(value, list): found.update(x for x in value if isinstance(x, str))
    return found


def load(s):
    row = s.get(Setting, KEY)
    if not row:return []
    if not isinstance(row.value,dict):raise ValueError(MALFORMED)
    rows=row.value.get('freezes')
    if not isinstance(rows,list) or len(rows)>MAX_FREEZES:raise ValueError(MALFORMED)
    for item in rows:
        if not isinstance(item,dict):raise ValueError(MALFORMED)
        start,end=item.get('start'),item.get('end')
        try:valid=(type(start) in (int,float) and type(end) in (int,float) and math.isfinite(start) and math.isfinite(end) and end>start)
        except OverflowError:valid=False
        if (not valid or not isinstance(item.get('reason'),str) or not item['reason'].strip() or len(item['reason'])>200
                or not isinstance(item.get('owner'),str) or len(item['owner'])>80):
            raise ValueError(MALFORMED)
        if 'server_ids' in item:
            # A stored scope is never empty: an empty list would silently widen to the fleet.
            try:ids=_scope(item['server_ids'])
            except ValueError:raise ValueError(MALFORMED) from None
            if not ids or len(ids)!=len(item['server_ids']):raise ValueError(MALFORMED)
    return rows


def revision(s):
    row=s.get(Setting,KEY)
    return hashlib.sha256(json.dumps(row.value,sort_keys=True,separators=(',',':')).encode()).hexdigest() if row else ''


def fleet_wide(row):
    return 'server_ids' not in row


def applies(row, host_id):
    """Whether a stored freeze covers this server (None asks about the whole fleet)."""
    return fleet_wide(row) or (host_id is not None and host_id in row['server_ids'])


def in_force(s, now=None):
    """Every freeze in force now, or None when the saved policy is malformed."""
    now = time.time() if now is None else now
    try:return [row for row in load(s) if row['start'] <= now < row['end']]
    except (ValueError,TypeError,OverflowError):return None


def host_blocked(current, host_id):
    """Decide from an in_force() result, so one policy read serves a whole dispatch tick."""
    return current is None or any(applies(row, host_id) for row in current)


def active(s, now=None, host_id=None):
    """Freezes in force now, soonest first; with host_id, only those covering that server."""
    now = time.time() if now is None else now
    return [row for row in load(s) if row['start'] <= now < row['end'] and (host_id is None or applies(row, host_id))]


def clear_at(s, now=None, host_id=None):
    """First instant at or after now outside every covering freeze (follows overlapping/adjacent freezes), or None.

    Without host_id only fleet-wide freezes count; with it, fleet-wide freezes and those listing the server.
    """
    now = time.time() if now is None else now
    rows, moved = [row for row in load(s) if applies(row, host_id)], True
    point = now
    while moved:
        moved = False
        for row in rows:
            if row['start'] <= point < row['end']: point = row['end']; moved = True
    return None if point == now else point


def blocked(s, now=None, host_id=None):
    """True when dispatch to host_id (or, without one, to every server) is frozen; a malformed policy blocks."""
    return host_blocked(in_force(s, now), host_id)


def resolve(rows, live_ids):
    """Split stored rows into (current, ended) given the live (non-deleted) server IDs.

    Deleted servers drop out of each scope. A scoped freeze left with no live
    server has ended and is returned separately, never as a fleet-wide row.
    """
    current, ended = [], []
    for row in rows:
        if fleet_wide(row): current.append(row); continue
        ids = [value for value in row['server_ids'] if value in live_ids]
        (current if ids else ended).append({**row, 'server_ids': ids, 'removed_servers': len(row['server_ids'])-len(ids)})
    return current, ended
