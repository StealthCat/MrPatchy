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

A separate holiday calendar (``HOLIDAY_KEY``) holds fleet or server freezes that
recur every year on a month/day in an explicit IANA timezone. Each occurrence
runs from local midnight on its first day to local midnight after its last day
and blocks dispatch exactly like a scoped absolute freeze. A malformed
calendar blocks dispatch, like a malformed freeze policy.
"""
import datetime
import time
import math
import json
import hashlib
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
from .db import Setting

KEY = 'freeze:global'
MAX_FREEZES = 50
MAX_SCOPE = 500
MALFORMED = 'Saved change freeze policy is malformed'
HOLIDAY_KEY = 'freeze:holidays'
MAX_HOLIDAYS = 50
MAX_HOLIDAY_DAYS = 31
HOLIDAY_MALFORMED = 'Saved holiday freeze calendar is malformed'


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
    """Every freeze in force now (holiday occurrences included), or None when a saved policy is malformed."""
    now = time.time() if now is None else now
    try:return [row for row in effective(s, now) if row['start'] <= now < row['end']]
    except (ValueError,TypeError,OverflowError):return None


def host_blocked(current, host_id):
    """Decide from an in_force() result, so one policy read serves a whole dispatch tick."""
    return current is None or any(applies(row, host_id) for row in current)


def active(s, now=None, host_id=None):
    """Freezes in force now, soonest first; with host_id, only those covering that server."""
    now = time.time() if now is None else now
    return [row for row in effective(s, now) if row['start'] <= now < row['end'] and (host_id is None or applies(row, host_id))]


def clear_at(s, now=None, host_id=None):
    """First instant at or after now outside every covering freeze (follows overlapping/adjacent freezes), or None.

    Without host_id only fleet-wide freezes count; with it, fleet-wide freezes and those listing the server.
    """
    now = time.time() if now is None else now
    rows, moved = [row for row in effective(s, now) if applies(row, host_id)], True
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


def valid_timezone(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 64: return False
    try: ZoneInfo(value); return True
    except (ZoneInfoNotFoundError, ValueError): return False


def _holiday_fields(item):
    """Validated (reason, month, day, days, timezone); raises ValueError."""
    month, day, days, zone, reason = (item.get(key) for key in ('month', 'day', 'days', 'timezone', 'reason'))
    for name, value, high in (('month', month, 12), ('day', day, 31), ('days', days, MAX_HOLIDAY_DAYS)):
        if type(value) is not int or not 1 <= value <= high: raise ValueError(f'A holiday {name} must be an integer from 1 to {high}')
    try: datetime.date(2001, month, day)  # a non-leap year: Feb 29 would skip most years
    except ValueError: raise ValueError('A holiday must start on a date that exists every year') from None
    if not valid_timezone(zone): raise ValueError('A holiday requires a valid IANA timezone')
    if not isinstance(reason, str) or not reason.strip() or len(reason) > 200: raise ValueError('A holiday requires a reason of at most 200 characters')
    return reason.strip(), month, day, days, zone


def clean_holidays(items, owner):
    """Validate a submitted holiday calendar and return stored rows."""
    if not isinstance(items, list) or len(items) > MAX_HOLIDAYS: raise ValueError(f'At most {MAX_HOLIDAYS} holidays are allowed')
    rows = []
    for item in items:
        if not isinstance(item, dict) or set(item) - {'month', 'day', 'days', 'timezone', 'reason', 'server_ids'} or not {'month', 'day', 'timezone', 'reason'} <= set(item):
            raise ValueError('Each holiday requires month, day, timezone and reason')
        reason, month, day, days, zone = _holiday_fields({'days': 1, **item})
        row = {'month': month, 'day': day, 'days': days, 'timezone': zone, 'reason': reason, 'owner': owner}
        if 'server_ids' in item:
            ids = _scope(item['server_ids'])
            if not ids: raise ValueError('Choose at least one server or omit server_ids for the fleet')
            row['server_ids'] = ids
        rows.append(row)
    return sorted(rows, key=lambda row: (row['month'], row['day'], row['timezone'], row['reason']))


def load_holidays(s):
    row = s.get(Setting, HOLIDAY_KEY)
    if not row: return []
    rows = row.value.get('holidays') if isinstance(row.value, dict) else None
    if not isinstance(rows, list) or len(rows) > MAX_HOLIDAYS: raise ValueError(HOLIDAY_MALFORMED)
    for item in rows:
        if (not isinstance(item, dict) or set(item) - {'server_ids'} != {'month', 'day', 'days', 'timezone', 'reason', 'owner'}
                or not isinstance(item['owner'], str) or len(item['owner']) > 80):
            raise ValueError(HOLIDAY_MALFORMED)
        try:
            _holiday_fields(item)
            if 'server_ids' in item and (not item['server_ids'] or _scope(item['server_ids']) != item['server_ids']):
                raise ValueError(HOLIDAY_MALFORMED)
        except ValueError: raise ValueError(HOLIDAY_MALFORMED) from None
    return rows


def holiday_revision(s):
    row = s.get(Setting, HOLIDAY_KEY)
    return hashlib.sha256(json.dumps(row.value, sort_keys=True, separators=(',', ':')).encode()).hexdigest() if row else ''


def _day_start(date, zone):
    """First instant of local ``date``: midnight, the end of a DST gap that skips midnight,
    or the first of two midnights when clocks fall back onto it."""
    stamps = [datetime.datetime.combine(date, datetime.time(0, fold=fold), tzinfo=zone).timestamp() for fold in (0, 1)]
    same_day = [value for value in stamps if datetime.datetime.fromtimestamp(value, zone).date() == date]
    return min(same_day or stamps)


def occurrence(row, year):
    """(start, end) epoch seconds of a holiday's occurrence that starts in ``year``: from the first
    instant of its first local day to the first instant of the local day after its last day."""
    zone = ZoneInfo(row['timezone'])
    first = datetime.date(year, row['month'], row['day'])
    return _day_start(first, zone), _day_start(first + datetime.timedelta(days=row['days']), zone)


def holiday_rows(rows, now):
    """Scoped freeze rows for every occurrence that can be in force or chained near ``now``."""
    year = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).year
    found = []
    for row in rows:
        for offset in (-1, 0, 1, 2):
            start, end = occurrence(row, year+offset)
            found.append({'start': start, 'end': end, 'reason': row['reason'], 'owner': row['owner'], 'holiday': True,
                          'timezone': row['timezone'], **({'server_ids': row['server_ids']} if 'server_ids' in row else {})})
    return sorted(found, key=lambda item: (item['start'], item['end']))


def next_occurrence(row, now):
    """The occurrence in force at ``now`` or, failing that, the next one to start."""
    year = datetime.datetime.fromtimestamp(now, datetime.timezone.utc).year
    for offset in (-1, 0, 1, 2):
        start, end = occurrence(row, year+offset)
        if end > now: return start, end
    return None


def effective(s, now):
    """Stored absolute freezes plus holiday occurrences around ``now``; raises ValueError when either is malformed."""
    return load(s) + holiday_rows(load_holidays(s), now)
