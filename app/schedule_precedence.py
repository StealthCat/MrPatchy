"""Pure precedence and next-eligible preview for scheduled patch dispatch (part of #340).

This module explains, for one server and one schedule trigger, which existing
gate blocks a scheduled patch run now, in which order the gates are applied, and
the earliest instant at which every time-bounded gate is clear. It reads no
database, changes nothing and never authorizes dispatch: ``authorizes_dispatch``
is always ``False``. ``scheduling.advance``/``scheduling.job_guard`` remain the
only dispatch decision and recheck the live policy at dispatch time.

Precedence mirrors the current scheduler exactly (``scheduling.advance`` then
``scheduling.allow_window``), so this preview cannot drift into a second,
divergent eligibility rule:

1. ``lifecycle`` – management disabled or server deleted: the run is cancelled.
2. ``response_hold`` – an operation, file, service or publication response hold
   (``operations.host_quarantined``) is awaiting reconciliation.
3. ``freeze`` – a change freeze covering the server is in force. A freeze
   outranks maintenance windows *and* urgent/bypass triggers. A malformed saved
   freeze policy blocks (fails closed) with no predictable end.
4. ``window`` – the server's maintenance window is closed. An urgent trigger
   whose schedule sets ``bypass_window`` skips only this gate.

Package-level holds and deferrals remove individual packages from eligibility;
they never block or unblock a whole server, so they are outside this preview.

``next_eligible_at`` is ``None`` with ``next_eligible_known: False`` whenever a
blocking gate ends on an event rather than a time (lifecycle, response hold, a
malformed freeze policy) or when the maintenance window never opens.
"""
import datetime
import math

from . import freezes, operations

RULES = ('lifecycle', 'response_hold', 'freeze', 'window')
TRIGGERS = ('regular', 'critical', 'high')
# Gate-alternation bound: each step moves strictly forward past a freeze or to a window opening.
MAX_STEPS = 200
# Windows repeat weekly, so the next opening (if any) lies within eight days.
HORIZON_DAYS = 8


def _rule(name, status, detail, until=None):
    return {'rule': name, 'status': status, 'detail': detail, 'until': until}


def _valid_windows(windows):
    if not isinstance(windows, list): raise ValueError('windows must be a list')
    for item in windows:
        if (not isinstance(item, dict) or not isinstance(item.get('days'), list)
                or any(type(day) is not int for day in item['days'])
                or type(item.get('start')) is not int or type(item.get('end')) is not int):
            raise ValueError('each window needs integer days, start and end minutes')
    return windows


def next_window_open(windows, at):
    """First instant at or after ``at`` inside a maintenance window (UTC weekday/minute), or None if it never opens."""
    windows = _valid_windows(windows)
    if operations.in_window(windows, at): return at
    base = datetime.datetime.fromtimestamp(at, datetime.timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
    best = None
    for offset in range(HORIZON_DAYS):
        day = base + datetime.timedelta(days=offset)
        for item in windows:
            if day.weekday() not in item['days'] or not 0 <= item['start'] < item['end']: continue
            point = (day + datetime.timedelta(minutes=item['start'])).timestamp()
            if point >= at and (best is None or point < best) and operations.in_window(windows, point): best = point
        if best is not None: return best
    return None


def freeze_clear(rows, host_id, at):
    """First instant at or after ``at`` outside every freeze covering ``host_id`` (follows overlaps and adjacency)."""
    covering = [row for row in rows if freezes.applies(row, host_id)]
    point, moved = at, True
    while moved:
        moved = False
        for row in covering:
            if row['start'] <= point < row['end']: point = row['end']; moved = True
    return point


def _checked_rows(freeze_rows):
    if freeze_rows is None: return None
    if not isinstance(freeze_rows, list): raise ValueError('freeze_rows must be a list or None')
    for row in freeze_rows:
        if (not isinstance(row, dict) or type(row.get('start')) not in (int, float) or type(row.get('end')) not in (int, float)
                or not math.isfinite(row['start']) or not math.isfinite(row['end']) or row['end'] <= row['start']):
            raise ValueError('each freeze row needs finite start < end')
    return freeze_rows


def evaluate(*, now, host_id, trigger, bypass_window, host_active, response_hold, freeze_rows, windows):
    """Explain the scheduled-dispatch gates for one server and trigger at ``now``.

    ``freeze_rows`` is the stored freeze list (``freezes.load``), or ``None`` when the
    saved policy is malformed. ``windows`` is the server's stored maintenance windows.
    ``bypass_window`` is the trigger's urgency setting; it is ignored for ``regular``.
    """
    if trigger not in TRIGGERS: raise ValueError('trigger must be regular, critical or high')
    if type(now) not in (int, float) or not math.isfinite(now): raise ValueError('now must be finite epoch seconds')
    rows = _checked_rows(freeze_rows)
    windows = _valid_windows(windows)
    bypass = trigger != 'regular' and bool(bypass_window)
    rules = []

    rules.append(_rule('lifecycle', 'clear', 'Server management is enabled') if host_active else
                 _rule('lifecycle', 'blocks', 'Server management disabled or deleted; the run is cancelled'))
    rules.append(_rule('response_hold', 'blocks', 'Waiting for operation or file response reconciliation') if response_hold else
                 _rule('response_hold', 'clear', 'No response hold'))
    if rows is None:
        rules.append(_rule('freeze', 'blocks', freezes.MALFORMED+'; dispatch fails closed'))
    else:
        current = [row for row in rows if row['start'] <= now < row['end'] and freezes.applies(row, host_id)]
        until = freeze_clear(rows, host_id, now) if current else None
        rules.append(_rule('freeze', 'blocks', 'Change freeze in force: '+current[0]['reason'], until) if current else
                     _rule('freeze', 'clear', 'No change freeze covers this server'))
    if bypass:
        rules.append(_rule('window', 'bypassed', 'Urgent '+trigger+' updates bypass the maintenance window'))
    elif operations.in_window(windows, now):
        rules.append(_rule('window', 'clear', 'Maintenance window open' if windows else 'No maintenance window restriction'))
    else:
        rules.append(_rule('window', 'blocks', 'Waiting for the server maintenance window', next_window_open(windows, now)))

    blocking = [rule['rule'] for rule in rules if rule['status'] == 'blocks']
    next_at, known = (now, True) if not blocking else _next_eligible(now, host_id, bypass, host_active, response_hold, rows, windows)
    return {
        'host_id': host_id, 'trigger': trigger, 'evaluated_at': now,
        'precedence': list(RULES), 'rules': rules,
        'eligible': not blocking, 'blocking_rule': blocking[0] if blocking else None, 'blocking_rules': blocking,
        'next_eligible_at': next_at, 'next_eligible_known': known,
        'authorizes_dispatch': False,
    }


def _next_eligible(now, host_id, bypass, host_active, response_hold, rows, windows):
    if not host_active or response_hold or rows is None: return None, False
    point = now
    for _ in range(MAX_STEPS):
        cleared = freeze_clear(rows, host_id, point)
        opened = cleared if bypass else next_window_open(windows, cleared)
        if opened is None: return None, False
        if opened == point: return point, True
        point = opened
    return None, False
