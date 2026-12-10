"""Keep a daily-cap test inside one budget window (#2556).

The daily cap resets at local midnight in ``ai_budget_timezone``, and every reservation
derives its window from ``time.time()``. A test that reserves more than once and expects
those reservations to share one window fails when a slow run (for example a MySQL shard)
straddles the reset: the later reservation correctly sees a fresh, empty day.

``pin_midday_utc`` moves the process clock forward to the next 12:00 UTC while keeping
its real pace, so a test has twelve hours before the next UTC reset. It only moves the
clock forward, so time-based state created before the test (leases, sessions, caches)
looks older rather than newer. Tests that deliberately cross a reset still do so by
shifting ``time.time`` further themselves; that shift composes with this one.
Import from here, not conftest.
"""
import time

DAY = 86400
MIDDAY = DAY // 2


def midday_shift(now):
    """Return the non-negative shift that moves ``now`` to the next 12:00 UTC (0 if already there)."""
    return (MIDDAY - now % DAY) % DAY


def pin_midday_utc(monkeypatch):
    """Patch ``time.time`` to run at real pace from the next 12:00 UTC; return the shift."""
    real = time.time
    shift = midday_shift(real())
    monkeypatch.setattr(time, 'time', lambda: real() + shift)
    return shift
