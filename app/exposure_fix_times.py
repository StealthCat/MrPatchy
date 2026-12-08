"""Pure time-to-fix cohort report over the CVE exposure ledger (#2430, part of #344).

The durable ledger (``advisories.ExposureHistory``) records when an
administrator-run advisory scan first classified an advisory/package pair as
affecting a server and when a later scan of the same package observed a fixed
or unaffected version (or stopped listing the advisory). This module turns a
cohort of those rows into a bounded report with an explicit denominator, time
window and freshness policy. It performs no database, network, provider or
SSH call and never mutates its input.

Semantics, chosen so that missing or ambiguous evidence never reads as fixed:

* **Cohort / denominator.** Rows whose ``first_affected_at`` lies in
  ``[window_start, window_end)``. Malformed rows are excluded from the
  denominator and counted separately as ``invalid``.
* **Fixed.** Only a ``fixed`` or ``unaffected`` resolution of a row that was
  never reopened contributes a duration (``resolved_at - first_affected_at``).
  The ledger keeps only the first affected time and the latest resolution, so a
  reopened row's per-interval timing is unknown; it is counted as
  ``resolved_after_reopen`` and excluded from the duration statistics.
* **Not listed.** A ``not-listed`` resolution means the advisory service no
  longer matched the installed version, which is not evidence of a fix. It is
  counted separately and never as fixed.
* **Open.** An unresolved row is ``open`` when its last scan observation is
  within ``freshness_seconds`` of ``now``; otherwise it is ``stale``: its
  current state is unknown and it is never counted as compliant.
* **Effective fix.** Version resolution does not confirm that a restart or
  reboot made the fix effective, so ``effective_fix_verified`` is always 0 with
  ``effective_fix_basis`` = ``version_only``.
"""
import math

FIXED_STATUSES = frozenset({'fixed', 'unaffected'})
NOT_LISTED = 'not-listed'
# 9999-12-31T23:59:59Z. Bounding before any float conversion keeps oversized
# integers from raising OverflowError.
MAX_TIMESTAMP = 253402300799
MAX_FRESHNESS_SECONDS = 366 * 86400
MAX_REOPENED = 1_000_000_000
MAX_ROWS = 1_000_000
COVERAGE = ('Time to fix covers exposures whose first affected advisory scan falls inside the window. Durations run '
    'from the first affected scan to the first scan that observed a fixed or unaffected version, so they are bounded '
    'by scan frequency: the real exposure may have started earlier and ended at any point before the resolving scan. '
    'Exposures resolved only because the advisory stopped being listed, exposures that were reopened, and open '
    'exposures with no recent scan are counted separately and never as fixed. Version resolution is not a verified '
    'effective fix: required service restarts or reboots are not confirmed.')


def _timestamp(value):
    """Return a bounded non-negative timestamp as float, or None when malformed."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if not 0 <= value <= MAX_TIMESTAMP:
        return None
    return float(value)


def _parameter(value, name):
    stamp = _timestamp(value)
    if stamp is None:
        raise ValueError(name + ' must be a finite timestamp between 0 and ' + str(MAX_TIMESTAMP))
    return stamp


def _nearest_rank(ordered, fraction):
    """Nearest-rank percentile of a non-empty ascending list."""
    return ordered[max(1, math.ceil(fraction * len(ordered))) - 1]


def _classify(row, start, end, current, freshness):
    """Return (bucket, duration) for one row, or ('invalid', None) / (None, None) outside the window."""
    if not isinstance(row, dict):
        return 'invalid', None
    first = _timestamp(row.get('first_affected_at'))
    observed = _timestamp(row.get('last_observed_at'))
    raw_resolved = row.get('resolved_at')
    resolved = 0.0 if raw_resolved is None else _timestamp(raw_resolved)
    reopened = row.get('reopened', 0)
    reopened = 0 if reopened is None else reopened
    if (first is None or first <= 0 or observed is None or resolved is None
            or type(reopened) is not int or not 0 <= reopened <= MAX_REOPENED):
        return 'invalid', None
    if first > current or observed > current or resolved > current or observed < first:
        return 'invalid', None
    if not start <= first < end:
        return None, None
    if resolved:
        if resolved < first:
            return 'invalid', None
        status = row.get('resolved_status')
        if status == NOT_LISTED:
            return 'resolved_not_listed', None
        if status not in FIXED_STATUSES:
            return 'invalid', None
        if reopened:
            return 'resolved_after_reopen', None
        return 'fixed', resolved - first
    if current - observed > freshness:
        return 'stale', None
    return 'open', current - first


def summarize(rows, window_start, window_end, now, freshness_seconds):
    """Summarize time to fix for ledger ``rows`` first affected in ``[window_start, window_end)``.

    ``rows`` are dictionaries with ``first_affected_at``, ``last_observed_at``,
    ``resolved_at`` (0 or None while open), ``resolved_status`` and
    ``reopened``, as stored in ``advisories.ExposureHistory``.
    """
    start = _parameter(window_start, 'window_start')
    end = _parameter(window_end, 'window_end')
    current = _parameter(now, 'now')
    if end <= start:
        raise ValueError('window_end must be after window_start')
    if end > current:
        raise ValueError('window_end must not be after now')
    if (isinstance(freshness_seconds, bool) or type(freshness_seconds) is not int
            or not 0 < freshness_seconds <= MAX_FRESHNESS_SECONDS):
        raise ValueError('freshness_seconds must be an integer between 1 and ' + str(MAX_FRESHNESS_SECONDS))
    if not isinstance(rows, (list, tuple)):
        raise ValueError('rows must be a list')
    if len(rows) > MAX_ROWS:
        raise ValueError('rows exceed the bound of ' + str(MAX_ROWS))

    counts = {'fixed': 0, 'resolved_after_reopen': 0, 'resolved_not_listed': 0, 'open': 0, 'stale': 0}
    invalid = 0
    durations = []
    open_ages = []
    for row in rows:
        bucket, seconds = _classify(row, start, end, current, freshness_seconds)
        if bucket is None:
            continue
        if bucket == 'invalid':
            invalid += 1
            continue
        counts[bucket] += 1
        if bucket == 'fixed':
            durations.append(seconds)
        elif bucket == 'open':
            open_ages.append(seconds)
    cohort = sum(counts.values())
    durations.sort()
    stats = None
    if durations:
        stats = {'count': len(durations), 'median_seconds': _nearest_rank(durations, 0.5),
                 'p90_seconds': _nearest_rank(durations, 0.9), 'max_seconds': durations[-1]}
    return {
        'window': {'start': start, 'end': end}, 'as_of': current, 'freshness_seconds': freshness_seconds,
        'cohort': cohort, **counts, 'invalid': invalid,
        'fixed_rate': counts['fixed'] / cohort if cohort else None,
        'time_to_fix': stats,
        'oldest_open_age_seconds': max(open_ages) if open_ages else None,
        'effective_fix_verified': 0, 'effective_fix_basis': 'version_only',
        'coverage': COVERAGE,
    }
