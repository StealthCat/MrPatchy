"""Pure, bounded fixed-resolution history for device-health resource signals (#2517, part of #342).

``append`` folds one validated ``agent_fleet_health.resources()`` summary and its
collection time into a versioned bucket history, and ``summarize`` reports the retained
window per signal. Nothing here reads a clock, database, file or network: the caller
passes ``now``. The health_trends adapter stores the result. This contract alone changes no
health state, patch preflight or response decision.

Every bucket keeps, per signal, the min, max and last value plus how many samples carried
a value, and the bucket's total sample count. An unknown value is never recorded as 0, so
coverage gaps stay visible. Malformed or foreign history is reset with a fixed reason code,
and rejected samples leave the history unchanged.
"""
import math

VERSION = 1
SIGNALS = (
    'disk_available_percent',
    'inodes_available_percent',
    'memory_available_percent',
    'cpu_pressure_avg60',
    'memory_pressure_avg60',
)
# Where each signal comes from in an ``agent_fleet_health.resources()`` summary.
_SOURCES = {
    'disk_available_percent': ('disk', 'available_percent'),
    'inodes_available_percent': ('inodes', 'available_percent'),
    'memory_available_percent': ('memory', 'available_percent'),
    'cpu_pressure_avg60': ('cpu_pressure_avg60', None),
    'memory_pressure_avg60': ('memory_pressure_avg60', None),
}

DEFAULT_BUCKET_SECONDS = 3600
MIN_BUCKET_SECONDS = 300
MAX_BUCKET_SECONDS = 86400
DEFAULT_MAX_BUCKETS = 168
MIN_BUCKETS = 1
MAX_BUCKETS = 744
# Same tolerance as agent_fleet_health.CLOCK_SKEW_SECONDS (guarded by a test).
CLOCK_SKEW_SECONDS = 120
# Samples per bucket are counted, never stored; this only rejects absurd stored counts.
_MAX_SAMPLES = 10 ** 9

APPENDED = 'appended'
REJECTED_UNAVAILABLE = 'rejected-unavailable'
REJECTED_INVALID_TIME = 'rejected-invalid-time'
REJECTED_FUTURE = 'rejected-future'
REJECTED_OUT_OF_ORDER = 'rejected-out-of-order'
REJECTED_DUPLICATE = 'rejected-duplicate'
REJECTED_EXPIRED = 'rejected-expired'
RESET_INVALID = 'reset-invalid-history'
RESET_RESOLUTION = 'reset-resolution-changed'

STATE_CURRENT = 'current'
STATE_STALE = 'stale'
STATE_EMPTY = 'empty'
STATE_INVALID = 'invalid'


def _timestamp(value):
    """Return a positive finite epoch time as float, or None. Never raises for oversized integers."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if value <= 0 or value > 10 ** 11:  # beyond year 5000: not a collection time
        return None
    return float(value)


def _percent(value):
    """Return a validated 0–100 value as float, or None when unknown. Bounds are compared before conversion."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if not 0 <= value <= 100:
        return None
    return float(value)


def _int_in(value, low, high):
    return not isinstance(value, bool) and isinstance(value, int) and low <= value <= high


def _check_config(bucket_seconds, max_buckets):
    if not _int_in(bucket_seconds, MIN_BUCKET_SECONDS, MAX_BUCKET_SECONDS):
        raise ValueError(f'bucket_seconds must be an integer from {MIN_BUCKET_SECONDS} to {MAX_BUCKET_SECONDS}')
    if not _int_in(max_buckets, MIN_BUCKETS, MAX_BUCKETS):
        raise ValueError(f'max_buckets must be an integer from {MIN_BUCKETS} to {MAX_BUCKETS}')


def _check_now(now):
    value = _timestamp(now)
    if value is None:
        raise ValueError('now must be a positive finite epoch time')
    return value


def empty(bucket_seconds=DEFAULT_BUCKET_SECONDS):
    """Return a new, empty history for ``bucket_seconds``."""
    _check_config(bucket_seconds, DEFAULT_MAX_BUCKETS)
    return {'version': VERSION, 'bucket_seconds': bucket_seconds, 'last_collected': None, 'buckets': []}


def _valid_signal(entry, samples):
    if entry is None:
        return True
    if not isinstance(entry, dict) or set(entry) != {'min', 'max', 'last', 'count'}:
        return False
    low, high, last = (_percent(entry[key]) for key in ('min', 'max', 'last'))
    if low is None or high is None or last is None or not low <= last <= high:
        return False
    return _int_in(entry['count'], 1, samples)


def _validate(history):
    """Return the history's bucket width when it is a well-formed version-1 history, else None."""
    if not isinstance(history, dict) or set(history) != {'version', 'bucket_seconds', 'last_collected', 'buckets'}:
        return None
    if history['version'] != VERSION or isinstance(history['version'], bool):
        return None
    width = history['bucket_seconds']
    if not _int_in(width, MIN_BUCKET_SECONDS, MAX_BUCKET_SECONDS):
        return None
    buckets = history['buckets']
    if not isinstance(buckets, list) or len(buckets) > MAX_BUCKETS:
        return None
    last_collected = history['last_collected']
    if not buckets:
        return width if last_collected is None else None
    last_collected = _timestamp(last_collected)
    if last_collected is None:
        return None
    previous = None
    for bucket in buckets:
        if not isinstance(bucket, dict) or set(bucket) != {'start', 'samples', 'signals'}:
            return None
        start, samples, signals = bucket['start'], bucket['samples'], bucket['signals']
        if not _int_in(start, 1, 10 ** 11) or start % width or (previous is not None and start <= previous):
            return None
        if not _int_in(samples, 1, _MAX_SAMPLES):
            return None
        if not isinstance(signals, dict) or set(signals) != set(SIGNALS):
            return None
        if not all(_valid_signal(signals[name], samples) for name in SIGNALS):
            return None
        previous = start
    if not previous <= last_collected < previous + width:
        return None  # the newest sample must fall inside the newest bucket
    return width


def _values(summary):
    values = {}
    for name in SIGNALS:
        key, field = _SOURCES[name]
        value = summary.get(key)
        if field is not None:
            value = value.get(field) if isinstance(value, dict) else None
        values[name] = _percent(value)
    return values


def _window_start(now, width, max_buckets):
    return (int(now) // width - (max_buckets - 1)) * width


def _prune(buckets, now, width, max_buckets):
    start = _window_start(now, width, max_buckets)
    kept = [bucket for bucket in buckets if bucket['start'] >= start]
    return kept[-max_buckets:]


def _copy(buckets):
    return [{'start': b['start'], 'samples': b['samples'],
             'signals': {name: None if b['signals'][name] is None else dict(b['signals'][name]) for name in SIGNALS}}
            for b in buckets]


def append(history, summary, collected, *, now, bucket_seconds=DEFAULT_BUCKET_SECONDS,
           max_buckets=DEFAULT_MAX_BUCKETS):
    """Fold one resources() summary collected at ``collected`` into ``history``.

    Returns ``{'history': <new history>, 'outcome': <code>, 'reset': <code or None>}``. The input is
    never mutated. A rejected sample returns the (possibly reset) history unchanged apart from pruning.
    Invalid configuration or ``now`` raise ``ValueError`` because they are caller errors.
    """
    _check_config(bucket_seconds, max_buckets)
    now = _check_now(now)
    reset = None
    width = _validate(history)
    if width is None:
        reset, buckets, last = (RESET_INVALID if history is not None else None), [], None
    elif width != bucket_seconds:
        reset, buckets, last = RESET_RESOLUTION, [], None
    else:
        buckets, last = _copy(history['buckets']), _timestamp(history['last_collected'])
    buckets = _prune(buckets, now, bucket_seconds, max_buckets)
    if not buckets:
        last = None

    def result(outcome):
        return {'history': {'version': VERSION, 'bucket_seconds': bucket_seconds,
                            'last_collected': last, 'buckets': buckets},
                'outcome': outcome, 'reset': reset}

    if not isinstance(summary, dict) or summary.get('state') != 'present':
        return result(REJECTED_UNAVAILABLE)
    when = _timestamp(collected)
    if when is None:
        return result(REJECTED_INVALID_TIME)
    if when > now + CLOCK_SKEW_SECONDS:
        return result(REJECTED_FUTURE)
    if last is not None and when == last:
        return result(REJECTED_DUPLICATE)
    if last is not None and when < last:
        return result(REJECTED_OUT_OF_ORDER)
    start = int(when) // bucket_seconds * bucket_seconds
    if start < _window_start(now, bucket_seconds, max_buckets):
        return result(REJECTED_EXPIRED)
    if not buckets or buckets[-1]['start'] != start:
        buckets.append({'start': start, 'samples': 0, 'signals': {name: None for name in SIGNALS}})
    bucket = buckets[-1]
    bucket['samples'] = min(bucket['samples'] + 1, _MAX_SAMPLES)
    for name, value in _values(summary).items():
        if value is None:
            continue
        entry = bucket['signals'][name]
        if entry is None:
            bucket['signals'][name] = {'min': value, 'max': value, 'last': value, 'count': 1}
        else:
            entry.update(min=min(entry['min'], value), max=max(entry['max'], value), last=value,
                         count=min(entry['count'] + 1, bucket['samples']))
    last = when
    buckets[:] = buckets[-max_buckets:]
    return result(APPENDED)


def summarize(history, *, now, max_buckets=DEFAULT_MAX_BUCKETS):
    """Summarize the retained window per signal. Pure, bounded and redacted (no hostnames, paths or text)."""
    if not _int_in(max_buckets, MIN_BUCKETS, MAX_BUCKETS):
        raise ValueError(f'max_buckets must be an integer from {MIN_BUCKETS} to {MAX_BUCKETS}')
    now = _check_now(now)
    width = _validate(history)
    base = {'bucket_seconds': width, 'window_start': None, 'window_end': None, 'buckets': 0, 'samples': 0,
            'last_collected': None, 'signals': {name: None for name in SIGNALS}}
    if width is None:
        return {'state': STATE_INVALID, **base}
    buckets = _prune(history['buckets'], now, width, max_buckets)
    if not buckets:
        return {'state': STATE_EMPTY, **base}
    last = _timestamp(history['last_collected'])
    total = sum(bucket['samples'] for bucket in buckets)
    signals = {}
    for name in SIGNALS:
        entries = [(bucket['start'], bucket['signals'][name]) for bucket in buckets if bucket['signals'][name]]
        if not entries:
            signals[name] = None
            continue
        latest_start, latest = entries[-1]
        signals[name] = {
            'min': min(entry['min'] for _, entry in entries),
            'max': max(entry['max'] for _, entry in entries),
            'latest': latest['last'], 'latest_bucket_start': latest_start,
            'coverage': {'with_value': sum(entry['count'] for _, entry in entries), 'samples': total},
        }
    state = STATE_STALE if now - last > 2 * width else STATE_CURRENT
    return {'state': state, 'bucket_seconds': width, 'window_start': buckets[0]['start'],
            'window_end': buckets[-1]['start'] + width, 'buckets': len(buckets), 'samples': total,
            'last_collected': last, 'signals': signals}
