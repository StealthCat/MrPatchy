"""Pure persistence and hysteresis contract for device-health alert state (#2356, part of #342).

Device-health summaries such as the SMART/NVMe disk summary (#2351) and the
kernel-error summary (#2346) each report one status per collection: ``failing``,
``attention``, ``unknown`` or ``clear``. Raising and clearing an alert on every
single collection would flap whenever a signal hovers near a threshold. This
module turns a sequence of those statuses into one debounced alert level.

- **Persistence.** An alert is raised only after ``attention_raise_after``
  consecutive ``attention``-or-worse observations. ``failing`` has its own
  ``failing_raise_after`` count, which can be smaller, so a failing disk is not
  held back by the attention count.
- **Hysteresis.** A raised alert clears only after ``clear_after`` consecutive
  ``clear`` observations. A ``failing`` level drops to ``attention`` only after
  ``clear_after`` consecutive observations that are not failing.
- **Unknown never decides.** An ``unknown`` or stale observation never raises and
  never clears an alert. It breaks the clear and de-escalation streaks, because it
  cannot confirm improvement. It keeps the raise streaks without advancing them.
  Future, duplicate and out-of-order observations are rejected and leave the state
  unchanged. A collection gap longer than ``max_gap_seconds`` resets every streak,
  so persistence always needs contiguous evidence.
- **Bounded state.** The state is a fixed set of keys. Streak counters are capped
  at ``STREAK_CAP``, so storage stays constant however long a server runs.

The module performs no I/O, collection, storage, notification or remediation, and
health_trends uses its result for the advisory dashboard. Every result carries ``authorization: False`` and
``remediation: None``: an alert level is a monitoring signal, never permission to
act on a server.
"""
from datetime import datetime, timedelta, timezone

CONTRACT_VERSION = 1

STATUSES = ('clear', 'unknown', 'attention', 'failing')
LEVELS = ('none', 'attention', 'failing')

# Upper bound of every count setting; counters are capped here so state stays bounded.
STREAK_CAP = 20

DEFAULT_POLICY = {
    'attention_raise_after': 3,
    'failing_raise_after': 1,
    'clear_after': 3,
    'max_gap_seconds': 3 * 3600,
    'max_age_seconds': 2 * 3600,
    'future_skew_seconds': 300,
}

POLICY_BOUNDS = {
    'attention_raise_after': (1, STREAK_CAP),
    'failing_raise_after': (1, STREAK_CAP),
    'clear_after': (1, STREAK_CAP),
    'max_gap_seconds': (60, 7 * 86400),
    'max_age_seconds': (60, 7 * 86400),
    'future_skew_seconds': (0, 3600),
}

_COUNTERS = ('attention_streak', 'failing_streak', 'clear_streak', 'non_failing_streak')
STATE_KEYS = frozenset(('contract_version', 'level', 'level_since', 'last_collected_at') + _COUNTERS)

# Named observation gaps, in the order they are reported.
GAPS = (
    'invalid_observation',
    'future_observation',
    'duplicate_observation',
    'out_of_order_observation',
    'stale_observation',
    'unknown_status',
    'collection_gap',
)


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def validate_policy(policy=None):
    """Return the effective policy, or raise ``ValueError`` naming the bad field."""
    if policy is None:
        return dict(DEFAULT_POLICY)
    if not isinstance(policy, dict):
        raise ValueError('policy must be a mapping')
    unknown = sorted(set(policy) - set(DEFAULT_POLICY), key=str)
    if unknown:
        raise ValueError(f'unknown policy field: {unknown[0]}')
    effective = dict(DEFAULT_POLICY)
    for field, value in policy.items():
        low, high = POLICY_BOUNDS[field]
        if not _is_int(value) or not low <= value <= high:
            raise ValueError(f'{field} must be an integer from {low} to {high}')
        effective[field] = value
    if effective['failing_raise_after'] > effective['attention_raise_after']:
        raise ValueError('failing_raise_after must not exceed attention_raise_after')
    if effective['max_age_seconds'] > effective['max_gap_seconds']:
        raise ValueError('max_age_seconds must not exceed max_gap_seconds')
    return effective


def _parse_time(value):
    """Return an aware UTC datetime from an aware datetime or ISO 8601 text, else ``None``."""
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and 0 < len(value) <= 64:
        text = value[:-1] + '+00:00' if value.endswith(('Z', 'z')) else value
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _format_time(value):
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def initial_state():
    """Return the state of a signal that has never been observed."""
    state = {'contract_version': CONTRACT_VERSION, 'level': 'none', 'level_since': None,
             'last_collected_at': None}
    state.update({counter: 0 for counter in _COUNTERS})
    return state


def validate_state(state):
    """Return a copy of a stored state, or raise ``ValueError`` if it is malformed."""
    if not isinstance(state, dict):
        raise ValueError('state must be a mapping')
    if set(state) != STATE_KEYS:
        raise ValueError('state has missing or unexpected fields')
    if state['contract_version'] != CONTRACT_VERSION or not _is_int(state['contract_version']):
        raise ValueError('unsupported state contract_version')
    if state['level'] not in LEVELS:
        raise ValueError('invalid state level')
    for counter in _COUNTERS:
        if not _is_int(state[counter]) or not 0 <= state[counter] <= STREAK_CAP:
            raise ValueError(f'invalid state {counter}')
    if state['failing_streak'] > state['attention_streak']:
        raise ValueError('state failing_streak exceeds attention_streak')
    if state['clear_streak'] > state['non_failing_streak']:
        raise ValueError('state clear_streak exceeds non_failing_streak')
    if state['attention_streak'] and state['clear_streak']:
        raise ValueError('state has both raise and clear streaks')
    last = state['last_collected_at']
    if last is not None and (not isinstance(last, str) or _parse_time(last) is None):
        raise ValueError('invalid state last_collected_at')
    since = state['level_since']
    if state['level'] == 'none':
        if since is not None:
            raise ValueError('state level_since must be empty without an alert')
    elif not isinstance(since, str) or _parse_time(since) is None:
        raise ValueError('invalid state level_since')
    return dict(state)


def _result(state, *, accepted, status, transition, gaps):
    return {
        'contract_version': CONTRACT_VERSION,
        'accepted': accepted,
        'observation_status': status,
        'level': state['level'],
        'transition': transition,
        'gaps': [gap for gap in GAPS if gap in gaps],
        'state': state,
        'authorization': False,
        'remediation': None,
    }


def _bump(value):
    return min(value + 1, STREAK_CAP)


def evaluate(previous_state, observation, now, policy=None):
    """Apply one observation to ``previous_state`` and return the debounced result.

    ``previous_state`` is ``None`` for a never-observed signal or a state from an
    earlier call. ``observation`` is ``{'collected_at': <aware datetime or ISO
    8601 text>, 'status': <one of STATUSES>}``. ``now`` is an aware datetime.

    A malformed policy, state or ``now`` raises ``ValueError``: those are caller
    errors. A malformed, future, duplicate or out-of-order observation is
    rejected with ``accepted: False`` and the previous state unchanged.
    """
    effective = validate_policy(policy)
    state = initial_state() if previous_state is None else validate_state(previous_state)
    current = _parse_time(now)
    if current is None:
        raise ValueError('now must be an aware datetime')

    if (not isinstance(observation, dict) or set(observation) != {'collected_at', 'status'}
            or not isinstance(observation['status'], str) or observation['status'] not in STATUSES):
        return _result(state, accepted=False, status=None, transition=None, gaps={'invalid_observation'})
    collected = _parse_time(observation['collected_at'])
    if collected is None:
        return _result(state, accepted=False, status=None, transition=None, gaps={'invalid_observation'})
    if collected > current + timedelta(seconds=effective['future_skew_seconds']):
        return _result(state, accepted=False, status=None, transition=None, gaps={'future_observation'})
    last = _parse_time(state['last_collected_at']) if state['last_collected_at'] else None
    if last is not None and collected == last:
        return _result(state, accepted=False, status=None, transition=None, gaps={'duplicate_observation'})
    if last is not None and collected < last:
        return _result(state, accepted=False, status=None, transition=None, gaps={'out_of_order_observation'})

    gaps = set()
    status = observation['status']
    if current - collected > timedelta(seconds=effective['max_age_seconds']):
        status = 'unknown'
        gaps.add('stale_observation')
    elif status == 'unknown':
        gaps.add('unknown_status')
    if last is not None and collected - last > timedelta(seconds=effective['max_gap_seconds']):
        gaps.add('collection_gap')
        for counter in _COUNTERS:
            state[counter] = 0
    state['last_collected_at'] = _format_time(collected)

    level = state['level']
    if status == 'unknown':
        # Cannot confirm improvement, and cannot confirm the problem either.
        state['clear_streak'] = 0
        state['non_failing_streak'] = 0
    elif status == 'clear':
        state['attention_streak'] = 0
        state['failing_streak'] = 0
        state['clear_streak'] = _bump(state['clear_streak'])
        state['non_failing_streak'] = _bump(state['non_failing_streak'])
    elif status == 'attention':
        state['attention_streak'] = _bump(state['attention_streak'])
        state['failing_streak'] = 0
        state['clear_streak'] = 0
        state['non_failing_streak'] = _bump(state['non_failing_streak'])
    else:  # failing
        state['attention_streak'] = _bump(state['attention_streak'])
        state['failing_streak'] = _bump(state['failing_streak'])
        state['clear_streak'] = 0
        state['non_failing_streak'] = 0

    new_level = level
    if level != 'none' and state['clear_streak'] >= effective['clear_after']:
        new_level = 'none'
    elif level == 'failing':
        if state['non_failing_streak'] >= effective['clear_after']:
            new_level = 'attention'
    elif state['failing_streak'] >= effective['failing_raise_after']:
        new_level = 'failing'
    elif level == 'none' and state['attention_streak'] >= effective['attention_raise_after']:
        new_level = 'attention'

    transition = None
    if new_level != level:
        rank = LEVELS.index
        if new_level == 'none':
            transition = 'cleared'
        elif level == 'none':
            transition = 'raised'
        elif rank(new_level) > rank(level):
            transition = 'escalated'
        else:
            transition = 'de-escalated'
        state['level'] = new_level
        state['level_since'] = None if new_level == 'none' else state['last_collected_at']
        if new_level == 'none':
            # The clear count is spent; a new alert needs a fresh clear streak.
            state['clear_streak'] = 0
            state['non_failing_streak'] = 0
        # On de-escalation the clear streak keeps counting towards clearing the attention level.
    return _result(state, accepted=True, status=status, transition=transition, gaps=gaps)
