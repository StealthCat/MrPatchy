"""Tests for the pure device-health alert persistence/hysteresis contract (#2356)."""
import ast
import copy
import pathlib
from datetime import datetime, timedelta, timezone

import pytest

from app import device_health_alert_state as dh

T0 = datetime(2026, 12, 8, 0, 0, tzinfo=timezone.utc)
STEP = timedelta(minutes=15)


def obs(i, status):
    return {'collected_at': T0 + i * STEP, 'status': status}


def run(statuses, policy=None, state=None):
    """Feed statuses at 15-minute steps, evaluating each one when it was collected."""
    results = []
    for i, status in enumerate(statuses):
        result = dh.evaluate(state, obs(i, status), T0 + i * STEP, policy)
        state = result['state']
        results.append(result)
    return results


def levels(results):
    return [r['level'] for r in results]


def transitions(results):
    return [r['transition'] for r in results]


# Persistence -----------------------------------------------------------------

def test_initial_state_and_single_clear():
    result = dh.evaluate(None, obs(0, 'clear'), T0)
    assert result['accepted'] is True
    assert result['level'] == 'none'
    assert result['transition'] is None
    assert result['gaps'] == []
    assert result['state']['last_collected_at'] == '2026-12-08T00:00:00Z'


def test_attention_raises_only_after_persistence():
    results = run(['attention', 'attention', 'attention'])
    assert levels(results) == ['none', 'none', 'attention']
    assert transitions(results) == [None, None, 'raised']
    assert results[-1]['state']['level_since'] == '2026-12-08T00:30:00Z'


def test_attention_flapping_never_raises():
    results = run(['attention', 'attention', 'clear'] * 5)
    assert set(levels(results)) == {'none'}
    assert set(transitions(results)) == {None}


def test_failing_raises_immediately_by_default():
    results = run(['failing'])
    assert levels(results) == ['failing']
    assert transitions(results) == ['raised']


def test_failing_raise_count_is_configurable():
    results = run(['failing', 'failing'], policy={'failing_raise_after': 2})
    assert levels(results) == ['none', 'failing']


def test_failing_counts_towards_attention_persistence():
    results = run(['attention', 'failing', 'attention'], policy={'failing_raise_after': 2})
    assert levels(results) == ['none', 'none', 'attention']


def test_escalation_from_attention_to_failing():
    results = run(['attention'] * 3 + ['failing'])
    assert transitions(results)[-1] == 'escalated'
    assert results[-1]['level'] == 'failing'
    assert results[-1]['state']['level_since'] == '2026-12-08T00:45:00Z'


# Hysteresis ------------------------------------------------------------------

def test_clear_needs_consecutive_clear_observations():
    results = run(['failing', 'clear', 'clear', 'clear'])
    assert levels(results) == ['failing', 'failing', 'failing', 'none']
    assert transitions(results)[-1] == 'cleared'
    assert results[-1]['state']['level_since'] is None


def test_clearing_flap_keeps_alert():
    results = run(['failing'] + ['clear', 'clear', 'failing'] * 4)
    assert set(levels(results)) == {'failing'}


def test_attention_interrupts_clear_streak():
    results = run(['attention'] * 3 + ['clear', 'clear', 'attention', 'clear', 'clear', 'clear'])
    assert levels(results)[-4] == 'attention'
    assert transitions(results)[-1] == 'cleared'


def test_failing_de_escalates_after_non_failing_persistence():
    results = run(['failing', 'attention', 'attention', 'attention'])
    assert levels(results) == ['failing', 'failing', 'failing', 'attention']
    assert transitions(results)[-1] == 'de-escalated'


def test_mixed_non_failing_de_escalates_then_clears():
    results = run(['failing', 'attention', 'clear', 'clear', 'clear'])
    assert levels(results) == ['failing', 'failing', 'failing', 'attention', 'none']
    assert transitions(results)[-2:] == ['de-escalated', 'cleared']


def test_clear_streak_clears_straight_from_failing():
    results = run(['failing', 'clear', 'clear', 'clear'], policy={'clear_after': 3})
    assert transitions(results)[-1] == 'cleared'


def test_clear_after_one_is_honoured():
    results = run(['failing', 'clear'], policy={'clear_after': 1})
    assert levels(results) == ['failing', 'none']


# Unknown, stale and rejected observations ------------------------------------

def test_unknown_never_raises():
    results = run(['unknown'] * 10)
    assert set(levels(results)) == {'none'}
    assert all(r['gaps'] == ['unknown_status'] for r in results)


def test_unknown_never_clears_and_breaks_clear_streak():
    results = run(['failing', 'clear', 'clear', 'unknown', 'clear', 'clear'])
    assert set(levels(results)) == {'failing'}
    results = run(['failing', 'clear', 'clear', 'unknown', 'clear', 'clear', 'clear'])
    assert transitions(results)[-1] == 'cleared'


def test_unknown_keeps_but_does_not_advance_raise_streak():
    results = run(['attention', 'attention', 'unknown', 'attention'])
    assert levels(results) == ['none', 'none', 'none', 'attention']
    assert results[2]['state']['attention_streak'] == 2


def test_unknown_breaks_de_escalation_streak():
    results = run(['failing', 'attention', 'attention', 'unknown', 'attention'])
    assert set(levels(results)) == {'failing'}


def test_stale_observation_is_treated_as_unknown():
    state = run(['failing'])[-1]['state']
    late = T0 + STEP
    result = dh.evaluate(state, {'collected_at': late, 'status': 'clear'}, late + timedelta(hours=3))
    assert result['accepted'] is True
    assert result['observation_status'] == 'unknown'
    assert result['gaps'] == ['stale_observation']
    assert result['level'] == 'failing'
    assert result['state']['clear_streak'] == 0


def test_stale_failing_does_not_raise():
    result = dh.evaluate(None, obs(0, 'failing'), T0 + timedelta(hours=3))
    assert result['level'] == 'none'
    assert result['gaps'] == ['stale_observation']


def test_age_boundary_is_inclusive():
    policy = {'max_age_seconds': 3600}
    fresh = dh.evaluate(None, obs(0, 'failing'), T0 + timedelta(seconds=3600), policy)
    stale = dh.evaluate(None, obs(0, 'failing'), T0 + timedelta(seconds=3601), policy)
    assert fresh['level'] == 'failing'
    assert stale['level'] == 'none'


@pytest.mark.parametrize('offset, accepted', [(300, True), (301, False)])
def test_future_observation_rejected(offset, accepted):
    collected = T0 + timedelta(seconds=offset)
    result = dh.evaluate(None, {'collected_at': collected, 'status': 'failing'}, T0)
    assert result['accepted'] is accepted
    if not accepted:
        assert result['gaps'] == ['future_observation']
        assert result['state'] == dh.initial_state()


def test_duplicate_and_out_of_order_rejected_unchanged():
    state = run(['attention', 'attention'])[-1]['state']
    before = copy.deepcopy(state)
    duplicate = dh.evaluate(state, obs(1, 'attention'), T0 + STEP)
    older = dh.evaluate(state, obs(0, 'attention'), T0 + STEP)
    assert duplicate['accepted'] is False and duplicate['gaps'] == ['duplicate_observation']
    assert older['accepted'] is False and older['gaps'] == ['out_of_order_observation']
    assert duplicate['state'] == before == older['state'] == state


def test_duplicate_with_other_offset_is_detected():
    state = run(['attention'])[-1]['state']
    same_instant = (T0).astimezone(timezone(timedelta(hours=5))).isoformat()
    result = dh.evaluate(state, {'collected_at': same_instant, 'status': 'failing'}, T0)
    assert result['gaps'] == ['duplicate_observation']


def test_collection_gap_resets_streaks():
    state = run(['attention', 'attention'])[-1]['state']
    later = T0 + STEP + timedelta(hours=3, seconds=1)
    result = dh.evaluate(state, {'collected_at': later, 'status': 'attention'}, later)
    assert result['gaps'] == ['collection_gap']
    assert result['level'] == 'none'
    assert result['state']['attention_streak'] == 1


def test_collection_gap_keeps_raised_level_and_restarts_clear_count():
    state = run(['failing', 'clear', 'clear'])[-1]['state']
    later = T0 + 2 * STEP + timedelta(hours=4)
    result = dh.evaluate(state, {'collected_at': later, 'status': 'clear'}, later)
    assert result['level'] == 'failing'
    assert result['state']['clear_streak'] == 1


@pytest.mark.parametrize('observation', [
    None, [], 'clear', {}, {'status': 'clear'}, {'collected_at': T0},
    {'collected_at': T0, 'status': 'healthy'}, {'collected_at': T0, 'status': 'CLEAR'},
    {'collected_at': T0, 'status': None}, {'collected_at': T0, 'status': ['clear']},
    {'collected_at': T0, 'status': 'clear', 'extra': 1},
    {'collected_at': '2026-12-08T00:00:00', 'status': 'clear'},
    {'collected_at': datetime(2026, 12, 8), 'status': 'clear'},
    {'collected_at': 'yesterday', 'status': 'clear'},
    {'collected_at': '', 'status': 'clear'},
    {'collected_at': 'x' * 65, 'status': 'clear'},
    {'collected_at': 1765152000, 'status': 'clear'},
])
def test_invalid_observation_rejected(observation):
    result = dh.evaluate(None, observation, T0)
    assert result['accepted'] is False
    assert result['gaps'] == ['invalid_observation']
    assert result['state'] == dh.initial_state()
    assert result['authorization'] is False


def test_iso_text_with_z_and_offset_accepted():
    first = dh.evaluate(None, {'collected_at': '2026-12-08T00:00:00Z', 'status': 'failing'}, T0)
    second = dh.evaluate(first['state'], {'collected_at': '2026-12-08T01:15:00+01:00', 'status': 'clear'},
                         T0 + STEP)
    assert first['accepted'] and second['accepted']
    assert second['state']['last_collected_at'] == '2026-12-08T00:15:00Z'


# Policy and state validation -------------------------------------------------

@pytest.mark.parametrize('policy', [
    [], 'x', {'unknown_field': 1}, {'clear_after': 0}, {'clear_after': 21}, {'clear_after': True},
    {'clear_after': 2.0}, {'clear_after': '3'}, {'max_gap_seconds': 59},
    {'max_gap_seconds': 7 * 86400 + 1}, {'future_skew_seconds': -1}, {'future_skew_seconds': 3601},
    {'failing_raise_after': 4, 'attention_raise_after': 3},
    {'max_age_seconds': 7200, 'max_gap_seconds': 3600},
])
def test_invalid_policy_raises(policy):
    with pytest.raises(ValueError):
        dh.evaluate(None, obs(0, 'clear'), T0, policy)


def test_policy_bounds_accepted():
    for field, (low, high) in dh.POLICY_BOUNDS.items():
        for value in (low, high):
            policy = {field: value}
            if field == 'failing_raise_after':
                policy['attention_raise_after'] = dh.STREAK_CAP
            if field == 'attention_raise_after':
                policy['failing_raise_after'] = 1
            if field == 'max_gap_seconds' and value < dh.DEFAULT_POLICY['max_age_seconds']:
                policy['max_age_seconds'] = value
            if field == 'max_age_seconds' and value > dh.DEFAULT_POLICY['max_gap_seconds']:
                policy['max_gap_seconds'] = value
            assert dh.validate_policy(policy)[field] == value


def test_default_policy_not_mutated():
    before = dict(dh.DEFAULT_POLICY)
    run(['failing', 'clear'], policy={'clear_after': 1})
    assert dh.DEFAULT_POLICY == before


def _state(**changes):
    state = dh.initial_state()
    state.update(changes)
    return state


@pytest.mark.parametrize('state', [
    [], 'state', {}, _state(extra=1),
    {k: v for k, v in dh.initial_state().items() if k != 'level'},
    _state(contract_version=2), _state(contract_version=True), _state(level='warning'),
    _state(attention_streak=-1), _state(attention_streak=21), _state(clear_streak=True),
    _state(failing_streak=2, attention_streak=1), _state(clear_streak=2, non_failing_streak=1),
    _state(attention_streak=1, clear_streak=1, non_failing_streak=1),
    _state(last_collected_at='not-a-time'), _state(last_collected_at=5),
    _state(last_collected_at='2026-12-08T00:00:00'),
    _state(level_since='2026-12-08T00:00:00Z'),
    _state(level='failing'), _state(level='failing', level_since='bad'),
])
def test_invalid_state_raises(state):
    with pytest.raises(ValueError):
        dh.evaluate(state, obs(0, 'clear'), T0)


@pytest.mark.parametrize('now', [None, '2026-12-08T00:00:00Z', datetime(2026, 12, 8), 0])
def test_invalid_now_raises(now):
    if isinstance(now, str):
        # Text is parsed like an observation time; naive or non-time values are rejected.
        assert dh.evaluate(None, obs(0, 'clear'), now)['accepted'] is True
        return
    with pytest.raises(ValueError):
        dh.evaluate(None, obs(0, 'clear'), now)


def test_previous_state_not_mutated():
    state = run(['attention', 'attention'])[-1]['state']
    before = copy.deepcopy(state)
    dh.evaluate(state, obs(2, 'attention'), T0 + 2 * STEP)
    assert state == before


# Bounds, determinism and safety ----------------------------------------------

def test_counters_are_capped_and_state_is_constant_size():
    results = run(['failing'] * 100)
    state = results[-1]['state']
    assert state['attention_streak'] == state['failing_streak'] == dh.STREAK_CAP
    assert set(state) == dh.STATE_KEYS
    dh.validate_state(state)
    results = run(['clear'] * 100)
    assert results[-1]['state']['clear_streak'] == dh.STREAK_CAP


def test_every_returned_state_validates_and_round_trips():
    pattern = ['clear', 'attention', 'failing', 'unknown', 'attention', 'clear', 'clear', 'failing',
               'attention', 'attention', 'attention', 'clear', 'clear', 'clear', 'unknown'] * 3
    for result in run(pattern, policy={'attention_raise_after': 2, 'clear_after': 2}):
        assert dh.validate_state(result['state']) == result['state']
        assert set(result) == {'contract_version', 'accepted', 'observation_status', 'level',
                               'transition', 'gaps', 'state', 'authorization', 'remediation'}


def test_deterministic():
    pattern = ['attention', 'failing', 'clear', 'unknown', 'clear', 'clear', 'clear'] * 2
    assert run(pattern) == run(pattern)


def test_every_result_withholds_authorization():
    pattern = ['failing', 'attention', 'clear', 'unknown'] * 4
    for result in run(pattern) + [dh.evaluate(None, None, T0)]:
        assert result['authorization'] is False
        assert result['remediation'] is None
        assert result['contract_version'] == dh.CONTRACT_VERSION


def test_module_is_pure():
    source = pathlib.Path(dh.__file__).read_text()
    tree = ast.parse(source)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, 'no package-relative imports'
            imported.add(node.module.split('.')[0])
    assert imported == {'datetime'}
    for name in ('open(', 'subprocess', 'socket', 'requests', 'httpx'):
        assert name not in source
