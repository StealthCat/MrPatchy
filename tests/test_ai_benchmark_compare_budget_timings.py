"""Comparison of optional capped fixture timing evidence."""

import pytest

from tests.test_ai_benchmark_control_mode import capped_budget, report
from tools.compare_ai_benchmarks import ComparisonError, compare


def capped_report(execution='serial', concurrency=1, *, measured=True):
    sample = report(execution, concurrency, ai_control_mode='daily_cap', fixture_budget=capped_budget())
    if measured:
        sample['stages'].update(
            budget_reservation={'count': 12, 'p50_ms': 4, 'p95_ms': 10},
            budget_reconciliation={'count': 12, 'p50_ms': 3, 'p95_ms': 8},
        )
    return sample


@pytest.mark.parametrize('mode', ['daily_cap', 'rate_and_daily'])
def test_complete_reports_compare_both_budget_stages(mode):
    baseline = capped_report()
    candidate = capped_report('parallel', 4)
    candidate['stages']['budget_reservation']['p95_ms'] = 14
    candidate['stages']['budget_reconciliation']['p50_ms'] = 2
    if mode == 'rate_and_daily':
        for sample in (baseline, candidate):
            sample.update(
                ai_control_mode=mode, elapsed_seconds=26, runs_per_second=0.308,
                fixture_rate={'starts_per_hour': 1000, 'admitted_starts': 8, 'dispatch_wait_seconds': 25},
            )
    result = compare(baseline, candidate)
    timings = result['budget_timings']
    assert result['capability_equivalent']
    assert timings['baseline']['budget_reservation']['count'] == 12
    assert timings['candidate']['budget_reconciliation']['count'] == 12
    assert timings['deltas']['budget_reservation']['p95_ms']['absolute'] == 4
    assert timings['deltas']['budget_reconciliation']['p50_ms']['absolute'] == -1


@pytest.mark.parametrize('missing', ['baseline', 'candidate'])
def test_older_report_has_no_invented_timing_deltas(missing):
    baseline = capped_report(measured=missing != 'baseline')
    candidate = capped_report('parallel', 4, measured=missing != 'candidate')
    timings = compare(baseline, candidate)['budget_timings']
    assert timings[missing] is None
    present = 'candidate' if missing == 'baseline' else 'baseline'
    assert timings[present]['budget_reservation']['count'] == 12
    assert timings['deltas'] is None


def test_two_older_reports_keep_the_existing_comparison_shape():
    result = compare(capped_report(measured=False), capped_report('parallel', 4, measured=False))
    assert result['capability_equivalent']
    assert 'budget_timings' not in result


@pytest.mark.parametrize(('stage', 'value', 'message'), [
    ('budget_reservation', None, 'must be an object'),
    ('budget_reconciliation', {'count': 11, 'p50_ms': 1, 'p95_ms': 2}, 'must equal settled provider calls'),
    ('budget_reservation', {'count': True, 'p50_ms': 1, 'p95_ms': 2}, 'must be a finite number'),
    ('budget_reservation', {'count': 12, 'p50_ms': 3, 'p95_ms': 2}, 'must be between'),
    ('budget_reservation', {'count': 12, 'p50_ms': -1, 'p95_ms': 2}, 'must be non-negative'),
    ('budget_reconciliation', {'count': 12, 'p50_ms': 1, 'p95_ms': float('inf')}, 'must be a finite number'),
    ('budget_reconciliation', {'count': 12, 'p50_ms': 1, 'p95_ms': 900}, 'must be between'),
])
def test_invalid_timing_is_rejected_even_with_an_older_other_report(stage, value, message):
    candidate = capped_report('parallel', 4)
    candidate['stages'][stage] = value
    with pytest.raises(ComparisonError, match=rf'candidate\.stages\.{stage}.*{message}'):
        compare(capped_report(measured=False), candidate)


def test_partial_report_identifies_the_missing_stage():
    candidate = capped_report('parallel', 4)
    del candidate['stages']['budget_reconciliation']
    with pytest.raises(ComparisonError, match=r'candidate\.stages\.budget_reconciliation.*must be an object'):
        compare(capped_report(), candidate)


def test_uncapped_report_cannot_claim_budget_stage_timings():
    candidate = report('parallel', 4)
    candidate['stages']['budget_reservation'] = {'count': 12, 'p50_ms': 1, 'p95_ms': 2}
    with pytest.raises(ComparisonError, match='candidate budget timings apply only to capped modes'):
        compare(report(), candidate)


def add_lock_samples(sample, adjustment=0):
    stages = sample.setdefault('persisted_stages', {})
    for index, name in enumerate((
        'budget_reserve_lock_wait', 'budget_reserve_lock_hold',
        'budget_reconcile_lock_wait', 'budget_reconcile_lock_hold',
    ), 1):
        stages[name] = {'count': 12, 'p50_ms': index + adjustment, 'p95_ms': index + 10 + 2 * adjustment}


@pytest.mark.parametrize('fixed_concurrency', [False, True])
def test_pair_compares_complete_budget_lock_timings(fixed_concurrency):
    baseline = capped_report()
    candidate = capped_report() if fixed_concurrency else capped_report('parallel', 4)
    baseline["database_version"] = candidate["database_version"] = "3.45.1"
    add_lock_samples(baseline)
    add_lock_samples(candidate, adjustment=3)
    result = compare(baseline, candidate, fixed_concurrency=fixed_concurrency)
    timings = result['budget_lock_timings']
    assert result['capability_equivalent']
    assert timings['baseline'] == baseline['persisted_stages']
    assert timings['candidate'] == candidate['persisted_stages']
    for stage in timings['baseline']:
        assert timings['deltas'][stage]['p50_ms']['absolute'] == 3
        assert timings['deltas'][stage]['p95_ms']['absolute'] == 6


def test_budget_lock_evidence_keeps_older_pairs_comparable():
    baseline = capped_report()
    candidate = capped_report('parallel', 4)
    assert 'budget_lock_timings' not in compare(baseline, candidate)
    add_lock_samples(candidate)

    result = compare(baseline, candidate)
    assert result['budget_lock_timings'] == {
        'baseline': None, 'candidate': candidate['persisted_stages'], 'deltas': None,
    }
    assert result['budget_timings']['deltas']


@pytest.mark.parametrize(('value', 'error'), [
    (None, 'must be an object'),
    ({'count': 13, 'p50_ms': 1, 'p95_ms': 2}, 'must not exceed settled provider calls'),
    ({'count': 12, 'p50_ms': 3, 'p95_ms': 2}, 'must be between'),
    ({'count': 12, 'p50_ms': 1, 'p95_ms': float('inf')}, 'must be a finite number'),
])
def test_rejects_invalid_budget_lock_evidence_even_in_mixed_pair(value, error):
    sample = capped_report('parallel', 4)
    add_lock_samples(sample)
    sample['persisted_stages']['budget_reconcile_lock_hold'] = value
    with pytest.raises(ComparisonError, match=rf'candidate\.persisted_stages\.budget_reconcile_lock_hold.*{error}'):
        compare(capped_report(), sample)


def test_budget_lock_evidence_is_not_valid_on_uncapped_fixture():
    candidate = report('parallel', 4)
    add_lock_samples(candidate)
    with pytest.raises(ComparisonError, match='candidate budget lock timings apply only to capped modes'):
        compare(report(), candidate)


def test_reserve_lock_timings_still_cover_every_settled_call():
    sample = capped_report('parallel', 4)
    add_lock_samples(sample)
    sample['persisted_stages']['budget_reserve_lock_hold']['count'] = 11
    with pytest.raises(ComparisonError, match=r'budget_reserve_lock_hold\.count must equal settled provider calls'):
        compare(capped_report(), sample)


def test_unlocked_settlements_leave_reconcile_lock_timings_optional():
    """#2176: settlements at or below the reservation take no budget lock."""
    baseline = capped_report()
    candidate = capped_report('parallel', 4)
    add_lock_samples(baseline)
    add_lock_samples(candidate, adjustment=3)
    for name in ('budget_reconcile_lock_wait', 'budget_reconcile_lock_hold'):
        del candidate['persisted_stages'][name]
    timings = compare(baseline, candidate)['budget_lock_timings']
    assert timings['candidate'] == candidate['persisted_stages']
    assert set(timings['deltas']) == {'budget_reserve_lock_wait', 'budget_reserve_lock_hold'}
    assert timings['deltas']['budget_reserve_lock_hold']['p50_ms']['absolute'] == 3

    # Fewer locked settlements than calls, or none recorded, are valid but not compared.
    candidate['persisted_stages'].update(
        budget_reconcile_lock_wait={'count': 2, 'p50_ms': 1, 'p95_ms': 2},
        budget_reconcile_lock_hold={'count': 2, 'p50_ms': 1, 'p95_ms': 2},
    )
    timings = compare(baseline, candidate)['budget_lock_timings']
    assert timings['deltas']['budget_reconcile_lock_hold']['p50_ms']['absolute'] == -3
    for name in ('budget_reconcile_lock_wait', 'budget_reconcile_lock_hold'):
        candidate['persisted_stages'][name] = {'count': 0, 'p50_ms': None, 'p95_ms': None}
    assert 'budget_reconcile_lock_wait' not in compare(baseline, candidate)['budget_lock_timings']['deltas']


@pytest.mark.parametrize(('stages', 'error'), [
    ({'budget_reconcile_lock_wait': None}, 'budget_reconcile_lock_wait must be an object'),
    ({'budget_reconcile_lock_wait': {'count': 2, 'p50_ms': 1, 'p95_ms': 2}}, 'wait and hold counts must match'),
])
def test_reconcile_lock_timings_stay_paired(stages, error):
    sample = capped_report('parallel', 4)
    add_lock_samples(sample)
    for name, value in stages.items():
        if value is None:
            del sample['persisted_stages'][name]
        else:
            sample['persisted_stages'][name] = value
    with pytest.raises(ComparisonError, match=error):
        compare(capped_report(), sample)
