"""Pure time-to-fix cohort report over the exposure ledger (#2430, part of #344)."""
import copy

import pytest

from app import exposure_fix_times as ft

DAY = 86400
NOW = 1_800_000_000.0
START = NOW - 30 * DAY
END = NOW
FRESH = 7 * DAY


def row(first, resolved=0, status='', observed=None, reopened=0):
    observed = (resolved or first) if observed is None else observed
    return {'first_affected_at': first, 'last_observed_at': observed, 'resolved_at': resolved,
            'resolved_status': status, 'reopened': reopened}


def report(rows, **overrides):
    args = dict(window_start=START, window_end=END, now=NOW, freshness_seconds=FRESH)
    args.update(overrides)
    return ft.summarize(rows, **args)


def test_fixed_rows_report_duration_statistics():
    rows = [row(START + DAY, START + DAY + hours * 3600, 'fixed') for hours in (1, 2, 3, 4, 5, 6, 7, 8, 9, 10)]
    result = report(rows)
    assert result['cohort'] == 10 and result['fixed'] == 10
    assert result['fixed_rate'] == 1.0
    assert result['time_to_fix'] == {'count': 10, 'median_seconds': 5 * 3600.0,
                                     'p90_seconds': 9 * 3600.0, 'max_seconds': 10 * 3600.0}


def test_unaffected_resolution_counts_as_fixed():
    result = report([row(START + DAY, START + 2 * DAY, 'unaffected')])
    assert result['fixed'] == 1 and result['time_to_fix']['median_seconds'] == DAY


def test_not_listed_is_never_fixed():
    result = report([row(START + DAY, START + 2 * DAY, 'not-listed')])
    assert result['resolved_not_listed'] == 1
    assert result['fixed'] == 0 and result['fixed_rate'] == 0.0 and result['time_to_fix'] is None


def test_reopened_resolution_is_excluded_from_durations():
    result = report([row(START + DAY, START + 9 * DAY, 'fixed', reopened=1), row(START + DAY, START + 2 * DAY, 'fixed')])
    assert result['resolved_after_reopen'] == 1 and result['fixed'] == 1
    assert result['time_to_fix']['max_seconds'] == DAY
    assert result['fixed_rate'] == 0.5


def test_open_rows_split_by_freshness_and_stale_is_never_compliant():
    fresh = row(START + DAY, observed=NOW - DAY)
    boundary = row(START + 2 * DAY, observed=NOW - FRESH)
    stale = row(START + 3 * DAY, observed=NOW - FRESH - 1)
    result = report([fresh, boundary, stale])
    assert result['open'] == 2 and result['stale'] == 1
    assert result['fixed'] == 0 and result['fixed_rate'] == 0.0
    assert result['oldest_open_age_seconds'] == NOW - (START + DAY)


def test_none_resolved_at_means_open():
    result = report([{**row(START + DAY, observed=NOW), 'resolved_at': None}])
    assert result['open'] == 1


def test_window_is_half_open_and_defines_the_denominator():
    rows = [row(START - 1, START + DAY, 'fixed'), row(START, START + DAY, 'fixed'),
            row(END - 1, observed=END - 1), row(END, observed=END)]
    result = report(rows)
    assert result['cohort'] == 2 and result['fixed'] == 1 and result['open'] == 1
    assert result['window'] == {'start': START, 'end': END}


def test_empty_cohort_has_no_rate_or_statistics():
    result = report([])
    assert result['cohort'] == 0 and result['fixed_rate'] is None
    assert result['time_to_fix'] is None and result['oldest_open_age_seconds'] is None


def test_effective_fix_is_never_claimed_from_version_resolution():
    result = report([row(START + DAY, START + 2 * DAY, 'fixed')])
    assert result['effective_fix_verified'] == 0 and result['effective_fix_basis'] == 'version_only'
    assert 'not a verified effective fix' in result['coverage']


@pytest.mark.parametrize('bad', [
    'text', None, [], True, False, float('nan'), float('inf'), -1, 0, 10 ** 400, ft.MAX_TIMESTAMP + 1,
])
def test_malformed_first_affected_is_invalid(bad):
    result = report([{**row(START + DAY), 'first_affected_at': bad}, row(START + DAY, START + 2 * DAY, 'fixed')])
    assert result['invalid'] == 1 and result['cohort'] == 1


@pytest.mark.parametrize('field,bad', [
    ('last_observed_at', 10 ** 400), ('last_observed_at', float('nan')), ('last_observed_at', None),
    ('resolved_at', 10 ** 400), ('resolved_at', -5), ('resolved_at', True), ('resolved_at', 'x'),
    ('reopened', 10 ** 400), ('reopened', -1), ('reopened', 1.0), ('reopened', True), ('reopened', 'x'),
])
def test_malformed_fields_are_invalid_without_raising(field, bad):
    item = row(START + DAY, START + 2 * DAY, 'fixed')
    item[field] = bad
    assert report([item])['invalid'] == 1


@pytest.mark.parametrize('item', [
    'not a dict', None,
    row(START + DAY, START + DAY - 1, 'fixed', observed=START + DAY),  # resolved before first affected
    row(START + DAY, START + 2 * DAY, 'pending'),  # unknown resolution status
    row(START + DAY, START + 2 * DAY, None),
    row(START + DAY, observed=START),  # observed before first affected
    row(START + DAY, observed=NOW + 1),  # observed after now
    row(START + DAY, NOW + 1, 'fixed', observed=NOW),  # resolved after now
])
def test_inconsistent_rows_are_invalid(item):
    result = report([item])
    assert result['invalid'] == 1 and result['cohort'] == 0


def test_first_affected_after_now_is_invalid():
    result = report([row(NOW + 10, observed=NOW + 10)], window_end=NOW)
    assert result['invalid'] == 1


@pytest.mark.parametrize('overrides', [
    {'window_start': 10 ** 400}, {'window_end': float('nan')}, {'now': True}, {'now': 'now'},
    {'window_start': END, 'window_end': START}, {'window_start': START, 'window_end': START},
    {'window_end': NOW + 1}, {'freshness_seconds': 0}, {'freshness_seconds': 1.5},
    {'freshness_seconds': True}, {'freshness_seconds': 10 ** 400},
    {'freshness_seconds': ft.MAX_FRESHNESS_SECONDS + 1},
])
def test_malformed_parameters_raise_value_error(overrides):
    with pytest.raises(ValueError):
        report([], **overrides)


def test_rows_must_be_a_bounded_list():
    with pytest.raises(ValueError):
        report('rows')
    with pytest.raises(ValueError):
        report({'a': 1})


def test_input_is_not_mutated():
    rows = [row(START + DAY, START + 2 * DAY, 'fixed'), row(START + DAY, observed=NOW)]
    before = copy.deepcopy(rows)
    report(rows)
    assert rows == before


def test_integer_timestamps_are_accepted():
    result = report([row(int(START) + DAY, int(START) + 2 * DAY, 'fixed')],
                    window_start=int(START), window_end=int(END), now=int(NOW))
    assert result['fixed'] == 1 and result['time_to_fix']['median_seconds'] == DAY
