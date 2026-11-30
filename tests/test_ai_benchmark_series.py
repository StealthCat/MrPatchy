import json
from pathlib import Path
import subprocess
import sys

import pytest

from tests.test_ai_benchmark_compare import report
from tests.test_ai_benchmark_control_mode import capped_budget


TOOL = Path(__file__).resolve().parents[1] / 'tools' / 'compare_ai_benchmark_series.py'


def make_pairs(tmp_path, mutate=None):
    pairs = []
    for index, (serial_time, parallel_time) in enumerate(((2, 1), (4, 2), (8, 1)), 1):
        baseline = report()
        candidate = report('parallel', 4)
        for data, elapsed in ((baseline, serial_time), (candidate, parallel_time)):
            data.update(elapsed_seconds=elapsed, runs_per_second=8 / elapsed, database_version='3.50.4')
        candidate['stages']['provider']['p50_ms'] = 2 * index
        if mutate is not None:
            mutate(index, baseline, candidate)
        serial = tmp_path / f'serial-{index}.json'
        parallel = tmp_path / f'parallel-{index}.json'
        serial.write_text(json.dumps(baseline), encoding='utf-8')
        parallel.write_text(json.dumps(candidate), encoding='utf-8')
        pairs.append((serial, parallel))
    return pairs


def run_series(pairs, *options):
    return subprocess.run(
        [sys.executable, str(TOOL), *options,
         *(argument for pair in pairs for argument in ('--pair', *map(str, pair)))],
        text=True, capture_output=True, check=False,
    )


def test_series_reports_paired_medians_and_ranges(tmp_path):
    def latency(index, _baseline, candidate):
        candidate['stages']['provider']['p95_ms'] = (35, 14, 20)[index - 1]

    result = run_series(make_pairs(tmp_path, latency))
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert output['capability_equivalent'] and output['fixture_only']
    assert output['pair_count'] == 3
    assert output['serial']['concurrency'] == 1
    assert output['parallel']['concurrency'] == 4
    assert output['capability']['provider_calls'] == 12
    assert 'budget_timing_differences' not in output
    assert output['paired_differences']['elapsed_seconds']['absolute'] == {'median': -2, 'min': -7, 'max': -1}
    assert output['paired_differences']['elapsed_seconds']['percent']['median'] == -50
    assert output['paired_differences']['runs_per_second']['absolute'] == {'median': 4, 'min': 2, 'max': 7}
    assert output['stage_p50_ms_differences']['provider'] == {'median': -6, 'min': -8, 'max': -4}
    assert output['stage_p95_ms_differences']['provider'] == {'median': 0, 'min': -6, 'max': 15}
    assert [pair['elapsed_seconds']['absolute'] for pair in output['pairs']] == [-1, -2, -7]
    if 'serial_peak_provider_requests' in output['pairs'][0]:
        assert all(pair['serial_peak_provider_requests'] is None for pair in output['pairs'])


@pytest.mark.parametrize('workers', [1, 4])
def test_fixed_concurrency_series_reports_baseline_and_candidate(tmp_path, workers):
    execution = 'serial' if workers == 1 else 'parallel'

    def matched(index, baseline, candidate):
        baseline.update(execution=execution, concurrency=workers, peak_provider_requests=1)
        candidate.update(execution=execution, concurrency=workers, peak_provider_requests=min(index, workers))

    pairs = make_pairs(tmp_path, matched)
    assert run_series(pairs).returncode == 2, 'same worker count requires an explicit mode'
    result = run_series(pairs, '--fixed-concurrency')
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert output['fixture_only'] and output['capability_equivalent']
    assert output['comparison_mode'] == 'fixed_concurrency'
    assert output['baseline']['concurrency'] == output['candidate']['concurrency'] == workers
    assert 'serial' not in output and 'parallel' not in output
    assert output['pair_count'] == 3
    assert output['pairs'][0]['baseline_report'] == pairs[0][0].name
    assert output['pairs'][0]['candidate_report'] == pairs[0][1].name
    assert [row['candidate_peak_provider_requests'] for row in output['pairs']] == [
        min(index, workers) for index in (1, 2, 3)
    ]
    assert output['paired_differences']['elapsed_seconds']['absolute']['median'] == -2
    assert 'candidate minus baseline' in output['interpretation']


@pytest.mark.parametrize('match_within_pair', [False, True])
def test_fixed_concurrency_series_refuses_inconsistent_workers(tmp_path, match_within_pair):
    def change_workers(index, baseline, candidate):
        baseline.update(execution='parallel', concurrency=4)
        if index == 2:
            candidate.update(concurrency=3)
            if match_within_pair:
                baseline.update(concurrency=3)

    result = run_series(make_pairs(tmp_path, change_workers), '--fixed-concurrency')
    assert result.returncode == 2
    expected = ('workload or execution settings differ' if match_within_pair
                else 'fixed-concurrency comparison requires identical concurrency')
    assert f'pair 2: {expected}' in result.stderr


@pytest.mark.parametrize('count', [2, 21])
def test_series_rejects_pair_counts_outside_the_bounds(tmp_path, count):
    pairs = make_pairs(tmp_path)
    result = run_series((pairs * count)[:count])
    assert result.returncode == 2
    assert 'provide 3 to 20 matched pairs' in result.stderr


def test_series_rejects_copies_of_a_report(tmp_path):
    pairs = make_pairs(tmp_path)
    serial, _ = pairs[0]
    copy, _ = pairs[1]
    copy.write_text(json.dumps(json.loads(serial.read_text()), indent=2, sort_keys=True), encoding='utf-8')
    result = run_series(pairs)
    assert result.returncode == 2
    assert 'pair 2: report reused' in result.stderr


@pytest.mark.parametrize(('field', 'value'), [
    ('database_version', '3.51.0'),
    ('provider_delay_ms', 40),
    ('workload_fingerprint', {'version': 1, 'sha256': 'b' * 64}),
])
def test_series_refuses_drift_across_pairs(tmp_path, field, value):
    def mutate(index, baseline, candidate):
        if index == 2:
            baseline[field] = candidate[field] = value

    result = run_series(make_pairs(tmp_path, mutate))
    assert result.returncode == 2
    assert 'pair 2: workload or execution settings differ' in result.stderr


def test_series_refuses_parallel_concurrency_changes(tmp_path):
    def mutate(index, baseline, candidate):
        if index == 2:
            candidate['concurrency'] = 3

    result = run_series(make_pairs(tmp_path, mutate))
    assert result.returncode == 2
    assert 'pair 2: workload or execution settings differ' in result.stderr


def test_series_uses_the_pairwise_capability_checks(tmp_path):
    def mutate(index, baseline, candidate):
        if index == 2:
            candidate['workload_fingerprint']['sha256'] = 'b' * 64

    result = run_series(make_pairs(tmp_path, mutate))
    assert result.returncode == 2
    assert 'pair 2: capability mismatch: workload_fingerprint differs' in result.stderr


@pytest.mark.parametrize('version', [None, '3.51.0'])
def test_series_needs_a_matching_recorded_database_version_in_each_pair(tmp_path, version):
    def mutate(index, baseline, candidate):
        if index == 2:
            candidate['database_version'] = version

    result = run_series(make_pairs(tmp_path, mutate))
    assert result.returncode == 2
    assert 'pair 2: both reports need the same recorded database version' in result.stderr


def test_series_requires_serial_then_parallel_in_each_pair(tmp_path):
    pairs = make_pairs(tmp_path)
    pairs[1] = pairs[1][::-1]
    result = run_series(pairs)
    assert result.returncode == 2
    assert 'pair 2: provide the serial report before the parallel report' in result.stderr



def test_series_allows_rate_wait_to_vary_between_repetitions(tmp_path):
    def mutate(index, baseline, candidate):
        for data in (baseline, candidate):
            data.update(elapsed_seconds=30 + index, runs_per_second=round(8 / (30 + index), 3),
                        ai_control_mode='rate')
            data['fixture_rate'] = {
                'starts_per_hour': 1000, 'admitted_starts': 8, 'dispatch_wait_seconds': 25 + index,
            }

    result = run_series(make_pairs(tmp_path, mutate))
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)['serial']['fixture_rate'] == {
        'starts_per_hour': 1000, 'admitted_starts': 8,
    }


def test_series_omits_stages_without_samples(tmp_path):
    def mutate(index, baseline, candidate):
        for data in (baseline, candidate):
            data.update(provider_calls=8, input_tokens=800, output_tokens=160)
            stages = data['stages']
            for stage in ('two_stage', 'ssh_evidence'):
                stages[stage] = {'count': 0, 'p50_ms': None, 'p95_ms': None}
            for stage in ('one_stage', 'provider', 'receipt_persistence', 'usage_persistence'):
                stages[stage]['count'] = 8

    result = run_series(make_pairs(tmp_path, mutate))
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    for percentile in ('p50', 'p95'):
        stages = output[f'stage_{percentile}_ms_differences']
        assert 'two_stage' not in stages and 'ssh_evidence' not in stages


def test_series_preserves_observed_provider_overlap_without_requiring_it_to_match(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(TOOL.parent))
    import compare_ai_benchmark_series as series

    compare_pair = series.compare

    def compare_with_overlap(serial, parallel, serial_name, parallel_name, **options):
        comparison = compare_pair(serial, parallel, serial_name, parallel_name, **options)
        comparison['baseline']['peak_provider_requests'] = serial['peak_provider_requests']
        comparison['candidate']['peak_provider_requests'] = parallel['peak_provider_requests']
        return comparison

    def observed(index, serial, parallel):
        serial['peak_provider_requests'] = 1
        parallel['peak_provider_requests'] = (2, 4, 3)[index - 1]

    monkeypatch.setattr(series, 'compare', compare_with_overlap)
    output = series.compare_series(make_pairs(tmp_path, observed))
    assert 'peak_provider_requests' not in output['parallel']
    assert [pair['serial_peak_provider_requests'] for pair in output['pairs']] == [1, 1, 1]
    assert [pair['parallel_peak_provider_requests'] for pair in output['pairs']] == [2, 4, 3]


def test_series_summarizes_measured_queue_timing_pairs(tmp_path):
    def observed(index, serial, parallel):
        serial['persisted_stages'] = {
            'claim_lock': {'count': 8, 'p50_ms': 10, 'p95_ms': 20},
            'claim_lock_hold': {'count': 8, 'p50_ms': 5, 'p95_ms': 10},
        }
        parallel['persisted_stages'] = {
            'claim_lock': {'count': 8, 'p50_ms': 10 + 2 * index, 'p95_ms': 20 + 3 * index},
        }
        serial['stages']['executor_wait'] = {'count': 8, 'p50_ms': 20, 'p95_ms': 80}
        if index != 2:
            parallel['stages']['executor_wait'] = {
                'count': 8, 'p50_ms': 10 if index == 1 else 50, 'p95_ms': 60 if index == 1 else 120,
            }

    result = run_series(make_pairs(tmp_path, observed))
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    typical = output['stage_p50_ms_differences']
    assert typical['executor_wait'] == {'pair_count': 2, 'median': 10, 'min': -10, 'max': 30}
    assert typical['claim_lock'] == {'pair_count': 3, 'median': 4, 'min': 2, 'max': 6}
    tail = output['stage_p95_ms_differences']
    assert tail['executor_wait'] == {'pair_count': 2, 'median': 10, 'min': -20, 'max': 40}
    assert tail['claim_lock'] == {'pair_count': 3, 'median': 6, 'min': 3, 'max': 9}
    assert 'claim_lock_hold' not in typical and 'claim_lock_hold' not in tail


def test_series_summarizes_only_pairs_with_both_persistence_measurements(tmp_path):
    def observed(index, baseline, candidate):
        baseline['persisted_stages'] = {
            'result_persistence': {'count': 8, 'p50_ms': 10, 'p95_ms': 20},
            'evidence_persistence': {'count': 4, 'p50_ms': 3, 'p95_ms': 8},
        }
        candidate['persisted_stages'] = {
            'result_persistence': {'count': 8, 'p50_ms': 10 - index, 'p95_ms': 20 + 2 * index},
        }
        if index == 2:
            candidate['persisted_stages']['evidence_persistence'] = {
                'count': 4, 'p50_ms': 2, 'p95_ms': 5,
            }

    result = run_series(make_pairs(tmp_path, observed))
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert output['persistence_timing_differences'] == {
        'result_persistence': {
            'p50_ms': {'pair_count': 3, 'median': -2, 'min': -3, 'max': -1},
            'p95_ms': {'pair_count': 3, 'median': 4, 'min': 2, 'max': 6},
        },
        'evidence_persistence': {
            'p50_ms': {'pair_count': 1, 'median': -1, 'min': -1, 'max': -1},
            'p95_ms': {'pair_count': 1, 'median': -3, 'min': -3, 'max': -3},
        },
    }


def test_series_summarizes_verified_budget_timings_from_both_sides(tmp_path):
    def capped(index, baseline, candidate):
        for data in (baseline, candidate):
            data.update(ai_control_mode='daily_cap', fixture_budget=capped_budget())
        for data, adjustment in ((baseline, 0), (candidate, index)):
            if index == 2 and data is baseline:
                continue
            data['stages'].update(
                budget_reservation={'count': 12, 'p50_ms': 4 + adjustment, 'p95_ms': 10 + 3 * adjustment},
                budget_reconciliation={'count': 12, 'p50_ms': 7 - adjustment, 'p95_ms': 12 + adjustment},
            )

    result = run_series(make_pairs(tmp_path, capped))
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert output['capability_equivalent'] and output['pair_count'] == 3
    assert output['budget_timing_differences'] == {
        'budget_reservation': {
            'p50_ms': {'pair_count': 2, 'median': 2, 'min': 1, 'max': 3},
            'p95_ms': {'pair_count': 2, 'median': 6, 'min': 3, 'max': 9},
        },
        'budget_reconciliation': {
            'p50_ms': {'pair_count': 2, 'median': -2, 'min': -3, 'max': -1},
            'p95_ms': {'pair_count': 2, 'median': 2, 'min': 1, 'max': 3},
        },
    }


def test_series_omits_budget_deltas_without_any_fully_measured_pair(tmp_path):
    def older(index, baseline, candidate):
        for data in (baseline, candidate):
            data.update(ai_control_mode='daily_cap', fixture_budget=capped_budget())
        if index > 1:
            one_side = baseline if index == 2 else candidate
            one_side['stages'].update(
                budget_reservation={'count': 12, 'p50_ms': 4, 'p95_ms': 10},
                budget_reconciliation={'count': 12, 'p50_ms': 3, 'p95_ms': 8},
            )

    result = run_series(make_pairs(tmp_path, older))
    assert result.returncode == 0, result.stderr
    assert 'budget_timing_differences' not in json.loads(result.stdout)


def test_series_summarizes_only_pairs_with_budget_lock_timings(tmp_path):
    from tests.test_ai_benchmark_compare_budget_timings import add_lock_samples

    def capped(index, baseline, candidate):
        for data in (baseline, candidate):
            data.update(ai_control_mode='daily_cap', fixture_budget=capped_budget())
        if index != 2:
            add_lock_samples(baseline)
        add_lock_samples(candidate, adjustment=index)

    result = run_series(make_pairs(tmp_path, capped))
    assert result.returncode == 0, result.stderr
    output = json.loads(result.stdout)
    assert output['pair_count'] == 3 and output['capability_equivalent']
    stages = output['budget_lock_timing_differences']
    assert len(stages) == 4
    for values in stages.values():
        assert values == {
            'p50_ms': {'pair_count': 2, 'median': 2, 'min': 1, 'max': 3},
            'p95_ms': {'pair_count': 2, 'median': 4, 'min': 2, 'max': 6},
        }
