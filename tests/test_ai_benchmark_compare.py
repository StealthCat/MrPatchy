import copy
import importlib.util
import json
import math
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('compare_ai_benchmarks', ROOT / 'tools' / 'compare_ai_benchmarks.py')
compare_ai_benchmarks = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare_ai_benchmarks)


def report(execution='serial', concurrency=1):
    runs = 8
    counts = {
        'run': 8, 'one_stage': 4, 'two_stage': 4, 'provider': 12,
        'ssh_evidence': 4, 'admission': 8, 'queue_age': 8,
        'receipt_persistence': 12, 'usage_persistence': 12,
    }
    return {
        'fixture_only': True, 'execution': execution, 'concurrency': concurrency,
        'provider_delay_ms': 20, 'ssh_delay_ms': 10, 'runs': runs,
        'provider_calls': 12, 'elapsed_seconds': 2.0 if concurrency == 1 else 0.75,
        'runs_per_second': 4.0 if concurrency == 1 else 10.667,
        'stages': {name: {'count': count, 'p50_ms': 0 if name == 'queue_age' else 10,
                          'p95_ms': 0 if name == 'queue_age' else 20}
                   for name, count in counts.items()},
        'input_tokens': 1200, 'output_tokens': 240,
        'workload_fingerprint': {'version': 1, 'sha256': 'a' * 64},
        'cost_status': 'unavailable: synthetic model, no paid calls', 'errors': 0,
    }


def test_comparison_reports_equivalent_deltas_and_zero_percent():
    result = compare_ai_benchmarks.compare(report(), report('parallel', 4), 'serial.json', 'parallel.json')
    assert result['capability_equivalent'] is True
    assert result['baseline']['name'] == 'serial.json'
    assert result['capability']['provider_calls'] == 12
    assert result['capability']['workload_fingerprint'] == {
        'version': 1, 'sha256': 'a' * 64,
    }
    assert result['deltas']['elapsed_seconds']['percent'] == -62.5
    assert result['deltas']['runs_per_second']['percent'] == 166.675
    queue = result['deltas']['stages']['queue_age']['p50_ms']
    assert queue['percent'] is None
    assert queue['percent_unavailable'] == 'baseline is zero'
    assert 'production performance' in result['interpretation']['scope']
    assert 'never treated as zero' in result['interpretation']['cost']


def test_comparison_reports_retained_persistence_and_missing_samples():
    baseline = report()
    candidate = report('parallel', 4)
    baseline['persisted_stages'] = {'result_persistence': {'count': 8, 'p50_ms': 4, 'p95_ms': 8}}
    candidate['persisted_stages'] = {
        'result_persistence': {'count': 8, 'p50_ms': 2, 'p95_ms': 10},
        'evidence_persistence': {'count': 4, 'p50_ms': 3, 'p95_ms': 7},
    }
    timings = compare_ai_benchmarks.compare(baseline, candidate)['persistence_timings']
    assert timings['baseline'] == baseline['persisted_stages']
    assert timings['candidate'] == candidate['persisted_stages']
    assert timings['deltas'] == {'result_persistence': {
        'p50_ms': {'baseline': 4, 'candidate': 2, 'absolute': -2, 'percent': -50,
                   'percent_unavailable': None},
        'p95_ms': {'baseline': 8, 'candidate': 10, 'absolute': 2, 'percent': 25,
                   'percent_unavailable': None},
    }}
    del baseline['persisted_stages']
    one_side = compare_ai_benchmarks.compare(baseline, candidate)['persistence_timings']
    assert one_side['baseline'] is None and one_side['deltas'] is None


@pytest.mark.parametrize('stage,count', [('result_persistence', 7), ('evidence_persistence', 8)])
def test_comparison_rejects_persistence_count_mismatch(stage, count):
    candidate = report('parallel', 4)
    candidate['persisted_stages'] = {stage: {'count': count, 'p50_ms': 3, 'p95_ms': 7}}
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=rf'{stage}\.count must match'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_comparison_keeps_unsampled_evidence_without_a_delta():
    baseline, candidate = report(), report('parallel', 4)
    for data in (baseline, candidate):
        data.update(provider_calls=8, input_tokens=800, output_tokens=160)
        for stage in ('provider', 'one_stage', 'receipt_persistence', 'usage_persistence'):
            data['stages'][stage]['count'] = 8
        empty = {'count': 0, 'p50_ms': None, 'p95_ms': None}
        for stage in ('two_stage', 'ssh_evidence'):
            data['stages'][stage] = empty.copy()
        data['persisted_stages'] = {'evidence_persistence': empty.copy()}
    persistence = compare_ai_benchmarks.compare(baseline, candidate)['persistence_timings']
    assert persistence['baseline']['evidence_persistence'] == empty
    assert persistence['candidate']['evidence_persistence'] == empty
    assert persistence['deltas'] is None

    candidate['persisted_stages']['evidence_persistence'].update(p50_ms=0, p95_ms=0)
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='percentiles must be null'):
        compare_ai_benchmarks.compare(baseline, candidate)


def test_comparison_accepts_matching_slow_provider_delays_within_the_fixture_bound():
    baseline = {**report(), 'provider_delay_ms': 5000}
    candidate = {**report('parallel', 4), 'provider_delay_ms': 5000}
    assert compare_ai_benchmarks.compare(baseline, candidate)['candidate']['provider_delay_ms'] == 5000

    candidate['provider_delay_ms'] = 4500
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='provider_delay_ms differs'):
        compare_ai_benchmarks.compare(baseline, candidate)

    candidate['provider_delay_ms'] = 5001
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=r'candidate\.provider_delay_ms.*5000'):
        compare_ai_benchmarks.compare(baseline, candidate)


@pytest.mark.parametrize('parallel_peak', [1, 4])
def test_comparison_preserves_measured_provider_peak(parallel_peak):
    baseline = {**report(), 'peak_provider_requests': 1}
    candidate = {**report('parallel', 4), 'peak_provider_requests': parallel_peak}
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['baseline']['peak_provider_requests'] == 1
    assert result['candidate']['peak_provider_requests'] == parallel_peak


def test_comparison_preserves_source_commits_without_requiring_them():
    old, new = 'a' * 40, 'b' * 40
    baseline = {**report(), 'source_commit': old, 'database_version': '3.50.4'}
    candidate = {**report(), 'source_commit': new, 'database_version': '3.50.4'}
    result = compare_ai_benchmarks.compare(baseline, candidate, fixed_concurrency=True)
    assert result['capability_equivalent'] is True
    assert result['baseline']['source_commit'] == old
    assert result['candidate']['source_commit'] == new

    del baseline['source_commit']
    mixed = compare_ai_benchmarks.compare(baseline, candidate, fixed_concurrency=True)
    assert 'source_commit' not in mixed['baseline']
    assert mixed['candidate']['source_commit'] == new


@pytest.mark.parametrize('source_commit', [None, True, 'abc', 'a' * 39 + '\n', 'A' * 40])
def test_malformed_source_commit_is_refused(source_commit):
    candidate = {**report('parallel', 4), 'source_commit': source_commit}
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=r'candidate\.source_commit'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_comparison_marks_unrecorded_provider_peak_as_unknown():
    candidate = {**report('parallel', 4), 'peak_provider_requests': 3}
    result = compare_ai_benchmarks.compare(report(), candidate)
    assert result['baseline']['peak_provider_requests'] is None
    assert result['candidate']['peak_provider_requests'] == 3


@pytest.mark.parametrize('peak', [None, False, '2', 1.5, 0, 5])
def test_comparison_rejects_invalid_provider_peak(peak):
    candidate = {**report('parallel', 4), 'peak_provider_requests': peak}
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='candidate.peak_provider_requests'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_comparison_rejects_provider_peak_above_serial_concurrency():
    baseline = {**report(), 'peak_provider_requests': 2}
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='baseline.peak_provider_requests'):
        compare_ai_benchmarks.compare(baseline, report('parallel', 4))


def test_comparison_rejects_provider_peak_above_number_of_investigations():
    candidate = {**report('parallel', 4), 'runs': 2, 'peak_provider_requests': 3}
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='candidate.peak_provider_requests'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_legacy_report_has_one_server_per_subject():
    baseline, candidate = report(), report('parallel', 4)
    candidate['fixture_hosts'] = candidate['runs']
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['baseline']['fixture_hosts'] == result['candidate']['fixture_hosts'] == 8


def with_queue_timings(execution='serial', concurrency=1, scale=1):
    value = report(execution, concurrency)
    value['stages']['executor_wait'] = {'count': 8, 'p50_ms': 5 * scale, 'p95_ms': 10 * scale}
    value['persisted_stages'] = {
        'claim_lock': {'count': 8, 'p50_ms': 2 * scale, 'p95_ms': 4 * scale},
        'claim_lock_hold': {'count': 8, 'p50_ms': 3 * scale, 'p95_ms': 6 * scale},
    }
    return value


def test_compares_each_queue_timing_with_its_own_sample_summary():
    baseline = with_queue_timings()
    candidate = with_queue_timings('parallel', 4, scale=2)
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['capability_equivalent'] is True
    timings = result['queue_timing']
    assert set(timings) == {'executor_wait', 'claim_lock', 'claim_lock_hold'}
    assert timings['executor_wait']['baseline'] == baseline['stages']['executor_wait']
    assert timings['claim_lock']['candidate'] == candidate['persisted_stages']['claim_lock']
    assert timings['claim_lock_hold']['p50_ms']['absolute'] == 3
    assert timings['executor_wait']['p95_ms']['absolute'] == 10


@pytest.mark.parametrize('new_side', ['baseline', 'candidate'])
def test_mixed_reports_only_compare_timings_measured_on_both_sides(new_side):
    base = with_queue_timings() if new_side == 'baseline' else report()
    candidate = with_queue_timings('parallel', 4) if new_side == 'candidate' else report('parallel', 4)
    legacy = candidate if new_side == 'baseline' else base
    legacy['persisted_stages'] = {'claim_lock': {'count': 8, 'p50_ms': 1, 'p95_ms': 2}}
    result = compare_ai_benchmarks.compare(base, candidate)
    missing_side = 'baseline' if new_side == 'candidate' else 'candidate'
    for stage in ('executor_wait', 'claim_lock_hold'):
        item = result['queue_timing'][stage]
        assert item[missing_side] is None and item[new_side]['count'] == 8
        assert item['p50_ms'] is None and item['p95_ms'] is None
    assert result['queue_timing']['claim_lock']['p95_ms']['absolute'] == (2 if new_side == 'candidate' else -2)


@pytest.mark.parametrize(('field', 'value'), [
    ('count', 7), ('count', 0), ('p50_ms', True), ('p50_ms', math.inf),
    ('p50_ms', -1), ('p50_ms', 100), ('p95_ms', 751),
])
def test_rejects_malformed_queue_timings(field, value):
    candidate = with_queue_timings('parallel', 4)
    candidate['persisted_stages']['claim_lock_hold'][field] = value
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='candidate.persisted_stages.claim_lock_hold'):
        compare_ai_benchmarks.compare(with_queue_timings(), candidate)


def test_legacy_claim_wait_only_keeps_the_old_output_shape():
    baseline, candidate = report(), report('parallel', 4)
    for sample in (baseline, candidate):
        sample['persisted_stages'] = {'claim_lock': {'count': 8, 'p50_ms': 2, 'p95_ms': 4}}
    assert 'queue_timing' not in compare_ai_benchmarks.compare(baseline, candidate)


@pytest.mark.parametrize(('base_layout', 'candidate_layout', 'message'), [
    ({}, {'fixture_hosts': 1, 'single_server_slots': 4}, 'fixture_hosts differs'),
    ({'fixture_hosts': 1, 'single_server_slots': 3},
     {'fixture_hosts': 1, 'single_server_slots': 4}, 'single_server_slots differs'),
    ({}, {'fixture_hosts': 9}, 'fixture_hosts must be between 1 and runs'),
    ({}, {'fixture_hosts': 2}, 'shared_server_slots must be a finite number'),
    ({}, {'fixture_hosts': 8, 'shared_server_slots': 4}, 'shared_server_slots requires a shared layout'),
    ({'fixture_hosts': 2, 'shared_server_slots': 3},
     {'fixture_hosts': 2, 'shared_server_slots': 4}, 'shared_server_slots differs'),
    ({'fixture_hosts': 2, 'shared_server_slots': 4},
     {'fixture_hosts': 3, 'shared_server_slots': 4}, 'fixture_hosts differs'),
    ({}, {'fixture_hosts': 2, 'shared_server_slots': 3}, 'concurrency exceeds shared_server_slots'),
    ({}, {'fixture_hosts': 1}, 'single_server_slots must be a finite number'),
    ({}, {'fixture_hosts': 1, 'single_server_slots': 3}, 'concurrency exceeds single_server_slots'),
    ({}, {'fixture_hosts': 1, 'single_server_slots': 5}, 'single_server_slots must be between 1 and 4'),
    ({}, {'fixture_hosts': 8, 'single_server_slots': 4}, 'single_server_slots requires one fixture server'),
])
def test_comparison_rejects_unmatched_or_invalid_host_layout(base_layout, candidate_layout, message):
    baseline = {**report(), **base_layout}
    candidate = {**report('parallel', 4), **candidate_layout}
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=message):
        compare_ai_benchmarks.compare(baseline, candidate)


def test_legacy_fixed_ssh_delay_matches_explicit_default():
    baseline = report()
    baseline.pop('ssh_delay_ms')
    result = compare_ai_benchmarks.compare(baseline, report('parallel', 4))
    assert result['baseline']['ssh_delay_ms'] == 10
    assert result['baseline']['ssh_delay_source'] == 'legacy fixed default'


def test_ssh_delay_mismatch_is_refused():
    candidate = report('parallel', 4)
    candidate['ssh_delay_ms'] = 15
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='ssh_delay_ms differs'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_legacy_reports_without_persistence_delay_match_explicit_zero():
    baseline = report()
    candidate = report('parallel', 4)
    candidate['persistence_delay_ms'] = 0
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['baseline']['persistence_delay_ms'] == 0
    assert result['baseline']['persistence_delay_source'] == 'legacy zero default'
    assert result['candidate']['persistence_delay_source'] == 'report'


def test_matching_persistence_delay_is_accepted():
    baseline = report()
    candidate = report('parallel', 4)
    baseline['persistence_delay_ms'] = candidate['persistence_delay_ms'] = 20
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['capability_equivalent'] is True
    assert result['candidate']['persistence_delay_ms'] == 20


@pytest.mark.parametrize('baseline_delay, candidate_delay', [(0, 20), (None, 20), (20, None)])
def test_persistence_delay_mismatch_is_refused(baseline_delay, candidate_delay):
    baseline = report()
    candidate = report('parallel', 4)
    for item, delay in ((baseline, baseline_delay), (candidate, candidate_delay)):
        if delay is not None:
            item['persistence_delay_ms'] = delay
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='persistence_delay_ms differs'):
        compare_ai_benchmarks.compare(baseline, candidate)


@pytest.mark.parametrize('value', [-1, 1001, True, '20', None, float('nan')])
def test_malformed_persistence_delay_is_refused(value):
    candidate = report('parallel', 4)
    candidate['persistence_delay_ms'] = value
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='candidate.persistence_delay_ms'):
        compare_ai_benchmarks.compare(report(), candidate)


@pytest.mark.parametrize('count', [0, 5000])
def test_matching_retained_history_is_accepted(count):
    baseline = report()
    candidate = report('parallel', 4)
    if count:
        baseline['retained_history_rows'] = count
    candidate['retained_history_rows'] = count
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['baseline']['retained_history_rows'] == count
    assert result['candidate']['retained_history_rows'] == count


@pytest.mark.parametrize('baseline_count', [None, 0, 1000])
def test_mismatched_retained_history_is_refused(baseline_count):
    baseline = report()
    candidate = report('parallel', 4)
    if baseline_count is not None:
        baseline['retained_history_rows'] = baseline_count
    candidate['retained_history_rows'] = 5000
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='retained_history_rows differs'):
        compare_ai_benchmarks.compare(baseline, candidate)


@pytest.mark.parametrize('count', [-1, 50001, True, '5000', None, 1.5])
def test_malformed_retained_history_is_refused(count):
    candidate = report('parallel', 4)
    candidate['retained_history_rows'] = count
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='candidate.retained_history_rows'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_legacy_reports_use_fixed_two_second_queue_age():
    baseline = report()
    candidate = report('parallel', 4)
    candidate['initial_fixture_queue_age_seconds'] = 2
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['baseline']['queue_age_seconds'] == 2
    assert result['baseline']['queue_age_source'] == 'legacy fixed default'
    assert result['candidate']['queue_age_seconds'] == 2
    assert result['candidate']['queue_age_source'] == 'report initial fixture field'


def test_matching_configured_queue_age_is_accepted():
    baseline = report()
    candidate = report('parallel', 4)
    for item in (baseline, candidate):
        item['queue_age_seconds'] = 60
        item['initial_fixture_queue_age_seconds'] = 60
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['capability_equivalent'] is True
    assert result['candidate']['queue_age_seconds'] == 60
    assert result['candidate']['queue_age_source'] == 'report'


def test_maximum_seeded_queue_age_with_fixture_overhead_is_accepted():
    baseline = report()
    candidate = report('parallel', 4)
    for item in (baseline, candidate):
        item['queue_age_seconds'] = 86_400
        item['initial_fixture_queue_age_seconds'] = 86_400
        item['stages']['queue_age'].update(p50_ms=86_400_010, p95_ms=86_400_020)
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['capability_equivalent'] is True
    assert result['deltas']['stages']['queue_age']['p50_ms']['baseline'] == 86_400_010


def test_observed_queue_age_beyond_seed_plus_stage_limit_is_refused():
    candidate = report('parallel', 4)
    candidate['queue_age_seconds'] = 60
    candidate['stages']['queue_age'].update(p50_ms=0, p95_ms=86_460_001)
    baseline = report()
    baseline['queue_age_seconds'] = 60
    with pytest.raises(compare_ai_benchmarks.ComparisonError,
                       match=r'stages.queue_age.p95_ms must be between 0 and 86460000'):
        compare_ai_benchmarks.compare(baseline, candidate)


def test_seeded_queue_age_does_not_widen_other_stage_bounds():
    candidate = report('parallel', 4)
    candidate['queue_age_seconds'] = 60
    candidate['stages']['admission'].update(p95_ms=86_400_001)
    baseline = report()
    baseline['queue_age_seconds'] = 60
    with pytest.raises(compare_ai_benchmarks.ComparisonError,
                       match=r'stages.admission.p95_ms must be between 0 and 86400000'):
        compare_ai_benchmarks.compare(baseline, candidate)


@pytest.mark.parametrize('legacy_candidate', [False, True])
def test_queue_age_mismatch_is_refused_even_with_matching_fingerprint(legacy_candidate):
    baseline = report()
    baseline['queue_age_seconds'] = 60
    baseline['initial_fixture_queue_age_seconds'] = 60
    candidate = report('parallel', 4)
    if not legacy_candidate:
        candidate['queue_age_seconds'] = 2
        candidate['initial_fixture_queue_age_seconds'] = 2
    assert baseline['workload_fingerprint'] == candidate['workload_fingerprint']
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='queue_age_seconds differs'):
        compare_ai_benchmarks.compare(baseline, candidate)


def test_queue_age_fields_that_disagree_are_refused():
    candidate = report('parallel', 4)
    candidate['queue_age_seconds'] = 2
    candidate['initial_fixture_queue_age_seconds'] = 60
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='disagrees with'):
        compare_ai_benchmarks.compare(report(), candidate)


@pytest.mark.parametrize(('field', 'value', 'message'), [
    ('queue_age_seconds', -1, 'must be non-negative'),
    ('queue_age_seconds', 86_401, 'must be between 0 and 86400'),
    ('queue_age_seconds', 1.5, 'must be an integer'),
    ('queue_age_seconds', True, 'must be a finite number'),
    ('queue_age_seconds', '2', 'must be a finite number'),
    ('initial_fixture_queue_age_seconds', math.inf, 'must be a finite number'),
])
def test_malformed_queue_age_is_refused(field, value, message):
    candidate = report('parallel', 4)
    candidate[field] = value
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=message):
        compare_ai_benchmarks.compare(report(), candidate)


def test_maximum_seeded_age_accepts_measured_queue_overhead():
    baseline = dict(report(), queue_age_seconds=86400, initial_fixture_queue_age_seconds=86400)
    candidate = dict(report('parallel', 4), queue_age_seconds=86400)
    for value in (baseline, candidate):
        value['stages']['queue_age'].update(p50_ms=86400001, p95_ms=86400002)
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['baseline']['queue_age_seconds'] == result['candidate']['queue_age_seconds'] == 86400

    candidate['stages']['provider']['p95_ms'] = 86400001
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='stages.provider.p95_ms'):
        compare_ai_benchmarks.compare(baseline, candidate)


def test_workload_fingerprint_mismatch_is_refused_even_when_counts_match():
    candidate = report('parallel', 4)
    candidate['workload_fingerprint']['sha256'] = 'b' * 64
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='workload_fingerprint differs'):
        compare_ai_benchmarks.compare(report(), candidate)


@pytest.mark.parametrize(('fingerprint', 'message'), [
    (None, 'must contain only version and sha256'),
    ({'version': 1}, 'must contain only version and sha256'),
    ({'version': 1, 'sha256': 'a' * 64, 'requests': []}, 'must contain only version and sha256'),
    ({'version': 2, 'sha256': 'a' * 64}, 'version 2 is unsupported'),
    ({'version': 1, 'sha256': 'A' * 64}, '64 lowercase hexadecimal characters'),
    ({'version': 1, 'sha256': 'a' * 63}, '64 lowercase hexadecimal characters'),
])
def test_workload_fingerprint_is_required_and_bounded(fingerprint, message):
    baseline = report()
    if fingerprint is None:
        baseline.pop('workload_fingerprint')
    else:
        baseline['workload_fingerprint'] = fingerprint
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=message):
        compare_ai_benchmarks.compare(baseline, report('parallel', 4))


@pytest.mark.parametrize(('mutate', 'message'), [
    (lambda value: value.update(fixture_only=False), 'fixture-only'),
    (lambda value: value.update(errors=1), 'benchmark error'),
    (lambda value: value.update(provider_delay_ms=30), 'provider_delay_ms differs'),
    (lambda value: value.update(input_tokens=1300), 'token totals do not match'),
    (lambda value: value['stages']['provider'].update(count=11), 'provider sample count'),
    (lambda value: value['stages']['two_stage'].update(count=3), 'one/two-stage sample counts'),
    (lambda value: value['stages']['admission'].update(count=7), 'admission sample count'),
    (lambda value: value['stages']['usage_persistence'].update(count=11), 'usage_persistence sample count'),
    (lambda value: value['stages']['run'].update(p50_ms=float('nan')), 'finite number'),
])
def test_comparison_refuses_non_equivalent_or_invalid_reports(mutate, message):
    candidate = report('parallel', 4)
    mutate(candidate)
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=message):
        compare_ai_benchmarks.compare(report(), candidate)


def test_comparison_requires_distinct_execution_configuration():
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='distinct execution'):
        compare_ai_benchmarks.compare(report(), copy.deepcopy(report()))


def test_fixed_concurrency_cli_compares_matched_reports(tmp_path,capsys):
    baseline=tmp_path/'main.json'
    candidate=tmp_path/'candidate.json'
    baseline.write_text(json.dumps({**report('parallel',4),'database_version':'3.49.1'}))
    candidate.write_text(json.dumps({**report('parallel',4),'database_version':'3.49.1',
                                     'elapsed_seconds':0.8,'runs_per_second':10.0}))
    args=[str(baseline),str(candidate)]
    assert compare_ai_benchmarks.main(['--fixed-concurrency',*args])==0
    output=json.loads(capsys.readouterr().out)
    assert output['comparison_mode']=='fixed_concurrency'
    assert output['capability_equivalent'] is True
    assert output['baseline']['concurrency']==output['candidate']['concurrency']==4
    assert output['deltas']['elapsed_seconds']['absolute']==0.05


@pytest.mark.parametrize('candidate,message', [
    ({**report('parallel',4),'database_version':'3.49.1'}, 'requires identical concurrency'),
    ({**report(),'database_version':'3.50.0'}, 'database_version differs'),
    (report(), 'requires a recorded database_version'),
    ({**report(),'database_version':'3.49.1','provider_delay_ms':25}, 'provider_delay_ms differs'),
    ({**report(),'database_version':'3.49.1',
      'workload_fingerprint':{'version':1,'sha256':'b'*64}}, 'workload_fingerprint differs'),
])
def test_fixed_concurrency_refuses_unmatched_reports(candidate,message):
    baseline={**report(),'database_version':'3.49.1'}
    with pytest.raises(compare_ai_benchmarks.ComparisonError,match=message):
        compare_ai_benchmarks.compare(baseline,candidate,fixed_concurrency=True)


@pytest.mark.parametrize('elapsed', [1.234500001, 1.234567, 1.235499999])
def test_comparison_accepts_producer_rounding_for_derived_throughput(elapsed):
    baseline = report()
    baseline['elapsed_seconds'] = round(elapsed, 3)
    baseline['runs_per_second'] = round(baseline['runs'] / elapsed, 3)

    result = compare_ai_benchmarks.compare(baseline, report('parallel', 4))

    assert result['capability_equivalent'] is True


def test_comparison_refuses_historical_fixture_pair_without_workload_fingerprint():
    retained = json.loads((ROOT / 'docs' / 'benchmarks' / 'ai-parallel-v1220.json').read_text())

    with pytest.raises(
            compare_ai_benchmarks.ComparisonError,
            match='baseline.workload_fingerprint must contain only version and sha256'):
        compare_ai_benchmarks.compare(retained['serial'], retained['parallel'])


@pytest.mark.parametrize('throughput', [6.4, 6.6])
def test_comparison_refuses_throughput_inconsistent_with_elapsed_time(throughput):
    baseline = report()
    baseline['elapsed_seconds'] = 1.235
    baseline['runs_per_second'] = throughput

    with pytest.raises(
            compare_ai_benchmarks.ComparisonError,
            match=r'baseline\.runs_per_second is inconsistent with '
                  r'baseline\.runs / baseline\.elapsed_seconds'):
        compare_ai_benchmarks.compare(baseline, report('parallel', 4))


def test_comparison_identifies_inconsistent_candidate_report():
    candidate = report('parallel', 4)
    candidate['runs_per_second'] = 100

    with pytest.raises(
            compare_ai_benchmarks.ComparisonError,
            match=r'candidate\.runs_per_second is inconsistent with '
                  r'candidate\.runs / candidate\.elapsed_seconds'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_cli_emits_json_and_refuses_malformed_input(tmp_path, capsys):
    baseline = tmp_path / 'baseline.json'
    candidate = tmp_path / 'candidate.json'
    baseline.write_text(json.dumps(report()))
    candidate.write_text(json.dumps(report('parallel', 4)))
    assert compare_ai_benchmarks.main([str(baseline), str(candidate)]) == 0
    assert json.loads(capsys.readouterr().out)['schema_version'] == 1
    candidate.write_text('{bad')
    assert compare_ai_benchmarks.main([str(baseline), str(candidate)]) == 2
    assert 'comparison refused: cannot read' in capsys.readouterr().err


def test_cli_refuses_oversized_report(tmp_path, capsys):
    baseline = tmp_path / 'oversized.json'
    candidate = tmp_path / 'candidate.json'
    baseline.write_bytes(b' ' * (compare_ai_benchmarks.MAX_REPORT_BYTES + 1))
    candidate.write_text(json.dumps(report('parallel', 4)))
    assert compare_ai_benchmarks.main([str(baseline), str(candidate)]) == 2
    assert 'exceeds the 1000000-byte report limit' in capsys.readouterr().err


def test_cli_refuses_json_integer_over_interpreter_limit(tmp_path, capsys):
    baseline = tmp_path / 'huge.json'
    candidate = tmp_path / 'candidate.json'
    baseline.write_text('{"runs":' + '9' * 5000 + '}')
    candidate.write_text(json.dumps(report('parallel', 4)))
    assert compare_ai_benchmarks.main([str(baseline), str(candidate)]) == 2
    assert 'comparison refused: cannot read' in capsys.readouterr().err


@pytest.mark.parametrize('value', [1e-308, 1e308, 10 ** 400])
def test_comparison_refuses_out_of_range_elapsed_values(value):
    candidate = report('parallel', 4)
    candidate['elapsed_seconds'] = value
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='elapsed_seconds must be between'):
        compare_ai_benchmarks.compare(report(), candidate)


def test_delta_refuses_nonfinite_derived_metric():
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='derived comparison metric'):
        compare_ai_benchmarks._delta(1e-308, 1e308)


def test_load_reads_only_limit_plus_one(monkeypatch):
    sizes = []

    class Report:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def read(self, size):
            sizes.append(size)
            return b' ' * size

    monkeypatch.setattr(Path, 'open', lambda *args, **kwargs: Report())
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='exceeds'):
        compare_ai_benchmarks._load(Path('oversized.json'))
    assert sizes == [compare_ai_benchmarks.MAX_REPORT_BYTES + 1]


def test_cli_uses_strict_json(monkeypatch, tmp_path, capsys):
    baseline = tmp_path / 'baseline.json'
    candidate = tmp_path / 'candidate.json'
    baseline.write_text(json.dumps(report()))
    candidate.write_text(json.dumps(report('parallel', 4)))
    original = compare_ai_benchmarks._delta
    monkeypatch.setattr(compare_ai_benchmarks, '_delta', lambda *args: {'percent': math.inf})
    try:
        assert compare_ai_benchmarks.main([str(baseline), str(candidate)]) == 2
    finally:
        monkeypatch.setattr(compare_ai_benchmarks, '_delta', original)
    assert 'output is not strict JSON' in capsys.readouterr().err


def test_legacy_reports_are_read_as_sqlite_and_the_backend_is_stated():
    result = compare_ai_benchmarks.compare(report(), report('parallel', 4))
    assert result['baseline']['database'] == result['candidate']['database'] == 'sqlite'
    assert result['baseline']['database_version'] is None
    assert 'same database backend' in result['interpretation']['database']


def test_reports_from_one_backend_compare_and_keep_their_versions():
    baseline, candidate = report(), report('parallel', 4)
    baseline.update(database='mysql', database_version='8.4.13')
    candidate.update(database='mysql', database_version='8.4.14')
    result = compare_ai_benchmarks.compare(baseline, candidate)
    assert result['capability_equivalent'] is True
    assert result['baseline']['database'] == result['candidate']['database'] == 'mysql'
    assert (result['baseline']['database_version'], result['candidate']['database_version']) == ('8.4.13', '8.4.14')


@pytest.mark.parametrize('baseline_database, candidate_database', [
    ('sqlite', 'mysql'), ('mysql', 'sqlite'), (None, 'mysql'),
])
def test_reports_from_different_backends_are_refused(baseline_database, candidate_database):
    baseline, candidate = report(), report('parallel', 4)
    if baseline_database:
        baseline['database'] = baseline_database
    candidate['database'] = candidate_database
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match='capability mismatch: database differs'):
        compare_ai_benchmarks.compare(baseline, candidate)


@pytest.mark.parametrize('field, value, reason', [
    ('database', 'postgresql', 'database must be sqlite or mysql'),
    ('database', None, 'database must be sqlite or mysql'),
    ('database', ['mysql'], 'database must be sqlite or mysql'),
    ('database_version', 8, 'database_version must be a short printable string'),
    ('database_version', '', 'database_version must be a short printable string'),
    ('database_version', 'x' * 65, 'database_version must be a short printable string'),
    ('database_version', '8.4\n13', 'database_version must be a short printable string'),
])
def test_malformed_database_fields_are_refused(field, value, reason):
    candidate = report('parallel', 4)
    candidate[field] = value
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=reason):
        compare_ai_benchmarks.compare(report(), candidate)


def test_comparison_reports_connection_reuse_without_requiring_the_same_count():
    serial = {**report(), 'connections': 1}
    parallel = {**report('parallel', 4), 'connections': 4}
    result = compare_ai_benchmarks.compare(serial, parallel)
    assert result['capability_equivalent'] is True
    assert result['connection_reuse']['baseline'] == {'connections': 1, 'requests_on_reused_connections': 11}
    assert result['connection_reuse']['candidate'] == {'connections': 4, 'requests_on_reused_connections': 8}
    assert result['connection_reuse']['connection_delta']['absolute'] == 3


def test_comparison_leaves_absent_legacy_connection_evidence_unavailable():
    parallel = {**report('parallel', 4), 'connections': 12}
    result = compare_ai_benchmarks.compare(report(), parallel)
    assert result['connection_reuse']['baseline'] is None
    assert result['connection_reuse']['candidate'] == {'connections': 12, 'requests_on_reused_connections': 0}
    assert result['connection_reuse']['connection_delta'] is None


@pytest.mark.parametrize('count', [0, -1, 13, 1.25, True, None])
def test_comparison_rejects_invalid_connection_counts(count):
    parallel = {**report('parallel', 4), 'connections': count}
    with pytest.raises(compare_ai_benchmarks.ComparisonError, match=r'candidate[.]connections'):
        compare_ai_benchmarks.compare(report(), parallel)


@pytest.mark.parametrize('workload', ['cross-server', 'same-server'])
def test_cli_compares_persisted_provider_transport(workload, capsys):
    records = ROOT / 'docs' / 'benchmarks' / 'ai-equivalence-c86141a'
    paths = [records / f'{workload}-{run}.json' for run in ('serial', 'parallel')]
    assert compare_ai_benchmarks.main([*map(str, paths), '--provider-transport']) == 0
    result = json.loads(capsys.readouterr().out)
    transport = result['provider_transport']
    base, candidate = [json.loads(path.read_text())['persisted_stages']['provider'] for path in paths]
    assert transport['samples_per_report'] == result['capability']['provider_calls']
    for field in ('p50_ms', 'p95_ms'):
        assert transport[field]['baseline'] == base[field]
        assert transport[field]['candidate'] == candidate[field]
        assert transport[field]['absolute'] == pytest.approx(candidate[field] - base[field])
        assert transport[field] != result['deltas']['stages']['provider'][field]


@pytest.mark.parametrize(('persisted', 'expected'), [
    (None, 'baseline.persisted_stages must be an object'),
    ({}, 'baseline.persisted_stages.provider must be an object'),
    ({'provider': {'count': 11, 'p50_ms': 10, 'p95_ms': 20}}, 'sample count does not match provider calls'),
    ({'provider': {'count': 12, 'p50_ms': 20, 'p95_ms': 10}}, 'must not be less than p50_ms'),
])
def test_cli_refuses_unusable_provider_transport(persisted, expected, tmp_path, capsys):
    baseline = tmp_path / 'baseline.json'
    candidate = tmp_path / 'candidate.json'
    baseline.write_text(json.dumps({**report(), 'persisted_stages': persisted}))
    candidate.write_text(json.dumps(report('parallel', 4)))
    assert compare_ai_benchmarks.main([str(baseline), str(candidate), '--provider-transport']) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert expected in captured.err


def test_cli_checks_workload_equivalence_before_transport(tmp_path, capsys):
    baseline = tmp_path / 'baseline.json'
    candidate = tmp_path / 'candidate.json'
    baseline.write_text(json.dumps(report()))
    parallel = report('parallel', 4)
    parallel['workload_fingerprint']['sha256'] = 'b' * 64
    candidate.write_text(json.dumps(parallel))
    assert compare_ai_benchmarks.main([str(baseline), str(candidate), '--provider-transport']) == 2
    captured = capsys.readouterr()
    assert captured.out == ''
    assert 'capability mismatch: workload_fingerprint differs' in captured.err
