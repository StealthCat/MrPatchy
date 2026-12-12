"""Compare fixture-only AI benchmark reports without weakening capability."""

import argparse
from decimal import Decimal, localcontext
import json
import math
from pathlib import Path
import re
import sys


SCHEMA_VERSION = 1
WORKLOAD_FINGERPRINT_VERSION = 1
MAX_REPORT_BYTES = 1_000_000
MAX_ELAPSED_SECONDS = 86_400
MAX_THROUGHPUT = 1_000_000
MAX_STAGE_MS = MAX_ELAPSED_SECONDS * 1000
MAX_QUEUE_AGE_SECONDS = 86_400
MAX_PROVIDER_DELAY_MS = 5_000
LEGACY_QUEUE_AGE_SECONDS = 2
MAX_SINGLE_SERVER_SLOTS = 4
DATABASES = ('sqlite', 'mysql')
MAX_DATABASE_VERSION_CHARS = 64
REPORT_ROUNDING_RADIUS = Decimal('0.0005')
STAGES = (
    'run', 'one_stage', 'two_stage', 'provider', 'ssh_evidence', 'admission',
    'queue_age', 'receipt_persistence', 'usage_persistence',
)
# Reports from before --control-mode ran in the implicit legacy mode.
PACED_MODES = ('rate', 'rate_and_daily')
CONTROL_MODES = ('legacy', 'unthrottled', 'daily_cap', *PACED_MODES)
LEGACY_CONTROL_MODE = 'legacy'
BUDGET_TIMING_STAGES = ('budget_reservation', 'budget_reconciliation')
BUDGET_LOCK_TIMING_STAGES = (
    'budget_reserve_lock_wait', 'budget_reserve_lock_hold',
    'budget_reconcile_lock_wait', 'budget_reconcile_lock_hold',
)
# Settlements at or below their reservation skip the budget lock (#2176), so only
# settlements that raise the counted total record reconcile lock timings.
OPTIONAL_BUDGET_LOCK_TIMING_STAGES = ('budget_reconcile_lock_wait', 'budget_reconcile_lock_hold')


class ComparisonError(ValueError):
    pass


def _number(value, field, *, positive=False):
    if (isinstance(value, bool) or not isinstance(value, (int, float)) or
            isinstance(value, float) and not math.isfinite(value)):
        raise ComparisonError(f'{field} must be a finite number')
    if value < 0 or positive and value == 0:
        qualifier = 'positive' if positive else 'non-negative'
        raise ComparisonError(f'{field} must be {qualifier}')
    return value


def _integer(value, field, *, positive=False):
    value = _number(value, field, positive=positive)
    if int(value) != value:
        raise ComparisonError(f'{field} must be an integer')
    return int(value)


def _bounded(value, field, minimum, maximum):
    value = _number(value, field)
    if not minimum <= value <= maximum:
        raise ComparisonError(f'{field} must be between {minimum} and {maximum}')
    return value


def _summary(value, field, max_ms=MAX_STAGE_MS):
    if not isinstance(value, dict):
        raise ComparisonError(f'{field} must be an object')
    count = _integer(value.get('count'), f'{field}.count')
    if count == 0 and all(key in value and value[key] is None for key in ('p50_ms', 'p95_ms')):
        return {'count': 0, 'p50_ms': None, 'p95_ms': None}
    p50 = _bounded(value.get('p50_ms'), f'{field}.p50_ms', 0, max_ms)
    p95 = _bounded(value.get('p95_ms'), f'{field}.p95_ms', 0, max_ms)
    if p95 < p50:
        raise ComparisonError(f'{field}.p95_ms must not be less than p50_ms')
    return {'count': count, 'p50_ms': p50, 'p95_ms': p95}


def _workload_fingerprint(report, label):
    value = report.get('workload_fingerprint')
    if not isinstance(value, dict) or set(value) != {'version', 'sha256'}:
        raise ComparisonError(
            f'{label}.workload_fingerprint must contain only version and sha256')
    version = _integer(
        value.get('version'), f'{label}.workload_fingerprint.version', positive=True)
    if version != WORKLOAD_FINGERPRINT_VERSION:
        raise ComparisonError(
            f'{label}.workload_fingerprint.version {version} is unsupported')
    digest = value.get('sha256')
    if (not isinstance(digest, str) or len(digest) != 64 or
            any(character not in '0123456789abcdef' for character in digest)):
        raise ComparisonError(
            f'{label}.workload_fingerprint.sha256 must be 64 lowercase hexadecimal characters')
    return {'version': version, 'sha256': digest}


def _validate_derived_throughput(runs, elapsed, throughput, label):
    """Reconcile two independently rounded values without a loose tolerance."""
    with localcontext() as context:
        context.prec = 50
        elapsed = Decimal(str(elapsed))
        throughput = Decimal(str(throughput))
        elapsed_low = elapsed - REPORT_ROUNDING_RADIUS
        elapsed_high = elapsed + REPORT_ROUNDING_RADIUS
        throughput_low = max(Decimal(0), throughput - REPORT_ROUNDING_RADIUS)
        throughput_high = throughput + REPORT_ROUNDING_RADIUS
        derived_low = Decimal(runs) / elapsed_high
        derived_high = None if elapsed_low <= 0 else Decimal(runs) / elapsed_low
    if (throughput_high < derived_low or
            derived_high is not None and throughput_low > derived_high):
        raise ComparisonError(
            f'{label}.runs_per_second is inconsistent with '
            f'{label}.runs / {label}.elapsed_seconds')


def _compare_connections(baseline, candidate):
    connection_delta = None
    if baseline is not None and candidate is not None:
        connection_delta = _delta(baseline['connections'], candidate['connections'])
    return {
        'baseline': baseline,
        'candidate': candidate,
        'connection_delta': connection_delta,
        'scope': 'Connections count distinct loopback HTTP peers that served a request. '
                 'Each request after the first on a peer counts as reuse. '
                 'Missing measurements are null.',
    }


def _queue_age(report, label):
    """Return the seeded fixture queue age, which is an input, not a result.

    The configurable producer reports ``queue_age_seconds`` and mirrors it in
    ``initial_fixture_queue_age_seconds``. Earlier reports carried only the
    latter, and reports older than that used a fixed two-second seed. Normalize
    only those documented contracts and refuse any disagreement.
    """
    values = {}
    for key in ('queue_age_seconds', 'initial_fixture_queue_age_seconds'):
        if key in report:
            value = _integer(report[key], f'{label}.{key}')
            if value > MAX_QUEUE_AGE_SECONDS:
                raise ComparisonError(
                    f'{label}.{key} must be between 0 and {MAX_QUEUE_AGE_SECONDS}')
            values[key] = value
    if len(set(values.values())) > 1:
        raise ComparisonError(
            f'{label}.queue_age_seconds disagrees with '
            f'{label}.initial_fixture_queue_age_seconds')
    if 'queue_age_seconds' in values:
        return values['queue_age_seconds'], 'report'
    if values:
        return values['initial_fixture_queue_age_seconds'], 'report initial fixture field'
    return LEGACY_QUEUE_AGE_SECONDS, 'legacy fixed default'


def _validate(report, label):
    if not isinstance(report, dict):
        raise ComparisonError(f'{label} report must be a JSON object')
    if report.get('fixture_only') is not True:
        raise ComparisonError(f'{label} must be a fixture-only report')
    execution = report.get('execution')
    if execution not in ('serial', 'parallel'):
        raise ComparisonError(f'{label}.execution must be serial or parallel')
    concurrency = _integer(report.get('concurrency'), f'{label}.concurrency', positive=True)
    if concurrency > 8:
        raise ComparisonError(f'{label}.concurrency must be between 1 and 8')
    if (execution == 'serial') != (concurrency == 1):
        raise ComparisonError(f'{label}.execution does not match concurrency')
    runs = _integer(report.get('runs'), f'{label}.runs', positive=True)
    if not 2 <= runs <= 20:
        raise ComparisonError(f'{label}.runs must be between 2 and 20')
    peak_provider_requests = None
    if 'peak_provider_requests' in report:
        field = f'{label}.peak_provider_requests'
        peak_provider_requests = _integer(report['peak_provider_requests'], field)
        max_peak = min(concurrency, runs)
        if not 1 <= peak_provider_requests <= max_peak:
            raise ComparisonError(f'{field} must be between 1 and {max_peak}')
    # Historical reports always gave each subject its own server.
    fixture_hosts = _integer(report.get('fixture_hosts', runs), f'{label}.fixture_hosts')
    if not 1 <= fixture_hosts <= runs:
        raise ComparisonError(f'{label}.fixture_hosts must be between 1 and runs')
    single_server_slots = report.get('single_server_slots')
    if fixture_hosts == 1:
        single_server_slots = _integer(single_server_slots, f'{label}.single_server_slots')
        if not 1 <= single_server_slots <= MAX_SINGLE_SERVER_SLOTS:
            raise ComparisonError(f'{label}.single_server_slots must be between 1 and {MAX_SINGLE_SERVER_SLOTS}')
        if concurrency > single_server_slots:
            raise ComparisonError(f'{label}.concurrency exceeds single_server_slots')
    elif single_server_slots is not None:
        raise ComparisonError(f'{label}.single_server_slots requires one fixture server')
    shared_server_slots = report.get('shared_server_slots')
    if 1 < fixture_hosts < runs:
        shared_server_slots = _integer(shared_server_slots, f'{label}.shared_server_slots')
        if not 1 <= shared_server_slots <= MAX_SINGLE_SERVER_SLOTS:
            raise ComparisonError(f'{label}.shared_server_slots must be between 1 and {MAX_SINGLE_SERVER_SLOTS}')
        if concurrency > shared_server_slots:
            raise ComparisonError(f'{label}.concurrency exceeds shared_server_slots')
    elif shared_server_slots is not None:
        raise ComparisonError(f'{label}.shared_server_slots requires a shared layout across several servers')
    provider_delay = _bounded(report.get('provider_delay_ms'), f'{label}.provider_delay_ms',
                              1, MAX_PROVIDER_DELAY_MS)
    provider_calls = _integer(report.get('provider_calls'), f'{label}.provider_calls', positive=True)
    transport = None
    if 'connections' in report:
        connections = _integer(report['connections'], f'{label}.connections', positive=True)
        if connections > provider_calls:
            raise ComparisonError(f'{label}.connections exceeds provider_calls')
        transport = {
            'connections': connections,
            'requests_on_reused_connections': provider_calls - connections,
        }
    input_tokens = _integer(report.get('input_tokens'), f'{label}.input_tokens', positive=True)
    output_tokens = _integer(report.get('output_tokens'), f'{label}.output_tokens', positive=True)
    errors = _integer(report.get('errors'), f'{label}.errors')
    if errors:
        raise ComparisonError(f'{label} contains {errors} benchmark error(s)')
    cost_status = report.get('cost_status')
    if not isinstance(cost_status, str) or not cost_status.strip():
        raise ComparisonError(f'{label}.cost_status must explain cost availability')
    workload_fingerprint = _workload_fingerprint(report, label)
    elapsed = _bounded(report.get('elapsed_seconds'), f'{label}.elapsed_seconds', 0.000001, MAX_ELAPSED_SECONDS)
    throughput = _bounded(report.get('runs_per_second'), f'{label}.runs_per_second', 0.000001, MAX_THROUGHPUT)
    _validate_derived_throughput(runs, elapsed, throughput, label)
    if not isinstance(report.get('stages'), dict):
        raise ComparisonError(f'{label}.stages must be an object')
    queue_age, queue_age_source = _queue_age(report, label)
    # Observed queue age includes the seed and time spent in the fixture.
    stages = {
        stage: _summary(report['stages'].get(stage), f'stages.{stage}',
                        MAX_STAGE_MS + (queue_age * 1000 if stage == 'queue_age' else 0))
        for stage in STAGES
    }
    if stages['run']['count'] != runs:
        raise ComparisonError(f'{label} run sample count does not match runs')
    if stages['one_stage']['count'] + stages['two_stage']['count'] != runs:
        raise ComparisonError(f'{label} one/two-stage sample counts do not match runs')
    if stages['provider']['count'] != provider_calls:
        raise ComparisonError(f'{label} provider sample count does not match provider calls')
    if provider_calls != runs + stages['two_stage']['count']:
        raise ComparisonError(f'{label} provider calls do not match the one/two-stage workload')
    if input_tokens != provider_calls * 100 or output_tokens != provider_calls * 20:
        raise ComparisonError(f'{label} token totals do not match provider calls')
    if stages['ssh_evidence']['count'] != stages['two_stage']['count']:
        raise ComparisonError(f'{label} SSH evidence count does not match two-stage runs')
    for stage in ('admission', 'queue_age'):
        if stages[stage]['count'] != runs:
            raise ComparisonError(f'{label} {stage} sample count does not match runs')
    for stage in ('receipt_persistence', 'usage_persistence'):
        if stages[stage]['count'] != provider_calls:
            raise ComparisonError(f'{label} {stage} sample count does not match provider calls')
    # Reports created before the configurable SSH-delay flag used a fixed 10 ms
    # fixture. Normalize only that documented legacy contract, never an unknown
    # arbitrary value.
    ssh_delay_source = 'report'
    if 'ssh_delay_ms' in report:
        ssh_delay = _bounded(report['ssh_delay_ms'], f'{label}.ssh_delay_ms', 0, 1000)
    else:
        ssh_delay = 10
        ssh_delay_source = 'legacy fixed default'
    # Reports created before --control-mode stored no ai_control_mode, so the
    # application read them as the implicit legacy mode.
    control_mode_source = 'report'
    if 'ai_control_mode' in report:
        control_mode = report['ai_control_mode']
        if not isinstance(control_mode, str) or control_mode not in CONTROL_MODES:
            raise ComparisonError(f'{label}.ai_control_mode must be one of {", ".join(CONTROL_MODES)}')
    else:
        control_mode = LEGACY_CONTROL_MODE
        control_mode_source = 'legacy implicit default'
    fixture_budget = report.get('fixture_budget')
    if control_mode in ('daily_cap', 'rate_and_daily'):
        key = f'{label}.fixture_budget'
        if not isinstance(fixture_budget, dict):
            raise ComparisonError(f'{key} is required for capped modes')
        cap = _integer(fixture_budget.get('cap_usd'), f'{key}.cap_usd')
        settled = _integer(fixture_budget.get('settled_calls'), f'{key}.settled_calls')
        total = _integer(fixture_budget.get('settled_microusd'), f'{key}.settled_microusd')
        # synthetic-v1 uses $0.10 input and $0.50 output per million tokens,
        # with zero cached tokens. Compare the exact amount in millionths of a dollar.
        if (fixture_budget.get('pricing_version') != 'synthetic-v1'
                or fixture_budget.get('timezone') != 'UTC' or cap != 10
                or settled != provider_calls or 10 * total != input_tokens + 5 * output_tokens
                or total <= 0):
            raise ComparisonError(f'{key} must record the fixed synthetic cap and complete settlement')
        fixture_budget = {'pricing_version': 'synthetic-v1', 'timezone': 'UTC', 'cap_usd': cap,
                          'settled_calls': settled, 'settled_microusd': total}
    elif 'fixture_budget' in report:
        raise ComparisonError(f'{label}.fixture_budget applies only to capped modes')
    fixture_rate = report.get('fixture_rate')
    if control_mode in PACED_MODES:
        key = f'{label}.fixture_rate'
        if not isinstance(fixture_rate, dict):
            raise ComparisonError(f'{key} is required for paced modes')
        rate = _integer(fixture_rate.get('starts_per_hour'), f'{key}.starts_per_hour')
        admitted = _integer(fixture_rate.get('admitted_starts'), f'{key}.admitted_starts')
        wait = _bounded(fixture_rate.get('dispatch_wait_seconds'), f'{key}.dispatch_wait_seconds', 0, elapsed)
        if not 1 <= rate <= 1000:
            raise ComparisonError(f'{key}.starts_per_hour must be between 1 and 1000')
        if admitted != runs:
            raise ComparisonError(f'{key} must record one durable start per investigation')
        # Use the elapsed floor rather than a waiting floor. A slow admission
        # query could use up part of its next slot before we observe it.
        if elapsed + float(REPORT_ROUNDING_RADIUS) < (runs - 1) * 3600 / rate:
            raise ComparisonError(f'{key} elapsed time cannot contain the recorded pacing')
        fixture_rate = {'starts_per_hour': rate, 'admitted_starts': admitted, 'dispatch_wait_seconds': wait}
    elif 'fixture_rate' in report:
        raise ComparisonError(f'{label}.fixture_rate applies only to paced modes')
    # Reports created before the optional synthetic receipt/usage persistence
    # delay carried no field and ran with no added delay. Treat only that
    # documented legacy contract as zero; bound any reported value.
    persistence_delay_source = 'report'
    if 'persistence_delay_ms' in report:
        persistence_delay = _bounded(
            report['persistence_delay_ms'], f'{label}.persistence_delay_ms', 0, 1000)
    else:
        persistence_delay = 0
        persistence_delay_source = 'legacy zero default'
    # Older fixtures seeded only the subjects they investigated.
    retained_history_rows = _integer(report.get('retained_history_rows', 0),
                                     f'{label}.retained_history_rows')
    if retained_history_rows > 50_000:
        raise ComparisonError(f'{label}.retained_history_rows must be between 0 and 50000')
    # Older fixtures could only measure their temporary SQLite file.
    database = report.get('database', 'sqlite')
    if database not in DATABASES:
        raise ComparisonError(f'{label}.database must be sqlite or mysql')
    database_version = report.get('database_version')
    if database_version is not None and (
            not isinstance(database_version, str) or not database_version.isprintable()
            or not 1 <= len(database_version) <= MAX_DATABASE_VERSION_CHARS):
        raise ComparisonError(f'{label}.database_version must be a short printable string')
    source_commit = report.get('source_commit')
    if 'source_commit' in report and (
            not isinstance(source_commit, str) or not re.fullmatch(r'[0-9a-f]{40}(?:[0-9a-f]{24})?', source_commit)):
        raise ComparisonError(f'{label}.source_commit must be a full lowercase Git object ID')
    return {
        'database': database, 'database_version': database_version, 'source_commit': source_commit,
        'execution': execution, 'concurrency': concurrency, 'runs': runs,
        'fixture_hosts': fixture_hosts, 'single_server_slots': single_server_slots,
        'shared_server_slots': shared_server_slots,
        'provider_delay_ms': provider_delay, 'ssh_delay_ms': ssh_delay,
        'ssh_delay_source': ssh_delay_source,
        'persistence_delay_ms': persistence_delay,
        'persistence_delay_source': persistence_delay_source,
        'queue_age_seconds': queue_age, 'queue_age_source': queue_age_source,
        'retained_history_rows': retained_history_rows,
        'provider_calls': provider_calls, 'input_tokens': input_tokens,
        'peak_provider_requests': peak_provider_requests,
        'output_tokens': output_tokens, 'errors': errors,
        'elapsed_seconds': elapsed, 'runs_per_second': throughput,
        'cost_status': cost_status, 'workload_fingerprint': workload_fingerprint,
        'stages': stages,
        'ai_control_mode': control_mode, 'ai_control_mode_source': control_mode_source,
        'fixture_budget': fixture_budget, 'fixture_rate': fixture_rate,
        'transport': transport,
    }


def _delta(baseline, candidate):
    absolute = candidate - baseline
    percent = None if baseline == 0 else absolute / baseline * 100
    if not math.isfinite(absolute) or percent is not None and not math.isfinite(percent):
        raise ComparisonError('derived comparison metric is not finite')
    return {
        'baseline': baseline,
        'candidate': candidate,
        'absolute': round(absolute, 6),
        'percent': None if percent is None else round(percent, 3),
        'percent_unavailable': 'baseline is zero' if baseline == 0 else None,
    }


def _budget_timings(report, validated, label, *, group, names, description, optional=()):
    """Validate one complete group of optional capped-fixture timing evidence.

    ``optional`` stages are recorded only by calls that took a lock, so they may
    be absent together or cover fewer than every settled call (#2176).
    """
    stages = report.get(group)
    if not isinstance(stages, dict) or not any(stage in stages for stage in names):
        return None
    if validated['fixture_budget'] is None:
        raise ComparisonError(f'{label} {description} apply only to capped modes')
    maximum = validated['elapsed_seconds'] * 1000 + 1  # allow report rounding
    expected_count = validated['fixture_budget']['settled_calls']
    present_optional = [stage for stage in optional if stage in stages]
    timings = {}
    for stage in names:
        field = f'{label}.{group}.{stage}'
        if stage in optional and not present_optional:
            continue
        value = stages.get(stage)
        if not isinstance(value, dict):
            raise ComparisonError(f'{field} must be an object when {description} are present')
        count = _integer(value.get('count'), f'{field}.count')
        if stage in optional:
            if count > expected_count:
                raise ComparisonError(f'{field}.count must not exceed settled provider calls')
            if count == 0 and value.get('p50_ms') is None and value.get('p95_ms') is None:
                timings[stage] = {'count': 0, 'p50_ms': None, 'p95_ms': None}
                continue
        elif count != expected_count:
            raise ComparisonError(f'{field}.count must equal settled provider calls')
        p50 = _bounded(value.get('p50_ms'), f'{field}.p50_ms', 0, maximum)
        p95 = _bounded(value.get('p95_ms'), f'{field}.p95_ms', p50, maximum)
        timings[stage] = {'count': count, 'p50_ms': p50, 'p95_ms': p95}
    if len({timings[stage]['count'] for stage in optional if stage in timings}) > 1:
        raise ComparisonError(f'{label}.{group} optional {description} wait and hold counts must match')
    return timings


def compare(baseline, candidate, baseline_name='baseline', candidate_name='candidate', *, fixed_concurrency=False):
    base = _validate(baseline, 'baseline')
    current = _validate(candidate, 'candidate')
    if fixed_concurrency:
        if base['concurrency'] != current['concurrency']:
            raise ComparisonError('fixed-concurrency comparison requires identical concurrency')
        if not base['database_version'] or not current['database_version']:
            raise ComparisonError('fixed-concurrency comparison requires a recorded database_version for both reports')
        if base['database_version'] != current['database_version']:
            raise ComparisonError('capability mismatch: database_version differs')
        if base['fixture_budget'] != current['fixture_budget']:
            raise ComparisonError('capability mismatch: fixture_budget differs')
    elif base['concurrency'] == current['concurrency']:
        raise ComparisonError('candidate must use a distinct execution configuration')
    if base['ai_control_mode'] != current['ai_control_mode']:
        raise ComparisonError('capability mismatch: ai_control_mode differs')
    if base['fixture_rate'] is not None:
        if base['fixture_rate']['starts_per_hour'] != current['fixture_rate']['starts_per_hour']:
            raise ComparisonError('capability mismatch: fixture_rate.starts_per_hour differs')
    queue_timing = _compare_queue_timings(baseline, candidate, base, current)
    controls = (
        'database', 'runs', 'fixture_hosts', 'single_server_slots', 'shared_server_slots',
        'provider_delay_ms', 'ssh_delay_ms', 'persistence_delay_ms',
        'queue_age_seconds', 'retained_history_rows',
        'provider_calls', 'input_tokens', 'output_tokens',
    )
    for field in controls:
        if base[field] != current[field]:
            raise ComparisonError(f'capability mismatch: {field} differs')
    if base['workload_fingerprint'] != current['workload_fingerprint']:
        raise ComparisonError('capability mismatch: workload_fingerprint differs')
    for stage in STAGES:
        if base['stages'][stage]['count'] != current['stages'][stage]['count']:
            raise ComparisonError(f'capability mismatch: stages.{stage}.count differs')
    persistence_timings = _compare_persistence_timings(baseline, candidate, base)
    budget_evidence = {}
    for key, group, names, description, optional in (
        ('budget_timings', 'stages', BUDGET_TIMING_STAGES, 'budget timings', ()),
        ('budget_lock_timings', 'persisted_stages', BUDGET_LOCK_TIMING_STAGES, 'budget lock timings',
         OPTIONAL_BUDGET_LOCK_TIMING_STAGES),
    ):
        before = _budget_timings(baseline, base, 'baseline', group=group, names=names, description=description,
                                 optional=optional)
        after = _budget_timings(candidate, current, 'candidate', group=group, names=names, description=description,
                                optional=optional)
        if before is None and after is None:
            continue
        deltas = None
        if before is not None and after is not None:
            # A stage measured on only one side, or with no samples, has no delta.
            deltas = {
                stage: {percentile: _delta(before[stage][percentile], after[stage][percentile])
                        for percentile in ('p50_ms', 'p95_ms')}
                for stage in names
                if before.get(stage, {}).get('count') and after.get(stage, {}).get('count')
            }
        budget_evidence[key] = {'baseline': before, 'candidate': after, 'deltas': deltas}
    return {
        'schema_version': SCHEMA_VERSION,
        **budget_evidence,
        'fixture_only': True,
        **({'queue_timing': queue_timing} if queue_timing else {}),
        **({'persistence_timings': persistence_timings} if persistence_timings else {}),
        'capability_equivalent': True,
        'baseline': {
            'name': baseline_name, 'execution': base['execution'],
            'concurrency': base['concurrency'], 'runs': base['runs'],
            'peak_provider_requests': base['peak_provider_requests'],
            'fixture_hosts': base['fixture_hosts'], 'single_server_slots': base['single_server_slots'],
            **({'shared_server_slots': base['shared_server_slots']} if base['shared_server_slots'] is not None else {}),
            'provider_delay_ms': base['provider_delay_ms'],
            'ssh_delay_ms': base['ssh_delay_ms'],
            'ssh_delay_source': base['ssh_delay_source'],
            'persistence_delay_ms': base['persistence_delay_ms'],
            'persistence_delay_source': base['persistence_delay_source'],
            'queue_age_seconds': base['queue_age_seconds'],
            'queue_age_source': base['queue_age_source'],
            'retained_history_rows': base['retained_history_rows'],
            'database': base['database'], 'database_version': base['database_version'],
            **({'source_commit': base['source_commit']} if base['source_commit'] is not None else {}),
            'cost_status': base['cost_status'],
            'ai_control_mode': base['ai_control_mode'],
            'ai_control_mode_source': base['ai_control_mode_source'],
            **({'fixture_rate': base['fixture_rate']} if base['fixture_rate'] is not None else {}),
        },
        'candidate': {
            'name': candidate_name, 'execution': current['execution'],
            'concurrency': current['concurrency'], 'runs': current['runs'],
            'peak_provider_requests': current['peak_provider_requests'],
            'fixture_hosts': current['fixture_hosts'], 'single_server_slots': current['single_server_slots'],
            **({'shared_server_slots': current['shared_server_slots']} if current['shared_server_slots'] is not None else {}),
            'provider_delay_ms': current['provider_delay_ms'],
            'ssh_delay_ms': current['ssh_delay_ms'],
            'ssh_delay_source': current['ssh_delay_source'],
            'persistence_delay_ms': current['persistence_delay_ms'],
            'persistence_delay_source': current['persistence_delay_source'],
            'queue_age_seconds': current['queue_age_seconds'],
            'queue_age_source': current['queue_age_source'],
            'retained_history_rows': current['retained_history_rows'],
            'database': current['database'], 'database_version': current['database_version'],
            **({'source_commit': current['source_commit']} if current['source_commit'] is not None else {}),
            'cost_status': current['cost_status'],
            'ai_control_mode': current['ai_control_mode'],
            'ai_control_mode_source': current['ai_control_mode_source'],
            **({'fixture_rate': current['fixture_rate']} if current['fixture_rate'] is not None else {}),
        },
        'capability': {
            'runs': base['runs'], 'provider_calls': base['provider_calls'],
            'input_tokens': base['input_tokens'], 'output_tokens': base['output_tokens'],
            'workload_fingerprint': base['workload_fingerprint'],
            'stage_samples': {stage: base['stages'][stage]['count'] for stage in STAGES},
            **({'fixture_budget': base['fixture_budget']} if base['fixture_budget'] is not None else {}),
        },
        'connection_reuse': _compare_connections(base['transport'], current['transport']),
        'deltas': {
            'elapsed_seconds': _delta(base['elapsed_seconds'], current['elapsed_seconds']),
            'runs_per_second': _delta(base['runs_per_second'], current['runs_per_second']),
            'stages': {
                stage: {
                    'p50_ms': _delta(base['stages'][stage]['p50_ms'], current['stages'][stage]['p50_ms']),
                    'p95_ms': _delta(base['stages'][stage]['p95_ms'], current['stages'][stage]['p95_ms']),
                } if base['stages'][stage]['count'] else {'p50_ms': None, 'p95_ms': None}
                for stage in STAGES
            },
        },
        **({'comparison_mode': 'fixed_concurrency'} if fixed_concurrency else {}),
        'interpretation': {
            'latency': 'Negative elapsed/stage deltas indicate lower fixture latency.',
            'throughput': 'Positive throughput deltas indicate higher fixture throughput.',
            'provider_overlap': 'Recorded peak simultaneous fixture provider requests. '
                                'One means no overlap was observed; null means the input omitted the measurement.',
            'scope': 'Disposable loopback fixture only; this comparison does not establish production performance.',
            'database': ('Both reports measured the same database backend and recorded version.'
                         if fixed_concurrency else
                         'Both reports measured the same database backend; server versions are informational and may differ.'),
            'cost': 'Cost status is preserved from each report; unavailable cost is never treated as zero or a provider invoice.',
            'control_mode': 'Both reports ran under the same AI control mode; a legacy report predates explicit mode selection.',
        },
    }


QUEUE_TIMING_GROUPS = {
    'executor_wait': 'stages',
    'claim_lock': 'persisted_stages',
    'claim_lock_hold': 'persisted_stages',
}


def _persistence_timings(report, label, expected_counts):
    values = report.get('persisted_stages', {})
    if not isinstance(values, dict):
        raise ComparisonError(f'{label}.persisted_stages must be an object')
    timings = {}
    for stage, expected in expected_counts.items():
        if stage not in values:
            continue
        field = f'{label}.persisted_stages.{stage}'
        summary = _summary(values[stage], field)
        if summary['count'] != expected:
            raise ComparisonError(f'{field}.count must match the fixture workload ({expected})')
        if not expected and summary['p50_ms'] is not None:
            raise ComparisonError(f'{field} percentiles must be null without samples')
        timings[stage] = summary
    return timings


def _compare_persistence_timings(baseline, candidate, normalized):
    expected = {
        'result_persistence': normalized['runs'],
        'evidence_persistence': normalized['stages']['two_stage']['count'],
    }
    before = _persistence_timings(baseline, 'baseline', expected)
    after = _persistence_timings(candidate, 'candidate', expected)
    if not before and not after:
        return None
    deltas = {
        stage: {percentile: _delta(before[stage][percentile], after[stage][percentile])
                for percentile in ('p50_ms', 'p95_ms')}
        for stage, count in expected.items() if count and stage in before and stage in after
    }
    return {'baseline': before or None, 'candidate': after or None, 'deltas': deltas or None}


def _has_new_queue_timing(report):
    persisted = report.get('persisted_stages')
    return ('executor_wait' in report['stages'] or
            isinstance(persisted, dict) and 'claim_lock_hold' in persisted)


def _queue_timings(report, normalized, label):
    # Elapsed seconds and stage milliseconds are each rounded to three decimals.
    max_ms = round(normalized['elapsed_seconds'] * 1000, 3) + 0.501
    timings = {}
    for stage, group in QUEUE_TIMING_GROUPS.items():
        values = report.get(group, {})
        if not isinstance(values, dict):
            raise ComparisonError(f'{label}.{group} must be an object')
        if stage not in values:
            continue
        field = f'{label}.{group}.{stage}'
        summary = _summary(values[stage], field, max_ms)
        if summary['count'] != normalized['runs']:
            raise ComparisonError(f'{field}.count must match runs')
        timings[stage] = summary
    return timings


def _compare_queue_timings(baseline, candidate, base, current):
    if not (_has_new_queue_timing(baseline) or _has_new_queue_timing(candidate)):
        return {}
    before = _queue_timings(baseline, base, 'baseline')
    after = _queue_timings(candidate, current, 'candidate')
    comparison = {}
    for stage in QUEUE_TIMING_GROUPS:
        left, right = before.get(stage), after.get(stage)
        if left is None and right is None:
            continue
        comparison[stage] = {
            'baseline': left,
            'candidate': right,
            'p50_ms': _delta(left['p50_ms'], right['p50_ms']) if left and right else None,
            'p95_ms': _delta(left['p95_ms'], right['p95_ms']) if left and right else None,
        }
    return comparison


def _provider_transport(report, label, provider_calls):
    stages = report.get('persisted_stages')
    if not isinstance(stages, dict):
        raise ComparisonError(f'{label}.persisted_stages must be an object')
    stage = _summary(stages.get('provider'), f'{label}.persisted_stages.provider')
    if stage['count'] != provider_calls:
        raise ComparisonError(f'{label}.persisted_stages.provider sample count does not match provider calls')
    return stage


def _load(path):
    try:
        with path.open('rb') as report:
            content = report.read(MAX_REPORT_BYTES + 1)
    except OSError as error:
        raise ComparisonError(f'cannot read {path}: {error}') from error
    if len(content) > MAX_REPORT_BYTES:
        raise ComparisonError(f'{path} exceeds the {MAX_REPORT_BYTES}-byte report limit')
    try:
        return json.loads(content)
    except (UnicodeError, ValueError) as error:
        raise ComparisonError(f'cannot read {path}: {error}') from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--fixed-concurrency', action='store_true',
                        help='compare reports with the same concurrency and recorded database version')
    parser.add_argument('--provider-transport', action='store_true',
                        help='compare persisted provider transport timings, excluding receipt and usage persistence')
    args = parser.parse_args(argv)
    try:
        baseline, candidate = _load(args.baseline), _load(args.candidate)
        result = compare(baseline, candidate, args.baseline.name, args.candidate.name,
                         fixed_concurrency=args.fixed_concurrency)
        if args.provider_transport:
            calls = result['capability']['provider_calls']
            base_transport = _provider_transport(baseline, 'baseline', calls)
            current_transport = _provider_transport(candidate, 'candidate', calls)
            result['provider_transport'] = {
                'samples_per_report': calls,
                'p50_ms': _delta(base_transport['p50_ms'], current_transport['p50_ms']),
                'p95_ms': _delta(base_transport['p95_ms'], current_transport['p95_ms']),
                'scope': 'Persisted transport timing for the loopback provider, excluding receipt and usage persistence.',
            }
    except ComparisonError as error:
        print(f'comparison refused: {error}', file=sys.stderr)
        return 2
    try:
        serialized = json.dumps(result, indent=2, sort_keys=True, allow_nan=False)
    except (ValueError, OverflowError) as error:
        print(f'comparison refused: output is not strict JSON: {error}', file=sys.stderr)
        return 2
    print(serialized)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
