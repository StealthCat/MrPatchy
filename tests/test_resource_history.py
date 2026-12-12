"""Contract tests for the pure bounded resource-history module (#2517, part of #342)."""
import copy
import json

import pytest

from app import agent_fleet_health as afh
from app import resource_history as rh

H = 3600
NOW = 1_800_000_000.0  # aligned: NOW % 3600 == 0
assert NOW % H == 0


def summary(disk=50.0, inodes=80.0, memory=40.0, cpu=1.5, mem_psi=0.25, state='present'):
    def cap(value):
        return None if value is None else {'total': 100, 'available': 0, 'available_percent': value, 'used_percent': 0}
    return {'state': state, 'disk': cap(disk), 'inodes': cap(inodes), 'memory': cap(memory),
            'cpu_pressure_avg60': cpu, 'memory_pressure_avg60': mem_psi, 'clock': None, 'attention': []}


def add(history, when, s=None, now=None, **kw):
    return rh.append(history, summary() if s is None else s, when, now=NOW if now is None else now, **kw)


def test_skew_matches_fleet_health_tolerance():
    assert rh.CLOCK_SKEW_SECONDS == afh.CLOCK_SKEW_SECONDS


def test_first_sample_creates_one_bucket_with_every_signal():
    out = add(rh.empty(), NOW - 10)
    assert out['outcome'] == rh.APPENDED and out['reset'] is None
    hist = out['history']
    assert hist['version'] == 1 and hist['bucket_seconds'] == H and hist['last_collected'] == NOW - 10
    [bucket] = hist['buckets']
    assert bucket['start'] == NOW - H and bucket['samples'] == 1
    assert bucket['signals']['disk_available_percent'] == {'min': 50.0, 'max': 50.0, 'last': 50.0, 'count': 1}
    assert bucket['signals']['cpu_pressure_avg60']['last'] == 1.5
    json.dumps(hist)  # storable as JSON


def test_none_history_starts_fresh_without_reset_code():
    out = add(None, NOW - 10)
    assert out['outcome'] == rh.APPENDED and out['reset'] is None


def test_samples_in_one_bucket_track_min_max_last_and_count():
    hist = add(rh.empty(), NOW - 3000, summary(disk=50))['history']
    hist = add(hist, NOW - 2000, summary(disk=20))['history']
    hist = add(hist, NOW - 1000, summary(disk=35))['history']
    [bucket] = hist['buckets']
    assert bucket['samples'] == 3
    assert bucket['signals']['disk_available_percent'] == {'min': 20.0, 'max': 50.0, 'last': 35.0, 'count': 3}


def test_unknown_values_are_counted_as_gaps_never_zero():
    hist = add(rh.empty(), NOW - 3000, summary(disk=None, cpu=None))['history']
    [bucket] = hist['buckets']
    assert bucket['samples'] == 1
    assert bucket['signals']['disk_available_percent'] is None
    assert bucket['signals']['cpu_pressure_avg60'] is None
    hist = add(hist, NOW - 2000, summary(disk=30))['history']
    entry = hist['buckets'][0]['signals']['disk_available_percent']
    assert entry == {'min': 30.0, 'max': 30.0, 'last': 30.0, 'count': 1}
    assert hist['buckets'][0]['samples'] == 2
    report = rh.summarize(hist, now=NOW)
    assert report['signals']['disk_available_percent']['coverage'] == {'with_value': 1, 'samples': 2}


@pytest.mark.parametrize('bad', [True, -1, 100.5, float('nan'), float('inf'), 10 ** 400, '50', [50], {'x': 1}])
def test_malformed_signal_values_are_unknown(bad):
    s = summary(cpu=bad)
    s['disk'] = {'available_percent': bad}
    bucket = add(rh.empty(), NOW - 1, s)['history']['buckets'][0]
    assert bucket['signals']['cpu_pressure_avg60'] is None
    assert bucket['signals']['disk_available_percent'] is None
    assert bucket['samples'] == 1


def test_integer_and_boundary_values_are_accepted():
    bucket = add(rh.empty(), NOW - 1, summary(disk=0, inodes=100, cpu=0))['history']['buckets'][0]
    assert bucket['signals']['disk_available_percent']['min'] == 0.0
    assert bucket['signals']['inodes_available_percent']['max'] == 100.0


def test_real_resources_summary_is_accepted():
    telemetry = {'collected': NOW - 5,
                 'device_health': {'version': 1,
                                   'bytes': {'state': 'collected', 'unit': 'bytes', 'total': 1000, 'available': 50},
                                   'inodes': {'state': 'collected', 'unit': 'inodes', 'total': 100, 'available': 90}},
                 'resource_pressure': {'version': 1,
                                       'cpu': {'state': 'collected', 'unit': 'percent-stalled', 'some': {'avg60': 3.25}}}}
    s = afh.resources(telemetry, 'fresh')
    bucket = add(rh.empty(), NOW - 5, s)['history']['buckets'][0]
    assert bucket['signals']['disk_available_percent']['last'] == 5.0
    assert bucket['signals']['inodes_available_percent']['last'] == 90.0
    assert bucket['signals']['cpu_pressure_avg60']['last'] == 3.25
    assert bucket['signals']['memory_available_percent'] is None
    unavailable = afh.resources(telemetry, 'missing')
    assert add(rh.empty(), NOW - 5, unavailable)['outcome'] == rh.REJECTED_UNAVAILABLE


def test_new_bucket_per_width_and_window_is_bounded():
    hist = rh.empty()
    for i in range(10):
        hist = rh.append(hist, summary(disk=i), NOW + i * H, now=NOW + i * H, max_buckets=4)['history']
    assert [b['start'] for b in hist['buckets']] == [NOW + i * H for i in range(6, 10)]
    assert len(hist['buckets']) == 4


def test_old_buckets_are_dropped_when_now_moves_past_the_window():
    hist = add(rh.empty(), NOW - 10)['history']
    later = NOW + 200 * H
    out = rh.append(hist, summary(), later - 5, now=later)
    assert [b['start'] for b in out['history']['buckets']] == [later - H]
    # Even a rejected sample prunes expired buckets.
    out = rh.append(hist, {'state': 'absent'}, later, now=later)
    assert out['outcome'] == rh.REJECTED_UNAVAILABLE and out['history']['buckets'] == []
    assert out['history']['last_collected'] is None


@pytest.mark.parametrize('s', [None, [], {'state': 'absent'}, {'state': 'unavailable'}, summary(state='present ')])
def test_unavailable_summary_leaves_history_unchanged(s):
    hist = add(rh.empty(), NOW - 100)['history']
    out = rh.append(hist, s, NOW - 10, now=NOW)
    assert out['outcome'] == rh.REJECTED_UNAVAILABLE and out['history'] == hist


@pytest.mark.parametrize('when', [None, True, 0, -5, float('nan'), float('inf'), 10 ** 400, '1800000000'])
def test_invalid_collection_time_is_rejected(when):
    hist = add(rh.empty(), NOW - 100)['history']
    out = add(hist, when)
    assert out['outcome'] == rh.REJECTED_INVALID_TIME and out['history'] == hist


def test_future_beyond_skew_is_rejected_but_within_skew_is_kept():
    assert add(rh.empty(), NOW + 121)['outcome'] == rh.REJECTED_FUTURE
    assert add(rh.empty(), NOW + 120)['outcome'] == rh.APPENDED


def test_duplicate_and_out_of_order_samples_are_rejected():
    hist = add(rh.empty(), NOW - 100)['history']
    dup = add(hist, NOW - 100, summary(disk=1))
    assert dup['outcome'] == rh.REJECTED_DUPLICATE and dup['history'] == hist
    older = add(hist, NOW - 200, summary(disk=1))
    assert older['outcome'] == rh.REJECTED_OUT_OF_ORDER and older['history'] == hist


def test_sample_older_than_the_window_is_rejected():
    out = rh.append(rh.empty(), summary(), NOW - 5 * H, now=NOW, max_buckets=3)
    assert out['outcome'] == rh.REJECTED_EXPIRED and out['history']['buckets'] == []
    assert rh.append(rh.empty(), summary(), NOW - 2 * H, now=NOW, max_buckets=3)['outcome'] == rh.APPENDED


def test_input_history_is_never_mutated():
    hist = add(rh.empty(), NOW - 100)['history']
    before = copy.deepcopy(hist)
    add(hist, NOW - 50, summary(disk=1))
    assert hist == before


def _corrupt(mutate):
    hist = add(rh.empty(), NOW - 100)['history']
    hist = copy.deepcopy(hist)
    mutate(hist)
    return hist


def _too_many_buckets(h):
    first = h['buckets'][0]
    count = rh.MAX_BUCKETS + 1
    h['buckets'] = [dict(first, start=first['start'] - (count - 1 - i) * H) for i in range(count)]
    assert rh._validate(dict(h, buckets=h['buckets'][1:])) == H  # only the count is wrong


CORRUPTIONS = [
    lambda h: h.update(version=2),
    lambda h: h.update(version=True),
    lambda h: h.update(extra=1),
    lambda h: h.pop('last_collected'),
    lambda h: h.update(bucket_seconds=60),
    lambda h: h.update(buckets={}),
    lambda h: h.update(last_collected=None),
    lambda h: h.update(last_collected=NOW + 5 * H),
    lambda h: h.update(last_collected=float('nan')),
    lambda h: h['buckets'][0].update(start=int(NOW) - H + 1),
    lambda h: h['buckets'][0].update(start=NOW - H),
    lambda h: h['buckets'][0].update(samples=0),
    lambda h: h['buckets'][0].update(samples=True),
    lambda h: h['buckets'][0].update(note='x'),
    lambda h: h['buckets'][0]['signals'].pop('cpu_pressure_avg60'),
    lambda h: h['buckets'][0]['signals'].update(hostname=None),
    lambda h: h['buckets'][0]['signals']['disk_available_percent'].update(min=60.0),
    lambda h: h['buckets'][0]['signals']['disk_available_percent'].update(max=float('inf')),
    lambda h: h['buckets'][0]['signals']['disk_available_percent'].update(count=2),
    lambda h: h['buckets'][0]['signals']['disk_available_percent'].update(text='hello'),
    lambda h: h['buckets'].append(dict(h['buckets'][0])),
    lambda h: h['buckets'].insert(0, 'x'),
    lambda h: h.update(buckets=[h['buckets'][0]] * (rh.MAX_BUCKETS + 1)),
    _too_many_buckets,
]


@pytest.mark.parametrize('mutate', CORRUPTIONS)
def test_malformed_history_resets_with_fixed_code(mutate):
    bad = _corrupt(mutate)
    out = add(bad, NOW - 10, summary(disk=7))
    assert out['reset'] == rh.RESET_INVALID and out['outcome'] == rh.APPENDED
    [bucket] = out['history']['buckets']
    assert bucket['samples'] == 1 and bucket['signals']['disk_available_percent']['last'] == 7.0
    assert rh.summarize(bad, now=NOW)['state'] == rh.STATE_INVALID


@pytest.mark.parametrize('bad', ['x', [], 5, {'version': 1}])
def test_non_dict_or_partial_history_resets(bad):
    out = add(bad, NOW - 10)
    assert out['reset'] == rh.RESET_INVALID and out['outcome'] == rh.APPENDED


def test_reset_is_reported_even_when_the_sample_is_rejected():
    out = add('garbage', NOW + 999)
    assert out['reset'] == rh.RESET_INVALID and out['outcome'] == rh.REJECTED_FUTURE
    assert out['history'] == rh.empty()


def test_changed_bucket_width_resets():
    hist = add(rh.empty(), NOW - 100)['history']
    out = add(hist, NOW - 10, bucket_seconds=900)
    assert out['reset'] == rh.RESET_RESOLUTION
    assert out['history']['bucket_seconds'] == 900 and len(out['history']['buckets']) == 1


@pytest.mark.parametrize('kw', [{'bucket_seconds': 299}, {'bucket_seconds': 86401}, {'bucket_seconds': True},
                                {'bucket_seconds': 3600.0}, {'max_buckets': 0}, {'max_buckets': 745},
                                {'max_buckets': None}])
def test_invalid_configuration_raises(kw):
    with pytest.raises(ValueError):
        add(rh.empty(), NOW - 10, **kw)


@pytest.mark.parametrize('now', [None, 0, float('nan'), 10 ** 400, True])
def test_invalid_now_raises(now):
    with pytest.raises(ValueError):
        rh.append(rh.empty(), summary(), NOW, now=now)
    with pytest.raises(ValueError):
        rh.summarize(rh.empty(), now=now)


def test_summarize_reports_window_min_max_latest_and_coverage():
    hist = rh.empty()
    samples = [(NOW - 3 * H + 10, 60), (NOW - 3 * H + 20, 55), (NOW - 2 * H + 10, None), (NOW - H + 10, 12)]
    for when, disk in samples:
        hist = add(hist, when, summary(disk=disk, cpu=None if disk is None else 2.0))['history']
    report = rh.summarize(hist, now=NOW)
    assert report['state'] == rh.STATE_CURRENT
    assert report['buckets'] == 3 and report['samples'] == 4
    assert report['window_start'] == NOW - 3 * H and report['window_end'] == NOW
    assert report['last_collected'] == NOW - H + 10
    disk = report['signals']['disk_available_percent']
    assert disk == {'min': 12.0, 'max': 60.0, 'latest': 12.0, 'latest_bucket_start': NOW - H,
                    'coverage': {'with_value': 3, 'samples': 4}}
    assert report['signals']['inodes_available_percent']['coverage'] == {'with_value': 4, 'samples': 4}
    json.dumps(report)


def test_summarize_latest_comes_from_the_newest_bucket_with_a_value():
    hist = add(rh.empty(), NOW - 2 * H + 1, summary(cpu=9.0))['history']
    hist = add(hist, NOW - H + 1, summary(cpu=None))['history']
    cpu = rh.summarize(hist, now=NOW)['signals']['cpu_pressure_avg60']
    assert cpu['latest'] == 9.0 and cpu['latest_bucket_start'] == NOW - 2 * H


def test_summarize_marks_stale_after_two_bucket_widths():
    hist = add(rh.empty(), NOW - 10)['history']
    assert rh.summarize(hist, now=NOW - 10 + 2 * H)['state'] == rh.STATE_CURRENT
    assert rh.summarize(hist, now=NOW - 10 + 2 * H + 1)['state'] == rh.STATE_STALE


def test_summarize_empty_and_expired_histories():
    assert rh.summarize(rh.empty(), now=NOW)['state'] == rh.STATE_EMPTY
    hist = add(rh.empty(), NOW - 10)['history']
    report = rh.summarize(hist, now=NOW + 500 * H)
    assert report['state'] == rh.STATE_EMPTY and report['signals'] == {name: None for name in rh.SIGNALS}
    assert rh.summarize(hist, now=NOW - 5, max_buckets=1)['buckets'] == 1
    assert rh.summarize(hist, now=NOW, max_buckets=1)['state'] == rh.STATE_EMPTY
    with pytest.raises(ValueError):
        rh.summarize(hist, now=NOW, max_buckets=0)


def test_summary_output_is_bounded_and_redacted():
    hist = rh.empty()
    for i in range(rh.MAX_BUCKETS + 50):
        t = NOW + i * H
        hist = rh.append(hist, summary(), t, now=t, max_buckets=rh.MAX_BUCKETS)['history']
    assert len(hist['buckets']) == rh.MAX_BUCKETS
    report = rh.summarize(hist, now=NOW + (rh.MAX_BUCKETS + 49) * H, max_buckets=rh.MAX_BUCKETS)
    assert report['buckets'] == rh.MAX_BUCKETS
    assert set(report) == {'state', 'bucket_seconds', 'window_start', 'window_end', 'buckets', 'samples',
                           'last_collected', 'signals'}
    assert set(report['signals']) == set(rh.SIGNALS)
    assert all(not isinstance(v, str) for v in json.loads(json.dumps(report['signals'])).values())


def test_appended_history_always_revalidates():
    hist = rh.empty(900)
    for i in range(40):
        t = NOW + i * 400
        hist = rh.append(hist, summary(disk=i % 100), t, now=t, bucket_seconds=900, max_buckets=10)['history']
        assert rh._validate(hist) == 900


def test_summarize_never_reports_more_than_max_buckets():
    hist = rh.append(rh.empty(), summary(), NOW - 10, now=NOW - 5, max_buckets=2)['history']
    hist = rh.append(hist, summary(), NOW + 100, now=NOW - 5, max_buckets=2)['history']  # within clock skew
    assert [b['start'] for b in hist['buckets']] == [NOW - H, NOW]
    assert rh.summarize(hist, now=NOW - 5, max_buckets=1)['buckets'] == 1
    out = rh.append(hist, {'state': 'absent'}, NOW, now=NOW - 5, max_buckets=1)
    assert [b['start'] for b in out['history']['buckets']] == [NOW]
