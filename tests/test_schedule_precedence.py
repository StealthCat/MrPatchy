import datetime as dt
import random

import pytest

from app import freezes, scheduling, schedule_precedence as prec


def at(text): return dt.datetime.fromisoformat(text).timestamp()


# 2026-12-07 is a Monday (weekday 0). Window: Mon/Wed 02:00-04:00 UTC.
MON_WINDOW = [{'days': [0, 2], 'start': 120, 'end': 240}]
POLICY = {'critical': {'bypass_window': True}, 'high': {'bypass_window': False}}


def run(now, *, host='h1', trigger='regular', bypass=False, active=True, hold=False, rows=(), windows=()):
    return prec.evaluate(now=now, host_id=host, trigger=trigger, bypass_window=bypass, host_active=active,
                         response_hold=hold, freeze_rows=None if rows is None else list(rows), windows=list(windows))


def freeze(start, end, reason='Holiday', servers=None):
    row = {'start': at(start), 'end': at(end), 'reason': reason, 'owner': 'alice'}
    if servers: row['server_ids'] = servers
    return row


def test_eligible_now_without_gates_and_never_authorizes():
    out = run(at('2026-12-07T10:00:00+00:00'))
    assert out['eligible'] and out['blocking_rule'] is None and out['next_eligible_at'] == out['evaluated_at']
    assert out['next_eligible_known'] and out['authorizes_dispatch'] is False
    assert out['precedence'] == ['lifecycle', 'response_hold', 'freeze', 'window']
    assert [rule['rule'] for rule in out['rules']] == out['precedence']


def test_closed_window_previews_next_opening():
    out = run(at('2026-12-07T05:00:00+00:00'), windows=MON_WINDOW)
    assert out['blocking_rule'] == 'window' and not out['eligible']
    assert out['next_eligible_at'] == at('2026-12-09T02:00:00+00:00') == out['rules'][3]['until']


def test_open_window_is_clear_and_boundaries_are_half_open():
    assert run(at('2026-12-07T02:00:00+00:00'), windows=MON_WINDOW)['eligible']
    assert run(at('2026-12-07T03:59:59+00:00'), windows=MON_WINDOW)['eligible']
    out = run(at('2026-12-07T04:00:00+00:00'), windows=MON_WINDOW)
    assert out['blocking_rule'] == 'window' and out['next_eligible_at'] == at('2026-12-09T02:00:00+00:00')


def test_urgent_bypass_skips_only_the_window():
    now = at('2026-12-07T05:00:00+00:00')
    out = run(now, trigger='critical', bypass=True, windows=MON_WINDOW)
    assert out['eligible'] and out['rules'][3]['status'] == 'bypassed'
    # bypass_window is ignored for the regular trigger, as in scheduling.allow_window.
    assert run(now, trigger='regular', bypass=True, windows=MON_WINDOW)['blocking_rule'] == 'window'


def test_freeze_outranks_urgent_bypass_and_previews_its_end():
    rows = [freeze('2026-12-07T00:00:00+00:00', '2026-12-08T00:00:00+00:00', 'Year-end')]
    out = run(at('2026-12-07T05:00:00+00:00'), trigger='critical', bypass=True, rows=rows, windows=MON_WINDOW)
    assert out['blocking_rule'] == 'freeze' and 'Year-end' in out['rules'][2]['detail']
    assert out['next_eligible_at'] == at('2026-12-08T00:00:00+00:00') == out['rules'][2]['until']


def test_freeze_end_then_waits_for_the_next_window():
    rows = [freeze('2026-12-07T01:00:00+00:00', '2026-12-07T03:00:00+00:00')]
    # Freeze ends inside Monday's window: eligible at its end.
    assert run(at('2026-12-07T02:30:00+00:00'), rows=rows, windows=MON_WINDOW)['next_eligible_at'] == at('2026-12-07T03:00:00+00:00')
    rows = [freeze('2026-12-07T01:00:00+00:00', '2026-12-07T05:00:00+00:00')]
    out = run(at('2026-12-07T02:30:00+00:00'), rows=rows, windows=MON_WINDOW)
    assert out['blocking_rules'] == ['freeze'] and out['next_eligible_at'] == at('2026-12-09T02:00:00+00:00')


def test_overlapping_adjacent_and_later_freezes_chain_with_windows():
    rows = [freeze('2026-12-07T00:00:00+00:00', '2026-12-07T06:00:00+00:00'),
            freeze('2026-12-07T05:00:00+00:00', '2026-12-08T00:00:00+00:00'),
            freeze('2026-12-08T00:00:00+00:00', '2026-12-08T12:00:00+00:00'),
            # Covers Wednesday's window start, pushing the run into its last hour.
            freeze('2026-12-09T01:00:00+00:00', '2026-12-09T03:00:00+00:00')]
    out = run(at('2026-12-07T02:30:00+00:00'), rows=rows, windows=MON_WINDOW)
    assert out['blocking_rules'] == ['freeze'] and out['rules'][2]['until'] == at('2026-12-08T12:00:00+00:00')
    assert out['next_eligible_at'] == at('2026-12-09T03:00:00+00:00')


def test_scoped_freeze_applies_only_to_listed_servers():
    rows = [freeze('2026-12-07T00:00:00+00:00', '2026-12-08T00:00:00+00:00', servers=['h2'])]
    now = at('2026-12-07T10:00:00+00:00')
    assert run(now, host='h1', rows=rows)['eligible']
    assert run(now, host='h2', rows=rows)['blocking_rule'] == 'freeze'


def test_malformed_freeze_policy_fails_closed_with_unknown_end():
    out = run(at('2026-12-07T10:00:00+00:00'), trigger='critical', bypass=True, rows=None)
    assert out['blocking_rule'] == 'freeze' and freezes.MALFORMED in out['rules'][2]['detail']
    assert out['next_eligible_at'] is None and out['next_eligible_known'] is False


def test_event_gates_report_precedence_and_unknown_end():
    rows = [freeze('2026-12-07T00:00:00+00:00', '2026-12-08T00:00:00+00:00')]
    now = at('2026-12-07T05:00:00+00:00')
    out = run(now, active=False, hold=True, rows=rows, windows=MON_WINDOW)
    assert out['blocking_rule'] == 'lifecycle' and out['blocking_rules'] == ['lifecycle', 'response_hold', 'freeze', 'window']
    assert out['next_eligible_at'] is None and not out['next_eligible_known']
    out = run(now, hold=True)
    assert out['blocking_rule'] == 'response_hold' and out['next_eligible_at'] is None


def test_window_that_never_opens_is_unknown():
    for windows in ([{'days': [], 'start': 0, 'end': 60}], [{'days': [0], 'start': 300, 'end': 300}]):
        out = run(at('2026-12-07T10:00:00+00:00'), windows=windows)
        assert out['blocking_rule'] == 'window' and out['next_eligible_at'] is None and not out['next_eligible_known']


def test_daylight_saving_is_irrelevant_to_utc_window_minutes():
    # Windows are stored as UTC weekday/minute ranges; a US DST change (2026-11-01) does not shift them.
    windows = [{'days': [6], 'start': 420, 'end': 480}]  # Sunday 07:00-08:00 UTC
    out = run(at('2026-10-31T12:00:00+00:00'), windows=windows)
    assert out['next_eligible_at'] == at('2026-11-01T07:00:00+00:00')


def test_rejects_invalid_inputs():
    now = at('2026-12-07T10:00:00+00:00')
    with pytest.raises(ValueError): run(now, trigger='urgent')
    with pytest.raises(ValueError): run(float('nan'))
    with pytest.raises(ValueError): run(now, rows=[{'start': 5, 'end': 1, 'reason': 'x'}])
    with pytest.raises(ValueError): run(now, windows=[{'days': [0], 'start': '1', 'end': 60}])
    with pytest.raises(ValueError): prec.evaluate(now=now, host_id='h', trigger='regular', bypass_window=False, host_active=True,
                                                  response_hold=False, freeze_rows={'freezes': []}, windows=[])


def test_preview_matches_the_live_scheduler_window_gate():
    """Randomized drift guard: freeze/window/bypass verdicts equal scheduling.allow_window."""
    rng = random.Random(340)
    base = at('2026-12-07T00:00:00+00:00')
    for _ in range(600):
        rows = []
        for _ in range(rng.randint(0, 3)):
            start = base + rng.randint(0, 6*86400)
            row = {'start': start, 'end': start + rng.randint(60, 2*86400), 'reason': 'r', 'owner': 'a'}
            if rng.random() < 0.4: row['server_ids'] = rng.sample(['h1', 'h2', 'h3'], rng.randint(1, 2))
            rows.append(row)
        windows = [{'days': sorted(rng.sample(range(7), rng.randint(0, 3))), 'start': (s := rng.randint(0, 1380)),
                    'end': s + rng.randint(1, 1440 - s)} for _ in range(rng.randint(0, 2))]
        malformed = rng.random() < 0.05
        trigger = rng.choice(prec.TRIGGERS)
        now = base + rng.randint(0, 7*86400)
        in_force = None if malformed else [row for row in rows if row['start'] <= now < row['end']]
        live = scheduling.allow_window(None, 'h1', POLICY, trigger, now, {'*freeze': in_force, 'h1': windows})
        out = run(now, trigger=trigger, bypass=trigger != 'regular' and POLICY[trigger]['bypass_window'],
                  rows=None if malformed else rows, windows=windows)
        assert out['eligible'] == live
        # The preview never claims an earlier start than the live gate allows.
        if out['next_eligible_known'] and out['next_eligible_at'] != now:
            assert scheduling.allow_window(None, 'h1', POLICY, trigger, out['next_eligible_at'],
                                           {'*freeze': [r for r in rows if r['start'] <= out['next_eligible_at'] < r['end']], 'h1': windows})
            probe = out['next_eligible_at'] - 1
            assert not scheduling.allow_window(None, 'h1', POLICY, trigger, probe,
                                               {'*freeze': [r for r in rows if r['start'] <= probe < r['end']], 'h1': windows})
