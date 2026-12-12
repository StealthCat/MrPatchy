import pytest

from app import rollout_drain as d

REVIEWED = {'lb-pool': 2}
OP1, OP2, OP3 = 'op-0001-drain', 'op-0002-rejoin', 'op-0003-drain'


def receipt(phase, **over):
    r = {'version': 1, 'host': 'h1', 'adapter': 'lb-pool', 'adapter_version': 2,
         'operation_id': OP1, 'phase': phase, 'updated_at': 1000}
    r.update(over)
    return r


def decide(step, rec, now=1100, **kw):
    return d.decide(step, rec, 'h1', kw.pop('adapter', 'lb-pool'), kw.pop('reviewed', REVIEWED), now, **kw)['action']


def test_full_cycle_drains_once_and_releases_capacity_only_after_rejoin():
    assert decide('drain', None) == 'call'
    assert d.holds_capacity(None) is False
    r = d.begin('drain', None, 'h1', 'lb-pool', REVIEWED, OP1, 1000)
    assert r['phase'] == 'drain_requested' and d.holds_capacity(r)
    r = d.apply_result(r, OP1, 'ok', 1010)
    assert r['phase'] == 'drained' and d.holds_capacity(r)
    assert decide('drain', r) == 'skip'
    r = d.begin('rejoin', r, 'h1', 'lb-pool', REVIEWED, OP2, 1020)
    assert r['phase'] == 'rejoin_requested' and d.holds_capacity(r)
    r = d.apply_result(r, OP2, 'ok', 1030)
    assert r['phase'] == 'rejoined' and not d.holds_capacity(r)
    assert decide('rejoin', r) == 'skip'
    assert d.begin('drain', r, 'h1', 'lb-pool', REVIEWED, OP3, 1040)['phase'] == 'drain_requested'


@pytest.mark.parametrize('phase', ['drain_requested', 'drained', 'drain_uncertain', 'drain_failed',
                                   'rejoin_requested', 'rejoin_uncertain', 'rejoin_failed'])
def test_restart_replay_never_drains_a_host_twice(phase):
    rec = receipt(phase)
    assert decide('drain', rec) != 'call'
    with pytest.raises(d.DrainError):
        d.begin('drain', rec, 'h1', 'lb-pool', REVIEWED, OP3, 1100)
    assert d.holds_capacity(rec)


def test_in_flight_waits_then_needs_reconciliation_when_overdue():
    rec = receipt('drain_requested')
    assert decide('drain', rec, now=1000 + 900) == 'wait'
    assert decide('rejoin', rec, now=1000 + 900) == 'wait'
    assert decide('drain', rec, now=1000 + 901) == 'reconcile'
    assert decide('drain', rec, now=1000 + 61, request_timeout=60) == 'reconcile'
    with pytest.raises(d.DrainError):
        d.reconcile(rec, 'drained', 1500)
    assert d.reconcile(rec, 'drained', 2000)['phase'] == 'drained'


@pytest.mark.parametrize('outcome', ['timeout', None, 'weird', 7])
def test_timeout_or_missing_result_is_uncertain_not_success(outcome):
    r = d.apply_result(receipt('drain_requested'), OP1, outcome, 1010)
    assert r['phase'] == 'drain_uncertain' and d.holds_capacity(r)
    assert decide('drain', r) == decide('rejoin', r) == 'reconcile'
    r = d.apply_result(receipt('rejoin_requested'), OP1, outcome, 1010)
    assert r['phase'] == 'rejoin_uncertain' and d.holds_capacity(r)
    assert decide('rejoin', r) == 'reconcile'


@pytest.mark.parametrize('phase,observed,expected', [
    ('drain_uncertain', 'drained', 'drained'),
    ('drain_uncertain', 'in_service', 'drain_failed'),
    ('drain_uncertain', 'unknown', 'drain_uncertain'),
    ('rejoin_uncertain', 'in_service', 'rejoined'),
    ('rejoin_uncertain', 'drained', 'rejoin_failed'),
    ('rejoin_uncertain', 'unknown', 'rejoin_uncertain'),
])
def test_reconcile_uses_observed_state(phase, observed, expected):
    r = d.reconcile(receipt(phase), observed, 1200)
    assert r['phase'] == expected and r['updated_at'] == 1200 and r['operation_id'] == OP1
    assert d.holds_capacity(r) is (expected != 'rejoined')


@pytest.mark.parametrize('phase', ['drained', 'drain_failed', 'rejoined', 'rejoin_failed'])
def test_reconcile_refuses_settled_receipts(phase):
    with pytest.raises(d.DrainError):
        d.reconcile(receipt(phase), 'drained', 1200)
    with pytest.raises(d.DrainError):
        d.reconcile(None, 'drained', 1200)
    with pytest.raises(d.DrainError):
        d.reconcile(receipt('drain_uncertain'), 'maybe', 1200)


def test_confirmed_failures_halt_drain_but_allow_a_restoring_rejoin():
    assert decide('drain', receipt('drain_failed')) == 'halt'
    assert decide('rejoin', receipt('drain_failed')) == 'call'
    assert decide('drain', receipt('rejoin_failed')) == 'halt'
    assert decide('rejoin', receipt('rejoin_failed')) == 'call'
    assert d.apply_result(receipt('rejoin_requested'), OP1, 'failed', 1010)['phase'] == 'rejoin_failed'
    assert d.apply_result(receipt('drain_requested'), OP1, 'failed', 1010)['phase'] == 'drain_failed'


def test_results_must_match_the_in_flight_operation():
    rec = receipt('drain_requested')
    with pytest.raises(d.DrainError, match='different operation'):
        d.apply_result(rec, OP2, 'ok', 1010)
    with pytest.raises(d.DrainError, match='before the request'):
        d.apply_result(rec, OP1, 'ok', 999)
    for phase in ('drained', 'drain_uncertain', 'rejoined'):
        with pytest.raises(d.DrainError, match='in flight'):
            d.apply_result(receipt(phase), OP1, 'ok', 1010)
    with pytest.raises(d.DrainError):
        d.apply_result(None, OP1, 'ok', 1010)


def test_a_retry_needs_a_new_operation_id():
    with pytest.raises(d.DrainError, match='must be new'):
        d.begin('rejoin', receipt('drained'), 'h1', 'lb-pool', REVIEWED, OP1, 1100)
    assert d.begin('rejoin', receipt('drained'), 'h1', 'lb-pool', REVIEWED, OP2, 1100)['operation_id'] == OP2


def test_only_explicitly_reviewed_adapters_are_called():
    assert decide('drain', None, adapter='ssh-script') == 'refuse'
    assert decide('drain', None, reviewed={}) == 'refuse'
    with pytest.raises(d.DrainError):
        d.begin('drain', None, 'h1', 'ssh-script', REVIEWED, OP1, 1000)
    for bad in ({'lb-pool': True}, {'lb-pool': 0}, {'lb-pool': '2'}, {'bad name': 1}, ['lb-pool'],
                {f'a{i}': 1 for i in range(d.MAX_REVIEWED_ADAPTERS + 1)}):
        with pytest.raises(d.DrainError):
            d.decide('drain', None, 'h1', 'lb-pool', bad, 1000)


def test_open_cycle_cannot_switch_adapter_host_or_reviewed_version():
    other = {'lb-pool': 2, 'dns-weight': 1}
    assert decide('rejoin', receipt('drained'), adapter='dns-weight', reviewed=other) == 'refuse'
    assert decide('rejoin', receipt('drained'), reviewed={'lb-pool': 3}) == 'refuse'
    assert d.decide('rejoin', receipt('drained'), 'h2', 'lb-pool', REVIEWED, 1100)['action'] == 'refuse'
    # A completed cycle may start a new one with another reviewed adapter or version.
    assert decide('drain', receipt('rejoined'), adapter='dns-weight', reviewed=other) == 'call'
    assert decide('drain', receipt('rejoined'), reviewed={'lb-pool': 3}) == 'call'


def test_future_receipt_time_needs_reconciliation():
    rec = receipt('drained', updated_at=5000)
    assert decide('rejoin', rec, now=1100) == 'reconcile'
    assert d.reconcile(rec, 'drained', 1100)['updated_at'] == 1100


@pytest.mark.parametrize('bad', [
    'drained', [], {}, {**receipt('drained'), 'extra': 1},
    {k: v for k, v in receipt('drained').items() if k != 'updated_at'},
    receipt('drained', version=2), receipt('drained', version=True), receipt('paused'),
    receipt('drained', host='bad host'), receipt('drained', adapter=''),
    receipt('drained', adapter_version=0), receipt('drained', adapter_version=True),
    receipt('drained', operation_id='short'), receipt('drained', operation_id='op 0001 drain'),
    receipt('drained', updated_at=-1), receipt('drained', updated_at=float('nan')),
    receipt('drained', updated_at=float('inf')), receipt('drained', updated_at=10 ** 400),
    receipt('drained', updated_at='1000'),
])
def test_malformed_receipts_raise(bad):
    with pytest.raises(d.DrainError):
        d.validate_receipt(bad)
    with pytest.raises(d.DrainError):
        d.holds_capacity(bad)
    with pytest.raises(d.DrainError):
        d.decide('drain', bad, 'h1', 'lb-pool', REVIEWED, 1100)


@pytest.mark.parametrize('kw', [
    {'step': 'restart'}, {'now': float('nan')}, {'now': -1}, {'host': '../h1'},
    {'request_timeout': 0}, {'request_timeout': True}, {'request_timeout': d.MAX_REQUEST_TIMEOUT_SECONDS + 1},
])
def test_invalid_requests_raise(kw):
    args = {'step': 'drain', 'receipt': None, 'host': 'h1', 'adapter': 'lb-pool', 'reviewed': REVIEWED, 'now': 1000}
    args.update(kw)
    with pytest.raises(d.DrainError):
        d.decide(**args)
