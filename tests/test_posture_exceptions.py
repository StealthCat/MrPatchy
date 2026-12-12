import copy

import pytest

from app import posture, posture_exceptions as pe

NOW = 1_800_000_000.0
GOOD = {'permitrootlogin': 'prohibit-password', 'passwordauthentication': 'no', 'permitemptypasswords': 'no',
        'pubkeyauthentication': 'yes', 'x11forwarding': 'no', 'maxauthtries': '3'}


def report(**settings):
    return posture.evaluate_ssh({'collected_at': NOW-60, 'source': 'sshd -T', 'settings': {**GOOD, **settings}}, NOW)


def exc(**kw):
    record = {'version': 1, 'id': 'ex-1', 'ruleset': 'ssh', 'rule': 'ssh.x11forwarding', 'rule_version': posture.RULESET_VERSION,
              'measured': 'yes', 'server_ids': ['web-1'], 'owner': 'alice', 'reason': 'Legacy X11 admin tool until migration',
              'reviewer': 'bob', 'created_at': NOW-3600, 'reviewed_at': NOW-1800, 'expires_at': NOW+86400}
    record.update(kw)
    return record


def by_rule(out):
    return {r['rule']: r for r in out['results']}


def test_matching_reviewed_exception_marks_failure_excepted_without_changing_state():
    base = report(x11forwarding='yes')
    out = pe.apply(base, 'web-1', [exc()], NOW)
    r = by_rule(out)['ssh.x11forwarding']
    assert r['state'] == 'fail' and r['disposition'] == 'excepted' and r['remediation']
    assert r['exception']['id'] == 'ex-1' and r['exception']['disposition'] == 'excepted'
    assert out['state'] == base['state'] == 'fail' and out['counts'] == base['counts']
    assert out['open_failures'] == 0 and out['exception_counts']['excepted'] == 1


def test_other_failures_stay_open():
    out = pe.apply(report(x11forwarding='yes', permitrootlogin='yes'), 'web-1', [exc()], NOW)
    r = by_rule(out)
    assert r['ssh.permitrootlogin']['disposition'] == 'open' and r['ssh.permitrootlogin']['exception'] is None
    assert r['ssh.passwordauthentication']['disposition'] == 'none'
    assert out['open_failures'] == 1


@pytest.mark.parametrize('server,ruleset', [('web-2', 'ssh'), ('web-1', 'sudo'), (None, 'ssh')])
def test_exception_is_scoped_to_listed_servers_and_ruleset(server, ruleset):
    out = pe.apply(report(x11forwarding='yes'), server, [exc(ruleset=ruleset)], NOW)
    r = by_rule(out)['ssh.x11forwarding']
    assert r['disposition'] == 'open' and r['exception'] is None and out['open_failures'] == 1


def test_changed_measured_value_requires_reassessment():
    out = pe.apply(report(maxauthtries='10'), 'web-1', [exc(rule='ssh.maxauthtries', measured='6')], NOW)
    r = by_rule(out)['ssh.maxauthtries']
    assert r['disposition'] == 'open' and r['exception']['disposition'] == 'reassess'
    assert out['open_failures'] == 1 and out['exception_counts']['reassess'] == 1


def test_changed_rule_version_requires_reassessment():
    out = pe.apply(report(x11forwarding='yes'), 'web-1', [exc(rule_version=posture.RULESET_VERSION+1)], NOW)
    r = by_rule(out)['ssh.x11forwarding']
    assert r['disposition'] == 'open' and r['exception']['disposition'] == 'reassess'


def test_expired_exception_resurfaces_the_failure_at_the_boundary():
    before = pe.apply(report(x11forwarding='yes'), 'web-1', [exc(expires_at=NOW+1)], NOW)
    assert by_rule(before)['ssh.x11forwarding']['disposition'] == 'excepted'
    at = pe.apply(report(x11forwarding='yes'), 'web-1', [exc(expires_at=NOW)], NOW)
    r = by_rule(at)['ssh.x11forwarding']
    assert r['disposition'] == 'open' and r['exception']['disposition'] == 'expired' and at['open_failures'] == 1


def test_exception_reviewed_in_the_future_is_not_yet_valid():
    out = pe.apply(report(x11forwarding='yes'), 'web-1', [exc(created_at=NOW, reviewed_at=NOW+100)], NOW)
    r = by_rule(out)['ssh.x11forwarding']
    assert r['disposition'] == 'open' and r['exception']['disposition'] == 'not_yet_valid'


def test_best_match_prefers_an_effective_exception_over_an_expired_one():
    records = [exc(id='old', expires_at=NOW-10, created_at=NOW-7200, reviewed_at=NOW-7000), exc(id='new')]
    r = by_rule(pe.apply(report(x11forwarding='yes'), 'web-1', records, NOW))['ssh.x11forwarding']
    assert r['disposition'] == 'excepted' and r['exception']['id'] == 'new'


@pytest.mark.parametrize('evidence', [
    None,
    {'error': 'collection_failed', 'collected_at': NOW-60},
    {'collected_at': NOW-10*86400, 'settings': {**GOOD, 'x11forwarding': 'yes'}},
    {'collected_at': NOW-60, 'settings': {k: v for k, v in GOOD.items() if k != 'x11forwarding'}},
    {'collected_at': NOW-60, 'applicable': False},
])
def test_unknown_and_not_applicable_results_are_never_excepted(evidence):
    base = posture.evaluate_ssh(evidence, NOW)
    out = pe.apply(base, 'web-1', [exc()], NOW)
    r = by_rule(out)['ssh.x11forwarding']
    assert r['state'] in ('unknown', 'not_applicable') and r['disposition'] == 'none' and r['exception'] is None
    assert out['state'] == base['state'] != 'pass' and out['exception_counts']['excepted'] == 0


def test_pass_result_is_never_annotated():
    out = pe.apply(report(), 'web-1', [exc(measured='no')], NOW)
    assert all(r['disposition'] == 'none' for r in out['results']) and out['open_failures'] == 0


def test_unrecognised_result_state_is_an_open_failure():
    base = report()
    base['results'][0]['state'] = 'compliant'
    out = pe.apply(base, 'web-1', [], NOW)
    assert out['results'][0]['disposition'] == 'open' and out['open_failures'] == 1


@pytest.mark.parametrize('change', [
    {'reviewer': 'alice'}, {'reviewer': ' ALICE '}, {'reviewer': ''},
    {'owner': 'al‮ice'}, {'reason': ''}, {'reason': 'x'*501}, {'reason': 'line\nbreak'},
    {'server_ids': []}, {'server_ids': '*'}, {'server_ids': ['*']}, {'server_ids': ['web-1', 'web-1']},
    {'server_ids': ['h%d' % i for i in range(101)]},
    {'measured': ''}, {'measured': 'x'*201}, {'measured': 3},
    {'rule_version': 0}, {'rule_version': True}, {'rule_version': '1'},
    {'version': 2}, {'id': '../x'}, {'rule': ''},
    {'expires_at': NOW-3600}, {'reviewed_at': NOW+86400}, {'reviewed_at': NOW-7200},
    {'expires_at': NOW-3600+pe.MAX_DURATION+1},
    {'created_at': NOW+pe.FUTURE_SKEW+1, 'reviewed_at': NOW+pe.FUTURE_SKEW+2, 'expires_at': NOW+pe.FUTURE_SKEW+3},
    {'expires_at': 10**400}, {'expires_at': float('inf')}, {'expires_at': float('nan')},
    {'created_at': -1}, {'created_at': True}, {'reviewed_at': '2026-01-01'},
])
def test_malformed_exception_is_invalid_and_never_applies(change):
    with pytest.raises(pe.InvalidException):
        pe.validate(exc(**change), NOW)
    out = pe.apply(report(x11forwarding='yes'), 'web-1', [exc(**change)], NOW)
    r = by_rule(out)['ssh.x11forwarding']
    assert r['disposition'] == 'open' and out['invalid_exceptions'] == 1 and out['exception_counts']['invalid'] == 1


@pytest.mark.parametrize('record', [None, [], 'ex-1', {**exc(), 'extra': 1}, {k: v for k, v in exc().items() if k != 'reviewer'}])
def test_wrong_shape_is_invalid(record):
    with pytest.raises(pe.InvalidException):
        pe.validate(record, NOW)


def test_validate_normalizes_and_does_not_mutate_input():
    record = exc(server_ids=['web-2', 'web-1'], owner='  alice ')
    original = copy.deepcopy(record)
    out = pe.validate(record, NOW)
    assert record == original and out['server_ids'] == ['web-1', 'web-2'] and out['owner'] == 'alice'


def test_apply_does_not_mutate_report_or_exceptions():
    base = report(x11forwarding='yes')
    records = [exc()]
    snapshot = copy.deepcopy((base, records))
    pe.apply(base, 'web-1', records, NOW)
    assert (base, records) == snapshot


@pytest.mark.parametrize('now', [10**400, float('nan'), float('inf'), True, None, '1'])
def test_unusable_current_time_applies_no_exception(now):
    out = pe.apply(report(x11forwarding='yes'), 'web-1', [exc()], now)
    assert by_rule(out)['ssh.x11forwarding']['disposition'] == 'open' and out['open_failures'] == 1
    # The clock is at fault, not the records, so none is counted as invalid.
    assert out['invalid_exceptions'] == 0
    with pytest.raises(pe.InvalidException):
        pe.validate(exc(), now)


@pytest.mark.parametrize('exceptions', [None, 'ex-1', {'id': 'ex-1'}])
def test_non_list_exceptions_apply_nothing(exceptions):
    out = pe.apply(report(x11forwarding='yes'), 'web-1', exceptions, NOW)
    assert out['open_failures'] == 1 and out['invalid_exceptions'] == 0


def test_malformed_report_has_no_exceptions():
    assert pe.apply(None, 'web-1', [exc()], NOW)['open_failures'] == 0
    assert pe.apply({'results': 'x'}, 'web-1', [exc()], NOW)['open_failures'] == 0
