from pathlib import Path

import pytest

from app import secret_rotation_preflight as srp


def r(id='c1', kind='controller', state='reporting', formats=('fernet', 'mp1')):
    item = {'kind': kind, 'id': id, 'state': state}
    if formats is not None:
        item['secret_formats'] = list(formats)
    return item


def test_every_live_replica_reading_mp1_allows_rotation():
    result = srp.preflight([r(), r('w1', 'worker', 'draining'), r('w2', 'worker', 'drained'),
                            r('w3', 'worker', 'version_mismatch')],
                           {'controller': ['c1'], 'worker': ['w1', 'w2', 'w3']})
    assert result == {'ok': True, 'reason': '', 'required_format': 'mp1', 'blockers': [], 'advisories': [],
                      'more_blockers': 0, 'more_advisories': 0}


@pytest.mark.parametrize('state', srp.LIVE_STATES)
@pytest.mark.parametrize('formats', [None, (), ('fernet',)])
def test_a_live_replica_without_the_format_blocks(state, formats):
    result = srp.preflight([r(), r('w1', 'worker', state, formats)])
    assert not result['ok'] and result['reason'] == 'lacks_format'
    assert result['blockers'] == [{'kind': 'worker', 'id': 'w1', 'reason': 'lacks_format'}]


@pytest.mark.parametrize('state', srp.UNKNOWN_STATES)
def test_unknown_liveness_blocks_even_when_the_format_was_advertised(state):
    result = srp.preflight([r(), r('w1', 'worker', state)])
    assert result['blockers'] == [{'kind': 'worker', 'id': 'w1', 'reason': 'liveness_unknown'}]
    assert result['reason'] == 'liveness_unknown'


def test_an_expected_identity_without_a_registration_blocks():
    result = srp.preflight([r()], {'controller': ['c1', 'c2', 'c2'], 'worker': ['w9']})
    assert result['reason'] == 'expected_missing'
    assert result['blockers'] == [{'kind': 'controller', 'id': 'c2', 'reason': 'expected_missing'},
                                  {'kind': 'worker', 'id': 'w9', 'reason': 'expected_missing'}]


def test_expected_ids_are_matched_per_kind():
    # A worker named like an expected controller does not satisfy the controller expectation.
    result = srp.preflight([r('x', 'worker')], {'controller': ['x']})
    assert result['blockers'] == [{'kind': 'controller', 'id': 'x', 'reason': 'expected_missing'}]


def test_stopped_replicas_never_block_but_old_ones_are_advised():
    result = srp.preflight([r(), r('w1', 'worker', 'stopped', ('fernet',)), r('w2', 'worker', 'stopped')])
    assert result['ok'] and result['reason'] == ''
    assert result['advisories'] == [{'kind': 'worker', 'id': 'w1', 'reason': 'stopped_lacks_format'}]


def test_only_stopped_replicas_is_not_an_empty_inventory():
    assert srp.preflight([r(state='stopped')])['ok']


@pytest.mark.parametrize('kwargs, reason', [
    ({'replicas': []}, 'no_replicas'),
    ({'replicas': [r()], 'truncated': True}, 'inventory_incomplete'),
    ({'replicas': [r(), r()]}, 'duplicate_replica'),
])
def test_incomplete_inventories_refuse(kwargs, reason):
    replicas = kwargs.pop('replicas')
    result = srp.preflight(replicas, **kwargs)
    assert result == {'ok': False, 'reason': reason, 'required_format': None, 'blockers': [], 'advisories': [],
                      'more_blockers': 0, 'more_advisories': 0}


def test_truncation_refuses_even_if_every_listed_replica_is_ready():
    assert srp.preflight([r(), r('w1', 'worker')], truncated=True)['reason'] == 'inventory_incomplete'


@pytest.mark.parametrize('replicas', [
    None, 'c1', {'kind': 'controller'}, [None], [r(kind='agent')], [r(id='')], [r(id='a' * 49)],
    [r(id='bad id')], [r(id='host\nname')], [r(state='healthy')], [r(state=None)],
    [{**r(), 'secret_formats': 'mp1'}], [{**r(), 'secret_formats': [1]}],
    [{**r(), 'secret_formats': ['mp1'] * 100}], [r()] * (srp.MAX_REPLICAS + 1),
])
def test_malformed_replicas_fail_closed(replicas):
    assert srp.preflight(replicas)['reason'] == 'invalid_input'


@pytest.mark.parametrize('expected', [
    [], 'c1', {'agent': ['a']}, {'controller': 'c1'}, {'controller': [1]}, {'worker': ['bad id']},
    {'worker': ['w'] * (srp.MAX_REPLICAS + 1)},
])
def test_malformed_expectations_fail_closed(expected):
    assert srp.preflight([r()], expected)['reason'] == 'invalid_input'


@pytest.mark.parametrize('kwargs', [{'required_format': 'mp2'}, {'required_format': None}, {'truncated': 'no'},
                                    {'truncated': 1}])
def test_invalid_options_fail_closed(kwargs):
    assert srp.preflight([r()], **kwargs)['reason'] == 'invalid_input'


def test_required_format_is_configurable_and_reported():
    result = srp.preflight([r(formats=('fernet',))], required_format='fernet')
    assert result['ok'] and result['required_format'] == 'fernet'


def test_headline_reason_names_the_most_fundamental_gap():
    result = srp.preflight([r('a', state='stale'), r('b', formats=())], {'worker': ['z']})
    assert result['reason'] == 'expected_missing'
    result = srp.preflight([r('a', formats=()), r('b', state='unknown')])
    assert result['reason'] == 'liveness_unknown'


def test_lists_are_sorted_bounded_and_counted():
    replicas = [r(f'w{i:03d}', 'worker', formats=()) for i in range(srp.MAX_LISTED + 7)][::-1]
    replicas += [r(f's{i:03d}', 'worker', 'stopped', ()) for i in range(srp.MAX_LISTED + 3)]
    result = srp.preflight(replicas)
    assert len(result['blockers']) == srp.MAX_LISTED and result['more_blockers'] == 7
    assert [b['id'] for b in result['blockers']] == [f'w{i:03d}' for i in range(srp.MAX_LISTED)]
    assert len(result['advisories']) == srp.MAX_LISTED and result['more_advisories'] == 3


def test_output_carries_only_fixed_fields_and_codes():
    replicas = [{**r('w1', 'worker', formats=()), 'version': '1.2.3', 'host': 'db.internal', 'key_id': 'local-1'},
                {**r('w2', 'worker', 'stopped', ()), 'reason': 'free text'}]
    result = srp.preflight(replicas, {'controller': ['c9']})
    for entry in result['blockers'] + result['advisories']:
        assert set(entry) == {'kind', 'id', 'reason'} and entry['reason'] in srp.REASONS
    text = repr(result)
    assert '1.2.3' not in text and 'db.internal' not in text and 'local-1' not in text and 'free text' not in text


def test_every_reason_code_is_explained():
    codes = set(srp.BLOCKER_ORDER) | {'invalid_input', 'no_replicas', 'inventory_incomplete',
                                      'duplicate_replica', 'stopped_lacks_format'}
    assert codes == set(srp.REASONS)


def test_input_is_not_mutated():
    replicas = [r(), r('w1', 'worker', formats=())]
    expected = {'worker': ['w1', 'w2']}
    before = repr((replicas, expected))
    srp.preflight(replicas, expected)
    assert repr((replicas, expected)) == before


def test_id_pattern_matches_the_registries():
    root = Path(__file__).resolve().parents[1] / 'app'
    for name in ('worker_registry.py', 'controller_registry.py'):
        assert srp.ID_PATTERN.pattern in (root / name).read_text(encoding='utf-8'), name
