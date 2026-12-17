import copy
import hashlib

from app import firmware_artifact_trust as ft

D = hashlib.sha256(b'fw').hexdigest()
NOW = 1_000_000.0


def case():
    return (
        {'id': 'dev1'},
        {'id': 'r1', 'version': '1.2', 'compatible_device_ids': ['dev1']},
        {'id': 's1', 'kind': 'lvfs', 'trusted': True, 'trust_revision': 't1',
         'metadata_verified_at': NOW - 100},
        {'sha256': D, 'observed_sha256': D, 'complete': True, 'signature_verified': True},
    )


def test_good_artifact_is_installable_with_binding():
    r = ft.evaluate(*case(), None, NOW)
    assert r['state'] == 'installable'
    assert r['binding']['trust_revision'] == 't1' and len(r['binding']['binding_sha256']) == 64


def test_each_failure_is_not_installable():
    cases = {
        'artifact_incomplete': lambda c: c[3].update(complete=False),
        'signature_not_verified': lambda c: c[3].update(signature_verified=False),
        'digest_mismatch': lambda c: c[3].update(observed_sha256=hashlib.sha256(b'x').hexdigest()),
        'digest_not_computed': lambda c: c[3].pop('observed_sha256'),
        'device_incompatible': lambda c: c[1].update(compatible_device_ids=['other']),
        'source_not_trusted': lambda c: c[2].update(trusted=False),
        'testing_source_not_enabled': lambda c: c[2].update(testing=True),
        'metadata_stale': lambda c: c[2].update(metadata_verified_at=NOW - 30 * 86400),
        'metadata_unverified': lambda c: c[2].pop('metadata_verified_at'),
    }
    for reason, mutate in cases.items():
        c = case()
        mutate(c)
        r = ft.evaluate(*c, None, NOW)
        assert r['state'] == 'not_installable' and reason in r['reasons'], reason
        assert 'binding' not in r


def test_policy_blocks_and_allowlists():
    c = case()
    assert 'release_blocked' in ft.evaluate(*c, {'blocked_releases': ['r1']}, NOW)['reasons']
    assert 'checksum_not_approved' in ft.evaluate(*c, {'approved_checksums': ['0' * 64]}, NOW)['reasons']
    assert 'source_not_allowed' in ft.evaluate(*c, {'allowed_sources': ['other']}, NOW)['reasons']
    assert ft.evaluate(*c, {'approved_checksums': [D.upper()], 'allowed_sources': ['s1']}, NOW)['state'] == 'installable'


def test_future_dated_metadata_is_stale():
    c = case()
    c[2]['metadata_verified_at'] = NOW + 5
    assert 'metadata_stale' in ft.evaluate(*c, None, NOW)['reasons']


def test_recheck_detects_drift_and_never_mutates():
    c = case()
    bound = ft.evaluate(*c, None, NOW)['binding']
    before = copy.deepcopy(c)
    assert ft.recheck(bound, *c, None, NOW)['state'] == 'installable'
    assert c == before
    c[2]['trust_revision'] = 't2'
    r = ft.recheck(bound, *c, None, NOW)
    assert r == {'state': 'replan', 'reasons': ['trust_revision_changed']}
    c = case()
    assert ft.recheck(bound, *c, None, NOW + 30 * 86400)['state'] == 'replan'


def test_trust_exceptions_require_explicit_boolean_true():
    c = case()
    c[2]['testing'] = True
    c[3]['signature_verified'] = False
    bound = ft.evaluate(*case(), None, NOW)['binding']
    for key in ('allow_unsigned', 'allow_testing'):
        for value in ('false', 'true', 0, 1, None, [], {}):
            policy = {'allow_unsigned': True, 'allow_testing': True, key: value}
            result = ft.evaluate(*c, policy, NOW)
            assert result == {'state': 'not_installable', 'reasons': ['invalid_trust_policy']}
            assert ft.recheck(bound, *c, policy, NOW)['state'] == 'replan'
    explicit = {'allow_unsigned': True, 'allow_testing': True}
    assert ft.evaluate(*c, explicit, NOW)['state'] == 'installable'
    c[3]['signature_verified'] = 'false'
    assert ft.evaluate(*c, explicit, NOW)['state'] == 'not_installable'


def test_unusable_times_never_pass_freshness_checks():
    for value in (True, '0', -1, None, float('nan'), float('inf'), 10**600):
        c = case()
        assert ft.evaluate(*c, None, value)['state'] == 'not_installable'
        assert ft.evaluate(*c, {'max_metadata_age': value}, NOW)['state'] == 'not_installable'
        c[2]['metadata_verified_at'] = value
        assert ft.evaluate(*c, None, NOW)['state'] == 'not_installable'


def test_invalid_lists_and_bindings_never_produce_eligibility():
    for policy in (False, [], {'allowed_sources': 's1'}, {'approved_checksums': []},
                   {'blocked_releases': 7}, {'approved_checksums': [D, 'oops']}, {'typo': True}):
        assert ft.evaluate(*case(), policy, NOW)['state'] == 'not_installable'
    for index, key, value in ((1, 'compatible_device_ids', 'dev1'), (2, 'testing', 'false'),
                              (2, 'kind', []), (2, 'trust_revision', ''), (3, 'sha256', D + ' ')):
        c = case()
        c[index][key] = value
        assert ft.evaluate(*c, None, NOW)['state'] == 'not_installable'
    bound = ft.evaluate(*case(), None, NOW)['binding']
    bound['binding_sha256'] = '0' * 64
    assert ft.recheck(bound, *case(), None, NOW)['state'] == 'replan'
