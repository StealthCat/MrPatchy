"""Approved firmware integrity baseline (#2327, part of #401)."""
import copy

import pytest

from app import firmware_integrity_baseline as fib

NOW = 1_800_000_000
SHA1 = 'a' * 40
SHA1_NEW = 'c' * 40
SHA256 = 'b' * 64
SHA256_NEW = 'd' * 64
GUID = '2082b5e0-7a64-478a-b1b2-e3404fab6dad'
SELECTOR = {'device_id': 'd' * 40}


def device(**kw):
    raw = {'DeviceId': 'd' * 40, 'Guid': [GUID], 'Plugin': 'flashrom',
           'Name': 'System Firmware', 'Version': '1.0',
           'Flags': ['internal', 'updatable', 'can-verify'],
           'Checksums': [SHA1, SHA256]}
    raw.update(kw)
    return raw


def collection(devices=None, **kw):
    result = {'exit_code': 0, 'devices': {'Devices': [device()] if devices is None else devices},
              'observed_at': NOW - 60}
    result.update(kw)
    return result


def baseline():
    created = fib.create_baseline(SELECTOR, collection(), actor='admin', now=NOW)
    assert created['ok'], created
    return created['baseline']


def test_create_records_baseline_and_separate_audit():
    created = fib.create_baseline(SELECTOR, collection(), actor=' admin ', now=NOW)
    assert created['ok'] and created['authorization'] is False
    b = created['baseline']
    assert b['revision'] == 1 and b['checksums'] == sorted([SHA1, SHA256])
    assert b['version'] == '1.0' and b['approved_by'] == 'admin'
    assert b['evidence_observed_at'] == NOW - 60
    audit = created['audit']
    assert audit['event'] == fib.CREATED_EVENT and audit['actor'] == 'admin'
    assert audit['after']['checksums'] == b['checksums'] and audit['after']['can_verify']
    assert audit['authorization'] is False


@pytest.mark.parametrize('kw, error', [
    ({'actor': ''}, 'actor_missing'),
    ({'actor': None}, 'actor_missing'),
    ({'selector': {}}, 'device_selector_invalid'),
    ({'selector': {'guids': [GUID]}}, 'device_selector_invalid'),
    ({'collection': collection(exit_code=1)}, 'collection_failed'),
    ({'collection': collection(exit_code=True)}, 'collection_failed'),
    ({'collection': collection(observed_at=None)}, 'collection_time_unknown'),
    ({'collection': collection(observed_at=NOW - 2 * 86400)}, 'collection_stale'),
    ({'collection': collection(observed_at=NOW + 60)}, 'collection_stale'),
    ({'collection': collection(devices={'Devices': {}})}, 'collection_malformed'),
    ({'collection': collection([device(), None])}, 'collection_malformed'),
    ({'collection': collection([])}, 'device_missing'),
    ({'collection': collection([device(), device()])}, 'device_ambiguous'),
    ({'collection': collection([device(Checksums=[])])}, 'checksum_unavailable'),
    ({'collection': collection([device(Checksums=['not-a-hash'])])}, 'checksum_unavailable'),
])
def test_create_refuses_without_verified_evidence(kw, error):
    args = {'selector': SELECTOR, 'collection': collection(), 'actor': 'admin'}
    args.update(kw)
    created = fib.create_baseline(args['selector'], args['collection'],
                                  actor=args['actor'], now=NOW)
    assert created == {'ok': False, 'error': error, 'authorization': False}


def test_unchanged_checksums_match():
    out = fib.evaluate([baseline()], collection(), now=NOW)
    assert out['results'][0]['status'] == 'matches'
    assert out['results'][0]['reason'] is None
    assert out['complete'] and out['summary']['matches'] == 1
    assert out['baseline_updated'] is False and out['authorization'] is False


def test_changed_checksum_is_drift_and_never_learned():
    b = baseline()
    stored = copy.deepcopy(b)
    changed = collection([device(Checksums=[SHA1_NEW, SHA256_NEW])])
    for _ in range(3):
        out = fib.evaluate([b], changed, now=NOW)
        result = out['results'][0]
        assert result['status'] == 'changed' and result['reason'] == 'checksum_changed'
        assert result['approved_checksums'] == stored['checksums']
        assert result['current']['checksums'] == sorted([SHA1_NEW, SHA256_NEW])
        assert out['baseline_updated'] is False and 'baseline' not in out
    assert b == stored


def test_one_differing_shared_algorithm_is_drift():
    out = fib.evaluate_baseline(baseline(), collection([device(Checksums=[SHA1, SHA256_NEW])]),
                                now=NOW)
    assert out['status'] == 'changed'


def test_version_change_is_flagged_but_still_drift():
    out = fib.evaluate_baseline(
        baseline(), collection([device(Version='2.0', Checksums=[SHA1_NEW])]), now=NOW)
    assert out['status'] == 'changed' and out['version_changed'] is True


def test_partial_algorithm_overlap_still_matches():
    out = fib.evaluate_baseline(baseline(), collection([device(Checksums=[SHA256])]), now=NOW)
    assert out['status'] == 'matches'


@pytest.mark.parametrize('coll, status, reason', [
    (collection([device(Checksums=[])]), 'unknown', 'checksum_unavailable'),
    (collection([device(Checksums=None)]), 'unknown', 'checksum_unavailable'),
    (collection([device(Checksums=['zz'])]), 'unknown', 'checksum_unavailable'),
    (collection([device(Checksums=['e' * 32])]), 'unknown', 'checksum_unavailable'),
    (collection(exit_code=1), 'unknown', 'collection_failed'),
    (collection(observed_at=NOW - 2 * 86400), 'unknown', 'collection_stale'),
    (collection(observed_at='now'), 'unknown', 'collection_time_unknown'),
    (collection('junk'), 'unknown', 'collection_malformed'),
    (collection([device(), 'junk']), 'unknown', 'collection_malformed'),
    (collection([device(), device()]), 'unknown', 'device_ambiguous'),
    (None, 'unknown', 'collection_missing'),
    (collection([]), 'missing', 'device_missing'),
])
def test_unverifiable_evidence_never_matches(coll, status, reason):
    out = fib.evaluate([baseline()], coll, now=NOW)
    result = out['results'][0]
    assert (result['status'], result['reason']) == (status, reason)
    assert out['complete'] is False and out['baseline_updated'] is False


def test_no_shared_algorithm_is_unknown():
    b = fib.create_baseline(SELECTOR, collection([device(Checksums=[SHA1])]),
                            actor='admin', now=NOW)['baseline']
    out = fib.evaluate_baseline(b, collection([device(Checksums=[SHA256])]), now=NOW)
    assert (out['status'], out['reason']) == ('unknown', 'no_comparable_checksum')


def test_reenumerated_device_matches_by_guid_and_plugin():
    b = baseline()
    out = fib.evaluate_baseline(b, collection([device(DeviceId='e' * 40)]), now=NOW)
    assert out['status'] == 'matches' and out['match_method'] == 'guid'
    other_plugin = collection([device(DeviceId='e' * 40, Plugin='uefi_capsule')])
    assert fib.evaluate_baseline(b, other_plugin, now=NOW)['status'] == 'missing'


@pytest.mark.parametrize('mutate', [
    lambda b: b.update(contract_version=2),
    lambda b: b.update(checksums=[]),
    lambda b: b.update(checksums=['nope']),
    lambda b: b.update(revision=0),
    lambda b: b.update(revision=True),
    lambda b: b.update(device_id=None, guids=[]),
])
def test_invalid_stored_baseline_is_unknown(mutate):
    b = baseline()
    mutate(b)
    out = fib.evaluate([b, 'junk'], collection(), now=NOW)
    assert [r['reason'] for r in out['results']] == ['baseline_invalid'] * 2
    assert out['summary']['unknown'] == 2 and out['complete'] is False


def test_empty_or_malformed_baseline_list_is_incomplete():
    for value in ([], None, {'x': 1}):
        out = fib.evaluate(value, collection(), now=NOW)
        assert out['results'] == [] and out['complete'] is False


def test_reset_records_before_after_and_next_revision():
    b = baseline()
    changed = collection([device(Version='2.0', Checksums=[SHA1_NEW, SHA256_NEW])])
    reset = fib.reset_baseline(b, changed, actor='reviewer', reason='Vendor update 2.0 reviewed',
                               now=NOW + 10)
    assert reset['ok'] and reset['authorization'] is False
    new = reset['baseline']
    assert new['revision'] == 2 and new['checksums'] == sorted([SHA1_NEW, SHA256_NEW])
    assert new['version'] == '2.0' and new['approved_by'] == 'reviewer'
    audit = reset['audit']
    assert audit['event'] == fib.RESET_EVENT and audit['event'] != fib.CREATED_EVENT
    assert audit['before'] == {'checksums': b['checksums'], 'version': '1.0'}
    assert audit['after']['checksums'] == new['checksums'] and audit['version_changed']
    assert (audit['previous_revision'], audit['revision']) == (1, 2)
    assert audit['reason'] == 'Vendor update 2.0 reviewed'
    assert fib.evaluate_baseline(new, changed, now=NOW + 10)['status'] == 'matches'
    assert fib.evaluate_baseline(b, changed, now=NOW + 10)['status'] == 'changed'


@pytest.mark.parametrize('kw, error', [
    ({'actor': ' '}, 'actor_missing'),
    ({'reason': ''}, 'reason_missing'),
    ({'reason': 'x' * 2000}, 'reason_missing'),
    ({'collection': collection()}, 'unchanged'),
    ({'collection': collection([])}, 'device_missing'),
    ({'collection': collection(exit_code=1)}, 'collection_failed'),
    ({'collection': collection([device(Checksums=[])])}, 'checksum_unavailable'),
    ({'baseline': {'revision': 1}}, 'baseline_invalid'),
])
def test_reset_refuses_unchanged_or_unverifiable_evidence(kw, error):
    args = {'baseline': baseline(), 'actor': 'reviewer', 'reason': 'reviewed',
            'collection': collection([device(Checksums=[SHA1_NEW, SHA256_NEW])])}
    args.update(kw)
    out = fib.reset_baseline(args['baseline'], args['collection'], actor=args['actor'],
                             reason=args['reason'], now=NOW)
    assert out == {'ok': False, 'error': error, 'authorization': False}


def test_oversized_device_listing_is_unknown():
    devices = [device(DeviceId=f'{i:040x}', Guid=[]) for i in range(fib.MAX_DEVICES + 1)]
    out = fib.evaluate_baseline(baseline(), collection(devices), now=NOW)
    assert (out['status'], out['reason']) == ('unknown', 'collection_truncated')
