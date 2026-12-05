import math

import pytest

from app import ha_ownership as ha


def test_acquire_increments_epoch_and_refuses_live_other_owner():
    rec, tok, why = ha.acquire(ha.new_record(), 'a', 100, 30)
    assert (tok, why) == ({'owner': 'a', 'epoch': 1}, 'acquired')
    rec2, tok2, why2 = ha.acquire(rec, 'b', 110, 30)
    assert tok2 is None and why2 == 'held_by_other' and rec2 == rec


def test_takeover_after_expiry_fences_paused_old_owner():
    rec, old, _ = ha.acquire(ha.new_record(), 'a', 100, 30)
    rec, new, why = ha.acquire(rec, 'b', 131, 30)
    assert new == {'owner': 'b', 'epoch': 2} and why == 'acquired'
    assert not ha.side_effects_allowed(rec, old, 132)  # old owner wakes up after the pause
    assert ha.check(rec, old, 132)['reason'] == 'superseded'
    assert ha.side_effects_allowed(rec, new, 132)


def test_same_owner_reacquire_after_expiry_gets_new_epoch_not_old_token():
    rec, old, _ = ha.acquire(ha.new_record(), 'a', 100, 30)
    rec, new, _ = ha.acquire(rec, 'a', 200, 30)
    assert new['epoch'] == 2
    assert not ha.side_effects_allowed(rec, old, 201)


def test_expired_and_revoked_tokens_cannot_renew_or_act():
    rec, tok, _ = ha.acquire(ha.new_record(), 'a', 100, 30)
    assert ha.check(rec, tok, 130)['reason'] == 'expired'
    assert ha.renew(rec, tok, 130, 30) == (rec, 'expired')
    renewed, why = ha.renew(rec, tok, 120, 30)
    assert why == 'renewed' and renewed['expires_at'] == 150
    revoked = ha.revoke(renewed)
    assert ha.check(revoked, tok, 121)['reason'] == 'revoked'
    _, new, _ = ha.acquire(revoked, 'b', 121, 30)
    assert new['epoch'] == tok['epoch'] + 1


def test_malformed_input_fails_closed():
    rec, tok, _ = ha.acquire(ha.new_record(), 'a', 100, 30)
    for bad in (None, {}, [], {'epoch': True, 'expires_at': 5}, {'epoch': -1, 'expires_at': 5}):
        assert not ha.check(bad, tok, 101)['allowed']
        assert ha.acquire(bad, 'b', 101, 30)[1] is None
    assert not ha.check(rec, None, 101)['allowed'] and not ha.check(rec, tok, None)['allowed']
    assert not ha.check(rec, {'owner': 'a', 'epoch': True}, 101)['allowed']
    assert ha.acquire(rec, '', 101, 30)[1] is None and ha.acquire(rec, 'b', 101, 0)[1] is None


@pytest.mark.parametrize('fields', [
    {'owner': None},
    {'owner': ''},
    {'owner': ' '},
    {'owner': 42},
    {'epoch': 0},
    {'revoked': None},
    {'revoked': 0},
    {'revoked': 'false'},
])
def test_malformed_record_cannot_participate_in_ownership(fields):
    record, token, _ = ha.acquire(ha.new_record(), 'a', 100, 30)
    record.update(fields)
    original = record.copy()
    assert not ha.held(record, 110)
    assert ha.check(record, token, 110) == {'allowed': False, 'reason': 'invalid_input'}
    assert ha.acquire(record, 'b', 110, 30) == (record, None, 'invalid_input')
    assert ha.renew(record, token, 110, 30) == (record, 'invalid_input')
    assert ha.revoke(record) is record
    assert record == original


@pytest.mark.parametrize('field', ['owner', 'revoked'])
def test_record_fields_must_be_explicit(field):
    record, token, _ = ha.acquire(ha.new_record(), 'a', 100, 30)
    del record[field]
    assert ha.check(record, token, 110) == {'allowed': False, 'reason': 'invalid_input'}
    assert ha.acquire(record, 'b', 110, 30) == (record, None, 'invalid_input')


@pytest.mark.parametrize('token', [
    {'owner': 'a', 'epoch': 1.0},
    {'owner': 'a', 'epoch': '1'},
    {'owner': 'a', 'epoch': True},
    {'owner': '', 'epoch': 1},
    {'owner': 42, 'epoch': 1},
    {'epoch': 1},
    {'owner': 'a'},
])
def test_tokens_require_a_string_owner_and_positive_integer_epoch(token):
    record, _, _ = ha.acquire(ha.new_record(), 'a', 100, 30)
    assert ha.check(record, token, 110) == {'allowed': False, 'reason': 'invalid_input'}
    assert ha.renew(record, token, 110, 30) == (record, 'invalid_input')


def test_unowned_record_has_no_lease_but_can_be_acquired():
    record = ha.new_record()
    assert not ha.held(record, -1)
    assert not ha.side_effects_allowed(record, {'owner': 'a', 'epoch': 1}, -1)
    assert ha.acquire(record, ' ', 100, 30) == (record, None, 'invalid_input')
    claimed, token, reason = ha.acquire(record, 'a', 100, 30)
    assert reason == 'acquired' and token == {'owner': 'a', 'epoch': 1}
    assert ha.held(claimed, 110)


def test_outcome_classification_never_assumes_lost():
    assert ha.outcome() == ha.NEVER_SUBMITTED
    assert ha.outcome(submitted_at=5) == ha.UNCERTAIN
    assert ha.outcome(5, {'state': 'accepted'}) == ha.ACCEPTED
    assert ha.outcome(5, {'state': 'completed'}) == ha.COMPLETED
    assert ha.outcome(5, {'state': 'bogus'}) == ha.UNCERTAIN
    assert ha.outcome(None, 'x') == ha.NEVER_SUBMITTED


def test_adoption_never_replays_uncertain_or_unfenced_work():
    assert ha.adoption(ha.COMPLETED, False)['action'] == 'record_result'
    assert ha.adoption(ha.UNCERTAIN, True) == {'action': 'hold', 'reason': 'uncertain_outcome'}
    assert ha.adoption(ha.SUBMITTED, True)['action'] == 'hold'
    assert ha.adoption(ha.ACCEPTED, True)['action'] == 'resume_observing'
    assert ha.adoption(ha.ACCEPTED, False) == {'action': 'hold', 'reason': 'fence_not_enforced'}
    assert ha.adoption(ha.NEVER_SUBMITTED, True)['action'] == 'submit'
    assert ha.adoption(ha.NEVER_SUBMITTED, 'yes')['reason'] == 'fence_not_enforced'
    assert ha.adoption('weird', True)['reason'] == 'unknown_outcome'


INVALID_TIMES = [float('nan'), float('inf'), -float('inf'), 10**1000, -(10**1000)]


@pytest.mark.parametrize('invalid', INVALID_TIMES, ids=['nan', 'positive-infinity', 'negative-infinity', 'huge-integer', 'huge-negative-integer'])
def test_nonfinite_or_unrepresentable_clock_cannot_acquire_renew_or_authorize(invalid):
    record, token, _ = ha.acquire(ha.new_record(), 'owner-a', 100, 30)
    assert not ha.held(record, invalid)
    refused, new_token, reason = ha.acquire(record, 'owner-b', invalid, 30)
    assert refused is record and new_token is None and reason == 'invalid_input'
    renewed, reason = ha.renew(record, token, invalid, 30)
    assert renewed is record and reason == 'invalid_input'
    assert ha.check(record, token, invalid) == {'allowed': False, 'reason': 'invalid_input'}
    assert not ha.side_effects_allowed(record, token, invalid)
    assert record == {'epoch': 1, 'owner': 'owner-a', 'expires_at': 130, 'revoked': False}


@pytest.mark.parametrize('invalid', INVALID_TIMES, ids=['nan', 'positive-infinity', 'negative-infinity', 'huge-integer', 'huge-negative-integer'])
def test_nonfinite_or_unrepresentable_ttl_does_not_publish_a_lease(invalid):
    empty = ha.new_record()
    refused, token, reason = ha.acquire(empty, 'owner-a', 100, invalid)
    assert refused is empty and token is None and reason == 'invalid_input'
    record, token, _ = ha.acquire(empty, 'owner-a', 100, 30)
    refused, reason = ha.renew(record, token, 101, invalid)
    assert refused is record and reason == 'invalid_input'
    assert record['expires_at'] == 130


@pytest.mark.parametrize('invalid', INVALID_TIMES, ids=['nan', 'positive-infinity', 'negative-infinity', 'huge-integer', 'huge-negative-integer'])
def test_invalid_stored_deadline_fails_closed_without_repairing_it(invalid):
    record = {'epoch': 1, 'owner': 'owner-a', 'expires_at': invalid, 'revoked': False}
    token = {'owner': 'owner-a', 'epoch': 1}
    assert not ha.held(record, 101)
    assert ha.check(record, token, 101) == {'allowed': False, 'reason': 'invalid_input'}
    assert not ha.side_effects_allowed(record, token, 101)
    refused, other, reason = ha.acquire(record, 'owner-b', 101, 30)
    assert refused is record and other is None and reason == 'invalid_input'
    refused, reason = ha.renew(record, token, 101, 30)
    assert refused is record and reason == 'invalid_input'


def test_finite_inputs_cannot_publish_an_overflowed_deadline():
    assert math.isfinite(1e308) and not math.isfinite(1e308 + 1e308)
    empty = ha.new_record()
    refused, token, reason = ha.acquire(empty, 'owner-a', 1e308, 1e308)
    assert refused is empty and token is None and reason == 'invalid_input'
    record = {'epoch': 1, 'owner': 'owner-a', 'expires_at': 1.7e308, 'revoked': False}
    token = {'owner': 'owner-a', 'epoch': 1}
    refused, reason = ha.renew(record, token, 1e308, 1e308)
    assert refused is record and reason == 'invalid_input' and record['expires_at'] == 1.7e308


def test_large_finite_deadlines_remain_supported():
    record, token, reason = ha.acquire(ha.new_record(), 'owner-a', 1e100, 1e99)
    assert reason == 'acquired' and math.isfinite(record['expires_at'])
    assert ha.side_effects_allowed(record, token, 1.01e100)
    renewed, reason = ha.renew(record, token, 1.01e100, 1e99)
    assert reason == 'renewed' and renewed['expires_at'] > record['expires_at']
