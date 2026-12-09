import copy
import random

import pytest

from app import freeze_exceptions as fx
from app import freezes

H = 3600
T0 = 1_800_000_000
FLEET = {'start': T0, 'end': T0+72*H, 'reason': 'Year-end freeze', 'owner': 'alice'}
SCOPED = {'start': T0, 'end': T0+48*H, 'reason': 'Data-centre move', 'owner': 'alice', 'server_ids': ['h1', 'h2']}
ADMIN = ['admin']


def req(freeze=FLEET, ids=('h1',), ops=('patch',), by='bob', now=T0+H, expires=None, eid='ex-1'):
    return fx.request_exception(eid, freeze, list(ids), list(ops), by, 'Critical OpenSSL fix', now, expires or now+4*H)


def approve(record, by='carol', now=T0+2*H, roles=ADMIN):
    return fx.review_exception(record, record['digest'], by, roles, 'approve', 'Reviewed with change board', now)


def gate(rows, records, host='h1', op='patch', now=T0+3*H):
    return fx.evaluate(rows, records, host, op, now)


def test_request_builds_pending_record_bound_to_freeze_digest():
    record = req(ids=['h2', 'h1', 'h1'], ops=['repair', 'patch'])
    assert record['state'] == 'pending' and fx.verify(record)
    assert record['server_ids'] == ['h1', 'h2'] and record['operations'] == ['patch', 'repair']
    assert record['freeze_digest'] == fx.freeze_digest(FLEET)
    assert [e['action'] for e in record['history']] == ['requested'] and record['history'][0]['before'] == ''
    assert fx.status(record, T0+H) == 'pending'


@pytest.mark.parametrize('kwargs,message', [
    ({'ids': []}, 'at least one server'),
    ({'ids': ['x'*37]}, 'non-empty strings'),
    ({'ids': ['h%d' % i for i in range(101)]}, 'at most 100'),
    ({'ops': []}, 'non-empty list'),
    ({'ops': ['reboot']}, 'non-empty list'),
    ({'by': '  '}, 'Requester'),
    ({'by': 'bob\x00'}, 'control characters'),
    ({'eid': 'bad id'}, 'Exception ID'),
    ({'eid': ''}, 'Exception ID'),
    ({'expires': T0+H}, 'expire after'),
    ({'expires': T0+H+24*H+1}, 'at most 24 hours'),
    ({'now': T0+72*H}, 'already ended'),
    ({'now': float('nan')}, 'finite'),
])
def test_request_refuses_malformed_input(kwargs, message):
    with pytest.raises(fx.ExceptionRefused, match=message): req(**kwargs)


def test_request_boundaries_and_scope():
    assert req(expires=T0+H+24*H)['expires_at'] == T0+25*H  # exactly 24 hours is allowed
    with pytest.raises(fx.ExceptionRefused, match='outlast'): req(now=T0+70*H, expires=T0+72*H+1)
    assert req(now=T0+70*H, expires=T0+72*H)['expires_at'] == FLEET['end']
    assert req(freeze=SCOPED, ids=['h2'])['server_ids'] == ['h2']
    with pytest.raises(fx.ExceptionRefused, match='does not cover server h3'): req(freeze=SCOPED, ids=['h1', 'h3'])
    # A request ahead of a scheduled freeze is allowed; an ended freeze is not.
    assert req(now=T0-H, expires=T0+H)['state'] == 'pending'
    for bad in ({'start': T0, 'end': T0}, {'start': T0}, 'freeze', {'start': T0, 'end': float('inf')}):
        with pytest.raises(fx.ExceptionRefused, match='valid start and end'): req(freeze=bad)
    with pytest.raises(fx.ExceptionRefused, match='canonical JSON'): req(freeze={**FLEET, 'reason': object()})
    with pytest.raises(fx.ExceptionRefused, match='1 to 500 characters'): fx.request_exception('e', FLEET, ['h1'], ['patch'], 'bob', 'x'*501, T0, T0+H)


def test_review_requires_admin_second_person_and_unexpired_pending_record():
    record = req()
    with pytest.raises(fx.ExceptionRefused, match='requester cannot review'): approve(record, by=' BOB ')
    with pytest.raises(fx.ExceptionRefused, match='administrator'): approve(record, roles=['operator'])
    with pytest.raises(fx.ExceptionRefused, match='collection'): approve(record, roles='admin')
    with pytest.raises(fx.ExceptionRefused, match='expired before review'): approve(record, now=record['expires_at'])
    with pytest.raises(fx.ExceptionRefused, match='precede'): approve(record, now=T0)
    with pytest.raises(fx.ExceptionRefused, match='approve or reject'):
        fx.review_exception(record, record['digest'], 'carol', ADMIN, 'maybe', 'note', T0+2*H)
    with pytest.raises(fx.ExceptionRefused, match='Review note'):
        fx.review_exception(record, record['digest'], 'carol', ADMIN, 'approve', ' ', T0+2*H)
    approved = approve(record, now=record['expires_at']-1)
    assert approved['state'] == 'approved' and approved['decided_by'] == 'carol' and fx.verify(approved)
    assert record['state'] == 'pending' and fx.verify(record)  # input is never mutated
    with pytest.raises(fx.ExceptionRefused, match='Only a pending'): approve(approved, now=approved['expires_at']-1)
    rejected = fx.review_exception(record, record['digest'], 'carol', ADMIN, 'reject', 'Use the next window', T0+2*H)
    assert rejected['state'] == 'rejected' and fx.status(rejected, T0+2*H) == 'rejected'


def test_concurrent_review_and_revocation_need_the_current_digest():
    record = req()
    first = approve(record)
    with pytest.raises(fx.StaleRecord):
        fx.revoke_exception(first, record['digest'], 'dave', ADMIN, 'Read before approval', T0+3*H)
    with pytest.raises(fx.StaleRecord):
        fx.review_exception(first, None, 'dave', ADMIN, 'reject', 'Stale', T0+3*H)
    revoked = fx.revoke_exception(first, first['digest'], 'dave', ADMIN, 'Fix shipped', T0+3*H)
    assert revoked['state'] == 'revoked' and revoked['decided_by'] == 'carol' and fx.verify(revoked)
    assert [e['action'] for e in revoked['history']] == ['requested', 'approved', 'revoked']
    assert [e['before'] for e in revoked['history'][1:]] == [e['after'] for e in revoked['history'][:-1]]
    with pytest.raises(fx.ExceptionRefused, match='pending or approved'):
        fx.revoke_exception(revoked, revoked['digest'], 'dave', ADMIN, 'again', T0+4*H)
    with pytest.raises(fx.ExceptionRefused, match='administrator'):
        fx.revoke_exception(record, record['digest'], 'bob', ['operator'], 'Withdraw', T0+2*H)
    withdrawn = fx.revoke_exception(record, record['digest'], 'bob', ADMIN, 'Withdraw', T0+2*H)
    assert withdrawn['state'] == 'revoked' and withdrawn['decided_by'] is None and fx.verify(withdrawn)


def tampered_variants(record):
    def change(path, value):
        clone = copy.deepcopy(record); target = clone
        for key in path[:-1]: target = target[key]
        target[path[-1]] = value
        return clone
    yield change(['server_ids'], ['h1', 'h9'])
    yield change(['operations'], ['patch', 'release_upgrade'])
    yield change(['expires_at'], record['expires_at']+H)
    yield change(['freeze_digest'], '0'*64)
    yield change(['decided_by'], 'mallory')
    yield change(['history', 1, 'actor'], 'mallory')
    yield change(['history', 0, 'note'], 'other')
    yield change(['digest'], '0'*64)
    yield change(['version'], 2)
    yield {k: v for k, v in record.items() if k != 'history'}
    # A self-approval forged with a recomputed digest is still refused by replay.
    forged = change(['history', 1, 'actor'], 'bob'); forged['decided_by'] = 'bob'
    forged['history'][1]['after'] = fx.state_digest(forged); forged['digest'] = fx.record_digest(forged)
    yield forged
    # An approval after expiry forged with consistent digests is refused too.
    late = change(['history', 1, 'at'], record['expires_at']); late['decided_at'] = record['expires_at']
    late['history'][1]['after'] = fx.state_digest(late); late['digest'] = fx.record_digest(late)
    yield late
    # A forged intermediate state digest, re-chained and re-sealed, fails the replay.
    chained = change(['history', 0, 'after'], 'f'*64); chained['history'][1]['before'] = 'f'*64
    chained['digest'] = fx.record_digest(chained)
    yield chained
    # Dropping the approval entry from a revoked-after-approval history breaks the replay.
    yield change(['history'], record['history'][:1])


def test_tampered_or_forged_records_are_invalid_and_never_apply():
    record = approve(req())
    assert gate([FLEET], [record])['gate'] == 'excepted'
    for bad in tampered_variants(record):
        assert not fx.verify(bad) and fx.status(bad, T0+3*H) == 'invalid'
        result = gate([FLEET], [bad])
        assert result['gate'] == 'blocked' and result['ignored'] == [{'exception_id': bad.get('id'), 'reason': 'invalid'}]
        with pytest.raises(fx.ExceptionRefused, match='invalid'):
            fx.revoke_exception(bad, bad.get('digest'), 'dave', ADMIN, 'x', T0+3*H)
    for junk in (None, 'x', [], {'id': 7}):
        assert not fx.verify(junk)


def test_evaluate_lifts_only_the_bound_freeze_for_named_server_and_operation():
    record = approve(req(ids=['h1', 'h2'], ops=['patch', 'repair']))
    result = gate([FLEET], [record])
    assert result['gate'] == 'excepted' and result['blocking'] == [] and result['authorizes_dispatch'] is False
    assert result['excepted'][0]['exception_id'] == 'ex-1' and result['excepted'][0]['approved_by'] == 'carol'
    assert result['freeze_returns_at'] == record['expires_at']
    assert gate([FLEET], [record], host='h3')['ignored'] == [{'exception_id': 'ex-1', 'reason': 'server_out_of_scope'}]
    assert gate([FLEET], [record], op='release_upgrade')['ignored'] == [{'exception_id': 'ex-1', 'reason': 'operation_out_of_scope'}]
    # An edited freeze (new reason, extended end or new scope) changes its digest; the freeze blocks again.
    for edited in ({**FLEET, 'end': FLEET['end']+H}, {**FLEET, 'reason': 'Extended'}, {**FLEET, 'server_ids': ['h1']}):
        result = gate([edited], [record])
        assert result['gate'] == 'blocked' and result['ignored'] == [{'exception_id': 'ex-1', 'reason': 'freeze_changed_or_not_covering'}]
    # No covering freeze: the gate is clear and every other gate still decides.
    assert gate([], [record]) == {**gate([], [record]), 'gate': 'clear', 'blocking': [], 'excepted': [], 'authorizes_dispatch': False}
    assert gate([SCOPED], [], host='h9')['gate'] == 'clear'


def test_expiry_and_lifecycle_boundaries_at_dispatch():
    pending = req()
    record = approve(pending)
    assert gate([FLEET], [pending])['ignored'] == [{'exception_id': 'ex-1', 'reason': 'pending'}]
    assert gate([FLEET], [record], now=record['decided_at'])['gate'] == 'excepted'
    assert gate([FLEET], [record], now=record['decided_at']-1)['ignored'][0]['reason'] == 'not_yet_effective'
    assert gate([FLEET], [record], now=record['expires_at']-1)['gate'] == 'excepted'
    late = gate([FLEET], [record], now=record['expires_at'])
    assert late['gate'] == 'blocked' and late['ignored'] == [{'exception_id': 'ex-1', 'reason': 'expired'}]
    assert fx.status(pending, pending['expires_at']) == 'expired'
    revoked = fx.revoke_exception(record, record['digest'], 'dave', ADMIN, 'Done', T0+3*H)
    assert gate([FLEET], [revoked], now=T0+3*H)['ignored'] == [{'exception_id': 'ex-1', 'reason': 'revoked'}]
    rejected = fx.review_exception(pending, pending['digest'], 'carol', ADMIN, 'reject', 'No', T0+2*H)
    assert gate([FLEET], [rejected])['ignored'] == [{'exception_id': 'ex-1', 'reason': 'rejected'}]


def test_overlapping_freezes_need_an_exception_each():
    second = {'start': T0+H, 'end': T0+10*H, 'reason': 'Storage firmware window', 'owner': 'erin'}
    one = approve(req())
    result = gate([FLEET, second], [one])
    assert result['gate'] == 'blocked' and [b['reason'] for b in result['blocking']] == ['Storage firmware window']
    assert [e['exception_id'] for e in result['excepted']] == ['ex-1']
    two = approve(req(freeze=second, eid='ex-2', expires=T0+5*H))
    result = gate([FLEET, second], [one, two])
    assert result['gate'] == 'excepted' and result['freeze_returns_at'] == T0+5*H
    # A scoped freeze that does not cover the host needs no exception.
    assert gate([FLEET, SCOPED], [one], host='h1')['gate'] == 'blocked'
    assert gate([FLEET, SCOPED], [one, approve(req(freeze=SCOPED, eid='ex-3'))], host='h1')['gate'] == 'excepted'
    # Two usable exceptions for one freeze: the longest-lived is used, the other is reported as superseded.
    longer = approve(req(eid='ex-0', expires=T0+6*H))
    result = gate([FLEET], [one, longer])
    assert [e['exception_id'] for e in result['excepted']] == ['ex-0']
    assert result['ignored'] == [{'exception_id': 'ex-1', 'reason': 'superseded'}]


def test_malformed_policy_or_input_fails_closed():
    record = approve(req())
    result = gate(None, [record])
    assert result['gate'] == 'blocked' and result['malformed_policy'] is True
    assert result['ignored'] == [{'exception_id': 'ex-1', 'reason': 'malformed_policy'}]
    for rows in ([{'start': T0}], [{**FLEET, 'end': float('nan')}], 'rows', {}, ()):
        assert gate(rows, [record])['gate'] == 'blocked' and gate(rows, [record])['malformed_policy'] is True
    bad_list = gate([FLEET], {'ex-1': record})
    assert bad_list['gate'] == 'blocked' and bad_list['ignored'] == [{'exception_id': None, 'reason': 'malformed_exception_list'}]
    for host, op, now in (('', 'patch', T0), (None, 'patch', T0), ('h1', 'reboot', T0), ('h1', 'patch', float('inf'))):
        with pytest.raises(ValueError): fx.evaluate([FLEET], [record], host, op, now)


def test_evaluate_uses_live_freeze_rows_and_is_deterministic():
    rows = freezes.clean([{'start': '2027-01-15T08:00:00+00:00', 'end': '2027-01-16T08:00:00+00:00', 'reason': 'Freeze', 'server_ids': ['h1']}],
                         'alice', live_ids={'h1'})
    freeze = rows[0]
    record = approve(fx.request_exception('ex-live', freeze, ['h1'], ['patch'], 'bob', 'Hotfix', freeze['start'], freeze['start']+H),
                     now=freeze['start']+60)
    now = freeze['start']+120
    assert freezes.host_blocked([freeze], 'h1')
    result = fx.evaluate([freeze], [record], 'h1', 'patch', now)
    assert result['gate'] == 'excepted'
    shuffled = [record, req(eid='ex-z'), {'junk': 1}]
    outputs = set()
    for _ in range(10):
        random.shuffle(shuffled)
        outputs.add(repr(fx.evaluate([freeze], copy.deepcopy(shuffled), 'h1', 'patch', now)))
    assert len(outputs) == 1


@pytest.mark.parametrize('now', [float('nan'), float('inf'), float('-inf'), 10**400, -(10**400), True, None, 'clock'],
                         ids=['nan', 'inf', '-inf', 'huge', '-huge', 'bool', 'none', 'text'])
def test_status_refuses_unusable_clock_instead_of_retaining_approval(now):
    record = approve(req())
    assert fx.status(record, now) == 'invalid'
    assert fx.status(req(), now) == 'invalid'


@pytest.mark.parametrize('field', ['requested_at', 'expires_at', 'decided_at', 'history_at'])
@pytest.mark.parametrize('value', [10**400, -(10**400)], ids=['huge', '-huge'])
def test_verify_returns_false_for_unusable_record_timestamps(field, value):
    record = approve(req())
    if field == 'history_at':
        record['history'][0]['at'] = value
    else:
        record[field] = value
    assert fx.verify(record) is False


@pytest.mark.parametrize('value', [10**400, -(10**400)], ids=['huge', '-huge'])
def test_huge_clock_preserves_typed_refusals(value):
    pending = req()
    with pytest.raises(fx.ExceptionRefused):
        req(now=value)
    with pytest.raises(fx.ExceptionRefused):
        req(expires=value)
    with pytest.raises(fx.ExceptionRefused):
        req(freeze={**FLEET, 'start': value})
    with pytest.raises(fx.ExceptionRefused):
        approve(pending, now=value)
    approved = approve(pending)
    with pytest.raises(fx.ExceptionRefused):
        fx.revoke_exception(approved, approved['digest'], 'dave', ADMIN, 'note', value)
    with pytest.raises(ValueError, match='finite'):
        gate([FLEET], [approved], now=value)


def test_finite_expiry_boundary_and_gate_authorization_are_unchanged():
    record = approve(req())
    assert fx.status(record, record['expires_at'] - 0.5) == 'approved'
    assert fx.status(record, record['expires_at']) == 'expired'
    assert fx.status(record, record['expires_at'] + 0.5) == 'expired'
    assert gate([FLEET], [record])['authorizes_dispatch'] is False
