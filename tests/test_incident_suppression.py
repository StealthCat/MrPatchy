import copy

import pytest

from app import incident_suppression as sup
from app.incidents import digest

NOW = 1_800_000_000.0
DAY = 86400
ADMIN = ('admin',)
SHA = 'a'*64
RULES = 'b'*64


def finding(**changes):
    base = {'path': '/usr/local/bin/tool', 'sha256': SHA, 'device': 2049, 'inode': 77, 'size': 4096, 'uid': 0,
            'mode': 0o755, 'evidence': '/usr/local/bin/tool: Win.Test.EICAR_HDB-1 FOUND',
            'rule_ids': ['rule.two', 'rule.one'],
            'scan_context': {'engine': 'clamav', 'engine_version': '1.4.2', 'started': 1, 'finished': 2,
                             'signatures': {'state': 'recent', 'database_version': '27500'},
                             'rule_bundle': {'bundle_id': 'b1', 'rules_sha256': RULES}}}
    base.update(changes)
    return base


def make(**changes):
    args = dict(suppression_id='sup-1', host_id='host-a', finding=finding(), server_ids=['host-b', 'host-a'],
                owner='alice', reason='Known in-house tool reviewed by security', actor='alice', actor_roles=ADMIN,
                now=NOW, expires_at=NOW+7*DAY)
    args.update(changes)
    return sup.create(**args)


def test_create_binds_exact_fingerprint_scope_owner_and_expiry():
    record = make()
    assert sup.verify(record)
    assert record['state'] == 'active' and record['server_ids'] == ['host-a', 'host-b']
    assert record['owner'] == 'alice' and record['expires_at'] == NOW+7*DAY
    assert record['fingerprint'] == {'path': '/usr/local/bin/tool', 'sha256': SHA, 'size': 4096, 'uid': 0, 'mode': 0o755,
                                     'rule_ids': ['rule.one', 'rule.two'], 'engine': 'clamav', 'engine_version': '1.4.2',
                                     'database_version': '27500', 'rules_sha256': RULES}
    assert [entry['action'] for entry in record['history']] == ['created']


def test_matching_detection_is_suppressed_without_authorizing_execution_or_changing_evidence():
    record, current = make(), finding()
    before_record, before_finding = copy.deepcopy(record), copy.deepcopy(current)
    for host in ('host-a', 'host-b'):
        result = sup.evaluate(record, host, current, NOW+DAY)
        assert result['outcome'] == 'suppressed' and result['suppressed'] is True
        assert result['authorizes_execution'] is False and result['suppression_id'] == 'sup-1'
    assert record == before_record and current == before_finding
    assert digest(current) == digest(before_finding)


def test_observation_only_fields_do_not_resurface():
    changed = finding(device=9, inode=12345, evidence='different scanner text',
                      scan_context={**finding()['scan_context'], 'started': 99, 'finished': 100})
    assert sup.evaluate(make(), 'host-a', changed, NOW+DAY)['outcome'] == 'suppressed'
    assert sup.evaluate(make(), 'host-a', finding(rule_ids=['rule.one', 'rule.two', 'rule.one']), NOW)['outcome'] == 'suppressed'


@pytest.mark.parametrize('change,field', [
    ({'sha256': 'c'*64}, 'sha256'),
    ({'path': '/usr/local/bin/other'}, 'path'),
    ({'size': 1}, 'size'),
    ({'uid': 1000}, 'uid'),
    ({'mode': 0o4755}, 'mode'),
    ({'rule_ids': ['rule.one', 'rule.three']}, 'rule_ids'),
    ({'rule_ids': None}, 'rule_ids'),
    ({'scan_context': {**finding()['scan_context'], 'engine': 'yara'}}, 'engine'),
    ({'scan_context': {**finding()['scan_context'], 'engine_version': '1.5.0'}}, 'engine_version'),
    ({'scan_context': {**finding()['scan_context'], 'signatures': {'database_version': '27501'}}}, 'database_version'),
    ({'scan_context': {**finding()['scan_context'], 'rule_bundle': {'rules_sha256': 'd'*64}}}, 'rules_sha256'),
    ({'scan_context': {**finding()['scan_context'], 'rule_bundle': None}}, 'rules_sha256'),
])
def test_changed_evidence_rule_or_version_resurfaces(change, field):
    result = sup.evaluate(make(), 'host-a', finding(**change), NOW+DAY)
    assert result['outcome'] == 'resurfaced' and result['suppressed'] is False
    assert field in result['reason'] and result['authorizes_execution'] is False


def test_unbindable_current_finding_resurfaces():
    assert sup.evaluate(make(), 'host-a', finding(sha256='nope'), NOW)['outcome'] == 'resurfaced'
    assert sup.evaluate(make(), 'host-a', 'not a finding', NOW)['outcome'] == 'resurfaced'


def test_scope_is_explicit_and_bounded():
    assert sup.evaluate(make(), 'host-c', finding(), NOW)['outcome'] == 'out_of_scope'
    assert sup.evaluate(make(), None, finding(), NOW)['outcome'] == 'out_of_scope'
    for ids in ([], '*', ['host-a', '*'], ['host-a', 'all'], ['host-a', ' host-b'], ['host-a', 'x'*37], ['host-a', 1]):
        with pytest.raises(sup.SuppressionRefused): make(server_ids=ids)
    with pytest.raises(sup.SuppressionRefused, match='at most'): make(server_ids=['host-a']+[f'h{i}' for i in range(100)])
    with pytest.raises(sup.SuppressionRefused, match='inside the suppression scope'): make(server_ids=['host-b'])


def test_expiry_is_required_bounded_and_enforced():
    assert sup.evaluate(make(), 'host-a', finding(), NOW+7*DAY-1)['outcome'] == 'suppressed'
    assert sup.evaluate(make(), 'host-a', finding(), NOW+7*DAY)['outcome'] == 'expired'
    assert sup.evaluate(make(), 'host-a', finding(), NOW-1)['outcome'] == 'not_started'
    make(expires_at=NOW+30*DAY)
    for expires in (NOW, NOW-1, NOW+30*DAY+1, None, float('inf'), float('nan')):
        with pytest.raises(sup.SuppressionRefused): make(expires_at=expires)
    assert sup.evaluate(make(), 'host-a', finding(), float('nan'))['outcome'] == 'invalid'


@pytest.mark.parametrize('field', ['now', 'expires_at'])
def test_create_refuses_unrepresentable_times(field):
    with pytest.raises(sup.SuppressionRefused, match='Times must be finite'):
        make(**{field: 10**400})


def test_revoke_refuses_unrepresentable_time():
    record = make()
    with pytest.raises(sup.SuppressionRefused, match='Revocation time'):
        sup.revoke(record, record['digest'], 'bob', ADMIN, 'Tool removed', 10**400)


@pytest.mark.parametrize('value', [10**400, -(10**400)], ids=['positive', 'negative'])
def test_unrepresentable_evaluation_times_show_detection(value):
    result = sup.evaluate(make(), 'host-a', finding(), value)
    assert result['outcome'] == 'invalid'
    assert not result['suppressed'] and not result['authorizes_execution']


@pytest.mark.parametrize('tamper', [
    lambda r: r.update(created_at=10**400),
    lambda r: r.update(expires_at=10**400),
    lambda r: r['history'][0].update(at=10**400),
])
def test_records_with_unrepresentable_times_do_not_verify(tamper):
    record = make()
    tamper(record)
    assert not sup.verify(record)
    result = sup.evaluate(record, 'host-a', finding(), NOW)
    assert result['outcome'] == 'invalid'
    assert not result['suppressed'] and not result['authorizes_execution']


def test_finite_integer_times_keep_expiry_boundary():
    now = int(NOW)
    record = make(now=now, expires_at=now+1)
    assert sup.verify(record)
    assert sup.evaluate(record, 'host-a', finding(), now)['outcome'] == 'suppressed'
    assert sup.evaluate(record, 'host-a', finding(), now+1)['outcome'] == 'expired'


def test_only_administrators_create_or_revoke():
    for roles in ((), ('operator',), ('viewer', 'operator'), 'admin', None):
        with pytest.raises(sup.SuppressionRefused): make(actor_roles=roles)
    record = make()
    with pytest.raises(sup.SuppressionRefused, match='administrator'):
        sup.revoke(record, record['digest'], 'bob', ('operator',), 'no longer needed', NOW+1)


def test_owner_reason_and_identity_are_validated():
    for field, value in (('owner', ''), ('owner', '  '), ('reason', ''), ('reason', 'x'*501), ('actor', 'a‮b'),
                         ('reason', 'line\nbreak'), ('suppression_id', '../x'), ('suppression_id', '')):
        with pytest.raises(sup.SuppressionRefused): make(**{field: value})
    with pytest.raises(sup.SuppressionRefused): make(finding=finding(sha256='A'*64))
    with pytest.raises(sup.SuppressionRefused): make(finding=finding(path=''))
    with pytest.raises(sup.SuppressionRefused): make(finding=finding(rule_ids='rule.one'))
    with pytest.raises(sup.SuppressionRefused): make(finding=finding(uid=-1))
    with pytest.raises(sup.SuppressionRefused): make(finding=finding(size=True))


def test_revocation_needs_last_read_digest_and_stops_suppressing():
    record = make()
    revoked = sup.revoke(record, record['digest'], 'bob', ADMIN, 'Tool removed from fleet', NOW+DAY)
    assert sup.verify(revoked) and revoked['state'] == 'revoked' and revoked['revoked_by'] == 'bob'
    assert [entry['action'] for entry in revoked['history']] == ['created', 'revoked']
    assert revoked['history'][1]['before'] == record['history'][0]['after']
    assert record['state'] == 'active' and len(record['history']) == 1
    assert sup.evaluate(revoked, 'host-a', finding(), NOW+DAY)['outcome'] == 'revoked'
    with pytest.raises(sup.SuppressionRefused, match='Only an active'):
        sup.revoke(revoked, revoked['digest'], 'bob', ADMIN, 'again', NOW+DAY)
    with pytest.raises(sup.StaleRecord):
        sup.revoke(record, 'f'*64, 'bob', ADMIN, 'stale', NOW+DAY)
    with pytest.raises(sup.SuppressionRefused):
        sup.revoke(record, record['digest'], 'bob', ADMIN, 'before creation', NOW-1)


def test_concurrent_revocations_from_the_same_read_cannot_both_win():
    record = make()
    first = sup.revoke(record, record['digest'], 'bob', ADMIN, 'first', NOW+1)
    with pytest.raises(sup.SuppressionRefused):
        sup.revoke(first, record['digest'], 'carol', ADMIN, 'second', NOW+2)


@pytest.mark.parametrize('tamper', [
    lambda r: r.update(expires_at=r['expires_at']+DAY),
    lambda r: r.update(server_ids=['host-a', 'host-b', 'host-c']),
    lambda r: r.update(server_ids=['host-b', 'host-a']),
    lambda r: r['fingerprint'].update(sha256='c'*64),
    lambda r: r.update(fingerprint_digest='0'*64),
    lambda r: r.update(state='revoked'),
    lambda r: r.update(owner='mallory'),
    lambda r: r['history'][0].update(actor='mallory'),
    lambda r: r['history'].append(dict(r['history'][0])),
    lambda r: r.update(history=[]),
    lambda r: r.update(digest='0'*64),
    lambda r: r.update(version=2),
    lambda r: r.update(extra=True),
    lambda r: r.pop('reason'),
    lambda r: r.update(expires_at=r['created_at']+31*DAY),
])
def test_tampered_records_never_suppress(tamper):
    record = make()
    tamper(record)
    assert not sup.verify(record)
    result = sup.evaluate(record, 'host-a', finding(), NOW+DAY)
    assert result['outcome'] == 'invalid' and result['suppressed'] is False and result['authorizes_execution'] is False


def test_resealed_tampering_still_fails_history_replay():
    record = make()
    record['expires_at'] += DAY
    record['digest'] = sup.record_digest(record)
    assert not sup.verify(record)
    revoked = sup.revoke(make(), make()['digest'], 'bob', ADMIN, 'gone', NOW+1)
    revoked.update(state='active', revoked_by=None, revoked_at=None, revoke_note=None)
    revoked['digest'] = sup.record_digest(revoked)
    assert not sup.verify(revoked)


def test_evaluation_outcomes_are_declared():
    record = make()
    seen = {sup.evaluate(record, 'host-a', finding(), NOW)['outcome'], sup.evaluate(record, 'host-c', finding(), NOW)['outcome'],
            sup.evaluate(record, 'host-a', finding(size=1), NOW)['outcome'], sup.evaluate(record, 'host-a', finding(), NOW+8*DAY)['outcome'],
            sup.evaluate(record, 'host-a', finding(), NOW-1)['outcome'], sup.evaluate({}, 'host-a', finding(), NOW)['outcome'],
            sup.evaluate(sup.revoke(record, record['digest'], 'bob', ADMIN, 'gone', NOW), 'host-a', finding(), NOW)['outcome']}
    assert seen == set(sup.OUTCOMES)
