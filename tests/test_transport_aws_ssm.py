import ast
import pathlib

import pytest

from app import transport_aws_ssm as ssm
from app import transport_envelope as te

TARGET = ssm.Target(account_id='123456789012', region='us-east-1', instance_id='i-0123456789abcdef0', generation=2)
SUBMITTED = 1000


def make(target=TARGET, **over):
    args = {'host_id': 7, 'resource_id': target.resource_id, 'generation': target.generation, 'agent_version': '1.4',
            'action': 'patch', 'payload': {'packages': ['openssl']}, 'job_id': 9, 'nonce': 'n-1', 'now': SUBMITTED}
    args.update(over)
    return te.build_request(**args)


def receipt(request, **over):
    value = {field: request[field] for field in te.BINDING_FIELDS}
    value.update(version=te.VERSION, binding=request['binding'], executed_at=SUBMITTED + 30)
    value.update(over)
    return value


def invocation(status, instance_id=TARGET.instance_id):
    return {'CommandId': 'c-1', 'InstanceId': instance_id, 'Status': status}


def run(status, rec=None, request=None, now=SUBMITTED + 60, **kw):
    request = request or make()
    inv = None if status is None else invocation(status)
    return ssm.reconcile(request, inv, rec, TARGET, submitted_at=SUBMITTED, now=now, **kw)


@pytest.mark.parametrize('status, outcome', [
    ('Pending', ssm.ACCEPTED),
    ('InProgress', ssm.RUNNING),
    ('Delayed', ssm.RUNNING),
    ('Cancelling', ssm.RUNNING),
    ('Success', ssm.PROVIDER_COMPLETE),
    ('Cancelled', ssm.CANCELLED),
    ('TimedOut', ssm.RECOVERY_REQUIRED),
    ('Failed', ssm.RECOVERY_REQUIRED),
])
def test_every_status_without_receipt(status, outcome):
    result = run(status)
    assert result.outcome == outcome
    assert result.terminal == (outcome in ssm.TERMINAL)
    assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_status_table_covers_exactly_the_documented_values():
    assert set(ssm.STATUS_OUTCOMES) == {'Pending', 'InProgress', 'Delayed', 'Success', 'Cancelling', 'Cancelled',
                                        'TimedOut', 'Failed'}
    assert set(ssm.STATUS_OUTCOMES.values()) <= set(ssm.OUTCOMES)


def test_provider_success_is_not_agent_completion():
    result = run('Success')
    assert (result.outcome, result.reason, result.terminal) == (ssm.PROVIDER_COMPLETE, 'awaiting_receipt', False)


def test_verified_receipt_is_agent_completion():
    request = make()
    for status in ('Success', 'InProgress', 'Cancelled', None):
        result = run(status, receipt(request), request=request)
        assert (result.outcome, result.reason) == (ssm.AGENT_COMPLETE, 'receipt_verified')
        assert result.terminal and not result.replay_allowed and not result.transport_switch_allowed


@pytest.mark.parametrize('other', [
    ssm.Target('210987654321', 'us-east-1', 'i-0123456789abcdef0', 2),
    ssm.Target('123456789012', 'eu-west-1', 'i-0123456789abcdef0', 2),
    ssm.Target('123456789012', 'us-east-1', 'i-0fedcba9876543210', 2),
    ssm.Target('123456789012', 'us-east-1', 'i-0123456789abcdef0', 3),
], ids=['account', 'region', 'instance', 'generation'])
def test_receipt_for_another_target_is_rejected(other):
    request = make()
    foreign = make(target=other)
    # A receipt honestly produced for another target's request.
    rec = receipt(foreign)
    ok, reason = ssm.verify_receipt(request, rec, TARGET)
    assert (ok, reason) == (False, 'binding_mismatch')
    result = run('Success', rec, request=request)
    assert (result.outcome, result.reason) == (ssm.RECOVERY_REQUIRED, 'receipt_binding_mismatch')
    assert not result.replay_allowed and not result.transport_switch_allowed
    # A receipt that copies this request's binding digest but carries the other target's fields.
    forged = receipt(request, resource_id=other.resource_id, generation=other.generation)
    assert ssm.verify_receipt(request, forged, TARGET) == (False, 'binding_mismatch')


@pytest.mark.parametrize('other', [
    ssm.Target('210987654321', 'us-east-1', 'i-0123456789abcdef0', 2),
    ssm.Target('123456789012', 'eu-west-1', 'i-0123456789abcdef0', 2),
    ssm.Target('123456789012', 'us-east-1', 'i-0fedcba9876543210', 2),
    ssm.Target('123456789012', 'us-east-1', 'i-0123456789abcdef0', 3),
], ids=['account', 'region', 'instance', 'generation'])
def test_request_for_another_target_is_refused(other):
    request = make(target=other)
    assert ssm.verify_receipt(request, receipt(request), TARGET) == (False, 'target_mismatch')
    result = run('Success', receipt(request), request=request)
    assert (result.outcome, result.reason) == (ssm.RECOVERY_REQUIRED, 'target_mismatch')


def test_expired_or_malformed_receipt_is_rejected():
    request = make()
    expired = receipt(request, executed_at=request['expires_at'] + 1)
    assert run('Success', expired, request=request).reason == 'receipt_expired'
    assert run('Success', {'version': 99}, request=request).reason == 'receipt_unsupported_version'
    assert run('Success', 'not-a-receipt', request=request).outcome == ssm.RECOVERY_REQUIRED


def test_missing_invocation_grace_boundary():
    at_boundary = run(None, now=SUBMITTED + ssm.DEFAULT_GRACE_SECONDS)
    assert (at_boundary.outcome, at_boundary.reason) == (ssm.ACCEPTED, 'invocation_not_visible_yet')
    assert not at_boundary.terminal and not at_boundary.replay_allowed and not at_boundary.transport_switch_allowed
    after = run(None, now=SUBMITTED + ssm.DEFAULT_GRACE_SECONDS + 1)
    assert (after.outcome, after.reason) == (ssm.RECOVERY_REQUIRED, 'invocation_missing')
    assert after.terminal and not after.replay_allowed and not after.transport_switch_allowed


def test_grace_period_is_configurable_and_bounded():
    assert run(None, now=SUBMITTED + 300, grace_seconds=300).outcome == ssm.ACCEPTED
    assert run(None, now=SUBMITTED + 301, grace_seconds=300).outcome == ssm.RECOVERY_REQUIRED
    assert run(None, now=SUBMITTED, grace_seconds=0).outcome == ssm.ACCEPTED
    assert run(None, now=SUBMITTED + 1, grace_seconds=0).outcome == ssm.RECOVERY_REQUIRED
    for bad in (-1, ssm.MAX_GRACE_SECONDS + 1, 1.5, True, '60', None):
        with pytest.raises(ValueError):
            run(None, grace_seconds=bad)


def test_unknown_or_foreign_invocation_fails_closed():
    request = make()
    for inv, reason in ((invocation('Undeliverable'), 'unknown_status'), (invocation(None), 'unknown_status'),
                        (invocation(''), 'unknown_status'), (invocation('success'), 'unknown_status'),
                        (invocation('Success', 'i-0fedcba9876543210'), 'invocation_target_mismatch'),
                        ({'Status': 'Success'}, 'invocation_target_mismatch'),
                        (['Success'], 'invocation_target_mismatch')):
        result = ssm.reconcile(request, inv, None, TARGET, submitted_at=SUBMITTED, now=SUBMITTED + 5)
        assert (result.outcome, result.reason) == (ssm.RECOVERY_REQUIRED, reason)
        assert not result.replay_allowed and not result.transport_switch_allowed


def test_no_outcome_ever_permits_replay_or_ssh_switch():
    request = make()
    inputs = [None, *ssm.STATUS_OUTCOMES, 'Unknown']
    for status in inputs:
        for rec in (None, receipt(request), receipt(request, executed_at=10 ** 9)):
            for now in (SUBMITTED, SUBMITTED + 10_000):
                result = run(status, rec, request=request, now=now)
                assert result.outcome in ssm.OUTCOMES
                assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_target_and_resource_id_validation():
    assert TARGET.resource_id == 'aws-ssm:123456789012:us-east-1:i-0123456789abcdef0'
    ssm.Target('123456789012', 'us-gov-west-1', 'i-01234567', 1)
    ssm.Target('123456789012', 'ap-southeast-2', 'mi-0123456789abcdef0', 1)
    for args in (('12345678901', 'us-east-1', 'i-0123456789abcdef0', 1),
                 ('123456789012', 'US-EAST-1', 'i-0123456789abcdef0', 1),
                 ('123456789012', 'us-east-1:x', 'i-0123456789abcdef0', 1),
                 ('123456789012', 'us-east-1', 'i-XYZ', 1),
                 ('123456789012', 'us-east-1', 'i-0123456789abcdef0:x', 1),
                 ('123456789012', 'us-east-1', 'i-0123456789abcdef0', 0),
                 ('123456789012', 'us-east-1', 'i-0123456789abcdef0', True),
                 (123456789012, 'us-east-1', 'i-0123456789abcdef0', 1)):
        with pytest.raises(ValueError):
            ssm.Target(*args)


def test_module_is_pure():
    source = pathlib.Path(ssm.__file__).read_text()
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.update(f'{node.module}.{alias.name}' for alias in node.names)
    assert imported == {'re', 'dataclasses.dataclass', 'app.transport_envelope'}
