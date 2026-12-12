import ast
import inspect

import pytest

from app import firmware_operation as op
from app import firmware_plan as fp

NOW = 1_800_000_000.0
SHA = 'a' * 64
OTHER_SHA = 'b' * 64
GOOD_FACTS = {
    'device_identity_matches': True, 'signature_trusted': True, 'policy_allows': True,
    'power_ok': True, 'provider_requirements_met': True, 'boot_prerequisites_met': True,
    'free_space_ok': True, 'recovery_requirements_met': True, 'approval_current': True,
    'anti_rollback_violation': False, 'manual_steps_pending': False,
}


def _inputs(**overrides):
    base = {
        'host_id': 'host-1', 'enrollment_id': 'enr-1', 'action': 'upgrade',
        'device': {'device_id': 'dev-1', 'version': '1.0.0', 'status': 'update_available'},
        'release': {'id': 'rel-2', 'version': '1.2.0', 'compatible_device_ids': ['dev-1'],
                    'requires_reboot': True, 'flags': []},
        'source': {'id': 'lvfs', 'kind': 'lvfs', 'trusted': True, 'trust_revision': 'r1',
                   'metadata_verified_at': NOW - 60},
        'artifact': {'sha256': SHA, 'observed_sha256': SHA, 'complete': True,
                     'signature_verified': True},
        'policy_layers': [{'scope': 'fleet', 'min_version': '1.1.0', 'reboot_rule': 'allow'}],
        'preflight': dict(GOOD_FACTS),
        'now': NOW,
    }
    base.update(overrides)
    return base


def _with(name, **changes):
    inputs = _inputs()
    inputs[name] = {**inputs[name], **changes}
    return inputs


def test_success_binds_an_operation_request_without_flags():
    result = fp.build_plan(**_inputs())
    assert result['ok'] is True and result['blockers'] == []
    request = result['request']
    assert request == {
        'host_id': 'host-1', 'enrollment_id': 'enr-1', 'device_id': 'dev-1', 'action': 'upgrade',
        'release_version': '1.2.0', 'artifact_sha256': SHA, 'policy_digest': result['policy_digest'],
    }
    assert 'flags' not in request
    assert result['operation_id'] == op.bind_operation(request)['operation_id']
    assert op.approval_valid(result['operation_id'], request)


@pytest.mark.parametrize('name,changes', [
    ('device', {'device_id': 'dev-2'}),
    ('release', {'id': 'rel-3'}),
    ('release', {'version': '1.3.0'}),
    ('artifact', {'sha256': OTHER_SHA, 'observed_sha256': OTHER_SHA}),
    ('source', {'trust_revision': 'r2'}),
    ('source', {'id': 'vendor-mirror'}),
])
def test_every_bound_input_changes_the_operation_id(name, changes):
    baseline = fp.build_plan(**_inputs())
    inputs = _with(name, **changes)
    if name == 'device':
        inputs['release']['compatible_device_ids'] = ['dev-2']
    changed = fp.build_plan(**inputs)
    assert changed['ok'] is True, changed['blockers']
    assert changed['operation_id'] != baseline['operation_id']


def test_effective_policy_change_changes_the_operation_id():
    baseline = fp.build_plan(**_inputs())
    changed = fp.build_plan(**_inputs(policy_layers=[
        {'scope': 'fleet', 'min_version': '1.0.5', 'reboot_rule': 'allow'}]))
    assert changed['ok'] is True
    assert changed['policy_digest'] != baseline['policy_digest']
    assert changed['operation_id'] != baseline['operation_id']


def test_plan_is_deterministic():
    assert fp.build_plan(**_inputs()) == fp.build_plan(**_inputs())


@pytest.mark.parametrize('status', ['stale_unknown', 'collection_failed', 'disconnected',
                                    'missing_tool', 'no_vendor_support', 'blocked_requirements'])
def test_stale_or_unusable_inventory_blocks(status):
    result = fp.build_plan(**_with('device', status=status))
    assert result['ok'] is False and result['request'] is None and result['operation_id'] is None
    assert f'inventory_{status}' in result['blockers']


@pytest.mark.parametrize('device,code', [
    (None, 'inventory_unknown_device'),
    ({'status': 'update_available'}, 'inventory_unknown_device'),
    ({'device_id': '  ', 'status': 'update_available'}, 'inventory_unknown_device'),
    ({'device_id': 'dev-1'}, 'inventory_unclassified'),
    ({'device_id': 'dev-1', 'status': 'healthy'}, 'inventory_unclassified'),
])
def test_unknown_inventory_blocks(device, code):
    result = fp.build_plan(**_inputs(device=device))
    assert result['ok'] is False and code in result['blockers']


def test_upgrade_without_an_offered_update_blocks_but_reinstall_may_plan():
    current = _with('device', status='verified_current')
    assert 'inventory_no_offered_update' in fp.build_plan(**current)['blockers']
    current['action'] = 'reinstall'
    assert fp.build_plan(**current)['ok'] is True


@pytest.mark.parametrize('name,changes,code', [
    ('source', {'trusted': False}, 'trust_source_not_trusted'),
    ('source', {'metadata_verified_at': NOW - 30 * 86400}, 'trust_metadata_stale'),
    ('artifact', {'observed_sha256': OTHER_SHA}, 'trust_digest_mismatch'),
    ('artifact', {'signature_verified': False}, 'trust_signature_not_verified'),
    ('artifact', {'complete': False}, 'trust_artifact_incomplete'),
    ('release', {'compatible_device_ids': ['dev-9']}, 'trust_device_incompatible'),
])
def test_failed_trust_blocks(name, changes, code):
    result = fp.build_plan(**_with(name, **changes))
    assert result['ok'] is False and code in result['blockers']


def test_trust_policy_is_applied():
    result = fp.build_plan(**_inputs(trust_policy={'blocked_releases': ['rel-2']}))
    assert 'trust_release_blocked' in result['blockers']


@pytest.mark.parametrize('name', ['release', 'source', 'artifact'])
def test_malformed_inputs_block_without_raising(name):
    result = fp.build_plan(**_inputs(**{name: 'nope'}))
    assert result['ok'] is False and f'{name}_malformed' in result['blockers']


@pytest.mark.parametrize('layers,code', [
    ([{'scope': 'fleet', 'excluded': True}], 'policy_excluded'),
    ([{'scope': 'fleet', 'deferred_until': NOW + 3600}], 'policy_deferred'),
    ([{'scope': 'fleet', 'reboot_rule': 'forbid'}], 'policy_reboot_forbidden'),
    ([{'scope': 'fleet', 'min_version': '2.0.0'}], 'policy_release_below_minimum'),
    ([{'scope': 'fleet', 'pin_version': '1.1.0'}], 'policy_release_differs_from_pin'),
    ([{'scope': 'fleet', 'min_version': '1.0', 'pin_version': '0.9'}], 'policy_conflict_pin_below_minimum'),
])
def test_policy_blocks(layers, code):
    result = fp.build_plan(**_inputs(policy_layers=layers))
    assert result['ok'] is False and code in result['blockers']


def test_active_exception_does_not_license_a_noncompliant_release():
    layers = [{'scope': 'fleet', 'min_version': '2.0.0',
               'exception': {'expires_at': NOW + 3600, 'reason': 'vendor delay'}}]
    assert 'policy_release_below_minimum' in fp.build_plan(**_inputs(policy_layers=layers))['blockers']


def test_unrecognized_release_version_blocks_when_policy_sets_a_requirement():
    result = fp.build_plan(**_with('release', version='0x0000001'))
    assert 'policy_release_version_unrecognized' in result['blockers']


@pytest.mark.parametrize('facts,code', [
    (None, 'preflight_facts_unavailable'),
    ({**GOOD_FACTS, 'power_ok': False}, 'preflight_power_insufficient'),
    ({k: v for k, v in GOOD_FACTS.items() if k != 'free_space_ok'}, 'preflight_insufficient_space'),
    ({**GOOD_FACTS, 'anti_rollback_violation': None}, 'preflight_anti_rollback'),
    ({**GOOD_FACTS, 'approval_current': 'yes'}, 'preflight_approval_stale'),
])
def test_preflight_blocks(facts, code):
    result = fp.build_plan(**_inputs(preflight=facts))
    assert result['ok'] is False and code in result['blockers']


def test_every_blocker_family_is_named_together():
    inputs = _inputs(policy_layers=[{'scope': 'fleet', 'excluded': True}],
                     preflight={**GOOD_FACTS, 'power_ok': False})
    inputs['device'] = {**inputs['device'], 'status': 'stale_unknown'}
    inputs['source'] = {**inputs['source'], 'trusted': False}
    result = fp.build_plan(**inputs)
    assert {'inventory_stale_unknown', 'trust_source_not_trusted', 'policy_excluded',
            'preflight_power_insufficient'} <= set(result['blockers'])
    assert result['blockers'] == sorted(result['blockers'])


def test_unsupported_action_blocks():
    result = fp.build_plan(**_inputs(action='flash'))
    assert result['ok'] is False and 'unsupported_action' in result['blockers']


def test_request_errors_are_blockers_not_exceptions():
    result = fp.build_plan(**_inputs(host_id=''))
    assert result['ok'] is False and 'request_missing_host_id' in result['blockers']


def _unattended_layers(**changes):
    opt = {'enabled': True, 'devices': ['dev-1'], 'releases': ['rel-2'],
           'actions': ['install'], 'expires_at': NOW + 3600}
    opt.update(changes)
    return [{'scope': 'fleet', 'min_version': '1.1.0', 'reboot_rule': 'allow'},
            {'scope': 'host', 'unattended': opt}]


def test_unattended_plan_requires_a_covering_opt_in():
    without = fp.build_plan(**_inputs(action='install', unattended=True))
    assert 'unattended_not_opted_in' in without['blockers']
    covered = fp.build_plan(**_inputs(action='install', unattended=True,
                                      policy_layers=_unattended_layers()))
    assert covered['ok'] is True


@pytest.mark.parametrize('changes,code', [
    ({'devices': ['dev-9']}, 'unattended_device_not_in_scope'),
    ({'releases': ['rel-9']}, 'unattended_release_not_in_scope'),
    ({'actions': ['stage']}, 'unattended_action_not_in_scope'),
    ({'expires_at': NOW - 1}, 'unattended_expired_or_missing_expiry'),
])
def test_unattended_scope_is_exact(changes, code):
    result = fp.build_plan(**_inputs(action='install', unattended=True,
                                     policy_layers=_unattended_layers(**changes)))
    assert result['ok'] is False and code in result['blockers']


def test_attended_plan_does_not_need_an_opt_in():
    assert fp.build_plan(**_inputs(action='install'))['ok'] is True


def test_module_reuses_contracts_and_performs_no_io():
    tree = ast.parse(inspect.getsource(fp))
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                for alias in node.names}
    assert imported <= {'annotations', 'hashlib', 'json', 'Any', 'firmware_artifact_trust',
                        'firmware_inventory', 'firmware_operation', 'firmware_policy'}
    source = inspect.getsource(fp)
    for name in ('firmware_artifact_trust.evaluate', 'firmware_policy.resolve_effective_policy',
                 'firmware_policy.evaluate_device', 'firmware_policy.authorize_unattended',
                 'firmware_operation.preflight_blockers', 'firmware_operation.bind_operation',
                 'firmware_inventory.STATUSES'):
        assert name in source
