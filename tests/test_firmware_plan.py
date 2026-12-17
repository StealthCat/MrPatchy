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
    _refresh_offer(base)
    base.update(overrides)
    return base


def _refresh_offer(inputs):
    release = inputs['release']
    inputs['device']['available_releases'] = [fp.firmware_inventory.normalize_release({
        'ReleaseId': release['id'], 'Version': release['version'], 'RemoteId': inputs['source']['id'],
        'Checksum': ['a' * 40, inputs['artifact']['sha256'].upper()], 'Branch': release.get('branch'),
        'Flags': ['needs-reboot'] if release.get('requires_reboot') else [],
    })]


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
    _refresh_offer(inputs)
    changed = fp.build_plan(**inputs)
    assert changed['ok'] is True, changed['blockers']
    assert changed['operation_id'] != baseline['operation_id']


@pytest.mark.parametrize('action', ['upgrade', 'install', 'stage'])
@pytest.mark.parametrize('changes,code', [
    ({'remote': 'other'}, 'release_not_offered'),
    ({'release_id': 'other'}, 'release_not_offered'),
    ({'version': '1.3.0'}, 'offer_mismatch'),
    ({'branch': 'testing'}, 'offer_mismatch'),
    ({'protocol': 'other'}, 'offer_mismatch'),
    ({'checksums': [OTHER_SHA]}, 'offer_checksum_mismatch'),
    ({'checksums': [SHA, OTHER_SHA]}, 'offer_checksum_mismatch'),
    ({'checksums': ['a' * 40]}, 'offer_checksum_mismatch'),
    ({'checksums': SHA}, 'offer_malformed'),
    ({'flags': [[]]}, 'offer_malformed'),
    ({'flags': ['blocked-approval']}, 'offer_blocked'),
    ({'flags': ['Blocked-Version']}, 'offer_blocked'),
    ({'requires_reboot': 'yes'}, 'offer_malformed'),
])
def test_selected_offer_required_before_review_and_recheck(action, changes, code):
    inputs = _inputs(action=action)
    approved = fp.build_plan(**inputs)['operation_id']
    assert approved
    inputs['device']['available_releases'][0].update(changes)
    for result in (fp.build_plan(**inputs), fp.recheck_plan(approved, **inputs)):
        assert 'inventory_' + code in result['blockers']
        assert not result['ok'] and result['request'] is result['operation_id'] is None


def test_missing_duplicate_and_multiple_offers():
    args = _inputs()
    device = args['device']
    offer, = device.pop('available_releases')
    assert 'inventory_offers_missing' in fp.build_plan(**args)['blockers']
    device['available_releases'] = [offer, None]
    assert 'inventory_offer_malformed' in fp.build_plan(**args)['blockers']
    device['available_releases'] = [offer, dict(offer, version='other')]
    assert 'inventory_offer_ambiguous' in fp.build_plan(**args)['blockers']
    device['available_releases'] = [dict(offer, release_id='other'), offer]
    assert fp.build_plan(**args)['ok']
    args['release']['requires_reboot'] = False
    assert 'inventory_offer_reboot_required' in fp.build_plan(**args)['blockers']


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


@pytest.mark.parametrize('section,changes', [
    ('device', {'version': '1.0.1'}), ('device', {'guids': ['replacement']}),
    ('device', {'parent_id': 'other'}), ('device', {'requirements': ['needs-shutdown']}),
    ('device', {'plugin': 'different'}), ('release', {'requires_reboot': False}),
    ('release', {'branch': 'other'}), ('release', {'dependencies': ['other']}),
    ('release', {'install_duration': 30}), ('source', {'metadata_verified_at': NOW - 30}),
    ('artifact', {'signature_revision': 'other'}), ('preflight', {'battery_threshold': 55}),
])
def test_recheck_rejects_review_drift_without_returning_dispatch_data(section, changes):
    approved = fp.build_plan(**_inputs())['operation_id']
    inputs = _with(section, **changes)
    _refresh_offer(inputs)
    assert fp.build_plan(**inputs)['ok']
    assert fp.recheck_plan(approved, **inputs) == {
        'ok': False, 'blockers': ['reviewed_plan_changed'], 'request': None,
        'operation_id': None, 'policy_digest': None}


def test_recheck_rebuilds_eligibility_and_policy_at_use():
    plan = fp.build_plan(**_inputs())
    approved = plan['operation_id']
    assert fp.recheck_plan(approved, **_inputs(now=NOW + 60)) == plan
    expired = fp.recheck_plan(approved, **_inputs(now=NOW + 30 * 86400))
    assert 'trust_metadata_stale' in expired['blockers'] and expired['request'] is None
    restricted = fp.recheck_plan(approved, **_inputs(trust_policy={'allowed_sources': ['lvfs']}))
    assert restricted['blockers'] == ['reviewed_plan_changed']
    assert fp.recheck_plan(None, **_inputs())['request'] is None


def test_recheck_requires_review_for_unattended_mode():
    args = _inputs(action='install', policy_layers=_unattended_layers())
    approved = fp.build_plan(**args)['operation_id']
    assert fp.recheck_plan(approved, **args, unattended=True)['blockers'] == ['reviewed_plan_changed']


@pytest.mark.parametrize('section,changes,reason', [
    ('device', {'version': ''}, 'inventory_version_unknown'),
    ('source', {'trust_revision': None}, 'trust_revision_missing'),
    ('source', {'id': ' '}, 'source_id_missing'),
    ('release', {'id': None}, 'release_id_missing'),
    ('device', {'requirements': object()}, 'review_evidence_malformed'),
    ('source', {'metadata_verified_at': float('nan')}, 'trust_metadata_unverified'),
])
def test_review_needs_identifiable_normalized_inputs(section, changes, reason):
    plan = fp.build_plan(**_with(section, **changes))
    assert not plan['ok'] and reason in plan['blockers'] and plan['request'] is None


def test_malformed_trust_policy_blocks_planning_and_recheck():
    inputs = _with('artifact', signature_verified=False)
    inputs['trust_policy'] = {'allow_unsigned': 'false'}
    approved = fp.build_plan(**_inputs())['operation_id']
    for plan in (fp.build_plan(**inputs), fp.recheck_plan(approved, **inputs)):
        assert 'trust_invalid_trust_policy' in plan['blockers']
        assert not plan['ok'] and plan['request'] is None
