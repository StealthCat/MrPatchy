import ast
import copy
import pathlib
from datetime import datetime, timezone

import pytest

from app import transport_azure_run_command as az
from app import transport_azure_vm_readiness as rd

TENANT = '11111111-2222-3333-4444-555555555555'
SUB = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
VM = f'/subscriptions/{SUB}/resourceGroups/Prod-RG/providers/Microsoft.Compute/virtualMachines/web-01'
VM_ID = '0f0e0d0c-0b0a-0908-0706-050403020100'
TARGET = az.Target(tenant_id=TENANT, subscription_id=SUB, vm_resource_id=VM, vm_id=VM_ID, generation=2)
NOW = int(datetime(2026, 12, 9, 20, 0, tzinfo=timezone.utc).timestamp())
MIN = '2.4.0.2'


def stamp(offset=-60):
    return datetime.fromtimestamp(NOW + offset, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.1234567+00:00')


def vm(power='PowerState/running', agent_code='ProvisioningState/succeeded', time=None, version='2.12.0.4',
       os_type='Linux', resource=VM, vm_id=VM_ID):
    return {
        'id': resource,
        'name': 'web-01',
        'properties': {
            'vmId': vm_id,
            'storageProfile': {'osDisk': {'osType': os_type}},
            'instanceView': {
                'statuses': [{'code': 'ProvisioningState/succeeded'}, {'code': power}],
                'vmAgent': {
                    'vmAgentVersion': version,
                    'statuses': [{'code': agent_code, 'level': 'Info', 'displayStatus': 'Ready',
                                  'time': stamp() if time is None else time}],
                },
            },
        },
    }


def evidence(**over):
    value = {'resource_id': TARGET.resource_id, 'generation': 2, 'receipt_verified': True,
             'verified_at': NOW - 120, 'service_healthy': True, 'integrity_intact': True}
    value.update(over)
    return value


def run(resource=None, agent=None, now=NOW, **kw):
    kw.setdefault('min_agent_version', MIN)
    return rd.assess(vm() if resource is None else resource, evidence() if agent is None else agent,
                     TARGET, now=now, **kw)


def test_both_layers_ready():
    result = run()
    assert (result.guest_agent, result.guest_reason) == ('ready', 'vm_agent_ready')
    assert (result.mrpatchy_agent, result.mrpatchy_reason) == ('verified', 'agent_verified')
    assert result.run_command_usable and result.route_ready


def test_flags_are_fixed_false():
    result = run()
    assert (result.dispatch_allowed, result.replay_allowed, result.transport_switch_allowed) == (False, False, False)
    with pytest.raises(TypeError):
        rd.Readiness('ready', 'x', 'verified', 'y', True)
    with pytest.raises(TypeError):
        rd.Readiness('ready', 'x', 'verified', 'y', dispatch_allowed=True)
    assert rd.Readiness('ready', 'x', 'verified', 'y').dispatch_allowed is False


def test_ready_guest_agent_never_verifies_mrpatchy():
    result = rd.assess(vm(), None, TARGET, now=NOW, min_agent_version=MIN)
    assert result.guest_agent == 'ready' and result.run_command_usable
    assert (result.mrpatchy_agent, result.mrpatchy_reason) == ('unverified', 'agent_evidence_missing')
    assert not result.route_ready


def test_verified_mrpatchy_never_makes_guest_ready():
    result = run(vm(agent_code='ProvisioningState/Unavailable'))
    assert result.mrpatchy_agent == 'verified'
    assert (result.guest_agent, result.guest_reason) == ('not_ready', 'vm_agent_not_ready')
    assert not result.run_command_usable and not result.route_ready


def test_resource_id_case_is_insensitive():
    assert run(vm(resource=VM.upper().replace('SUBSCRIPTIONS', 'subscriptions'), vm_id=VM_ID.upper())).route_ready


@pytest.mark.parametrize('resource', [
    vm(resource=VM.replace('web-01', 'web-02')),
    vm(vm_id='99999999-0b0a-0908-0706-050403020100'),
    vm(resource=VM.replace(SUB, 'bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee')),
    {'id': VM},
    {'id': VM, 'properties': {'vmId': 7}},
    {'properties': {'vmId': VM_ID}},
    [],
    None,
    'vm',
])
def test_other_or_recreated_vm_is_target_mismatch(resource):
    result = rd.assess(resource, evidence(), TARGET, now=NOW, min_agent_version=MIN)
    assert (result.guest_agent, result.guest_reason) == ('unknown', 'target_mismatch')
    assert (result.mrpatchy_agent, result.mrpatchy_reason) == ('unverified', 'target_mismatch')
    assert not result.run_command_usable and not result.route_ready


@pytest.mark.parametrize('power', ['PowerState/deallocated', 'PowerState/stopped', 'PowerState/starting',
                                   'PowerState/deallocating', 'PowerState/stopping'])
def test_vm_not_running_is_not_ready(power):
    assert (run(vm(power=power)).guest_agent, run(vm(power=power)).guest_reason) == ('not_ready', 'vm_not_running')


def test_windows_is_unsupported():
    assert (run(vm(os_type='Windows')).guest_agent, run(vm(os_type='Windows')).guest_reason) == \
        ('not_ready', 'os_type_unsupported')


def edit(path, value):
    resource = vm()
    node = resource
    for key in path[:-1]:
        node = node[key]
    if value is DELETE:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return resource


DELETE = object()


@pytest.mark.parametrize('path, value, reason', [
    (('properties', 'storageProfile'), DELETE, 'os_type_missing'),
    (('properties', 'storageProfile', 'osDisk', 'osType'), None, 'os_type_missing'),
    (('properties', 'instanceView'), DELETE, 'instance_view_missing'),
    (('properties', 'instanceView'), [], 'instance_view_missing'),
    (('properties', 'instanceView', 'statuses'), 'running', 'vm_statuses_malformed'),
    (('properties', 'instanceView', 'statuses'), [{'code': 1}], 'vm_statuses_malformed'),
    (('properties', 'instanceView', 'statuses'), [['PowerState/running']], 'vm_statuses_malformed'),
    (('properties', 'instanceView', 'statuses'), [{'code': 'ProvisioningState/succeeded'}], 'power_state_missing'),
    (('properties', 'instanceView', 'statuses'), [{'code': 'PowerState/running'}, {'code': 'PowerState/stopped'}],
     'power_state_ambiguous'),
    (('properties', 'instanceView', 'vmAgent'), DELETE, 'vm_agent_missing'),
    (('properties', 'instanceView', 'vmAgent'), 'Ready', 'vm_agent_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses'), [], 'vm_agent_status_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses'), DELETE, 'vm_agent_status_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses'), [{'code': 'Other/x'}], 'vm_agent_status_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses'),
     [{'code': 'ProvisioningState/succeeded', 'time': stamp()}, {'code': 'ProvisioningState/succeeded', 'time': stamp()}],
     'vm_agent_status_ambiguous'),
    (('properties', 'instanceView', 'vmAgent', 'statuses', 0, 'time'), DELETE, 'vm_agent_time_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses', 0, 'time'), '2026-12-09T19:59:00', 'vm_agent_time_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses', 0, 'time'), '2026-13-40T19:59:00Z', 'vm_agent_time_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses', 0, 'time'), 1765310340, 'vm_agent_time_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses', 0, 'time'), '2026-12-09T19:59:00Z\n', 'vm_agent_time_missing'),
    (('properties', 'instanceView', 'vmAgent', 'statuses', 0, 'time'), '2026-12-09T19:59:00+00:00:00',
     'vm_agent_time_missing'),
    (('properties', 'instanceView', 'vmAgent', 'vmAgentVersion'), DELETE, 'vm_agent_version_unknown'),
    (('properties', 'instanceView', 'vmAgent', 'vmAgentVersion'), 'Unknown', 'vm_agent_version_unknown'),
    (('properties', 'instanceView', 'vmAgent', 'vmAgentVersion'), '2.12.0.4\n', 'vm_agent_version_unknown'),
    (('properties', 'instanceView', 'vmAgent', 'vmAgentVersion'), ['2', '12'], 'vm_agent_version_unknown'),
])
def test_missing_or_malformed_evidence_is_unknown_never_ready(path, value, reason):
    result = run(edit(path, value))
    assert (result.guest_agent, result.guest_reason) == ('unknown', reason)
    assert not result.run_command_usable


def test_agent_time_formats():
    assert run(vm(time=stamp(-60)[:19] + 'Z')).guest_agent == 'ready'
    assert run(vm(time=datetime.fromtimestamp(NOW - 60, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%S-00:00'))).run_command_usable
    # Offset is honored: 21:59 at +02:00 is 19:59 UTC, one minute old.
    assert run(vm(time='2026-12-09T21:59:00+02:00')).guest_agent == 'ready'


def test_agent_status_freshness_window():
    assert run(vm(time=stamp(-rd.DEFAULT_GUEST_MAX_AGE_SECONDS))).guest_agent == 'ready'
    stale = run(vm(time=stamp(-rd.DEFAULT_GUEST_MAX_AGE_SECONDS - 1)))
    assert (stale.guest_agent, stale.guest_reason) == ('unknown', 'vm_agent_status_stale')
    assert run(vm(time=stamp(-1000)), guest_max_age_seconds=1200).guest_agent == 'ready'


def test_future_agent_time_is_unknown():
    assert run(vm(time=stamp(rd.CLOCK_SKEW_SECONDS))).guest_agent == 'ready'
    future = run(vm(time=stamp(rd.CLOCK_SKEW_SECONDS + 1)))
    assert (future.guest_agent, future.guest_reason) == ('unknown', 'vm_agent_time_in_future')


@pytest.mark.parametrize('version, ok', [
    ('2.4.0.2', True), ('2.4.0.10', True), ('2.4.1', True), ('2.5', True), ('10.0.0.0', True),
    ('2.4.0.1', False), ('2.3.99.99', False), ('2.4', False), ('1.99', False),
])
def test_minimum_agent_version_is_numeric(version, ok):
    result = run(vm(version=version))
    assert result.guest_agent == ('ready' if ok else 'not_ready')
    if not ok:
        assert result.guest_reason == 'vm_agent_version_too_old'


def test_shorter_version_is_padded_against_minimum():
    assert run(vm(version='2.4'), min_agent_version='2.4.0').guest_agent == 'ready'
    assert run(vm(version='2.4.0.0'), min_agent_version='2.4').guest_agent == 'ready'
    assert run(vm(version='2.4'), min_agent_version='2.4.0.1').guest_agent == 'not_ready'


def test_agent_not_ready_outranks_version_and_time():
    result = run(vm(agent_code='ProvisioningState/Unavailable', version='Unknown', time='bad'))
    assert (result.guest_agent, result.guest_reason) == ('not_ready', 'vm_agent_not_ready')


@pytest.mark.parametrize('agent, state, reason', [
    ('missing', 'unverified', 'agent_evidence_missing'),
    ([], 'unverified', 'agent_evidence_malformed'),
    (evidence(generation=1), 'unverified', 'agent_generation_mismatch'),
    (evidence(generation=3), 'unverified', 'agent_generation_mismatch'),
    (evidence(generation=True), 'unverified', 'agent_generation_mismatch'),
    (evidence(generation='2'), 'unverified', 'agent_generation_mismatch'),
    (evidence(resource_id='azure-run-command:other'), 'unverified', 'agent_target_mismatch'),
    (evidence(receipt_verified=False), 'unverified', 'agent_receipt_unverified'),
    (evidence(receipt_verified='true'), 'unverified', 'agent_receipt_unverified'),
    (evidence(receipt_verified=1), 'unverified', 'agent_receipt_unverified'),
    (evidence(verified_at=None), 'unverified', 'agent_verified_at_missing'),
    (evidence(verified_at=float(NOW)), 'unverified', 'agent_verified_at_missing'),
    (evidence(verified_at=True), 'unverified', 'agent_verified_at_missing'),
    (evidence(verified_at=NOW + rd.CLOCK_SKEW_SECONDS + 1), 'unverified', 'agent_verified_at_in_future'),
    (evidence(service_healthy=False), 'unhealthy', 'agent_service_unhealthy'),
    (evidence(service_healthy=None), 'unhealthy', 'agent_service_unhealthy'),
    (evidence(integrity_intact=False), 'unhealthy', 'agent_integrity_unverified'),
    (evidence(integrity_intact='yes'), 'unhealthy', 'agent_integrity_unverified'),
    (evidence(verified_at=NOW - rd.DEFAULT_AGENT_MAX_AGE_SECONDS - 1), 'stale', 'agent_evidence_stale'),
])
def test_mrpatchy_layer_is_verified_only_from_complete_fresh_evidence(agent, state, reason):
    if agent == 'missing':
        result = rd.assess(vm(), None, TARGET, now=NOW, min_agent_version=MIN)
    else:
        result = run(agent=agent)
    assert (result.mrpatchy_agent, result.mrpatchy_reason) == (state, reason)
    assert result.guest_agent == 'ready'
    assert not result.route_ready


def test_mrpatchy_freshness_boundary_and_window():
    assert run(agent=evidence(verified_at=NOW - rd.DEFAULT_AGENT_MAX_AGE_SECONDS)).mrpatchy_agent == 'verified'
    assert run(agent=evidence(verified_at=NOW + rd.CLOCK_SKEW_SECONDS)).mrpatchy_agent == 'verified'
    assert run(agent=evidence(verified_at=NOW - 7200), agent_max_age_seconds=7200).mrpatchy_agent == 'verified'


def test_unhealthy_outranks_stale():
    result = run(agent=evidence(verified_at=NOW - 99999, service_healthy=False))
    assert result.mrpatchy_agent == 'unhealthy'


@pytest.mark.parametrize('kwargs, message', [
    ({'now': '1'}, 'now must be an integer'),
    ({'now': 1.5}, 'now must be an integer'),
    ({'now': True}, 'now must be an integer'),
    ({'min_agent_version': '2.4.x'}, 'min_agent_version is not a dotted numeric version'),
    ({'min_agent_version': '2'}, 'min_agent_version is not a dotted numeric version'),
    ({'min_agent_version': '2.4\n'}, 'min_agent_version is not a dotted numeric version'),
    ({'min_agent_version': None}, 'min_agent_version is not a dotted numeric version'),
    ({'guest_max_age_seconds': 0}, 'guest_max_age_seconds is outside the allowed range'),
    ({'guest_max_age_seconds': rd.MAX_GUEST_MAX_AGE_SECONDS + 1}, 'guest_max_age_seconds is outside the allowed range'),
    ({'guest_max_age_seconds': 60.0}, 'guest_max_age_seconds must be an integer'),
    ({'agent_max_age_seconds': -1}, 'agent_max_age_seconds is outside the allowed range'),
    ({'agent_max_age_seconds': rd.MAX_AGENT_MAX_AGE_SECONDS + 1}, 'agent_max_age_seconds is outside the allowed range'),
    ({'agent_max_age_seconds': False}, 'agent_max_age_seconds must be an integer'),
])
def test_bad_arguments_raise_fixed_errors(kwargs, message):
    args = {'now': NOW, 'min_agent_version': MIN}
    args.update(kwargs)
    with pytest.raises(ValueError) as caught:
        rd.assess(vm(), evidence(), TARGET, **args)
    assert str(caught.value) == message


@pytest.mark.parametrize('target', [None, {'resource_id': TARGET.resource_id}, TARGET.resource_id])
def test_non_target_raises_type_error(target):
    with pytest.raises(TypeError):
        rd.assess(vm(), evidence(), target, now=NOW, min_agent_version=MIN)


def test_reasons_never_echo_provider_or_agent_text():
    secret = 'SECRET-provider-text'
    resource = vm(agent_code=f'ProvisioningState/{secret}', version=secret, power=f'PowerState/{secret}')
    resource['properties']['instanceView']['vmAgent']['statuses'][0]['message'] = secret
    result = run(resource, agent=evidence(service_healthy=secret))
    assert secret not in repr(result)
    known = {'target_mismatch', 'os_type_missing', 'os_type_unsupported', 'instance_view_missing',
             'vm_statuses_malformed', 'power_state_missing', 'power_state_ambiguous', 'vm_not_running',
             'vm_agent_missing', 'vm_agent_status_missing', 'vm_agent_status_ambiguous', 'vm_agent_not_ready',
             'vm_agent_time_missing', 'vm_agent_time_in_future', 'vm_agent_status_stale', 'vm_agent_version_unknown',
             'vm_agent_version_too_old', 'vm_agent_ready'}
    assert result.guest_reason in known


def test_inputs_are_not_mutated():
    resource, agent = vm(), evidence()
    before = copy.deepcopy((resource, agent))
    run(resource, agent=agent)
    assert (resource, agent) == before


def test_states_are_from_fixed_sets():
    for result in (run(), run(vm(power='PowerState/stopped')), run(agent=evidence(service_healthy=False)),
                   run(vm(resource=VM.replace('web-01', 'x')))):
        assert result.guest_agent in rd.GUEST_STATES
        assert result.mrpatchy_agent in rd.MRPATCHY_STATES


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(rd.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or '').split('.')[0])
            imported.update(f'{node.module}.{alias.name}' for alias in node.names if node.module == 'app')
    assert imported <= {'re', 'dataclasses', 'datetime', 'app', 'app.transport_azure_run_command'}


def test_nothing_imports_the_module_yet():
    root = pathlib.Path(rd.__file__).resolve().parents[1]
    users = [path for path in (root / 'app').rglob('*.py')
             if path.name != 'transport_azure_vm_readiness.py' and 'transport_azure_vm_readiness' in path.read_text()]
    assert users == []
