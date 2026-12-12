import ast
import pathlib

import pytest

from app import transport_azure_run_command as az
from app import transport_envelope as te

TENANT = '11111111-2222-3333-4444-555555555555'
SUB = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
VM = f'/subscriptions/{SUB}/resourceGroups/Prod-RG/providers/Microsoft.Compute/virtualMachines/web-01'
VM_ID = '0f0e0d0c-0b0a-0908-0706-050403020100'
TARGET = az.Target(tenant_id=TENANT, subscription_id=SUB, vm_resource_id=VM, vm_id=VM_ID, generation=2)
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


def run_command(execution='Succeeded', provisioning='Succeeded', vm=VM, name='mrpatchy-job-9', **view):
    properties = {'provisioningState': provisioning}
    if execution is not None:
        properties['instanceView'] = {'executionState': execution, **view}
    return {'id': f'{vm}/runCommands/{name}', 'name': name, 'properties': properties}


def run(resource, rec=None, request=None, now=SUBMITTED + 60, **kw):
    return az.reconcile(request or make(), resource, rec, TARGET, submitted_at=SUBMITTED, now=now, **kw)


@pytest.mark.parametrize('execution, outcome', [
    ('Pending', az.ACCEPTED),
    ('Running', az.RUNNING),
    ('Succeeded', az.PROVIDER_COMPLETE),
    ('Failed', az.RECOVERY_REQUIRED),
    ('TimedOut', az.RECOVERY_REQUIRED),
    ('Canceled', az.CANCELLED),
    ('Unknown', az.RECOVERY_REQUIRED),
])
def test_every_execution_state_without_receipt(execution, outcome):
    result = run(run_command(execution))
    assert result.outcome == outcome
    assert result.terminal == (outcome in az.TERMINAL)
    assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_execution_table_covers_exactly_the_documented_values():
    assert set(az.EXECUTION_OUTCOMES) == {'Pending', 'Running', 'Succeeded', 'Failed', 'TimedOut', 'Canceled', 'Unknown'}
    assert set(az.EXECUTION_OUTCOMES.values()) <= set(az.OUTCOMES)
    assert az.PROVISIONING_STATES == {'Creating', 'Updating', 'Succeeded', 'Failed', 'Canceled', 'Deleting'}


def test_provider_success_is_not_agent_completion():
    result = run(run_command('Succeeded', exitCode=0))
    assert (result.outcome, result.reason, result.terminal) == (az.PROVIDER_COMPLETE, 'awaiting_receipt', False)


def test_provisioning_success_alone_is_not_execution():
    result = run(run_command(None, 'Succeeded'))
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'execution_state_missing_succeeded')


@pytest.mark.parametrize('provisioning', ['Creating', 'Updating'])
def test_in_flight_write_without_instance_view_is_accepted(provisioning):
    result = run(run_command(None, provisioning))
    assert (result.outcome, result.reason) == (az.ACCEPTED, f'provisioning_{provisioning.lower()}')
    assert not result.terminal


@pytest.mark.parametrize('provisioning', ['Failed', 'Canceled'])
def test_settled_write_without_instance_view_is_recovery(provisioning):
    result = run(run_command(None, provisioning))
    assert result.outcome == az.RECOVERY_REQUIRED and result.terminal


@pytest.mark.parametrize('provisioning', ['Failed', 'Canceled'])
def test_unsuccessful_write_with_pending_script_is_recovery(provisioning):
    assert run(run_command('Pending', provisioning)).outcome == az.RECOVERY_REQUIRED


@pytest.mark.parametrize('provisioning', ['Creating', 'Updating', 'Failed', 'Canceled'])
def test_execution_success_needs_settled_provisioning_success(provisioning):
    result = run(run_command('Succeeded', provisioning))
    assert result.outcome == az.RECOVERY_REQUIRED


def test_running_and_cancelled_follow_execution_state_while_provisioning_is_in_flight():
    assert run(run_command('Running', 'Updating')).outcome == az.RUNNING
    assert run(run_command('Canceled', 'Canceled')).outcome == az.CANCELLED


def test_deleting_resource_loses_output():
    result = run(run_command('Succeeded', 'Deleting'))
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'run_command_deleting')


@pytest.mark.parametrize('exit_code', [1, -1, '0', True, 2.0])
def test_nonzero_or_malformed_exit_code_is_not_provider_success(exit_code):
    result = run(run_command('Succeeded', exitCode=exit_code))
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'nonzero_exit_code')


@pytest.mark.parametrize('execution', ['succeeded', 'Completed', '', 3, ['Succeeded']])
def test_unknown_execution_state_is_recovery(execution):
    result = run(run_command(execution))
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'unknown_execution_state')


@pytest.mark.parametrize('provisioning', ['succeeded', 'Accepted', None, 1])
def test_unknown_provisioning_state_is_recovery(provisioning):
    result = run(run_command('Succeeded', provisioning))
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'unknown_provisioning_state')


def test_malformed_resource_is_recovery():
    assert run({'id': f'{VM}/runCommands/x'}).reason == 'properties_missing'
    assert run({'id': f'{VM}/runCommands/x', 'properties': 'Succeeded'}).reason == 'properties_missing'
    assert run(['not', 'a', 'mapping']).reason == 'run_command_target_mismatch'
    assert run({'properties': {'provisioningState': 'Succeeded'}}).reason == 'run_command_target_mismatch'


def test_verified_receipt_is_agent_completion():
    request = make()
    for resource in (run_command('Succeeded'), run_command('Running', 'Updating'), run_command('Canceled'),
                     run_command('Failed'), run_command(None, 'Deleting'), None):
        result = run(resource, receipt(request), request=request)
        assert (result.outcome, result.reason) == (az.AGENT_COMPLETE, 'receipt_verified')
        assert result.terminal and not result.replay_allowed and not result.transport_switch_allowed


def test_receipt_does_not_override_an_unreadable_provider_state():
    request = make()
    assert run(run_command('Mystery'), receipt(request), request=request).reason == 'unknown_execution_state'


OTHER_SUB = 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee'


@pytest.mark.parametrize('other', [
    az.Target('99999999-2222-3333-4444-555555555555', SUB, VM, VM_ID, 2),
    az.Target(TENANT, OTHER_SUB, VM.replace(SUB, OTHER_SUB), VM_ID, 2),
    az.Target(TENANT, SUB, VM.replace('web-01', 'web-02'), VM_ID, 2),
    az.Target(TENANT, SUB, VM.replace('Prod-RG', 'Test-RG'), VM_ID, 2),
    az.Target(TENANT, SUB, VM, '0f0e0d0c-0b0a-0908-0706-050403020199', 2),
    az.Target(TENANT, SUB, VM, VM_ID, 3),
], ids=['tenant', 'subscription', 'vm-name', 'resource-group', 'vm-id', 'generation'])
def test_receipt_for_another_target_is_rejected(other):
    request = make(other)
    ok, reason = az.verify_receipt(request, receipt(request), TARGET)
    assert (ok, reason) == (False, 'target_mismatch')
    result = run(run_command('Succeeded'), receipt(request), request=request)
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'target_mismatch')


def test_receipt_for_another_request_or_expired_is_rejected():
    request = make()
    other = make(nonce='n-2')
    result = run(run_command('Succeeded'), receipt(other), request=request)
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'receipt_binding_mismatch')
    late = receipt(request, executed_at=request['expires_at'] + 1)
    assert run(run_command('Succeeded'), late, request=request).reason == 'receipt_expired'
    forged = receipt(request, generation=3)
    assert run(run_command('Succeeded'), forged, request=request).reason == 'receipt_binding_mismatch'


def test_run_command_under_another_vm_is_rejected():
    other_vm = VM.replace('web-01', 'web-02')
    result = run(run_command('Succeeded', vm=other_vm))
    assert (result.outcome, result.reason) == (az.RECOVERY_REQUIRED, 'run_command_target_mismatch')
    nested = {'id': f'{VM}/runCommands/a/b', 'properties': {'provisioningState': 'Succeeded'}}
    assert run(nested).reason == 'run_command_target_mismatch'


def test_resource_ids_compare_case_insensitively():
    result = run(run_command('Succeeded', vm=VM.upper().replace('/SUBSCRIPTIONS', '/subscriptions')))
    assert result.outcome == az.PROVIDER_COMPLETE
    shouted = az.Target(TENANT.upper(), SUB.upper(), VM.upper(), VM_ID.upper(), 2)
    assert shouted.resource_id == TARGET.resource_id


def test_pinned_run_command_name():
    assert run(run_command('Succeeded'), run_command_name='MrPatchy-Job-9').outcome == az.PROVIDER_COMPLETE
    result = run(run_command('Succeeded', name='someone-else'), run_command_name='mrpatchy-job-9')
    assert result.reason == 'run_command_target_mismatch'
    with pytest.raises(ValueError):
        run(run_command('Succeeded'), run_command_name='bad/name')


def test_missing_resource_grace_then_recovery():
    assert run(None, now=SUBMITTED + az.DEFAULT_GRACE_SECONDS).outcome == az.ACCEPTED
    result = run(None, now=SUBMITTED + az.DEFAULT_GRACE_SECONDS + 1)
    assert (result.outcome, result.reason, result.terminal) == (az.RECOVERY_REQUIRED, 'run_command_missing', True)
    assert run(None, now=SUBMITTED + 1, grace_seconds=0).outcome == az.RECOVERY_REQUIRED


@pytest.mark.parametrize('grace', [-1, az.MAX_GRACE_SECONDS + 1, True, 1.5, '60'])
def test_grace_is_bounded(grace):
    with pytest.raises(ValueError):
        run(None, grace_seconds=grace)


def test_request_for_another_target_is_recovery_even_without_receipt():
    request = make(az.Target(TENANT, SUB, VM, VM_ID, 3))
    assert run(run_command('Succeeded'), request=request).reason == 'target_mismatch'


@pytest.mark.parametrize('kwargs', [
    {'tenant_id': 'not-a-guid'},
    {'subscription_id': 'not-a-guid'},
    {'vm_id': ''},
    {'vm_resource_id': 'web-01'},
    {'vm_resource_id': f'/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.Compute/disks/d1'},
    {'vm_resource_id': VM + '/runCommands/x'},
    {'vm_resource_id': VM.replace(SUB, OTHER_SUB)},
    {'generation': 0},
    {'generation': True},
])
def test_target_validation(kwargs):
    values = {'tenant_id': TENANT, 'subscription_id': SUB, 'vm_resource_id': VM, 'vm_id': VM_ID, 'generation': 2}
    values.update(kwargs)
    with pytest.raises(ValueError):
        az.Target(**values)


def test_resource_id_shape():
    assert TARGET.resource_id == f'azure-run-command:{TENANT}:{VM.lower()}:{VM_ID}'


def test_no_outcome_ever_allows_replay_or_transport_switch():
    request = make()
    resources = [None] + [run_command(e, p) for e in [None, *az.EXECUTION_OUTCOMES] for p in az.PROVISIONING_STATES]
    for resource in resources:
        for rec in (None, receipt(request), receipt(make(nonce='other'))):
            for now in (SUBMITTED + 1, SUBMITTED + 10_000):
                result = run(resource, rec, request=request, now=now)
                assert result.outcome in az.OUTCOMES
                assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(az.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or '').split('.')[0])
            imported.update(f'{node.module}.{alias.name}' for alias in node.names if node.module == 'app')
    assert imported <= {'re', 'dataclasses', 'app', 'app.transport_envelope'}


def test_nothing_imports_the_module_yet():
    # Only pure transport contracts may import this module before runtime wiring.
    pure = {
        'transport_azure_blob_transfer.py',
        'transport_azure_discovery.py',
        'transport_azure_run_command.py',
        'transport_azure_run_command_cleanup.py',
        'transport_azure_run_command_request.py',
        'transport_azure_vm_readiness.py',
    }
    root = pathlib.Path(az.__file__).resolve().parents[1]
    users = [path for path in (root / 'app').rglob('*.py')
             if path.name not in pure and 'transport_azure_run_command' in path.read_text()]
    assert users == []
