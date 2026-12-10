import ast
import pathlib

import pytest

from app import transport_azure_run_command as az
from app import transport_azure_run_command_cleanup as cl

TENANT = '11111111-2222-3333-4444-555555555555'
SUB = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
OTHER_SUB = 'bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee'
VM = f'/subscriptions/{SUB}/resourceGroups/Prod-RG/providers/Microsoft.Compute/virtualMachines/web-01'
VM_ID = '0f0e0d0c-0b0a-0908-0706-050403020100'
TARGET = az.Target(tenant_id=TENANT, subscription_id=SUB, vm_resource_id=VM, vm_id=VM_ID, generation=2)
DAY = 86400
NOW = 10 * DAY


def rc(name, provisioning='Succeeded', execution='Succeeded', vm=VM):
    properties = {'provisioningState': provisioning}
    if execution is not None:
        properties['instanceView'] = {'executionState': execution}
    return {'id': f'{vm}/runCommands/{name}', 'name': name, 'properties': properties}


def entry(name, outcome=az.AGENT_COMPLETE, evidence=True, terminal_at=NOW - 2 * DAY):
    if outcome not in az.TERMINAL:
        terminal_at = None
    return cl.JournalEntry(name=name, outcome=outcome, evidence_stored=evidence, terminal_at=terminal_at)


def run(resources, journal, complete=True, **kw):
    return cl.plan(TARGET, resources, journal, now=NOW, listing_complete=complete, **kw)


def only(result):
    assert len(result.decisions) == 1
    return result.decisions[0]


def test_completed_job_with_stored_evidence_is_deleted_after_retention():
    result = run([rc('mrpatchy-a')], [entry('mrpatchy-a')])
    assert result.deletes == ('mrpatchy-a',)
    assert only(result) == cl.Decision('mrpatchy-a', cl.DELETE, 'retention_elapsed')
    assert result.already_absent == () and result.not_listed == ()


def test_cancelled_job_is_deletable_too():
    result = run([rc('mrpatchy-a', execution='Canceled')], [entry('mrpatchy-a', az.CANCELLED)])
    assert result.deletes == ('mrpatchy-a',)


def test_retention_boundary():
    at_limit = entry('mrpatchy-a', terminal_at=NOW - DAY)
    assert run([rc('mrpatchy-a')], [at_limit]).deletes == ('mrpatchy-a',)
    inside = entry('mrpatchy-a', terminal_at=NOW - DAY + 1)
    assert only(run([rc('mrpatchy-a')], [inside])) == cl.Decision('mrpatchy-a', cl.RETAIN, 'within_retention')
    assert run([rc('mrpatchy-a')], [inside], retention_seconds=0).deletes == ('mrpatchy-a',)


@pytest.mark.parametrize('outcome', [az.ACCEPTED, az.RUNNING, az.PROVIDER_COMPLETE])
def test_non_terminal_outcomes_are_kept(outcome):
    decision = only(run([rc('mrpatchy-a')], [entry('mrpatchy-a', outcome)]))
    assert decision == cl.Decision('mrpatchy-a', cl.RETAIN, 'not_terminal')


def test_recovery_required_is_always_kept_whatever_its_age_or_evidence():
    old = entry('mrpatchy-a', az.RECOVERY_REQUIRED, terminal_at=0)
    for retention in (0, DAY, cl.MAX_RETENTION_SECONDS):
        decision = only(run([rc('mrpatchy-a', execution='Failed')], [old], retention_seconds=retention))
        assert decision == cl.Decision('mrpatchy-a', cl.RETAIN, 'recovery_required')


def test_missing_evidence_keeps_the_run_command():
    decision = only(run([rc('mrpatchy-a')], [entry('mrpatchy-a', evidence=False)]))
    assert decision == cl.Decision('mrpatchy-a', cl.RETAIN, 'evidence_not_stored')


@pytest.mark.parametrize('provisioning, execution, reason', [
    ('Creating', None, 'provisioning_in_flight'),
    ('Updating', 'Succeeded', 'provisioning_in_flight'),
    ('Deleting', 'Succeeded', 'deleting'),
    ('Weird', 'Succeeded', 'unknown_provisioning_state'),
    ('Succeeded', 'Running', 'provider_execution_in_flight'),
    ('Succeeded', 'Pending', 'provider_execution_in_flight'),
])
def test_azure_state_in_flight_outranks_a_complete_journal(provisioning, execution, reason):
    decision = only(run([rc('mrpatchy-a', provisioning, execution)], [entry('mrpatchy-a')]))
    assert decision == cl.Decision('mrpatchy-a', cl.RETAIN, reason)


def test_missing_properties_keep_the_run_command():
    resource = {'id': f'{VM}/runCommands/mrpatchy-a'}
    assert only(run([resource], [entry('mrpatchy-a')])) == cl.Decision('mrpatchy-a', cl.RETAIN, 'properties_missing')


def test_foreign_run_commands_are_never_deleted():
    result = run([rc('customer-backup'), rc('mrpatchy-unjournaled')], [entry('mrpatchy-a')])
    assert result.deletes == ()
    assert [d.reason for d in result.decisions] == ['foreign', 'foreign']
    assert all(d.action == cl.IGNORE for d in result.decisions)


@pytest.mark.parametrize('vm', [
    VM.replace('web-01', 'web-02'),
    VM.replace('Prod-RG', 'Other-RG'),
    VM.replace(SUB, OTHER_SUB),
    VM.replace('virtualMachines', 'virtualMachineScaleSets'),
])
def test_same_name_under_another_parent_is_never_deleted(vm):
    result = run([rc('mrpatchy-a', vm=vm)], [entry('mrpatchy-a')])
    assert result.deletes == ()
    assert only(result) == cl.Decision(None, cl.IGNORE, 'wrong_parent')


@pytest.mark.parametrize('resource', [None, 'text', {}, {'id': 7}, {'id': f'{VM}/runCommands/'},
                                      {'id': f'{VM}/runCommands/a/b'}, {'id': f'{VM}/runCommands/' + 'x' * 81}])
def test_malformed_resources_are_ignored(resource):
    result = run([resource], [entry('mrpatchy-a')])
    assert result.deletes == ()
    assert only(result) == cl.Decision(None, cl.IGNORE, 'malformed')


def test_resource_ids_compare_case_insensitively():
    resource = rc('MrPatchy-A', vm=VM.upper().replace(SUB.upper(), SUB))
    result = run([resource], [entry('mrpatchy-a')])
    assert result.deletes == ('mrpatchy-a',)


def test_duplicate_listing_entries_are_both_kept():
    result = run([rc('mrpatchy-a'), rc('MRPATCHY-A')], [entry('mrpatchy-a')])
    assert result.deletes == ()
    assert [d.reason for d in result.decisions] == ['duplicate_listing', 'duplicate_listing']


def test_absent_journal_entries_from_a_complete_listing():
    result = run([rc('mrpatchy-a')], [entry('mrpatchy-a'), entry('mrpatchy-b'), entry('mrpatchy-c', az.RECOVERY_REQUIRED)])
    assert result.already_absent == ('mrpatchy-b', 'mrpatchy-c')
    assert result.not_listed == ()
    assert result.deletes == ('mrpatchy-a',)


def test_absent_journal_entries_from_a_partial_listing_are_unknown():
    result = run([], [entry('mrpatchy-b')], complete=False)
    assert result.already_absent == ()
    assert result.not_listed == ('mrpatchy-b',)
    assert result.deletes == ()


def test_future_terminal_time_is_kept():
    decision = only(run([rc('mrpatchy-a')], [entry('mrpatchy-a', terminal_at=NOW + 5)]))
    assert decision == cl.Decision('mrpatchy-a', cl.RETAIN, 'terminal_time_in_future')


def test_batch_limit_bounds_one_plan():
    names = [f'mrpatchy-{i}' for i in range(5)]
    result = run([rc(n) for n in names], [entry(n) for n in names], max_deletes=2)
    assert result.deletes == tuple(names[:2])
    assert [d.reason for d in result.decisions[2:]] == ['batch_limit'] * 3
    assert run([rc(n) for n in names], [entry(n) for n in names], max_deletes=0).deletes == ()


def test_no_plan_ever_allows_replay_or_transport_switch():
    for resources, journal in (([rc('mrpatchy-a')], [entry('mrpatchy-a')]), ([], [entry('mrpatchy-b')]),
                               ([rc('x', execution='Failed')], [entry('x', az.RECOVERY_REQUIRED)])):
        result = run(resources, journal)
        assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_reasons_never_echo_provider_content():
    hostile = rc('mrpatchy-a')
    hostile['properties']['provisioningState'] = 'Succeeded; rm -rf /'
    hostile['properties']['instanceView']['output'] = 'secret-token'
    result = run([hostile, {'id': '/secret/path'}], [entry('mrpatchy-a')])
    for decision in result.decisions:
        assert 'secret' not in decision.reason and 'rm -rf' not in decision.reason


@pytest.mark.parametrize('kwargs', [
    {'name': 'bad/name'}, {'name': ''}, {'name': 7}, {'outcome': 'done'}, {'evidence_stored': 1},
    {'outcome': az.AGENT_COMPLETE, 'terminal_at': None}, {'outcome': az.AGENT_COMPLETE, 'terminal_at': True},
    {'outcome': az.AGENT_COMPLETE, 'terminal_at': -1}, {'outcome': az.RUNNING, 'terminal_at': 5},
])
def test_invalid_journal_entries_raise(kwargs):
    args = {'name': 'mrpatchy-a', 'outcome': az.RUNNING, 'evidence_stored': True, 'terminal_at': None}
    args.update(kwargs)
    with pytest.raises(ValueError):
        cl.JournalEntry(**args)


@pytest.mark.parametrize('kwargs', [
    {'now': '5'}, {'now': True}, {'now': -1}, {'listing_complete': 1},
    {'retention_seconds': -1}, {'retention_seconds': cl.MAX_RETENTION_SECONDS + 1}, {'retention_seconds': 1.5},
    {'max_deletes': -1}, {'max_deletes': cl.MAX_DELETES + 1},
])
def test_invalid_plan_inputs_raise(kwargs):
    args = {'now': NOW, 'listing_complete': True}
    args.update(kwargs)
    with pytest.raises(ValueError):
        cl.plan(TARGET, [], [], **args)


def test_invalid_target_listing_and_journal_raise():
    with pytest.raises(ValueError):
        cl.plan(object(), [], [], now=NOW, listing_complete=True)
    with pytest.raises(ValueError):
        cl.plan(TARGET, {'value': []}, [], now=NOW, listing_complete=True)
    with pytest.raises(ValueError):
        cl.plan(TARGET, [], [{'name': 'mrpatchy-a'}], now=NOW, listing_complete=True)
    with pytest.raises(ValueError):
        cl.plan(TARGET, [], [entry('mrpatchy-a'), entry('MRPATCHY-A')], now=NOW, listing_complete=True)


def test_module_is_pure_and_unwired():
    tree = ast.parse(pathlib.Path(cl.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or '').split('.')[0])
            imported.update(f'{node.module}.{alias.name}' for alias in node.names if node.module == 'app')
    assert imported <= {'dataclasses', 'app', 'app.transport_azure_run_command'}
    root = pathlib.Path(cl.__file__).resolve().parents[1]
    users = [path for path in (root / 'app').rglob('*.py')
             if path.name != 'transport_azure_run_command_cleanup.py'
             and 'transport_azure_run_command_cleanup' in path.read_text()]
    assert users == []
