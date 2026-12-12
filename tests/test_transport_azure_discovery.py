import ast
import pathlib

import pytest

from app import transport_azure_discovery as disc
from app import transport_azure_run_command as az

TENANT = '11111111-2222-3333-4444-555555555555'
SUB = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
OTHER_SUB = 'ffffffff-bbbb-cccc-dddd-eeeeeeeeeeee'
VM1 = '0f0f0f0f-1111-2222-3333-444444444444'
VM2 = '0f0f0f0f-1111-2222-3333-555555555555'
VM3 = '0f0f0f0f-1111-2222-3333-666666666666'


def rid(name, group='Web-RG', sub=SUB):
    return f'/subscriptions/{sub}/resourceGroups/{group}/providers/Microsoft.Compute/virtualMachines/{name}'


def vm(name, vm_id, *, group='Web-RG', sub=SUB, location='eastus', tags=None, os_type='Linux',
       state='Succeeded'):
    return {
        'id': rid(name, group, sub),
        'name': name,
        'location': location,
        'tags': tags if tags is not None else {'Env': 'prod'},
        'properties': {
            'vmId': vm_id,
            'provisioningState': state,
            'storageProfile': {'osDisk': {'osType': os_type}},
        },
    }


def scope(**kwargs):
    return disc.Scope(name=kwargs.pop('name', 'prod-azure'), tenant_id=TENANT, subscription_id=SUB, **kwargs)


def statuses(result):
    return {candidate.name: candidate.status for candidate in result.candidates}


def test_new_vm_is_an_import_candidate_bound_to_the_run_command_identity():
    result = disc.discover(scope(), [vm('web1', VM1)], {})
    [candidate] = result.candidates
    assert candidate.status == disc.NEW and candidate.importable
    assert candidate.vm_resource_id == rid('web1').lower()
    assert candidate.resource_id == az.resource_id(TENANT, SUB, rid('web1'), VM1)
    assert (candidate.region, candidate.index) == ('eastus', 0)
    assert result.rejected == () and result.absent == () and result.out_of_scope == ()


def test_enrolled_vm_matches_case_insensitively_and_is_not_importable():
    result = disc.discover(scope(), [vm('web1', VM1.upper())], {rid('web1').upper().replace('SUBSCRIPTIONS', 'subscriptions'): VM1})
    assert statuses(result) == {'web1': disc.ENROLLED}
    assert not result.candidates[0].importable


def test_recreated_vm_under_the_same_name_is_replaced_and_never_inherits_enrollment():
    result = disc.discover(scope(), [vm('web1', VM2)], {rid('web1'): VM1})
    [candidate] = result.candidates
    assert candidate.status == disc.REPLACED and not candidate.importable
    assert candidate.resource_id != az.resource_id(TENANT, SUB, rid('web1'), VM1)
    with pytest.raises(ValueError, match='not an import candidate'):
        disc.import_plan(result, [rid('web1')])


def test_enrolled_vm_id_under_another_resource_id_is_a_conflict():
    result = disc.discover(scope(), [vm('web1-moved', VM1, group='Other-RG')], {rid('web1'): VM1})
    assert statuses(result) == {'web1-moved': disc.CONFLICT}
    # The original resource ID is no longer listed in this resource group.
    assert result.absent == (disc.Absent(rid('web1').lower(), disc.UNKNOWN),)


def test_replaced_and_conflict_win_over_os_and_provisioning_rejections():
    result = disc.discover(scope(), [vm('web1', VM2, os_type='Windows', state='Failed')], {rid('web1'): VM1})
    assert statuses(result) == {'web1': disc.REPLACED}


@pytest.mark.parametrize('kwargs, reason', [
    ({'sub': OTHER_SUB}, disc.OTHER_SUBSCRIPTION),
    ({'group': 'db-rg'}, disc.OTHER_RESOURCE_GROUP),
    ({'location': 'westeurope'}, disc.OTHER_REGION),
    ({'tags': {'env': 'staging'}}, disc.TAG_MISMATCH),
    ({'tags': {'env': 'Prod'}}, disc.TAG_MISMATCH),
    ({'tags': {}}, disc.TAG_MISMATCH),
])
def test_out_of_scope_vms_are_only_counted(kwargs, reason):
    filtered = scope(resource_groups=['WEB-rg'], regions=['EastUS'], tags={'ENV': 'prod'})
    result = disc.discover(filtered, [vm('web1', VM1, **kwargs), vm('web2', VM2)], {})
    assert statuses(result) == {'web2': disc.NEW}
    assert result.out_of_scope == ((reason, 1),)
    assert result.rejected == ()


def test_tag_names_compare_case_insensitively_and_values_exactly():
    filtered = scope(tags={'Env': 'prod', 'mrpatchy': 'yes'})
    result = disc.discover(filtered, [vm('web1', VM1, tags={'ENV': 'prod', 'MrPatchy': 'yes', 'x': '1'})], {})
    assert statuses(result) == {'web1': disc.NEW}


@pytest.mark.parametrize('item', [
    None, 'vm', {}, {'id': rid('web1')}, {'id': 7, 'properties': {}},
    {**vm('web1', VM1), 'id': '/subscriptions/x/resourceGroups/r/providers/Microsoft.Compute/disks/d'},
    {**vm('web1', VM1), 'location': 'East US'},
    {**vm('web1', VM1), 'location': None},
    {**vm('web1', VM1), 'tags': ['env']},
    {**vm('web1', VM1), 'tags': {'env': 1}},
    {**vm('web1', VM1), 'tags': {'env': 'a', 'ENV': 'b'}},
])
def test_malformed_entries_are_rejected_without_echoing_content(item):
    result = disc.discover(scope(), [item, vm('web2', VM2)], {})
    assert result.rejected == (disc.Rejected(0, disc.MALFORMED),)
    assert statuses(result) == {'web2': disc.NEW}
    assert 'web1' not in repr(result.rejected)


@pytest.mark.parametrize('vm_id', [None, '', 'not-a-guid', 42, VM1 + 'x'])
def test_missing_or_invalid_vm_id_is_rejected(vm_id):
    result = disc.discover(scope(), [vm('web1', vm_id)], {})
    assert result.rejected == (disc.Rejected(0, disc.INVALID_VM_ID),) and result.candidates == ()


@pytest.mark.parametrize('kwargs, reason', [
    ({'os_type': 'Windows'}, disc.NOT_LINUX),
    ({'os_type': None}, disc.NOT_LINUX),
    ({'os_type': 'linux'}, disc.NOT_LINUX),
    ({'state': 'Creating'}, disc.NOT_PROVISIONED),
    ({'state': 'Failed'}, disc.NOT_PROVISIONED),
    ({'state': None}, disc.NOT_PROVISIONED),
])
def test_ineligible_new_vms_are_rejected(kwargs, reason):
    result = disc.discover(scope(), [vm('web1', VM1, **kwargs)], {})
    assert result.rejected == (disc.Rejected(0, reason),) and result.candidates == ()


def test_missing_os_disk_is_not_linux():
    item = vm('web1', VM1)
    del item['properties']['storageProfile']
    assert disc.discover(scope(), [item], {}).rejected == (disc.Rejected(0, disc.NOT_LINUX),)


def test_duplicate_resource_ids_reject_every_copy():
    listing = [vm('web1', VM1), vm('WEB1', VM2), vm('web3', VM3)]
    result = disc.discover(scope(), listing, {rid('web1'): VM1})
    assert result.rejected == (disc.Rejected(0, disc.DUPLICATE_RESOURCE_ID), disc.Rejected(1, disc.DUPLICATE_RESOURCE_ID))
    assert statuses(result) == {'web3': disc.NEW}
    # Listed but ambiguous: not reported as absent either.
    assert result.absent == ()


def test_duplicate_vm_ids_reject_every_copy():
    result = disc.discover(scope(), [vm('web1', VM1), vm('web2', VM1.upper())], {})
    assert result.rejected == (disc.Rejected(0, disc.DUPLICATE_VM_ID), disc.Rejected(1, disc.DUPLICATE_VM_ID))
    assert result.candidates == ()


def test_absent_enrolled_vm_is_missing_only_for_a_complete_listing():
    enrolled = {rid('gone'): VM3, rid('elsewhere', group='db-rg'): VM2}
    partial = disc.discover(scope(resource_groups=['web-rg']), [vm('web1', VM1)], enrolled)
    complete = disc.discover(scope(resource_groups=['web-rg']), [vm('web1', VM1)], enrolled, complete=True)
    assert partial.absent == (disc.Absent(rid('gone').lower(), disc.UNKNOWN),)
    assert complete.absent == (disc.Absent(rid('gone').lower(), disc.MISSING),)
    assert complete.complete and not partial.complete


def test_unparseable_entry_voids_the_completeness_claim():
    result = disc.discover(scope(), [{'id': 'garbage'}], {rid('gone'): VM3}, complete=True)
    assert result.absent == (disc.Absent(rid('gone').lower(), disc.UNKNOWN),)


def test_enrolled_vm_now_outside_the_filters_is_reported_out_of_scope():
    result = disc.discover(scope(tags={'env': 'prod'}), [vm('web1', VM1, tags={'env': 'old'})],
                           {rid('web1'): VM1}, complete=True)
    assert result.candidates == ()
    assert result.absent == (disc.Absent(rid('web1').lower(), disc.NOW_OUT_OF_SCOPE),)


def test_import_plan_returns_only_selected_new_candidates_in_listing_order():
    listing = [vm('web1', VM1), vm('web2', VM2), vm('web3', VM3)]
    result = disc.discover(scope(), listing, {})
    plan = disc.import_plan(result, [rid('web3').upper(), rid('web1')])
    assert [candidate.name for candidate in plan] == ['web1', 'web3']
    assert all(candidate.status == disc.NEW for candidate in plan)


@pytest.mark.parametrize('selected', [
    [], 'x', None, [None], [rid('web1'), rid('WEB1')], [rid('web1'), rid('enrolled')],
    [rid('unlisted')], [rid('bad')], [rid('web1'), rid('outside', group='db-rg')],
])
def test_import_plan_refuses_the_whole_plan_for_any_other_selection(selected):
    listing = [vm('web1', VM1), vm('enrolled', VM2), vm('bad', VM3, os_type='Windows'),
               vm('outside', '0f0f0f0f-1111-2222-3333-777777777777', group='db-rg')]
    result = disc.discover(scope(resource_groups=['web-rg']), listing, {rid('enrolled'): VM2})
    with pytest.raises(ValueError):
        disc.import_plan(result, selected)


def test_import_plan_requires_a_discovery():
    with pytest.raises(ValueError):
        disc.import_plan({'candidates': ()}, [rid('web1')])


@pytest.mark.parametrize('kwargs', [
    {'name': 'Prod'}, {'name': ''}, {'name': 'x' * 81}, {'name': None},
    {'resource_groups': []}, {'resource_groups': 'web-rg'}, {'resource_groups': ['bad/rg']},
    {'resource_groups': ['rg.']}, {'resource_groups': [None]}, {'resource_groups': ['g'] * 65},
    {'regions': ['east us']}, {'regions': ['e']}, {'regions': []},
    {'tags': {}}, {'tags': {'': 'x'}}, {'tags': {'a': 1}}, {'tags': {'a': 'x', 'A': 'y'}},
    {'tags': ['a']}, {'tags': (('a',),)}, {'tags': {'a': 'v' * 257}},
])
def test_invalid_scopes_are_refused(kwargs):
    with pytest.raises(ValueError):
        scope(**kwargs)


@pytest.mark.parametrize('tenant, sub', [('x', SUB), (TENANT, 'x'), (None, SUB), (TENANT, 7)])
def test_scope_requires_tenant_and_subscription_guids(tenant, sub):
    with pytest.raises(ValueError):
        disc.Scope(name='prod', tenant_id=tenant, subscription_id=sub)


def test_scope_canonicalises_and_survives_replace():
    import dataclasses
    original = disc.Scope(name='prod', tenant_id=TENANT.upper(), subscription_id=SUB.upper(),
                          resource_groups=['Web-RG'], regions=['EastUS'], tags={'Env': 'prod'})
    assert (original.tenant_id, original.subscription_id) == (TENANT, SUB)
    assert original.resource_groups == frozenset({'web-rg'}) and original.regions == frozenset({'eastus'})
    assert original.tags == (('env', 'prod'),)
    assert dataclasses.replace(original, name='prod2').tags == original.tags


@pytest.mark.parametrize('enrolled', [
    None, [], {rid('web1', sub=OTHER_SUB): VM1}, {rid('web1'): 'nope'}, {'garbage': VM1},
    {rid('web1'): VM1, rid('web2'): VM1}, {rid('web1'): VM1, rid('WEB1'): VM2},
])
def test_invalid_enrolled_maps_are_refused(enrolled):
    with pytest.raises(ValueError):
        disc.discover(scope(), [], enrolled)


@pytest.mark.parametrize('vms, complete', [(None, False), ('x', False), ({}, False), ([], 'yes'), ([], 1)])
def test_invalid_listing_arguments_are_refused(vms, complete):
    with pytest.raises(ValueError):
        disc.discover(scope(), vms, {}, complete=complete)


def test_listing_size_is_bounded():
    with pytest.raises(ValueError):
        disc.discover(scope(), [None] * (disc.MAX_VMS + 1), {})
    with pytest.raises(ValueError):
        disc.discover({'name': 'x'}, [], {})


def test_null_tags_are_treated_as_empty():
    item = vm('web1', VM1)
    item['tags'] = None
    assert statuses(disc.discover(scope(), [item], {})) == {'web1': disc.NEW}
    assert disc.discover(scope(tags={'env': 'prod'}), [item], {}).out_of_scope == ((disc.TAG_MISMATCH, 1),)


def test_nothing_imports_the_module_yet():
    root = pathlib.Path(disc.__file__).resolve().parents[1]
    users = [path for path in (root / 'app').rglob('*.py')
             if path.name != 'transport_azure_discovery.py' and 'transport_azure_discovery' in path.read_text()]
    assert users == []


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(disc.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or '')
    assert imported <= {'re', 'dataclasses', 'app.transport_azure_run_command'}
