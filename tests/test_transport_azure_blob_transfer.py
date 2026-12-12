import ast
import hashlib
import itertools
import pathlib

import pytest

from app import transport_azure_blob_transfer as abt
from app import transport_azure_run_command as az
from app import transport_envelope as te

TENANT = '11111111-2222-3333-4444-555555555555'
SUB = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
OTHER_SUB = 'bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee'
VM = f'/subscriptions/{SUB}/resourceGroups/Prod-RG/providers/Microsoft.Compute/virtualMachines/web-01'
VM_ID = '0f0e0d0c-0b0a-0908-0706-050403020100'
TARGET = az.Target(tenant_id=TENANT, subscription_id=SUB, vm_resource_id=VM, vm_id=VM_ID, generation=2)
STORAGE = f'/subscriptions/{SUB}/resourceGroups/Transfer-RG/providers/Microsoft.Storage/storageAccounts/mrpatchyxfer'
NOW = 1000
BODY = b'{"packages":["openssl"]}'
SHA = hashlib.sha256(BODY).hexdigest()


def target(**over):
    args = {'tenant_id': TENANT, 'subscription_id': SUB, 'vm_resource_id': VM, 'vm_id': VM_ID, 'generation': 2}
    args.update(over)
    return az.Target(**args)


def make_request(tgt=TARGET, **over):
    args = {'host_id': 7, 'resource_id': tgt.resource_id, 'generation': tgt.generation, 'agent_version': '1.4',
            'action': 'inventory', 'payload': {'scope': 'packages'}, 'job_id': 9, 'nonce': 'n-1', 'now': NOW,
            'lifetime': 1800}
    args.update(over)
    return te.build_request(**args)


REQUEST = make_request()


def bind(request=REQUEST, tgt=TARGET, **over):
    args = {'account': 'mrpatchyxfer', 'storage_account': STORAGE, 'container': 'mp-transfer', 'region': 'eastus',
            'prefix': 'mp/out', 'direction': abt.DOWNLOAD, 'sha256': SHA, 'size': len(BODY), 'created_at': NOW,
            'lifetime': 600, 'encryption_scope': 'mrpatchyscope'}
    args.update(over)
    return abt.bind_blob(request, tgt, **args)


def blob(binding, **over):
    value = {'account': binding['account'], 'container': binding['container'], 'name': binding['name'],
             'blob_type': 'BlockBlob', 'size': binding['size'], 'server_encrypted': True,
             'encryption_scope': 'mrpatchyscope'}
    value.update(over)
    return value


def storage(**over):
    value = {'id': STORAGE, 'location': 'eastus'}
    value.update(over)
    return value


def verify(binding=None, request=REQUEST, tgt=TARGET, bl=None, st=None, body=BODY, now=NOW + 60):
    binding = binding or bind()
    return abt.verify_blob(binding, request, tgt, blob(binding) if bl is None else bl,
                           storage() if st is None else st, body, now=now)


def test_name_binds_tenant_subscription_vm_generation_job_request_direction_and_digest():
    b = bind()
    assert b['name'] == '/'.join(('mp/out', 'v1', TENANT, SUB, VM_ID, 'g2', '9', REQUEST['binding'],
                                  'download', SHA))
    assert b['storage_account_id'] == STORAGE.lower() and b['region'] == 'eastus'
    assert b['container'] == 'mp-transfer' and b['encryption_scope'] == 'mrpatchyscope'
    assert b['expires_at'] == NOW + 600
    assert bind() == b  # deterministic
    assert len(b['name']) <= 1024  # Azure's blob name limit, even at the longest prefix
    assert len(bind(prefix='/'.join(['a' * 63] * 4))['name']) <= 1024


def test_region_and_storage_account_id_are_canonical_lower_case():
    b = bind(region='EastUS', storage_account=STORAGE.upper().replace('MRPATCHYXFER', 'mrpatchyxfer'))
    assert b['region'] == 'eastus' and b['storage_account_id'] == STORAGE.lower()


@pytest.mark.parametrize('other', [
    target(generation=3),
    target(vm_id='99999999-0b0a-0908-0706-050403020100'),
    target(tenant_id='22222222-2222-3333-4444-555555555555'),
    target(vm_resource_id=VM.replace('web-01', 'web-02')),
    target(subscription_id=OTHER_SUB, vm_resource_id=VM.replace(SUB, OTHER_SUB)),
])
def test_bind_refuses_a_request_built_for_another_target(other):
    with pytest.raises(ValueError, match='not bound to this target'):
        bind(tgt=other)


def test_every_name_component_changes_the_name():
    base = bind()['name']
    variants = [
        bind(request=make_request(job_id=10)), bind(request=make_request(nonce='n-2')),
        bind(direction=abt.UPLOAD), bind(sha256='0' * 64), bind(prefix='mp/other'),
    ]
    for other in (target(generation=3), target(vm_id='99999999-0b0a-0908-0706-050403020100'),
                  target(tenant_id='22222222-2222-3333-4444-555555555555'),
                  target(subscription_id=OTHER_SUB, vm_resource_id=VM.replace(SUB, OTHER_SUB))):
        variants.append(bind(request=make_request(tgt=other), tgt=other))
    names = [v['name'] for v in variants]
    assert base not in names and len(set(names)) == len(names)


@pytest.mark.parametrize('over, message', [
    ({'account': 'MrPatchy'}, 'storage account name'),
    ({'account': 'ab'}, 'storage account name'),
    ({'account': 'a' * 25}, 'storage account name'),
    ({'account': 'mr-patchy'}, 'storage account name'),
    ({'account': None}, 'storage account name'),
    ({'storage_account': 'mrpatchyxfer'}, 'resource ID'),
    ({'storage_account': STORAGE.replace('storageAccounts', 'blobServices')}, 'resource ID'),
    ({'storage_account': STORAGE.replace('mrpatchyxfer', 'otheraccount')}, 'different storage account'),
    ({'storage_account': STORAGE + '/blobServices/default'}, 'resource ID'),
    ({'container': 'Bad_Container'}, 'container'),
    ({'container': 'ab'}, 'container'),
    ({'container': 'a--b'}, 'container'),
    ({'container': '-abc'}, 'container'),
    ({'container': 'abc-'}, 'container'),
    ({'container': 'a' * 64}, 'container'),
    ({'region': 'east us'}, 'region'),
    ({'region': ''}, 'region'),
    ({'region': None}, 'region'),
    ({'encryption_scope': 'bad-scope'}, 'encryption_scope'),
    ({'encryption_scope': 'ab'}, 'encryption_scope'),
    ({'prefix': '../escape'}, 'prefix'),
    ({'prefix': '/abs'}, 'prefix'),
    ({'prefix': 'a//b'}, 'prefix'),
    ({'prefix': 'a/b/c/d/e'}, 'prefix'),
    ({'prefix': ''}, 'prefix'),
    ({'direction': 'both'}, 'direction'),
    ({'sha256': 'ABC'}, 'sha256'),
    ({'sha256': SHA.upper()}, 'sha256'),
    ({'size': -1}, 'size'),
    ({'size': abt.MAX_BLOB_BYTES + 1}, 'size'),
    ({'size': True}, 'size'),
    ({'created_at': -1}, 'created_at'),
    ({'lifetime': 0}, 'lifetime'),
    ({'lifetime': abt.MAX_LIFETIME + 1}, 'lifetime'),
    ({'created_at': NOW + 1500}, 'outlive'),
    ({'lifetime': 1801}, 'outlive'),
])
def test_bind_rejects_invalid_inputs(over, message):
    with pytest.raises(ValueError, match=message):
        bind(**over)


def test_bind_boundaries_are_inclusive():
    assert bind(size=abt.MAX_BLOB_BYTES)['size'] == abt.MAX_BLOB_BYTES
    assert bind(size=0)['size'] == 0
    assert bind(lifetime=1800)['expires_at'] == REQUEST['expires_at']
    assert bind(encryption_scope=None)['encryption_scope'] is None


def test_bind_rejects_unsafe_job_id_missing_binding_and_wrong_target_type():
    with pytest.raises(ValueError, match='job_id'):
        bind(request=make_request(job_id='a/b'))
    with pytest.raises(ValueError, match='binding'):
        bind(request=dict(REQUEST, binding='x'))
    with pytest.raises(ValueError, match='Target'):
        abt.bind_blob(REQUEST, object(), account='mrpatchyxfer', storage_account=STORAGE, container='mp-transfer',
                      region='eastus', prefix='p', direction=abt.UPLOAD, sha256=SHA, size=1, created_at=NOW)
    with pytest.raises(ValueError, match='not bound'):
        bind(request='not a request')


def test_matching_blob_verifies():
    result = verify()
    assert result.ok and result.reason == ''
    assert not result.replay_allowed and not result.transport_switch_allowed


def test_verification_accepts_case_variants_of_azure_identifiers():
    assert verify(st=storage(id=STORAGE.upper().replace('MRPATCHYXFER', 'mrpatchyxfer'), location='EastUS')).ok


def test_blob_without_scope_binding_needs_only_server_encryption():
    b = bind(encryption_scope=None)
    assert verify(binding=b, bl=blob(b, encryption_scope=None)).ok
    assert verify(binding=b, bl=blob(b, encryption_scope='anyscope')).ok
    assert verify(binding=b, bl=blob(b, server_encrypted=False)).reason == 'not_encrypted'


def test_upload_direction_verifies():
    b = bind(direction=abt.UPLOAD)
    assert verify(binding=b).ok


@pytest.mark.parametrize('bl_over, st_over, reason', [
    ({'account': 'otheraccount'}, {}, 'location_mismatch'),
    ({'container': 'other-container'}, {}, 'location_mismatch'),
    ({'name': 'mp/out/v1/other'}, {}, 'location_mismatch'),
    ({}, {'id': STORAGE.replace('Transfer-RG', 'Other-RG')}, 'account_mismatch'),
    ({}, {'id': STORAGE.replace(SUB, OTHER_SUB)}, 'account_mismatch'),
    ({}, {'id': None}, 'account_mismatch'),
    ({}, {'location': 'westeurope'}, 'region_mismatch'),
    ({}, {'location': None}, 'region_mismatch'),
    ({'blob_type': 'AppendBlob'}, {}, 'not_block_blob'),
    ({'blob_type': 'PageBlob'}, {}, 'not_block_blob'),
    ({'blob_type': None}, {}, 'not_block_blob'),
    ({'server_encrypted': False}, {}, 'not_encrypted'),
    ({'server_encrypted': 'true'}, {}, 'not_encrypted'),
    ({'server_encrypted': None}, {}, 'not_encrypted'),
    ({'encryption_scope': 'otherscope'}, {}, 'encryption_scope_mismatch'),
    ({'encryption_scope': None}, {}, 'encryption_scope_mismatch'),
    ({'size': len(BODY) + 1}, {}, 'size_mismatch'),
    ({'size': str(len(BODY))}, {}, 'size_mismatch'),
    ({'size': True}, {}, 'size_mismatch'),
])
def test_blob_and_account_refusals(bl_over, st_over, reason):
    b = bind()
    result = verify(binding=b, bl=blob(b, **bl_over), st=storage(**st_over))
    assert not result.ok and result.reason == reason


@pytest.mark.parametrize('body, reason', [
    (BODY + b'x', 'size_mismatch'),
    (BODY[:-1], 'size_mismatch'),
    (BODY[:-1] + b'!', 'digest_mismatch'),
    ('text', 'size_mismatch'),
    (None, 'size_mismatch'),
])
def test_body_tampering_is_refused(body, reason):
    assert verify(body=body).reason == reason


def test_bytearray_body_verifies():
    assert verify(body=bytearray(BODY)).ok


def test_missing_blob_or_account_is_refused():
    assert verify(bl='missing').reason == 'blob_missing'
    b = bind()
    assert abt.verify_blob(b, REQUEST, TARGET, None, storage(), BODY, now=NOW).reason == 'blob_missing'
    assert abt.verify_blob(b, REQUEST, TARGET, blob(b), None, BODY, now=NOW).reason == 'blob_missing'


def test_expiry_boundary():
    b = bind()
    assert verify(binding=b, now=b['expires_at']).ok
    assert verify(binding=b, now=b['expires_at'] + 1).reason == 'expired'
    assert verify(binding=b, now=True).reason == 'expired'
    assert verify(binding=b, now='1000').reason == 'expired'


def test_binding_edited_to_outlive_its_request_is_refused():
    b = dict(bind(), expires_at=REQUEST['expires_at'] + 10)
    assert verify(binding=b, now=NOW + 60).reason == 'expired'


@pytest.mark.parametrize('other', [
    target(generation=3),
    target(vm_id='99999999-0b0a-0908-0706-050403020100'),
    target(tenant_id='22222222-2222-3333-4444-555555555555'),
    target(subscription_id=OTHER_SUB, vm_resource_id=VM.replace(SUB, OTHER_SUB)),
])
def test_cross_target_verification_is_refused(other):
    assert verify(tgt=other).reason == 'target_mismatch'
    # Even with a request legitimately built for the other target, this binding does not transfer.
    assert verify(request=make_request(tgt=other), tgt=other).reason == 'target_mismatch'


def test_binding_for_another_request_is_refused():
    other = make_request(nonce='n-2')
    assert verify(request=other).reason == 'target_mismatch'
    assert verify(request='nope').reason == 'target_mismatch'
    assert abt.verify_blob(bind(), REQUEST, object(), {}, {}, BODY, now=NOW).reason == 'target_mismatch'


@pytest.mark.parametrize('edit', [
    {'name': 'mp/out/v1/elsewhere'},
    {'prefix': 'mp/other'},
    {'prefix': '../x'},
    {'direction': 'upload'},
    {'direction': 'both'},
    {'sha256': '0' * 64},
    {'account': 'otheraccount'},
    {'account': 'BAD'},
    {'storage_account_id': 'bad'},
    {'container': 'BAD'},
    {'region': 'East US'},
    {'region': 'EastUS'},
    {'encryption_scope': 'bad-scope'},
    {'size': '24'},
    {'expires_at': None},
])
def test_edited_or_malformed_binding_is_refused(edit):
    b = dict(bind(), **edit)
    result = verify(binding=b, bl=blob(bind()))
    assert not result.ok and result.reason == 'binding_invalid'


def test_binding_edited_to_another_storage_account_is_refused():
    b = dict(bind(), storage_account_id=STORAGE.lower().replace('transfer-rg', 'other-rg'))
    assert verify(binding=b, bl=blob(bind())).reason == 'account_mismatch'


@pytest.mark.parametrize('binding', [None, {}, {'version': 2}, 'binding'])
def test_unsupported_binding_version(binding):
    assert abt.verify_blob(binding, REQUEST, TARGET, {}, {}, BODY, now=NOW).reason == 'unsupported_version'


def test_reasons_never_echo_blob_content():
    secret = 'SECRET-CONTENT-7f3a'
    b = bind()
    results = [
        verify(binding=b, bl=blob(b, name=secret)),
        verify(binding=b, bl=blob(b, encryption_scope=secret)),
        verify(binding=b, st=storage(location=secret)),
        verify(binding=b, st=storage(id=secret)),
        verify(binding=b, body=secret.encode()),
    ]
    reasons = {r.reason for r in results}
    assert all(secret not in reason for reason in reasons)
    assert all(reason.replace('_', '').isalpha() for reason in reasons)


def test_no_input_permits_replay_or_ssh_switch():
    b = bind()
    blobs = [blob(b), blob(b, server_encrypted=False), blob(b, size=1), None]
    stores = [storage(), storage(location='westus'), None]
    bodies = [BODY, b'', None]
    times = [NOW, b['expires_at'] + 1]
    for bl, st, body, now in itertools.product(blobs, stores, bodies, times):
        result = abt.verify_blob(b, REQUEST, TARGET, bl, st, body, now=now)
        assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_cleanup_due_after_verification_or_expiry():
    b = bind()
    assert not abt.cleanup_due(b, now=NOW + 60, verified=False)
    assert abt.cleanup_due(b, now=NOW + 60, verified=True)
    assert not abt.cleanup_due(b, now=b['expires_at'], verified=False)
    assert abt.cleanup_due(b, now=b['expires_at'] + 1, verified=False)
    with pytest.raises(ValueError, match='epoch seconds'):
        abt.cleanup_due(b, now='soon', verified=False)
    with pytest.raises(ValueError, match='epoch seconds'):
        abt.cleanup_due(b, now=True, verified=False)


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(abt.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or '').split('.')[0])
            imported.update(f'{node.module}.{alias.name}' for alias in node.names if node.module == 'app')
    assert imported <= {'hashlib', 'hmac', 're', 'dataclasses', 'app', 'app.transport_azure_run_command'}


def test_nothing_imports_the_module_yet():
    root = pathlib.Path(abt.__file__).resolve().parents[1]
    users = [path for path in (root / 'app').rglob('*.py')
             if path.name != 'transport_azure_blob_transfer.py' and 'transport_azure_blob_transfer' in path.read_text()]
    assert users == []
