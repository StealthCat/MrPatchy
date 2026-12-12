import ast
import base64
import hashlib
import json
import pathlib
import shutil
import subprocess

import pytest

from app import transport_azure_run_command as az
from app import transport_azure_run_command_request as rq
from app import transport_envelope as te

TENANT = '11111111-2222-3333-4444-555555555555'
SUB = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
VM = f'/subscriptions/{SUB}/resourceGroups/Prod-RG/providers/Microsoft.Compute/virtualMachines/web-01'
VM_ID = '0f0e0d0c-0b0a-0908-0706-050403020100'
TARGET = az.Target(tenant_id=TENANT, subscription_id=SUB, vm_resource_id=VM, vm_id=VM_ID, generation=2)
NOW = 1000
PAYLOAD = {'packages': ['openssl']}
ROOT = pathlib.Path(rq.__file__).resolve().parents[1]


def make(target=TARGET, **over):
    args = {'host_id': 7, 'resource_id': target.resource_id, 'generation': target.generation, 'agent_version': '1.4',
            'action': 'patch', 'payload': PAYLOAD, 'job_id': 9, 'nonce': 'n-1', 'now': NOW, 'lifetime': 300}
    args.update(over)
    return te.build_request(**args)


def build(request=None, payload=PAYLOAD, target=TARGET, **kw):
    kw.setdefault('location', 'eastus2')
    kw.setdefault('now', NOW)
    return rq.build(target, request if request is not None else make(), payload, **kw)


def decoded(result):
    value = result.body['properties']['protectedParameters'][0]['value']
    return json.loads(base64.b64decode(value, validate=True))


def test_body_has_only_reviewed_fields():
    result = build()
    assert set(result.body) == {'location', 'properties'}
    assert result.body['location'] == 'eastus2'
    props = result.body['properties']
    assert set(props) == {'source', 'parameters', 'protectedParameters', 'asyncExecution',
                          'treatFailureAsDeploymentFailure', 'timeoutInSeconds'}
    assert props['source'] == {'script': rq.WRAPPER}
    assert props['parameters'] == []
    assert [p['name'] for p in props['protectedParameters']] == [rq.PARAMETER]
    assert props['asyncExecution'] is True
    assert props['treatFailureAsDeploymentFailure'] is False
    for forbidden in ('scriptUri', 'commandId', 'runAsUser', 'runAsPassword', 'outputBlobUri', 'errorBlobUri'):
        assert forbidden not in props and forbidden not in props['source']
    assert result.replay_allowed is False and result.transport_switch_allowed is False


def test_bridge_input_wraps_exact_envelope_and_payload():
    request = make()
    data = decoded(build(request))
    assert data == {'action': rq.BRIDGE_ACTION, 'envelope': request, 'payload': PAYLOAD}
    # The bridge sees a distinct action, never the envelope's own action at top level.
    assert data['action'] != request['action']


def test_wrapper_is_pinned():
    assert hashlib.sha256(rq.WRAPPER.encode()).hexdigest() == rq.WRAPPER_SHA256 == rq.wrapper_digest()
    assert rq.WRAPPER.startswith('#!/bin/sh\nset -eu\n')
    assert '/usr/bin/python3 -I /usr/local/lib/mrpatchy/bridge.py' in rq.WRAPPER
    # The only variable the script expands is the fixed parameter.
    assert {part.split('}')[0].split(':')[0] for part in rq.WRAPPER.split('${')[1:]} == {rq.PARAMETER}
    assert rq.WRAPPER.count('$') == 2


@pytest.mark.skipif(not shutil.which('sh') or not shutil.which('base64'), reason='POSIX sh/base64 unavailable')
def test_wrapper_decodes_parameter_exactly(tmp_path):
    # Run the reviewed script with the bridge path swapped for a recorder, to prove the
    # decoded bytes reach stdin unchanged and an empty parameter exits before the bridge.
    recorder = tmp_path / 'rec.sh'
    out = tmp_path / 'stdin'
    recorder.write_text(f'#!/bin/sh\ncat > {out}\n')
    recorder.chmod(0o700)
    script = rq.WRAPPER.replace('/usr/bin/python3 -I /usr/local/lib/mrpatchy/bridge.py', str(recorder))
    script = script.replace('/usr/bin/base64', shutil.which('base64'))
    result = build()
    value = result.body['properties']['protectedParameters'][0]['value']
    done = subprocess.run(['sh', '-c', script], env={rq.PARAMETER: value}, capture_output=True, timeout=10, check=False)
    assert done.returncode == 0
    assert json.loads(out.read_bytes()) == decoded(result)
    out.unlink()
    empty = subprocess.run(['sh', '-c', script], env={}, capture_output=True, timeout=10, check=False)
    assert empty.returncode == 64 and not out.exists()


def test_bridge_does_not_handle_the_action_yet():
    # Until bridge-side envelope verification lands, the bridge rejects the wrapper's
    # input as an unsupported action, so a dispatched body fails closed.
    source = (ROOT / 'target' / 'bridge.py').read_text()
    assert rq.BRIDGE_ACTION not in source
    assert "raise ValueError('Unsupported action')" in source


def test_name_is_deterministic_and_reconcile_accepts_it():
    request = make()
    first, second = build(request), build(request)
    assert first.name == second.name == rq.run_command_name(request)
    assert first.name == 'mrpatchy-' + request['binding'][:40] and len(first.name) == 49
    other = build(make(nonce='n-2'))
    assert other.name != first.name
    assert first.resource_id == f'{TARGET.canonical_vm_resource_id}/runcommands/{first.name}'
    resource = {'id': first.resource_id, 'properties': {'provisioningState': 'Creating'}}
    outcome = az.reconcile(request, resource, None, TARGET, submitted_at=NOW, now=NOW + 5, run_command_name=first.name)
    assert outcome.outcome == az.ACCEPTED
    mismatch = az.reconcile(request, resource, None, TARGET, submitted_at=NOW, now=NOW + 5, run_command_name=other.name)
    assert mismatch.reason == 'run_command_target_mismatch'


def test_timeout_defaults_to_remaining_lifetime_and_is_bounded():
    assert build().body['properties']['timeoutInSeconds'] == 300
    assert build(now=NOW + 100).body['properties']['timeoutInSeconds'] == 200
    assert build(timeout_seconds=60).body['properties']['timeoutInSeconds'] == 60
    assert build(timeout_seconds=300).body['properties']['timeoutInSeconds'] == 300
    for bad in (59, 301, 0, -1, True, 1.5, '120'):
        with pytest.raises(ValueError, match='timeout_seconds'):
            build(timeout_seconds=bad)


@pytest.mark.parametrize('now', [NOW + 241, NOW + 300, NOW + 301, NOW + 10_000])
def test_expired_or_nearly_expired_request_is_refused(now):
    with pytest.raises(ValueError, match='expires too soon'):
        build(now=now)


def test_boundary_of_remaining_lifetime():
    assert build(now=NOW + 240).body['properties']['timeoutInSeconds'] == 60


@pytest.mark.parametrize('now', [True, 1000.0, '1000', None])
def test_now_must_be_integer_seconds(now):
    with pytest.raises(ValueError, match='now'):
        build(now=now)


def test_request_for_another_vm_or_generation_is_refused():
    recreated = az.Target(tenant_id=TENANT, subscription_id=SUB, vm_resource_id=VM,
                          vm_id='99999999-0b0a-0908-0706-050403020100', generation=2)
    with pytest.raises(ValueError, match='not bound to this Azure VM'):
        build(make(target=recreated))
    with pytest.raises(ValueError, match='not bound to this Azure VM'):
        build(make(generation=3))


def test_target_must_be_an_azure_target():
    with pytest.raises(TypeError, match='target'):
        build(target={'resource_id': TARGET.resource_id, 'generation': 2})


@pytest.mark.parametrize('field, value', [
    ('action', 'reboot'), ('job_id', '10'), ('expires_at', NOW + 3000), ('payload_digest', '0' * 64),
    ('host_id', '8'), ('nonce', 'n-9'), ('agent_version', '9.9'),
])
def test_tampered_request_fields_are_refused(field, value):
    request = make()
    request[field] = value
    with pytest.raises(ValueError, match='binding does not match'):
        build(request)


def test_request_without_binding_is_not_an_envelope():
    request = make()
    request.pop('binding')
    with pytest.raises(ValueError, match='not a supported transport envelope'):
        build(request)


@pytest.mark.parametrize('mutate', [
    lambda r: r.update(binding='A' * 64),
    lambda r: r.update(binding=['x']),
    lambda r: r.update(binding='0' * 63),
    lambda r: r.update(binding='0' * 64 + '\n'),
])
def test_malformed_binding_is_refused(mutate):
    request = make()
    mutate(request)
    with pytest.raises(ValueError, match='binding'):
        build(request)


@pytest.mark.parametrize('request_value', [None, [], 'x', {'version': 2}, {'version': te.VERSION}])
def test_malformed_request_is_refused(request_value):
    with pytest.raises(ValueError, match='not a supported transport envelope'):
        rq.build(TARGET, request_value, PAYLOAD, location='eastus', now=NOW)


def rebind(request):
    request['binding'] = te.digest({field: request[field] for field in te.BINDING_FIELDS})
    return request


@pytest.mark.parametrize('extra', [{'extra': 'x'}, {'payload': PAYLOAD}, {'script': 'id'}])
def test_extra_envelope_keys_are_refused_not_forwarded(extra):
    # A key outside the binding would otherwise ride unbound into the bridge input.
    request = dict(make(), **extra)
    with pytest.raises(ValueError, match='not a supported transport envelope'):
        build(request)


@pytest.mark.parametrize('value', [123, None, ['x'], {'a': 1}, 'A' * 64, '0' * 63, '0' * 64 + '\n', True])
def test_self_consistent_malformed_payload_digest_is_refused_without_type_error(value):
    # The binding is a plain SHA-256, so a forger can make it consistent with any digest value.
    request = make()
    request['payload_digest'] = value
    with pytest.raises(ValueError, match='payload digest is malformed'):
        build(rebind(request))


def test_lifetime_longer_than_any_envelope_is_refused():
    request = make()
    request['expires_at'] = NOW + te.MAX_LIFETIME + 1
    with pytest.raises(ValueError, match='lifetime exceeds'):
        build(rebind(request))
    request['expires_at'] = 10 ** 12
    with pytest.raises(ValueError, match='lifetime exceeds'):
        build(rebind(request))


def test_maximum_envelope_lifetime_is_accepted():
    request = make(lifetime=te.MAX_LIFETIME)
    assert build(request).body['properties']['timeoutInSeconds'] == te.MAX_LIFETIME


def test_unhashable_or_non_json_field_is_refused_without_type_error():
    request = make()
    request['nonce'] = float('nan')
    with pytest.raises(ValueError, match='binding is malformed'):
        build(request)


def test_payload_must_match_digest():
    with pytest.raises(ValueError, match='payload does not match'):
        build(payload={'packages': ['openssl', 'curl']})
    with pytest.raises(ValueError):
        build(payload={'x': float('inf')})


@pytest.mark.parametrize('location', ['East US', 'east-us', 'EASTUS', '', 'us', None, 1, 'a' * 41, 'eastus\n'])
def test_location_must_be_a_region_name(location):
    with pytest.raises(ValueError, match='location'):
        build(location=location)


def test_inline_bound_refuses_large_input():
    big = {'blob': 'x' * rq.MAX_INLINE_BYTES}
    with pytest.raises(ValueError, match='inline'):
        build(make(payload=big), payload=big)
    fits = {'blob': 'x' * 1000}
    assert len(build(make(payload=fits), payload=fits).body['properties']['protectedParameters'][0]['value']) \
        <= rq.MAX_INLINE_BYTES


def test_run_command_name_rejects_malformed_binding():
    for bad in (None, {}, {'binding': 'z' * 64}, {'binding': 7}):
        with pytest.raises(ValueError, match='binding'):
            rq.run_command_name(bad)


def test_body_is_fresh_per_call():
    first = build()
    first.body['properties']['source']['script'] = 'rm -rf /'
    assert build().body['properties']['source']['script'] == rq.WRAPPER


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(rq.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or '').split('.')[0])
            imported.update(f'{node.module}.{alias.name}' for alias in node.names if node.module == 'app')
    assert imported <= {'base64', 'hashlib', 'hmac', 'json', 're', 'dataclasses', 'app',
                        'app.transport_envelope', 'app.transport_azure_run_command'}


def test_nothing_imports_the_module_yet():
    users = [path for path in (ROOT / 'app').rglob('*.py')
             if path.name != 'transport_azure_run_command_request.py'
             and 'transport_azure_run_command_request' in path.read_text()]
    assert users == []
