"""Dispatch drift guard parses source only; it never imports target helpers."""
import ast
from pathlib import Path

import pytest

from app import transport_capabilities as tc

ROOT = Path(__file__).resolve().parents[1]


def dispatched_actions(source):
    tree = ast.parse(source)
    handle = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'handle')
    actions = set()
    for node in ast.walk(handle):
        if not isinstance(node, ast.Compare) or not isinstance(node.left, ast.Name) or node.left.id != 'action':
            continue
        assert len(node.ops) == 1, 'Review changed bridge dispatch syntax'
        right = node.comparators[0]
        if isinstance(node.ops[0], ast.Eq):
            assert isinstance(right, ast.Constant) and isinstance(right.value, str)
            actions.add(right.value)
        elif isinstance(node.ops[0], ast.In):
            assert isinstance(right, (ast.Tuple, ast.List, ast.Set))
            assert all(isinstance(item, ast.Constant) and isinstance(item.value, str) for item in right.elts)
            actions.update(item.value for item in right.elts)
        else:
            raise AssertionError('Review changed bridge dispatch syntax')
    return actions


def test_matrix_covers_every_dispatched_action_and_no_extra():
    actions = dispatched_actions((ROOT / 'target/bridge.py').read_text())
    assert actions == set(tc.CAPABILITIES)


def test_extractor_includes_nested_release_aliases_and_membership_dispatch():
    source = '''def handle(req):
    action = req.get('action')
    if action.startswith('release-'):
        if action == 'release-start': return 1
    if action in ('snapshot', 'events'): return 2
    if action == 'verify': return 3
    raise ValueError('Unsupported action')
'''
    assert dispatched_actions(source) == {'release-start', 'snapshot', 'events', 'verify'}


@pytest.mark.parametrize('transport', tc.TRANSPORTS)
def test_each_action_has_explicit_transport_decisions(transport):
    for action, entry in tc.CAPABILITIES.items():
        assert set(entry.transports) == set(tc.TRANSPORTS)
        assert type(entry.transports[transport]) is bool
        assert tc.is_supported(transport, action) == (
            (True, 'supported') if transport == 'ssh' else (False, 'adapter_not_implemented')
        )
        assert entry.category in tc.CATEGORIES
        assert type(entry.mutates_host) is bool
        assert entry.payload_class in tc.PAYLOAD_CLASSES


@pytest.mark.parametrize('transport,action,reason', [
    ('unknown', 'patch', 'unknown_transport'),
    ('ssh', 'unknown', 'unknown_action'),
    ('ssh', 'reboot', 'unknown_action'),  # no free-standing reboot action in the bridge
    ('aws_ssm', 'release-anything', 'unknown_action'),
    ('SSH', 'patch', 'unknown_transport'),
    ('ssh', 'Patch', 'unknown_action'),
    (None, 'patch', 'unknown_transport'),
    ([], 'patch', 'unknown_transport'),
    ({}, 'patch', 'unknown_transport'),
    ('ssh', None, 'unknown_action'),
    ('ssh', [], 'unknown_action'),
    ('ssh', {}, 'unknown_action'),
])
def test_unknown_or_invalid_input_fails_closed_without_echo(transport, action, reason):
    assert tc.is_supported(transport, action) == (False, reason)


@pytest.mark.parametrize('action', [
    'patch', 'protected-patch', 'repository', 'key', 'repair', 'deploy', 'ack',
    'authorized-keys', 'observability', 'spool-config', 'release-start',
    'release-rollback', 'release-verify', 'release-continue', 'complete-recovery', 'rollback-patch',
    'repair-publish', 'repair-stage-begin', 'repair-stage-chunk', 'repair-stage-finish',
    'quarantine-apply', 'quarantine-restore', 'process-suspend', 'process-resume',
    'evidence-preserve', 'events', 'snapshot',
])
def test_mutations_include_journals_staging_ack_and_recovery(action):
    assert tc.CAPABILITIES[action].mutates_host
    for transport in ('aws_ssm', 'gcp', 'azure_run_command'):
        assert tc.is_supported(transport, action) == (False, 'adapter_not_implemented')


@pytest.mark.parametrize('action', [
    'ssh-posture', 'account-posture', 'container-workloads', 'inventory', 'health',
    'recovery-status', 'patch-inspect', 'patch-restored', 'release-restored',
    'process-prepare', 'quarantine-prepare', 'evidence-prepare', 'app-probe',
    'security-scan', 'yara-scan',
])
def test_inspection_does_not_claim_a_host_mutation(action):
    assert not tc.CAPABILITIES[action].mutates_host


def test_support_cannot_be_inferred_from_category_mutation_or_another_action():
    for action in ('patch', 'inventory'):
        assert tc.is_supported('ssh', action) == (True, 'supported')
        assert tc.is_supported('gcp', action) == (False, 'adapter_not_implemented')
    assert tc.is_supported('ssh', 'release-new') == (False, 'unknown_action')


def test_inventory_and_deployment_have_bulk_payloads_and_alias_is_preserved():
    for action in ('inventory', 'snapshot', 'deploy', 'evidence-export', 'repair-stage-chunk'):
        assert tc.CAPABILITIES[action].payload_class == 'large'
    assert tc.CAPABILITIES['verify'] == tc.CAPABILITIES['agent-status']


def test_capability_records_and_support_are_immutable():
    with pytest.raises(TypeError):
        tc.CAPABILITIES['patch'] = tc.CAPABILITIES['health']
    with pytest.raises(TypeError):
        tc.CAPABILITIES['patch'].transports['gcp'] = True
    with pytest.raises(AttributeError):
        tc.CAPABILITIES['patch'].mutates_host = False


def test_catalog_is_not_imported_by_runtime_dispatch():
    for path in ('app/ssh.py', 'target/bridge.py'):
        assert 'transport_capabilities' not in (ROOT / path).read_text()



def test_transport_names_are_the_declared_contract():
    assert set(tc.TRANSPORTS) == {'ssh', 'aws_ssm', 'gcp', 'azure_run_command'}


def test_missing_mutating_action_entry_never_inherits_ssh_support(monkeypatch):
    entry = tc.Capability('patch', True, 'medium', {'gcp': False})
    monkeypatch.setattr(tc, 'CAPABILITIES', {'patch': entry})
    assert tc.is_supported('ssh', 'patch') == (False, 'missing_transport_entry')
    assert tc.is_supported('gcp', 'patch') == (False, 'adapter_not_implemented')


@pytest.mark.parametrize('invalid', [1, 'yes', None])
def test_non_boolean_support_does_not_authorize_mutating_action(monkeypatch, invalid):
    entry = tc.Capability('patch', True, 'medium', {'ssh': invalid})
    monkeypatch.setattr(tc, 'CAPABILITIES', {'patch': entry})
    assert tc.is_supported('ssh', 'patch') == (False, 'adapter_not_implemented')
