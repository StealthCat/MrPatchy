"""agent.inventory() uses the bridge's one rpm/dpkg detection and rpm_support loader (Refs #190)."""
import ast
from pathlib import Path
from types import SimpleNamespace

import target.agent as agent
import target.bridge as bridge

ROOT = Path(__file__).resolve().parents[1]
REBOOT = {'required': False, 'packages': [], 'packages_truncated': False}


def test_inventory_follows_bridge_rpm_detection(monkeypatch):
    # The dpkg status file may exist on the test host; only the bridge decides.
    monkeypatch.setattr(agent, 'reboot_state', lambda: REBOOT)
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: True)
    monkeypatch.setattr(bridge, 'ssh_posture', lambda: {'settings':{}})
    monkeypatch.setattr(bridge, 'mac_posture', lambda: {'version':1})
    module = SimpleNamespace(local_inventory=lambda: {'package_manager': 'rpm', 'rpm_packages': []})
    monkeypatch.setattr(bridge, 'rpm_module', lambda: module)
    microcode = {'vendor': 'AMD', 'logical_cpus': 2, 'revision': '0x1234'}
    monkeypatch.setattr(agent, 'inventory_microcode', lambda: {'cpu_microcode': microcode})
    checks = {'accounts': {'version': 1, 'collected_at': 123}}
    monkeypatch.setattr(agent, 'inventory_posture_checks', lambda bridge: checks)
    assert agent.inventory() == {'cpu_microcode': microcode, 'package_manager': 'rpm', 'rpm_packages': [], 'reboot': REBOOT, 'ssh_posture': {'settings':{}}, 'mac_posture': {'version':1}, 'posture_checks': checks}


def test_inventory_rpm_branch_uses_bridge_loader_not_its_own(monkeypatch):
    monkeypatch.setattr(agent, 'reboot_state', lambda: REBOOT)
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: True)
    calls = []
    monkeypatch.setattr(bridge, 'rpm_module', lambda: calls.append(1) or SimpleNamespace(local_inventory=lambda: {}))
    agent.inventory()
    assert calls == [1]


def _function(path, name):
    tree = ast.parse((ROOT / path).read_text())
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


def test_inventory_has_no_private_backend_check_or_path_insert():
    source = ast.unparse(_function('target/agent.py', 'inventory'))
    assert '/var/lib/dpkg/status' not in source.split("'status': read(")[0]
    assert 'sys.path' not in source
    assert 'import rpm_support' not in source and 'from rpm_support' not in source
    assert 'from target.rpm_support' not in source


def test_bridge_keeps_the_one_backend_check():
    source = (ROOT / 'target/bridge.py').read_text() + (ROOT / 'target/agent.py').read_text()
    assert source.count("Path('/var/lib/dpkg/status').exists()") == 1
