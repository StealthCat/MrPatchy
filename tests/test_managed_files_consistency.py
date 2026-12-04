"""Single-definition guard for the managed agent file list and drop-in path (#190).

``target/bridge.py`` owns ``AGENT_FILES`` and ``AGENT_DROPIN``. Every other module,
including the collector, the bridge's own patch evidence and observability action, and
the controller's worker, SSH deployment, agent maintenance and API, reads those
constants instead of writing its own copy. A path changed in only one copy would
silently leave a file unverified or unrepairable.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DROPIN = '/etc/systemd/system/mrpatchy-agent.service.d/observability.conf'
FILES = ('/usr/local/lib/mrpatchy/rpm_support.py', '/usr/local/lib/mrpatchy/release.py',
         '/usr/local/lib/mrpatchy/agent.py', '/usr/local/lib/mrpatchy/bridge.py',
         '/etc/systemd/system/mrpatchy-agent.service', '/etc/sudoers.d/mrpatchy',
         '/opt/drpatch/.ssh/authorized_keys')
SOURCES = ('target/agent.py', 'target/bridge.py', 'app/worker.py', 'app/ssh.py',
           'app/agent_maintenance.py', 'app/main.py')


def _literal(path, name):
    tree = ast.parse((ROOT / path).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found in {path}')


class ManagedFilesSingleDefinition(unittest.TestCase):
    def test_bridge_owns_the_list_and_drop_in(self):
        self.assertEqual(_literal('target/bridge.py', 'AGENT_FILES'), FILES)
        self.assertEqual(_literal('target/bridge.py', 'AGENT_DROPIN'), DROPIN)

    def test_no_module_writes_its_own_copy(self):
        for path in SOURCES:
            text = (ROOT / path).read_text()
            expected = 1 if path == 'target/bridge.py' else 0
            self.assertEqual(text.count(DROPIN), expected, path)
            self.assertEqual(text.count("'observability.conf'"), 0, path)
            # Each list entry may still be named for its own purpose (unit text, trust
            # paths), but the full list is written out only once.
            self.assertEqual(text.count("'/usr/local/lib/mrpatchy/rpm_support.py','/usr/local/lib/mrpatchy/release.py'"), expected, path)
        agent = (ROOT / 'target/agent.py').read_text()
        self.assertNotIn('MANAGED =', agent)
        self.assertNotIn('MANAGED_DROPIN', agent)

    def test_runtime_constants_are_the_bridge_objects(self):
        from app import agent_maintenance, worker
        from target import bridge
        self.assertIs(worker.AGENT_FILES, bridge.AGENT_FILES)
        self.assertIs(worker.AGENT_DROPIN, bridge.AGENT_DROPIN)
        self.assertIs(agent_maintenance.OPTIONAL, bridge.AGENT_DROPIN)
        for path in ('app/ssh.py', 'app/main.py'):
            self.assertIn('from target.bridge import', (ROOT / path).read_text(), path)
            self.assertIn('AGENT_DROPIN', (ROOT / path).read_text(), path)

    def test_controller_expected_files_cover_the_managed_list(self):
        from types import SimpleNamespace
        from unittest import mock
        from app import ssh
        host = SimpleNamespace(id='host-1', baseline={DROPIN: 'a' * 64})
        with mock.patch.object(ssh, 'public_key', return_value='ssh-ed25519 AAAA'):
            files = ssh.expected_files(host)
        self.assertEqual(set(files), {*FILES, DROPIN})


if __name__ == '__main__':
    unittest.main()
