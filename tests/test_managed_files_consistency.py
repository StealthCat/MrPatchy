"""Drift guard for the managed agent file list and drop-in path (Refs #190).

The list and the observability drop-in path are written out in several modules
that must agree; a path changed in only one copy would silently leave a file
unverified or unrepairable.
"""
import ast
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DROPIN = '/etc/systemd/system/mrpatchy-agent.service.d/observability.conf'


def _literal(path, name):
    tree = ast.parse((ROOT / path).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return ast.literal_eval(node.value)
    raise AssertionError(f'{name} not found in {path}')


class ManagedFilesConsistency(unittest.TestCase):
    def test_bridge_files_match_agent_managed_list(self):
        self.assertEqual(list(_literal('target/bridge.py', 'AGENT_FILES')),
                         list(_literal('target/agent.py', 'MANAGED')))

    def test_dropin_path_agrees_everywhere(self):
        self.assertEqual(_literal('target/bridge.py', 'AGENT_DROPIN'), DROPIN)
        self.assertEqual(_literal('app/agent_maintenance.py', 'OPTIONAL'), DROPIN)
        self.assertEqual(_literal('target/agent.py', 'MANAGED_DROPIN'), DROPIN)
        for path in ('target/agent.py', 'app/ssh.py', 'app/main.py'):
            self.assertIn(DROPIN, (ROOT / path).read_text(), path)

    def test_agent_and_worker_name_the_dropin_once(self):
        # The collector loop and the worker's repair check use the named constant.
        self.assertEqual((ROOT / 'target/agent.py').read_text().count(DROPIN), 1)
        self.assertNotIn(DROPIN, (ROOT / 'app/worker.py').read_text())
        self.assertIn('MANAGED_DROPIN', (ROOT / 'app/worker.py').read_text())


if __name__ == '__main__':
    unittest.main()
