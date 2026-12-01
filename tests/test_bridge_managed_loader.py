"""The bridge imports deployed helpers (agent, release, rpm_support) through one loader.

`bridge.py` runs as `python3 -I`, which leaves the managed library directory off
sys.path. Before the shared loader, every handler prepended that directory again, so
sys.path grew with each request, and the handle() copies had no `target.` fallback.
"""
import json
from pathlib import Path
import re
import subprocess
import sys
import textwrap

ROOT = Path(__file__).resolve().parents[1]
BRIDGE = ROOT / 'target' / 'bridge.py'
LIB = '/usr/local/lib/mrpatchy'


def _isolated(script, *args):
    result = subprocess.run([sys.executable, '-I', '-c', textwrap.dedent(script), str(BRIDGE), *map(str, args)],
                            capture_output=True, text=True, timeout=60, cwd='/')
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout.splitlines()[-1])


def test_repeated_requests_add_the_library_path_once():
    # Stand-in helpers are registered as already-imported modules, so this runs on any host.
    out = _isolated('''
        import importlib.util, json, sys, types
        agent = types.ModuleType('agent')
        agent.inventory = lambda: {'from': 'agent'}
        agent.pending_events = lambda: {'events': []}
        agent.acknowledge = lambda ids: {'acknowledged': ids}
        release = types.ModuleType('release')
        release.read_state = lambda job: {'job': job}
        sys.modules.update(agent=agent, release=release)
        spec = importlib.util.spec_from_file_location('bridge_under_test', sys.argv[1])
        bridge = importlib.util.module_from_spec(spec); spec.loader.exec_module(bridge)
        results = [bridge.handle({'action': 'inventory'}), bridge.handle({'action': 'events'}),
                   bridge.handle({'action': 'ack', 'ids': [1]}), bridge.handle({'action': 'release-status', 'job_id': 'j'}),
                   bridge.handle({'action': 'inventory'})]
        print(json.dumps({'results': results, 'count': sys.path.count('/usr/local/lib/mrpatchy')}))
    ''')
    assert out['results'] == [{'from': 'agent'}, {'events': []}, {'acknowledged': [1]}, {'job': 'j'}, {'from': 'agent'}]
    assert out['count'] == 1


def test_loader_imports_deployed_helpers_from_the_library_directory(tmp_path):
    lib = tmp_path / 'lib'
    lib.mkdir()
    (lib / 'agent.py').write_text("def inventory():\n    return {'deployed': 'agent'}\n")
    (lib / 'release.py').write_text("def read_state(job):\n    return {'deployed': 'release', 'job': job}\n")
    (lib / 'rpm_support.py').write_text("def source_path(name):\n    return name == '/etc/yum.repos.d/a.repo'\n")
    out = _isolated('''
        import importlib.util, json, sys
        spec = importlib.util.spec_from_file_location('bridge_under_test', sys.argv[1])
        bridge = importlib.util.module_from_spec(spec); spec.loader.exec_module(bridge)
        bridge.LIB = sys.argv[2]
        assert 'agent' not in sys.modules and sys.argv[2] not in sys.path
        print(json.dumps({'inventory': bridge.handle({'action': 'inventory'}),
                          'release': bridge.handle({'action': 'release-status', 'job_id': 'j'}),
                          'rpm': bridge.rpm_module().source_path('/etc/yum.repos.d/a.repo'),
                          'count': sys.path.count(sys.argv[2])}))
    ''', lib)
    assert out == {'inventory': {'deployed': 'agent'}, 'release': {'deployed': 'release', 'job': 'j'},
                   'rpm': True, 'count': 1}


def test_bridge_has_one_managed_import_path():
    source = BRIDGE.read_text()
    assert source.count('sys.path.insert') == 1
    assert re.search(r"^LIB='%s'$" % re.escape(LIB), source, re.M)
    for pattern in (r'^\s+from (agent|release|rpm_support) import', r'^\s+import (agent|release|rpm_support)\b',
                    r'from target(\.\w+)? import'):
        assert not re.search(pattern, source, re.M), pattern
