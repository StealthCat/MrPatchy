"""One bridge loader for the target agent's bounded subprocess helpers (Refs #190).

The collector runs as ``python3 -I /usr/local/lib/mrpatchy/agent.py``, which leaves the
managed library directory off ``sys.path``. Hand-copied ``try: from bridge import ...``
blocks only worked when an earlier call had already added that directory, so these
tests call each helper from a clean isolated interpreter with no prior path setup.
"""
import json
import re
import subprocess
import sys
import textwrap
from pathlib import Path

AGENT = Path(__file__).resolve().parents[1] / 'target' / 'agent.py'

STUB_BRIDGE = '''
calls = []
def bounded(args, **kwargs):
    calls.append(list(args))
    if args[0] == 'dpkg-query' and args[1] == '-W':
        return 'installed 1.2-3 amd64\\n', '', 0
    if args[0] == 'dpkg-query' and args[1] == '-S':
        return 'demo: /usr/bin/demo\\n', '', 0
    if args[0] == '/usr/bin/systemctl':
        return SERVICE, '', 0
    raise AssertionError(args)
SERVICE = """Id=demo.service
LoadState=loaded
ActiveState=active
SubState=running
Result=success
ExecMainCode=0
ExecMainStatus=0
MainPID=42
NRestarts=0
InvocationID=0123456789abcdef0123456789abcdef
FragmentPath=/usr/lib/systemd/system/demo.service
UnitFileState=enabled
"""
'''

DRIVER = '''
import importlib.util, json, sys
agent_path, lib = sys.argv[1], sys.argv[2]
assert lib not in sys.path and not any(p.endswith('MrPatchy') for p in sys.path)
spec = importlib.util.spec_from_file_location('agent', agent_path)
agent = importlib.util.module_from_spec(spec); spec.loader.exec_module(agent)
agent.AGENT_LIB = lib
manifest = {'package_manager': 'dpkg', 'package': 'demo', 'version': '1.2-3', 'architecture': 'amd64'}
results = {}
for name, call in (
        ('vendor_identity', lambda: agent.vendor_identity(manifest)),
        ('vendor_owner', lambda: agent.vendor_owner(manifest, '/usr/bin/demo')),
        ('response_service_query', lambda: agent.response_service_query('demo.service', 3)['ActiveState'])):
    try:
        results[name] = ['ok', call()]
    except Exception as error:
        results[name] = [type(error).__name__, str(error)]
results['calls'] = len(sys.modules['bridge'].calls) if 'bridge' in sys.modules else 0
print(json.dumps(results))
'''


def run_isolated(tmp_path):
    lib = tmp_path / 'lib'
    lib.mkdir()
    (lib / 'bridge.py').write_text(textwrap.dedent(STUB_BRIDGE))
    result = subprocess.run([sys.executable, '-I', '-c', DRIVER, str(AGENT), str(lib)],
                            cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_bounded_helpers_load_the_bridge_without_prior_path_setup(tmp_path):
    results = run_isolated(tmp_path)
    assert results['vendor_identity'] == ['ok', 'installed 1.2-3 amd64']
    assert results['vendor_owner'] == ['ok', None]
    assert results['response_service_query'] == ['ok', 'active']
    assert results['calls'] == 3


def test_agent_has_no_hand_copied_bridge_import_blocks():
    source = AGENT.read_text()
    assert not re.search(r'from\s+(?:target\.)?bridge\s+import', source)
    # The one loader keeps the isolated-interpreter path handling in a single place.
    assert source.count('try:import bridge as module') == 1
