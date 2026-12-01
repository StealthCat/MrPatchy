import ast
import json
from pathlib import Path
import shutil
import subprocess
import sys

from app.advisories import ecosystem
from target import bridge, release, rpm_support

TARGET = Path(__file__).resolve().parents[1] / 'target'
SAMPLE = "# comment\n  #ID=fedora\nID='ubuntu'\nVERSION_ID=\"24.04\"\n  NAME = \"Ubuntu\"\n"


def test_parsers_agree_on_quotes_and_comments():
    a = release.os_info(SAMPLE)
    b = rpm_support.os_info(SAMPLE)
    assert a == b == bridge.os_release(SAMPLE)
    assert a['ID'] == 'ubuntu' and a['VERSION_ID'] == '24.04' and a['NAME'] == 'Ubuntu'
    assert '#ID' not in a and '  #ID' not in a


def test_advisory_ecosystem_accepts_single_quoted_values():
    assert ecosystem(SAMPLE) == 'Ubuntu:24.04:LTS'


def test_only_one_matching_quote_pair_is_removed():
    # The former copies ran strip('"').strip("'"), which also removed mismatched or stacked
    # quotes, so a malformed VERSION_ID="12' read as 12 and could match a reviewed release.
    parsed = bridge.os_release('ID="debian\'\nVERSION_ID="12\nNAME=\'"Debian"\'\nEMPTY=""\nBARE=x\n')
    assert parsed == {'ID': '"debian\'', 'VERSION_ID': '"12', 'NAME': '"Debian"', 'EMPTY': '', 'BARE': 'x'}
    assert release.os_info('ID=debian\nVERSION_ID="12\'\n')['VERSION_ID'] != '12'
    assert rpm_support.os_info('ID=fedora\nVERSION_ID="40\'\n')['VERSION_ID'] != '40'


def test_double_quoted_shell_escapes_are_undone():
    parsed = bridge.os_release('PRETTY_NAME="Debian \\"bookworm\\" \\$HOME \\`x\\` a\\\\b"\n'
                               "SINGLE='keep \\\"this\\\"'\n")
    assert parsed['PRETTY_NAME'] == 'Debian "bookworm" $HOME `x` a\\b'
    assert parsed['SINGLE'] == 'keep \\"this\\"'


def test_later_assignment_wins_and_lines_without_equals_are_skipped():
    assert bridge.os_release('ID=debian\nnoise\n\nID=ubuntu\n') == {'ID': 'ubuntu'}


def test_release_transition_reads_through_the_shared_parser():
    inventory = {'os': 'ID="debian"\nVERSION_ID="12"\n', 'status': '', 'files': {}}
    assert release.transition(inventory)['suite'] == 'trixie'
    inventory['os'] = 'ID="debian"\nVERSION_ID="12\'\n'
    try:
        release.transition(inventory)
    except ValueError as error:
        assert 'No supported adjacent stable release path' in str(error)
    else:
        raise AssertionError('a mismatched quote must not select a release path')


def test_target_helpers_define_no_private_os_release_parser():
    # One reader lives in bridge.py; release.py and rpm_support.py delegate to it.
    for name in ('release.py', 'rpm_support.py', 'agent.py'):
        source = (TARGET / name).read_text()
        assert ".strip('\"').strip(\"'\")" not in source, name
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.FunctionDef) and node.name in ('os_info', 'os_release'):
                body = [item for item in node.body if not isinstance(item, ast.Expr)]
                assert len(body) == 1 and isinstance(body[0], ast.Return), (name, node.name)
                assert 'os_release' in ast.unparse(body[0]), (name, node.name)


def test_package_import_does_not_widen_sys_path():
    # The controller imports target.release / target.rpm_support; it must not gain /usr/local/lib/mrpatchy.
    before = list(sys.path)
    assert release.bridge() is bridge and release._bridge_module() is bridge and rpm_support._bridge() is bridge
    assert sys.path == before


def test_deployed_helpers_find_the_shared_reader(tmp_path):
    # On a managed host the helpers live side by side in /usr/local/lib/mrpatchy and are not a package.
    lib = tmp_path / 'lib'
    lib.mkdir()
    for name in ('bridge.py', 'release.py', 'rpm_support.py'):
        shutil.copy(TARGET / name, lib / name)
    script = ("import sys,json;lib=sys.argv[1];g={'__name__':'release','__file__':lib+'/release.py'};"
              "exec(compile(open(lib+'/release.py').read(),lib+'/release.py','exec'),g);g['LIB']=__import__('pathlib').Path(lib);"
              "text='ID=\"fedora\"\\nVERSION_ID=\"40\\'\\n';a=g['os_info'](text);"
              "import rpm_support;b=rpm_support.os_info(text);"
              "print(json.dumps([a,b,rpm_support._bridge().__file__]))")
    result = subprocess.run([sys.executable, '-I', '-c', script, str(lib)], cwd=tmp_path,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    a, b, origin = json.loads(result.stdout)
    assert a == b == {'ID': 'fedora', 'VERSION_ID': '"40\''}
    assert Path(origin) == lib / 'bridge.py'
