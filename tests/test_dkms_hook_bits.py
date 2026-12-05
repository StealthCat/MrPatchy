"""DKMS hook executable bits (#1524 increment 5).

dkms 3.0.11 ``run_build_script`` runs ``$dkms_tree/<module>/<version>/{source|build}/<value>`` only when
``[[ -x ${run%% *} ]]`` holds. ``source`` links to ``$source_tree/<module>-<version>`` (``add_module``) and
``build`` is its ``cp -a`` copy (``prepare_build``). Agents report each literal hook path's lstat kind and
execute bit from ``/usr/src/<module>-<version>``, and Startup Files turns them into ``runs`` or
``skipped_not_executable``.
"""
import os
import time

import pytest

from app import dkms_hooks, persistence
from app import startup_inventory as si
from target import agent

ROOT = persistence.DKMS_DIR
FRAMEWORK = persistence.DKMS_FRAMEWORK
SRC = persistence.DKMS_SOURCE_ROOT
SCOPE = ['/etc/crontab', ROOT, SRC]
CONF = SRC + '/acme-1.0/dkms.conf'
TEXT = ('PACKAGE_NAME="acme"\nPACKAGE_VERSION="1.0"\n'
        'POST_ADD="hooks/add.sh"\n'
        'PRE_BUILD="/prep.sh --fast"\n'
        'POST_BUILD="made-by-make.sh"\n'
        "PRE_INSTALL='missing.sh'\n"
        'POST_INSTALL="hooks/post.sh --quiet"\n'
        'POST_REMOVE="linked.sh"\n')


def parsed(text, path, bits=None):
    result = agent.parse_dkms_conf(text.encode())
    if bits is not None:
        result['hook_programs'] = bits
    persistence.validate_dkms(result, path)
    return result


def row(path, text, bits=None):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1,
            'sha256': 'a' * 64, 'dkms': parsed(text, path, bits)}


def inventory(entries):
    inv = {'scope': list(SCOPE), 'state': 'collected', 'entries': entries, 'gaps': [], 'skipped': 0,
           'missing_roots': []}
    persistence.validate(inv)
    return inv


def hooks(view):
    return {h['hook']: h for h in view['modules'][0]['hooks']}


def codes(view):
    return {g['code']: g for g in view['gaps']}


BITS = [{'path': 'hooks/add.sh', 'kind': 'regular', 'executable': True},
        {'path': 'hooks/post.sh', 'kind': 'regular', 'executable': False},
        {'path': 'linked.sh', 'kind': 'symlink', 'executable': None},
        {'path': 'made-by-make.sh', 'kind': 'absent', 'executable': None},
        {'path': 'missing.sh', 'kind': 'absent', 'executable': None},
        {'path': 'prep.sh', 'kind': 'regular', 'executable': True}]


def test_agent_reports_lstat_kind_and_execute_bit_without_following_or_reading(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    src = tmp_path / 'src'
    tree = src / 'acme-1.0'
    (tree / 'hooks').mkdir(parents=True)
    (tree / 'dkms.conf').write_text(TEXT + f'CLEAN="touch {marker}"\n')
    for name, mode in (('hooks/add.sh', 0o700), ('hooks/post.sh', 0o600), ('prep.sh', 0o700)):
        (tree / name).write_text(f'#!/bin/sh\ntouch {marker}\n')
        os.chmod(tree / name, mode)
    (tmp_path / 'outside.sh').write_text('#!/bin/sh\n')
    os.chmod(tmp_path / 'outside.sh', 0o700)
    (tree / 'linked.sh').symlink_to(tmp_path / 'outside.sh')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (ROOT,))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DKMS_SOURCE_ROOT', str(src))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    found = next(r for r in result['entries'] if r['path'] == str(tree / 'dkms.conf'))
    assert found['dkms']['hook_programs'] == BITS
    assert not marker.exists()
    # The controller accepts the agent's report for a module dkms.conf path.
    persistence.validate_dkms(found['dkms'], CONF)


def test_agent_hook_path_extraction_skips_what_it_cannot_resolve_literally():
    lines = [{'line': n, 'text': t} for n, t in enumerate((
        'POST_ADD="a.sh x"', "PRE_BUILD='//b.sh'", 'POST_BUILD=c/d.sh', 'PRE_INSTALL="$(id)"',
        'POST_INSTALL="../up.sh"', 'POST_REMOVE="x/./y.sh"', 'POST_ADD[0]="e*.sh"', 'MAKE[0]="make.sh"',
        'POST_ADD[1]="f.sh"', ' PRE_BUILD="g.sh"', 'POST_BUILD="~/h.sh"', 'PRE_INSTALL=""'), 1)]
    assert agent.dkms_hook_paths(lines) == ['a.sh', 'b.sh', 'c/d.sh', 'g.sh']


def test_agent_hook_paths_are_bounded():
    lines = [{'line': n, 'text': f'POST_ADD="h{n:02d}.sh"'} for n in range(1, 40)]
    assert len(agent.dkms_hook_paths(lines)) == agent.DKMS_HOOK_LIMIT


def test_agent_intermediate_symlink_and_file_components(tmp_path):
    (tmp_path / 'real').mkdir()
    (tmp_path / 'real' / 'x.sh').write_text('')
    (tmp_path / 'link').symlink_to(tmp_path / 'real')
    (tmp_path / 'file').write_text('')
    (tmp_path / 'dir').mkdir()
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        assert agent.dkms_hook_bits(fd, 'link/x.sh')['kind'] == 'symlink'
        assert agent.dkms_hook_bits(fd, 'file/x.sh')['kind'] == 'absent'
        assert agent.dkms_hook_bits(fd, 'dir') == {'path': 'dir', 'kind': 'directory', 'executable': None}
        assert agent.dkms_hook_bits(fd, 'real/x.sh') == {'path': 'real/x.sh', 'kind': 'regular', 'executable': False}
    finally:
        os.close(fd)


@pytest.mark.parametrize('bits', [
    [{'path': '../x', 'kind': 'regular', 'executable': True}],
    [{'path': '/x', 'kind': 'regular', 'executable': True}],
    [{'path': 'x', 'kind': 'regular', 'executable': None}],
    [{'path': 'x', 'kind': 'absent', 'executable': False}],
    [{'path': 'x', 'kind': 'fifo', 'executable': None}],
    [{'path': 'b', 'kind': 'absent', 'executable': None}, {'path': 'a', 'kind': 'absent', 'executable': None}],
    [{'path': 'a', 'kind': 'absent', 'executable': None, 'mode': 493}],
    [{'path': f'h{n:02d}', 'kind': 'absent', 'executable': None} for n in range(17)],
    'x',
])
def test_controller_rejects_malformed_hook_programs(bits):
    with pytest.raises(ValueError):
        parsed(TEXT, CONF, bits)


def test_hook_programs_only_on_a_parsed_module_dkms_conf():
    with pytest.raises(ValueError):
        parsed('POST_ADD=x\n', ROOT + '/acme.conf', [])
    refused = agent.parse_dkms_conf(b'\x00')
    refused['hook_programs'] = []
    with pytest.raises(ValueError):
        persistence.validate_dkms(refused, CONF)


def test_view_marks_hooks_runs_or_skipped_from_the_reported_bits():
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(CONF, TEXT, BITS)]))
    got = hooks(view)
    assert got['POST_ADD']['state'] == 'runs'
    assert got['POST_ADD']['program'] == '/var/lib/dkms/acme/1.0/source/hooks/add.sh'
    # A leading '/' stays under the build directory (build//prep.sh); the copy keeps the source's mode.
    assert got['PRE_BUILD']['state'] == 'runs' and got['PRE_BUILD']['program'] == '/var/lib/dkms/acme/1.0/build//prep.sh'
    assert got['POST_INSTALL']['state'] == 'skipped_not_executable'
    # An absent source hook fails -x; an absent build hook may be created by patches or make.
    assert got['PRE_INSTALL']['state'] == 'skipped_not_executable'
    assert (got['POST_BUILD']['state'], got['POST_BUILD']['reason']) == ('unknown', 'executable_bit_not_observed')
    # -x follows a symlink the agent never resolves.
    assert got['POST_REMOVE']['state'] == 'unknown'
    gaps = codes(view)
    assert gaps['hook_bits_from_source_tree']['blocking'] is False
    assert gaps['hook_executable_bits_not_observed']['blocking'] is True
    assert 'does not collect' not in gaps['hook_executable_bits_not_observed']['detail']
    assert gaps['module_registration_not_observed']['blocking'] is True
    assert not view['complete'] and view['authorizes_response'] is False


def test_view_matches_the_contract_given_the_same_bits():
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(CONF, TEXT, BITS)]))
    tree = '/var/lib/dkms/acme/1.0'
    direct = dkms_hooks.assess(
        paths={FRAMEWORK: {'state': 'file', 'text': ''},
               persistence.DKMS_FRAMEWORK_D: {'state': 'directory', 'entries': {}},
               ROOT: {'state': 'directory', 'entries': {'framework.conf': {}}},
               CONF: {'state': 'file', 'text': TEXT}},
        modules=[{'module': 'acme', 'version': '1.0', 'conf': CONF}],
        executables={f'{tree}/source/hooks/add.sh': True, f'{tree}/build//prep.sh': True,
                     f'{tree}/source/hooks/post.sh': False, f'{tree}/source/missing.sh': False})['modules'][0]
    assert view['modules'][0]['hooks'] == direct['hooks']


def test_all_bits_known_drops_the_blocking_bits_gap():
    text = 'PACKAGE_NAME="acme"\nPACKAGE_VERSION="1.0"\nPOST_INSTALL="hooks/post.sh"\n'
    bits = [{'path': 'hooks/post.sh', 'kind': 'regular', 'executable': True}]
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(CONF, text, bits)]))
    assert hooks(view)['POST_INSTALL']['state'] == 'runs'
    assert 'hook_executable_bits_not_observed' not in codes(view)
    assert 'hook_bits_from_source_tree' in codes(view)


def test_override_values_are_not_mapped_to_the_dkms_conf_bits():
    override = ROOT + '/acme.conf'
    bits = [{'path': 'hooks/post.sh', 'kind': 'regular', 'executable': True}]
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(CONF, TEXT, bits),
                                   row(override, 'POST_INSTALL="hooks/post.sh"\n')]))
    post = hooks(view)['POST_INSTALL']
    assert post['source']['path'] == override and post['state'] == 'unknown'


@pytest.mark.parametrize('framework', ['source_tree=/opt/src\n', 'dkms_tree=/srv/dkms\nsource_tree=/opt/src\n'])
def test_non_default_source_tree_maps_no_bits(framework):
    view = si.dkms_view(inventory([row(FRAMEWORK, framework), row(CONF, TEXT, BITS)]))
    assert all(h['state'] in ('unknown', 'not_configured') for h in hooks(view).values())
    assert 'hook_bits_from_source_tree' not in codes(view)


def test_trailing_slash_source_tree_and_custom_dkms_tree_still_map():
    view = si.dkms_view(inventory([row(FRAMEWORK, 'dkms_tree=/srv/dkms\nsource_tree=/usr/src/\n'),
                                   row(CONF, TEXT, BITS)]))
    got = hooks(view)
    assert got['POST_ADD']['state'] == 'runs' and got['POST_ADD']['program'] == '/srv/dkms/acme/1.0/source/hooks/add.sh'


def test_older_agents_keep_the_not_collected_wording():
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(CONF, TEXT)]))
    assert all(h['state'] in ('unknown', 'not_configured') for h in hooks(view).values())
    assert 'does not collect' in codes(view)['hook_executable_bits_not_observed']['detail']


def test_contract_reports_source_tree():
    base = {persistence.DKMS_FRAMEWORK_D: {'state': 'directory', 'entries': {}}}
    assert dkms_hooks.assess(paths={FRAMEWORK: {'state': 'file', 'text': ''}, **base})['framework']['source_tree'] == '/usr/src'
    assert dkms_hooks.assess(paths={FRAMEWORK: {'state': 'file', 'text': 'source_tree=rel\n'}, **base})['framework']['source_tree'] is None
    assert dkms_hooks.assess(paths={FRAMEWORK: {'state': 'file', 'text': 'x=$(id)\n'}, **base})['framework']['source_tree'] is None
