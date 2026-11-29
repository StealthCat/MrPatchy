"""Module dkms.conf files join the DKMS evaluation (#1524 increment 4).

dkms add -m <module> -v <version> uses /usr/src/<module>-<version> as the source tree and sources its
dkms.conf with bash as root, then the /etc/dkms overrides for that module. Agents list /usr/src once and
capture only each top-level directory's dkms.conf. The controller identifies a module only when the
file's literal PACKAGE_NAME and PACKAGE_VERSION name its directory, evaluates the chain with
app/dkms_hooks and keeps registration in the dkms tree and hook executable bits as blocking gaps.
"""
import time

import pytest

from app import dkms_hooks, persistence
from app import startup_inventory as si
from target import agent

ROOT = persistence.DKMS_DIR
FRAMEWORK = persistence.DKMS_FRAMEWORK
SRC = persistence.DKMS_SOURCE_ROOT
SCOPE = ['/etc/crontab', ROOT, SRC]
# Shaped like a /usr/src/<module>-<version>/dkms.conf with one value dkms re-parses (single-quoted ${...}).
ZFS = (
    'BUILT_MODULE_NAME[0]="zfs"\n'
    'PACKAGE_NAME="zfs"\n'
    'PACKAGE_VERSION="2.2.2"\n'
    "PRE_BUILD='configure --with-linux=${kernel_source_dir}'\n"
    'POST_INSTALL="scripts/dkms.postinst -n zfs"\n'
    'AUTOINSTALL="yes"\n'
)
SIMPLE = 'PACKAGE_NAME="acme"\nPACKAGE_VERSION="1.0"\nPOST_INSTALL="hooks/post.sh --quiet"\nMAKE[0]="make -C src"\nCLEAN="make clean"\n'


def report(text, path):
    result = agent.parse_dkms_conf(text.encode())
    persistence.validate_dkms(result, path)
    return result


def row(path, text=None, kind='regular'):
    out = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1}
    if kind == 'symlink':
        out['target'] = '/elsewhere'
    else:
        out['sha256'] = 'a' * 64
    if text is not None:
        out['dkms'] = report(text, path)
    return out


def inventory(entries, scope=SCOPE, missing=(), state='collected', gaps=()):
    inv = {'scope': list(scope), 'state': state, 'entries': entries, 'gaps': list(gaps), 'skipped': len(gaps),
           'missing_roots': list(missing)}
    persistence.validate(inv)
    return inv


def codes(view):
    return {g['code'] for g in view['gaps']}


def test_scope_lists_usr_src_after_etc_dkms_only_without_overlapping_custom_paths():
    scope = agent.validate_custom_paths([])
    assert scope[scope.index(ROOT) + 1] == SRC and SRC not in agent.PERSISTENCE_ROOTS
    for custom in ('/usr/src', '/usr/src/zfs-2.2.2', '/usr'):
        assert SRC not in agent.validate_custom_paths([custom]) or custom == '/usr/src'
        assert agent.validate_custom_paths([custom]).count(SRC) == (1 if custom == SRC else 0)
    assert SRC in persistence.ADDITIVE_BUILTIN_SCOPE
    assert len(agent.validate_custom_paths([])) + 16 <= persistence.MAX_SCOPE


@pytest.mark.parametrize('path,expected', [
    ('/usr/src/zfs-2.2.2/dkms.conf', True), ('/usr/src/nvidia-550.54.14/dkms.conf', True),
    ('/usr/src/v4l2loopback-0.12.7~rc1/dkms.conf', True), ('/usr/src/dkms.conf', False),
    ('/usr/src/.hidden-1/dkms.conf', False), ('/usr/src/zfs-2.2.2/sub/dkms.conf', False),
    ('/usr/src/zfs-2.2.2/Makefile', False), ('/var/lib/dkms/zfs/2.2.2/source/dkms.conf', False)])
def test_agent_and_controller_agree_on_module_conf_paths(path, expected):
    assert agent.dkms_module_conf(path) is expected and persistence.dkms_module_conf(path) is expected
    assert agent.dkms_reads(path) is expected and persistence.dkms_reads(path) is expected


def test_agent_lists_usr_src_once_and_captures_only_dkms_conf(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    src = tmp_path / 'src'
    (src / 'acme-1.0' / 'hooks').mkdir(parents=True)
    (src / 'acme-1.0' / 'dkms.conf').write_text(f'PACKAGE_NAME=acme\nPACKAGE_VERSION=1.0\nPOST_ADD="$(touch {marker})"\n')
    (src / 'acme-1.0' / 'hooks' / 'post.sh').write_text('#!/bin/sh\n')
    (src / 'acme-1.0' / 'hooks' / 'dkms.conf').write_text('PACKAGE_NAME=nested\n')
    (src / 'linux-headers-6.8.0-31').mkdir()
    (src / 'linux-headers-6.8.0-31' / 'Makefile').write_text('all:\n')
    (src / 'outside').mkdir()
    (src / 'outside' / 'dkms.conf').write_text('PACKAGE_NAME=outside\n')
    (src / 'linked-1.0').symlink_to(src / 'outside')
    (src / '.hidden-1.0').mkdir()
    (src / '.hidden-1.0' / 'dkms.conf').write_text('PACKAGE_NAME=hidden\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (ROOT,))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DKMS_SOURCE_ROOT', str(src))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries'] if r['path'].startswith(str(src))}
    assert not marker.exists()
    assert set(rows) == {str(src / 'acme-1.0' / 'dkms.conf'), str(src / 'outside' / 'dkms.conf')}
    assert [line['text'] for line in rows[str(src / 'acme-1.0' / 'dkms.conf')]['dkms']['lines']][:2] == \
        ['PACKAGE_NAME=acme', 'PACKAGE_VERSION=1.0']
    assert any(g.startswith(str(src / 'linked-1.0') + ': Symlinked DKMS source directory') for g in result['gaps'])
    assert str(src) in result['scope']


def test_agent_module_conf_limit_is_a_recorded_gap(tmp_path, monkeypatch):
    src = tmp_path / 'src'
    for n in range(agent.DKMS_SOURCE_LIMIT + 2):
        (src / f'm{n:03d}-1').mkdir(parents=True)
        (src / f'm{n:03d}-1' / 'dkms.conf').write_text('PACKAGE_NAME=m\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (ROOT,))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DKMS_SOURCE_ROOT', str(src))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert sum(r['path'].startswith(str(src)) for r in result['entries']) == agent.DKMS_SOURCE_LIMIT
    assert any('DKMS module configuration limit reached' in g for g in result['gaps'])
    assert result['state'] != 'collected'


def test_missing_usr_src_is_a_missing_root(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (ROOT,))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DKMS_SOURCE_ROOT', str(tmp_path / 'none'))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert str(tmp_path / 'none') in result['missing_roots']


def test_module_chain_is_evaluated_with_its_override():
    conf = SRC + '/acme-1.0/dkms.conf'
    view = si.dkms_view(inventory([row(FRAMEWORK, 'dkms_tree=/srv/dkms\n'), row(conf, SIMPLE),
                                   row(ROOT + '/acme.conf', 'POST_INSTALL="hooks/override.sh"\n')]))
    assert view['modules_collected'] and view['module_count'] == 1
    module = view['modules'][0]
    assert (module['module'], module['version'], module['identity']) == ('acme', '1.0', 'resolved')
    assert [f['path'] for f in module['sourced_files']] == [conf, ROOT + '/acme.conf']
    hooks = {h['hook']: h for h in module['hooks']}
    post = hooks['POST_INSTALL']
    assert post['program'] == '/srv/dkms/acme/1.0/source/hooks/override.sh'
    assert post['source'] == {'path': ROOT + '/acme.conf', 'line': 1}
    # The executable bit is not collected, so the hook is neither "runs" nor "skipped".
    assert post['state'] == 'unknown' and post['reason'] == 'executable_bit_not_observed'
    assert hooks['PRE_BUILD']['state'] == 'not_configured'
    assert module['make']['make_candidates'][0]['command'] == 'make -C src' and module['make']['clean'] == 'make clean'
    assert {'module_registration_not_observed', 'hook_executable_bits_not_observed'} <= codes(view)
    assert 'module_dkms_conf_not_collected' not in codes(view)
    assert not view['complete'] and view['authorizes_response'] is False


def test_module_view_matches_the_contract_on_the_original_text():
    conf = SRC + '/zfs-2.2.2/dkms.conf'
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(conf, ZFS)]))
    direct = dkms_hooks.assess(paths={FRAMEWORK: {'state': 'file', 'text': ''},
                                      persistence.DKMS_FRAMEWORK_D: {'state': 'directory', 'entries': {}},
                                      ROOT: {'state': 'directory', 'entries': {'framework.conf': {}}},
                                      conf: {'state': 'file', 'text': ZFS}},
                               modules=[{'module': 'zfs', 'version': '2.2.2', 'conf': conf}])['modules'][0]
    module = view['modules'][0]
    assert module['hooks'] == direct['hooks'] and module['make'] == direct['make']
    hooks = {h['hook']: h for h in module['hooks']}
    # dkms re-parses the single-quoted ${kernel_source_dir} in double quotes: unknown, never a guessed program.
    assert hooks['PRE_BUILD']['state'] == 'unknown' and hooks['PRE_BUILD']['reason'] == 'reinterpreted_value'
    assert hooks['POST_INSTALL']['argv'] == ['/var/lib/dkms/zfs/2.2.2/source/scripts/dkms.postinst', '-n', 'zfs']


@pytest.mark.parametrize('text', ['PACKAGE_NAME=acme\n', 'PACKAGE_NAME=acme\nPACKAGE_VERSION=2.0\n',
                                  'PACKAGE_NAME="$(id -un)"\nPACKAGE_VERSION=1.0\n', 'POST_ADD=x\n'])
def test_unresolved_identity_is_a_blocking_gap_and_never_evaluated(text):
    conf = SRC + '/acme-1.0/dkms.conf'
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(conf, text)]))
    module = view['modules'][0]
    assert module['identity'] == 'unresolved' and 'hooks' not in module
    assert any(g['code'] == 'module_identity_unresolved' and g['path'] == conf and g['blocking'] for g in view['gaps'])


def test_shell_code_in_dkms_conf_makes_hooks_unknown():
    conf = SRC + '/acme-1.0/dkms.conf'
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(conf, SIMPLE + 'if true; then POST_BUILD=x; fi\n')]))
    module = view['modules'][0]
    assert module['identity'] == 'resolved' and not module['complete']
    assert all(h['state'] == 'unknown' and h['reason'] == 'conf_not_understood' for h in module['hooks'])
    assert module['sourced_files'][0]['only_literal_assignments'] is False


def test_symlinked_or_withheld_module_conf_is_not_evaluated():
    conf = SRC + '/acme-1.0/dkms.conf'
    linked = si.dkms_view(inventory([row(FRAMEWORK, ''), row(conf, kind='symlink')]))
    assert linked['modules'][0]['state'] == 'unreadable'
    assert any(g['code'] == 'symlink_not_followed' and g['path'] == conf for g in linked['gaps'])
    withheld = si.dkms_view(inventory([row(FRAMEWORK, ''), row(conf, SIMPLE + 'KBUILD_SIGN_PIN=1234\n')]))
    assert any(g['code'] == 'lines_withheld' and g['path'] == conf for g in withheld['gaps'])
    assert not withheld['complete']


def test_older_agents_keep_the_not_collected_gap():
    view = si.dkms_view(inventory([row(FRAMEWORK, '')], scope=['/etc/crontab', ROOT]))
    assert view['modules'] == [] and not view['modules_collected']
    assert 'module_dkms_conf_not_collected' in codes(view)


def test_incomplete_source_listing_is_a_blocking_gap():
    view = si.dkms_view(inventory([row(FRAMEWORK, '')], state='incomplete', gaps=[SRC + ': PermissionError']))
    assert any(g['code'] == 'source_listing_incomplete' and g['blocking'] for g in view['gaps'])
    absent = si.dkms_view(inventory([row(FRAMEWORK, '')], missing=[SRC]))
    assert absent['modules'] == [] and 'source_listing_incomplete' not in codes(absent)


def test_comparison_lists_usr_src_as_newly_in_scope():
    before = inventory([row('/etc/crontab')], scope=['/etc/crontab', ROOT])
    after = inventory([row('/etc/crontab'), row(SRC + '/acme-1.0/dkms.conf', SIMPLE)])
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['newly_in_scope'] == [SRC]
    assert comparison['changes'] == []


def test_mechanism_and_catalog_labels():
    assert si.mechanism(SRC + '/acme-1.0/dkms.conf') == ('dkms_modules', 'DKMS module configuration')
    gap = next(g for g in si.GAPS if g.startswith('DKMS:'))
    assert '/usr/src/<module>-<version>/dkms.conf' in gap and 'never complete' in gap


@pytest.mark.parametrize('custom', [None, 'root', 'inside'])
def test_saved_custom_usr_src_is_walked_once_and_the_inventory_validates(tmp_path, monkeypatch, custom):
    # Review of eaf9a23: a saved custom path equal to /usr/src kept the same string in scope, so the
    # targeted listing and the custom walk both emitted each dkms.conf and the controller rejected the duplicate.
    src = tmp_path / 'src'
    (src / 'module-1').mkdir(parents=True)
    (src / 'module-1' / 'dkms.conf').write_text('PACKAGE_NAME=module\nPACKAGE_VERSION=1\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (ROOT,))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DKMS_SOURCE_ROOT', str(src))
    paths = {None: [], 'root': [str(src)], 'inside': [str(src / 'module-1')]}[custom]
    result = agent.persistence_inventory(time.monotonic() + 5, custom_paths=paths, cron_jobs=True)
    conf = str(src / 'module-1' / 'dkms.conf')
    assert [r['path'] for r in result['entries']].count(conf) == 1
    assert result['scope'].count(str(src)) == (0 if custom == 'inside' else 1)
    # The controller validator rejects duplicate rows; rewrite the tmp prefix to the real root first.
    def real(p):
        return p.replace(str(src), SRC)
    for r in result['entries']:
        r['path'] = real(r['path'])
    result['scope'] = [real(p) for p in result['scope']]
    result['missing_roots'] = [real(p) for p in result['missing_roots']]
    persistence.validate(result)


def test_custom_scope_inside_usr_src_keeps_captured_modules_with_a_coverage_gap():
    # Review of eaf9a23: a saved custom /usr/src/module-1 captured and reduced the file, but the view
    # dropped it and reported an older-agent gap.
    conf = SRC + '/module-1/dkms.conf'
    view = si.dkms_view(inventory([row(FRAMEWORK, ''), row(conf, 'PACKAGE_NAME=module\nPACKAGE_VERSION=1\nPOST_ADD=a.sh\n')],
                                  scope=['/etc/crontab', ROOT, SRC + '/module-1']))
    assert view['modules_collected'] and [m['path'] for m in view['modules']] == [conf]
    assert view['modules'][0]['identity'] == 'resolved'
    gap = next(g for g in view['gaps'] if g['code'] == 'module_scope_custom')
    assert gap['blocking'] and gap['paths'] == [SRC + '/module-1']
    assert 'module_dkms_conf_not_collected' not in codes(view) and not view['complete']
    ancestor = si.dkms_view(inventory([row(FRAMEWORK, ''), row(conf, 'PACKAGE_NAME=module\nPACKAGE_VERSION=1\n')],
                                      scope=['/etc/crontab', ROOT, '/usr']))
    assert [m['path'] for m in ancestor['modules']] == [conf] and 'module_scope_custom' in codes(ancestor)
