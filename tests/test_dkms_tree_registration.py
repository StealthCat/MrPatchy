"""dkms tree registration (#1524 increment 6).

dkms 3.0.11 treats ``<module>/<version>`` as added when ``$dkms_tree/<module>/<version>`` is a directory whose
``source`` is a symlink or directory (``is_module_added``); ``add_module`` links ``source`` to
``$source_tree/<module>-<version>``. ``module_status_built`` treats ``<kernel>/<arch>`` (kernel matching
``+([0-9]).*``) as built when it holds ``module``, and ``_is_module_installed`` needs the
``kernel-<kernel>-<arch>`` link that ``dkms_install`` creates as ``<version>/<kernel>/<arch>``. Agents list the
default tree with lstat and readlink only, and Startup Files marks each captured module as added or not.
"""
import copy
import os
import time

import pytest

from app import persistence
from app import startup_inventory as si
from target import agent

ROOT = persistence.DKMS_DIR
SRC = persistence.DKMS_SOURCE_ROOT
SCOPE = ['/etc/crontab', ROOT, SRC]
CONF = SRC + '/acme-1.0/dkms.conf'
OTHER = SRC + '/beta-2.1/dkms.conf'
TEXT = 'PACKAGE_NAME="acme"\nPACKAGE_VERSION="1.0"\nPOST_ADD="add.sh"\n'
BETA = 'PACKAGE_NAME="beta"\nPACKAGE_VERSION="2.1"\n'


def row(path, text):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1,
            'sha256': 'a' * 64, 'dkms': agent.parse_dkms_conf(text.encode())}


def registration(module='acme', version='1.0', source='link', target=None, kernels=()):
    if source == 'link' and target is None:
        target = f'{SRC}/{module}-{version}'
    return {'module': module, 'version': version, 'source': source, 'target': target if source == 'link' else None,
            'kernels': list(kernels)}


def kernel(name='6.8.0-31-generic', arch='x86_64', built=True, installed=True):
    return {'kernel': name, 'arch': arch, 'built': built, 'installed': installed}


def inventory(tree=None, entries=None):
    inv = {'scope': list(SCOPE), 'state': 'collected', 'entries': entries or [row(CONF, TEXT), row(OTHER, BETA)],
           'gaps': [], 'skipped': 0, 'missing_roots': []}
    if tree is not None:
        inv['dkms_tree'] = tree
    persistence.validate(inv)
    return inv


def tree(*modules, state='listed', truncated=False, skipped=0):
    return {'state': state, 'truncated': truncated, 'skipped': skipped, 'modules': list(modules)}


def view(inv):
    return si.dkms_view(inv)


def modules(result):
    return {m['path']: m for m in result['modules']}


def codes(result):
    return {g['code']: g for g in result['gaps']}


# ---- agent -------------------------------------------------------------------------------------------------

def make_tree(base, marker):
    """A dkms 3.0.11 tree as add/build/install leave it, plus the shapes dkms ignores or does not resolve."""
    acme = base / 'acme'
    (acme / '1.0' / 'build').mkdir(parents=True)
    (acme / '1.0' / 'source').symlink_to(f'{SRC}/acme-1.0')
    (acme / '1.0' / '6.8.0-31-generic' / 'x86_64' / 'module').mkdir(parents=True)
    (acme / '1.0' / '6.8.0-31-generic' / 'x86_64' / 'module' / 'acme.ko.zst').write_text(f'touch {marker}')
    (acme / '1.0' / '6.8.0-40-generic' / 'x86_64' / 'log').mkdir(parents=True)
    (acme / '1.0' / '6.9.1' / 'aarch64' / 'module').mkdir(parents=True)
    (acme / 'kernel-6.8.0-31-generic-x86_64').symlink_to('1.0/6.8.0-31-generic/x86_64')
    (acme / 'kernel-6.9.1-aarch64').symlink_to('/elsewhere/6.9.1/aarch64')
    # A non-kernel directory (no leading digit) is not a build directory.
    (acme / '1.0' / 'notes').mkdir()
    # A version whose source is a directory (dkms ldtarball) is added; one with no source is not.
    (base / 'beta' / '2.1' / 'source').mkdir(parents=True)
    (base / 'beta' / '2.1' / 'source' / 'dkms.conf').write_text(f'POST_ADD="$(touch {marker})"\n')
    (base / 'gamma' / '0.1').mkdir(parents=True)
    # Unsafe names are counted, never reported; a symlinked module directory is not followed.
    (base / 'bad name').mkdir()
    (base / 'linked').symlink_to(base / 'acme')


def test_agent_lists_registrations_without_reading_or_following(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    make_tree(tmp_path / 'tree', marker)
    report = {'entries_examined': 0, 'gaps': [], 'skipped': 0}
    monkeypatch.setattr(agent, 'DKMS_TREE', str(tmp_path / 'tree'))
    agent.dkms_tree_registrations(report, time.monotonic() + 5, lambda p, r: report['gaps'].append(f'{p}: {r}'))
    assert report['gaps'] == []
    assert report['dkms_tree'] == {'state': 'listed', 'truncated': False, 'skipped': 1, 'modules': [
        {'module': 'acme', 'version': '1.0', 'source': 'link', 'target': f'{SRC}/acme-1.0', 'kernels': [
            {'kernel': '6.8.0-31-generic', 'arch': 'x86_64', 'built': True, 'installed': True},
            {'kernel': '6.8.0-40-generic', 'arch': 'x86_64', 'built': False, 'installed': False},
            {'kernel': '6.9.1', 'arch': 'aarch64', 'built': True, 'installed': None}]},
        {'module': 'beta', 'version': '2.1', 'source': 'directory', 'target': None, 'kernels': []},
        {'module': 'gamma', 'version': '0.1', 'source': 'absent', 'target': None, 'kernels': []}]}
    assert not marker.exists()
    persistence.validate_dkms_tree(report['dkms_tree'], SCOPE)


def test_agent_absent_tree_and_symlinked_tree(tmp_path, monkeypatch):
    report = {'entries_examined': 0, 'gaps': [], 'skipped': 0}
    gap = lambda p, r: report['gaps'].append(f'{p}: {r}')  # noqa: E731
    monkeypatch.setattr(agent, 'DKMS_TREE', str(tmp_path / 'none'))
    agent.dkms_tree_registrations(report, time.monotonic() + 5, gap)
    assert report['dkms_tree'] == tree(state='absent') and report['gaps'] == []
    (tmp_path / 'real').mkdir()
    (tmp_path / 'link').symlink_to(tmp_path / 'real')
    monkeypatch.setattr(agent, 'DKMS_TREE', str(tmp_path / 'link'))
    agent.dkms_tree_registrations(report, time.monotonic() + 5, gap)
    assert report['dkms_tree'] == tree(state='unreadable') and len(report['gaps']) == 1


def test_agent_bounds_registrations(tmp_path, monkeypatch):
    base = tmp_path / 'tree'
    for n in range(agent.DKMS_TREE_LIMIT + 3):
        (base / f'm{n:03d}' / '1').mkdir(parents=True)
    monkeypatch.setattr(agent, 'DKMS_TREE', str(base))
    report = {'entries_examined': 0, 'gaps': [], 'skipped': 0}
    agent.dkms_tree_registrations(report, time.monotonic() + 5, lambda p, r: None)
    assert report['dkms_tree']['truncated'] is True
    assert len(report['dkms_tree']['modules']) == agent.DKMS_TREE_LIMIT
    persistence.validate_dkms_tree(report['dkms_tree'], SCOPE)


@pytest.mark.parametrize(('target', 'expected'), [
    ('1.0/6.8/x86_64', True), ('0.9/6.8/x86_64', False), ('/var/lib/dkms/acme/1.0/6.8/x86_64', None),
    ('1.0/6.8/aarch64', None), ('../acme/1.0/6.8/x86_64', None)])
def test_installed_link_forms(target, expected):
    assert agent.dkms_installed_link(target, '1.0', '6.8', 'x86_64') is expected


def test_persistence_inventory_reports_the_tree_with_the_source_listing(tmp_path, monkeypatch):
    src = tmp_path / 'src'
    (src / 'acme-1.0').mkdir(parents=True)
    (src / 'acme-1.0' / 'dkms.conf').write_text(TEXT)
    make_tree(tmp_path / 'tree', tmp_path / 'ran')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (ROOT,))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DKMS_SOURCE_ROOT', str(src))
    monkeypatch.setattr(agent, 'DKMS_TREE', str(tmp_path / 'tree'))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert [m['module'] for m in result['dkms_tree']['modules']] == ['acme', 'beta', 'gamma']


# ---- controller validation ---------------------------------------------------------------------------------

@pytest.mark.parametrize('bad', [
    'x',
    {'state': 'listed', 'truncated': False, 'skipped': 0},
    tree(state='gone'),
    tree(registration(), state='absent'),
    tree(state='unreadable', truncated=True),
    tree(skipped=-1),
    tree(registration(module='../x')),
    tree(registration(version='kernel-6.8')),
    tree(registration(source='fifo')),
    tree({**registration(source='directory'), 'target': '/x'}),
    tree(registration(target='relative/path')),
    tree(registration(target='/usr/src/../etc')),
    tree(registration(kernels=[kernel(name='generic')])),
    tree(registration(kernels=[kernel(arch='x/y')])),
    tree(registration(kernels=[kernel(built='yes')])),
    tree(registration(kernels=[kernel(installed='yes')])),
    tree(registration(kernels=[kernel(name='6.9'), kernel(name='6.8')])),
    tree(registration(kernels=[kernel(name=f'6.{n:02d}') for n in range(17)])),
    tree(registration(module='b'), registration(module='a')),
    tree(registration(), registration()),
    tree(*[registration(module=f'm{n:03d}') for n in range(65)]),
    tree({**registration(), 'extra': 1}),
])
def test_controller_rejects_malformed_tree_reports(bad):
    with pytest.raises(ValueError):
        inventory(bad)


def test_tree_report_requires_the_source_listing_scope():
    inv = {'scope': ['/etc/crontab', ROOT], 'state': 'collected', 'entries': [], 'gaps': [], 'skipped': 0,
           'missing_roots': [], 'dkms_tree': tree()}
    with pytest.raises(ValueError):
        persistence.validate(inv)


# ---- Startup Files view ------------------------------------------------------------------------------------

def test_older_agents_keep_the_blocking_registration_gap():
    result = view(inventory())
    assert codes(result)['module_registration_not_observed']['blocking'] is True
    assert {m['registration']['state'] for m in result['modules']} == {'unknown'}


def test_view_marks_added_built_and_installed_kernels():
    result = view(inventory(tree(registration(kernels=[
        kernel(name='6.10.0', built=True, installed=False),
        kernel(), kernel(name='6.8.0-40-generic', built=False, installed=False),
        kernel(name='6.9.1', arch='aarch64', installed=None)]))))
    found = modules(result)
    assert found[CONF]['registration'] == {'state': 'added', 'kernels': [
        {'kernel': '6.10.0', 'arch': 'x86_64', 'state': 'built', 'install_link': 'not_this_version'},
        {'kernel': '6.8.0-31-generic', 'arch': 'x86_64', 'state': 'installed', 'install_link': 'this_version'},
        {'kernel': '6.8.0-40-generic', 'arch': 'x86_64', 'state': 'not_built', 'install_link': 'not_this_version'},
        {'kernel': '6.9.1', 'arch': 'aarch64', 'state': 'built', 'install_link': 'unresolved'}]}
    assert found[OTHER]['registration'] == {'state': 'not_added'}
    gaps = codes(result)
    assert 'module_registration_not_observed' not in gaps
    assert gaps['built_state_from_module_directory']['blocking'] is False
    assert not any(g['blocking'] for g in result['gaps'] if g['code'] not in ('hook_executable_bits_not_observed',))


def test_absent_tree_means_no_module_is_added():
    result = view(inventory(tree(state='absent')))
    assert {m['registration']['state'] for m in result['modules']} == {'not_added'}
    assert 'module_registration_not_observed' not in codes(result)


@pytest.mark.parametrize('item', [
    registration(module='delta', version='3'),                         # links to an uncaptured /usr/src tree
    registration(target='/opt/acme-1.0'),                               # added from another source tree
    registration(module='beta', version='2.1', source='directory'),    # dkms ldtarball copy in the tree
    registration(target=f'{SRC}/beta-2.1'),                             # acme/1.0 sources beta's directory
])
def test_registrations_from_another_source_are_a_blocking_gap(item):
    result = view(inventory(tree(item)))
    gap = codes(result)['modules_registered_outside_source_tree']
    assert gap['blocking'] is True
    assert gap['modules'] == [{'module': item['module'], 'version': item['version'], 'source': item['source'],
                               'target': item['target']}]
    assert result['complete'] is False


def test_missing_source_is_not_added_and_not_a_gap():
    result = view(inventory(tree(registration(source='absent'), registration(module='beta', version='2.1', source='other'))))
    assert {m['registration']['state'] for m in result['modules']} == {'not_added'}
    assert 'modules_registered_outside_source_tree' not in codes(result)


@pytest.mark.parametrize(('report', 'code'), [
    (tree(state='unreadable'), 'module_registration_not_observed'),
    (tree(registration(), truncated=True), 'dkms_tree_listing_incomplete'),
    (tree(registration(), skipped=2), 'dkms_tree_listing_incomplete'),
])
def test_incomplete_listing_stays_blocking(report, code):
    inv = inventory(report)
    if report['state'] == 'unreadable':
        inv = {**inv, 'state': 'incomplete', 'gaps': ['/var/lib/dkms: DKMS tree inaccessible, symlinked or changed'],
               'skipped': 1}
        persistence.validate(inv)
    gaps = codes(view(inv))
    assert gaps[code]['blocking'] is True


def test_non_default_dkms_tree_is_not_mapped():
    entries = [row(CONF, TEXT), row(OTHER, BETA), row(persistence.DKMS_FRAMEWORK, 'dkms_tree="/srv/dkms"\n')]
    result = view(inventory(tree(registration()), entries=entries))
    gap = codes(result)['module_registration_not_observed']
    assert gap['blocking'] is True and '/srv/dkms' in gap['detail']
    assert {m['registration']['state'] for m in result['modules']} == {'unknown'}


def test_unresolved_identity_rows_stay_unknown():
    entries = [row(CONF, 'PACKAGE_NAME="other"\nPACKAGE_VERSION="1.0"\n'), row(OTHER, BETA)]
    result = view(inventory(tree(registration()), entries=entries))
    found = modules(result)
    assert found[CONF]['registration'] == {'state': 'unknown'}
    # Its registration is not matched to a resolved row, so it is disclosed as unobserved.
    assert codes(result)['modules_registered_outside_source_tree']['modules'][0]['module'] == 'acme'


def test_view_does_not_change_the_stored_report():
    inv = inventory(tree(registration(kernels=[kernel()])))
    before = copy.deepcopy(inv)
    view(inv)
    assert inv == before


def test_agent_tree_constants_match_the_controller():
    assert agent.DKMS_TREE == persistence.DKMS_TREE
    assert (agent.DKMS_TREE_LIMIT, agent.DKMS_TREE_KERNELS) == (persistence.DKMS_TREE_LIMIT, persistence.DKMS_TREE_KERNELS)
    assert agent.DKMS_TREE_KERNEL == persistence.DKMS_TREE_KERNEL.pattern
    assert agent.DKMS_TREE_ARCH == persistence.DKMS_TREE_ARCH.pattern
    assert agent.DKMS_TREE_TARGET == persistence.DKMS_TREE_TARGET.pattern
    assert agent.DKMS_SOURCE_NAME == persistence.DKMS_TREE_NAME.pattern
    assert os.sep == '/'


def test_agent_marks_a_walk_cut_short_by_the_budget_as_truncated(tmp_path, monkeypatch):
    make_tree(tmp_path / 'tree', tmp_path / 'ran')
    monkeypatch.setattr(agent, 'DKMS_TREE', str(tmp_path / 'tree'))
    report = {'entries_examined': agent.SCAN_MAX_ENTRIES - 3, 'gaps': [], 'skipped': 0}
    with pytest.raises(TimeoutError):
        agent.dkms_tree_registrations(report, time.monotonic() + 5, lambda p, r: None)
    assert report['dkms_tree']['state'] == 'listed' and report['dkms_tree']['truncated'] is True


@pytest.mark.parametrize('extra', [
    {'unwalked_roots': [SRC], 'gaps': [f'{SRC}: This root may be partial; later scope was not walked'], 'skipped': 1},
    {'gaps': ['Inventory: Traversal budget exhausted'], 'skipped': 1},
])
def test_an_inventory_stopped_during_the_listing_keeps_the_registration_gap(extra):
    inv = {**inventory(tree(registration(kernels=[kernel()]))), 'state': 'incomplete', **extra}
    persistence.validate(inv)
    result = view(inv)
    assert codes(result)['module_registration_not_observed']['blocking'] is True
    assert {m['registration']['state'] for m in result['modules']} == {'unknown'}
