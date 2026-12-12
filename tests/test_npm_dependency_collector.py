"""Read-only host npm lockfile collector bridge action (#2684, part of #336)."""
import json
import os
import subprocess
import time

import pytest

from app import npm_dependency_inventory as ndi
from app import transport_capabilities as tc
from target import bridge

INTEGRITY = 'sha512-' + 'A' * 86 + '=='


def lock(directory, packages, name='package-lock.json', version=3, extra=None):
    directory.mkdir(parents=True, exist_ok=True)
    document = {'name': 'app', 'lockfileVersion': version, 'packages': {'': {'name': 'app'}, **packages}}
    document.update(extra or {})
    path = directory / name
    path.write_text(json.dumps(document))
    return path


def hidden(directory, packages, version=3):
    return lock(directory / 'node_modules', packages, name='.package-lock.json', version=version)


@pytest.fixture
def roots(tmp_path, monkeypatch):
    opt = tmp_path / 'opt'; srv = tmp_path / 'srv'; prefix = tmp_path / 'usr-local-lib'
    opt.mkdir(); srv.mkdir(); prefix.mkdir()
    monkeypatch.setattr(bridge, 'NPMDEP_APP_ROOTS', (str(opt), str(tmp_path / 'absent'), str(srv)))
    monkeypatch.setattr(bridge, 'NPMDEP_GLOBAL_PREFIXES', (str(prefix), str(tmp_path / 'no-prefix')))
    return opt, srv, prefix


def collect():
    return bridge.handle({'action': 'npm-dependencies'})


def by_path(report):
    return {p['path']: p for p in report['projects']}


def test_projects_are_reported_in_the_shape_normalize_accepts(roots):
    opt, srv, prefix = roots
    app = opt / 'web'
    lock(app, {'node_modules/left-pad': {'version': '1.3.0', 'integrity': INTEGRITY},
               'node_modules/@scope/util': {'version': '2.0.0', 'dev': True}})
    (app / 'node_modules').mkdir()
    lock(srv / 'api', {'node_modules/express': {'version': '4.19.2'}}, name='npm-shrinkwrap.json', version=2)
    hidden(prefix, {'node_modules/npm': {'version': '10.8.2'}})
    report = collect()
    assert report['version'] == 1 and isinstance(report['collected_at'], int) and report['truncated'] is False
    projects = by_path(report)
    assert set(projects) == {str(app), str(srv / 'api'), str(prefix)}
    assert projects[str(app)]['source'] == 'package-lock.json' and projects[str(app)]['accessible'] is True
    assert projects[str(srv / 'api')]['source'] == 'npm-shrinkwrap.json'
    assert projects[str(srv / 'api')]['lockfile_version'] == 2
    assert projects[str(prefix)]['source'] == 'node_modules/.package-lock.json'
    assert all(p['scope'] == 'host' for p in report['projects'])
    normalized = ndi.normalize(report)
    assert normalized['rejected'] == 0 and normalized['truncated'] is False
    assert {c['purl'] for c in normalized['components']} == {
        'pkg:npm/left-pad@1.3.0', 'pkg:npm/%40scope/util@2.0.0', 'pkg:npm/express@4.19.2', 'pkg:npm/npm@10.8.2'}
    util = next(c for c in normalized['components'] if c['name'] == '@scope/util')
    assert util['dev'] is True and util['scope'] == 'host' and util['workload'] is None


def test_one_source_per_project_in_npm_precedence(roots):
    opt, _, _ = roots
    both = opt / 'both'
    lock(both, {'node_modules/a': {'version': '1.0.0'}})
    lock(both, {'node_modules/a': {'version': '2.0.0'}}, name='npm-shrinkwrap.json')
    installed = opt / 'installed'
    lock(installed, {'node_modules/a': {'version': '1.0.0'}})
    hidden(installed, {'node_modules/a': {'version': '3.0.0'}})
    projects = by_path(collect())
    assert projects[str(both)]['source'] == 'npm-shrinkwrap.json'
    assert projects[str(installed)]['source'] == 'node_modules/.package-lock.json'
    assert projects[str(installed)]['packages']['node_modules/a']['version'] == '3.0.0'
    assert len(projects) == 2


def test_present_but_unreadable_first_source_never_falls_back(roots):
    opt, _, _ = roots
    app = opt / 'app'
    lock(app, {'node_modules/a': {'version': '1.0.0'}})
    (app / 'npm-shrinkwrap.json').mkdir()
    project = by_path(collect())[str(app)]
    assert project['source'] == 'npm-shrinkwrap.json' and project['accessible'] is False
    assert project['reason'] == 'not_file' and 'packages' not in project


def test_registry_urls_and_unread_fields_never_cross_the_bridge(roots):
    opt, _, _ = roots
    secret = 'https://user:token@registry.example/left-pad/-/left-pad-1.3.0.tgz'
    lock(opt / 'app', {
        'node_modules/left-pad': {'version': '1.3.0', 'resolved': secret, 'license': 'MIT',
                                  'dependencies': {'x': '^1'}, 'engines': {'node': '>=8'}},
        'node_modules/linked': {'link': True, 'resolved': 'packages/linked'},
        'node_modules/bad-link': {'link': True, 'resolved': secret},
        'packages/linked': {'name': 'linked', 'version': '0.1.0'}},
        extra={'requires': True, 'dependencies': {'left-pad': {'resolved': secret}}})
    report = collect()
    assert 'token' not in json.dumps(report)
    packages = by_path(report)[str(opt / 'app')]['packages']
    assert packages['node_modules/left-pad'] == {'version': '1.3.0'}
    assert packages['node_modules/linked'] == {'link': True, 'resolved': 'packages/linked'}
    assert packages['node_modules/bad-link'] == {'link': True, 'resolved': None}
    normalized = ndi.normalize(report)
    kinds = {c['install_path']: c['kind'] for c in normalized['components']}
    assert kinds == {'node_modules/left-pad': 'package', 'node_modules/linked': 'link', 'packages/linked': 'workspace'}
    assert normalized['rejected'] == 1


def test_malformed_values_are_passed_on_for_normalize_to_count(roots):
    opt, _, _ = roots
    lock(opt / 'app', {
        'node_modules/good': {'version': '1.0.0'},
        'node_modules/listy': {'version': ['1.0.0']},
        'node_modules/long': {'version': '1' * 5000},
        'node_modules/flag': {'version': '1.0.0', 'dev': 'yes'},
        'node_modules/../escape': {'version': '1.0.0'},
        'node_modules/scalar': 'not-an-object'})
    report = collect()
    packages = by_path(report)[str(opt / 'app')]['packages']
    assert packages['node_modules/listy']['version'] == bridge.NPMDEP_INVALID
    assert packages['node_modules/long']['version'] == bridge.NPMDEP_INVALID
    assert packages['node_modules/scalar'] == bridge.NPMDEP_INVALID
    normalized = ndi.normalize(report)
    assert [c['name'] for c in normalized['components']] == ['good']
    assert normalized['rejected'] == 5


@pytest.mark.parametrize('content,reason', [
    (b'{not json', 'invalid_lockfile'),
    (b'[1, 2]', 'invalid_lockfile'),
    (b'\xff\xfe', 'invalid_lockfile'),
    (b'[' * 200000 + b']' * 200000, 'invalid_lockfile'),
])
def test_unusable_lockfiles_are_not_accessible_gaps(roots, content, reason):
    opt, _, _ = roots
    (opt / 'app').mkdir()
    (opt / 'app' / 'package-lock.json').write_bytes(content)
    report = collect()
    project = by_path(report)[str(opt / 'app')]
    assert project['accessible'] is False and project['reason'] == reason
    normalized = ndi.normalize(report)
    assert normalized['projects'][0]['status'] == 'inaccessible'
    assert any('was not accessible' in gap for gap in normalized['gaps'])


def test_unsupported_and_package_less_lockfiles_reach_their_contract_status(roots):
    opt, _, _ = roots
    lock(opt / 'v1', {'node_modules/a': {'version': '1.0.0'}}, version=1)
    (opt / 'nopkgs').mkdir()
    (opt / 'nopkgs' / 'package-lock.json').write_text(json.dumps({'lockfileVersion': 3}))
    statuses = {p['path']: p['status'] for p in ndi.normalize(collect())['projects']}
    assert statuses == {str(opt / 'v1'): 'unsupported', str(opt / 'nopkgs'): 'unreadable'}


def test_oversized_lockfile_is_never_parsed(roots, monkeypatch):
    opt, _, _ = roots
    monkeypatch.setattr(bridge, 'NPMDEP_LOCK_BYTES', 64)
    lock(opt / 'app', {'node_modules/a': {'version': '1.0.0'}})
    monkeypatch.setattr(bridge, '_npmdep_lockfile', lambda data: pytest.fail('parsed an oversized lockfile'))
    project = by_path(collect())[str(opt / 'app')]
    assert project['accessible'] is False and project['reason'] == 'lockfile_limit'


def test_read_budget_is_shared_across_projects(roots, monkeypatch):
    opt, _, _ = roots
    first = lock(opt / 'a', {'node_modules/a': {'version': '1.0.0'}})
    lock(opt / 'b', {'node_modules/b': {'version': '1.0.0'}})
    monkeypatch.setattr(bridge, 'NPMDEP_READ_BUDGET', first.stat().st_size + 4)
    projects = by_path(collect())
    assert projects[str(opt / 'a')]['accessible'] is True
    assert projects[str(opt / 'b')]['reason'] == 'read_budget'


def test_package_count_bound_leaves_one_extra_record_for_truncation(roots, monkeypatch):
    opt, _, _ = roots
    monkeypatch.setattr(bridge, 'NPMDEP_MAX_PACKAGES', 3)
    monkeypatch.setattr(ndi, 'MAX_PACKAGES', 3)
    lock(opt / 'app', {f'node_modules/p{i}': {'version': '1.0.0'} for i in range(10)})
    report = collect()
    assert sorted(by_path(report)[str(opt / 'app')]['packages']) == [f'node_modules/p{i}' for i in range(4)]
    normalized = ndi.normalize(report)
    assert normalized['truncated'] is True and normalized['projects'][0]['truncated'] is True


def test_project_bound_leaves_one_extra_record_and_stops(roots, monkeypatch):
    opt, srv, prefix = roots
    monkeypatch.setattr(bridge, 'NPMDEP_MAX_PROJECTS', 2)
    monkeypatch.setattr(ndi, 'MAX_PROJECTS', 2)
    for name in 'abcd':
        lock(opt / name, {'node_modules/x': {'version': '1.0.0'}})
    hidden(prefix, {'node_modules/npm': {'version': '10.8.2'}})
    report = collect()
    assert [p['path'] for p in report['projects']] == [str(opt / n) for n in 'abc']
    assert report['truncated'] is True and ndi.normalize(report)['truncated'] is True


def test_walk_skips_node_modules_and_dot_directories(roots):
    opt, _, _ = roots
    app = opt / 'app'
    lock(app, {'node_modules/a': {'version': '1.0.0'}})
    lock(app / 'node_modules' / 'a', {'node_modules/b': {'version': '1.0.0'}})
    lock(opt / '.cache' / 'tool', {'node_modules/c': {'version': '1.0.0'}})
    assert list(by_path(collect())) == [str(app)]


def test_nested_independent_projects_are_found_but_workspace_folders_are_not_gaps(roots):
    opt, _, _ = roots
    app = opt / 'app'
    lock(app, {'packages/web': {'name': 'web', 'version': '1.0.0'},
               'packages/web/node_modules/x': {'version': '1.0.0'}})
    (app / 'packages' / 'web' / 'node_modules' / 'x').mkdir(parents=True)
    tool = app / 'tools' / 'cli'
    lock(tool, {'node_modules/y': {'version': '2.0.0'}})
    stray = opt / 'stray'
    (stray / 'node_modules' / 'z').mkdir(parents=True)
    projects = by_path(collect())
    assert set(projects) == {str(app), str(tool), str(stray)}
    assert projects[str(stray)]['accessible'] is False and projects[str(stray)]['reason'] == 'no_lockfile'


def test_symlinks_are_never_followed(roots, tmp_path):
    opt, _, prefix = roots
    outside = tmp_path / 'outside'
    lock(outside, {'node_modules/secret': {'version': '1.0.0'}})
    os.symlink(outside, opt / 'linked-dir')
    app = opt / 'app'; app.mkdir()
    os.symlink(outside / 'package-lock.json', app / 'package-lock.json')
    modules = opt / 'mods'; modules.mkdir()
    os.symlink(outside, modules / 'node_modules')
    lock(modules, {'node_modules/m': {'version': '1.0.0'}})
    os.symlink(outside, prefix / 'node_modules')
    report = collect()
    projects = by_path(report)
    assert str(opt / 'linked-dir') not in projects
    assert projects[str(app)]['accessible'] is False and projects[str(app)]['reason'] == 'symlink'
    assert projects[str(modules)]['source'] == 'package-lock.json' and projects[str(modules)]['accessible'] is True
    assert projects[str(prefix)]['accessible'] is False and projects[str(prefix)]['reason'] == 'symlink'
    assert 'secret' not in json.dumps(report)


def test_symlinked_and_non_directory_roots_are_gaps(tmp_path, monkeypatch):
    real = tmp_path / 'real'
    lock(real / 'app', {'node_modules/a': {'version': '1.0.0'}})
    link = tmp_path / 'opt'; os.symlink(real, link)
    regular = tmp_path / 'srv'; regular.write_text('x')
    monkeypatch.setattr(bridge, 'NPMDEP_APP_ROOTS', (str(link), str(regular)))
    monkeypatch.setattr(bridge, 'NPMDEP_GLOBAL_PREFIXES', ())
    report = collect()
    assert [(p['path'], p['accessible'], p['reason']) for p in report['projects']] == [
        (str(link), False, 'symlink'), (str(regular), False, 'not_directory')]
    gaps = ndi.normalize(report)['gaps']
    assert sum('was not accessible' in gap for gap in gaps) == 2


@pytest.mark.skipif(os.geteuid() == 0, reason='root ignores directory permissions')
def test_unreadable_subdirectory_makes_the_root_a_gap(roots):
    opt, srv, _ = roots
    lock(srv / 'ok', {'node_modules/a': {'version': '1.0.0'}})
    locked = opt / 'locked'; locked.mkdir(); locked.chmod(0)
    try:
        projects = by_path(collect())
    finally:
        locked.chmod(0o755)
    assert projects[str(opt)]['accessible'] is False and projects[str(opt)]['reason'] == 'unreadable'
    assert projects[str(srv / 'ok')]['accessible'] is True


def test_unreadable_subdirectory_via_open_failure_makes_the_root_a_gap(roots, monkeypatch):
    opt, _, _ = roots
    (opt / 'locked').mkdir()
    real_open = os.open

    def deny(path, flags, *args, **kwargs):
        if path == 'locked':
            raise PermissionError(13, 'denied')
        return real_open(path, flags, *args, **kwargs)
    monkeypatch.setattr(bridge.os, 'open', deny)
    projects = by_path(collect())
    assert projects[str(opt)]['accessible'] is False and projects[str(opt)]['reason'] == 'unreadable'


@pytest.mark.parametrize('bound,value,reason', [
    ('NPMDEP_MAX_DEPTH', 2, 'depth_limit'),
    ('NPMDEP_MAX_ROOT_ENTRIES', 3, 'entry_limit'),
])
def test_walk_bounds_report_the_root_as_not_accessible(roots, monkeypatch, bound, value, reason):
    opt, srv, _ = roots
    (opt / 'a' / 'b' / 'c' / 'd').mkdir(parents=True)
    (opt / 'e').mkdir(); (opt / 'f').mkdir()
    lock(srv / 'ok', {'node_modules/a': {'version': '1.0.0'}})
    monkeypatch.setattr(bridge, bound, value)
    projects = by_path(collect())
    assert projects[str(opt)]['accessible'] is False and projects[str(opt)]['reason'] == reason
    assert projects[str(srv / 'ok')]['accessible'] is True


def test_time_budget_reports_unvisited_roots_as_gaps(roots, monkeypatch):
    opt, srv, prefix = roots
    lock(opt / 'app', {'node_modules/a': {'version': '1.0.0'}})
    hidden(prefix, {'node_modules/npm': {'version': '10.8.2'}})
    monkeypatch.setattr(bridge, 'NPMDEP_SECONDS', -1)
    report = collect()
    assert [(p['path'], p['reason']) for p in report['projects']] == [
        (str(opt), 'time_budget'), (str(srv), 'time_budget'), (str(prefix), 'time_budget')]
    assert all(p['accessible'] is False for p in report['projects'])


def test_global_prefix_without_hidden_lockfile_is_a_gap_and_absent_prefix_is_left_out(roots):
    _, _, prefix = roots
    (prefix / 'node_modules' / 'corepack').mkdir(parents=True)
    report = collect()
    assert [(p['path'], p['source'], p['reason']) for p in report['projects']] == [
        (str(prefix), 'node_modules/.package-lock.json', 'no_lockfile')]


def test_global_prefix_is_not_walked(roots):
    _, _, prefix = roots
    lock(prefix / 'some-tool', {'node_modules/a': {'version': '1.0.0'}})
    assert collect()['projects'] == []


def test_project_ids_are_stable_valid_and_unique(roots):
    opt, _, _ = roots
    for name in ('a-b', 'a/b', 'x+y'):
        lock(opt / name, {'node_modules/a': {'version': '1.0.0'}})
    first = collect(); second = collect()
    ids = [p['id'] for p in first['projects']]
    assert ids == [p['id'] for p in second['projects']]
    assert len(set(ids)) == 3 and all(bridge.NPMDEP_PROJECT_ID.fullmatch(i) for i in ids)
    normalized = ndi.normalize(first)
    assert normalized['rejected'] == 0 and len(normalized['projects']) == 3


def test_arguments_are_rejected():
    with pytest.raises(ValueError, match='accepts no arguments'):
        bridge.handle({'action': 'npm-dependencies', 'roots': ['/']})


def test_collection_never_executes_anything(roots, monkeypatch):
    opt, _, _ = roots
    lock(opt / 'app', {'node_modules/a': {'version': '1.0.0'}},
         extra={'scripts': {'preinstall': 'touch /tmp/pwned'}})
    (opt / 'app' / 'package.json').write_text(json.dumps({'scripts': {'install': 'exit 1'}}))

    def refuse(*args, **kwargs):
        raise AssertionError('collector must not execute anything')
    for name in ('run', 'Popen', 'check_output', 'call'):
        monkeypatch.setattr(subprocess, name, refuse)
    monkeypatch.setattr(bridge, 'run', refuse)
    monkeypatch.setattr(os, 'system', refuse)
    report = collect()
    assert 'scripts' not in json.dumps(report) and 'pwned' not in json.dumps(report)


def test_capability_is_ssh_only_read_only_inventory():
    capability = tc.CAPABILITIES['npm-dependencies']
    assert capability.category == 'inventory' and capability.mutates_host is False
    assert capability.transports == tc.SSH_ONLY


def test_default_roots_are_fixed():
    assert bridge.NPMDEP_APP_ROOTS == ('/opt', '/srv', '/var/www')
    assert bridge.NPMDEP_GLOBAL_PREFIXES == ('/usr/lib', '/usr/local/lib')
    assert time.monotonic() > 0


@pytest.mark.parametrize('target', [
    '/etc/private-package.tgz', '../outside', 'packages/../../etc', './packages/x', 'packages//x',
    'packages/x/', 'file:packages/x', 'git+ssh://git@host/repo.git', 'https://user:token@registry.example/x.tgz',
    'packages/x?y', '', 7, None])
def test_link_targets_outside_the_project_never_cross_the_bridge(roots, target):
    opt, _, _ = roots
    lock(opt / 'app', {'node_modules/linked': {'link': True, 'resolved': target}})
    report = collect()
    assert by_path(report)[str(opt / 'app')]['packages']['node_modules/linked'] == {'link': True, 'resolved': None}
    normalized = ndi.normalize(report)
    assert normalized['components'] == [] and normalized['rejected'] == 1


@pytest.mark.parametrize('target', ['packages/linked', 'packages/@scope/linked', 'libs/a.b_c~d+e'])
def test_project_relative_link_targets_are_kept(roots, target):
    opt, _, _ = roots
    lock(opt / 'app', {'node_modules/linked': {'link': True, 'resolved': target}})
    assert by_path(collect())[str(opt / 'app')]['packages']['node_modules/linked']['resolved'] == target
