"""npm application-dependency inventory contract (#2547, part of #336)."""
import copy

import pytest

from app import npm_dependency_inventory as npm

CID = 'c' * 12
SRI = 'sha512-' + 'A' * 86 + '=='


def project(pid='app', packages=None, scope='host', path='/srv/app', accessible=True, version=3,
            source='package-lock.json', **extra):
    item = {'id': pid, 'scope': scope, 'path': path, 'accessible': accessible, 'source': source,
            'lockfile_version': version, **extra}
    if packages is not None:
        item['packages'] = packages
    return item


def report(*projects, collected_at=1_700_000_000):
    return {'collected_at': collected_at, 'projects': list(projects)}


def keys(inv):
    return [c['key'] for c in inv['components']]


def by_path(inv):
    return {c['install_path']: c for c in inv['components']}


def test_nested_versions_of_one_name_are_distinct_components_not_a_conflict():
    inv = npm.normalize(report(project(packages={
        '': {'name': 'app', 'version': '1.0.0'},
        'node_modules/debug': {'version': '4.3.4', 'integrity': SRI},
        'node_modules/express/node_modules/debug': {'version': '2.6.9'},
    })))
    comps = by_path(inv)
    assert set(comps) == {'node_modules/debug', 'node_modules/express/node_modules/debug'}
    assert {c['version'] for c in comps.values()} == {'4.3.4', '2.6.9'}
    assert all(c['name'] == 'debug' and c['kind'] == 'package' for c in comps.values())
    assert comps['node_modules/debug']['integrity'] == SRI
    assert comps['node_modules/debug']['purl'] == 'pkg:npm/debug@4.3.4'
    assert inv['rejected'] == 0
    assert inv['projects'][0]['components'] == 2


def test_root_entry_is_the_project_not_a_dependency():
    inv = npm.normalize(report(project(packages={'': {'name': 'app', 'version': '1.0.0'}})))
    assert inv['components'] == [] and inv['rejected'] == 0
    assert inv['projects'][0]['status'] == 'accessible'


def test_scoped_name_is_derived_from_path_and_encoded_in_purl():
    inv = npm.normalize(report(project(packages={
        'node_modules/@babel/core': {'version': '7.24.0'},
        'node_modules/@babel/core/node_modules/@types/node': {'version': '20.1.0+build.5', 'dev': True},
    })))
    comps = by_path(inv)
    core = comps['node_modules/@babel/core']
    assert core['name'] == '@babel/core' and core['purl'] == 'pkg:npm/%40babel/core@7.24.0'
    nested = comps['node_modules/@babel/core/node_modules/@types/node']
    assert nested['name'] == '@types/node' and nested['dev'] is True
    assert nested['purl'] == 'pkg:npm/%40types/node@20.1.0%2Bbuild.5'


def test_alias_keeps_the_real_package_name_and_the_installed_name():
    inv = npm.normalize(report(project(packages={
        'node_modules/lodash4': {'name': 'lodash', 'version': '4.17.21'},
    })))
    comp = inv['components'][0]
    assert (comp['name'], comp['installed_as'], comp['alias']) == ('lodash', 'lodash4', True)
    assert comp['purl'] == 'pkg:npm/lodash@4.17.21'


def test_links_and_workspace_folders_are_never_registry_components():
    inv = npm.normalize(report(project(packages={
        'packages/web': {'name': 'web', 'version': '0.1.0'},
        'packages/tools': {},
        'node_modules/web': {'resolved': 'packages/web', 'link': True, 'version': '9.9.9'},
        'packages/web/node_modules/left-pad': {'version': '1.3.0'},
    })))
    comps = by_path(inv)
    link = comps['node_modules/web']
    assert link['kind'] == 'link' and link['link_target'] == 'packages/web'
    assert link['version'] is None and link['purl'] is None
    assert comps['packages/web']['kind'] == 'workspace' and comps['packages/web']['purl'] is None
    assert comps['packages/tools']['name'] == 'tools' and comps['packages/tools']['version'] is None
    nested = comps['packages/web/node_modules/left-pad']
    assert nested['workspace'] == 'packages/web' and nested['purl'] == 'pkg:npm/left-pad@1.3.0'
    assert inv['rejected'] == 0


def test_resolved_registry_urls_are_never_copied():
    secret = 'https://user:token@registry.example/pkg/-/pkg-1.0.0.tgz'
    inv = npm.normalize(report(project(packages={
        'node_modules/pkg': {'version': '1.0.0', 'resolved': secret},
    })))
    assert secret not in repr(inv) and 'token' not in repr(inv)


@pytest.mark.parametrize('path', [
    'node_modules', 'node_modules/', 'node_modules/../evil', '/node_modules/x', 'node_modules/@scope',
    'node_modules/x/lib', 'node_modules/./x', 'node_modules/x//node_modules/y', 'node_modules/@a/b/c',
    'node_modules/.bin', 'node_modules/node_modules', 'node_modules/x y', 'node_modules/' + 'a' * 215,
    'node_modules/@/x', 7,
])
def test_malformed_install_paths_are_counted_and_skipped(path):
    packages = {'node_modules/ok': {'version': '1.0.0'}, path: {'version': '1.0.0'}}
    inv = npm.normalize(report(project(packages=packages)))
    if isinstance(path, int):
        assert inv['projects'][0]['status'] == 'unreadable' and inv['components'] == []
        return
    assert keys(inv) == ['host:app|node_modules/ok']
    assert inv['rejected'] == 1
    assert '1 malformed package record(s) were skipped.' in inv['gaps']


@pytest.mark.parametrize('entry', [
    {'version': '1.0'}, {'version': 'latest'}, {'version': '01.0.0'}, {'version': 1},
    {'version': '1.0.0', 'dev': 'yes'}, {'version': '1.0.0', 'optional': 1},
    {'version': '1.0.0', 'name': '../x'}, {'version': '1.0.0', 'name': 'A b'},
    {'version': '1.0.0', 'integrity': 'md5-abc'}, {'version': '1.0.0', 'integrity': 5},
    {'link': True, 'resolved': '../outside'}, {'link': True, 'resolved': 'node_modules/x'},
    {'link': 'true', 'resolved': 'packages/a'}, {'link': True}, 'not a dict', None,
    {'version': '1.0.0-' + 'a' * 200},
])
def test_malformed_entries_are_rejected_not_guessed(entry):
    inv = npm.normalize(report(project(packages={'node_modules/x': entry})))
    assert inv['components'] == [] and inv['rejected'] == 1


def test_same_package_in_two_projects_and_two_containers_stays_distinct():
    pkgs = {'node_modules/express': {'version': '4.19.2'}}
    inv = npm.normalize(report(
        project('app', copy.deepcopy(pkgs)),
        project('app', copy.deepcopy(pkgs), scope='workload', runtime='docker', container_id=CID),
        project('app', copy.deepcopy(pkgs), scope='workload', runtime='docker', container_id='d' * 12),
        project('api', copy.deepcopy(pkgs), path='/srv/api'),
    ))
    assert keys(inv) == [
        'host:api|node_modules/express', 'host:app|node_modules/express',
        f'workload:docker:{CID}:app|node_modules/express',
        f'workload:docker:{"d" * 12}:app|node_modules/express',
    ]
    workloads = {c['workload'] for c in inv['components']}
    assert workloads == {None, f'docker:{CID}', f'docker:{"d" * 12}'}


@pytest.mark.parametrize('bad', [
    {'id': '../x'}, {'scope': 'global'}, {'path': 'relative'}, {'path': '/a/../b'}, {'accessible': 'yes'},
    {'source': 'yarn.lock'}, {'scope': 'workload'}, {'scope': 'workload', 'runtime': 'lxc', 'container_id': CID},
    {'scope': 'workload', 'runtime': 'docker', 'container_id': 'XYZ'}, {'runtime': 'docker'},
    {'container_id': CID},
])
def test_unattributable_projects_are_rejected(bad):
    item = {**project(packages={'node_modules/x': {'version': '1.0.0'}}), **bad}
    inv = npm.normalize(report(item))
    assert inv['projects'] == [] and inv['components'] == [] and inv['rejected'] == 1
    assert 'No npm project was reported; npm dependencies are unknown, not absent.' in inv['gaps']


def test_duplicate_project_reports_are_rejected_with_their_components():
    first = project(packages={'node_modules/x': {'version': '1.0.0'}})
    second = project(packages={'node_modules/x': {'version': '2.0.0'}})
    third = project(packages={'node_modules/x': {'version': '3.0.0'}})
    other = project('other', packages={'node_modules/y': {'version': '1.0.0'}}, path='/srv/other')
    inv = npm.normalize(report(first, other, second, third))
    assert [p['key'] for p in inv['projects']] == ['host:other']
    assert keys(inv) == ['host:other|node_modules/y']
    assert inv['rejected'] == 3


@pytest.mark.parametrize('kwargs,status,gap', [
    ({'accessible': False}, 'inaccessible', 'was not accessible'),
    ({'version': 1}, 'unsupported', 'unsupported lockfile version'),
    ({'version': True}, 'unsupported', 'unsupported lockfile version'),
    ({'version': None}, 'unsupported', 'unsupported lockfile version'),
])
def test_unusable_projects_never_yield_components(kwargs, status, gap):
    inv = npm.normalize(report(project(packages={'node_modules/x': {'version': '1.0.0'}}, **kwargs)))
    assert inv['components'] == [] and inv['projects'][0]['status'] == status
    assert any(gap in g for g in inv['gaps'])


@pytest.mark.parametrize('packages', [None, [], 'x'])
def test_missing_packages_map_is_unreadable(packages):
    item = project()
    if packages is not None:
        item['packages'] = packages
    inv = npm.normalize(report(item))
    assert inv['projects'][0]['status'] == 'unreadable' and inv['components'] == []
    assert any('no readable packages map' in g for g in inv['gaps'])


def test_hidden_lockfile_and_version_two_are_supported():
    inv = npm.normalize(report(project(packages={'node_modules/x': {'version': '1.0.0'}},
                                       version=2, source='node_modules/.package-lock.json')))
    assert inv['projects'][0]['status'] == 'accessible' and len(inv['components']) == 1


def test_bounds_set_truncated_and_gaps(monkeypatch):
    monkeypatch.setattr(npm, 'MAX_PACKAGES', 3)
    monkeypatch.setattr(npm, 'MAX_PROJECTS', 2)
    pkgs = {f'node_modules/p{i}': {'version': '1.0.0'} for i in range(5)}
    inv = npm.normalize(report(project('a', pkgs), project('b', {}, path='/b'), project('c', {}, path='/c')))
    assert inv['truncated'] is True
    assert [p['key'] for p in inv['projects']] == ['host:a', 'host:b']
    assert inv['projects'][0]['truncated'] is True and inv['projects'][0]['components'] == 3
    assert any('listed more than 3 packages' in g for g in inv['gaps'])
    assert any('More than 2 projects' in g for g in inv['gaps'])


@pytest.mark.parametrize('value', [None, [], 'x', 5, {'projects': 'x'}, {'projects': [None, 3]}])
def test_malformed_reports_fail_closed(value):
    inv = npm.normalize(value)
    assert inv['components'] == [] and inv['projects'] == []
    assert inv['collected_at'] is None
    assert any('unknown, not absent' in g for g in inv['gaps'])


@pytest.mark.parametrize('stamp', [True, -1, 0, 2 ** 40, '1700000000', 1.5])
def test_invalid_collection_time_is_an_explicit_gap(stamp):
    inv = npm.normalize(report(project(packages={}), collected_at=stamp))
    assert inv['collected_at'] is None
    assert any('Collection time is unknown' in g for g in inv['gaps'])


def test_normalize_does_not_mutate_the_report():
    raw = report(project(packages={'node_modules/x': {'version': '1.0.0', 'dev': True}}))
    before = copy.deepcopy(raw)
    npm.normalize(raw)
    assert raw == before


def test_compare_only_covers_projects_readable_in_both_reports():
    old = npm.normalize(report(
        project('a', {'node_modules/x': {'version': '1.0.0'}, 'node_modules/y': {'version': '1.0.0'},
                      'node_modules/w': {'resolved': 'packages/w', 'link': True}}),
        project('b', {'node_modules/z': {'version': '1.0.0'}}, path='/b'),
    ))
    new = npm.normalize(report(
        project('a', {'node_modules/x': {'version': '1.1.0'}, 'node_modules/v': {'version': '1.0.0'},
                      'node_modules/w': {'resolved': 'packages/w2', 'link': True}}),
        project('b', path='/b', accessible=False),
        project('c', {'node_modules/q': {'version': '1.0.0'}}, path='/c'),
    ))
    diff = npm.compare(old, new)
    assert diff == {'added': ['host:a|node_modules/v'], 'removed': ['host:a|node_modules/y'],
                    'changed': ['host:a|node_modules/w', 'host:a|node_modules/x'],
                    'unknown_projects': ['host:b', 'host:c']}


def test_compare_treats_a_truncated_project_as_unknown(monkeypatch):
    pkgs = {f'node_modules/p{i}': {'version': '1.0.0'} for i in range(3)}
    old = npm.normalize(report(project('a', pkgs)))
    monkeypatch.setattr(npm, 'MAX_PACKAGES', 2)
    new = npm.normalize(report(project('a', pkgs)))
    diff = npm.compare(old, new)
    assert diff['removed'] == [] and diff['unknown_projects'] == ['host:a']


def test_contract_constants_stay_conservative():
    assert npm.LOCKFILE_VERSIONS == (2, 3)
    assert 'yarn.lock' not in npm.SOURCES
    assert npm.MAX_PACKAGES <= 8192 and npm.MAX_PROJECTS <= 64


@pytest.mark.parametrize('bad', [{'version': 5}, {'version': ''}, 'not-a-record'])
def test_compare_treats_a_project_with_skipped_package_records_as_unknown(bad):
    """A skipped package record may still be installed: unknown, never removed or added (#2658)."""
    clean = npm.normalize(report(project('a', {'node_modules/x': {'version': '1.0.0'},
                                               'node_modules/y': {'version': '1.0.0'}})))
    skipped = npm.normalize(report(project('a', {'node_modules/x': {'version': '1.0.0'},
                                                 'node_modules/y': bad})))
    assert skipped['projects'][0]['rejected'] == 1 and clean['projects'][0]['rejected'] == 0
    for old, new in ((clean, skipped), (skipped, clean)):
        diff = npm.compare(old, new)
        assert diff == {'added': [], 'removed': [], 'changed': [], 'unknown_projects': ['host:a']}


def test_skipped_records_in_one_project_leave_other_projects_comparable():
    old = npm.normalize(report(project('a', {'node_modules/x': {'version': '1.0.0'}}),
                               project('b', {'node_modules/z': {'version': '1.0.0'}}, path='/b')))
    new = npm.normalize(report(project('a', {'node_modules/x': {'version': 5}}),
                               project('b', {'node_modules/z': {'version': '2.0.0'}}, path='/b')))
    diff = npm.compare(old, new)
    assert diff == {'added': [], 'removed': [], 'changed': ['host:b|node_modules/z'], 'unknown_projects': ['host:a']}
