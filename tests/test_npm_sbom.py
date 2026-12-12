"""npm CycloneDX export contract (#2685, part of #336)."""
import ast
import base64
import copy
import hashlib
import json
import pathlib

import pytest

from app import npm_dependency_inventory as npm
from app import npm_sbom as ns

CID = 'c' * 12
CID2 = 'd' * 12
DIGEST = hashlib.sha512(b'debug-4.3.4').digest()
SRI = 'sha512-' + base64.b64encode(DIGEST).decode()


def project(pid='app', packages=None, scope='host', path='/srv/app', accessible=True, version=3,
            source='package-lock.json', **extra):
    item = {'id': pid, 'scope': scope, 'path': path, 'accessible': accessible, 'source': source,
            'lockfile_version': version, **extra}
    if packages is not None:
        item['packages'] = packages
    return item


def workload(pid='app', cid=CID, packages=None, **extra):
    return project(pid, packages, scope='workload', path='/app', runtime='docker', container_id=cid, **extra)


def inventory(*projects):
    return npm.normalize({'collected_at': 1_765_400_000, 'projects': list(projects)})


def export(*projects):
    return ns.export(inventory(*projects))


def components(result, kind=None):
    return {c['bom-ref']: c for c in result['bom']['components'] if kind is None or c['type'] == kind}


def props(component):
    return {p['name'].removeprefix('mrpatchy:'): p['value'] for p in component['properties']}


def composition(result, aggregate):
    return [r for c in result['bom']['compositions'] if c['aggregate'] == aggregate for r in c.get('assemblies', [])]


def test_nested_versions_and_projects_stay_distinct_components():
    pkgs = {'': {'name': 'app', 'version': '1.0.0'},
            'node_modules/debug': {'version': '4.3.4', 'integrity': SRI},
            'node_modules/express/node_modules/debug': {'version': '2.6.9'}}
    result = export(project(packages=pkgs), project('other', path='/srv/other', packages=copy.deepcopy(pkgs)))
    libs = components(result, 'library')
    assert sorted(libs) == [
        'mrpatchy:npm:host:app|node_modules/debug',
        'mrpatchy:npm:host:app|node_modules/express/node_modules/debug',
        'mrpatchy:npm:host:other|node_modules/debug',
        'mrpatchy:npm:host:other|node_modules/express/node_modules/debug',
    ]
    assert libs['mrpatchy:npm:host:app|node_modules/debug']['purl'] == 'pkg:npm/debug@4.3.4'
    assert libs['mrpatchy:npm:host:app|node_modules/express/node_modules/debug']['purl'] == 'pkg:npm/debug@2.6.9'
    assert result['counts']['components'] == 4 and result['counts']['projects'] == 2
    deps = {d['ref']: d['dependsOn'] for d in result['bom']['dependencies']}
    assert deps['mrpatchy:npm-project:host:app'] == [
        'mrpatchy:npm:host:app|node_modules/debug', 'mrpatchy:npm:host:app|node_modules/express/node_modules/debug']
    assert len(result['bom']['components']) == len({c['bom-ref'] for c in result['bom']['components']})


def test_same_package_in_two_containers_from_one_image_keeps_two_refs():
    pkgs = {'node_modules/lodash': {'version': '4.17.21'}}
    result = export(workload(packages=pkgs), workload(cid=CID2, packages=copy.deepcopy(pkgs)))
    libs = components(result, 'library')
    assert len(libs) == 2 and {c['purl'] for c in libs.values()} == {'pkg:npm/lodash@4.17.21'}
    assert {props(c)['workload'] for c in libs.values()} == {f'docker:{CID}', f'docker:{CID2}'}
    apps = components(result, 'application')
    assert {props(c)['scope'] for c in apps.values()} == {'workload'}


def test_scoped_alias_and_build_metadata_purls():
    result = export(project(packages={
        'node_modules/@babel/core': {'version': '7.24.0'},
        'node_modules/old-lodash': {'name': 'lodash', 'version': '3.10.1'},
        'node_modules/x': {'version': '1.0.0+build.5'},
    }))
    libs = {c['name'] + '@' + c['version']: c for c in components(result, 'library').values()}
    assert libs['@babel/core@7.24.0']['purl'] == 'pkg:npm/%40babel/core@7.24.0'
    alias = libs['lodash@3.10.1']
    assert alias['purl'] == 'pkg:npm/lodash@3.10.1' and props(alias)['installed_as'] == 'old-lodash'
    assert 'installed_as' not in props(libs['@babel/core@7.24.0'])
    assert libs['x@1.0.0+build.5']['purl'] == 'pkg:npm/x@1.0.0%2Bbuild.5'


def test_input_purl_is_never_trusted():
    inv = inventory(project(packages={'node_modules/debug': {'version': '4.3.4'}}))
    inv['components'][0]['purl'] = 'pkg:npm/evil@6.6.6'
    lib, = components(ns.export(inv), 'library').values()
    assert lib['purl'] == 'pkg:npm/debug@4.3.4'


@pytest.mark.parametrize('alg,fn,name', [('sha1', hashlib.sha1, 'SHA-1'), ('sha256', hashlib.sha256, 'SHA-256'),
                                         ('sha384', hashlib.sha384, 'SHA-384'), ('sha512', hashlib.sha512, 'SHA-512')])
def test_integrity_becomes_hex_hash(alg, fn, name):
    digest = fn(b'pkg').digest()
    assert ns.hashes(f'{alg}-' + base64.b64encode(digest).decode()) == [{'alg': name, 'content': digest.hex()}]


def test_integrity_hash_on_component_and_flags_as_properties():
    result = export(project(packages={'node_modules/debug': {'version': '4.3.4', 'integrity': SRI, 'dev': True,
                                                             'optional': True}}))
    lib, = components(result, 'library').values()
    assert lib['hashes'] == [{'alg': 'SHA-512', 'content': DIGEST.hex()}]
    p = props(lib)
    assert p['dev'] == 'true' and p['optional'] == 'true' and 'peer' not in p
    assert result['counts']['unhashed'] == 0


def test_all_zero_digest_of_the_right_length_is_still_a_hash():
    assert ns.hashes('sha512-' + 'A' * 86 + '==') == [{'alg': 'SHA-512', 'content': '00' * 64}]


@pytest.mark.parametrize('value', [
    'sha256-' + base64.b64encode(b'x' * 31).decode(),             # wrong length for the algorithm
    'sha512-' + base64.b64encode(DIGEST).decode() + ' sha1-abc',  # multiple tokens
    'md5-' + base64.b64encode(b'x' * 16).decode(),
    'sha512-' + '*' * 88,
    None, 7,
])
def test_unusable_integrity_asserts_no_hash(value):
    assert ns.hashes(value) is None


def test_component_with_wrong_length_integrity_is_exported_without_hash_and_counted():
    inv = inventory(project(packages={'node_modules/debug': {'version': '4.3.4', 'integrity': SRI}}))
    inv['components'][0]['integrity'] = 'sha512-' + base64.b64encode(b'x' * 63).decode()
    result = ns.export(inv)
    lib, = components(result, 'library').values()
    assert 'hashes' not in lib
    assert result['counts']['unhashed'] == 1
    assert any('integrity value(s) did not decode' in g for g in result['gaps'])


def test_workspace_and_link_are_represented_by_the_workspace():
    result = export(project(packages={
        '': {'name': 'mono', 'version': '1.0.0', 'workspaces': ['packages/*']},
        'packages/web': {'name': 'web', 'version': '0.1.0'},
        'node_modules/web': {'link': True, 'resolved': 'packages/web'},
        'packages/web/node_modules/react': {'version': '18.2.0'},
    }))
    apps = components(result, 'application')
    ws = apps['mrpatchy:npm:host:app|packages/web']
    assert ws['name'] == 'web' and ws['version'] == '0.1.0' and 'purl' not in ws
    assert props(ws)['linked_as'] == 'node_modules/web'
    lib, = components(result, 'library').values()
    assert lib['name'] == 'react' and props(lib)['workspace'] == 'packages/web'
    assert 'mrpatchy:npm:host:app|node_modules/web' not in components(result)
    deps = {d['ref']: d['dependsOn'] for d in result['bom']['dependencies']}
    assert deps['mrpatchy:npm-project:host:app'] == [
        'mrpatchy:npm:host:app|packages/web', 'mrpatchy:npm:host:app|packages/web/node_modules/react']
    assert result['counts']['links'] == 1 and result['counts']['workspaces'] == 1
    assert composition(result, 'complete') == ['mrpatchy:npm-project:host:app']


def test_link_to_missing_workspace_leaves_project_incomplete():
    result = export(project(packages={'node_modules/web': {'link': True, 'resolved': 'packages/web'}}))
    assert composition(result, 'incomplete') == ['mrpatchy:npm-project:host:app']
    assert any('link(s) point to a workspace that was not exported' in g for g in result['gaps'])


def test_compositions_for_each_project_status():
    result = export(
        project('ok', path='/srv/ok', packages={'node_modules/a': {'version': '1.0.0'}}),
        project('closed', path='/srv/closed', accessible=False),
        project('nomap', path='/srv/nomap'),
        project('old', path='/srv/old', version=1, packages={'node_modules/a': {'version': '1.0.0'}}),
        project('bad', path='/srv/bad', packages={'node_modules/a': {'version': '1.0.0'},
                                                  'node_modules/b': {'version': 'latest'}}),
    )
    assert composition(result, 'complete') == ['mrpatchy:npm-project:host:ok']
    assert composition(result, 'incomplete') == ['mrpatchy:npm-project:host:bad']
    assert composition(result, 'unknown') == ['mrpatchy:npm-project:host:closed', 'mrpatchy:npm-project:host:nomap',
                                              'mrpatchy:npm-project:host:old']
    statuses = {props(c)['status'] for c in components(result, 'application').values()}
    assert statuses == {'accessible', 'inaccessible', 'unreadable', 'unsupported'}
    libs = [c for c in result['bom']['compositions'] if 'dependencies' in c]
    assert libs == [{'aggregate': 'unknown', 'dependencies': sorted(components(result, 'library'))}]
    assert result['counts']['complete'] == 1 and result['counts']['unknown'] == 3


def test_truncated_project_is_incomplete(monkeypatch):
    monkeypatch.setattr(npm, 'MAX_PACKAGES', 1)
    result = export(project(packages={'node_modules/a': {'version': '1.0.0'}, 'node_modules/b': {'version': '1.0.0'}}))
    assert composition(result, 'incomplete') == ['mrpatchy:npm-project:host:app']


def test_skipped_component_downgrades_only_its_project():
    inv = inventory(project('a', path='/srv/a', packages={'node_modules/x': {'version': '1.0.0'}}),
                    project('b', path='/srv/b', packages={'node_modules/y': {'version': '1.0.0'}}))
    inv['components'][0]['version'] = 'not-semver'
    result = ns.export(inv)
    assert composition(result, 'incomplete') == ['mrpatchy:npm-project:host:a']
    assert composition(result, 'complete') == ['mrpatchy:npm-project:host:b']
    assert result['counts']['skipped'] == 1


def test_unattributable_component_downgrades_every_project():
    inv = inventory(project(packages={'node_modules/x': {'version': '1.0.0'}}))
    inv['components'].append({'key': 'host:ghost|node_modules/y', 'project': 'host:ghost'})
    result = ns.export(inv)
    assert composition(result, 'incomplete') == ['mrpatchy:npm-project:host:app']
    assert composition(result, 'complete') == []


def test_component_in_non_accessible_project_is_not_exported():
    inv = inventory(project(accessible=False))
    inv['components'].append({'key': 'host:app|node_modules/x', 'project': 'host:app', 'kind': 'package',
                              'install_path': 'node_modules/x', 'name': 'x', 'version': '1.0.0'})
    result = ns.export(inv)
    assert components(result, 'library') == {}
    assert result['counts']['skipped'] == 1


def test_rejected_project_record_is_a_gap_not_incomplete():
    result = export(project(packages={'node_modules/x': {'version': '1.0.0'}}), {'id': 'bad'})
    assert composition(result, 'complete') == ['mrpatchy:npm-project:host:app']
    assert any('malformed, unattributable or duplicate project record' in g for g in result['gaps'])


def test_missing_rejected_count_is_incomplete():
    inv = inventory(project(packages={'node_modules/x': {'version': '1.0.0'}}))
    del inv['rejected']
    result = ns.export(inv)
    assert composition(result, 'incomplete') == ['mrpatchy:npm-project:host:app']
    assert any('did not state a valid rejected-record count' in g for g in result['gaps'])


def test_duplicate_project_keys_drop_both():
    inv = inventory(project(packages={'node_modules/x': {'version': '1.0.0'}}))
    inv['projects'].append(copy.deepcopy(inv['projects'][0]))
    result = ns.export(inv)
    assert result['counts']['projects'] == 0 and components(result) == {}
    assert result['counts']['skipped'] == 3  # two project copies and the orphaned component


@pytest.mark.parametrize('mutate', [
    lambda c: c.update(key='host:app|node_modules/other'),
    lambda c: c.update(install_path='../escape'),
    lambda c: c.update(kind='git'),
    lambda c: c.update(name='Not A Name'),
    lambda c: c.update(dev='yes'),
    lambda c: c.update(version=None),
    lambda c: c.update(integrity=['sha512-x']),
    lambda c: c.update(project=['host:app']),
])
def test_malformed_components_are_skipped(mutate):
    inv = inventory(project(packages={'node_modules/x': {'version': '1.0.0'}}))
    mutate(inv['components'][0])
    result = ns.export(inv)
    assert components(result, 'library') == {} and result['counts']['skipped'] == 1


@pytest.mark.parametrize('mutate', [
    lambda p: p.update(key='host:app/../x'),
    lambda p: p.update(scope='global'),
    lambda p: p.update(status='fine'),
    lambda p: p.update(workload='docker:' + CID),
    lambda p: p.update(path='relative'),
    lambda p: p.update(rejected=-1),
])
def test_malformed_projects_are_skipped(mutate):
    inv = inventory(project(packages={'node_modules/x': {'version': '1.0.0'}}))
    mutate(inv['projects'][0])
    result = ns.export(inv)
    assert result['counts']['projects'] == 0 and components(result) == {}


def test_workload_key_must_match_its_workload():
    inv = inventory(workload(packages={'node_modules/x': {'version': '1.0.0'}}))
    inv['projects'][0]['workload'] = 'docker:' + CID2
    assert ns.export(inv)['counts']['projects'] == 0


@pytest.mark.parametrize('value', [None, [], 'x', {'projects': 'x', 'components': 5}, {'projects': [None]}])
def test_empty_or_malformed_inventory_gives_valid_empty_fragment(value):
    result = ns.export(value)
    assert result['bom'] == {'specVersion': '1.5', 'components': [], 'dependencies': [], 'compositions': []}
    assert any('No valid npm project was supplied' in g for g in result['gaps'])
    json.dumps(result)


def test_inventory_gaps_carry_over_once():
    inv = inventory(project(accessible=False))
    result = ns.export(inv)
    for gap in inv['gaps']:
        assert result['gaps'].count(gap) == 1
    assert result['gaps'][:len(ns.GAPS)] == ns.GAPS


def test_export_is_deterministic_json_round_trip_and_does_not_mutate_input():
    inv = inventory(
        project('b', path='/srv/b', packages={'node_modules/z': {'version': '1.0.0', 'integrity': SRI},
                                             'node_modules/a': {'version': '2.0.0'}}),
        workload(packages={'node_modules/@s/q': {'version': '0.0.1', 'peer': True}}),
    )
    before = copy.deepcopy(inv)
    first = ns.export(inv)
    assert inv == before
    reordered = copy.deepcopy(inv)
    reordered['projects'].reverse()
    reordered['components'].reverse()
    assert ns.export(reordered) == first
    assert json.loads(json.dumps(first)) == first


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(ns.__file__).read_text())
    imported = {a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    imported |= {n.module.split('.')[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imported <= {'base64', 'binascii', 're', 'app'}
    modules = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert modules <= {'app.npm_dependency_inventory'}
