import ast
import copy
import json
import pathlib

import pytest

from app import jar_dependency_inventory as jdi
from app import jar_sbom

CID = 'a' * 64
CID2 = 'b' * 64
SHA = 'c' * 64
LOG4J = {'group_id': 'org.apache.logging.log4j', 'artifact_id': 'log4j-core', 'version': '2.17.1'}
GUAVA = {'group_id': 'com.google.guava', 'artifact_id': 'guava', 'version': '32.1.3-jre'}
LOG4J_PURL = 'pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1'
HOST_ROOT = 'host:app'
HOST_JAR = 'host:app|/opt/app/lib/log4j-core.jar'
HOST_LOG4J = HOST_JAR + '|org.apache.logging.log4j:log4j-core'


def jar(path='/opt/app/lib/log4j-core.jar', poms=(LOG4J,), **over):
    item = {'path': path, 'readable': True, 'poms': [dict(p) for p in poms]}
    item.update(over)
    return item


def host_root(*archives, **over):
    root = {'id': 'app', 'scope': 'host', 'path': '/opt/app', 'accessible': True,
            'archives': list(archives) if archives else [jar()]}
    root.update(over)
    return root


def wl_root(*archives, cid=CID, **over):
    root = {'id': 'app', 'scope': 'workload', 'runtime': 'docker', 'container_id': cid, 'path': '/opt/app',
            'accessible': True, 'archives': list(archives) if archives else [jar()]}
    root.update(over)
    return root


def inv(*roots):
    return jdi.normalize({'collected_at': 1765300000, 'roots': list(roots)})


def export(*roots):
    return jar_sbom.export(inv(*roots))


def by_ref(out):
    return {c['bom-ref']: c for c in out['bom']['components']}


def deps(out):
    return {d['ref']: d['dependsOn'] for d in out['bom']['dependencies']}


def aggregate(out, ref):
    found = [c['aggregate'] for c in out['bom']['compositions'] if ref in c.get('assemblies', [])]
    assert len(found) == 1, found
    return found[0]


def props(component):
    return {p['name'][len('mrpatchy:'):]: p['value'] for p in component['properties']}


def root_ref(key=HOST_ROOT):
    return jar_sbom.ROOT_REF_PREFIX + key


def archive_ref(key=HOST_JAR):
    return jar_sbom.ARCHIVE_REF_PREFIX + key


def lib_ref(key=HOST_LOG4J):
    return jar_sbom.REF_PREFIX + key


def test_root_archive_and_library_levels_with_exact_relationships():
    out = export(host_root())
    refs = by_ref(out)
    assert [c['type'] for c in out['bom']['components']] == ['application', 'file', 'library']
    assert out['bom']['specVersion'] == '1.5'
    assert refs[root_ref()]['name'] == '/opt/app'
    assert props(refs[root_ref()]) == {'ecosystem': 'maven', 'scope': 'host', 'path': '/opt/app',
                                       'status': 'accessible'}
    assert refs[archive_ref()]['name'] == '/opt/app/lib/log4j-core.jar'
    assert props(refs[archive_ref()]) == {'ecosystem': 'maven', 'root': HOST_ROOT, 'status': 'identified'}
    lib = refs[lib_ref()]
    assert (lib['group'], lib['name'], lib['version'], lib['purl']) == (
        'org.apache.logging.log4j', 'log4j-core', '2.17.1', LOG4J_PURL)
    assert props(lib) == {'root': HOST_ROOT, 'archive_path': '/opt/app/lib/log4j-core.jar'}
    assert deps(out) == {root_ref(): [archive_ref()], archive_ref(): [lib_ref()]}
    assert aggregate(out, root_ref()) == 'complete' and aggregate(out, archive_ref()) == 'complete'
    assert {'aggregate': 'unknown', 'dependencies': [lib_ref()]} in out['bom']['compositions']
    assert out['counts'] == {'roots': 1, 'archives': 1, 'components': 1, 'hashed_archives': 0, 'skipped': 0,
                             'complete': 2, 'incomplete': 0, 'unknown': 0}


def test_identical_coordinates_in_archives_roots_and_containers_stay_distinct():
    out = export(host_root(jar(), jar('/opt/app/plugins/copy.jar')), wl_root(), wl_root(cid=CID2))
    libs = [c for c in out['bom']['components'] if c['type'] == 'library']
    assert len(libs) == 4 and len({c['bom-ref'] for c in libs}) == 4
    assert {c['purl'] for c in libs} == {LOG4J_PURL}
    workloads = sorted(props(c).get('workload', '') for c in libs)
    assert workloads == ['', '', f'docker:{CID}', f'docker:{CID2}']
    wl_key = f'workload:docker:{CID}:app'
    assert deps(out)[root_ref(wl_key)] == [archive_ref(wl_key + '|/opt/app/lib/log4j-core.jar')]
    assert props(by_ref(out)[root_ref(wl_key)])['workload'] == f'docker:{CID}'
    assert props(by_ref(out)[root_ref(wl_key)])['scope'] == 'workload'


def test_each_archive_depends_only_on_its_own_coordinates():
    out = export(host_root(jar(), jar('/opt/app/lib/guava.jar', poms=(GUAVA,))))
    guava_jar = 'host:app|/opt/app/lib/guava.jar'
    assert deps(out)[archive_ref(guava_jar)] == [lib_ref(guava_jar + '|com.google.guava:guava')]
    assert deps(out)[archive_ref()] == [lib_ref()]
    assert deps(out)[root_ref()] == [archive_ref(guava_jar), archive_ref()]


def test_shaded_archive_marks_each_coordinate_and_takes_no_identity():
    out = export(host_root(jar('/opt/app/fat.jar', poms=(LOG4J, GUAVA))))
    refs = by_ref(out)
    fat = 'host:app|/opt/app/fat.jar'
    archive = refs[archive_ref(fat)]
    assert props(archive)['status'] == 'shaded'
    assert 'purl' not in archive and 'version' not in archive and 'group' not in archive
    libs = [c for c in out['bom']['components'] if c['type'] == 'library']
    assert len(libs) == 2 and all(props(c)['shaded'] == 'true' for c in libs)
    assert len(deps(out)[archive_ref(fat)]) == 2
    assert aggregate(out, archive_ref(fat)) == 'complete'


def test_nested_archive_records_its_parent_and_is_distinct():
    nested = '/opt/app/boot.jar!/BOOT-INF/lib/log4j-core.jar'
    out = export(host_root(jar('/opt/app/boot.jar', poms=(GUAVA,)), jar(nested)))
    refs = by_ref(out)
    key = 'host:app|' + nested
    assert props(refs[archive_ref(key)])['parent_archive'] == '/opt/app/boot.jar'
    assert 'parent_archive' not in props(refs[archive_ref('host:app|/opt/app/boot.jar')])
    assert deps(out)[archive_ref(key)] == [lib_ref(key + '|org.apache.logging.log4j:log4j-core')]


def test_archive_hash_is_on_the_file_never_on_a_library():
    out = export(host_root(jar(sha256=SHA)))
    refs = by_ref(out)
    assert refs[archive_ref()]['hashes'] == [{'alg': 'SHA-256', 'content': SHA}]
    assert 'hashes' not in refs[lib_ref()]
    assert out['counts']['hashed_archives'] == 1
    assert any('not verified' in g for g in out['gaps'])


def test_purl_and_coordinates_are_recomputed_not_trusted():
    inventory = inv(host_root())
    inventory['components'][0]['purl'] = 'pkg:maven/evil/evil@6.6.6'
    lib = by_ref(jar_sbom.export(inventory))[lib_ref()]
    assert lib['purl'] == LOG4J_PURL
    special = {'group_id': 'org.ex', 'artifact_id': 'a', 'version': '1.0+build'}
    lib = next(c for c in export(host_root(jar(poms=(special,))))['bom']['components'] if c['type'] == 'library')
    assert lib['purl'] == 'pkg:maven/org.ex/a@1.0%2Bbuild'


def test_component_whose_key_disagrees_with_its_coordinates_is_skipped():
    inventory = inv(host_root())
    inventory['components'][0]['artifact_id'] = 'log4j-api'
    out = jar_sbom.export(inventory)
    assert out['counts']['components'] == 0 and out['counts']['skipped'] == 1
    assert aggregate(out, archive_ref()) == 'incomplete'
    assert aggregate(out, root_ref()) == 'complete'


@pytest.mark.parametrize('field,value', [
    ('version', '${project.version}'), ('group_id', '../etc'), ('root', 'host:other'),
    ('archive_path', '/opt/app/other.jar'), ('archive', 'host:app|/opt/app/missing.jar'),
])
def test_malformed_or_misattributed_components_are_skipped(field, value):
    inventory = inv(host_root())
    inventory['components'][0][field] = value
    out = jar_sbom.export(inventory)
    assert out['counts']['components'] == 0 and out['counts']['skipped'] == 1
    assert not [c for c in out['bom']['components'] if c['type'] == 'library']


def test_unattributable_component_makes_every_assembly_incomplete():
    inventory = inv(host_root(), wl_root())
    inventory['components'].append({'key': 'x', 'archive': 'nowhere', 'root': 'nowhere'})
    out = jar_sbom.export(inventory)
    assemblies = [c for c in out['bom']['compositions'] if 'assemblies' in c]
    assert assemblies == [{'aggregate': 'incomplete', 'assemblies': [
        root_ref(), root_ref(f'workload:docker:{CID}:app'), archive_ref(),
        archive_ref(f'workload:docker:{CID}:app|/opt/app/lib/log4j-core.jar')]}]


def test_component_naming_a_known_root_only_marks_that_root():
    inventory = inv(host_root(), wl_root())
    inventory['components'].append({'key': 'x', 'archive': 'host:app|/opt/app/gone.jar', 'root': HOST_ROOT})
    out = jar_sbom.export(inventory)
    assert aggregate(out, root_ref()) == 'incomplete'
    assert aggregate(out, root_ref(f'workload:docker:{CID}:app')) == 'complete'
    assert aggregate(out, archive_ref()) == 'complete'


def test_unreadable_and_unidentified_archives_are_visible_but_unknown():
    out = export(host_root(jar(), jar('/opt/app/a.jar', readable=False), jar('/opt/app/b.jar', poms=())))
    refs = by_ref(out)
    unreadable = archive_ref('host:app|/opt/app/a.jar')
    unidentified = archive_ref('host:app|/opt/app/b.jar')
    assert props(refs[unreadable])['status'] == 'unreadable'
    assert props(refs[unidentified])['status'] == 'unidentified'
    assert deps(out)[unreadable] == [] and deps(out)[unidentified] == []
    assert aggregate(out, unreadable) == 'unknown' and aggregate(out, unidentified) == 'unknown'
    assert aggregate(out, root_ref()) == 'complete' and aggregate(out, archive_ref()) == 'complete'
    assert out['counts']['unknown'] == 2


def test_inaccessible_and_unreadable_roots_are_unknown():
    out = export(host_root(accessible=False), wl_root(archives='nope'))
    assert aggregate(out, root_ref()) == 'unknown'
    assert aggregate(out, root_ref(f'workload:docker:{CID}:app')) == 'unknown'
    assert deps(out) == {root_ref(): [], root_ref(f'workload:docker:{CID}:app'): []}
    assert any('was not accessible' in g for g in out['gaps'])


def test_rejected_pom_record_makes_its_archive_incomplete():
    out = export(host_root(jar(poms=(LOG4J, {'group_id': 'x'}))))
    assert aggregate(out, archive_ref()) == 'incomplete'
    assert aggregate(out, root_ref()) == 'complete'


def test_conflicting_versions_make_the_archive_incomplete():
    newer = dict(GUAVA, version='33.0.0-jre')
    out = export(host_root(jar(poms=(LOG4J, GUAVA, newer))))
    assert aggregate(out, archive_ref()) == 'incomplete'
    assert [c['name'] for c in out['bom']['components'] if c['type'] == 'library'] == ['log4j-core']
    assert any('conflicting coordinate versions' in g for g in out['gaps'])


def test_listed_conflict_alone_makes_the_archive_incomplete():
    # normalize also counts a conflict as rejected; the conflict list must
    # still fail closed if that count is absent or zero.
    newer = dict(GUAVA, version='33.0.0-jre')
    inventory = inv(host_root(jar(poms=(LOG4J, GUAVA, newer))))
    inventory['archives'][0]['rejected'] = 0
    out = jar_sbom.export(inventory)
    assert aggregate(out, archive_ref()) == 'incomplete'
    inventory['conflicts'] = ['host:app|/opt/app/unlisted.jar|g:a']
    assert aggregate(jar_sbom.export(inventory), root_ref()) == 'incomplete'


def test_truncated_archive_is_incomplete(monkeypatch):
    monkeypatch.setattr(jdi, 'MAX_POMS', 1)
    out = export(host_root(jar(poms=(LOG4J, GUAVA))))
    assert aggregate(out, archive_ref()) == 'incomplete'


def test_skipped_archive_record_makes_its_root_incomplete():
    out = export(host_root(jar(), {'path': '/elsewhere/x.jar', 'readable': True}))
    assert aggregate(out, root_ref()) == 'incomplete'
    assert aggregate(out, archive_ref()) == 'complete'


def test_tampered_archive_record_is_skipped_and_marks_its_root():
    inventory = inv(host_root(), wl_root())
    inventory['archives'][0]['key'] = 'host:app|/opt/app/other.jar'
    out = jar_sbom.export(inventory)
    assert archive_ref() not in by_ref(out)
    assert aggregate(out, root_ref()) == 'incomplete'
    assert aggregate(out, root_ref(f'workload:docker:{CID}:app')) == 'complete'
    # Its component now names an archive that was not exported.
    assert out['counts']['skipped'] == 2 and out['counts']['components'] == 1


@pytest.mark.parametrize('field,value', [
    ('sha256', 'C' * 64), ('status', 'guessed'), ('rejected', -1), ('truncated', 'no'),
    ('path', '/opt/app/../etc/x.jar'),
])
def test_malformed_archive_fields_are_skipped(field, value):
    inventory = inv(host_root())
    inventory['archives'][0][field] = value
    out = jar_sbom.export(inventory)
    assert out['counts']['archives'] == 0 and out['counts']['components'] == 0
    assert aggregate(out, root_ref()) == 'incomplete'


def test_duplicate_root_keys_drop_both_copies_without_downgrading_others():
    inventory = inv(host_root(), wl_root())
    inventory['roots'].append(copy.deepcopy(inventory['roots'][0]))
    out = jar_sbom.export(inventory)
    assert root_ref() not in by_ref(out) and archive_ref() not in by_ref(out)
    assert out['counts']['roots'] == 1 and out['counts']['components'] == 1
    assert aggregate(out, root_ref(f'workload:docker:{CID}:app')) == 'complete'


def test_duplicate_archive_keys_drop_both_copies():
    inventory = inv(host_root())
    inventory['archives'].append(copy.deepcopy(inventory['archives'][0]))
    out = jar_sbom.export(inventory)
    assert out['counts']['archives'] == 0 and out['counts']['components'] == 0
    assert aggregate(out, root_ref()) == 'incomplete'


@pytest.mark.parametrize('root', [
    {'key': 'host:app', 'scope': 'host', 'workload': 'docker:' + CID, 'path': '/opt/app', 'status': 'accessible'},
    {'key': 'workload:docker:' + CID + ':app', 'scope': 'workload', 'workload': 'docker:' + CID2,
     'path': '/opt/app', 'status': 'accessible'},
    {'key': 'host:app', 'scope': 'host', 'workload': None, 'path': 'relative', 'status': 'accessible'},
    {'key': 'host:app', 'scope': 'host', 'workload': None, 'path': '/opt/app', 'status': 'partial'},
    {'key': 'evil key', 'scope': 'host', 'workload': None, 'path': '/opt/app', 'status': 'accessible'},
    'not-a-dict',
])
def test_malformed_roots_are_skipped(root):
    out = jar_sbom.export({'roots': [root], 'archives': [], 'components': [], 'rejected': 0})
    assert out['counts']['roots'] == 0 and out['counts']['skipped'] == 1
    assert any('unknown, not absent' in g for g in out['gaps'])


def test_rejected_root_records_carry_over_as_a_gap_without_downgrading_roots():
    out = export(host_root(), {'id': 'bad', 'scope': 'nowhere'})
    assert aggregate(out, root_ref()) == 'complete'
    assert any('scan root record' in g for g in out['gaps'])


def test_missing_rejected_count_or_bad_conflicts_make_coverage_incomplete():
    inventory = inv(host_root())
    del inventory['rejected']
    out = jar_sbom.export(inventory)
    assert aggregate(out, root_ref()) == 'incomplete' and aggregate(out, archive_ref()) == 'incomplete'
    assert any('rejected-record count' in g for g in out['gaps'])
    inventory = inv(host_root())
    inventory['conflicts'] = 'oops'
    assert aggregate(jar_sbom.export(inventory), root_ref()) == 'incomplete'


@pytest.mark.parametrize('value', [None, [], 'x', 7, {}, {'roots': 'x', 'archives': 3, 'components': None}])
def test_empty_or_malformed_inventory_yields_a_valid_empty_fragment(value):
    out = jar_sbom.export(value)
    assert out['bom']['components'] == [] and out['bom']['dependencies'] == []
    assert out['bom']['compositions'] == []
    assert any('unknown, not absent' in g for g in out['gaps'])


def test_inventory_gaps_carry_over_once():
    inventory = inv(host_root(accessible=False))
    inventory['gaps'].append(inventory['gaps'][0])
    inventory['gaps'].append(7)
    out = jar_sbom.export(inventory)
    assert len(out['gaps']) == len(set(out['gaps']))
    assert all(g in out['gaps'] for g in inv(host_root(accessible=False))['gaps'])


def test_export_bounds_are_reported(monkeypatch):
    monkeypatch.setattr(jar_sbom, 'MAX_COMPONENTS', 1)
    out = export(host_root(jar(poms=(LOG4J, GUAVA))))
    assert out['counts']['components'] == 1 and out['counts']['skipped'] == 1
    assert aggregate(out, root_ref()) == 'incomplete'
    assert any('export bounds' in g for g in out['gaps'])


def test_output_is_deterministic_and_json_round_trips():
    roots = (wl_root(jar(sha256=SHA), jar('/opt/app/fat.jar', poms=(LOG4J, GUAVA))), host_root())
    first = export(*roots)
    second = jar_sbom.export(inv(*reversed(roots)))
    assert first == second
    assert json.loads(json.dumps(first)) == first
    refs = [c['bom-ref'] for c in first['bom']['components']]
    assert len(refs) == len(set(refs))
    assert {d['ref'] for d in first['bom']['dependencies']} <= set(refs)
    assert all(r in refs for d in first['bom']['dependencies'] for r in d['dependsOn'])


def test_input_inventory_is_not_mutated():
    inventory = inv(host_root(jar(sha256=SHA)))
    before = copy.deepcopy(inventory)
    jar_sbom.export(inventory)
    assert inventory == before


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(jar_sbom.__file__).read_text())
    imported = {alias.name.split('.')[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {node.module.split('.')[0] for node in ast.walk(tree)
                 if isinstance(node, ast.ImportFrom) and node.module}
    assert imported <= {'re', 'app'}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    assert not names & {'open', 'eval', 'exec', 'subprocess', 'os'}
