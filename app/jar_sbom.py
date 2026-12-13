"""CycloneDX export contract for JAR (Maven) application dependencies (issue #2692, part of #336).

Pure conversion of a normalised JAR dependency inventory (the output of
``app.jar_dependency_inventory.normalize``) into a CycloneDX 1.5 fragment:
``components``, ``dependencies`` and ``compositions``. Nothing here reads
files, opens archives, runs Java or Maven, or contacts a repository. The host SBOM endpoint includes this fragment with applications=true.

Three levels are exported. Each scan root is an ``application`` component.
Each archive under it is a ``file`` component, so an archive whose coordinates
are unknown (unreadable, or without ``pom.properties``) is still visible. Each
Maven coordinate embedded in an archive is a ``library`` component keyed by its
inventory component key (root, archive path and ``groupId:artifactId``), so
the same coordinates in two archives, two roots or two containers built from
one image stay distinct components and share only the purl.

A root depends on exactly its own archives and an archive on exactly its own
embedded coordinates. The coordinates of a shaded archive are marked shaded;
none of them becomes the archive's identity. A reported archive SHA-256
belongs to the archive file, never to an embedded library. The libraries' own
pom-declared dependencies are not collected, so they are ``unknown``.
"""
import re

from app.jar_dependency_inventory import (
    ECOSYSTEM,
    MAX_ARCHIVES,
    MAX_POMS,
    MAX_ROOTS,
    SHA256,
    _coordinates,
    _root_path,
    archive_path,
    component_key,
    purl,
)

SPEC_VERSION = '1.5'
ROOT_REF_PREFIX = 'mrpatchy:maven-root:'
ARCHIVE_REF_PREFIX = 'mrpatchy:maven-archive:'
REF_PREFIX = 'mrpatchy:maven:'
PROPERTY_PREFIX = 'mrpatchy:'
SCOPES = ('host', 'workload')
ROOT_STATUSES = ('accessible', 'inaccessible', 'unreadable')
ARCHIVE_STATUSES = ('identified', 'shaded', 'unidentified', 'unreadable')
MAX_EXPORT_ARCHIVES = MAX_ROOTS * MAX_ARCHIVES
MAX_COMPONENTS = MAX_EXPORT_ARCHIVES * MAX_POMS
# Root keys as the inventory forms them: ``host:<id>`` or
# ``workload:<runtime>:<container id>:<id>``.
_ROOT_KEY = re.compile(r'^(?:host|workload:(?:docker|podman):[0-9a-f]{12,64}):[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
GAPS = [
    'Dependencies declared in embedded pom.xml files are not collected; each library component depends on unknown components.',
    'Archive SHA-256 values are reported metadata for the archive file; they are not verified and are never asserted for embedded libraries.',
]


def _prop(name, value):
    return {'name': PROPERTY_PREFIX + name, 'value': str(value)}


def _count(value):
    return value if type(value) is int and value >= 0 else None


def _root(item):
    """Return a validated root record, or None when it is malformed."""
    if not isinstance(item, dict):
        return None
    key = item.get('key')
    if not isinstance(key, str) or not _ROOT_KEY.fullmatch(key):
        return None
    scope = item.get('scope')
    workload = item.get('workload')
    if scope not in SCOPES or item.get('status') not in ROOT_STATUSES:
        return None
    if scope == 'host' and (workload is not None or not key.startswith('host:')):
        return None
    if scope == 'workload' and (not isinstance(workload, str) or not key.startswith(f'workload:{workload}:')):
        return None
    path = _root_path(item.get('path'))
    rejected = _count(item.get('rejected', 0))
    if path is None or rejected is None or not isinstance(item.get('truncated', False), bool):
        return None
    return {'key': key, 'scope': scope, 'workload': workload, 'path': path, 'status': item['status'],
            'truncated': item.get('truncated') is True, 'rejected': rejected}


def _archive(item, roots):
    """Return a validated archive record, or None when it is malformed or unattributable."""
    if not isinstance(item, dict):
        return None
    root = item.get('root')
    if not isinstance(root, str) or root not in roots or roots[root]['status'] != 'accessible':
        return None
    path = archive_path(item.get('path'), roots[root]['path'])
    if path is None or item.get('key') != f'{root}|{path}' or item.get('status') not in ARCHIVE_STATUSES:
        return None
    digest = item.get('sha256')
    if digest is not None and (not isinstance(digest, str) or not SHA256.fullmatch(digest)):
        return None
    rejected = _count(item.get('rejected', 0))
    if rejected is None or not isinstance(item.get('truncated', False), bool):
        return None
    return {'key': item['key'], 'root': root, 'path': path, 'status': item['status'], 'sha256': digest,
            'parent': path.rsplit('!/', 1)[0] if '!/' in path else None,
            'truncated': item.get('truncated') is True, 'rejected': rejected}


def _component(comp, archives):
    """Return a validated component record, or None when it is malformed or unattributable."""
    if not isinstance(comp, dict):
        return None
    archive = comp.get('archive')
    if not isinstance(archive, str) or archive not in archives:
        return None
    owner = archives[archive]
    if owner['status'] not in ('identified', 'shaded') or comp.get('root') != owner['root']:
        return None
    if comp.get('archive_path') != owner['path']:
        return None
    coords = _coordinates(comp)
    if coords is None:
        return None
    group, artifact, version = coords
    if comp.get('key') != component_key(archive, group, artifact):
        return None
    return {'key': comp['key'], 'root': owner['root'], 'archive': archive, 'group': group,
            'artifact': artifact, 'version': version}


def _owner(item, field, table):
    value = item.get(field) if isinstance(item, dict) else None
    return value if isinstance(value, str) and value in table else None


def export(inventory):
    """Return ``{'bom': CycloneDX fragment, 'counts': {...}, 'gaps': [...]}``.

    Malformed roots, archives and components are skipped and counted, never
    guessed. A skipped record that names a known root or archive makes that
    root or archive incomplete; one that names neither makes every root and
    archive incomplete, because it cannot be attributed.
    """
    if not isinstance(inventory, dict):
        inventory = {}

    def listed(name):
        value = inventory.get(name)
        return value if isinstance(value, list) else []

    raw_roots = listed('roots')
    raw_archives = listed('archives')
    raw_components = listed('components')
    raw_conflicts = inventory.get('conflicts', [])
    skipped = 0
    unattributed = False
    roots = {}
    duplicate_roots = set()
    for item in raw_roots[:MAX_ROOTS]:
        root = _root(item)
        if root is None or root['key'] in duplicate_roots:
            skipped += 1
            continue
        if root['key'] in roots:
            # One root key twice cannot be attributed safely: drop both.
            del roots[root['key']]
            duplicate_roots.add(root['key'])
            skipped += 2
            continue
        roots[root['key']] = root
    archives = {}
    duplicate_archives = set()
    skipped_roots = set()
    for item in raw_archives[:MAX_EXPORT_ARCHIVES]:
        archive = _archive(item, roots)
        if archive is not None and archive['key'] not in duplicate_archives:
            if archive['key'] not in archives:
                archives[archive['key']] = archive
                continue
            del archives[archive['key']]
            duplicate_archives.add(archive['key'])
            skipped += 1
            skipped_roots.add(archive['root'])
        skipped += 1
        owner = _owner(item, 'root', roots)
        if owner:
            skipped_roots.add(owner)
        elif not (isinstance(item, dict) and item.get('root') in duplicate_roots):
            unattributed = True
    components = {}
    skipped_archives = set()
    for item in raw_components[:MAX_COMPONENTS]:
        comp = _component(item, archives)
        if comp is not None and comp['key'] not in components:
            components[comp['key']] = comp
            continue
        skipped += 1
        owner = _owner(item, 'archive', archives)
        if owner:
            skipped_archives.add(owner)
            continue
        root = _owner(item, 'root', roots)
        if root:
            skipped_roots.add(root)
        elif not (isinstance(item, dict) and (item.get('root') in duplicate_roots
                                              or item.get('archive') in duplicate_archives)):
            unattributed = True
    over = (max(len(raw_roots) - MAX_ROOTS, 0) + max(len(raw_archives) - MAX_EXPORT_ARCHIVES, 0)
            + max(len(raw_components) - MAX_COMPONENTS, 0))
    if over:
        unattributed = True
    conflicted = set()
    if not isinstance(raw_conflicts, list) or not all(isinstance(c, str) for c in raw_conflicts):
        unattributed = True
        raw_conflicts = []
    for conflict in raw_conflicts:
        archive = conflict.rsplit('|', 1)[0]
        if archive in archives:
            conflicted.add(archive)
        elif not any(archive.startswith(dup + '|') or archive == dup for dup in duplicate_roots | duplicate_archives):
            unattributed = True
    rejected = _count(inventory.get('rejected'))
    if rejected is None:
        unattributed = True
    # Otherwise the inventory's rejected root records are absent roots: they
    # are a carried-over gap, but they leave no exported root incomplete.

    bom_components = []
    dependencies = []
    state = {'complete': [], 'incomplete': [], 'unknown': []}
    library_refs = []
    for key in sorted(roots):
        root = roots[key]
        ref = ROOT_REF_PREFIX + key
        props = [_prop('ecosystem', ECOSYSTEM), _prop('scope', root['scope']), _prop('path', root['path']),
                 _prop('status', root['status'])]
        if root['workload']:
            props.append(_prop('workload', root['workload']))
        bom_components.append({'type': 'application', 'bom-ref': ref, 'name': root['path'], 'properties': props})
        own = sorted(a for a in archives if archives[a]['root'] == key)
        dependencies.append({'ref': ref, 'dependsOn': [ARCHIVE_REF_PREFIX + a for a in own]})
        if root['status'] != 'accessible':
            state['unknown'].append(ref)
        elif root['truncated'] or root['rejected'] or key in skipped_roots or unattributed:
            state['incomplete'].append(ref)
        else:
            state['complete'].append(ref)
    hashed = 0
    for key in sorted(archives):
        archive = archives[key]
        ref = ARCHIVE_REF_PREFIX + key
        workload = roots[archive['root']]['workload']
        props = [_prop('ecosystem', ECOSYSTEM), _prop('root', archive['root']), _prop('status', archive['status'])]
        if archive['parent']:
            props.append(_prop('parent_archive', archive['parent']))
        if workload:
            props.append(_prop('workload', workload))
        entry = {'type': 'file', 'bom-ref': ref, 'name': archive['path']}
        if archive['sha256']:
            entry['hashes'] = [{'alg': 'SHA-256', 'content': archive['sha256']}]
            hashed += 1
        entry['properties'] = props
        bom_components.append(entry)
        own = sorted(c for c in components if components[c]['archive'] == key)
        dependencies.append({'ref': ref, 'dependsOn': [REF_PREFIX + c for c in own]})
        if archive['status'] in ('unreadable', 'unidentified'):
            state['unknown'].append(ref)
        elif (archive['truncated'] or archive['rejected'] or key in conflicted or key in skipped_archives
              or unattributed):
            state['incomplete'].append(ref)
        else:
            state['complete'].append(ref)
    for key in sorted(components):
        comp = components[key]
        archive = archives[comp['archive']]
        ref = REF_PREFIX + key
        library_refs.append(ref)
        props = [_prop('root', comp['root']), _prop('archive_path', archive['path'])]
        if archive['status'] == 'shaded':
            props.append(_prop('shaded', 'true'))
        workload = roots[comp['root']]['workload']
        if workload:
            props.append(_prop('workload', workload))
        bom_components.append({'type': 'library', 'bom-ref': ref, 'group': comp['group'],
                               'name': comp['artifact'], 'version': comp['version'],
                               'purl': purl(comp['group'], comp['artifact'], comp['version']),
                               'properties': props})
    compositions = [{'aggregate': aggregate, 'assemblies': refs} for aggregate, refs in state.items() if refs]
    if library_refs:
        compositions.append({'aggregate': 'unknown', 'dependencies': library_refs})

    gaps = list(GAPS)
    if not roots:
        gaps.append('No valid JAR scan root was supplied; the exported JAR dependencies are unknown, not absent.')
    if skipped:
        gaps.append(f'{skipped} malformed, duplicate or unattributable inventory record(s) were not exported.')
    if over:
        gaps.append('The inventory exceeded the export bounds; records beyond them were not exported.')
    if rejected is None:
        gaps.append('The inventory did not state a valid rejected-record count; coverage is incomplete.')
    if conflicted:
        gaps.append(f'{len(conflicted)} archive(s) had conflicting coordinate versions; they are incomplete.')
    upstream = inventory.get('gaps') if isinstance(inventory.get('gaps'), list) else []
    gaps.extend(g for g in upstream if isinstance(g, str) and g not in gaps)
    counts = {'roots': len(roots), 'archives': len(archives), 'components': len(library_refs),
              'hashed_archives': hashed, 'skipped': skipped + over,
              **{aggregate: len(refs) for aggregate, refs in state.items()}}
    return {'bom': {'specVersion': SPEC_VERSION, 'components': bom_components, 'dependencies': dependencies,
                    'compositions': compositions}, 'counts': counts, 'gaps': gaps}
