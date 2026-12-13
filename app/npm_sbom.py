"""CycloneDX export contract for npm application dependencies (issue #2685, part of #336).

Pure conversion of a normalised npm dependency inventory (the output of
``app.npm_dependency_inventory.normalize``) into a CycloneDX 1.5 fragment:
``components``, ``dependencies`` and ``compositions``. Nothing here reads
files, runs npm or node, or contacts a registry. The host SBOM endpoint includes this fragment with applications=true.

npm installs one package name at several versions in one project, so a
component's identity is its install path, never its name. Every inventory
component stays its own CycloneDX component: the same ``name@version`` at two
install paths, in two projects or in two containers built from one image keeps
distinct ``bom-ref`` values and shares only the purl.

Each project is an ``application`` component that depends on exactly its own
components. A workspace folder is local code, so it is an ``application``
without a purl. A link is not a separate component: it is represented by the
workspace it points at, and a link whose target is not exported leaves its
project incomplete. Coverage is stated in ``compositions``; package-to-package
relationships, which are not collected, are ``unknown``.
"""
import base64
import binascii
import re

from app.npm_dependency_inventory import (
    INTEGRITY,
    MAX_PACKAGES,
    MAX_PROJECTS,
    MAX_VERSION,
    SEMVER,
    component_key,
    parse_install_path,
    purl,
    valid_name,
)

SPEC_VERSION = '1.5'
REF_PREFIX = 'mrpatchy:npm:'
PROJECT_REF_PREFIX = 'mrpatchy:npm-project:'
PROPERTY_PREFIX = 'mrpatchy:'
STATUSES = ('accessible', 'inaccessible', 'unreadable', 'unsupported')
SCOPES = ('host', 'workload')
KINDS = ('package', 'workspace', 'link')
FLAGS = ('dev', 'optional', 'devOptional', 'peer', 'inBundle')
MAX_COMPONENTS = MAX_PROJECTS * MAX_PACKAGES
# SRI algorithm -> (CycloneDX hash algorithm, digest length in bytes).
HASH_ALGORITHMS = {'sha1': ('SHA-1', 20), 'sha256': ('SHA-256', 32), 'sha384': ('SHA-384', 48),
                   'sha512': ('SHA-512', 64)}
# Project keys as the inventory forms them: ``host:<id>`` or
# ``workload:<runtime>:<container id>:<id>``.
_PROJECT_KEY = re.compile(r'^(?:host|workload:[a-z]+:[0-9a-f]{12,64}):[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
GAPS = [
    'Package-to-package dependency relationships are not collected; each library component depends on unknown components.',
    'Lockfile integrity values are reported metadata; hashes are not verified against installed package contents.',
]


def _prop(name, value):
    return {'name': PROPERTY_PREFIX + name, 'value': str(value)}


def hashes(integrity):
    """Return CycloneDX ``hashes`` for one SRI value, or None when it is unusable.

    Only one ``<alg>-<base64>`` token is accepted, and only when the digest
    decodes to the exact length of its algorithm. An unusable value asserts no
    hash rather than a guessed one.
    """
    if not isinstance(integrity, str) or not INTEGRITY.fullmatch(integrity):
        return None
    alg, _, encoded = integrity.partition('-')
    name, size = HASH_ALGORITHMS[alg]
    try:
        digest = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        return None
    if len(digest) != size:
        return None
    return [{'alg': name, 'content': digest.hex()}]


def _project(item):
    """Return a validated project record, or None when it is malformed."""
    if not isinstance(item, dict):
        return None
    key = item.get('key')
    if not isinstance(key, str) or not _PROJECT_KEY.fullmatch(key):
        return None
    scope = item.get('scope')
    workload = item.get('workload')
    if scope not in SCOPES or item.get('status') not in STATUSES:
        return None
    if scope == 'host' and (workload is not None or not key.startswith('host:')):
        return None
    if scope == 'workload' and (not isinstance(workload, str) or not key.startswith(f'workload:{workload}:')):
        return None
    path = item.get('path')
    if not isinstance(path, str) or not path.startswith('/'):
        return None
    rejected = item.get('rejected', 0)
    if type(rejected) is not int or rejected < 0:
        return None
    version = item.get('lockfile_version')
    return {'key': key, 'scope': scope, 'workload': workload, 'path': path, 'status': item['status'],
            'source': item.get('source') if isinstance(item.get('source'), str) else None,
            'lockfile_version': version if type(version) is int else None,
            'truncated': item.get('truncated') is True, 'rejected': rejected}


def _component(comp, projects):
    """Return a validated component record, or None when it is malformed or unattributable."""
    if not isinstance(comp, dict):
        return None
    key = comp.get('key')
    project = comp.get('project')
    install_path = comp.get('install_path')
    kind = comp.get('kind')
    if not isinstance(project, str) or project not in projects or projects[project]['status'] != 'accessible':
        return None
    if not isinstance(install_path, str) or key != component_key(project, install_path) or kind not in KINDS:
        return None
    parsed = parse_install_path(install_path)
    if parsed is None:
        return None
    prefix, installed_as = parsed
    if any(not isinstance(comp.get(flag, False), bool) for flag in FLAGS):
        return None
    name = comp.get('name')
    version = comp.get('version')
    record = {'key': key, 'project': project, 'install_path': install_path, 'kind': kind,
              'workspace': prefix or None, 'installed_as': installed_as,
              'flags': [flag for flag in FLAGS if comp.get(flag) is True]}
    if kind == 'link':
        target = comp.get('link_target')
        if installed_as is None or name != installed_as or version is not None or not isinstance(target, str):
            return None
        target_parsed = parse_install_path(target)
        if target_parsed is None or target_parsed[1] is not None:
            return None
        return {**record, 'name': name, 'version': None, 'link_target': target}
    if not valid_name(name):
        return None
    if kind == 'workspace':
        if installed_as is not None:
            return None
        if version is not None and not (isinstance(version, str) and len(version) <= MAX_VERSION
                                        and SEMVER.fullmatch(version)):
            return None
        return {**record, 'name': name, 'version': version}
    if installed_as is None or not isinstance(version, str) or len(version) > MAX_VERSION or not SEMVER.fullmatch(version):
        return None
    integrity = comp.get('integrity')
    if integrity is not None and not isinstance(integrity, str):
        return None
    return {**record, 'name': name, 'version': version, 'integrity': integrity}


def export(inventory):
    """Return ``{'bom': CycloneDX fragment, 'counts': {...}, 'gaps': [...]}``.

    Malformed projects and components are skipped and counted, never guessed.
    A skipped component that names a known project makes that project
    incomplete; one that names no known project makes every accessible project
    incomplete, because it cannot be attributed.
    """
    if not isinstance(inventory, dict):
        inventory = {}
    raw_projects = inventory.get('projects')
    raw_components = inventory.get('components')
    raw_projects = raw_projects if isinstance(raw_projects, list) else []
    raw_components = raw_components if isinstance(raw_components, list) else []
    skipped = 0
    projects = {}
    duplicates = set()
    for item in raw_projects[:MAX_PROJECTS]:
        project = _project(item)
        if project is None or project['key'] in duplicates:
            skipped += 1
            continue
        if project['key'] in projects:
            # One project key twice cannot be attributed safely: drop both.
            del projects[project['key']]
            duplicates.add(project['key'])
            skipped += 2
            continue
        projects[project['key']] = project
    over_projects = max(len(raw_projects) - MAX_PROJECTS, 0)
    over_components = max(len(raw_components) - MAX_COMPONENTS, 0)
    components = {}
    skipped_in = set()
    unattributed = over_projects > 0
    for item in raw_components[:MAX_COMPONENTS]:
        comp = _component(item, projects)
        if comp is not None and comp['key'] not in components:
            components[comp['key']] = comp
            continue
        skipped += 1
        owner = item.get('project') if isinstance(item, dict) else None
        if isinstance(owner, str) and owner in projects:
            skipped_in.add(owner)
        elif not (isinstance(owner, str) and owner in duplicates):
            unattributed = True
    unhashed = 0
    for comp in components.values():
        if comp['kind'] == 'package' and comp['integrity'] is not None:
            comp['hashes'] = hashes(comp['integrity'])
            unhashed += comp['hashes'] is None
    rejected = inventory.get('rejected')
    if type(rejected) is not int or rejected < 0:
        unattributed = True
    # Otherwise the inventory's rejected project records are absent projects:
    # they are a carried-over gap, but they leave no exported project incomplete.
    unresolved = {}
    for comp in components.values():
        if comp['kind'] == 'link':
            target = component_key(comp['project'], comp['link_target'])
            if target not in components or components[target]['kind'] != 'workspace':
                unresolved[comp['project']] = unresolved.get(comp['project'], 0) + 1

    bom_components = []
    dependencies = []
    complete = []
    incomplete = []
    unknown = []
    library_refs = []
    for key in sorted(projects):
        project = projects[key]
        ref = PROJECT_REF_PREFIX + key
        props = [_prop('ecosystem', 'npm'), _prop('scope', project['scope']), _prop('path', project['path']),
                 _prop('status', project['status'])]
        if project['source']:
            props.append(_prop('source', project['source']))
        if project['lockfile_version'] is not None:
            props.append(_prop('lockfile_version', project['lockfile_version']))
        if project['workload']:
            props.append(_prop('workload', project['workload']))
        bom_components.append({'type': 'application', 'bom-ref': ref, 'name': project['path'], 'properties': props})
        own = sorted(c for c in components if components[c]['project'] == key and components[c]['kind'] != 'link')
        dependencies.append({'ref': ref, 'dependsOn': [REF_PREFIX + c for c in own]})
        if project['status'] != 'accessible':
            unknown.append(ref)
        elif (project['truncated'] or project['rejected'] or key in skipped_in or key in unresolved
              or unattributed):
            incomplete.append(ref)
        else:
            complete.append(ref)
    for key in sorted(components):
        comp = components[key]
        if comp['kind'] == 'link':
            continue
        ref = REF_PREFIX + key
        props = [_prop('project', comp['project']), _prop('install_path', comp['install_path'])]
        if comp['workspace']:
            props.append(_prop('workspace', comp['workspace']))
        workload = projects[comp['project']]['workload']
        if workload:
            props.append(_prop('workload', workload))
        links = sorted(c['install_path'] for c in components.values() if c['kind'] == 'link'
                       and c['project'] == comp['project'] and c['link_target'] == comp['install_path'])
        if comp['kind'] == 'workspace':
            props.extend(_prop('linked_as', path) for path in links)
            entry = {'type': 'application', 'bom-ref': ref, 'name': comp['name']}
            if comp['version'] is not None:
                entry['version'] = comp['version']
            entry['properties'] = props
            bom_components.append(entry)
            continue
        library_refs.append(ref)
        if comp['installed_as'] != comp['name']:
            props.append(_prop('installed_as', comp['installed_as']))
        props.extend(_prop(flag, 'true') for flag in comp['flags'])
        entry = {'type': 'library', 'bom-ref': ref, 'name': comp['name'], 'version': comp['version'],
                 'purl': purl(comp['name'], comp['version'])}
        if comp.get('hashes'):
            entry['hashes'] = comp['hashes']
        entry['properties'] = props
        bom_components.append(entry)
    compositions = []
    for aggregate, refs in (('complete', complete), ('incomplete', incomplete), ('unknown', unknown)):
        if refs:
            compositions.append({'aggregate': aggregate, 'assemblies': refs})
    if library_refs:
        compositions.append({'aggregate': 'unknown', 'dependencies': library_refs})

    gaps = list(GAPS)
    if not projects:
        gaps.append('No valid npm project was supplied; the exported npm dependencies are unknown, not absent.')
    if skipped:
        gaps.append(f'{skipped} malformed, duplicate or unattributable inventory record(s) were not exported.')
    if over_projects or over_components:
        gaps.append('The inventory exceeded the export bounds; records beyond them were not exported.')
    if type(rejected) is not int or rejected < 0:
        gaps.append('The inventory did not state a valid rejected-record count; coverage is incomplete.')
    if unresolved:
        count = sum(unresolved.values())
        gaps.append(f'{count} link(s) point to a workspace that was not exported; their projects are incomplete.')
    if unhashed:
        gaps.append(f'{unhashed} integrity value(s) did not decode to a full digest; no hash is asserted for them.')
    upstream = inventory.get('gaps') if isinstance(inventory.get('gaps'), list) else []
    gaps.extend(g for g in upstream if isinstance(g, str) and g not in gaps)
    counts = {'projects': len(projects), 'components': len(library_refs),
              'workspaces': sum(1 for c in components.values() if c['kind'] == 'workspace'),
              'links': sum(1 for c in components.values() if c['kind'] == 'link'),
              'skipped': skipped + over_projects + over_components, 'unhashed': unhashed,
              'complete': len(complete), 'incomplete': len(incomplete), 'unknown': len(unknown)}
    return {'bom': {'specVersion': SPEC_VERSION, 'components': bom_components, 'dependencies': dependencies,
                    'compositions': compositions}, 'counts': counts, 'gaps': gaps}
