"""npm application-dependency inventory contract (issue #2547, part of #336).

Pure, read-only normalisation of a bounded collector report. The report lists
npm projects and, for each one, the ``packages`` map of its lockfile
(``package-lock.json`` / ``npm-shrinkwrap.json`` lockfileVersion 2 or 3, or
the hidden ``node_modules/.package-lock.json``). Nothing here executes npm,
reads files, resolves a dependency tree or installs anything. It only
validates what a collector already produced and attributes each installed
package to exactly one project.

npm installs the same package name at several versions in one project, nested
under different ``node_modules`` directories. The identity of a component is
therefore its install path inside the project, never its name. The same
package in two projects, or in two containers built from one image, stays two
components.

``resolved`` registry URLs are never copied into the inventory, because private
registry URLs can carry credentials. Only a link's local relative target is
kept.
"""
import re
from urllib.parse import quote

from app.workload_inventory import CONTAINER_ID, RUNTIMES, workload_key

ECOSYSTEM = 'npm'
SCOPES = ('host', 'workload')
SOURCES = ('package-lock.json', 'npm-shrinkwrap.json', 'node_modules/.package-lock.json')
LOCKFILE_VERSIONS = (2, 3)
FLAGS = ('dev', 'optional', 'devOptional', 'peer', 'inBundle')
MAX_PROJECTS = 64
MAX_PACKAGES = 8192
MAX_PATH = 1024
MAX_NAME = 214
PROJECT_ID = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$')
PATH_SEGMENT = re.compile(r'^[A-Za-z0-9_.+@~-]+$')
# npm package names: optional @scope/, then URL-safe characters. Legacy
# uppercase names are still installable, so case is preserved as reported.
NAME_PART = re.compile(r'^[A-Za-z0-9~][A-Za-z0-9._~-]*$')
SCOPE_PART = re.compile(r'^@[A-Za-z0-9~][A-Za-z0-9._~-]*$')
# Semantic version as npm writes it into a lockfile. Validated, never parsed.
SEMVER = re.compile(
    r'^(0|[1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,15})\.(0|[1-9][0-9]{0,15})'
    r'(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$')
MAX_VERSION = 128
INTEGRITY = re.compile(r'^sha(?:1|256|384|512)-[A-Za-z0-9+/]{20,128}={0,2}$')
GAPS = [
    'npm dependencies are a separate inventory from OS packages, container images and Python packages; none is implied by another.',
    'Only reported projects are covered; projects, global installs and node_modules trees that were not reported are unknown.',
    'Lockfile entries are reported metadata, not verified package contents; no advisory matching is performed by this inventory.',
]


def _abs_path(value):
    if not isinstance(value, str) or not value.startswith('/') or len(value) > MAX_PATH:
        return None
    parts = value.split('/')[1:]
    if not parts or any(p in ('', '.', '..') or not PATH_SEGMENT.fullmatch(p) for p in parts):
        return None
    return value


def valid_name(name):
    """True for a syntactically valid npm package name (optionally scoped)."""
    if not isinstance(name, str) or not 0 < len(name) <= MAX_NAME:
        return False
    parts = name.split('/')
    if len(parts) == 1:
        return bool(NAME_PART.fullmatch(name)) and name not in ('node_modules', 'favicon.ico')
    if len(parts) == 2:
        return bool(SCOPE_PART.fullmatch(parts[0]) and NAME_PART.fullmatch(parts[1]))
    return False


def parse_install_path(path):
    """Split a lockfile ``packages`` key into (workspace prefix, installed name).

    ``node_modules/a/node_modules/@s/b`` -> ('', '@s/b').
    ``packages/web/node_modules/c`` -> ('packages/web', 'c').
    ``packages/web`` (a workspace folder) -> ('packages/web', None).
    Returns None for anything else, including ``..``, absolute paths and a
    ``node_modules`` directory that is not followed by exactly one package name.
    """
    if not isinstance(path, str) or not path or len(path) > MAX_PATH or path.startswith('/'):
        return None
    parts = path.split('/')
    if any(p in ('', '.', '..') or not PATH_SEGMENT.fullmatch(p) for p in parts):
        return None
    index = 0
    prefix = []
    while index < len(parts) and parts[index] != 'node_modules':
        prefix.append(parts[index])
        index += 1
    name = None
    while index < len(parts):
        if parts[index] != 'node_modules' or index + 1 >= len(parts):
            return None
        if parts[index + 1].startswith('@'):
            if index + 2 >= len(parts):
                return None
            name = parts[index + 1] + '/' + parts[index + 2]
            index += 3
        else:
            name = parts[index + 1]
            index += 2
        if not valid_name(name):
            return None
    if name is None and not prefix:
        return None
    return '/'.join(prefix), name


def purl(name, version):
    """Package URL for an npm registry package (``@`` of a scope is encoded)."""
    if name.startswith('@'):
        scope, base = name.split('/', 1)
        namespaced = quote(scope, safe='') + '/' + quote(base, safe='.-_~')
    else:
        namespaced = quote(name, safe='.-_~')
    return f'pkg:npm/{namespaced}@{quote(version, safe=".-_~")}'


def _project(item):
    """Return (key, normalised project) or None for a malformed record."""
    if not isinstance(item, dict):
        return None
    project_id = item.get('id')
    scope = item.get('scope')
    path = _abs_path(item.get('path'))
    if not isinstance(project_id, str) or not PROJECT_ID.fullmatch(project_id):
        return None
    if scope not in SCOPES or path is None or item.get('source') not in SOURCES:
        return None
    if not isinstance(item.get('accessible'), bool):
        return None
    owner = None
    if scope == 'workload':
        runtime = item.get('runtime')
        cid = item.get('container_id')
        if not isinstance(runtime, str) or runtime not in RUNTIMES:
            return None
        if not isinstance(cid, str) or not CONTAINER_ID.fullmatch(cid):
            return None
        owner = workload_key(runtime, cid)
    elif 'runtime' in item or 'container_id' in item:
        return None
    version = item.get('lockfile_version')
    if isinstance(version, bool) or not isinstance(version, int):
        version = None
    key = f'workload:{owner}:{project_id}' if owner else f'host:{project_id}'
    status = 'accessible' if item['accessible'] else 'inaccessible'
    if status == 'accessible' and version not in LOCKFILE_VERSIONS:
        status = 'unsupported'
    return key, {'key': key, 'scope': scope, 'workload': owner, 'path': path,
                 'source': item['source'], 'lockfile_version': version, 'status': status}


def component_key(project, install_path):
    """Stable identity of one installed package location in one project."""
    return f'{project}|{install_path}'


def _component(project, install_path, entry):
    """Normalise one ``packages`` entry, or return None when it is malformed."""
    parsed = parse_install_path(install_path)
    if parsed is None or not isinstance(entry, dict):
        return None
    prefix, installed_as = parsed
    flags = {}
    for flag in FLAGS:
        value = entry.get(flag, False)
        if not isinstance(value, bool):
            return None
        flags[flag] = value
    base = {'key': component_key(project['key'], install_path), 'ecosystem': ECOSYSTEM,
            'project': project['key'], 'scope': project['scope'], 'workload': project['workload'],
            'install_path': install_path, 'workspace': prefix or None, 'installed_as': installed_as, **flags}
    if entry.get('link', False) is not False:
        if entry.get('link') is not True or installed_as is None:
            return None
        target = parse_install_path(entry.get('resolved'))
        if target is None or target[1] is not None:
            return None
        return {**base, 'kind': 'link', 'name': installed_as, 'alias': False,
                'version': None, 'integrity': None, 'link_target': target[0], 'purl': None}
    version = entry.get('version')
    if installed_as is None and version is None:
        pass  # A workspace folder may omit a version; a registry package may not.
    elif not isinstance(version, str) or len(version) > MAX_VERSION or not SEMVER.fullmatch(version):
        return None
    name = entry.get('name', installed_as if installed_as is not None else prefix.rsplit('/', 1)[-1])
    if not valid_name(name):
        return None
    integrity = entry.get('integrity')
    if integrity is not None and (not isinstance(integrity, str) or not INTEGRITY.fullmatch(integrity)):
        return None
    if installed_as is None:
        # A workspace source folder: local code, not a registry download.
        return {**base, 'kind': 'workspace', 'name': name, 'alias': False, 'version': version,
                'integrity': None, 'link_target': None, 'purl': None}
    return {**base, 'kind': 'package', 'name': name, 'alias': name != installed_as, 'version': version,
            'integrity': integrity, 'link_target': None, 'purl': purl(name, version)}


def normalize(report):
    """Return a normalised npm dependency inventory for one host report.

    Malformed records are counted and skipped, never guessed. The root entry
    (``""``) describes the project itself and is not a dependency. A project
    reported twice cannot be attributed safely and is rejected with its
    components. An inaccessible, unreadable or unsupported project never
    yields components. Reports beyond the bounds set ``truncated``.
    """
    projects = {}
    components = {}
    rejected_projects = 0
    rejected = 0
    truncated = False
    projects_truncated = False
    collected_at = report.get('collected_at') if isinstance(report, dict) else None
    if isinstance(collected_at, bool) or not isinstance(collected_at, int) or not 0 < collected_at < 2 ** 40:
        collected_at = None
    raw = report.get('projects') if isinstance(report, dict) else None
    if not isinstance(raw, list):
        raw = []
    if len(raw) > MAX_PROJECTS:
        raw = raw[:MAX_PROJECTS]
        truncated = projects_truncated = True
    duplicates = set()
    for item in raw:
        parsed = _project(item)
        if parsed is None:
            rejected_projects += 1
            continue
        key, project = parsed
        if key in duplicates:
            rejected_projects += 1
            continue
        if key in projects:
            del projects[key]
            duplicates.add(key)
            rejected_projects += 2
            for ckey in [c for c in components if components[c]['project'] == key]:
                del components[ckey]
            continue
        project['truncated'] = False
        project['rejected'] = 0
        projects[key] = project
        if project['status'] != 'accessible':
            continue
        packages = item.get('packages')
        if not isinstance(packages, dict):
            project['status'] = 'unreadable'
            continue
        paths = sorted(p for p in packages if p != '') if all(isinstance(p, str) for p in packages) else None
        if paths is None:
            project['status'] = 'unreadable'
            continue
        if len(paths) > MAX_PACKAGES:
            paths = paths[:MAX_PACKAGES]
            truncated = project['truncated'] = True
        for install_path in paths:
            value = _component(project, install_path, packages[install_path])
            if value is None:
                rejected += 1
                project['rejected'] += 1
                continue
            components[value['key']] = value
    for project in projects.values():
        project['components'] = sum(1 for c in components.values() if c['project'] == project['key'])
    ordered = sorted(projects.values(), key=lambda p: p['key'])
    gaps = list(GAPS)
    if collected_at is None:
        gaps.append('Collection time is unknown; this inventory cannot be ordered against other reports.')
    if not projects:
        gaps.append('No npm project was reported; npm dependencies are unknown, not absent.')
    for project in ordered:
        where = f"{project['path']} ({project['key']})"
        if project['status'] == 'inaccessible':
            gaps.append(f'{where} was not accessible; its dependencies are unknown.')
        elif project['status'] == 'unreadable':
            gaps.append(f'{where} returned no readable packages map; its dependencies are unknown.')
        elif project['status'] == 'unsupported':
            gaps.append(f'{where} uses an unsupported lockfile version; its dependencies are unknown.')
        elif project['truncated']:
            gaps.append(f'{where} listed more than {MAX_PACKAGES} packages; it is incomplete.')
    if rejected_projects:
        gaps.append(f'{rejected_projects} malformed, unattributable or duplicate project record(s) were skipped.')
    if rejected:
        gaps.append(f'{rejected} malformed package record(s) were skipped.')
    if projects_truncated:
        gaps.append(f'More than {MAX_PROJECTS} projects were reported; the inventory is incomplete.')
    return {'ecosystem': ECOSYSTEM, 'collected_at': collected_at, 'projects': ordered,
            'components': sorted(components.values(), key=lambda c: c['key']),
            'rejected': rejected_projects + rejected, 'truncated': truncated, 'gaps': gaps}


def compare(previous, current):
    """Classify changes between two normalised inventories by component key.

    Only projects that were fully readable in both reports are compared, so a
    project that became unreadable, or a replaced container, is reported as
    unknown rather than as every package being removed. A project with any
    skipped package record is incomplete too: the skipped package may still be
    installed, so it is unknown, not removed or added (#2658).
    """
    def readable(inventory):
        return {p['key'] for p in inventory['projects']
                if p['status'] == 'accessible' and not p['truncated'] and not p.get('rejected')}

    both = readable(previous) & readable(current)
    old = {c['key']: c for c in previous['components'] if c['project'] in both}
    new = {c['key']: c for c in current['components'] if c['project'] in both}
    every = {p['key'] for p in previous['projects']} | {p['key'] for p in current['projects']}

    def identity(component):
        return component['kind'], component['name'], component['version'], component['link_target']

    return {'added': sorted(set(new) - set(old)), 'removed': sorted(set(old) - set(new)),
            'changed': sorted(k for k in set(old) & set(new) if identity(old[k]) != identity(new[k])),
            'unknown_projects': sorted(every - both)}
