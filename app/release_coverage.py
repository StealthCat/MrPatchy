"""Release-plan coverage (#3200): what the upgrade does with every installed package and running service.

The release transaction only lists what APT's resolver changes. This module
accounts for the rest: packages the new release no longer provides, packages
the transaction removes, and the running services that depend on either. It
proposes successor packages from package metadata and versioned names, and
checks every proposal (including one made by the AI model) against the new
release's signed package index before the plan shows it.
"""
import re

from . import apt

PACKAGE = re.compile(r'[a-z0-9][a-z0-9+.-]{1,100}')
NUMBER = re.compile(r'\d+(?:\.\d+)*')
# Kernel ABI packages are replaced through their metapackage, never by name.
UNVERSIONED_FAMILIES = ('linux-image-', 'linux-headers-', 'linux-modules-', 'linux-tools-', 'linux-cloud-tools-')
POLICY_BATCH = 200
MAX_CANDIDATES = 64
MAX_LISTED = 200
LOCAL_STATUS = '/var/lib/dpkg/status'
# Libraries follow the programs that need them; they never get a successor of their own.
LIBRARY_SECTIONS = ('libs', 'oldlibs', 'libdevel')


def available(entry):
    """True when a repository of the new release offers the package."""
    if not entry or entry.get('candidate', '') in ('', '(none)'):
        return False
    return any(line.strip() and LOCAL_STATUS not in line for line in entry.get('origin', '').splitlines())


def policy(cfg, names):
    """`apt-cache policy` for many packages; unknown names are simply absent."""
    result = {}
    names = sorted({name for name in names if PACKAGE.fullmatch(name)})
    for start in range(0, len(names), POLICY_BATCH):
        result.update(apt.parse_policy(apt.run(cfg, ['apt-cache', 'policy', '--', *names[start:start + POLICY_BATCH]])))
    # Native packages are reported with or without the architecture suffix.
    return {name.split(':')[0]: value for name, value in result.items()}


def installed_versions(status):
    return {item['name'].split(':')[0]: item['installed'] for item in apt.installed(status)}


def libraries(status):
    """Installed packages in a library section of the archive."""
    names = set()
    for paragraph in status.split('\n\n'):
        fields = dict(line.split(': ', 1) for line in paragraph.splitlines() if ': ' in line and not line.startswith(' '))
        if fields.get('Section', '').split('/')[-1] in LIBRARY_SECTIONS and fields.get('Package'):
            names.add(fields['Package'])
    return names


def classify(installed, transaction, policies):
    """Outcome per installed package: upgrade, remove, unchanged, held or unavailable."""
    rows = {}
    for row in transaction:
        rows.setdefault(row['package'], row)
        if row['action'] == 'install':
            rows[row['package']] = row
    outcomes = {}
    for name, version in installed.items():
        row = rows.get(name)
        if row:
            outcomes[name] = 'remove' if row['action'] == 'remove' else 'upgrade'
            continue
        entry = policies.get(name)
        if not available(entry):
            outcomes[name] = 'unavailable'
        elif entry['candidate'] == version:
            outcomes[name] = 'unchanged'
        else:
            outcomes[name] = 'held'
    return outcomes


def number_key(text):
    return tuple(int(part) for part in text.split('.'))


def versioned_patterns(name):
    """(head, version, tail) splits of a package name, last number first.

    `libapache2-mod-php7.4` yields the php version before the apache one."""
    if name.startswith(UNVERSIONED_FAMILIES):
        return []
    return [(name[:m.start()], m.group(), name[m.end():]) for m in reversed(list(NUMBER.finditer(name)))
            if m.start() > 0 and len(m.group()) <= 12]


def versioned_successor(cfg, name, policies_for):
    """The closest newer-numbered sibling the new release provides, or None.

    The closest one is the smallest jump from what is installed. Returns
    (successor, old number, new number)."""
    for head, version, tail in versioned_patterns(name):
        pattern = re.compile(re.escape(head) + '(' + NUMBER.pattern + ')' + re.escape(tail))
        siblings = {}
        for candidate in apt.run(cfg, ['apt-cache', 'pkgnames', head]).split():
            match = pattern.fullmatch(candidate)
            if match and candidate != name and number_key(match[1]) > number_key(version):
                siblings[candidate] = match[1]
        offered = policies_for(sorted(siblings))
        choices = [candidate for candidate in siblings if available(offered.get(candidate))]
        if choices:
            best = min(choices, key=lambda candidate: number_key(siblings[candidate]))
            return best, version, siblings[best]
    return None


def _listed(output):
    """Package names from `apt-cache rdepends` output."""
    names = set()
    for line in output.splitlines()[2:]:
        name = line.strip().lstrip('|').strip().split(':')[0]
        if name.startswith('<') or not PACKAGE.fullmatch(name):
            continue
        names.add(name)
    return names


def metadata_successors(cfg, name):
    """Packages whose metadata says they take over `name` (Replaces or Provides)."""
    replaces = _listed(apt.run(cfg, ['apt-cache', 'rdepends', '--no-pre-depends', '--no-depends', '--no-recommends',
                                     '--no-suggests', '--no-conflicts', '--no-breaks', '--no-enhances', '--', name]))
    provides = set()
    section = False
    for line in apt.run(cfg, ['apt-cache', 'showpkg', '--', name]).splitlines():
        if line.startswith('Reverse Provides:'):
            section = True
            continue
        if section and line.strip():
            candidate = line.split()[0].split(':')[0]
            if PACKAGE.fullmatch(candidate):
                provides.add(candidate)
    replaces.discard(name)
    provides.discard(name)
    return replaces, provides


def need_successor(outcomes, automatic, service_owners, library=()):
    """Removed or unprovided packages that were installed on purpose or run a service."""
    automatic = None if automatic is None else set(automatic)
    result = []
    for name, outcome in sorted(outcomes.items()):
        if outcome not in ('remove', 'unavailable'):
            continue
        if name in service_owners or (automatic is not None and name not in automatic and name not in library):
            result.append(name)
    return result


def find_successors(cfg, candidates, outcomes, transaction, installed):
    """Deterministic successors.

    Returns (found, open). `found[name]` is {'package', 'source', 'covered',
    'old', 'new'}; `covered` means the transaction already installs or keeps
    it. `open[name]` lists ambiguous metadata options for the AI step."""
    installs = {row['package']: row for row in transaction if row['action'] == 'install'}
    cache = {}

    def policies_for(names):
        missing = [name for name in names if name not in cache]
        if missing:
            fetched = policy(cfg, missing)
            for name in missing:
                cache[name] = fetched.get(name)
        return {name: cache[name] for name in names}

    def stays(name):
        return name in installs or (name in installed and outcomes.get(name) in ('upgrade', 'unchanged', 'held'))

    found, unresolved = {}, {}
    for name in candidates:
        replaces, provides = metadata_successors(cfg, name)
        # Replaces together with Provides marks a takeover. Either one alone is
        # only a hint: mariadb-server Replaces mysql-server without being it.
        strong, weak = sorted(replaces & provides), sorted(replaces - provides) + sorted(provides - replaces)
        kept = [candidate for candidate in strong + weak if stays(candidate)]
        if kept:
            found[name] = {'package': kept[0], 'source': 'metadata', 'covered': True, 'old': '', 'new': ''}
            continue
        versioned = versioned_successor(cfg, name, policies_for)
        if versioned:
            successor, old, new = versioned
            found[name] = {'package': successor, 'source': 'versioned-name', 'covered': stays(successor), 'old': old, 'new': new}
            continue
        offered = policies_for(strong + weak)
        options = [candidate for candidate in strong + weak if available(offered.get(candidate))]
        takeover = [candidate for candidate in strong if candidate in options]
        if len(takeover) == 1:
            found[name] = {'package': takeover[0], 'source': 'metadata', 'covered': False, 'old': '', 'new': ''}
        else:
            unresolved[name] = options[:8]
    return found, unresolved


def accept_ai(cfg, asked, proposals, outcomes, transaction, installed):
    """Keep only AI proposals the new release's index confirms.

    Returns (found, rejected) where rejected maps a package to the reason."""
    installs = {row['package'] for row in transaction if row['action'] == 'install'}
    found, rejected = {}, {}
    wanted = sorted({item['successor'] for item in proposals if PACKAGE.fullmatch(item.get('successor', ''))})
    offered = policy(cfg, wanted) if wanted else {}
    for item in proposals:
        name, successor = item.get('package', ''), item.get('successor', '')
        if name not in asked or name in found or name in rejected:
            continue
        if not successor:
            rejected[name] = 'No replacement proposed: ' + item.get('reason', '')[:300]
        elif not PACKAGE.fullmatch(successor) or successor == name or successor.startswith(UNVERSIONED_FAMILIES):
            rejected[name] = 'The proposed replacement name was not accepted'
        elif not available(offered.get(successor)):
            rejected[name] = 'The proposed replacement ' + successor + ' is not provided by the new release'
        else:
            covered = successor in installs or (successor in installed and outcomes.get(successor) != 'remove')
            found[name] = {'package': successor, 'source': 'ai', 'covered': covered, 'old': '', 'new': '',
                           'reason': item.get('reason', '')[:500]}
    for name in asked:
        if name not in found and name not in rejected:
            rejected[name] = 'No replacement proposed'
    return found, rejected


def mapped(text, successor):
    """Carry a predecessor's versioned path or unit name over to its successor."""
    old, new = successor.get('old', ''), successor.get('new', '')
    if not old or not new:
        return text
    return re.sub(r'(?<![0-9.])' + re.escape(old) + r'(?![0-9])', new, text)


def summary(outcomes, transaction, installed):
    counts = {key: 0 for key in ('upgrade', 'unchanged', 'remove', 'unavailable', 'held')}
    for outcome in outcomes.values():
        counts[outcome] += 1
    counts['installed'] = len(installed)
    counts['new'] = sum(1 for row in transaction if row['action'] == 'install' and row['package'] not in installed)
    return counts
