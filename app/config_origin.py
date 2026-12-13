"""Local package evidence for one fixed startup configuration path."""
from . import dpkg_provenance, persistence, rpm_provenance


def validate(inventory, name, path, field):
    data = inventory[name + '_package']
    if (not isinstance(data, dict) or set(data) != {'backend', 'packages'}
            or data['backend'] not in ('dpkg', 'rpm')
            or not any(e['path'] == path and e['kind'] == 'regular' and field in e
                       for e in inventory['entries'])):
        raise ValueError(f'Invalid {name} package evidence')
    check = persistence._validate_file_rpm if data['backend'] == 'rpm' else persistence._validate_dpkg
    check(data['packages'], {path}, 1, name)


def origin(inventory, entry, name, path):
    data = inventory.get(name + '_package')
    if not data or data['packages']['error']:
        return 'unknown'
    evidence = data['packages']
    engine = rpm_provenance if data['backend'] == 'rpm' else dpkg_provenance
    result = engine.evaluate([dict(f, sha256=entry['sha256']) for f in evidence['files']],
                             evidence['search'], evidence['packages'], schema=f'mrpatchy.{name}.v1',
                             contract_version=1, max_files=1, accepts_path=lambda p: p == path,
                             label=name, role_key='role', describe=lambda p: 'config')
    return next((r['provenance'] for r in result['records'] if r['path'] == path), 'unknown')
