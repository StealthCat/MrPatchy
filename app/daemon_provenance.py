"""Local package metadata for standard configuration files already in startup scope."""
from . import dpkg_provenance, rpm_provenance

DAEMON_CONFIGS = (
    '/etc/kdump.conf', '/etc/squid/squid.conf', '/etc/samba/smb.conf',
    '/etc/dhcp/dhcpd.conf', '/etc/ltsp/dhcpd.conf', '/etc/dovecot/dovecot.conf',
    '/etc/clamav/clamd.conf', '/etc/clamav/freshclam.conf', '/etc/freshclam.conf',
)
MAX_FILES = len(DAEMON_CONFIGS)


def config_path(path):
    return path in DAEMON_CONFIGS


def evaluate(files, search, packages, *, rpm=False):
    engine = rpm_provenance if rpm else dpkg_provenance
    return engine.evaluate(files, search, packages, schema='daemon_config_provenance',
                           contract_version=1, max_files=MAX_FILES, accepts_path=config_path,
                           label='daemon configuration', role_key='file',
                           describe=lambda path: path.rpartition('/')[2])


def validate_rpm(inventory, check):
    paths = {e['path'] for e in inventory['entries'] if e['kind'] == 'regular' and config_path(e['path'])}
    if not paths or 'startup_dpkg' in inventory:
        raise ValueError('Invalid daemon RPM evidence')
    check(inventory['daemon_rpm'], paths, MAX_FILES, 'daemon configuration')


def rpm_records(inventory):
    data = inventory.get('daemon_rpm')
    if not data:
        return {}
    if data['error']:
        return {f['path']: {'provenance': 'unknown', 'basis': data['error'], 'verification': 'none'}
                for f in data['files']}
    hashes = {e['path']: e['sha256'] for e in inventory['entries'] if e['kind'] == 'regular' and config_path(e['path'])}
    result = evaluate([{**f, 'sha256': hashes[f['path']]} for f in data['files']],
                      data['search'], data['packages'], rpm=True)
    return {r['path']: {k: r[k] for k in ('provenance', 'basis', 'verification')} for r in result['records']}
