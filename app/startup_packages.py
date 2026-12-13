"""Bind optional package reports to the files hashed in one startup receipt."""
from . import (daemon_provenance, cups_provenance, dbus_provenance, strongswan_provenance, cloud_init_provenance, collectd_provenance, exim_provenance, fail2ban_provenance,
               gdm_provenance, tcp_wrappers_provenance)

GROUPS = {
    'daemon': (daemon_provenance, daemon_provenance.config_path),
    'cups': (cups_provenance, cups_provenance.config_path),
    'dbus': (dbus_provenance, dbus_provenance.service_path),
    'strongswan': (strongswan_provenance, strongswan_provenance.config_path),
    'cloud_init': (cloud_init_provenance, cloud_init_provenance.script_path),
    'collectd': (collectd_provenance, collectd_provenance.collectd_path),
    'exim': (exim_provenance, exim_provenance.exim_path),
    'fail2ban': (fail2ban_provenance, fail2ban_provenance.fail2ban_path),
    'gdm': (gdm_provenance, gdm_provenance.gdm_path),
    'tcp_wrappers': (tcp_wrappers_provenance, tcp_wrappers_provenance.table_path),
}


def validate(groups, entries, check):
    if not isinstance(groups, dict) or not groups or set(groups) - GROUPS.keys():
        raise ValueError('Invalid startup package groups')
    for name, data in groups.items():
        module, accepts = GROUPS[name]
        paths = {e['path'] for e in entries if e['kind'] == 'regular' and accepts(e['path'])}
        check(data, paths, module.MAX_FILES, name)


def rpm_origin(entry, owners, *, per_file=False):
    path = entry['path']
    status = 'unknown'
    basis = 'rpm_unavailable' if owners is None or per_file else 'rpm_unlisted'
    if owners and path in owners:
        status, basis = 'unverifiable', 'rpm_owned'
        if owners[path]:
            if owners[path] == entry['sha256']:
                basis = 'rpm_local_match'
            else:
                status, basis = 'modified', 'rpm_local_mismatch'
    return {'provenance': status, 'basis': basis, 'verification': 'none'}


def evaluate(inventory):
    """Return compact, derived labels only. Raw dpkg output stays in the receipt."""
    groups = inventory.get('startup_dpkg')
    if not groups:
        records = daemon_provenance.rpm_records(inventory)
        configs = {e['path'] for e in inventory['entries'] if 'collectd' in e}
        for key, accepts in (('exim_host', lambda path:path.startswith('/etc/exim/')),
                             ('cups_host', cups_provenance.config_path),
                             ('gdm_host', lambda path: path.startswith(('/etc/gdm/','/etc/gdm3/'))),
                             ('collectd_host', configs.__contains__),
                             ('dbus_host', dbus_provenance.service_path),
                             ('fail2ban_host', fail2ban_provenance.fail2ban_path),
                             ('ipsec_host', strongswan_provenance.config_path),
                             ('cloud_init_host', cloud_init_provenance.script_path)):
            host = inventory.get(key, {})
            if 'rpm' not in host:
                continue
            owners = host['rpm']
            for entry in inventory['entries']:
                path = entry['path']
                if entry['kind'] != 'regular' or not accepts(path):
                    continue
                records[path] = rpm_origin(entry, owners, per_file=key=='dbus_host')
        return records, None
    hashes = {e['path']: e['sha256'] for e in inventory['entries'] if e['kind'] == 'regular'}
    records = {}
    fail2ban = None
    for name, data in groups.items():
        if data['error']:
            for f in data['files']:
                records[f['path']] = {'provenance': 'unknown', 'basis': data['error']}
            continue
        files = [{**f, 'sha256': hashes[f['path']]} for f in data['files']]
        result = GROUPS[name][0].evaluate(files, data['search'], data['packages'])
        if name == 'fail2ban':
            fail2ban = result
        for r in result['records']:
            records[r['path']] = {k: r[k] for k in ('provenance', 'basis', 'verification')}
    return records, fail2ban


def jail_review(assessment, evidence):
    if evidence is None:
        return None
    result = fail2ban_provenance.jail_origins(assessment, evidence)
    rows = result['review']
    return {'complete': result['complete'], 'total': len(rows),
            'review': [{**r, 'used_by': r['used_by'][:16], 'users_total': len(r['used_by'])}
                       for r in rows[:64]]}
