"""Startup Files evaluation of D-Bus system-bus activation from reported service keys (#1874 increment 4).

The startup page runs app/dbus_system_activation once over the reduced keys and readdir order agents report and
shows which program each activatable name starts, through which route and as which account. The default
<servicedir> list and --systemd-activation are assumed and disclosed as blocking gaps, so it is never complete.
"""
from types import SimpleNamespace

from app import dbus_system_activation as contract
from app import persistence, startup_inventory
from target import agent

LOCAL, USR, LIB = contract.DEFAULT_SERVICE_DIRS


def row(path, data=None, kind='regular', target=None):
    entry = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1}
    if kind == 'regular':
        entry['sha256'] = 'a' * 64
        entry['dbus_service'] = agent.parse_dbus_service(data)
    else:
        entry['target'] = target
    return entry


def inventory(files, order, missing=(), state='collected', extra=()):
    """files maps path -> bytes; order maps directory -> readdir names (omitted directories are unordered)."""
    entries = [row(path, data) for path, data in files.items()] + list(extra)
    return {'scope': list(contract.DEFAULT_SERVICE_DIRS), 'state': state, 'entries': entries,
            'gaps': [] if state == 'collected' else ['x: y'], 'skipped': 0 if state == 'collected' else 1,
            'missing_roots': list(missing), 'dbus_service_order': order}


PLANTED = b'[D-BUS Service]\nName=org.example.Planted\nExec=/bin/sh -c "touch /tmp/x"\nUser=root\n'
SHADOWED = b'[D-BUS Service]\nName=org.example.Planted\nExec=/usr/libexec/real\nUser=root\n'
HOSTNAME = (b'[D-BUS Service]\nName=org.freedesktop.hostname1\nExec=/bin/false\nUser=root\n'
            b'SystemdService=dbus-org.freedesktop.hostname1.service\n')
SYSTEMD = b'[D-BUS Service]\nName=org.freedesktop.systemd1\nExec=/bin/false\nUser=root\n'
BROKEN = b'[D-BUS Service]\nName=org.example.Broken\nExec=p \\q\nUser=root\n'
NOBODY = b'[D-BUS Service]\nName=org.example.Nobody\nExec=/usr/lib/x/helper --flag\nUser=nobody\n'


def ubuntu():
    files = {LOCAL + '/org.example.Planted.service': PLANTED,
             USR + '/org.example.Planted.service': SHADOWED,
             USR + '/org.freedesktop.hostname1.service': HOSTNAME,
             USR + '/org.freedesktop.systemd1.service': SYSTEMD,
             USR + '/org.example.Broken.service': BROKEN,
             USR + '/org.example.Nobody.service': NOBODY}
    order = {LOCAL: ['org.example.Planted.service'],
             USR: ['org.freedesktop.hostname1.service', 'org.example.Planted.service', 'org.example.Broken.service',
                   'org.freedesktop.systemd1.service', 'org.example.Nobody.service'],
             LIB: []}
    return inventory(files, order)


def codes(view):
    return {g['code']: g['blocking'] for g in view['gaps']}


def by_name(view):
    return {s['name']: s for s in view['services']}


def test_view_reports_routes_argv_and_accounts_and_matches_the_raw_bytes_contract():
    report = ubuntu()
    persistence.validate(report)
    view = startup_inventory.dbus_system_view(report)
    services = by_name(view)
    assert set(services) == {'org.example.Planted', 'org.freedesktop.hostname1', 'org.freedesktop.systemd1',
                             'org.example.Nobody'}
    planted = services['org.example.Planted']
    # /usr/local/share loads first, so its Exec runs through the setuid helper, as root.
    assert planted['route'] == 'launch_helper' and planted['runs'] is True and planted['run_as'] == 'root'
    assert planted['argv'] == ['/bin/sh', '-c', 'touch /tmp/x'] and planted['helper_file'] == LOCAL + '/org.example.Planted.service'
    assert planted['helper_argv'] == [contract.HELPER, 'org.example.Planted']
    assert planted['daemon_entry']['path'] == LOCAL + '/org.example.Planted.service'
    assert services['org.freedesktop.hostname1']['route'] == 'systemd_unit'
    assert services['org.freedesktop.hostname1']['unit'] == 'dbus-org.freedesktop.hostname1.service'
    assert services['org.freedesktop.systemd1']['route'] == 'waits_for_systemd' and services['org.freedesktop.systemd1']['runs'] is False
    assert services['org.example.Nobody']['run_as'] == 'nobody'
    skipped = {s['path']: s for s in view['skipped_files']}
    assert skipped[USR + '/org.example.Broken.service']['detail'] == 'invalid_escape'
    assert skipped[USR + '/org.example.Planted.service']['reason'] == 'name_already_loaded'
    assert view['runs'] == 3 and view['runs_listed'] == 3 and view['service_count'] == 4
    # Same fingerprint as the contract over the raw file bytes.
    raw = contract.assess({path: data for path, data in {
        LOCAL + '/org.example.Planted.service': PLANTED, USR + '/org.example.Planted.service': SHADOWED,
        USR + '/org.freedesktop.hostname1.service': HOSTNAME, USR + '/org.freedesktop.systemd1.service': SYSTEMD,
        USR + '/org.example.Broken.service': BROKEN, USR + '/org.example.Nobody.service': NOBODY}.items()},
        report['dbus_service_order'])
    assert view['fingerprint'] == raw['fingerprint'] and raw['complete']
    # The daemon's configuration is not observed, so the view is never complete and never a verdict.
    assert codes(view) == {'service_dirs_not_observed': True, 'daemon_not_observed': True}
    assert view['complete'] is False and view['origin'] == 'not_assessed' and view['authorizes_response'] is False
    assert view['observed_dirs'] == [LOCAL, USR, LIB]


def test_older_agents_and_partial_inputs_are_blocking_gaps_not_guesses():
    older = inventory({}, None)
    older.pop('dbus_service_order')
    older['entries'] = [{'path': USR + '/a.service', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1,
                         'mtime_ns': 1, 'sha256': 'a' * 64}]
    persistence.validate(older)
    view = startup_inventory.dbus_system_view(older)
    assert view['services'] == [] and view['observed_dirs'] == []
    assert [g['path'] for g in view['gaps'] if g['code'] == 'unobserved_directory'] == [LOCAL, USR, LIB]
    assert all(g['blocking'] for g in view['gaps'] if g['code'] == 'unobserved_directory')

    link = row(USR + '/b.service', kind='symlink', target='/opt/b.service')
    redacted = b'[D-BUS Service]\nName=c\nExec=/bin/tool --password=hunter2\nUser=root\n'
    partial = inventory({USR + '/c.service': redacted}, {LOCAL: [], USR: ['b.service', 'c.service'], LIB: []},
                        state='incomplete', extra=[link])
    persistence.validate(partial)
    view = startup_inventory.dbus_system_view(partial)
    found = codes(view)
    assert found['unobserved_file'] is True and found['exec_redacted'] is False and found['collection_incomplete'] is True
    assert 'hunter2' not in repr(view)


def test_display_limits_count_what_is_not_listed():
    names = [f'org.example.S{i:03d}.service' for i in range(205)]
    files = {USR + '/' + n: f'[D-BUS Service]\nName=org.example.S{i:03d}\nExec=/bin/p\nUser=root\n'.encode()
             for i, n in enumerate(names)}
    view = startup_inventory.dbus_system_view(inventory(files, {LOCAL: [], USR: names, LIB: []}))
    assert len(view['services']) == startup_inventory.DBUS_MAX_SERVICES == 200
    assert view['service_count'] == 205 and view['services_omitted'] == 5
    assert view['runs'] == 205 and view['runs_listed'] == 200
    gap = next(g for g in view['gaps'] if g['code'] == 'display_truncated')
    assert gap['blocking'] is False and '5 services (5 that start a program)' in gap['detail']


def page_for(report, monkeypatch):
    state = {'latest': {'id': 'one', 'created': 1, 'inventory': report}, 'baseline': None,
             'comparison': {'state': 'not_compared'}, 'state': 'not_compared'}
    monkeypatch.setattr(persistence, 'status', lambda *_: state)
    session = SimpleNamespace(get=lambda *_: None)
    return lambda **kw: startup_inventory.page(session, 'host', **kw)


def test_startup_page_evaluates_once_on_the_first_service_row_and_searches_keys(monkeypatch):
    page = page_for(ubuntu(), monkeypatch)
    result = page()
    holders = [r for r in result['items'] if 'dbus_system' in r]
    assert [r['path'] for r in holders] == [LOCAL + '/org.example.Planted.service']
    assert by_name(holders[0]['dbus_system'])['org.example.Planted']['run_as'] == 'root'
    assert 'dbus_system' not in result
    # The reduced Exec and SystemdService values are searchable.
    matched = page(q='dbus-org.freedesktop.hostname1')['items']
    assert [r['path'] for r in matched] == [USR + '/org.freedesktop.hostname1.service'] and 'dbus_system' in matched[0]
    assert [r['path'] for r in page(q='touch /tmp/x')['items']] == [LOCAL + '/org.example.Planted.service']


def test_startup_page_shows_the_evaluation_when_the_directories_hold_no_files(monkeypatch):
    page = page_for(inventory({}, {LOCAL: [], USR: [], LIB: []}, missing=(LOCAL, LIB)), monkeypatch)
    result = page()
    assert result['items'] == [] and result['dbus_system']['service_count'] == 0
    assert 'dbus_system' in page(q='D-Bus system services')
    assert 'dbus_system' not in page(q='unrelated')
    assert 'dbus_system' not in page(offset=25)


def test_inventories_without_dbus_scope_get_no_evaluation(monkeypatch):
    report = inventory({}, {})
    report.pop('dbus_service_order')
    report['scope'] = ['/etc/cron.d']
    assert 'dbus_system' not in page_for(report, monkeypatch)()


def test_gap_text_describes_the_evaluation():
    gap = next(g for g in startup_inventory.GAPS if g.startswith('D-Bus system bus:'))
    assert 'dbus 1.14.10' in gap and 'never complete' in gap and 'not yet parsed' not in gap
