"""D-Bus system service directories as built-in startup scope (#1874 increment 2).

Agents list /usr/local/share, /usr/share and the pre-usrmerge /lib dbus-1/system-services once each and hash
their top-level *.service files only. Each directory steps aside for a saved custom path that overlaps it.
"""
import os
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from target import agent

DIRS = ('/usr/local/share/dbus-1/system-services', '/usr/share/dbus-1/system-services',
        '/lib/dbus-1/system-services')
UNIT = b'[D-BUS Service]\nName=org.example.Planted\nExec=/bin/sh -c "touch {marker}"\nUser=root\n'


def test_built_in_scope_holds_the_three_default_directories_in_dbus_order():
    scope = agent.validate_custom_paths([])
    assert tuple(p for p in scope if p in DIRS) == DIRS
    assert agent.DBUS_SERVICE_DIRS == DIRS and set(DIRS) <= set(agent.PERSISTENCE_ROOTS)
    assert set(DIRS) <= set(persistence.ADDITIVE_BUILTIN_SCOPE)
    assert len(scope) + 16 <= persistence.MAX_SCOPE
    # Neighbouring package trees, the session bus and the bus configuration are not built-in scope.
    for neighbour in ('/usr/share', '/usr/lib/dbus-1/system-services', '/usr/share/dbus-1/services',
                      '/usr/share/dbus-1', '/etc/dbus-1', '/usr/share/dbus-1/system.d'):
        assert neighbour not in scope and neighbour not in persistence.ADDITIVE_BUILTIN_SCOPE


@pytest.mark.parametrize('custom,stepped', [
    ('/usr', DIRS[:2]),
    ('/usr/share', DIRS[1:2]),
    ('/usr/local', DIRS[:1]),
    ('/usr/share/dbus-1/system-services', ()),
    ('/usr/share/dbus-1/system-services/org.example.service', DIRS[1:2]),
    ('/lib', DIRS[2:]),
])
def test_saved_custom_paths_stay_valid_and_the_overlapping_listing_steps_aside(custom, stepped):
    scope = agent.validate_custom_paths([custom])
    assert custom in scope and scope.count(custom) == 1
    assert [p for p in DIRS if p not in scope] == [p for p in stepped if p != custom]


def test_unrelated_custom_paths_keep_every_listing():
    scope = agent.validate_custom_paths(['/opt/app', '/usr/share-old'])
    assert set(DIRS) <= set(scope)


def layout(tmp_path, monkeypatch, lib='dir'):
    local, share = tmp_path / 'local-services', tmp_path / 'share-services'
    alias, canonical = tmp_path / 'lib', tmp_path / 'usr' / 'lib'
    canonical.mkdir(parents=True)
    if lib == 'dir':
        (alias / 'dbus-1' / 'system-services').mkdir(parents=True)
    elif lib == 'merged':
        alias.symlink_to('usr/lib')
    elif lib == 'elsewhere':
        (tmp_path / 'other').mkdir()
        alias.symlink_to('other')
    libdir = alias / 'dbus-1' / 'system-services'
    dirs = (str(local), str(share), str(libdir))
    monkeypatch.setattr(agent, 'DBUS_SERVICE_DIRS', dirs)
    monkeypatch.setattr(agent, 'DBUS_LIB_DIR', str(libdir))
    monkeypatch.setattr(agent, 'DBUS_LIB_ALIAS', (str(alias), str(canonical)))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', dirs)
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    return local, share, libdir, canonical / 'dbus-1' / 'system-services'


def test_only_top_level_service_files_are_hashed_without_running_them(tmp_path, monkeypatch):
    local, share, libdir, _ = layout(tmp_path, monkeypatch)
    marker = tmp_path / 'ran'
    local.mkdir()
    share.mkdir()
    (local / 'org.example.Planted.service').write_bytes(UNIT.replace(b'{marker}', str(marker).encode()))
    (share / 'org.freedesktop.hostname1.service').write_bytes(
        b'[D-BUS Service]\nName=org.freedesktop.hostname1\nExec=/bin/false\nUser=root\nSystemdService=dbus-org.freedesktop.hostname1.service\n')
    (share / 'org.example.Link.service').symlink_to(tmp_path / 'outside.service')
    (share / 'README').write_text('not a service file\n')
    (share / '.service').write_text('no name\n')
    (share / 'nested').mkdir()
    (share / 'nested' / 'org.example.Nested.service').write_text('[D-BUS Service]\n')
    (libdir / 'org.example.Lib.service').write_text('[D-BUS Service]\nName=org.example.Lib\n')
    result = agent.persistence_inventory(time.monotonic() + 5)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected', result['gaps']
    assert set(rows) == {str(local / 'org.example.Planted.service'), str(share / 'org.freedesktop.hostname1.service'),
                         str(share / 'org.example.Link.service'), str(libdir / 'org.example.Lib.service')}
    assert rows[str(share / 'org.example.Link.service')]['kind'] == 'symlink'
    assert rows[str(share / 'org.example.Link.service')]['target'] == str(tmp_path / 'outside.service')
    assert all(len(r['sha256']) == 64 for r in rows.values() if r['kind'] == 'regular')
    assert not any('content' in r or 'dbus' in r for r in rows.values())
    assert not marker.exists()
    persistence.validate(result)
    # Entries keep the directory order and, within a directory, the readdir() order dbus-daemon loads them in.
    with os.scandir(share) as listing:
        readdir = [str(share / e.name) for e in listing if e.name in ('org.freedesktop.hostname1.service', 'org.example.Link.service')]
    assert [r['path'] for r in result['entries']] == [str(local / 'org.example.Planted.service'), *readdir,
                                                       str(libdir / 'org.example.Lib.service')]


def test_absent_directories_are_reported_missing_not_failed(tmp_path, monkeypatch):
    layout(tmp_path, monkeypatch, lib='absent')
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['state'] == 'collected' and result['entries'] == []
    assert set(result['missing_roots']) == set(agent.DBUS_SERVICE_DIRS)
    persistence.validate(result)


def test_merged_usr_lib_alias_is_never_followed(tmp_path, monkeypatch):
    local, share, libdir, canonical = layout(tmp_path, monkeypatch, lib='merged')
    local.mkdir()
    share.mkdir()
    # dbus would find nothing through /lib when /usr/lib/dbus-1/system-services is absent too.
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['state'] == 'collected' and result['missing_roots'] == [str(libdir)]
    persistence.validate(result)
    # A canonical directory that exists is behind the alias: it stays an explicit gap, never followed.
    canonical.mkdir(parents=True)
    (canonical / 'org.example.Hidden.service').write_text('[D-BUS Service]\n')
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['state'] == 'incomplete' and result['entries'] == []
    assert result['gaps'] == [f'{libdir}: Merged-usr /lib alias of /usr/lib/dbus-1/system-services not followed']
    persistence.validate(result)


def test_lib_symlink_elsewhere_is_a_gap(tmp_path, monkeypatch):
    _, _, libdir, _ = layout(tmp_path, monkeypatch, lib='elsewhere')
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['gaps'] == [f'{libdir}: Symlinked /lib not followed'] and result['state'] == 'incomplete'


def test_symlinked_service_directory_is_not_followed(tmp_path, monkeypatch):
    local, share, _, _ = layout(tmp_path, monkeypatch)
    local.mkdir()
    (tmp_path / 'real').mkdir()
    (tmp_path / 'real' / 'org.example.service').write_text('[D-BUS Service]\n')
    share.symlink_to(tmp_path / 'real')
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['entries'] == [] and result['state'] == 'incomplete'
    assert result['gaps'] == [f'{share}: D-Bus service directory inaccessible or symlinked']


def test_file_limit_is_an_explicit_gap(tmp_path, monkeypatch):
    local, share, _, _ = layout(tmp_path, monkeypatch)
    monkeypatch.setattr(agent, 'DBUS_SERVICE_LIMIT', 3)
    local.mkdir()
    share.mkdir()
    for index in range(5):
        (share / f'org.example.S{index}.service').write_text('[D-BUS Service]\n')
    result = agent.persistence_inventory(time.monotonic() + 5)
    names = [os.path.basename(r['path']) for r in result['entries']]
    assert len(names) == 3 and set(names) <= {f'org.example.S{index}.service' for index in range(5)}
    assert result['gaps'] == [f'{share}: D-Bus service file limit reached'] and result['state'] == 'incomplete'


def test_custom_path_over_a_directory_walks_it_instead_of_the_listing(tmp_path, monkeypatch):
    local, share, _, _ = layout(tmp_path, monkeypatch)
    local.mkdir()
    share.mkdir()
    (share / 'notes.txt').write_text('custom walks capture every file\n')
    (share / 'org.example.service').write_text('[D-BUS Service]\n')
    result = agent.persistence_inventory(time.monotonic() + 5, custom_paths=[str(share)])
    assert result['scope'].count(str(share)) == 1
    assert sorted(os.path.basename(r['path']) for r in result['entries']) == ['notes.txt', 'org.example.service']


def _inventory(scope, rows=()):
    entry = {'kind': 'regular', 'sha256': 'a' * 64, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1}
    return {'scope': list(scope), 'state': 'collected', 'entries': [{**entry, 'path': p} for p in rows],
            'gaps': [], 'skipped': 0, 'missing_roots': []}


def test_earlier_baselines_compare_with_the_directories_newly_in_scope():
    before = _inventory(['/etc/systemd/system'], ['/etc/systemd/system/a.service'])
    after = _inventory(['/etc/systemd/system', *DIRS],
                       ['/etc/systemd/system/a.service', DIRS[1] + '/org.freedesktop.hostname1.service'])
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == sorted(DIRS)
    # Only the reviewed directories are additive; their parents are a scope change.
    wider = _inventory(['/etc/systemd/system', '/usr/share/dbus-1'], ['/etc/systemd/system/a.service'])
    assert persistence.compare(before, wider)['state'] == 'unavailable'


def test_startup_files_label_the_directories_and_state_the_gap():
    for path in DIRS:
        key, label = startup_inventory.mechanism(path + '/org.example.service')
        assert key.startswith('dbus_system') and 'D-Bus system services' in label
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'dbus_system')
    assert mechanism['parse'] == 'metadata' and mechanism['trigger'] == 'event' and mechanism['scope'] == 'system'
    assert [loc['path'] for loc in mechanism['locations']] == list(DIRS)
    assert any(gap.startswith('D-Bus system bus:') and 'never complete' in gap and 'merged-usr' in gap
               for gap in startup_inventory.GAPS)


def test_controller_mirrors_the_agent_service_file_predicate():
    assert persistence.DBUS_SERVICE_DIRS == agent.DBUS_SERVICE_DIRS
    for root in DIRS:
        for path in (root + '/org.x.service', root + '/README', root + '/sub/a.service', root + '/.service',
                     root + '/org.x.service.bak', root, root + 'x/org.x.service'):
            assert persistence.dbus_service_file(path) is agent.dbus_service_file(path), path


def test_custom_walk_labels_only_top_level_service_files_as_d_bus(tmp_path, monkeypatch):
    # A saved custom /usr/share walk (kept valid by the step-aside) captures every file under the directory;
    # only the top-level *.service files are D-Bus services and count as found for the coverage row.
    share = DIRS[1]
    service, readme, nested = share + '/org.x.service', share + '/README', share + '/sub/a.service'
    for path in (service,):
        assert startup_inventory.mechanism(path) == ('dbus_system', 'D-Bus system services')
    for path in (readme, nested, share, '/usr/local/share/dbus-1/system-services/notes.txt',
                 '/lib/dbus-1/system-services/x/y.service'):
        assert startup_inventory.mechanism(path) == ('additional', 'Additional inventory scope'), path
    rows = {r['id']: r['observed_files'] for r in startup_inventory.catalog_rows(
        _inventory(['/usr/share', *DIRS[::2]], [service, readme, nested]))}
    assert rows['dbus_system'] == 1
    assert rows['dbus_system_local'] == 0 and rows['dbus_system_lib'] == 0
