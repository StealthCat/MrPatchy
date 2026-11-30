"""Reduced D-Bus system service keys and readdir order from agents (#1874 increment 3).

Agents reduce each captured top-level *.service regular file, from the exact hashed bytes, to its
bus_desktop_file_load outcome and the first [D-BUS Service] value of the keys the activation contract
reads, and report each fully listed directory's captured names in readdir() order. The controller
validates both strictly and feeds them to app/dbus_system_activation with the same results as raw bytes.
"""
import copy
import os
import random
import time

import pytest

from app import dbus_system_activation as contract
from app import persistence
from target import agent

LOCAL, USR, LIB = contract.DEFAULT_SERVICE_DIRS

SAMPLES = [
    b'[D-BUS Service]\nName=a\nExec=/usr/libexec/a --x "y z"\nUser=root\n',
    b'[D-BUS Service]\nName=b\nExec=/bin/false\nUser=root\nSystemdService=dbus-b.service\n',
    b'# c\n\n[Other]\nName=x\n[D-BUS Service]\nName=c\nExec = p \\s\\tq\nExec=second\nName[de]=ignored\n'
    b'[D-BUS Service]\nUser=late\n',
    b'[D-BUS Service]\r\nName=d  \rExec=p\r\nUser=nobody\r\n',
    b'[D-BUS Service]\n \rName=a\n',
    b'[D-BUS Service]\n \t\r\nName=e\nExec=p a\\nb c#d\\ne f\nUser=root\nAssumedAppArmorLabel=unconfined\n',
    b'[D-BUS Service]\nName=f\nExec=p\n',
    b'[D-BUS Service]\nExec=p\nUser=root\n',
    b'[D-BUS Service]\nName=g\nExec=p "unclosed\nUser=root\n',
    b' [D-BUS Service]\n',
    b'[D-BUS Service]\n Name=a\n',
    b'[D-BUS Service]\nExec=p \\"x\n',
    b'[D-BUS Service]\nExec=p\\\n',
    b'[D-BUS Service]\nNa_me=a\n',
    b'[D-BUS Service]\nName\n',
    b'[D-BUS]Service]\n',
    b'[]\n',
    b'[D-BUS Service]\nName=\xff\n',
    b'[D-BUS Service]\nName=a\x00\n',
    b'[D-BUS Service]\n#' + b'x' * contract.MAX_FILE_BYTES,
    b'',
]


def contract_view(data):
    """What the contract's own loader sees for these bytes."""
    try:
        sections = contract.load(data)
    except contract.LoadError as exc:
        return ('error', str(exc))
    return ('loaded', {k: contract.get(sections, k) for k in contract.REDUCED_KEYS})


def reduced_view(record):
    return ('error', record['error']) if not record['loaded'] else ('loaded', record['keys'])


@pytest.mark.parametrize('data', SAMPLES)
def test_agent_reduction_matches_the_contract_loader(data):
    record = agent.parse_dbus_service(data)
    assert reduced_view(record) == contract_view(data)
    assert not record['truncated'] and not record['redacted']
    persistence.validate_dbus_service(record, USR + '/x.service')


def test_agent_reduction_matches_the_contract_on_random_files():
    rng = random.Random(1874)
    atoms = ['[D-BUS Service]', '[Other]', '[', ']', 'Name', 'Exec', 'User', 'SystemdService', 'Name[de]',
             '=', ' = ', ' ', '\t', '\f', '#', '\\s', '\\t', '\\n', '\\\\', '\\q', '\\', '\r', '\n', '\r\n',
             'a', 'p "x y"', 'é', '-', '_']
    for _ in range(3000):
        text = ''.join(rng.choice(atoms) for _ in range(rng.randrange(0, 30)))
        data = text.encode()
        assert reduced_view(agent.parse_dbus_service(data)) == contract_view(data), text


def test_exec_is_redacted_and_long_values_truncated():
    secret = agent.parse_dbus_service(b'[D-BUS Service]\nName=a\nExec=/bin/tool --password=hunter2\nUser=root\n')
    assert secret['redacted'] and 'hunter2' not in secret['keys']['Exec']
    persistence.validate_dbus_service(secret, USR + '/a.service')
    long = agent.parse_dbus_service(b'[D-BUS Service]\nName=a\nExec=/bin/' + b'x' * 5000 + b'\nUser=root\n')
    assert long['truncated'] and len(long['keys']['Exec']) == agent.DBUS_VALUE_LIMIT
    persistence.validate_dbus_service(long, USR + '/a.service')


def good(**changes):
    record = {'loaded': True, 'error': None, 'truncated': False, 'redacted': False,
              'keys': {'Name': 'a', 'Exec': 'p', 'User': 'root', 'SystemdService': None, 'AssumedAppArmorLabel': None}}
    record.update(changes)
    return record


@pytest.mark.parametrize('record,path', [
    (good(), '/etc/x.service'),
    (good(), USR + '/README'),
    (good(), USR + '/nested/a.service'),
    ({**good(), 'extra': 1}, USR + '/a.service'),
    (good(loaded=1), USR + '/a.service'),
    (good(error='too_large'), USR + '/a.service'),
    (good(keys={'Name': 'a'}), USR + '/a.service'),
    (good(keys={**good()['keys'], 'Name': 'a\x00'}), USR + '/a.service'),
    (good(keys={**good()['keys'], 'Exec': 'x' * 4097}), USR + '/a.service'),
    (good(keys={**good()['keys'], 'User': 3}), USR + '/a.service'),
    (good(truncated=True), USR + '/a.service'),
    (good(redacted=True, keys={**good()['keys'], 'Exec': None}), USR + '/a.service'),
    (good(loaded=False, error='bogus', keys=None), USR + '/a.service'),
    (good(loaded=False, error='too_large'), USR + '/a.service'),
    (good(loaded=False, error='too_large', keys=None, redacted=True), USR + '/a.service'),
])
def test_controller_rejects_malformed_reductions(record, path):
    with pytest.raises(ValueError):
        persistence.validate_dbus_service(record, path)


def layout(tmp_path, monkeypatch):
    local, share = tmp_path / 'local-services', tmp_path / 'share-services'
    alias, canonical = tmp_path / 'lib', tmp_path / 'usr' / 'lib'
    canonical.mkdir(parents=True)
    alias.symlink_to('usr/lib')
    libdir = alias / 'dbus-1' / 'system-services'
    dirs = (str(local), str(share), str(libdir))
    monkeypatch.setattr(agent, 'DBUS_SERVICE_DIRS', dirs)
    monkeypatch.setattr(agent, 'DBUS_LIB_DIR', str(libdir))
    monkeypatch.setattr(agent, 'DBUS_LIB_ALIAS', (str(alias), str(canonical)))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', dirs)
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    return local, share, libdir


def relocate(inventory, mapping):
    """Rewrite temporary directories to the real default paths so the controller and contract apply."""
    def move(path):
        for old, new in mapping.items():
            if path == old or path.startswith(old + '/'):
                return new + path[len(old):]
        return path
    result = copy.deepcopy(inventory)
    result['scope'] = [move(p) for p in result['scope']]
    result['missing_roots'] = [move(p) for p in result['missing_roots']]
    for row in result['entries']:
        row['path'] = move(row['path'])
    result['dbus_service_order'] = {move(d): names for d, names in result['dbus_service_order'].items()}
    return result


def test_agent_reports_keys_and_readdir_order_and_the_contract_matches_raw_bytes(tmp_path, monkeypatch):
    local, share, libdir = layout(tmp_path, monkeypatch)
    marker = tmp_path / 'ran'
    local.mkdir()
    share.mkdir()
    planted = f'[D-BUS Service]\nName=org.example.Planted\nExec=/bin/sh -c "touch {marker}"\nUser=root\n'.encode()
    shadowed = b'[D-BUS Service]\nName=org.example.Planted\nExec=/usr/libexec/real\nUser=root\n'
    hostname = (b'[D-BUS Service]\nName=org.freedesktop.hostname1\nExec=/bin/false\nUser=root\n'
                b'SystemdService=dbus-org.freedesktop.hostname1.service\n')
    broken = b'[D-BUS Service]\nName=org.example.Broken\nExec=p \\q\nUser=root\n'
    (local / 'org.example.Planted.service').write_bytes(planted)
    (share / 'org.example.Planted.service').write_bytes(shadowed)
    (share / 'org.freedesktop.hostname1.service').write_bytes(hostname)
    (share / 'org.example.Broken.service').write_bytes(broken)
    (share / 'README').write_text('not a service file\n')
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists()
    with os.scandir(share) as listing:
        readdir = [e.name for e in listing if e.name.endswith('.service')]
    assert result['dbus_service_order'] == {str(local): ['org.example.Planted.service'], str(share): readdir,
                                            str(libdir): []}
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(share / 'org.example.Broken.service')]['dbus_service'] == {
        'loaded': False, 'error': 'invalid_escape', 'keys': None, 'truncated': False, 'redacted': False}
    assert rows[str(local / 'org.example.Planted.service')]['dbus_service']['keys']['Name'] == 'org.example.Planted'

    moved = relocate(result, {str(local): LOCAL, str(share): USR, str(libdir): LIB})
    persistence.validate(moved)
    inputs = contract.inputs_from_inventory(moved)
    reduced = contract.assess(**inputs)
    raw = contract.assess({LOCAL + '/org.example.Planted.service': planted,
                           USR + '/org.example.Planted.service': shadowed,
                           USR + '/org.freedesktop.hostname1.service': hostname,
                           USR + '/org.example.Broken.service': broken},
                          {LOCAL: ['org.example.Planted.service'], USR: readdir, LIB: []})
    assert reduced == raw and reduced['complete']
    services = {s['name']: s for s in reduced['services']}
    assert services['org.example.Planted']['argv'] == ['/bin/sh', '-c', f'touch {marker}']
    assert services['org.example.Planted']['helper_file'] == LOCAL + '/org.example.Planted.service'
    assert services['org.freedesktop.hostname1']['route'] == 'systemd_unit'


def test_symlinks_truncation_and_redaction_stay_visible_as_gaps(tmp_path, monkeypatch):
    local, share, libdir = layout(tmp_path, monkeypatch)
    local.mkdir()
    share.mkdir()
    (share / 'org.example.Link.service').symlink_to(tmp_path / 'outside.service')
    (share / 'org.example.Secret.service').write_bytes(
        b'[D-BUS Service]\nName=org.example.Secret\nExec=/bin/tool --password=hunter2\nUser=root\n')
    (share / 'org.example.Long.service').write_bytes(
        b'[D-BUS Service]\nName=org.example.Long\nExec=/bin/' + b'x' * 5000 + b'\nUser=root\n')
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    moved = relocate(result, {str(local): LOCAL, str(share): USR, str(libdir): LIB})
    persistence.validate(moved)
    assessed = contract.assess(**contract.inputs_from_inventory(moved))
    gaps = {(g['code'], g['path']) for g in assessed['gaps']}
    assert ('unobserved_file', USR + '/org.example.Link.service') in gaps
    assert ('unobserved_file', USR + '/org.example.Long.service') in gaps
    assert ('exec_redacted', USR + '/org.example.Secret.service') in gaps
    assert not assessed['complete']


def test_partial_listings_are_not_ordered_and_stay_unobserved(tmp_path, monkeypatch):
    local, share, libdir = layout(tmp_path, monkeypatch)
    monkeypatch.setattr(agent, 'DBUS_SERVICE_LIMIT', 2)
    local.mkdir()
    share.mkdir()
    for index in range(3):
        (share / f'org.example.S{index}.service').write_text('[D-BUS Service]\n')
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert str(share) not in result['dbus_service_order']
    moved = relocate(result, {str(local): LOCAL, str(share): USR, str(libdir): LIB})
    persistence.validate(moved)
    assessed = contract.assess(**contract.inputs_from_inventory(moved))
    assert {'code': 'unobserved_directory', 'path': USR} in assessed['gaps'] and not assessed['complete']


def test_inventories_without_the_order_are_unobserved_not_rejected():
    assessed = contract.assess(**contract.inputs_from_inventory({'entries': []}))
    assert [g['code'] for g in assessed['gaps']] == ['unobserved_directory'] * 3


def _entry(path, **extra):
    return {'path': path, 'kind': 'regular', 'sha256': 'a' * 64, 'uid': 0, 'gid': 0, 'mode': 0o644,
            'size': 1, 'mtime_ns': 1, **extra}


def _inventory(order, rows, missing=()):
    return {'scope': list(contract.DEFAULT_SERVICE_DIRS), 'state': 'collected', 'gaps': [], 'skipped': 0,
            'missing_roots': list(missing), 'entries': rows, 'dbus_service_order': order}


@pytest.mark.parametrize('order,rows,missing', [
    ({'/etc/dbus-1': []}, [], ()),
    ({USR: ['a.service', 'a.service']}, [_entry(USR + '/a.service', dbus_service=good())], ()),
    ({USR: []}, [_entry(USR + '/a.service', dbus_service=good())], ()),
    ({USR: ['a.service', 'b.service']}, [_entry(USR + '/a.service', dbus_service=good())], ()),
    ({USR: ['README']}, [_entry(USR + '/README')], ()),
    ({USR: ['a.service']}, [_entry(USR + '/a.service')], ()),
    ({LOCAL: ['a.service']}, [_entry(LOCAL + '/a.service', dbus_service=good())], (LOCAL,)),
    ({USR: 'a.service'}, [_entry(USR + '/a.service', dbus_service=good())], ()),
    ([], [], ()),
])
def test_controller_rejects_inconsistent_orders(order, rows, missing):
    inventory = _inventory(order, rows, missing)
    with pytest.raises(ValueError):
        persistence.validate(inventory)


def test_controller_accepts_consistent_orders_and_symlinks():
    link = {**_entry(USR + '/b.service'), 'kind': 'symlink', 'target': '/elsewhere'}
    del link['sha256']
    inventory = _inventory({LOCAL: [], USR: ['b.service', 'a.service']},
                           [_entry(USR + '/a.service', dbus_service=good()), link], (LOCAL,))
    persistence.validate(inventory)


def test_order_for_a_directory_outside_the_inventory_scope_is_rejected():
    # Review of 2b08c31: an empty order for an unscoped default directory would read as observed and empty.
    inventory = _inventory({LOCAL: [], USR: []}, [])
    inventory['scope'] = [USR]
    with pytest.raises(ValueError):
        persistence.validate(inventory)
    inventory['dbus_service_order'] = {USR: []}
    persistence.validate(inventory)
    directories = contract.inputs_from_inventory(inventory)['directories']
    assert directories == {LOCAL: None, USR: [], LIB: None}


def test_drift_evidence_stays_metadata_only_and_the_admin_view_keeps_the_keys():
    # Review of 2b08c31: parsed activation keys must not appear in ordinary change evidence.
    record = good()
    before = _inventory({USR: ['a.service']}, [_entry(USR + '/a.service', dbus_service=record)])
    after = copy.deepcopy(before)
    after['entries'][0]['sha256'] = 'b' * 64
    after['entries'][0]['dbus_service']['keys']['Exec'] = '/bin/true'
    compared = persistence.compare(before, after)
    assert compared['state'] == 'compared'
    [change] = compared['changes']
    assert change['fields'] == ['sha256']
    assert 'dbus_service' not in change['before'] and 'dbus_service' not in change['after']
    assert '/bin/true' not in repr(compared)
    assert persistence.metadata(after['entries'][0]) == {k: v for k, v in after['entries'][0].items() if k != 'dbus_service'}
    # The administrator view still reads the reduced record from the inventory.
    files = contract.inputs_from_inventory(after)['files']
    assert files[USR + '/a.service']['keys']['Exec'] == '/bin/true'
