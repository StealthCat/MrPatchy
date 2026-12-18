"""Read-only fwupd collection bridge action and admin API (#1959, part of #397)."""
import ast
import json
import subprocess
from pathlib import Path

import pytest

from app import firmware_collection as fc
from app import ssh
from app.db import Host, Session
from target import bridge

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures'
DEVICES = (FIXTURES / 'fwupd_get_devices_1.9.json').read_text()
UPDATES = (FIXTURES / 'fwupd_get_updates_1.9.json').read_text()
NOW = 1_800_000_000.0


class Fwupd:
    """Fake fixed fwupdmgr binary: records every argument list and keyword."""

    def __init__(self, monkeypatch, installed=True, responses=None):
        monkeypatch.setattr(bridge, '_firmware_context', lambda: {'version': 1})
        monkeypatch.setattr(bridge, 'audit_binary', lambda name: '/usr/bin/' + name)
        self.calls = []
        self.responses = responses or {}
        real_is_file = Path.is_file
        monkeypatch.setattr(Path, 'is_file', lambda self: (installed and self.as_posix() == bridge.FIRMWARE_BINARIES[0])
                            if self.as_posix() in bridge.FIRMWARE_BINARIES else real_is_file(self))
        monkeypatch.setattr(bridge, 'bounded', self.run)

    def run(self, args, **kwargs):
        self.calls.append((args, kwargs))
        result = self.responses.get(args[1], ('', '', 0))
        if isinstance(result, BaseException):
            raise result
        return result


def collect(monkeypatch, **responses):
    Fwupd(monkeypatch, responses=responses)
    return bridge.handle({'action': 'firmware-inventory'})


def test_recorded_listing_classifies_devices_and_strips_serials(monkeypatch):
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    assert report['tool_present'] is True
    assert report['devices']['status'] == report['updates']['status'] == 'ok'
    # Serials never leave the target.
    assert 'PF2XYZ01' not in json.dumps(report) and 'S5GXNF0R123456A' not in json.dumps(report)
    result = fc.summarize(report, now=NOW)
    assert result['collection'] == {'status': 'ok', 'devices': 'ok', 'updates': 'ok', 'reason': None, 'updates_reason': None}
    by_name = {d['name']: d for d in result['classification']['devices']}
    assert by_name['System Firmware']['status'] == 'update_available'
    assert by_name['System Firmware']['version'] == '0.1.42'
    # No applicable upgrade and no fresh catalog proof: never "current".
    assert by_name['Samsung SSD 980 PRO 1TB']['status'] == 'no_matching_release'
    assert by_name['TPM']['status'] == 'no_vendor_support'
    assert result['classification']['status'] == 'update_available'
    assert all('serial' not in d for d in result['classification']['devices'])
    assert result['capabilities']['execute'] is False and result['capabilities']['stage'] is False


CANARIES = ('SERIAL-CANARY', 'INSTANCE-CANARY', 'TOKEN-CANARY', 'user:pass-CANARY', 'EXTRA-CANARY')


def private_listing():
    """fwupd-shaped device whose private and unknown fields each carry a canary."""
    return json.dumps({'Devices': [{
        'DeviceId': 'dev-1', 'Guid': ['g-1'], 'Name': 'System Firmware', 'Version': '1.0',
        'Flags': ['updatable', 'internal'], 'Serial': 'SERIAL-CANARY',
        'InstanceIds': ['NVME\\VEN_144D&SN_INSTANCE-CANARY'], 'VendorIds': ['EXTRA-CANARY'],
        'Releases': [{'Version': '2.0', 'RemoteId': 'lvfs', 'Flags': ['is-upgrade'],
                      'Uri': 'https://user:pass-CANARY@example.invalid/fw.cab?token=TOKEN-CANARY',
                      'Locations': ['https://example.invalid/?TOKEN-CANARY'], 'Description': 'EXTRA-CANARY'}],
    }]})


def test_only_allowlisted_public_fields_cross_the_bridge_or_reach_the_api(monkeypatch):
    listing = private_listing()
    report = collect(monkeypatch, **{'get-devices': (listing, '', 0), 'get-updates': (listing, '', 0)})
    wire = json.dumps(report)
    assert not [c for c in CANARIES if c in wire]
    device = report['devices']['payload']['Devices'][0]
    assert set(device) <= {*bridge.FIRMWARE_DEVICE_TEXT, 'Guid', 'Flags', 'Releases'}
    assert set(device['Releases'][0]) <= {*bridge.FIRMWARE_RELEASE_TEXT, 'Checksum', 'Flags', 'TrustFlags', 'InstallDuration'}
    result = fc.summarize(report, now=NOW)
    assert not [c for c in CANARIES if c in json.dumps(result)]
    assert result['classification']['devices'][0]['status'] == 'update_available'


def test_staged_uefi_update_with_hidden_updatability_is_pending(monkeypatch):
    device = {'DeviceId': 'db', 'Version': '2011', 'UpdateState': 4,
              'Flags': ['supported', 'needs-reboot', 'updatable-hidden', 'signed-payload']}
    report = collect(monkeypatch, **{'get-devices': (json.dumps({'Devices': [device]}), '', 0),
                                     'get-updates': ('', '', 2)})
    result = fc.summarize(report)['classification']
    assert result['status'] == result['devices'][0]['status'] == 'pending_activation'
    assert result['devices'][0]['update_state'] == 'needs-reboot'


def test_updates_are_distinct_from_history_and_retain_public_evidence(monkeypatch):
    device = json.loads(private_listing())['Devices'][0]
    device['UpdateState'] = 2
    updates = dict(device, Releases=[{'ReleaseId': '42', 'Version': '3', 'Protocol': 'uefi',
                                      'Urgency': 'high', 'Flags': ['trusted-metadata']}])
    report = collect(monkeypatch, **{'get-devices': (json.dumps({'Devices': [device]}), '', 0),
                                     'get-updates': (json.dumps({'Devices': [updates]}), '', 0)})
    row = fc.summarize(report)['classification']['devices'][0]
    assert row['update_state'] == 'success'
    assert row['releases'][0]['version'] == '2.0'
    release, = row['available_releases']
    assert (release['version'], release['release_id'], release['protocol']) == ('3', '42', 'uefi')
    assert release['flags'] == ['trusted-metadata']


@pytest.mark.parametrize('changes', [{'DeviceId': None}, {'Guid': ['other']}, {'Version': 'new'},
                                     {'Releases': [{}]}, {'Releases': [None]}])
def test_ambiguous_update_is_unknown(monkeypatch, changes):
    listing = private_listing()
    candidate = dict(json.loads(listing)['Devices'][0], **changes)
    for rows in ([candidate], [candidate, candidate]):
        report = collect(monkeypatch, **{'get-devices': (listing, '', 0),
                                         'get-updates': (json.dumps({'Devices': rows}), '', 0)})
        row = fc.summarize(report)['classification']['devices'][0]
        assert row['status'] == 'stale_unknown' and not row['available_releases']


def test_controller_drops_release_uris_from_an_unprojected_target():
    payload = json.loads(private_listing())
    report = {'version': 1, 'tool_present': True,
              'devices': {'status': 'ok', 'exit_code': 0, 'payload': payload},
              'updates': {'status': 'ok', 'exit_code': 0, 'payload': payload}}
    result = json.dumps(fc.summarize(report, now=NOW))
    assert not [c for c in CANARIES if c in result]


def test_malformed_release_lists_stay_non_healthy(monkeypatch):
    listing = json.dumps({'Devices': [{'DeviceId': 'd', 'Guid': ['g'], 'Flags': ['updatable'], 'Releases': {'Version': '2'}}]})
    report = collect(monkeypatch, **{'get-devices': (listing, '', 0), 'get-updates': ('{"Devices": []}', '', 0)})
    assert fc.summarize(report, now=NOW)['classification']['status'] == 'collection_failed'


def test_only_fixed_listing_commands_run_with_pinned_environment(monkeypatch):
    fake = Fwupd(monkeypatch, responses={'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    bridge.firmware_inventory()
    assert [args for args, _ in fake.calls] == [
        ['/usr/bin/fwupdmgr', 'get-devices', '--json'],
        ['/usr/bin/fwupdmgr', 'get-updates', '--json', '--no-metadata-check'],
        ['/usr/bin/fwupdmgr', '--version', '--json'],
        ['/usr/bin/busctl', '--system', '--json=short', '--auto-start=no', 'get-property',
         'org.freedesktop.fwupd', '/', 'org.freedesktop.fwupd', 'DaemonVersion'],
        ['/usr/bin/fwupdmgr', 'get-plugins', '--json'],
        ['/usr/bin/fwupdmgr', 'get-remotes', '--json']]
    for args, kwargs in fake.calls:
        assert kwargs['env'] == {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
        assert kwargs['stdin'] is subprocess.DEVNULL
        if args[1] in ('get-devices', 'get-updates'):
            assert kwargs['timeout'] == bridge.FIRMWARE_TIMEOUT and kwargs['limit'] == bridge.FIRMWARE_LIMIT
        else:
            assert kwargs['timeout'] == 3 and kwargs['limit'] == 131072
    # No command anywhere in the action can refresh, download, install or upload.
    words = {word for command in bridge.FIRMWARE_COMMANDS.values() for word in command}
    assert not words & {'refresh', 'update', 'install', 'download', 'upgrade', 'report-history', 'activate', 'switch-branch', 'reinstall', 'downgrade'}


def test_action_accepts_no_caller_arguments(monkeypatch):
    fake = Fwupd(monkeypatch)
    for extra in ({'args': ['refresh']}, {'binary': '/tmp/x'}, {'command': 'install'}):
        with pytest.raises(ValueError, match='accepts no arguments'):
            bridge.handle({'action': 'firmware-inventory', **extra})
    assert fake.calls == []


def test_missing_tool_is_distinct_and_never_healthy(monkeypatch):
    fake = Fwupd(monkeypatch, installed=False)
    report = bridge.firmware_inventory()
    assert fake.calls == [] and report['tool_present'] is False
    result = fc.summarize(report, now=NOW)
    assert result['collection']['status'] == 'missing_tool'
    assert result['classification']['status'] == 'missing_tool'


@pytest.mark.parametrize('response,expected', [
    (('', 'Failed to connect to daemon: Permission denied', 1), 'permission_denied'),
    (('', 'failed to connect to daemon: The name org.freedesktop.fwupd was not provided by any .service files', 1), 'daemon_unavailable'),
    (TimeoutError('slow'), 'timeout'),
    (subprocess.TimeoutExpired('fwupdmgr', 30), 'timeout'),
    (RuntimeError('Operation output exceeded 16 MB limit'), 'output_limit'),
    (('{"Devices": [', '', 0), 'invalid_json'),
    (('', '', 0), 'empty_output'),
    (('  \n', '', 0), 'empty_output'),
    (('[]', '', 0), 'malformed_output'),
    (('{"Devices": {}}', '', 0), 'malformed_output'),
    (('', 'something odd', 3), 'failed'),
    (OSError('exec format error'), 'failed'),
])
def test_device_listing_failures_keep_distinct_statuses(monkeypatch, response, expected):
    report = collect(monkeypatch, **{'get-devices': response, 'get-updates': (UPDATES, '', 0)})
    assert report['devices']['status'] == expected and report['devices']['payload'] is None
    # Updates are never listed for a device list that was not produced.
    assert report['updates'] is None
    result = fc.summarize(report, now=NOW)
    assert result['collection']['status'] == expected and result['collection']['reason'] == fc.REASONS[expected]
    assert result['classification']['status'] == 'collection_failed'
    assert result['classification']['devices'] == []


@pytest.mark.parametrize('response,expected', [
    (TimeoutError('slow'), 'timeout'),
    (('', 'Unknown option --no-metadata-check', 1), 'failed'),
    (('not json', '', 0), 'invalid_json'),
    (('', 'No updates available', 2), 'nothing_to_do'),
])
def test_unknown_updates_leave_updatable_devices_unknown(monkeypatch, response, expected):
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': response})
    result = fc.summarize(report, now=NOW)
    assert result['collection']['status'] == 'ok' and result['collection']['updates'] == expected
    assert result['collection']['updates_reason'] == fc.REASONS[expected]
    by_name = {d['name']: d for d in result['classification']['devices']}
    assert by_name['System Firmware']['status'] == 'stale_unknown'
    assert result['classification']['status'] != 'verified_current'


def test_nothing_to_do_with_a_listing_is_still_a_listing(monkeypatch):
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': ('{"Devices": []}', '', 2)})
    assert report['updates']['status'] == 'ok' and report['updates']['exit_code'] == 2
    statuses = {d['name']: d['status'] for d in fc.summarize(report, now=NOW)['classification']['devices']}
    assert statuses['System Firmware'] == 'no_matching_release'


@pytest.mark.parametrize('report', [
    None, 'junk', [], {}, {'version': 2, 'tool_present': True},
    {'version': 1, 'tool_present': 'yes'},
    {'version': 1, 'tool_present': True, 'devices': {'status': 'ok', 'exit_code': 0, 'payload': None}},
    {'version': 1, 'tool_present': True, 'devices': {'status': 'ok', 'exit_code': 1, 'payload': {'Devices': []}}},
    {'version': 1, 'tool_present': True, 'devices': {'status': 'invented', 'exit_code': 0, 'payload': {'Devices': []}}},
    {'version': 1, 'tool_present': True, 'devices': None},
])
def test_untrusted_reports_fail_closed(report):
    result = fc.summarize(report, now=NOW)
    assert result['classification']['status'] == 'collection_failed'
    assert result['collection']['status'] in fc.COLLECTION_STATUSES and result['collection']['status'] != 'ok'


def test_target_clock_cannot_make_a_result_fresh_or_stale(monkeypatch):
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    report['collected_at'] = 0
    result = fc.summarize(report, now=NOW)
    assert result['observed_at'] == NOW
    assert {d['name']: d['status'] for d in result['classification']['devices']}['System Firmware'] == 'update_available'


def test_bridge_dispatches_firmware_inventory_once():
    source = (ROOT / 'target/bridge.py').read_text()
    tree = ast.parse(source)
    matches = [node for node in ast.walk(tree) if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name)
               and node.left.id == 'action' and any(isinstance(c, ast.Constant) and c.value == 'firmware-inventory' for c in node.comparators)]
    assert len(matches) == 1


def seed(host_id='fw-host', **kwargs):
    with Session() as s:
        s.add(Host(id=host_id, name='Firmware fixture', address='192.0.2.10', fingerprint='pin', state='online', **kwargs))
        s.commit()
    return host_id


def test_api_returns_classified_live_collection_without_storing(admin, monkeypatch):
    host_id = seed()
    calls = []

    def call(host, payload, timeout=60, key_file=None, lifecycle_blocking=True):
        calls.append((host.id, payload, timeout, lifecycle_blocking))
        report = {'version': 1, 'collected_at': 1, 'tool_present': True,
                  'devices': {'status': 'ok', 'exit_code': 0, 'payload': json.loads(DEVICES)},
                  'updates': {'status': 'ok', 'exit_code': 0, 'payload': json.loads(UPDATES)}}
        return report
    monkeypatch.setattr(ssh, 'call', call)
    response = admin.get(f'/api/hosts/{host_id}/firmware/inventory')
    assert response.status_code == 200
    body = response.json()
    assert calls == [(host_id, {'action': 'firmware-inventory'}, fc.TIMEOUT, False)]
    assert body['provider'] == 'fwupd' and body['collection']['status'] == 'ok'
    assert body['classification']['status'] == 'update_available'
    # Private identifiers are dropped by default even if a target sent them.
    assert 'PF2XYZ01' not in response.text and 'S5GXNF0R123456A' not in response.text


def test_api_reports_missing_tool_and_transport_failures(admin, monkeypatch):
    host_id = seed()
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: {'version': 1, 'collected_at': 1, 'tool_present': False, 'devices': None, 'updates': None})
    body = admin.get(f'/api/hosts/{host_id}/firmware/inventory').json()
    assert body['collection']['status'] == 'missing_tool' and body['classification']['status'] == 'missing_tool'

    def broken(*a, **k):
        raise ssh.RemoteFailure('Unsupported action')
    monkeypatch.setattr(ssh, 'call', broken)
    response = admin.get(f'/api/hosts/{host_id}/firmware/inventory')
    assert response.status_code == 502 and 'Firmware inventory collection failed' in response.json()['detail']
    assert 'Unsupported action' not in response.text


@pytest.mark.parametrize('state', [{'enabled': False}, {'deleted_at': 1}])
def test_api_refuses_disabled_and_deleted_servers(admin, monkeypatch, state):
    host_id = seed(**state)
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: pytest.fail('inactive servers are never contacted'))
    response = admin.get(f'/api/hosts/{host_id}/firmware/inventory')
    assert response.status_code == 409
    assert admin.get(f'/api/hosts/{host_id}/firmware/history').status_code == 409
    assert admin.get(f'/api/hosts/{host_id}/firmware/snapshot').status_code == 409
    assert admin.post(f'/api/hosts/{host_id}/firmware/snapshot').status_code == 409
    assert not admin.get('/api/firmware/inventory').json()['items']
    assert admin.get('/api/hosts/missing/firmware/inventory').status_code == 404


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_api_requires_administrator(admin, monkeypatch, role):
    host_id = seed()
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: pytest.fail('non-administrators never reach the target'))
    assert admin.put('/api/users', json={'username': 'fw-reader', 'role': role, 'password': 'firmware-test-password-long'}).status_code == 200
    admin.post('/api/logout')
    assert admin.post('/api/login', json={'username': 'fw-reader', 'password': 'firmware-test-password-long'}).status_code == 200
    assert admin.get(f'/api/hosts/{host_id}/firmware/inventory').status_code == 403
    assert admin.get(f'/api/hosts/{host_id}/firmware/security').status_code == 403
    assert admin.get('/api/firmware/inventory').status_code == 403
    assert admin.put(f'/api/hosts/{host_id}/firmware/daily',json={'enabled':True,'scope':'0'*64}).status_code == 403
    assert admin.get(f'/api/hosts/{host_id}/firmware/history').status_code == 403
    assert admin.get(f'/api/hosts/{host_id}/firmware/snapshot').status_code == 403
    assert admin.post(f'/api/hosts/{host_id}/firmware/snapshot').status_code == 403


def test_fleet_keeps_last_inventory_across_failure_and_fences_reenrollment(admin, monkeypatch):
    host_id = seed()
    seed('fw-other')
    url = f'/api/hosts/{host_id}/firmware/snapshot'
    fleet = '/api/firmware/inventory?limit=1'
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    calls = []

    def listing(*args, **kwargs):
        calls.append(args[1])
        return report

    monkeypatch.setattr(ssh, 'call', listing)
    assert admin.get(fleet).json()['more']
    assert admin.get(fleet + '&offset=1').json()['items'][0]['host_id'] == 'fw-other'
    assert admin.get(url).json()['outcome'] == 'not_collected'
    assert not calls
    first = admin.post(url).json()
    assert not first['stale'] and first['summary']['statuses']['update_available'] == 1
    assert calls == [fc.REQUEST]
    assert 'PF2XYZ01' not in json.dumps(first)
    checks = first['evidence']['operation_checks']
    assert checks['operations']['discover'] == 'ok'
    assert admin.get(url).json()['evidence']['operation_checks'] == checks
    assert calls == [fc.REQUEST]
    row, = admin.get(fleet).json()['items']
    assert row['summary'] == first['summary'] and 'evidence' not in row
    removed = report['devices']['payload']['Devices'].pop()
    second = admin.post(url).json()
    assert second['evidence']['missing_since_previous'] == [removed['DeviceId']]

    def failure(*args, **kwargs):
        raise ssh.RemoteFailure('private detail')

    monkeypatch.setattr(ssh, 'call', failure)
    failed = admin.post(url).json()
    assert failed['stale'] and failed['outcome'] == 'transport_failed'
    assert failed['evidence'] == second['evidence'] and 'private detail' not in json.dumps(failed)
    assert admin.get(url).json() == failed
    with Session() as s:
        s.get(Host, host_id).fingerprint = 'different'
        s.commit()
    assert admin.get(url).json()['evidence'] is None
    assert admin.get(fleet).json()['items'][0]['outcome'] == 'not_collected'
    assert admin.post(url).json()['evidence'] is None


def test_snapshot_rejects_identity_change_during_listing(admin, monkeypatch):
    host_id = seed()

    def changed(*args, **kwargs):
        with Session() as s:
            s.get(Host, host_id).lifecycle_revision = 'changed'
            s.commit()
        return {}

    monkeypatch.setattr(ssh, 'call', changed)
    url = f'/api/hosts/{host_id}/firmware/snapshot'
    assert admin.post(url).status_code == 409
    assert admin.get(url).json()['outcome'] == 'not_collected'


def test_operation_checks_are_observed_not_declared(monkeypatch):
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    result = fc.summarize(report)
    checks = result['operation_checks']
    assert checks['version'] == 1
    ops = checks['operations']
    assert ops.keys() == result['capabilities'].keys()
    assert ops['enumerate'] == ops['discover'] == 'ok'
    assert ops['history'] == ops['status'] == 'not_probed'
    assert ops['execute'] == ops['stage'] == 'unsupported'
    report['devices']['status'] = 'permission_denied'
    report['operation_checks'] = checks
    ops = fc.summarize(report)['operation_checks']['operations']
    assert ops['enumerate'] == 'permission_denied'
    assert ops['discover'] == 'inconsistent'
    report['tool_present'] = False
    ops = fc.summarize(report)['operation_checks']['operations']
    assert ops['enumerate'] == ops['discover'] == 'missing_tool'


@pytest.mark.parametrize('section,code,rows,expected', [
    ('devices', 2, [], 'malformed_output'), ('devices', 0, [], 'empty'),
    ('devices', 0, [None], 'malformed_output'),
    ('devices', 0, [{'DeviceId': 'same'}] * 2, 'incomplete_inventory'),
    ('updates', 2, [], 'empty'), ('updates', 2, [{'DeviceId': 'fake'}], 'malformed_output'),
    ('updates', 0, [{}] * (fc.firmware_inventory.MAX_DEVICES + 1), 'output_limit'),
])
def test_operation_check_rejects_contradictory_listings(monkeypatch, section, code, rows, expected):
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    report[section].update(exit_code=code, payload={'Devices': rows})
    result = fc.summarize(report)
    ops = result['operation_checks']['operations']
    assert ops['enumerate' if section == 'devices' else 'discover'] == expected
    assert not any(row['available_releases'] for row in result['classification']['devices'])


@pytest.mark.parametrize('code', [0, 1, 2])
def test_structured_error_is_not_a_listing(monkeypatch, code):
    data = json.dumps({'Error': {'Domain': 'g-io-error-quark', 'Code': 24,
                       'Message': 'Failed to connect to daemon: private-detail'}, 'Devices': []})
    report = collect(monkeypatch, **{'get-devices': (data, '', code)})
    assert report['devices']['status'] == 'daemon_unavailable'
    assert report['updates'] is None
    assert 'private-detail' not in json.dumps(report)


@pytest.mark.parametrize('replies,expected', [
    ([('lxc', '', 0)], 'container'),
    ([('none', '', 1), ('kvm', '', 0)], 'vm'),
    ([('none', '', 1), ('none', '', 1)], 'none_detected'),
    ([('none', '', 0)], None), ([('', '', 1)], None), ([TimeoutError()], None),
])
def test_context_probes_are_fixed_and_bounded(monkeypatch, replies, expected):
    calls = []
    def command(args, **kwargs):
        calls.append(args)
        assert kwargs['timeout'] == 2 and kwargs['limit'] == 256
        assert kwargs['stdin'] == subprocess.DEVNULL
        value = replies[len(calls)-1]
        if isinstance(value, Exception):
            raise value
        return value
    monkeypatch.setattr(bridge, 'bounded', command)
    monkeypatch.setattr(bridge, 'audit_binary', lambda name: '/usr/bin/' + name)
    monkeypatch.setattr(bridge, 'audit_units', lambda names: [
        {'Id': names[0], 'LoadState': 'loaded', 'ActiveState': 'inactive'}])
    monkeypatch.setattr(bridge.os.path, 'islink', lambda path: False)
    monkeypatch.setattr(bridge, 'account_read', lambda path, limit: (b'ID=ubuntu\nVERSION_ID="26.04"\nHOME_URL=private', None))
    context = bridge._firmware_context()
    assert context.get('environment') == expected
    assert context['service'] == 'inactive' and context['id'] == 'ubuntu'
    assert context['version_id'] == '26.04' and 'private' not in str(context)
    assert calls == [['/usr/bin/systemd-detect-virt', option] for option in ('--container', '--vm')[:len(replies)]]


def test_context_is_optional_and_only_known_values_leave_controller():
    report = {'version': 1, 'tool_present': False}
    assert fc.summarize(report)['context'] is None
    report['context'] = {'version': 1, 'architecture': 'aarch64', 'id': '<host>', 'version_id': 'x'*200,
                         'hostname': 'secret', 'service': {}, 'environment': 'private'}
    assert fc.summarize(report)['context'] == {'version': 1, 'architecture': 'aarch64'}
    report['context']['version'] = True
    assert fc.summarize(report)['context'] is None


def test_runtime_observations_are_independent_and_public(monkeypatch):
    versions = [{'Type': kind, 'AppstreamId': 'org.freedesktop.fwupd', 'Version': value}
                for kind, value in [('compile', '2.1.5'), ('runtime', '2.1.6')]]
    versions.append({'Type': 'runtime', 'AppstreamId': 'org.kernel', 'Version': 'private'})
    plugin = {'Name': 'uefi_capsule', 'Flags': ['disabled', 'no-hardware'], 'Path': 'private'}
    report = collect(monkeypatch, **{
        'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0),
        '--version': (json.dumps({'Versions': versions}), '', 0),
        '--system': (json.dumps({'type': 's', 'data': '2.1.4'}), '', 0),
        'get-plugins': (json.dumps({'Plugins': [plugin]}), '', 0)})
    assert 'private' not in json.dumps(report['runtime'])
    runtime = fc.summarize(report)['runtime']
    assert runtime == {'version': 1, 'compile': '2.1.5', 'runtime': '2.1.6', 'daemon': '2.1.4',
                       'plugins': {'uefi_capsule': ['disabled', 'no-hardware']}}
    report['runtime']['plugins']['unsafe'] = ['<img>']
    assert 'plugins' not in fc.summarize(report)['runtime']
    report['tool_present'] = False
    assert fc.summarize(report)['runtime'] is None


@pytest.mark.parametrize('plugins', [
    [{'Name': 'dup', 'Flags': []}] * 2, [{'Name': 'bad/path', 'Flags': []}],
    [{'Name': 'invalid', 'Flags': 'ready'}], [{}] * 513, None,
])
def test_bad_plugin_evidence_never_hides_devices(monkeypatch, plugins):
    report = collect(monkeypatch, **{
        'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0),
        '--version': TimeoutError(), '--system': ('invalid', '', 0),
        'get-plugins': (json.dumps({'Plugins': plugins}), '', 0)})
    assert report['runtime'] == {'version': 1}
    assert fc.summarize(report)['classification']['status'] == 'update_available'


def test_history_is_bounded_passive_and_scoped(admin, monkeypatch):
    from app import firmware_evidence as evidence
    from app.db import FirmwareObservation
    from sqlalchemy import select
    host_id = seed()
    seed('other')
    path = f'/api/hosts/{host_id}/firmware/'
    history = path + 'history'
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    calls = []
    def listing(*args, **kwargs):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError('private transport failure')
        return report
    monkeypatch.setattr(ssh, 'call', listing)
    assert admin.get(history).json()['items'] == []
    first = admin.post(path + 'snapshot').json()
    second = admin.post(path + 'snapshot').json()
    assert second['stale'] and second['evidence'] == first['evidence']
    page = admin.get(history).json()
    failed, saved = page['items']
    assert not failed['summary'] and not failed['collected'] and failed['outcome'] == 'transport_failed'
    assert all('evidence' not in item for item in page['items'])
    assert admin.get(history, params={'observation_id': failed['id']}).json()['evidence'] is None
    key = {'observation_id': saved['id']}
    detail = admin.get(history, params=key)
    assert detail.json()['evidence'] == first['evidence']
    assert 'PF2XYZ01' not in detail.text
    assert admin.get('/api/hosts/other/firmware/history', params=key).status_code == 404
    assert len(calls) == 2
    with Session() as s:
        h = s.get(Host, host_id)
        for n in range(evidence.HISTORY_LIMIT):
            evidence.record_attempt(s, h, None, failed['attempted'] + n + 1)
        s.commit()
    assert len(admin.get(history).json()['items']) == page['limit'] == evidence.HISTORY_LIMIT
    assert admin.get(history, params=key).status_code == 404
    with Session() as s:
        h = s.get(Host, host_id)
        h.fingerprint = 'replaced'
        s.commit()
    assert not admin.get(history).json()['items']
    assert admin.post(path + 'snapshot').status_code == 200
    with Session() as s:
        assert len(s.scalars(select(FirmwareObservation).where(FirmwareObservation.host_id == host_id)).all()) == 1
    from app import worker
    retained = admin.get(history).json()['items'][0]
    with Session() as s:
        worker.prune_history(s, retained['attempted'])
        s.commit()
    assert admin.get(history).json()['items'] == [retained]
    with Session() as s:
        worker.prune_history(s, retained['attempted'] + 1)
        s.commit()
    assert admin.get(history).json()['items'] == []
    assert admin.get(path + 'snapshot').json()['evidence']
    assert admin.post(path + 'snapshot').status_code == 200
    assert admin.get(history, params={'observation_id': retained['id']}).status_code == 404


def test_daily_firmware_is_scoped_opt_in_and_rate_limited(admin, monkeypatch):
    from app import firmware_evidence as evidence, operations
    from app.db import HostFirmware
    host_id = seed(baseline={'managed': 'digest'})
    calls = []
    def broken(host, request, **options):
        calls.append((host.id, request, options))
        raise RuntimeError('private failure')
    monkeypatch.setattr(ssh, 'call', broken)
    path = f'/api/hosts/{host_id}/firmware/'
    item = admin.get('/api/firmware/inventory').json()['items'][0]
    assert not item['daily']
    evidence.daily_check(host_id)
    change = {'enabled': True, 'scope': item['scope']}
    assert admin.put(path + 'daily', json=dict(change, enabled='false')).status_code == 422
    assert admin.put(path + 'daily', json=dict(change, scope='0'*64)).status_code == 409
    assert admin.put(path + 'daily', json=change).json() == {'enabled': True}
    assert admin.get('/api/firmware/inventory').json()['items'][0]['daily']
    with monkeypatch.context() as patch:
        patch.setattr(operations, 'host_quarantined', lambda *a: True)
        evidence.daily_check(host_id)
    with evidence._daily_slot:
        evidence.daily_check(host_id)
    assert not calls
    evidence.daily_check(host_id)
    evidence.daily_check(host_id)
    assert calls == [(host_id, fc.PASSIVE_REQUEST, {'timeout': fc.TIMEOUT, 'lifecycle_blocking': False})]
    assert admin.get(path + 'history').json()['items'][0]['outcome'] == 'transport_failed'
    with Session() as s:
        s.get(HostFirmware, host_id).attempted -= 86401
        s.get(Host, host_id).integrity = [{'issue': 'changed'}]
        s.commit()
    evidence.daily_check(host_id)
    assert len(calls) == 1
    with Session() as s:
        s.get(Host, host_id).integrity = []
        s.commit()
    evidence.daily_check(host_id)
    assert len(calls) == 2
    with Session() as s:
        s.get(Host, host_id).fingerprint = 'replacement'
        s.commit()
    evidence.daily_check(host_id)
    assert len(calls) == 2
    new = admin.get('/api/firmware/inventory').json()['items'][0]
    assert not new['daily']
    assert admin.put(path + 'daily', json=change).status_code == 409
    assert admin.put(path + 'daily', json=dict(change, scope=new['scope'])).status_code == 200
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    monkeypatch.setattr(ssh, 'call', lambda *args, **kw: report)
    evidence.daily_check(host_id)
    assert admin.get(path + 'history').json()['items'][0]['outcome'] == 'ok'
    assert admin.get(path + 'snapshot').json()['summary']['statuses']['update_available'] == 1
    monkeypatch.setattr(ssh, 'call', broken)
    assert admin.put(path + 'daily', json={'enabled': False, 'scope': new['scope']}).json() == {'enabled': False}
    evidence.daily_check(host_id)
    assert len(calls) == 2


def test_daily_only_after_successful_full_poll(admin, monkeypatch):
    import time
    from app import worker, firmware_evidence as evidence
    from app.db import Setting
    host_id = seed(baseline={'managed': 'digest'})
    with Session() as s:
        s.add(Setting(key='agent-status:'+host_id, value={'checked':time.time(), 'state':'current'}))
        s.commit()
    calls = []
    monkeypatch.setattr(worker, 'ingest', lambda *a, **kw: [])
    monkeypatch.setattr(ssh, 'call', lambda *a, **kw: {})
    monkeypatch.setattr(evidence, 'daily_check', calls.append)
    worker.poll_host(host_id, events_only=True)
    assert not calls
    worker.poll_host(host_id)
    assert calls == [host_id]
    monkeypatch.setattr(worker, 'drain_events', lambda *a, **kw: 'backlog')
    worker.poll_host(host_id)
    assert calls == [host_id]


@pytest.mark.parametrize('state', ['inactive', 'masked', 'failed', None, 'active'])
def test_automatic_checks_skip_unconfirmed_service(monkeypatch, state):
    fake = Fwupd(monkeypatch, responses={'get-devices': (DEVICES, '', 0), 'get-updates': (UPDATES, '', 0)})
    monkeypatch.setattr(bridge, '_firmware_context', lambda: {'version': 1, 'service': state})
    with pytest.raises(ValueError):
        bridge.handle(dict(fc.PASSIVE_REQUEST, command='start'))
    report = bridge.handle(fc.PASSIVE_REQUEST)
    result = fc.summarize(report)
    if state == 'active':
        assert result['collection']['status'] == 'ok' and fake.calls
    else:
        assert result['collection']['status'] == 'service_not_active' and not fake.calls
        assert result['classification']['status'] == 'collection_failed'


def test_release_notes_references_and_blockers(monkeypatch):
    devices = json.loads(DEVICES)
    devices['Devices'][0].update(Problems=['require-ac-power'], Protocol=['uefi_capsule'])
    updates = json.loads(UPDATES)
    release = updates['Devices'][0]['Releases'][0]
    release.update(Description='<p>Fixes the power controller.</p>', UpdateMessage='Connect AC power.',
                   DetachCaption='Disconnect after shutdown.', Issues=['CVE-2026-12345', 'VENDOR-12', 'https://private'])
    report = collect(monkeypatch, **{'get-devices': (json.dumps(devices), '', 0), 'get-updates': (json.dumps(updates), '', 0)})
    assert 'https://private' not in json.dumps(report)
    device = fc.summarize(report)['classification']['devices'][0]
    assert device['status'] == 'blocked_requirements'
    assert device['protocols'] == ['uefi_capsule']
    offer = device['available_releases'][0]
    assert offer['issues'] == ['CVE-2026-12345', 'VENDOR-12']
    assert offer['notes'] == 'Fixes the power controller.'
    assert offer['update_message'] == 'Connect AC power.'
    assert offer['detach_caption'] == 'Disconnect after shutdown.'


@pytest.mark.parametrize('changes', [
    {'Flags': []}, {'RemoteId': 'private'}, {'Description': 'https://example.invalid/token'},
    {'Description': '<script>bad</script>'}, {'Description': 'Bearer private'},
    {'Description': 'x'*4097}, {'Description': 'serial 12345'},
])
def test_notes_revalidated_at_both_boundaries(changes):
    release = dict(Version='2', Description='Notes', RemoteId='lvfs', Flags=['trusted-metadata'])
    release.update(changes)
    assert 'Description' not in bridge.firmware_release_details(release)
    assert fc.firmware_inventory.normalize_release(release)['notes'] is None


@pytest.mark.parametrize('change', ['match', 'duplicate', 'success', 'plugin', 'version', 'guid', 'ambiguous', 'bad', 'missing'])
def test_staged_version_requires_exact_pending_history(monkeypatch, change):
    device = {'DeviceId': 'db', 'Version': '2011', 'Plugin': 'uefi_db', 'Guid': ['a','b'], 'UpdateState': 4}
    previous = dict(device, Guid=['b','a'], Serial='private', Releases=[{'Version': '2023', 'KernelCmdline':'private'}])
    history = [previous]
    if change == 'duplicate':
        history.append(previous)
    elif change == 'success':
        previous['UpdateState'] = 2
    elif change == 'plugin':
        previous['Plugin'] = 'other'
    elif change == 'version':
        previous['Version'] = '2022'
    elif change == 'guid':
        previous['Guid'] = ['a']
    elif change == 'ambiguous':
        previous['Releases'].append({'Version': '2024'})
    elif change == 'bad':
        previous['Releases'][0]['Version'] = '<private>'
    elif change == 'missing':
        history = None
    report = collect(monkeypatch, **{
        'get-devices': (json.dumps({'Devices': [device]}), '', 0),
        'get-updates': (json.dumps({'Devices': []}), '', 0),
        'get-history': (json.dumps({'Devices': history}), '', 0)})
    assert 'private' not in json.dumps(report)
    result = fc.summarize(report)
    saved = result['classification']['devices'][0]
    assert saved['version'] == '2011' and saved['status'] == 'pending_activation'
    assert saved['staged_version'] == ('2023' if change == 'match' else None)
    assert not saved['available_releases']
    if change == 'match':
        report['pending_history'][0]['Guid'] = ['other']
        assert fc.summarize(report)['classification']['devices'][0]['staged_version'] is None


@pytest.mark.parametrize('value,expected', [(30,30), (101,None), (True,None), ('50',None), (0,None), (-1,None)])
def test_battery_threshold_is_bounded(value, expected):
    release = {'Version':'2', 'BatteryThreshold': value, 'Size': 12345}
    saved = fc.firmware_inventory.normalize_release(release)
    assert saved['battery_threshold'] == expected and saved['size_bytes'] == 12345


@pytest.mark.parametrize('parent,expected', [(None,'resolved'),('missing','unresolved'),('child','cycle')])
def test_component_relationships_do_not_infer_order(monkeypatch, parent, expected):
    devices = [{'DeviceId':'board','CompositeId':'private-token','ParentDeviceId':parent},
               {'DeviceId':'child','CompositeId':'private-token','ParentDeviceId':'board',
                'Flags':['internal','install-all-releases','require-ac']},
               {'DeviceId':'other','CompositeId':'secret-singleton','Flags':['locked']}]
    report = collect(monkeypatch, **{'get-devices': (json.dumps({'Devices': devices}), '', 0),
                                     'get-updates': ('{"Devices":[]}', '', 0)})
    assert 'private-token' not in json.dumps(report) and 'secret-singleton' not in json.dumps(report)
    board, child, other = fc.summarize(report)['classification']['devices']
    assert child['parent_state'] == expected
    assert child['composite_group'] == board['composite_group'] == 1
    assert other['composite_group'] is None and other['status'] == 'blocked_requirements'
    assert child['requirements'] == ['install-all-releases', 'require-ac']


def test_parent_conflict_refuses_offers(monkeypatch):
    raw = json.loads(private_listing())['Devices'][0]
    report = collect(monkeypatch, **{
        'get-devices': (json.dumps({'Devices': [dict(raw, ParentDeviceId='one')]}), '', 0),
        'get-updates': (json.dumps({'Devices': [dict(raw, ParentDeviceId='two')]}), '', 0)})
    result = fc.summarize(report)
    assert result['collection']['updates'] == 'inconsistent'
    assert not result['classification']['devices'][0]['available_releases']


@pytest.mark.parametrize('mtime,status', [
    (int(NOW)-3600,'fresh'), (int(NOW)-8*86400,'stale'), (-1,'never_refreshed'), (int(NOW)+1,'unknown'),
])
def test_catalog_timestamps_do_not_imply_currency(monkeypatch, mtime, status):
    remote = {'Id': 'lvfs', 'Enabled': True, 'Kind': 'download', 'Mtime': mtime,
              'MetadataUri': 'https://private.invalid/', 'FilenameCache': '/private'}
    report = collect(monkeypatch, **{'get-devices': (DEVICES, '', 0), 'get-updates': ('{"Devices":[]}', '', 2),
                                     'get-remotes': (json.dumps({'Remotes':[remote]}), '', 0)})
    assert 'private' not in json.dumps(report['catalogs'])
    result = fc.summarize(report, now=NOW)
    assert result['catalogs'][0]['metadata_status'] == status
    assert all(d['status'] != 'verified_current' for d in result['classification']['devices'])
    report['catalogs'] = [remote,remote]
    assert fc.summarize(report, now=NOW)['catalogs'] is None


@pytest.mark.parametrize('fields,signing,trust', [
    ({'FilenameCacheSig':'/private/foo.jcat'}, 'jcat', 'review_required'),
    ({'MetadataUriSig':'https://private:password@example.org/a.jcat?private'}, 'jcat', 'review_required'),
    ({'KeyringKind':'gpg'}, 'gpg', 'review_required'),
    ({'KeyringKind':'none','FilenameCacheSig':'/private/foo.jcat'}, 'none', 'untrusted'),
    ({'KeyringKind':[], 'FilenameCacheSig':'/private/foo.jcat'}, 'unknown', 'untrusted'),
    ({'MetadataUriSig':'https://[private.jcat'}, 'unknown', 'untrusted'),
    ({'MetadataUriSig':'https://private/a?file=.jcat'}, 'unknown', 'untrusted'),
    ({}, 'unknown', 'untrusted'),
])
def test_catalog_settings_are_redacted_and_rechecked(fields, signing, trust):
    remote = dict(fields, Id='lvfs', Enabled=True, Kind='download', ReportUri='https://private',
                  ApprovalRequired=True, AutomaticReports=False, AutomaticSecurityReports=True)
    projected = bridge.firmware_catalog_fields([remote])
    assert 'private' not in json.dumps(projected)
    assert bridge.firmware_catalog_fields(projected) == projected
    result = fc._catalogs(projected, NOW)[0]
    assert result == fc._catalogs([remote], NOW)[0]
    assert (result['signing'], result['trust']) == (signing, trust)
    assert result['approval_required'] is True
    assert result['automatic_reports'] is False
    assert result['automatic_security_reports'] is True
    assert 'private' not in json.dumps(result)


def test_testing_catalog_stays_untrusted_and_missing_flags_are_unknown():
    remote = dict(Id='lvfs-testing', Kind='download', Enabled=True, KeyringKind='jcat',
                  ApprovalRequired=0, AutomaticReports='false', trust='trusted')
    result = fc._catalogs([remote], NOW)[0]
    assert result['trust'] == 'untrusted'
    assert result['approval_required'] is None
    assert result['automatic_reports'] is None
    assert result['automatic_security_reports'] is None


@pytest.mark.parametrize('override', [
    {'DeviceId': 'd' * 257}, {'ParentDeviceId': 'p' * 257}, {'Guid': ['a'] * 33},
    {'Flags': ['updatable'] * 64 + ['locked']}, {'Problems': ['a'] * 32 + ['low-power']},
    {'Version': '1' * 257}, {'Releases': [{'Version': '2', 'Checksum': ['a'] * 9}]},
    {'Releases': [{'Version': '2', 'Flags': ['trusted-metadata'] * 64 + ['blocked-version']}]},
    {'Releases': [{'Version': '2', 'TrustFlags': [False]}]},
    {'Releases': [{'Version': '2', 'RemoteId': 'r' * 257}]},
])
@pytest.mark.parametrize('section', ['devices', 'updates'])
def test_oversized_keys_and_restrictions_are_never_truncated(monkeypatch, override, section):
    row = {'DeviceId': 'd', 'Version': '1', 'Flags': ['updatable'], 'Releases': [{'Version': '2'}]}
    payload = {'Devices': [{**row, **override}]}
    responses = {'get-devices': (json.dumps({'Devices': [row]}), '', 0),
                 'get-updates': (json.dumps({'Devices': [row]}), '', 0)}
    responses['get-' + section] = (json.dumps(payload), '', 0)
    report = collect(monkeypatch, **responses)
    assert report[section]['status'] == 'malformed_output'
    assert report[section]['payload'] is None
    report[section] = {'status': 'ok', 'exit_code': 0, 'payload': payload}
    result = fc.summarize(report, now=NOW)
    assert result['collection'][section] == 'malformed_output'
    assert result['classification']['status'] in ('collection_failed', 'stale_unknown')
    assert all(not d['available_releases'] for d in result['classification']['devices'])


@pytest.mark.parametrize('fields', [{'Flags': ['updatable', 'locked']}, {'Problems': ['low-power']}])
def test_device_restrictions_without_cached_offers(monkeypatch, fields):
    devices = json.loads(DEVICES)
    devices['Devices'][0].update(fields)
    report = collect(monkeypatch, **{'get-devices': (json.dumps(devices), '', 0),
                                     'get-updates': ('{"Devices":[]}', '', 2)})
    device = fc.summarize(report)['classification']['devices'][0]
    assert device['status'] == 'blocked_requirements' and device['available_releases'] == []


@pytest.mark.parametrize('branch,trust,blocked,expected', [
    ('stable',True,False,'exposed_fix_available'), ('stable',True,True,'exposed_fix_blocked'),
    ('testing',True,False,'unknown'), ('stable',False,False,None)])
def test_live_advisory_evidence(monkeypatch, branch, trust, blocked, expected):
    device = dict(DeviceId='uefi', Name='System', Version='1.0', VersionFormat='pair',
                  Branch='stable', Flags=['updatable'], Guid=['g1'])
    if blocked:
        device['Problems'] = ['require-ac-power']
    release = dict(Version='1.2', Branch=branch, RemoteId='lvfs', Issues=['CVE-2026-12345'],
                   TrustFlags=['trusted-metadata'] if trust else [])
    def listing(row):
        return json.dumps({'Devices':[row]}), '', 0
    report = collect(monkeypatch, **{'get-devices':listing(device),
                                   'get-updates':listing(dict(device, Releases=[release]))})
    assert 'advisories' not in fc.summarize(report)
    result = fc.summarize(report, advisories=True)['advisories']
    assert not result['authorization']
    row = result['devices'][0]
    if expected:
        assert row['references'][0]['state'] == expected
    else:
        assert not row['references'] and row['unverified_count'] == 1
    report['updates']['payload']['Devices'][0]['Branch'] = 'other'
    assert fc.summarize(report, advisories=True)['advisories'] is None
    report['updates']['payload']['Devices'][0]['Branch'] = 'stable'
    report.pop('advisory_branches')
    assert fc.summarize(report, advisories=True)['advisories'] is None


@pytest.mark.parametrize('bad', [3, '', 'x'*257])
def test_projection_never_erases_an_invalid_branch(monkeypatch, bad):
    row = {'DeviceId':'device','Branch':bad}
    report = collect(monkeypatch, **{'get-devices':(json.dumps({'Devices':[row]}),'',0)})
    assert report['devices']['status'] == 'malformed_output'
    assert fc.summarize(report, advisories=True)['advisories'] is None


def test_search_observations_by_device_and_version(admin, monkeypatch):
    from app import firmware_evidence
    from tests.test_firmware_evidence import report
    seed()
    monkeypatch.setattr(ssh, 'call', lambda *args, **kwargs: pytest.fail('history is local'))
    url = '/api/hosts/fw-host/firmware/history'
    with Session() as s:
        h = s.get(Host,'fw-host')
        for n in range(3):
            sample = report(*(['board'] if n == 2 else ['board','NIC']))
            sample['observed_at'] = 100 + n
            if n < 2:
                sample['classification']['devices'][1].update(name='Ethernet', vendor='Example', plugin='net',
                    guids=['a'], version_format='pair', version=f'1.{n}', staged_version='2.1')
            firmware_evidence.record_attempt(s,h,sample,100+n)
        firmware_evidence.record_attempt(s,h,None,104)
        s.commit()
    def find(term):
        return admin.get(url,params={'search':term}).json()
    page = find(' nic ')
    assert len(page['items']) == 3 and page['without_evidence'] == 1
    assert page['items'][0]['matches'] == [{'device_id':'NIC','status':'missing_since_previous'}]
    assert 'evidence' not in page['items'][1]
    for term in ('eTHernet','example','2.1','1.0'):
        rows = find(term)['items']
        assert len(rows) == 2
        current = rows[0]['matches'][0]
        assert current['before'] == '1.0' and current['version'] == '1.1'
    assert not find('unmatched')['items']
    assert admin.get(url,params={'observation_id':1,'search':'nic'}).status_code == 422
    assert admin.get(url,params={'search':'a'*257}).status_code == 422
    with Session() as s:
        s.get(Host,'fw-host').fingerprint = 'changed'
        s.commit()
    assert not find('nic')['items']
