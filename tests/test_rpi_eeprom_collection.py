"""Read-only Raspberry Pi boot-EEPROM bridge action and admin API (#1964, part of #402)."""
import ast
import subprocess
from pathlib import Path

import pytest

from app import rpi_eeprom_collection as rc
from app import ssh
from app.db import Host, Session
from target import bridge

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / 'tests/fixtures'
PI4_CURRENT = (FIXTURES / 'rpi_eeprom_update_pi4_current.txt').read_text()
PI5_AVAILABLE = (FIXTURES / 'rpi_eeprom_update_pi5_available.txt').read_text()
VERSION = (FIXTURES / 'vcgencmd_bootloader_version_pi5.txt').read_text()
MATCHING_VERSION = VERSION.replace('1705327657', '1619712685')
NOW = 1_800_000_000.0
TOOL = bridge.RPI_EEPROM_BINARIES[0]
VCGENCMD = bridge.RPI_VCGENCMD_BINARIES[0]
SYSTEMCTL = '/usr/bin/systemctl'


class Board:
    """Fake Pi: a model file, fixed binaries, and a recording ``bounded``."""

    def __init__(self, monkeypatch, tmp_path, model='Raspberry Pi 4 Model B Rev 1.4', binaries=(TOOL, VCGENCMD, SYSTEMCTL),
                 responses=None):
        self.calls = []
        self.responses = responses or {}
        paths = []
        if model is not None:
            path = tmp_path / 'model'
            path.write_bytes(model.encode() + b'\0')
            paths.append(str(path))
        monkeypatch.setattr(bridge, 'RPI_MODEL_PATHS', (*paths, str(tmp_path / 'absent')))
        watched = set(bridge.RPI_EEPROM_BINARIES + bridge.RPI_VCGENCMD_BINARIES + (SYSTEMCTL, '/bin/systemctl'))
        real_is_file = Path.is_file
        monkeypatch.setattr(Path, 'is_file', lambda self: self.as_posix() in binaries if self.as_posix() in watched else real_is_file(self))
        monkeypatch.setattr(bridge, 'bounded', self.run)

    def run(self, args, **kwargs):
        self.calls.append((tuple(args), kwargs))
        key = args[1] if args[0] == SYSTEMCTL else ('bootloader_version' if args[0] == VCGENCMD else 'status')
        result = self.responses.get(key, {'is-active': ('inactive\n', '', 3), 'is-enabled': ('enabled\n', '', 0),
                                          'bootloader_version': (MATCHING_VERSION, '', 0), 'status': (PI4_CURRENT, '', 0)}[key])
        if isinstance(result, BaseException):
            raise result
        return result


def collect(monkeypatch, tmp_path, **kwargs):
    board = Board(monkeypatch, tmp_path, **kwargs)
    return board, bridge.handle({'action': 'rpi-eeprom-status'})


def test_recorded_pi4_status_is_current_and_runs_only_fixed_reads(monkeypatch, tmp_path):
    board, report = collect(monkeypatch, tmp_path)
    assert report['supported_model'] is True and report['tool_present'] is True
    assert sorted(args for args, _ in board.calls) == sorted([
        (SYSTEMCTL, 'is-active', 'rpi-eeprom-update.service'),
        (SYSTEMCTL, 'is-enabled', 'rpi-eeprom-update.service'),
        (TOOL,), (VCGENCMD, 'bootloader_version')])
    for _args, kwargs in board.calls:
        assert kwargs['stdin'] is subprocess.DEVNULL and kwargs['timeout'] <= 30
        assert kwargs['limit'] == bridge.RPI_EEPROM_LIMIT
    result = rc.summarize(report, now=NOW)
    assert result['model'] == 'Raspberry Pi 4 Model B Rev 1.4'
    assert result['classification']['status'] == 'verified_current' and result['classification']['healthy'] is True
    assert result['auto_update_service'] == {'active': 'inactive', 'enabled': 'enabled'}
    assert result['classification']['auto_update_service_active'] is False
    assert result['bootloader_version'] == {'status': 'ok', 'version': '46cb2c4a9b47d5ab3b74ee6de5bbffa9fe4ab64a',
                                            'build': 'release', 'timestamp': 1619712685, 'update_time': 1705408423}
    caps = result['capabilities']
    assert caps['status'] is True and not any(caps[op] for op in ('stage', 'execute', 'plan', 'settings', 'recovery'))


def test_recorded_pi5_update_available(monkeypatch, tmp_path):
    _board, report = collect(monkeypatch, tmp_path, model='Raspberry Pi 5 Model B Rev 1.0',
                             responses={'status': (PI5_AVAILABLE, '', 1)})
    result = rc.summarize(report, now=NOW)
    assert result['classification']['status'] == 'update_available'
    assert result['classification']['healthy'] is False


@pytest.mark.parametrize('model', [None, '', 'Generic x86 board', 'Raspberry Pi 3 Model B Plus Rev 1.3',
                                   'Raspberry Pi Compute Module 4S Rev 1.0', 'Raspberry Pi Zero 2 W Rev 1.0',
                                   'NotRaspberry Pi 4 Model B'])
def test_non_pi_or_unsupported_board_is_unsupported_and_runs_nothing(monkeypatch, tmp_path, model):
    board, report = collect(monkeypatch, tmp_path, model=model)
    assert board.calls == []
    assert report['supported_model'] is False and report['tool_present'] is False
    result = rc.summarize(report, now=NOW)
    assert result['classification']['status'] == 'unsupported_model' and result['classification']['healthy'] is False


@pytest.mark.parametrize('model', ['Raspberry Pi 400 Rev 1.0', 'Raspberry Pi 500 Rev 1.0',
                                   'Raspberry Pi Compute Module 4 Rev 1.1', 'Raspberry Pi Compute Module 5 Rev 1.0'])
def test_eeprom_boards_are_supported(monkeypatch, tmp_path, model):
    _board, report = collect(monkeypatch, tmp_path, model=model)
    assert report['supported_model'] is True


def test_missing_tool_is_distinct_from_failure(monkeypatch, tmp_path):
    board, report = collect(monkeypatch, tmp_path, binaries=(VCGENCMD, SYSTEMCTL))
    assert all(args[0] != TOOL for args, _ in board.calls)
    result = rc.summarize(report, now=NOW)
    assert result['classification']['status'] == 'missing_tool'
    _board, report = collect(monkeypatch, tmp_path, responses={'status': ('', 'boom', 2)})
    assert rc.summarize(report, now=NOW)['classification']['status'] == 'collection_failed'


@pytest.mark.parametrize('response,reason', [
    (('', '', 0), 'empty'),
    (('   \n', '', 0), 'empty'),
    (('something unexpected\n', '', 0), 'unrecognized'),
    (TimeoutError('slow'), 'timed out'),
    (RuntimeError('Output limit exceeded'), 'size limit'),
    (OSError('exec failed'), 'no exit status'),
])
def test_empty_failed_or_bounded_output_is_never_current(monkeypatch, tmp_path, response, reason):
    _board, report = collect(monkeypatch, tmp_path, responses={'status': response})
    classification = rc.summarize(report, now=NOW)['classification']
    assert classification['status'] == 'collection_failed' and classification['healthy'] is False
    assert reason in classification['reason']


def test_missing_vcgencmd_and_systemctl_are_reported_not_guessed(monkeypatch, tmp_path):
    _board, report = collect(monkeypatch, tmp_path, binaries=(TOOL,))
    result = rc.summarize(report, now=NOW)
    assert result['bootloader_version']['status'] == 'missing_tool'
    assert result['auto_update_service'] == {'active': None, 'enabled': None}
    assert result['classification']['auto_update_service_active'] is None
    assert result['classification']['status'] == 'verified_current'


def test_unexpected_unit_output_is_unknown(monkeypatch, tmp_path):
    _board, report = collect(monkeypatch, tmp_path, responses={'is-active': ('active; rm -rf /\n', '', 0),
                                                               'is-enabled': ('', '', 1)})
    assert rc.summarize(report, now=NOW)['auto_update_service'] == {'active': None, 'enabled': None}


def test_action_rejects_every_caller_argument(monkeypatch, tmp_path):
    board = Board(monkeypatch, tmp_path)
    for extra in ({'apply': True}, {'args': ['-a']}, {'release': 'beta'}, {'cancel': True}):
        with pytest.raises(ValueError, match='accepts no arguments'):
            bridge.handle({'action': 'rpi-eeprom-status', **extra})
    assert board.calls == []


def test_bridge_never_passes_an_update_flag():
    """Static guard: the only rpi-eeprom-update argv is the bare binary."""
    source = (ROOT / 'target/bridge.py').read_text()
    start = source.index('# Raspberry Pi boot-EEPROM status (#1964')
    block = source[start:source.index('\ndef run(args', start)]
    for flag in ("'-a'", "'-d'", "'-f'", "'-r'", "'-u'", "'-l'", "'-p'", "'-s'", "'--apply'", "'start'", "'stop'",
                 "'enable'", "'disable'", "'restart'", "'mask'"):
        assert flag not in block
    tree = ast.parse(source)
    matches = [node for node in ast.walk(tree) if isinstance(node, ast.Compare) and isinstance(node.left, ast.Name)
               and node.left.id == 'action' and any(isinstance(c, ast.Constant) and c.value == 'rpi-eeprom-status'
                                                    for c in node.comparators)]
    assert len(matches) == 1


@pytest.mark.parametrize('report', [None, [], {'version': 2}, {'version': 1, 'supported_model': 'yes', 'tool_present': True},
                                    {'version': 1, 'supported_model': True, 'tool_present': True, 'status': 'ok'},
                                    {'version': 1, 'supported_model': True, 'tool_present': True,
                                     'status': {'status': 'missing_tool'}}])
def test_malformed_reports_fail_closed(report):
    classification = rc.summarize(report, now=NOW)['classification']
    assert classification['status'] == 'collection_failed' and classification['healthy'] is False
    assert classification['reason'] == 'malformed collection report'


def test_target_clock_cannot_make_a_result_fresh(monkeypatch, tmp_path):
    _board, report = collect(monkeypatch, tmp_path)
    report['collected_at'] = 0
    result = rc.summarize(report, now=NOW)
    assert result['observed_at'] == NOW and result['classification']['status'] == 'verified_current'


def seed(host_id='rpi-host', **kwargs):
    with Session() as s:
        s.add(Host(id=host_id, name='Pi fixture', address='192.0.2.11', fingerprint='pin', state='online', **kwargs))
        s.commit()
    return host_id


def report_for(output=PI4_CURRENT, code=0):
    return {'version': 1, 'collected_at': 1, 'model': 'Raspberry Pi 4 Model B Rev 1.4', 'supported_model': True,
            'tool_present': True, 'status': {'status': 'completed', 'exit_code': code, 'output': output},
            'bootloader_version': {'status': 'completed', 'exit_code': 0, 'output': MATCHING_VERSION},
            'service': {'active': 'inactive', 'enabled': 'enabled'}}


def test_truncation_cannot_hide_a_pending_update_or_failed_status():
    report = report_for(PI4_CURRENT + ' ' * 16384 + 'UPDATE PENDING')
    result = rc.summarize(report, now=NOW)['classification']
    assert not result['healthy'] and 'size limit' in result['reason']
    assert not rc.summarize(dict(report_for(), version=True), now=NOW)['classification']['healthy']


def test_api_returns_classified_live_status_without_storing(admin, monkeypatch):
    host_id = seed()
    calls = []

    def call(host, payload, timeout=60, key_file=None, lifecycle_blocking=True):
        calls.append((host.id, payload, timeout, lifecycle_blocking))
        return report_for()
    monkeypatch.setattr(ssh, 'call', call)
    response = admin.get(f'/api/hosts/{host_id}/firmware/rpi-eeprom')
    assert response.status_code == 200
    body = response.json()
    assert calls == [(host_id, {'action': 'rpi-eeprom-status'}, rc.TIMEOUT, False)]
    assert body['provider'] == 'rpi-eeprom' and body['classification']['status'] == 'verified_current'
    assert body['auto_update_service'] == {'active': 'inactive', 'enabled': 'enabled'}


def test_api_reports_unsupported_board_and_transport_failures(admin, monkeypatch):
    host_id = seed()
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: {'version': 1, 'collected_at': 1, 'model': None,
                                                      'supported_model': False, 'tool_present': False})
    body = admin.get(f'/api/hosts/{host_id}/firmware/rpi-eeprom').json()
    assert body['classification']['status'] == 'unsupported_model'

    def broken(*a, **k):
        raise ssh.RemoteFailure('private transport details')
    monkeypatch.setattr(ssh, 'call', broken)
    response = admin.get(f'/api/hosts/{host_id}/firmware/rpi-eeprom')
    assert response.status_code == 502 and 'Raspberry Pi EEPROM status collection failed' in response.json()['detail']
    assert 'private transport details' not in response.text


@pytest.mark.parametrize('state', [{'enabled': False}, {'deleted_at': 1}])
def test_api_refuses_disabled_and_deleted_servers(admin, monkeypatch, state):
    host_id = seed(**state)
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: pytest.fail('inactive servers are never contacted'))
    assert admin.get(f'/api/hosts/{host_id}/firmware/rpi-eeprom').status_code == 409
    assert admin.get('/api/hosts/missing/firmware/rpi-eeprom').status_code == 404


@pytest.mark.parametrize('role', ['viewer', 'operator'])
def test_api_requires_administrator(admin, monkeypatch, role):
    host_id = seed()
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: pytest.fail('non-administrators never reach the target'))
    assert admin.put('/api/users', json={'username': 'rpi-reader', 'role': role, 'password': 'rpi-eeprom-test-password-long'}).status_code == 200
    admin.post('/api/logout')
    assert admin.post('/api/login', json={'username': 'rpi-reader', 'password': 'rpi-eeprom-test-password-long'}).status_code == 200
    assert admin.get(f'/api/hosts/{host_id}/firmware/rpi-eeprom').status_code == 403
