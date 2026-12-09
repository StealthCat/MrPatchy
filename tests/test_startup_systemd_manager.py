"""Running systemd manager (PID 1) release on the Startup Files receipt (#702)."""

import json
import os
import shutil
import subprocess
import sys
import time

import pytest

from app import persistence, startup_inventory
from target import agent, bridge

QUERY = ['systemctl', 'show', '--property=Version', '--value']


def inventory():
    return {
        'scope': ['/etc/systemd/system'], 'entries': [], 'entries_examined': 0,
        'state': 'collected', 'skipped': 0, 'gaps': [], 'missing_roots': [],
    }


@pytest.fixture
def booted(tmp_path, monkeypatch):
    marker = tmp_path / 'system'
    marker.mkdir()
    monkeypatch.setattr(agent, 'SYSTEMD_BOOTED_MARKER', str(marker))
    return marker


def inspect(monkeypatch, outputs):
    """Run the startup inspection with scripted systemctl output; return the receipt and calls."""
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: inventory())
    calls = []

    def bounded(args, **kwargs):
        calls.append((args, kwargs))
        result = outputs[tuple(args)]
        if isinstance(result, BaseException):
            raise result
        return result, ''

    monkeypatch.setattr(bridge, 'bounded', bounded)
    return agent.security_inspect([], cron_jobs=True)['persistence'], calls


@pytest.mark.parametrize(('stdout', 'expected'), [
    ('255.4-1ubuntu8.12\n', {'state': 'observed', 'release': 255}),
    ('252-46.el9_5.2\n', {'state': 'observed', 'release': 252}),
    ('257.9-1~deb13u1\n', {'state': 'observed', 'release': 257}),
    ('219\n', {'state': 'observed', 'release': 219}),
    ('256~rc3', {'state': 'observed', 'release': 256}),
    ('0255.4\n', {'state': 'unrecognized'}),
    ('255 extra-text TOKEN=value\n', {'state': 'unrecognized'}),
    ('255.4\nTOKEN=value\n', {'state': 'unrecognized'}),
    ('\n', {'state': 'unrecognized'}),
    ('255\x00', {'state': 'unrecognized'}),
    ('10000.1', {'state': 'unrecognized'}),
])
def test_running_manager_keeps_only_the_normalized_release(monkeypatch, booted, stdout, expected):
    result, calls = inspect(monkeypatch, {
        ('systemctl', '--version'): 'systemd 255 (255.4-1ubuntu8.12)\n', tuple(QUERY): stdout})
    assert result['systemd_manager'] == expected
    assert 'TOKEN' not in json.dumps(result)
    query = [options for args, options in calls if args == QUERY]
    assert len(query) == 1 and len(calls) == 2
    assert query[0]['limit'] == 4096 and 0 < query[0]['timeout'] <= 2
    assert query[0]['env']['LC_ALL'] == 'C'
    persistence.validate(result)


def test_host_not_booted_with_systemd_is_reported_without_a_query(monkeypatch, tmp_path):
    monkeypatch.setattr(agent, 'SYSTEMD_BOOTED_MARKER', str(tmp_path / 'missing'))
    result, calls = inspect(monkeypatch, {('systemctl', '--version'): 'systemd 255\n'})
    assert result['systemd_manager'] == {'state': 'not_booted'}
    assert [args for args, _ in calls] == [['systemctl', '--version']]
    persistence.validate(result)


def test_a_marker_that_is_not_a_directory_is_not_a_booted_manager(monkeypatch, tmp_path):
    marker = tmp_path / 'system'
    marker.write_text('')
    monkeypatch.setattr(agent, 'SYSTEMD_BOOTED_MARKER', str(marker))
    assert agent.inspect_systemd_manager(lambda *_a, **_k: pytest.fail('queried'), time.monotonic() + 5) == {
        'state': 'not_booted'}


@pytest.mark.parametrize('error', [FileNotFoundError, TimeoutError, RuntimeError,
                                   subprocess.TimeoutExpired(QUERY, 2)])
def test_unavailable_manager_does_not_fail_the_file_inventory(monkeypatch, booted, error):
    raised = error if isinstance(error, BaseException) else error('Failed to connect to bus: diagnostic')
    result, _ = inspect(monkeypatch, {('systemctl', '--version'): 'systemd 255\n', tuple(QUERY): raised})
    assert result['systemd_manager'] == {'state': 'unavailable'}
    assert result['state'] == 'collected' and not result['gaps']
    assert 'diagnostic' not in json.dumps(result)


def test_expired_deadline_prevents_the_query(booted):
    assert agent.inspect_systemd_manager(lambda *_a, **_k: pytest.fail('queried'), time.monotonic() - 1) == {
        'state': 'unavailable'}


def test_manager_probe_only_runs_for_systemd_startup_collection(monkeypatch, booted):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: inventory())
    monkeypatch.setattr(bridge, 'bounded', lambda *_a, **_k: pytest.fail('Unexpected systemctl probe'))
    assert 'systemd_manager' not in agent.security_inspect([], cron_jobs=False)['persistence']
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: {**inventory(), 'scope': ['/etc/cron.d']})
    assert 'systemd_manager' not in agent.security_inspect([], cron_jobs=True)['persistence']


def test_manager_does_not_displace_a_full_file_receipt(monkeypatch, booted):
    source = {**inventory(), 'fixture_padding': ''}
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(bridge, 'bounded', lambda args, **_k: ('systemd 255' if args[1] == '--version' else '255.4', ''))
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: source)
    monkeypatch.setattr(agent.time, 'time', lambda: 123.0)
    original = agent.security_inspect([], cron_jobs=False)
    source['fixture_padding'] = 'x' * (2_000_000 - len(json.dumps(original)))
    result = agent.security_inspect([], cron_jobs=True)
    assert 'systemd_manager' not in result['persistence'] and 'systemctl_release' not in result['persistence']
    assert len(json.dumps(result)) == 2_000_000


def test_manager_cannot_be_attached_to_an_unrelated_receipt():
    with pytest.raises(ValueError, match='Unscoped systemd manager'):
        persistence.validate({**inventory(), 'scope': ['/etc/cron.d'],
                              'systemd_manager': {'state': 'observed', 'release': 255}})


@pytest.mark.parametrize('invalid', [
    {'state': 'observed', 'release': True}, {'state': 'observed', 'release': 0},
    {'state': 'observed', 'release': 10000}, {'state': 'observed', 'release': '255'},
    {'state': 'not_booted', 'release': 255}, {'state': 'unrecognized', 'raw': '255.4'},
    {'state': 'not_reported'}, {'state': 'observed'}, None, [],
])
def test_invalid_manager_receipts_are_rejected(invalid):
    with pytest.raises(ValueError, match='systemd manager'):
        persistence.validate({**inventory(), 'systemd_manager': invalid})


@pytest.mark.parametrize(('installed', 'manager', 'expected', 'differs'), [
    ({'state': 'observed', 'release': 255}, {'state': 'observed', 'release': 255}, 'running manager release 255', False),
    ({'state': 'observed', 'release': 256}, {'state': 'observed', 'release': 255}, 'running manager release 255', True),
    ({'state': 'unavailable'}, {'state': 'observed', 'release': 255}, 'running manager release 255', False),
    ({'state': 'observed', 'release': 255}, {'state': 'not_booted'}, 'not booted with systemd; no running manager', False),
    ({'state': 'observed', 'release': 255}, {'state': 'unavailable'}, 'running manager release unavailable', False),
    ({'state': 'observed', 'release': 255}, {'state': 'unrecognized'}, 'running manager version unrecognized', False),
    ({'state': 'observed', 'release': 255}, None, 'running manager release not reported by this agent version', False),
])
def test_coverage_label_explains_the_running_manager(installed, manager, expected, differs):
    source = {**inventory(), 'systemctl_release': installed}
    if manager is not None:
        source['systemd_manager'] = manager
    persistence.validate(source)
    row = next(row for row in startup_inventory.catalog_rows(source) if row['id'] == 'systemd_local')
    assert expected in row['label']
    assert ('differs from the installed release' in row['label']) is differs
    assert 'running manager version unobserved' not in row['label']


@pytest.mark.skipif(sys.platform != 'linux' or not shutil.which('systemctl'), reason='native systemctl required')
def test_native_manager_probe_matches_this_host():
    """On a systemd host the release matches PID 1; elsewhere the booted check reports no manager."""
    result = agent.inspect_systemd_manager(bridge.bounded, time.monotonic() + 5)
    if not os.path.isdir('/run/systemd/system'):
        assert result == {'state': 'not_booted'}
        return
    version = subprocess.run(QUERY, capture_output=True, text=True, timeout=2).stdout.strip()
    assert result['state'] == 'observed' and str(result['release']) == version.split('.', 1)[0].split('-', 1)[0]
