"""Verify bounded systemctl release reporting on the Startup Files receipt."""

import json
import shutil
import subprocess
import sys
import time

import pytest

from app import persistence, startup_inventory, systemd_units
from target import agent, bridge


@pytest.fixture(autouse=True)
def not_booted(monkeypatch):
    """Existing installed-release cases run as on a host without a running systemd manager."""
    monkeypatch.setattr(agent, 'SYSTEMD_BOOTED_MARKER', '/nonexistent/mrpatchy-test/systemd')


def inventory():
    return {
        'scope': ['/etc/systemd/system'], 'entries': [], 'entries_examined': 0,
        'state': 'collected', 'skipped': 0, 'gaps': [], 'missing_roots': [],
    }


@pytest.mark.parametrize(('stdout', 'expected'), [
    ('systemd 255 (255.4-1ubuntu8.12)\n+PAM +AUDIT TOKEN=value', {'state': 'observed', 'release': 255}),
    ('systemd 219\n', {'state': 'observed', 'release': 219}),
    ('systemd 0255', {'state': 'unrecognized'}),
    ('systemd 255 trailing-text', {'state': 'unrecognized'}),
    ('systemd 255\n\x00', {'state': 'unrecognized'}),
    ('other implementation: TOKEN=value', {'state': 'unrecognized'}),
])
def test_inspection_retains_only_the_normalized_release(monkeypatch, stdout, expected):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: inventory())
    calls = []

    def bounded(args, **kwargs):
        calls.append((args, kwargs))
        return stdout, ''

    monkeypatch.setattr(bridge, 'bounded', bounded)
    result = agent.security_inspect([], cron_jobs=True)['persistence']
    assert result['systemctl_release'] == expected
    assert 'TOKEN' not in json.dumps(result)
    assert len(calls) == 1
    args, options = calls[0]
    assert args == ['systemctl', '--version']
    assert options['limit'] == 4096 and 0 < options['timeout'] <= 2
    assert options['env']['LC_ALL'] == 'C'
    persistence.validate(result)


@pytest.mark.parametrize('error', [FileNotFoundError, TimeoutError, RuntimeError])
def test_unavailable_version_does_not_fail_the_file_inventory(monkeypatch, error):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: inventory())

    def unavailable(*_, **__):
        raise error('diagnostic should not be retained')

    monkeypatch.setattr(bridge, 'bounded', unavailable)
    result = agent.security_inspect([], cron_jobs=True)['persistence']
    assert result['systemctl_release'] == {'state': 'unavailable'}
    assert result['state'] == 'collected' and not result['gaps']
    assert 'diagnostic' not in json.dumps(result)


def test_version_probe_only_runs_for_startup_collection(monkeypatch):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: inventory())

    def unused(*_, **__):
        pytest.fail('Unexpected systemctl probe')

    monkeypatch.setattr(bridge, 'bounded', unused)
    assert 'systemctl_release' not in agent.security_inspect([], cron_jobs=False)['persistence']

    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: {**inventory(), 'scope': ['/etc/cron.d']})
    assert 'systemctl_release' not in agent.security_inspect([], cron_jobs=True)['persistence']


def test_deadline_prevents_a_version_probe():
    def unused(*_, **__):
        pytest.fail('An expired deadline started a version probe')

    assert agent.inspect_systemctl_release(unused, time.monotonic() - 1) == {'state': 'unavailable'}


def test_release_does_not_displace_a_full_file_receipt(monkeypatch):
    source = {**inventory(), 'fixture_padding': ''}
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(bridge, 'bounded', lambda *_args, **_kwargs: ('systemd 255', ''))
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: source)
    monkeypatch.setattr(agent.time, 'time', lambda: 123.0)
    original = agent.security_inspect([], cron_jobs=False)
    source['fixture_padding'] = 'x' * (2_000_000 - len(json.dumps(original)))
    result = agent.security_inspect([], cron_jobs=True)
    assert 'systemctl_release' not in result['persistence']
    assert len(json.dumps(result)) == 2_000_000


def test_release_cannot_be_attached_to_an_unrelated_receipt():
    with pytest.raises(ValueError, match='Unscoped systemctl release'):
        persistence.validate({**inventory(), 'scope': ['/etc/cron.d'],
                              'systemctl_release': {'state': 'observed', 'release': 255}})


@pytest.mark.parametrize('invalid', [
    {'state': 'observed', 'release': True}, {'state': 'observed', 'release': 10000},
    {'state': 'unavailable', 'release': 255}, {'state': 'unrecognized', 'raw': 'output'},
    {'state': 'not_reported'}, None,
])
def test_invalid_release_receipts_are_rejected(invalid):
    with pytest.raises(ValueError, match='systemctl release'):
        persistence.validate({**inventory(), 'systemctl_release': invalid})


@pytest.mark.parametrize(('observed', 'label'), [
    ({'state': 'observed', 'release': 255}, 'Installed systemctl release 255'),
    ({'state': 'unavailable'}, 'Installed systemctl release unavailable'),
    ({'state': 'unrecognized'}, 'systemctl version output unrecognized'),
    (None, 'Installed systemctl release not collected'),
])
def test_coverage_label_reports_version_and_limits(observed, label):
    source = inventory()
    if observed is not None:
        source['systemctl_release'] = observed
    persistence.validate(source)
    row = next(row for row in startup_inventory.catalog_rows(source) if row['id'] == 'systemd_local')
    assert label in row['label']
    assert 'running manager release not reported by this agent version' in row['label']


@pytest.mark.skipif(sys.platform != 'linux' or not shutil.which('systemctl'), reason='native systemctl required')
def test_installed_systemctl_probe_matches_the_native_binary():
    output = subprocess.run(['systemctl', '--version'], check=True, capture_output=True, text=True, timeout=2).stdout
    release = systemd_units.parse_systemd_version(output)['version']
    expected = {'state': 'observed', 'release': release} if release is not None else {'state': 'unrecognized'}
    assert agent.inspect_systemctl_release(bridge.bounded, time.monotonic() + 5) == expected
