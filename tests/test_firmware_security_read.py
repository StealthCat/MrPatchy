"""Host security is an explicit listing, never automatic remediation."""
import json
import subprocess

import pytest

from app import firmware_collection as fc, ssh
from target import bridge
from tests.test_firmware_collection import Fwupd, seed
from tests.test_firmware_hsi import fixture

ACTION = {'action': 'firmware-security'}


@pytest.mark.parametrize('version', ['1.7.9', '1.9.16'])
def test_fixed_query_and_projection(monkeypatch, version):
    data = json.loads(fixture(version))
    rows = data.get('SecurityAttributes') or data['HostSecurityAttributes']
    rows[0].update(Guid=['private'], Uri='private', Description='private', Version='2.0')
    data['SecurityEvents'] = ['private']
    fake = Fwupd(monkeypatch, responses={'security': (json.dumps(data), '', 0)})
    raw = bridge.handle(ACTION)
    assert 'private' not in json.dumps(raw)
    args, opts = fake.calls[0]
    assert args == ['/usr/bin/fwupdmgr', 'security', '--json', '--no-security-fix',
                    '--no-unreported-check', '--no-metadata-check', '--no-authenticate']
    assert opts['stdin'] == subprocess.DEVNULL and opts['limit'] == 1048576
    assert [args[-1] for args, _ in fake.calls[1:]] == ['DaemonVersion', 'HostSecurityId']
    result = fc.security_report(raw)
    assert result['status'] == 'reported' and not result['authorizes_change']
    assert result['attributes'][0]['rule_version'] == '2.0'
    stale = fc.security_report(raw, now=raw['observed_at'] + 8 * 86400)
    assert stale['status'] == 'stale' and stale['summary']['counts']['passed'] == 0


def test_no_caller_options_or_implicit_security_query(monkeypatch):
    fake = Fwupd(monkeypatch, installed=False)
    with pytest.raises(ValueError):
        bridge.handle({**ACTION, 'args': ['security-fix']})
    assert fc.security_report(bridge.handle(ACTION))['status'] == 'missing_tool'
    assert not fake.calls


@pytest.mark.parametrize('failure,status', [
    (TimeoutError(), 'collection_failed'), (('private', 'Permission denied private', 1), 'permission_denied'),
    (('not-json', 'private', 0), 'collection_failed'), (('{}', 'private', 0), 'invalid_output'),
])
def test_failure_has_no_diagnostics(monkeypatch, failure, status):
    Fwupd(monkeypatch, responses={'security': failure})
    raw = bridge.handle(ACTION)
    result = fc.security_report({**raw, 'error': 'private'})
    assert 'private' not in str((raw, result))
    assert result['status'] == status and not result['attributes']


def test_invalid_or_duplicate_attributes_cannot_pass():
    row = {'AppstreamId': 'org.fwupd.hsi.Example', 'Flags': ['success']}
    for rows in ([row, row], [row, None], [dict(row, Flags=['success', 'missing-data'])], [dict(row, Flags=['success'] * 33)], [dict(row, Created=True)]):
        result = fc.security_report(dict(version=1, tool_present=True, exit_code=0,
                                         payload={'SecurityAttributes': rows}))
        assert result['status'] == 'invalid_output' and not result['attributes']


def test_explicit_read_only_api(admin, monkeypatch):
    host = seed()
    calls = []

    def call(h, request, **kw):
        calls.append((h.id, request, kw))
        return dict(version=1, tool_present=True, exit_code=0, observed_at=1, hsi='HSI:2',
                    fwupd_version='2.0.1', payload=json.loads(fixture('1.9.16')))

    monkeypatch.setattr(ssh, 'call', call)
    response = admin.get(f'/api/hosts/{host}/firmware/security')
    assert response.status_code == 200
    assert response.json()['status'] == 'stale' and response.json()['hsi'] == 'HSI:2'
    assert admin.get(f'/api/hosts/{seed("disabled", enabled=False)}/firmware/security').status_code == 409
    assert calls == [(host, ACTION, {'timeout': 50, 'lifecycle_blocking': False})]
