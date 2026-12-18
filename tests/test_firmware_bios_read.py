import json
from pathlib import Path
import subprocess

import pytest

from app import ssh
from target import bridge
from tests.test_firmware_collection import Fwupd, seed

ACTION = {'action': 'firmware-bios'}
URL = '/api/hosts/fw-host/firmware/bios'


def test_bios_inventory(admin, monkeypatch):
    seed()
    raw = json.loads(Path('tests/fixtures/fwupd_bios_settings.json').read_text())
    raw['BiosSettings'].append(dict(Name='DiskRecoveryKey', BiosSettingType=1,
        BiosSettingPossibleValues=['private'], BiosSettingCurrentValue='private'))
    fake = Fwupd(monkeypatch, responses={'get-bios-settings': (json.dumps(raw), 'private', 0)})
    with pytest.raises(ValueError):
        bridge.handle(dict(ACTION, args=['set-bios-setting']))
    projected = bridge.handle(ACTION)
    assert len(fake.calls) == 1
    args, opts = fake.calls[0]
    assert args == ['/usr/bin/fwupdmgr','get-bios-settings','--json','--no-unreported-check',
                    '--no-metadata-check','--no-authenticate']
    assert opts['stdin'] == subprocess.DEVNULL and opts['limit'] == 1048576
    def read(host, req, **kwargs):
        assert req == ACTION
        return dict(projected, payload=raw, error='private')
    monkeypatch.setattr(ssh, 'call', read)
    result = admin.get(URL).json()
    for value in ('private','LAB-0042','hunter2-secret','/sys/'):
        assert value not in str((projected, result))
    assert result['status'] == 'reported' and not result['authorization']
    assert result['reboot_pending'] is True
    fields = {i['id']: i for i in result['settings']}
    assert fields['BootDelay']['current'] == 5 and fields['BootDelay']['max'] == 30
    assert fields['SecureBoot']['read_only'] and fields['WakeOnLan']['current'] == 'Enable'
    assert fields['AdminPassword']['sensitive']
    projected['observed_at'] -= 500
    assert admin.get(URL).json()['status'] == 'stale'


@pytest.mark.parametrize('response,status', [
    (('private','permission denied',1),'permission_denied'),
    (('private','fwupd does not support firmware settings',1),'unsupported'),
    (TimeoutError(),'collection_failed'), (('private','private',0),'invalid_output')])
def test_bios_errors_are_private(admin, monkeypatch, response, status):
    seed()
    Fwupd(monkeypatch, responses={'get-bios-settings': response})
    raw = bridge.handle(ACTION)
    monkeypatch.setattr(ssh,'call',lambda *args,**kwargs: raw)
    result = admin.get(URL).json()
    assert 'private' not in str((raw, result))
    assert result['status'] == status and not result['settings']
