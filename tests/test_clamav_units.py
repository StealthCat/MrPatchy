import json
import time

import pytest

from app import persistence, startup_ai, startup_inventory
from app.db import Session
from target import agent
from tests.test_clamav_rules import SCAN, stored_inventory

OUTPUT = ('Id=clamd@scan.service\nLoadState=loaded\nActiveState=active\n'
          'UnitFileState=enabled\nUser=scanner\nDynamicUser=no\n')


def capture(monkeypatch, output=OUTPUT):
    data = stored_inventory({SCAN: 'User localuser\nVirusEvent /bin/private\n'})

    def query(argv, **kw):
        assert argv[:3] == ['systemctl', 'show', '--no-pager'] and argv[4:] == ['clamd@scan.service']
        assert kw['timeout'] <= 2 and kw['limit'] == 16384
        return output, ''

    monkeypatch.setattr(agent._bridge(), 'bounded', query)
    agent.clamav_units(data['entries'], time.monotonic() + 5)
    persistence.validate(data)
    return data


@pytest.mark.parametrize(('output', 'account'), [
    (OUTPUT, 'scanner'), (OUTPUT.replace('scanner', ''), 'localuser'),
    (OUTPUT.replace('scanner', 'root'), 'localuser'), (OUTPUT.replace('=no', '=yes'), None),
    (OUTPUT.replace('loaded', 'not-found'), None), (OUTPUT.replace('scanner', 'dynamic-%i'), None)])
def test_service_account_override(monkeypatch, output, account):
    view = startup_inventory.clamav_view(capture(monkeypatch, output)['entries'][0])
    assert view['unit']['name'] == 'clamd@scan.service'
    assert view['commands'][0]['account']['name'] == account
    assert not view['authorizes_response']


@pytest.mark.parametrize('output', ['', OUTPUT + '\n' + OUTPUT, OUTPUT.replace('scan.', 'wrong.'),
                                    OUTPUT.replace('enabled', 'invalid'), OUTPUT + 'Other=data\n'])
def test_bad_response_cannot_supply_unit(monkeypatch, output):
    assert 'clamav_unit' not in capture(monkeypatch, output)['entries'][0]


def test_literal_names_and_budget(monkeypatch):
    for path in ('/etc/clamd.d/*.conf', '/etc/clamd.d/b?.conf', '/etc/clamd.d/a b.conf', '/tmp/scan.conf'):
        assert agent.clamav_unit_name(path) is persistence.clamav_unit_name(path) is None
    monkeypatch.setattr(agent._bridge(), 'bounded', lambda *a, **kw: pytest.fail('unexpected query'))
    entries = stored_inventory({f'/etc/clamd.d/a{i}.conf': '' for i in range(17)})['entries']
    agent.clamav_units(entries, time.monotonic() + 5)
    agent.clamav_units(entries[:1], time.monotonic() - 1)


def test_untrusted_fields(monkeypatch):
    data = capture(monkeypatch)
    data['entries'][0]['clamav_unit']['account'] = 'bad\nvalue'
    with pytest.raises(ValueError, match='ClamAV unit'):
        persistence.validate(data)


def test_advisory_no_command_or_account_text(admin, monkeypatch):
    data = capture(monkeypatch)
    with Session() as session:
        labels = startup_ai.file_review(session, 'clamav-unit', data)['items'][0]['clamav']
    assert labels['events'][0]['trigger'] == 'virus_found'
    assert labels['events'][0]['account_source'] == 'systemd'
    assert not any(value in json.dumps(labels) for value in ('private', 'localuser', 'scanner'))
