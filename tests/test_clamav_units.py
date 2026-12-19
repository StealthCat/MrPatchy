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


@pytest.mark.parametrize('daemon,once,expected', [
    ('scanner', 'scanner', 'scanner'), ('scanner', 'other', None), ('root', 'other', None),
    ('root', 'root', 'dbuser'), ('scanner', None, 'scanner'), (None, 'other', 'other'), (None, None, None)])
def test_epel_freshclam_units(monkeypatch, daemon, once, expected):
    data = stored_inventory({'/etc/freshclam.conf': 'DatabaseOwner dbuser\nOnUpdateExecute /bin/test\n'})

    def block(name, user):
        value = OUTPUT.replace('clamd@scan.service', name).replace('scanner', user or '')
        return value if user else value.replace('loaded', 'not-found')

    def query(argv, **kw):
        assert argv[4:] == ['clamav-freshclam-once.service', 'clamav-freshclam.service']
        return (block(argv[5], daemon) + '\n' + block(argv[4], once).replace('=active', '=inactive'), '')

    monkeypatch.setattr(agent._bridge(), 'bounded', query)
    agent.clamav_units(data['entries'], time.monotonic() + 5)
    persistence.validate(data)
    row = data['entries'][0]
    view = startup_inventory.clamav_view(row)
    assert view['once_unit']['name'] == 'clamav-freshclam-once.service'
    assert view['once_unit']['active'] == 'inactive'
    assert view['commands'][0]['account']['name'] == expected
    assert not view['authorizes_response']
    del row['clamav_unit']
    with pytest.raises(ValueError, match='ClamAV unit'):
        persistence.validate(data)


def test_once_evidence_cannot_attach_to_clamd(monkeypatch):
    data = capture(monkeypatch)
    row = data['entries'][0]
    row['clamav_once_unit'] = row['clamav_unit']
    with pytest.raises(ValueError, match='ClamAV unit'):
        persistence.validate(data)


def test_extra_epel_unit_never_displaces_primary_observations(monkeypatch):
    files = {f'/etc/clamd.d/a{i}.conf': '' for i in range(15)}
    files['/etc/freshclam.conf'] = 'OnUpdateExecute /bin/test\n'
    data = stored_inventory(files)

    def query(argv, **kw):
        assert len(argv[4:]) == 16 and 'clamav-freshclam.service' in argv
        assert 'clamav-freshclam-once.service' not in argv
        return '\n'.join(OUTPUT.replace('clamd@scan.service', name) for name in argv[4:]), ''

    monkeypatch.setattr(agent._bridge(), 'bounded', query)
    agent.clamav_units(data['entries'], time.monotonic() + 5)
    persistence.validate(data)
    assert all('clamav_unit' in row and 'clamav_once_unit' not in row for row in data['entries'])
