"""Scoped capture of automount source order, without NSS queries."""
import time

import pytest

from app import persistence, startup_inventory
from target import agent
from test_autofs_scope import entry, inventory


NSS = '/etc/nsswitch.conf'
MASTER = '/etc/auto.master'


def test_scope_and_view():
    assert NSS in agent.PERSISTENCE_FILES and NSS in agent.PROMOTED_PERSISTENCE_FILES
    assert NSS in persistence.ADDITIVE_BUILTIN_SCOPE
    master = dict(entry(MASTER), autofs=agent.parse_autofs_master(b'/net auto.net\n'))
    row = dict(entry(NSS), autofs_nss=agent.reduce_autofs_nss(b'hosts: private\nautomount: files sss\n'))
    data = inventory([MASTER, NSS], [master, row])
    persistence.validate(data)
    assert 'autofs_nss' not in persistence.metadata(row)
    view = startup_inventory.autofs_view(master, data)
    assert view['nsswitch'] == {'state': 'reported', 'sources': ['files', 'sss']}
    assert not view['complete'] and not view['authorizes_response']
    assert 'nsswitch_not_observed' not in {g['code'] for g in view['gaps']}
    assert 'private' not in str(view)
    before = inventory([MASTER], [master])
    assert persistence.compare(before, data)['newly_in_scope'] == [NSS]


def test_optional_report_and_refused_sources():
    master = dict(entry(MASTER), autofs=agent.parse_autofs_master(b'/net auto.net\n'))
    row = entry(NSS)
    data = inventory([MASTER, NSS], [master, row])
    for state in ('not_reported', 'binary', 'unsupported', 'over_limit'):
        if state != 'not_reported':
            row['autofs_nss'] = {'state': state}
        view = startup_inventory.autofs_view(master, data)
        assert view['nsswitch'] == {'state': state, 'sources': None}
        assert 'nsswitch_not_observed' in {g['code'] for g in view['gaps']}
    row['autofs_nss'] = {'state': 'default'}
    assert startup_inventory.autofs_view(master, data)['nsswitch']['sources'] == ['files']


@pytest.mark.parametrize('raw,state', [
    (b'hosts: files dns\n', 'default'), (b'x'*65537, 'over_limit'), (b'\x00', 'binary'),
    (b'automount: files # secret\n', 'unsupported'), (b'automount: files', 'unsupported'),
    (b'automount: files\nautomount: ldap\n', 'unsupported'), (b'automount: [SUCCESS=return]\n','unsupported'),
    (b'automount:' + b' sss'*17 + b'\n', 'unsupported'), (b'automount: private\n','unsupported'),
])
def test_unrelated_lines_and_unsupported_settings_never_leave_host(raw, state):
    assert agent.reduce_autofs_nss(raw) == {'state': state}


@pytest.mark.parametrize('value', [
    {'state': 'default', 'sources': []}, {'state': 'reported', 'sources': ['secret']},
    {'state': 'reported', 'sources': ['files']*17}, {'state': 'reported', 'sources': []}, None,
])
def test_controller_refuses_unexpected_sources(value):
    with pytest.raises(ValueError):
        persistence.validate(inventory([NSS], [dict(entry(NSS), autofs_nss=value)]))
    with pytest.raises(ValueError):
        persistence.validate(inventory([MASTER], [dict(entry(MASTER), autofs_nss={'state':'default'})]))


def test_agent_reports_reduced_data_only(tmp_path, monkeypatch):
    path = tmp_path / 'nsswitch.conf'
    path.write_bytes(b'passwd: private\nAUTOMOUNT:\tfiles ldap\n# secret\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(path),))
    monkeypatch.setattr(agent, 'AUTOFS_NSS', str(path))
    report = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    row, = report['entries']
    assert row['autofs_nss'] == {'state':'reported','sources':['files','ldap']}
    assert 'private' not in str(report) and 'secret' not in str(report)
