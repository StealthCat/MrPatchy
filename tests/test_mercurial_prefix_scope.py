"""Mercurial <prefix>/etc/mercurial directories join built-in startup scope (#1932 increment 3)."""
import os
import time

import pytest

from app import mercurial_system_config, persistence, startup_catalog, startup_inventory
from target import agent

LOCAL, USR = '/usr/local/etc/mercurial', '/usr/etc/mercurial'
PREFIXES = (LOCAL, USR)
# Every candidate directory observed and empty, so the contract only derives paths.
EMPTY_FS = mercurial_system_config._FS({}, [d + sub for d in (*PREFIXES, '/etc/mercurial') for sub in ('', '/hgrc.d')])


def test_prefix_directories_are_built_in_and_additive():
    assert agent.MERCURIAL_PREFIX_ROOTS == PREFIXES
    scope = agent.validate_custom_paths([])
    assert set(PREFIXES) <= set(scope) and set(PREFIXES) <= set(agent.PERSISTENCE_ROOTS)
    assert set(PREFIXES) <= set(persistence.ADDITIVE_BUILTIN_SCOPE)
    # Not promoted: a saved custom path over them keeps its own walk instead.
    assert not any(agent.promoted_custom_path(p) for p in (*PREFIXES, LOCAL + '/hgrc'))


@pytest.mark.parametrize('hg,expected', [('/usr/local/bin/hg', LOCAL), ('/usr/local/sbin/hg', LOCAL),
                                         ('/usr/bin/hg', USR), ('/usr/sbin/hg', USR)])
def test_prefixes_match_the_contract_for_standard_path_directories(hg, expected):
    # The pure contract (increment 1) derives the same directory from the invoked path.
    paths = mercurial_system_config.system_rc_paths(EMPTY_FS, hg)
    assert paths == [expected + '/hgrc', '/etc/mercurial/hgrc']


@pytest.mark.parametrize('hg', ['/bin/hg', '/sbin/hg'])
def test_root_prefix_reads_only_etc_mercurial(hg):
    paths = mercurial_system_config.system_rc_paths(EMPTY_FS, hg)
    assert paths == ['/etc/mercurial/hgrc']


@pytest.mark.parametrize('custom,stepped', [
    ('/usr', PREFIXES),
    ('/usr/local', (LOCAL,)),
    ('/usr/local/etc', (LOCAL,)),
    (LOCAL, (LOCAL,)),
    (LOCAL + '/hgrc.d', (LOCAL,)),
    ('/usr/etc', (USR,)),
    (USR + '/hgrc', (USR,)),
])
def test_saved_custom_paths_stay_valid_and_the_overlapping_directory_steps_aside(custom, stepped):
    scope = agent.validate_custom_paths([custom])
    assert scope.count(custom) == 1
    assert [p for p in PREFIXES if p not in scope] == [p for p in stepped if p != custom]
    agent.validate_inspection([], True, [custom])


def test_unrelated_custom_paths_keep_both_directories():
    scope = agent.validate_custom_paths(['/opt/app', '/usr/local/etc/mercurial.bak', '/usr/etcx'])
    assert set(PREFIXES) <= set(scope)


def layout(tmp_path, monkeypatch):
    local, usr = tmp_path / 'local' / 'mercurial', tmp_path / 'usr' / 'mercurial'
    monkeypatch.setattr(agent, 'MERCURIAL_PREFIX_ROOTS', (str(local), str(usr)))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(local), str(usr)))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    return local, usr


def test_agent_hashes_prefix_files_without_running_or_parsing_them(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    local, usr = layout(tmp_path, monkeypatch)
    (local / 'hgrc.d').mkdir(parents=True)
    (local / 'hgrc').write_text(f'[hooks]\nupdate = touch {marker}\n[alias]\nx = !touch {marker}\n')
    (local / 'hgrc.d' / 'site.rc').write_text('[extensions]\nevil = /opt/evil.py\n')
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert result['state'] == 'collected' and result['missing_roots'] == [str(usr)]
    assert sorted(r['path'] for r in result['entries']) == [str(local / 'hgrc'), str(local / 'hgrc.d' / 'site.rc')]
    assert not marker.exists()
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    assert 'touch' not in repr(result) and 'evil.py' not in repr(result)
    persistence.validate(result)


@pytest.mark.parametrize('custom', ['local', 'local_parent', 'local_file'])
def test_custom_path_over_a_prefix_directory_walks_it_once(tmp_path, monkeypatch, custom):
    local, usr = layout(tmp_path, monkeypatch)
    usr.mkdir(parents=True)
    (local / 'hgrc.d').mkdir(parents=True)
    (local / 'hgrc').write_text('[ui]\n')
    (local / 'hgrc.d' / 'site.rc').write_text('[extensions]\n')
    (usr / 'hgrc').write_text('[ui]\n')
    path = {'local': local, 'local_parent': local.parent, 'local_file': local / 'hgrc'}[custom]
    result = agent.persistence_inventory(time.monotonic() + 5, custom_paths=[str(path)])
    assert result['scope'].count(str(local)) == (custom == 'local') and str(usr) in result['scope']
    found = sorted(os.path.relpath(r['path'], tmp_path) for r in result['entries'])
    expected = {'local': ['local/mercurial/hgrc', 'local/mercurial/hgrc.d/site.rc'],
                'local_parent': ['local/mercurial/hgrc', 'local/mercurial/hgrc.d/site.rc'],
                'local_file': ['local/mercurial/hgrc']}[custom]
    assert found == sorted(expected + ['usr/mercurial/hgrc'])


def inventory(scope, rows=()):
    entry = {'kind': 'regular', 'sha256': 'a' * 64, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1}
    return {'scope': list(scope), 'state': 'collected', 'entries': [{**entry, 'path': p} for p in rows],
            'gaps': [], 'skipped': 0, 'missing_roots': []}


def test_earlier_baselines_compare_with_the_directories_newly_in_scope():
    before = inventory(['/etc/cron.d', '/etc/mercurial'], ['/etc/cron.d/a'])
    after = inventory(['/etc/cron.d', '/etc/mercurial', *PREFIXES], ['/etc/cron.d/a', LOCAL + '/hgrc'])
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == sorted(PREFIXES)
    # Only the reviewed directories are additive; their parents are a scope change.
    wider = inventory(['/etc/cron.d', '/etc/mercurial', '/usr/local/etc'], ['/etc/cron.d/a'])
    assert persistence.compare(before, wider)['state'] == 'unavailable'
    # Dropping them again (agent downgrade) is a scope change.
    assert persistence.compare(after, before)['state'] == 'unavailable'


def test_startup_files_label_the_directories_and_state_the_gap():
    assert startup_inventory.mechanism(LOCAL + '/hgrc') == (
        'mercurial_system_local', 'System Mercurial configuration (/usr/local prefix)')
    assert startup_inventory.mechanism(USR + '/hgrc.d/site.rc') == (
        'mercurial_system_usr', 'System Mercurial configuration (/usr prefix)')
    assert startup_inventory.mechanism('/usr/local/etc/mercurial.bak/hgrc')[0] == 'additional'
    rows = {r['id']: r for r in startup_inventory.catalog_rows(
        inventory(['/etc/mercurial', *PREFIXES], [LOCAL + '/hgrc', USR + '/hgrc', '/etc/mercurial/hgrc']))}
    assert rows['mercurial_system_local']['observed_files'] == 1
    assert rows['mercurial_system_usr']['observed_files'] == 1
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'mercurial_system')
    assert [loc['path'] for loc in mechanism['locations']] == [LOCAL, USR, '/etc/mercurial']
    for family in ('debian', 'rpm'):
        assert set(PREFIXES) <= set(startup_catalog._all_locations(family))
    gap = next(g for g in startup_inventory.GAPS if g.startswith('System Mercurial configuration'))
    assert LOCAL in gap and USR in gap and 'PATH' in gap and 'not yet parsed' in gap
