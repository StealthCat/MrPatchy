"""autofs.conf and the autofs service environment files join built-in startup scope (#1375 increment 4)."""
import copy
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

CONF = '/etc/autofs.conf'
DEFAULTS = '/etc/default/autofs'
SYSCONFIG = '/etc/sysconfig/autofs'
NEW = (CONF, DEFAULTS, SYSCONFIG)
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/kdump.conf', '/etc/auto.master',
           '/etc/dovecot', '/etc/lighttpd')
METADATA = {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}


def entry(path, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0, 'missing_roots': []}


def upgraded(before):
    """A newer agent on a Debian-family host with autofs installed: autofs.conf and /etc/default/autofs present."""
    after = copy.deepcopy(before)
    after['scope'] += list(NEW)
    after['entries'] += [entry(CONF, 'c'), entry(DEFAULTS, 'b')]
    after['missing_roots'].append(SYSCONFIG)
    return after


def test_agent_built_in_scope_holds_the_three_files():
    for path in NEW:
        assert path in agent.PERSISTENCE_FILES and path in agent.PROMOTED_PERSISTENCE_FILES
        assert path in persistence.ADDITIVE_BUILTIN_SCOPE
    # autofs.conf sits directly under /etc; only the environment files are nested in a directory.
    assert CONF not in agent.NESTED_PERSISTENCE_FILES
    assert DEFAULTS in agent.NESTED_PERSISTENCE_FILES and SYSCONFIG in agent.NESTED_PERSISTENCE_FILES
    assert set(NEW) <= set(agent.validate_custom_paths([]))
    # Directory credentials, the map files, /etc/default and /etc/sysconfig themselves are not built-in.
    for path in ('/etc/autofs_ldap_auth.conf', '/etc/auto.master.d', '/etc/auto.misc', '/etc/auto_master',
                 '/etc/default', '/etc/sysconfig', '/etc/autofs'):
        assert path not in agent.PERSISTENCE_ROOTS and path not in agent.PERSISTENCE_FILES
        assert path not in persistence.ADDITIVE_BUILTIN_SCOPE


def _files(tmp_path, marker):
    conf = tmp_path / 'autofs.conf'
    conf.write_text('[ autofs ]\nmaster_map_name = /opt/%s/auto.master\ntimeout = 300\n'
                    '[ amd ]\nsearch_path = /etc/amd\n' % marker.name)
    master = tmp_path / 'opt-master'
    master.write_text('/net /opt/run-me\n')
    program = tmp_path / 'run-me'
    program.write_text('#!/bin/sh\ntouch %s\n' % marker)
    program.chmod(0o755)
    defaults = tmp_path / 'default' / 'autofs'
    defaults.parent.mkdir()
    defaults.write_text('MASTER_MAP_NAME="%s"\nOPTIONS="-d"\nLDAP_SECRET=SECRETVALUE\n' % master)
    return conf, defaults


def test_agent_hashes_autofs_configuration_without_parsing_or_following_it(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    conf, defaults = _files(tmp_path, marker)
    missing = str(tmp_path / 'sysconfig' / 'autofs')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf), str(defaults), missing))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and result['missing_roots'] == [missing]
    assert set(rows) == {str(conf), str(defaults)}
    assert all(rows[p]['sha256'] and rows[p]['kind'] == 'regular' for p in rows)
    # Metadata and SHA-256 only, even with job parsing enabled: no text or parsed detail is attached,
    # and neither the master map these files name nor its program map is read or run.
    assert all(set(row) <= METADATA for row in result['entries'])
    assert not marker.exists()
    text = repr(result)
    for secret in ('SECRETVALUE', 'MASTER_MAP_NAME', 'master_map_name', 'OPTIONS', 'opt-master', 'search_path'):
        assert secret not in text
    persistence.validate(result)


def test_symlinked_autofs_conf_is_recorded_not_followed(tmp_path, monkeypatch):
    target = tmp_path / 'elsewhere.conf'
    target.write_text('[ autofs ]\nmaster_map_name = auto.other\n')
    link = tmp_path / 'autofs.conf'
    link.symlink_to(target)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(link),))
    result = agent.persistence_inventory(time.monotonic() + 5)
    [row] = result['entries']
    assert row['kind'] == 'symlink' and row['target'] == str(target) and 'auto.other' not in repr(result)


def test_custom_default_directory_leaves_the_environment_file_to_built_in_scope(tmp_path, monkeypatch):
    options = tmp_path / 'default'
    options.mkdir()
    (options / 'autofs').write_text('OPTIONS="-d"\n')
    (options / 'other-package').write_text('OPTS=""\n')
    files = (str(options / 'autofs'),)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'NESTED_PERSISTENCE_FILES', files)
    assert agent.validate_custom_paths([str(options)]) == [*files, str(options)]
    result = agent.persistence_inventory(time.monotonic() + 5, custom_paths=[str(options)])
    paths = [r['path'] for r in result['entries']]
    assert result['state'] == 'collected'
    assert sorted(paths) == sorted([*files, str(options / 'other-package')]) and len(paths) == len(set(paths))
    persistence.validate({**result, 'scope': [*files, str(options)]})


def test_earlier_baseline_compares_within_its_scope_and_lists_new_paths():
    before = inventory()
    comparison = persistence.compare(before, upgraded(before))
    assert comparison['state'] == 'compared' and comparison['changes'] == []
    assert comparison['newly_in_scope'] == sorted(NEW) and 'previously_custom' not in comparison


def test_autofs_configuration_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][-2]['sha256'] = 'f' * 64
    after['missing_roots'].remove(SYSCONFIG)
    after['entries'].append(entry(SYSCONFIG, 'd'))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [(CONF, 'changed'), (SYSCONFIG, 'added')]


@pytest.mark.parametrize(('stored', 'observed'), [
    ([CONF], CONF), (['/etc/default'], DEFAULTS), ([DEFAULTS], DEFAULTS),
    (['/etc/sysconfig'], SYSCONFIG), ([SYSCONFIG], SYSCONFIG)])
def test_earlier_custom_path_is_still_compared_after_promotion(stored, observed):
    customs = [entry(observed, 'c')]
    before = inventory(scope=(*EARLIER, *stored), entries=[entry('/etc/crontab'), *customs])
    after = inventory(scope=(*EARLIER, *[p for p in stored if p not in NEW], *NEW),
                      entries=[entry('/etc/crontab'), *copy.deepcopy(customs)])
    after['entries'][-1]['sha256'] = 'f' * 64
    result = persistence.compare(before, after)
    assert result['state'] == 'compared'
    assert result.get('newly_in_scope', []) == sorted(p for p in NEW if not any(p == s or p.startswith(s + '/') for s in stored))
    # The earlier custom path observed the file, so its change is evidence rather than newly covered.
    assert [(c['path'], c['kind']) for c in result['changes']] == [(observed, 'changed')]


@pytest.mark.parametrize('extra', ['/etc/default', '/etc/sysconfig', '/etc/autofs_ldap_auth.conf', '/etc/autofs',
                                   '/etc/autofs.conf.rpmnew', '/etc/autofs.conf.dpkg-old', '/etc/default/autofs.dpkg-old',
                                   '/etc/sysconfig/autofs.rpmsave', '/etc/auto.master.d', '/usr/local/etc/autofs.conf'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('stored', [[CONF], [DEFAULTS], [SYSCONFIG], [CONF, DEFAULTS, SYSCONFIG]])
def test_stored_promoted_paths_stay_valid_and_are_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert agent.validate_custom_paths(stored) == builtin
    assert agent.validate_custom_paths([*stored, '/opt/app/startup']) == builtin + ['/opt/app/startup']
    agent.validate_inspection([], True, stored)


@pytest.mark.parametrize('directory', ['/etc/default', '/etc/sysconfig'])
def test_stored_environment_directory_stays_valid_as_custom_scope(directory):
    scope = agent.validate_custom_paths([directory])
    assert scope[-1] == directory and len(set(scope)) == len(scope)
    assert (DEFAULTS if directory == '/etc/default' else SYSCONFIG) in scope


@pytest.mark.parametrize('path', NEW)
def test_duplicate_promoted_paths_are_rejected(path):
    with pytest.raises(ValueError):
        agent.validate_custom_paths([path, path])


@pytest.mark.parametrize('value', ['/etc/autofs_ldap_auth.conf', '/etc/autofs.conf.rpmnew', '/etc/default/autofs.dpkg-old',
                                   '/etc/sysconfig/autofs.rpmsave', '/usr/local/etc/autofs.conf'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    assert agent.validate_custom_paths([value])[-1] == value


def test_catalogs_label_paths_and_state_the_gap():
    assert startup_inventory.mechanism(CONF) == ('autofs_conf', 'autofs configuration')
    assert startup_inventory.mechanism(DEFAULTS) == ('autofs_defaults', 'autofs service defaults')
    assert startup_inventory.mechanism(SYSCONFIG) == ('autofs_sysconfig', 'autofs service options')
    assert startup_inventory.mechanism('/etc/auto.master') == ('autofs', 'autofs master map')
    for other in ('/etc/autofs_ldap_auth.conf', '/etc/autofs.conf.rpmnew', '/etc/default/autofs.dpkg-old'):
        assert startup_inventory.mechanism(other)[0] == 'additional'
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['autofs_conf']['observed_files'] == 1 and rows['autofs_defaults']['observed_files'] == 1
    assert rows['autofs_sysconfig']['observed_files'] == 0
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'autofs')
    assert [(loc['path'], loc['families']) for loc in mechanism['locations']] == [
        ('/etc/auto.master', ('debian', 'rpm')), (CONF, ('debian', 'rpm')), (DEFAULTS, ('debian',)), (SYSCONFIG, ('rpm',))]
    assert CONF in startup_catalog._all_locations('debian') and CONF in startup_catalog._all_locations('rpm')
    assert DEFAULTS in startup_catalog._all_locations('debian') and DEFAULTS not in startup_catalog._all_locations('rpm')
    assert SYSCONFIG in startup_catalog._all_locations('rpm') and SYSCONFIG not in startup_catalog._all_locations('debian')
    gap = next(g for g in startup_inventory.GAPS if g.startswith('autofs:'))
    assert 'metadata and SHA-256 only' in gap and 'not yet parsed' in gap and 'autofs_ldap_auth.conf' in gap
    assert all(p in gap for p in NEW) and 'still assumed to be /etc/auto.master' in gap
    detail = next(g['detail'] for g in startup_inventory.AUTOFS_CAPTURE_GAPS if g['code'] == 'autofs_conf_not_observed')
    assert 'hashed but not parsed' in detail


def test_saved_monitor_policy_with_promoted_and_environment_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [CONF, SYSCONFIG, '/etc/default'],
                                 'enabled': True, 'interval_hours': 12, 'expected_revision': current['revision']})
    assert saved.status_code == 200, saved.text


def store(before, after):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='old', host_id='one', created=time.time() - 2, report={'persistence': before}))
        s.add(PersistenceBaseline(id='baseline', host_id='one', inspection_id='old', evidence_digest=digest(before),
                                  actor='admin', reason='Reviewed fixture metadata'))
        s.add(Setting(key='persistence-baseline:one', value={'id': 'baseline'}))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': after}))
        s.commit()
        return persistence.status(s, 'one')


def test_baseline_status_and_startup_view_mark_newly_covered_paths(admin):
    before = inventory()
    status = store(before, upgraded(before))
    assert status['state'] == 'matches' and status['comparison']['newly_in_scope'] == sorted(NEW)
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[CONF]['change'] == 'not_in_baseline' and rows[CONF]['mechanism'] == 'autofs_conf'
    assert rows[DEFAULTS]['change'] == 'not_in_baseline' and rows[DEFAULTS]['mechanism'] == 'autofs_defaults'
    assert rows['/etc/cron.d/etckeeper']['change'] == 'unchanged'
