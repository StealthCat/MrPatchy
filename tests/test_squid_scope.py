"""Squid configuration joins built-in startup scope without invalidating baselines (#1519)."""
import copy
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

SQUID = '/etc/squid'
CONF = '/etc/squid/squid.conf'
DROPIN = '/etc/squid/conf.d/debian.conf'
SYSCONFIG_DIR = '/etc/sysconfig'
SYSCONFIG = '/etc/sysconfig/squid'
NEW = (SQUID, SYSCONFIG)
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/kdump.conf', '/etc/auto.master')


def entry(path, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None, missing=()):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0,
            'missing_roots': list(missing)}


def test_agent_built_in_scope_holds_squid_directory_and_options_file():
    assert SQUID in agent.PERSISTENCE_ROOTS and SQUID in agent.PROMOTED_PERSISTENCE_ROOTS
    assert SQUID not in agent.PERSISTENCE_FILES and SQUID not in agent.NESTED_PERSISTENCE_FILES
    assert SQUID not in agent.SYMLINK_RECORDED_ROOTS
    # The RPM-family unit environment file (#1519 increment 5) is one built-in file, not its directory.
    assert SYSCONFIG in agent.PERSISTENCE_FILES and SYSCONFIG in agent.NESTED_PERSISTENCE_FILES
    assert SYSCONFIG in agent.PROMOTED_PERSISTENCE_FILES and SYSCONFIG not in agent.PERSISTENCE_ROOTS
    assert SYSCONFIG_DIR not in agent.PERSISTENCE_ROOTS and SYSCONFIG_DIR not in agent.PERSISTENCE_FILES
    assert SYSCONFIG_DIR not in persistence.ADDITIVE_BUILTIN_SCOPE
    for neighbour in ('/usr/lib/squid', '/var/spool/squid', '/etc/default/squid', '/etc/sysconfig/squid.rpmsave'):
        assert neighbour not in agent.PERSISTENCE_ROOTS and neighbour not in agent.PERSISTENCE_FILES
    assert set(NEW) <= set(agent.validate_custom_paths([]))
    assert set(NEW) <= set(persistence.ADDITIVE_BUILTIN_SCOPE)


def test_agent_hashes_squid_files_without_running_helpers_or_storing_content(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    squid = tmp_path / 'squid'
    (squid / 'conf.d').mkdir(parents=True)
    (squid / 'squid.conf').write_text(
        'include /etc/squid/conf.d/*.conf\n'
        f'url_rewrite_program /bin/sh -c "touch {marker}"\n'
        'auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd\n'
        'cachemgr_passwd SECRETPASS all\n')
    (squid / 'conf.d' / 'debian.conf').write_text('logfile_rotate 0\n')
    (squid / 'passwd').write_text('alice:$apr1$SECRETHASH\n')
    (squid / 'cachemgr.conf').write_text('localhost\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(squid),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected'
    assert set(rows) == {str(squid / name) for name in ('squid.conf', 'conf.d/debian.conf', 'passwd', 'cachemgr.conf')}
    assert all(row['sha256'] for row in rows.values())
    assert not marker.exists()
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'SECRETPASS' not in text and 'SECRETHASH' not in text and 'url_rewrite_program' not in text
    persistence.validate(result)


def test_symlinked_squid_conf_is_recorded_not_followed(tmp_path, monkeypatch):
    squid = tmp_path / 'squid'
    squid.mkdir()
    outside = tmp_path / 'outside.conf'
    outside.write_text('url_rewrite_program /usr/local/bin/rewrite\n')
    (squid / 'squid.conf').symlink_to(outside)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(squid),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(squid / 'squid.conf')]['kind'] == 'symlink'
    assert rows[str(squid / 'squid.conf')]['target'] == str(outside)
    assert str(outside) not in rows


def test_absent_squid_directory_is_missing_not_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(tmp_path / 'squid'),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['state'] == 'collected' and not result['entries'] and not result['gaps']
    assert result['missing_roots'] == [str(tmp_path / 'squid')]


@pytest.mark.parametrize('stored', [[SQUID], [CONF], [DROPIN], ['/etc/squid/conf.d'],
                                    ['/etc/sysconfig/network', SQUID], [CONF, '/etc/squid/conf.d'],
                                    [SYSCONFIG], [SYSCONFIG_DIR], [SYSCONFIG_DIR, SQUID]])
def test_stored_custom_squid_paths_stay_valid(stored):
    scope = agent.validate_custom_paths(list(stored))
    assert set(NEW) <= set(scope) and len(set(scope)) == len(scope)
    assert not any(path.startswith(SQUID + '/') for path in scope)
    assert scope.count(SYSCONFIG) == 1


@pytest.mark.parametrize('stored', [['/etc'], ['/'], ['/etc/squid/'], ['/etc/squid/../cron.d'], ['/etc/squid/./conf.d']])
def test_overlapping_or_noncanonical_custom_paths_are_still_rejected(stored):
    with pytest.raises(ValueError):
        agent.validate_custom_paths(list(stored))


def test_earlier_baseline_compares_within_its_scope_and_lists_new_path():
    before = inventory()
    after = copy.deepcopy(before)
    after['scope'] += list(NEW)
    after['entries'] += [entry(CONF, 'c')]
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['changes'] == []
    assert comparison['newly_in_scope'] == sorted(NEW)


def test_earlier_custom_squid_directory_is_promoted_and_keeps_comparing():
    before = inventory(scope=(*EARLIER, SQUID), entries=[entry('/etc/crontab'), entry(CONF, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(CONF, 'd')])
    comparison = persistence.compare(before, after)
    # The earlier custom /etc/squid stays compared; only the new options file is newly covered.
    assert comparison['state'] == 'compared' and comparison['newly_in_scope'] == [SYSCONFIG]
    assert [(c['path'], c['kind']) for c in comparison['changes']] == [(CONF, 'changed')]


@pytest.mark.parametrize('extra', ['/etc/squid.bak', '/etc/squid3', '/usr/lib/squid', '/var/spool/squid',
                                   '/var/log/squid', SYSCONFIG_DIR, '/etc/sysconfig/squid.rpmsave',
                                   '/etc/default/squid', '/usr/share/squid'])
def test_neighbouring_paths_are_not_additive_built_in_scope(extra):
    assert persistence.compare(inventory(), inventory(scope=(*EARLIER, extra)))['note'].startswith('Inventory scope changed')


def test_catalogs_label_paths_and_state_the_gap():
    assert startup_inventory.mechanism(CONF) == ('squid', 'Squid configuration')
    assert startup_inventory.mechanism(DROPIN) == ('squid', 'Squid configuration')
    assert startup_inventory.mechanism('/etc/squid.bak')[0] == 'additional'
    assert startup_inventory.mechanism('/etc/squid3/squid.conf')[0] == 'additional'
    assert startup_inventory.mechanism(SYSCONFIG) == ('squid_sysconfig', 'Squid service options')
    assert startup_inventory.mechanism('/etc/sysconfig/squid.rpmsave')[0] == 'additional'
    assert startup_inventory.mechanism('/etc/sysconfig/network')[0] == 'additional'
    gap = next(g for g in startup_inventory.GAPS if g.startswith('Squid:'))
    assert 'resolved from a complete inventory' in gap and 'Included files are not yet collected' not in gap and 'cache_effective_user' in gap and 'not yet evaluated' not in gap
    for helper in ('url_rewrite_program', 'store_id_program', 'auth_param program', 'external_acl_type'):
        assert helper in gap
    assert 'squid -f' in gap and 'unlinkd' in gap
    assert 'hash the RPM-family /etc/sysconfig/squid' in gap and 'cache_swap.sh' in gap and 'not yet parsed' in gap
    assert 'leaves the options file to built-in scope' in gap
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'squid')
    assert [loc['path'] for loc in mechanism['locations']] == list(NEW)
    assert [loc.get('families') for loc in mechanism['locations']][1] == ('rpm',)
    assert mechanism['trigger'] == 'event' and mechanism['parse'] == 'metadata'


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


def test_saved_monitor_policy_with_custom_squid_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [SQUID, '/etc/sysconfig/network'], 'enabled': True, 'interval_hours': 12,
                                 'expected_revision': current['revision']})
    assert saved.status_code == 200, saved.text


def test_startup_view_marks_new_files_and_keeps_custom_directory_compared(admin):
    before = inventory(scope=(*EARLIER, SQUID), entries=[entry('/etc/crontab'), entry(CONF, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(CONF, 'c'), entry(DROPIN, 'e')])
    status = store(before, after)
    assert status['comparison']['newly_in_scope'] == [SYSCONFIG]
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[CONF]['change'] == 'unchanged' and rows[CONF]['mechanism'] == 'squid'
    # The earlier custom /etc/squid observed the directory, so a new file in it was added on the host.
    assert rows[DROPIN]['change'] == 'added' and rows[DROPIN]['mechanism'] == 'squid'


def test_startup_view_lists_squid_files_as_newly_covered_after_upgrade(admin):
    before = inventory(entries=[entry('/etc/crontab')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(CONF, 'c')])
    status = store(before, after)
    assert status['comparison']['newly_in_scope'] == sorted(NEW)
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[CONF]['change'] == 'not_in_baseline' and rows[CONF]['mechanism'] == 'squid'


def test_agent_hashes_squid_options_file_without_sourcing_it(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    sysconfig = tmp_path / 'sysconfig'
    sysconfig.mkdir()
    (sysconfig / 'squid').write_text(f'SQUID_OPTS="$(/usr/bin/touch {marker})"\nSQUID_CONF="/etc/squid/other.conf"\n')
    (sysconfig / 'network').write_text('NETWORKING=yes\n')
    files = (str(sysconfig / 'squid'),)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', files)
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and set(rows) == set(files)
    assert rows[files[0]]['sha256'] and 'other.conf' not in repr(result) and 'SQUID_OPTS' not in repr(result)
    assert not marker.exists()


def test_earlier_custom_sysconfig_directory_keeps_comparing_the_squid_options_file():
    before = inventory(scope=(*EARLIER, SQUID, SYSCONFIG_DIR),
                       entries=[entry('/etc/crontab'), entry(CONF, 'c'), entry(SYSCONFIG, 'd')])
    after = inventory(scope=(*EARLIER, SYSCONFIG_DIR, *NEW),
                      entries=[entry('/etc/crontab'), entry(CONF, 'c'), entry(SYSCONFIG, 'e')])
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and 'newly_in_scope' not in comparison
    assert [(c['path'], c['kind']) for c in comparison['changes']] == [(SYSCONFIG, 'changed')]


def test_startup_view_lists_squid_options_file_as_newly_covered_after_upgrade(admin):
    before = inventory(scope=(*EARLIER, SQUID), entries=[entry('/etc/crontab'), entry(CONF, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(CONF, 'c'), entry(SYSCONFIG, 'f')])
    status = store(before, after)
    assert status['comparison']['newly_in_scope'] == [SYSCONFIG]
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[CONF]['change'] == 'unchanged' and rows[CONF]['mechanism'] == 'squid'
    # The options file was outside the earlier scope, so it is newly covered, not added on the host.
    assert rows[SYSCONFIG]['change'] == 'not_in_baseline' and rows[SYSCONFIG]['mechanism'] == 'squid_sysconfig'
