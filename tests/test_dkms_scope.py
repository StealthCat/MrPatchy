"""DKMS configuration joins built-in startup scope without invalidating baselines (#1524)."""
import copy
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

DKMS = '/etc/dkms'
FRAMEWORK = '/etc/dkms/framework.conf'
DROPIN = '/etc/dkms/framework.conf.d/signing.conf'
OVERRIDE = '/etc/dkms/zfs.conf'
NEW = (DKMS,)
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/kdump.conf', '/etc/auto.master')


def entry(path, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None, missing=()):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0,
            'missing_roots': list(missing)}


def test_agent_built_in_scope_holds_dkms_directory_only():
    assert DKMS in agent.PERSISTENCE_ROOTS and DKMS in agent.PROMOTED_PERSISTENCE_ROOTS
    assert DKMS not in agent.PERSISTENCE_FILES and DKMS not in agent.NESTED_PERSISTENCE_FILES
    assert DKMS not in agent.SYMLINK_RECORDED_ROOTS and DKMS not in agent.NESTED_PERSISTENCE_ROOTS
    # The module trees hold whole driver sources; they are not walked as startup scope.
    for neighbour in ('/usr/src', '/var/lib/dkms', '/usr/lib/dkms', '/usr/share/dkms', '/etc/kernel/postinst.d'):
        assert neighbour not in agent.PERSISTENCE_ROOTS and neighbour not in agent.PERSISTENCE_FILES
    assert set(NEW) <= set(agent.validate_custom_paths([]))
    assert set(NEW) <= set(persistence.ADDITIVE_BUILTIN_SCOPE)


def test_built_in_scope_stays_within_the_controller_bound():
    assert len(agent.validate_custom_paths([])) + 16 <= persistence.MAX_SCOPE


def test_agent_hashes_dkms_files_without_sourcing_them_or_storing_content(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    dkms = tmp_path / 'dkms'
    (dkms / 'framework.conf.d').mkdir(parents=True)
    (dkms / 'framework.conf').write_text(f'sign_tool="/bin/sh -c \'touch {marker}\'"\nmok_signing_key=/root/SECRETKEY.priv\n')
    (dkms / 'framework.conf.d' / 'signing.conf').write_text('mok_certificate=/var/lib/shim-signed/mok/MOK.der\n')
    (dkms / 'zfs.conf').write_text(f'POST_INSTALL="$(touch {marker})"\n')
    (dkms / 'template-dkms-mkdeb').mkdir()
    (dkms / 'template-dkms-mkdeb' / 'control').write_text('Package: DKMS_PACKAGE_NAME-dkms\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(dkms),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected'
    assert set(rows) == {str(dkms / name) for name in
                         ('framework.conf', 'framework.conf.d/signing.conf', 'zfs.conf', 'template-dkms-mkdeb/control')}
    assert all(row['sha256'] for row in rows.values())
    assert not marker.exists()
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'SECRETKEY' not in text and 'POST_INSTALL' not in text and 'sign_tool' not in text
    persistence.validate(result)


def test_symlinked_dkms_override_is_recorded_not_followed(tmp_path, monkeypatch):
    dkms = tmp_path / 'dkms'
    dkms.mkdir()
    outside = tmp_path / 'outside.conf'
    outside.write_text('POST_BUILD=hook.sh\n')
    (dkms / 'zfs.conf').symlink_to(outside)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(dkms),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(dkms / 'zfs.conf')]['kind'] == 'symlink'
    assert rows[str(dkms / 'zfs.conf')]['target'] == str(outside)
    assert str(outside) not in rows


def test_absent_dkms_directory_is_missing_not_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(tmp_path / 'dkms'),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['state'] == 'collected' and not result['entries'] and not result['gaps']
    assert result['missing_roots'] == [str(tmp_path / 'dkms')]


@pytest.mark.parametrize('stored', [[DKMS], [FRAMEWORK], [DROPIN], [OVERRIDE], ['/etc/dkms/framework.conf.d'],
                                    ['/etc/sysconfig/network', DKMS], [FRAMEWORK, '/etc/dkms/framework.conf.d']])
def test_stored_custom_dkms_paths_stay_valid(stored):
    scope = agent.validate_custom_paths(list(stored))
    assert set(NEW) <= set(scope) and len(set(scope)) == len(scope)
    assert not any(path.startswith(DKMS + '/') for path in scope)


@pytest.mark.parametrize('stored', [['/etc'], ['/'], ['/etc/dkms/'], ['/etc/dkms/../cron.d'], ['/etc/dkms/./zfs.conf']])
def test_overlapping_or_noncanonical_custom_paths_are_still_rejected(stored):
    with pytest.raises(ValueError):
        agent.validate_custom_paths(list(stored))


def test_unrelated_custom_module_tree_stays_custom():
    scope = agent.validate_custom_paths(['/usr/src/zfs-2.2.2'])
    assert '/usr/src/zfs-2.2.2' in scope and DKMS in scope


def test_earlier_baseline_compares_within_its_scope_and_lists_new_path():
    before = inventory()
    after = copy.deepcopy(before)
    after['scope'] += list(NEW)
    after['entries'] += [entry(FRAMEWORK, 'c')]
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['changes'] == []
    assert comparison['newly_in_scope'] == sorted(NEW)


def test_earlier_custom_dkms_directory_is_promoted_and_keeps_comparing():
    before = inventory(scope=(*EARLIER, DKMS), entries=[entry('/etc/crontab'), entry(FRAMEWORK, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(FRAMEWORK, 'd')])
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and 'newly_in_scope' not in comparison
    assert [(c['path'], c['kind']) for c in comparison['changes']] == [(FRAMEWORK, 'changed')]


@pytest.mark.parametrize('extra', ['/etc/dkms.bak', '/etc/dkms2', '/usr/src/linux', '/var/lib/dkms', '/usr/lib/dkms',
                                   '/usr/share/dkms', '/etc/kernel/postinst.d', '/etc/default/dkms'])
def test_neighbouring_paths_are_not_additive_built_in_scope(extra):
    assert persistence.compare(inventory(), inventory(scope=(*EARLIER, extra)))['note'].startswith('Inventory scope changed')


def test_catalogs_label_paths_and_state_the_gap():
    for path in (FRAMEWORK, DROPIN, OVERRIDE):
        assert startup_inventory.mechanism(path) == ('dkms', 'DKMS configuration')
    assert startup_inventory.mechanism('/etc/dkms.bak')[0] == 'additional'
    # The /usr/src listing (increment 4) captures only top-level module dkms.conf files.
    assert startup_inventory.mechanism('/usr/src/zfs-2.2.2/dkms.conf') == ('dkms_modules', 'DKMS module configuration')
    assert startup_inventory.mechanism('/usr/src/zfs-2.2.2/scripts/dkms.conf')[0] == 'additional'
    assert startup_inventory.mechanism('/usr/src/linux-headers-6.8.0/Makefile')[0] == 'additional'
    gap = next(g for g in startup_inventory.GAPS if g.startswith('DKMS:'))
    assert 'bash as root' in gap and 'never complete' in gap
    for hook in ('POST_ADD', 'PRE_BUILD', 'POST_BUILD', 'PRE_INSTALL', 'POST_INSTALL', 'POST_REMOVE', 'MAKE', 'CLEAN'):
        assert hook in gap
    assert '/usr/src' in gap and '/var/lib/dkms' in gap and 'postinst.d' in gap
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'dkms')
    assert [loc['path'] for loc in mechanism['locations']] == list(NEW)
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


def test_saved_monitor_policy_with_custom_dkms_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [DKMS, '/etc/sysconfig/network'], 'enabled': True, 'interval_hours': 12,
                                 'expected_revision': current['revision']})
    assert saved.status_code == 200, saved.text


def test_startup_view_marks_new_files_and_keeps_custom_directory_compared(admin):
    before = inventory(scope=(*EARLIER, DKMS), entries=[entry('/etc/crontab'), entry(FRAMEWORK, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(FRAMEWORK, 'c'), entry(OVERRIDE, 'e')])
    status = store(before, after)
    assert 'newly_in_scope' not in status['comparison']
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[FRAMEWORK]['change'] == 'unchanged' and rows[FRAMEWORK]['mechanism'] == 'dkms'
    # The earlier custom /etc/dkms observed the directory, so a new override in it was added on the host.
    assert rows[OVERRIDE]['change'] == 'added' and rows[OVERRIDE]['mechanism'] == 'dkms'


def test_startup_view_lists_dkms_files_as_newly_covered_after_upgrade(admin):
    before = inventory(entries=[entry('/etc/crontab')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(FRAMEWORK, 'c')])
    status = store(before, after)
    assert status['comparison']['newly_in_scope'] == [DKMS]
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[FRAMEWORK]['change'] == 'not_in_baseline' and rows[FRAMEWORK]['mechanism'] == 'dkms'
