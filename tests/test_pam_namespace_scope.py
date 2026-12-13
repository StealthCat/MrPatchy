"""pam_namespace configuration joins built-in startup scope without invalidating baselines (#1564)."""
import copy
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

SECURITY = '/etc/security'
CONF = '/etc/security/namespace.conf'
DROPINS = '/etc/security/namespace.d'
DROPIN = '/etc/security/namespace.d/tmp.conf'
INIT = '/etc/security/namespace.init'
NEW = (CONF, DROPINS, INIT)
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/kdump.conf', '/etc/auto.master')


def entry(path, sha='a', mode=0o644):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None, missing=()):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0,
            'missing_roots': list(missing)}


def security_tree(tmp_path, marker):
    security = tmp_path / 'security'
    (security / 'namespace.d').mkdir(parents=True)
    (security / 'namespace.conf').write_text('/tmp /tmp-inst/ level root,adm\n')
    (security / 'namespace.d' / 'tmp.conf').write_text('/var/tmp /var/tmp-inst/ user:iscript=planted root\n')
    (security / 'namespace.d' / 'planted').write_text(f'#!/bin/sh\ntouch {marker}\n')
    (security / 'namespace.init').write_text(f'#!/bin/sh\ntouch {marker}\n')
    (security / 'namespace.init').chmod(0o755)
    (security / 'limits.conf').write_text('* hard core 0\n')
    (security / 'opasswd').write_text('alice:1000:1:$6$SECRETHASH\n')
    return security


def patch_scope(monkeypatch, security):
    files = (str(security / 'namespace.conf'), str(security / 'namespace.init'))
    roots = (str(security / 'namespace.d'),)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', roots)
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'NESTED_PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'NESTED_PERSISTENCE_ROOTS', roots)
    return files, roots


def test_agent_built_in_scope_holds_only_the_three_namespace_paths():
    assert DROPINS in agent.PERSISTENCE_ROOTS and DROPINS in agent.PROMOTED_PERSISTENCE_ROOTS
    assert agent.NESTED_PERSISTENCE_ROOTS == (DROPINS,)
    assert {CONF, INIT} <= set(agent.PERSISTENCE_FILES) & set(agent.NESTED_PERSISTENCE_FILES)
    assert {CONF, INIT} <= set(agent.PROMOTED_PERSISTENCE_FILES)
    assert {p for p in (*agent.PERSISTENCE_ROOTS, *agent.PERSISTENCE_FILES) if p.startswith(SECURITY + '/')} == set(NEW)
    assert SECURITY not in agent.PERSISTENCE_ROOTS and SECURITY not in agent.PERSISTENCE_FILES
    assert DROPINS not in agent.SYMLINK_RECORDED_ROOTS
    assert set(NEW) <= set(agent.validate_custom_paths([]))
    assert set(NEW) <= set(persistence.ADDITIVE_BUILTIN_SCOPE) and SECURITY not in persistence.ADDITIVE_BUILTIN_SCOPE


def test_agent_hashes_namespace_files_without_running_scripts_or_walking_security(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    security = security_tree(tmp_path, marker)
    files, _ = patch_scope(monkeypatch, security)
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected'
    assert set(rows) == {*files, str(security / 'namespace.d' / 'tmp.conf'), str(security / 'namespace.d' / 'planted')}
    assert all(row['sha256'] for row in rows.values())
    # The mode records whether namespace.init is executable; nothing runs and no content is stored.
    assert rows[str(security / 'namespace.init')]['mode'] & 0o111
    assert not marker.exists()
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'SECRETHASH' not in text and 'iscript' not in text and 'limits.conf' not in text
    persistence.validate(result)


def test_symlinked_namespace_paths_are_recorded_not_followed(tmp_path, monkeypatch):
    security = tmp_path / 'security'
    security.mkdir()
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'evil.conf').write_text('/tmp /tmp-inst/ user:iscript=/usr/local/bin/x root\n')
    (security / 'namespace.d').symlink_to(outside)
    (security / 'namespace.init').symlink_to(outside / 'evil.conf')
    patch_scope(monkeypatch, security)
    result = agent.persistence_inventory(time.monotonic() + 5)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(security / 'namespace.init')]['kind'] == 'symlink'
    assert rows[str(security / 'namespace.init')]['target'] == str(outside / 'evil.conf')
    assert not any(path.startswith(str(outside)) for path in rows)
    # A symlinked drop-in directory is not traversed; the inventory discloses it.
    assert result['state'] == 'incomplete'
    assert any(str(security / 'namespace.d') in gap for gap in result['gaps'])


def test_absent_namespace_paths_are_missing_not_gaps(tmp_path, monkeypatch):
    security = tmp_path / 'security'
    files, roots = patch_scope(monkeypatch, security)
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['state'] == 'collected' and not result['entries'] and not result['gaps']
    assert sorted(result['missing_roots']) == sorted([*roots, *files])


def test_custom_security_directory_leaves_namespace_paths_to_built_in_scope(tmp_path, monkeypatch):
    security = security_tree(tmp_path, tmp_path / 'ran')
    files, roots = patch_scope(monkeypatch, security)
    assert agent.validate_custom_paths([str(security)]) == [*roots, *files, str(security)]
    result = agent.persistence_inventory(time.monotonic() + 5, custom_paths=[str(security)])
    paths = [r['path'] for r in result['entries']]
    assert result['state'] == 'collected' and len(paths) == len(set(paths))
    assert sorted(paths) == sorted([*files, str(security / 'namespace.d' / 'tmp.conf'),
                                    str(security / 'namespace.d' / 'planted'),
                                    str(security / 'limits.conf'), str(security / 'opasswd')])
    persistence.validate({**result, 'scope': [*roots, *files, str(security)]})


@pytest.mark.parametrize('stored', [[SECURITY], [CONF], [INIT], [DROPINS], [DROPIN], [SECURITY + '/limits.conf'],
                                    [SECURITY + '/limits.d', CONF], ['/etc/sysconfig/network', DROPINS]])
def test_stored_custom_security_paths_stay_valid(stored):
    scope = agent.validate_custom_paths(list(stored))
    assert set(NEW) <= set(scope) and len(set(scope)) == len(scope)
    assert not any(path.startswith(DROPINS + '/') for path in scope)


@pytest.mark.parametrize('stored', [['/etc'], ['/'], [SECURITY, SECURITY + '/limits.d'], ['/etc/security/'],
                                    ['/etc/security/namespace.d/../limits.conf'], ['/etc/security/./namespace.conf']])
def test_overlapping_or_noncanonical_custom_paths_are_still_rejected(stored):
    with pytest.raises(ValueError):
        agent.validate_custom_paths(list(stored))


def test_earlier_baseline_compares_within_its_scope_and_lists_new_paths():
    before = inventory()
    after = copy.deepcopy(before)
    after['scope'] += list(NEW)
    after['entries'] += [entry(CONF, 'c'), entry(INIT, 'd', 0o755)]
    after['missing_roots'] += [DROPINS]
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['changes'] == []
    assert comparison['newly_in_scope'] == sorted(NEW)


def test_earlier_custom_security_directory_keeps_comparing_its_files():
    before = inventory(scope=(*EARLIER, SECURITY), entries=[entry('/etc/crontab'), entry(INIT, 'c', 0o755),
                                                             entry(SECURITY + '/limits.conf', 'f')])
    after = inventory(scope=(*EARLIER, SECURITY, *NEW), entries=[entry('/etc/crontab'), entry(INIT, 'c', 0o644),
                                                                  entry(DROPIN, 'e'), entry(SECURITY + '/limits.conf', 'f')],
                      missing=[CONF])
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and 'newly_in_scope' not in comparison
    # The earlier custom directory observed every path, so an executable bit dropped and a new drop-in are changes.
    assert [(c['path'], c['kind']) for c in comparison['changes']] == [(DROPIN, 'added'), (INIT, 'changed')]


def test_earlier_custom_drop_in_directory_is_promoted_and_keeps_comparing():
    before = inventory(scope=(*EARLIER, DROPINS), entries=[entry('/etc/crontab'), entry(DROPIN, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(DROPIN, 'd'), entry(CONF, 'e')])
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['newly_in_scope'] == [CONF, INIT]
    assert [(c['path'], c['kind']) for c in comparison['changes']] == [(DROPIN, 'changed')]


def test_vendor_stack_path_is_additive_without_hiding_changes():
    result=persistence.compare(inventory(),inventory(scope=(*EARLIER,'/usr/lib/pam.d')))
    assert result['newly_in_scope']==['/usr/lib/pam.d']


# Adjacent security configuration remains outside built-in scope.
@pytest.mark.parametrize('extra', [SECURITY, SECURITY + '/limits.conf', SECURITY + '/limits.d', SECURITY + '/namespace.conf.bak',
                                   '/etc/security/namespace.init.d', '/usr/lib/pam.d.bak'])
def test_other_security_paths_are_not_additive_built_in_scope(extra):
    assert persistence.compare(inventory(), inventory(scope=(*EARLIER, extra)))['note'].startswith('Inventory scope changed')


def test_catalogs_label_paths_and_state_the_gap():
    assert startup_inventory.mechanism(CONF) == ('pam_namespace', 'pam_namespace configuration')
    assert startup_inventory.mechanism(DROPIN) == ('pam_namespace_d', 'pam_namespace drop-ins')
    assert startup_inventory.mechanism(INIT) == ('pam_namespace_init', 'pam_namespace init script')
    for other in (SECURITY + '/limits.conf', SECURITY + '/namespace.conf.bak', SECURITY + '/namespace.d.old/x.conf'):
        assert startup_inventory.mechanism(other)[0] == 'additional'
    gap = next(g for g in startup_inventory.GAPS if g.startswith('pam_namespace:'))
    assert 'This view evaluates' in gap and 'iscript=' in gap and 'pam_namespace.so' in gap and 'as root' in gap
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'pam_namespace')
    assert [loc['path'] for loc in mechanism['locations']] == list(NEW)
    assert mechanism['trigger'] == 'login' and mechanism['parse'] == 'metadata'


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


def test_saved_monitor_policy_with_custom_security_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [SECURITY, '/etc/sysconfig/network'], 'enabled': True,
                                 'interval_hours': 12, 'expected_revision': current['revision']})
    assert saved.status_code == 200, saved.text
    saved = admin.put(url, json={'custom_paths': [DROPIN], 'enabled': True, 'interval_hours': 12,
                                 'expected_revision': saved.json()['revision']})
    assert saved.status_code == 200, saved.text


def test_startup_view_lists_namespace_files_as_newly_covered_after_upgrade(admin):
    before = inventory(entries=[entry('/etc/crontab')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(CONF, 'c'), entry(DROPIN, 'd'),
                                                       entry(INIT, 'e', 0o755)])
    status = store(before, after)
    assert status['comparison']['newly_in_scope'] == sorted(NEW)
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert {rows[p]['mechanism'] for p in (CONF, DROPIN, INIT)} == {'pam_namespace', 'pam_namespace_d', 'pam_namespace_init'}
    assert {rows[p]['change'] for p in (CONF, DROPIN, INIT)} == {'not_in_baseline'}


def test_full_custom_scope_still_fits_the_controller_bound():
    # On main e03f21b the 47 built-in paths plus 16 saved custom paths were 63 of 64; these three made 66.
    scope = agent.validate_custom_paths([f'/opt/app{i}' for i in range(16)])
    assert set(NEW) <= set(scope) and len(scope) == len(agent.PERSISTENCE_ROOTS) + len(agent.PERSISTENCE_FILES) + 2 + 16  # +2: the /etc/lvm host-tag (#1599) and /usr/src module dkms.conf (#1524) listings
    assert len(scope) <= persistence.MAX_SCOPE
    before = inventory(scope=scope, entries=[entry('/etc/crontab'), entry(INIT, 'c', 0o755)])
    after = copy.deepcopy(before)
    after['entries'][1]['mode'] = 0o644
    assert [(c['path'], c['kind'], c['fields']) for c in persistence.compare(before, after)['changes']] == [
        (INIT, 'changed', ['mode'])]


def test_custom_security_walk_prunes_namespace_d_before_spending_the_entry_budget(tmp_path, monkeypatch):
    # Review of 17feb7a: the custom walk descended into namespace.d again and filtered its files after
    # counting them, so a tight budget dropped a later custom directory.
    security = security_tree(tmp_path, tmp_path / 'ran')
    for i in range(8):
        (security / 'namespace.d' / f'inert{i}.conf').write_text('# inert\n')
    other = tmp_path / 'other'
    other.mkdir()
    (other / 'start').write_text('run\n')
    files, roots = patch_scope(monkeypatch, security)
    # Built-in walk: 10 drop-ins. Custom walks: /etc/security has 5 entries (namespace.d,
    # namespace.conf, namespace.init, limits.conf, opasswd) and the other directory has 1.
    monkeypatch.setattr(agent, 'SCAN_MAX_ENTRIES', 16)
    result = agent.persistence_inventory(time.monotonic() + 5, custom_paths=[str(security), str(other)])
    paths = [r['path'] for r in result['entries']]
    assert result['state'] == 'collected', result['gaps']
    assert str(other / 'start') in paths and len(paths) == len(set(paths))
    assert sum(p.startswith(str(security / 'namespace.d') + '/') for p in paths) == 10
    assert result['entries_examined'] == 16
