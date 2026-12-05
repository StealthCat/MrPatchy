"""cloud-init script directories join built-in startup scope without invalidating baselines (#1271 increment 2)."""
import copy
import os
import time

import pytest

from app import cloud_init_scripts, persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

ROOT = '/var/lib/cloud/scripts'
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/hosts.allow', '/etc/hosts.deny',
           '/etc/rsnapshot.conf', '/etc/gitconfig', '/etc/kdump.conf', '/etc/auto.master',
           '/etc/request-key.d', '/etc/request-key.conf', '/etc/clamav', '/etc/clamd.d', '/etc/freshclam.conf',
           '/etc/dovecot', '/etc/swanctl', '/etc/strongswan', '/etc/lighttpd', '/etc/dkms')


def entry(path, sha='a', mode=0o755):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0, 'missing_roots': []}


def upgraded(before, present=True):
    after = copy.deepcopy(before)
    after['scope'].append(ROOT)
    if present:
        after['entries'] += [entry(ROOT + '/per-boot/10-mount', 'b'), entry(ROOT + '/per-instance/.hidden', 'c'),
                             entry(ROOT + '/per-once/setup.sh~', 'e', 0o644)]
    else:
        after['missing_roots'].append(ROOT)
    return after


def test_agent_built_in_scope_includes_the_directory():
    assert ROOT in agent.PERSISTENCE_ROOTS and ROOT in agent.validate_custom_paths([])
    assert ROOT in persistence.ADDITIVE_BUILTIN_SCOPE
    # It steps aside for overlapping custom paths instead of being promoted, so /var/lib/cloud stays unread.
    assert ROOT not in agent.PROMOTED_PERSISTENCE_ROOTS and agent.CLOUD_INIT_SCRIPTS_ROOT == ROOT
    assert '/var/lib/cloud' not in agent.PERSISTENCE_ROOTS
    default = agent.validate_custom_paths([])
    assert default.index(ROOT) == default.index('/var/lib/pgsql') + 1


@pytest.mark.parametrize('custom', ['/var/lib', '/var/lib/cloud', ROOT, ROOT + '/per-boot', ROOT + '/per-boot/10-mount'])
def test_root_steps_aside_for_overlapping_custom_paths(custom):
    # A saved custom /var/lib or /var/lib/cloud (valid before this increment) or a path at or inside the
    # directory stays valid, keeps its own walk and nothing is listed twice.
    scope = agent.validate_custom_paths([custom])
    assert scope.count(custom) == 1 and (custom == ROOT or ROOT not in scope)
    assert '/var/lib/pgsql' in scope or custom == '/var/lib'
    agent.validate_inspection([], True, [custom])


@pytest.mark.parametrize('custom', ['parent', 'root', 'inside', 'file'])
def test_root_is_walked_once(tmp_path, monkeypatch, custom):
    scripts = tmp_path / 'scripts'
    (scripts / 'per-boot').mkdir(parents=True)
    script = scripts / 'per-boot' / '10-mount'
    script.write_text('#!/bin/sh\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(scripts),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'PROMOTED_PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'DBUS_SERVICE_DIRS', ())
    monkeypatch.setattr(agent, 'CLOUD_INIT_SCRIPTS_ROOT', str(scripts))
    built_in = agent.persistence_inventory(time.monotonic() + 5)
    assert [r['path'] for r in built_in['entries']] == [str(script)]
    paths = {'parent': [str(tmp_path)], 'root': [str(scripts)], 'inside': [str(scripts / 'per-boot')],
             'file': [str(script)]}[custom]
    result = agent.persistence_inventory(time.monotonic() + 5, paths)
    found = [r['path'] for r in result['entries']]
    assert found.count(str(script)) == 1
    assert result['scope'].count(str(scripts)) == (1 if custom == 'root' else 0)


def test_agent_hashes_scripts_without_running_them_or_following_links(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'scripts'
    for name in ('per-boot', 'per-instance', 'per-once', 'vendor'):
        (root / name).mkdir(parents=True)
    boot = root / 'per-boot' / '10-mount'
    boot.write_text(f'#!/bin/sh\ntouch {marker}\nTOKEN=not-a-real-secret\n')
    boot.chmod(0o755)
    hidden = root / 'per-instance' / '.hidden'
    hidden.write_text(f'#!/bin/sh\ntouch {marker}\n')
    hidden.chmod(0o700)
    backup = root / 'per-once' / 'setup.sh~'
    backup.write_text('#!/bin/sh\n')
    backup.chmod(0o644)
    target = tmp_path / 'elsewhere.sh'
    target.write_text(f'#!/bin/sh\ntouch {marker}\n')
    link = root / 'per-boot' / '20-link'
    os.symlink(target, link)
    sibling = tmp_path / 'instances'
    sibling.mkdir()
    (sibling / 'user-data.txt').write_text('password: not-a-real-password\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'CLOUD_INIT_SCRIPTS_ROOT', str(root))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected'
    assert set(rows) == {str(boot), str(hidden), str(backup), str(link)}
    assert rows[str(boot)]['mode'] & 0o7777 == 0o755 and rows[str(backup)]['mode'] & 0o7777 == 0o644
    assert rows[str(link)]['kind'] == 'symlink' and 'sha256' not in rows[str(link)]
    assert not marker.exists()
    # Metadata and SHA-256 only: no file content is attached, and the rest of /var/lib/cloud is not read.
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    assert 'not-a-real-secret' not in repr(result) and 'not-a-real-password' not in repr(result)
    # The fixture root stands in for /var/lib/cloud/scripts for the controller's listing check (#1271 increment 3).
    result['scope'].append(ROOT)
    persistence.validate(result)


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baseline_compares_within_its_scope(present):
    before = inventory()
    result = persistence.compare(before, upgraded(before, present))
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == [ROOT] and 'previously_custom' not in result


def test_script_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][-1]['mode'] = 0o755
    after['entries'].append(entry(ROOT + '/per-boot/99-new'))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [
        (ROOT + '/per-boot/99-new', 'added'), (ROOT + '/per-once/setup.sh~', 'changed')]


@pytest.mark.parametrize('extra', ['/var/lib/cloud', '/var/lib/cloud/instances', '/var/lib/cloud/scripts.bak',
                                   '/var/lib/cloud/instance/scripts', '/etc/cloud', '/var/lib'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('value', ['/var/lib/cloud/scripts.bak', '/var/lib/cloud/scriptsx/per-boot', '/var/lib/cloud/instances'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    scope = agent.validate_custom_paths([value])
    assert scope[-1] == value and ROOT in scope


@pytest.mark.parametrize('value', [ROOT + '/../instances', ROOT + '/', ROOT + '//per-boot', ROOT + '/a\nb'])
def test_non_canonical_paths_are_rejected(value):
    with pytest.raises(ValueError):
        agent.validate_custom_paths([value])


def test_catalogs_label_paths_and_state_the_gap():
    label = ('cloud_init_scripts', 'cloud-init per-boot, per-instance and per-once scripts')
    assert startup_inventory.mechanism(ROOT + '/per-boot/10-mount') == label
    assert startup_inventory.mechanism(ROOT + '/per-once/.hidden') == label
    assert startup_inventory.mechanism('/var/lib/cloud/scripts.bak/x') == ('additional', 'Additional inventory scope')
    assert startup_inventory.mechanism('/var/lib/cloud/instances/x/user-data.txt') == ('additional', 'Additional inventory scope')
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['cloud_init_scripts']['observed_files'] == 3
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'cloud_init_scripts')
    assert mechanism['parse'] == 'metadata' and mechanism['trigger'] == 'boot' and mechanism['scope'] == 'system'
    assert [loc['path'] for loc in mechanism['locations']] == [ROOT]
    assert ROOT in startup_catalog._all_locations('debian') and ROOT in startup_catalog._all_locations('rpm')
    assert any(ROOT in gap and 'per-instance' in gap and 'runparts rules' in gap and 'run-parts' in gap
               for gap in startup_inventory.GAPS)
    # The contract from increment 1 reads what this directory holds.
    assert cloud_init_scripts is not None


def test_saved_monitor_policy_with_overlapping_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    for paths in (['/var/lib/cloud'], [ROOT + '/per-boot']):
        current = admin.get(url).json()
        saved = admin.put(url, json={'custom_paths': paths, 'enabled': True, 'interval_hours': 12,
                                     'expected_revision': current['revision']})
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
    assert status['state'] == 'matches' and status['comparison']['newly_in_scope'] == [ROOT]
    view = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in view['items']}
    assert rows[ROOT + '/per-boot/10-mount']['change'] == 'not_in_baseline'
    assert rows[ROOT + '/per-boot/10-mount']['mechanism'] == 'cloud_init_scripts'
    assert rows['/etc/cron.d/etckeeper']['change'] == 'unchanged'
