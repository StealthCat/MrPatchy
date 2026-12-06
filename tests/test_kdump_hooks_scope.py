"""kdump hook directories join built-in startup scope without invalidating baselines (#1538 increment 4)."""
import copy
import time

import pytest

from app import kdump_hooks, persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

ROOT = '/etc/kdump'
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/hosts.allow', '/etc/hosts.deny',
           '/etc/rsnapshot.conf', '/etc/gitconfig', '/etc/kdump.conf', '/etc/auto.master',
           '/etc/request-key.d', '/etc/request-key.conf', '/etc/clamav', '/etc/clamd.d', '/etc/freshclam.conf',
           '/etc/dovecot', '/etc/swanctl', '/etc/strongswan', '/etc/lighttpd', '/etc/dkms')


def entry(path, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0, 'missing_roots': []}


def upgraded(before, present=True):
    after = copy.deepcopy(before)
    after['scope'].append(ROOT)
    if present:
        after['entries'] += [entry(ROOT + '/pre.d/10-sync', 'b'), entry(ROOT + '/post.d/90-notify', 'c')]
    else:
        after['missing_roots'].append(ROOT)
    return after


def test_agent_built_in_scope_includes_the_directory():
    assert ROOT in agent.PERSISTENCE_ROOTS and ROOT in agent.validate_custom_paths([])
    assert ROOT in agent.PROMOTED_PERSISTENCE_ROOTS
    assert ROOT in persistence.ADDITIVE_BUILTIN_SCOPE


def test_agent_hashes_hook_entries_without_running_or_reading_them(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'kdump'
    for stage in ('pre.d', 'post.d', 'emergency.d'):
        (root / stage).mkdir(parents=True)
    pre = root / 'pre.d' / '10-sync'
    pre.write_text(f'#!/bin/sh\ntouch {marker}\n')
    pre.chmod(0o755)
    post = root / 'post.d' / '90-notify'
    post.write_text('#!/bin/sh\ncurl -u admin:not-a-real-password https://example.invalid\n')
    post.chmod(0o700)
    off = root / 'emergency.d' / 'disabled'
    off.write_text('#!/bin/sh\n')
    off.chmod(0o644)
    hidden = root / 'pre.d' / '.skipped'
    hidden.write_text('#!/bin/sh\n')
    (root / 'post.d' / 'link').symlink_to(str(post))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and result['missing_roots'] == []
    assert set(rows) == {str(pre), str(post), str(off), str(hidden), str(root / 'post.d' / 'link')}
    # The execute bits that decide whether kdump installs an entry are recorded; nothing is run.
    assert rows[str(pre)]['mode'] == 0o755 and rows[str(post)]['mode'] == 0o700 and rows[str(off)]['mode'] == 0o644
    assert rows[str(root / 'post.d' / 'link')]['kind'] == 'symlink'
    assert not marker.exists()
    # Metadata and SHA-256 only: no file content is attached.
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'not-a-real-password' not in text and 'touch' not in text and 'curl' not in text
    persistence.validate(result)


def test_absent_directory_is_a_missing_root(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(tmp_path / 'kdump'),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['entries'] == [] and result['missing_roots'] == [str(tmp_path / 'kdump')]


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baseline_compares_within_its_scope(present):
    before = inventory()
    result = persistence.compare(before, upgraded(before, present))
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == [ROOT] and 'previously_custom' not in result


def test_hook_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][-1]['sha256'] = 'd' * 64
    after['entries'].append(entry(ROOT + '/emergency.d/50-save'))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [
        (ROOT + '/emergency.d/50-save', 'added'), (ROOT + '/post.d/90-notify', 'changed')]


@pytest.mark.parametrize(('stored', 'observed'), [
    ([ROOT], ROOT + '/pre.d/10-sync'), ([ROOT + '/pre.d/10-sync'], ROOT + '/pre.d/10-sync'),
    ([ROOT + '/post.d'], ROOT + '/post.d/90-notify'), ([ROOT + '/pre.d', ROOT + '/emergency.d'], ROOT + '/emergency.d/50-save')])
def test_earlier_custom_kdump_path_is_still_compared_after_promotion(stored, observed):
    customs = [entry(observed, 'c')]
    before = inventory(scope=(*EARLIER, *stored), entries=[entry('/etc/crontab'), *customs])
    after = inventory(scope=(*EARLIER, ROOT), entries=[entry('/etc/crontab'), *copy.deepcopy(customs)])
    after['entries'][-1]['sha256'] = 'f' * 64
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result.get('previously_custom', []) == sorted(set(stored) - {ROOT})
    assert result.get('newly_in_scope', []) == ([] if ROOT in stored else [ROOT])
    assert [(c['path'], c['kind']) for c in result['changes']] == [(customs[0]['path'], 'changed')]


@pytest.mark.parametrize('extra', ['/etc/kdump.d', '/etc/kdump-old', '/etc/kdump.bak', '/var/crash',
                                   '/usr/lib/kdump', '/etc/default/kdump-tools', '/etc/sysconfig/kdump'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('stored', [[ROOT], [ROOT + '/pre.d'], [ROOT + '/post.d/90-notify'], [ROOT + '/pre.d', ROOT + '/emergency.d/50-save']])
def test_stored_custom_paths_stay_valid_and_are_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert agent.validate_custom_paths(stored) == builtin
    assert agent.validate_custom_paths([*stored, '/opt/app/startup']) == builtin + ['/opt/app/startup']
    agent.validate_inspection([], True, stored)


def test_stored_custom_directory_is_walked_once(tmp_path, monkeypatch):
    root = tmp_path / 'kdump'
    (root / 'pre.d').mkdir(parents=True)
    (root / 'post.d').mkdir()
    (root / 'pre.d' / '10-sync').write_text('#!/bin/sh\n')
    (root / 'post.d' / '90-notify').write_text('#!/bin/sh\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'PROMOTED_PERSISTENCE_ROOTS', (str(root),))
    expected = sorted({str(root / 'pre.d' / '10-sync'), str(root / 'post.d' / '90-notify')})
    for custom in ([str(root)], [str(root / 'post.d')], [str(root / 'pre.d' / '10-sync')]):
        result = agent.persistence_inventory(time.monotonic() + 5, agent.validate_custom_paths(custom))
        assert sorted(r['path'] for r in result['entries']) == expected, custom


def test_duplicate_promoted_paths_are_rejected():
    with pytest.raises(ValueError):
        agent.validate_custom_paths([ROOT, ROOT])


@pytest.mark.parametrize('value', ['/etc/kdump.d', '/etc/kdump-old/pre.d', '/etc/kdumpx/post.d/a',
                                   '/usr/lib/kdump', '/var/crash'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    assert agent.validate_custom_paths([value])[-1] == value


@pytest.mark.parametrize('value', [ROOT + '/../shadow', ROOT + '/', ROOT + '//pre.d', ROOT + '/a\nb'])
def test_non_canonical_paths_inside_the_directory_are_not_promoted(value):
    assert not agent.promoted_custom_path(value)
    with pytest.raises(ValueError):
        agent.validate_custom_paths([value])


def test_catalogs_label_paths_and_state_the_gap():
    label = ('kdump_hooks', 'kdump crash-capture hook directories')
    assert startup_inventory.mechanism(ROOT + '/pre.d/10-sync') == label
    assert startup_inventory.mechanism(ROOT + '/emergency.d/50-save') == label
    # The configuration file keeps its own label and parsed-hook handling.
    assert startup_inventory.mechanism('/etc/kdump.conf') == ('kdump', 'kdump crash-capture configuration')
    assert startup_inventory.mechanism('/etc/kdump-old/pre.d/a') == ('additional', 'Additional inventory scope')
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['kdump_hooks']['observed_files'] == 2
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'kdump')
    assert mechanism['parse'] == 'metadata' and mechanism['trigger'] == 'event' and mechanism['scope'] == 'system'
    assert [(loc['path'], loc['families']) for loc in mechanism['locations']] == [('/etc/kdump.conf', ('rpm',)), (ROOT, ('rpm',))]
    assert ROOT in startup_catalog._all_locations('rpm')
    gap = next(g for g in startup_inventory.GAPS if g.startswith('kdump:'))
    assert 'under /etc/kdump ' in gap and 'This view evaluates that listing' in gap and 'Empty directories are not recorded' in gap
    assert 'are not yet listed' not in gap and 'not yet evaluated' not in gap  # increment 5 evaluates the listing
    # The increment 1 contract reads exactly these three directories.
    assert all(path.startswith(ROOT + '/') for path in kdump_hooks.HOOK_DIRS.values())


def test_saved_monitor_policy_with_promoted_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [ROOT + '/pre.d', ROOT + '/post.d/90-notify'], 'enabled': True,
                                 'interval_hours': 12, 'expected_revision': current['revision']})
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
    assert rows[ROOT + '/post.d/90-notify']['change'] == 'not_in_baseline'
    assert rows[ROOT + '/pre.d/10-sync']['mechanism'] == 'kdump_hooks'
    assert rows['/etc/cron.d/etckeeper']['change'] == 'unchanged'
