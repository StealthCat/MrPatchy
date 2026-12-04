"""System Mercurial configuration joins built-in startup scope without invalidating baselines (#1932 increment 2)."""
import copy
import time

import pytest

from app import mercurial_system_config, persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

ROOT = '/etc/mercurial'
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
        after['entries'] += [entry(ROOT + '/hgrc', 'b'), entry(ROOT + '/hgrc.d/hgext.rc', 'c')]
    else:
        after['missing_roots'].append(ROOT)
    return after


def test_agent_built_in_scope_includes_the_directory():
    assert ROOT in agent.PERSISTENCE_ROOTS and ROOT in agent.validate_custom_paths([])
    assert ROOT in agent.PROMOTED_PERSISTENCE_ROOTS
    assert ROOT in persistence.ADDITIVE_BUILTIN_SCOPE


def test_agent_hashes_mercurial_files_without_running_or_parsing_them(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'mercurial'
    (root / 'hgrc.d').mkdir(parents=True)
    (root / 'hgrc').write_text(f'[hooks]\npre-root = touch {marker}\n[alias]\nrun = !touch {marker}\n')
    ext = root / 'hgrc.d' / 'hgext.rc'
    ext.write_text('[extensions]\nevil = /opt/evil.py\n')
    secret = root / 'hgrc.d' / 'auth.rc'
    secret.write_text('[auth]\nexample.password = not-a-real-password\n')
    secret.chmod(0o640)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and result['missing_roots'] == []
    assert set(rows) == {str(root / 'hgrc'), str(ext), str(secret)}
    assert rows[str(secret)]['mode'] == 0o640
    assert not marker.exists()
    # Metadata and SHA-256 only: no file content is attached.
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'not-a-real-password' not in text and 'pre-root' not in text and 'evil.py' not in text
    persistence.validate(result)


def test_absent_directory_is_a_missing_root(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(tmp_path / 'mercurial'),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['entries'] == [] and result['missing_roots'] == [str(tmp_path / 'mercurial')]


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baseline_compares_within_its_scope(present):
    before = inventory()
    result = persistence.compare(before, upgraded(before, present))
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == [ROOT] and 'previously_custom' not in result


def test_mercurial_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][-1]['sha256'] = 'd' * 64
    after['entries'].append(entry(ROOT + '/hgrc.d/zz-site.rc'))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [
        (ROOT + '/hgrc.d/hgext.rc', 'changed'), (ROOT + '/hgrc.d/zz-site.rc', 'added')]


@pytest.mark.parametrize(('stored', 'observed'), [
    ([ROOT], ROOT + '/hgrc'), ([ROOT + '/hgrc'], ROOT + '/hgrc'),
    ([ROOT + '/hgrc.d'], ROOT + '/hgrc.d/hgext.rc'), ([ROOT + '/hgrc.d', ROOT + '/hgrc'], ROOT + '/hgrc.d/cacerts.rc')])
def test_earlier_custom_mercurial_path_is_still_compared_after_promotion(stored, observed):
    customs = [entry(observed, 'c')]
    before = inventory(scope=(*EARLIER, *stored), entries=[entry('/etc/crontab'), *customs])
    after = inventory(scope=(*EARLIER, ROOT), entries=[entry('/etc/crontab'), *copy.deepcopy(customs)])
    after['entries'][-1]['sha256'] = 'f' * 64
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result.get('previously_custom', []) == sorted(set(stored) - {ROOT})
    assert result.get('newly_in_scope', []) == ([] if ROOT in stored else [ROOT])
    assert [(c['path'], c['kind']) for c in result['changes']] == [(customs[0]['path'], 'changed')]


@pytest.mark.parametrize('extra', ['/etc/mercurial.bak', '/etc/mercurial-old', '/opt/hg/etc/mercurial',
                                   '/usr/local/etc/mercurial.bak', '/etc/hgrc', '/root/.hgrc', '/usr/lib/python3/dist-packages/mercurial'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('stored', [[ROOT], [ROOT + '/hgrc'], [ROOT + '/hgrc.d'], [ROOT + '/hgrc', ROOT + '/hgrc.d/hgext.rc']])
def test_stored_custom_paths_stay_valid_and_are_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert agent.validate_custom_paths(stored) == builtin
    assert agent.validate_custom_paths([*stored, '/opt/app/startup']) == builtin + ['/opt/app/startup']
    agent.validate_inspection([], True, stored)


def test_stored_custom_directory_is_walked_once(tmp_path, monkeypatch):
    root = tmp_path / 'mercurial'
    (root / 'hgrc.d').mkdir(parents=True)
    (root / 'hgrc').write_text('[ui]\n')
    (root / 'hgrc.d' / 'hgext.rc').write_text('[extensions]\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'PROMOTED_PERSISTENCE_ROOTS', (str(root),))
    for custom in ([str(root)], [str(root / 'hgrc.d')], [str(root / 'hgrc')]):
        result = agent.persistence_inventory(time.monotonic() + 5, agent.validate_custom_paths(custom))
        found = [r['path'] for r in result['entries']]
        assert sorted(found) == sorted({str(root / 'hgrc'), str(root / 'hgrc.d' / 'hgext.rc')}), custom


def test_duplicate_promoted_paths_are_rejected():
    with pytest.raises(ValueError):
        agent.validate_custom_paths([ROOT, ROOT])


@pytest.mark.parametrize('value', ['/etc/mercurial.bak', '/etc/mercurial-old/hgrc', '/etc/mercurialx/hgrc',
                                   '/opt/hg/etc/mercurial', '/etc/hgrc'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    assert agent.validate_custom_paths([value])[-1] == value


@pytest.mark.parametrize('value', [ROOT + '/../shadow', ROOT + '/', ROOT + '//hgrc', ROOT + '/a\nb'])
def test_non_canonical_paths_inside_the_directory_are_not_promoted(value):
    assert not agent.promoted_custom_path(value)
    with pytest.raises(ValueError):
        agent.validate_custom_paths([value])


def test_catalogs_label_paths_and_state_the_gap():
    label = ('mercurial_system', 'System Mercurial configuration')
    assert startup_inventory.mechanism(ROOT + '/hgrc') == label
    assert startup_inventory.mechanism(ROOT + '/hgrc.d/hgext.rc') == label
    assert startup_inventory.mechanism('/etc/mercurial.bak/hgrc') == ('additional', 'Additional inventory scope')
    assert startup_inventory.mechanism('/opt/hg/etc/mercurial/hgrc') == ('additional', 'Additional inventory scope')
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['mercurial_system']['observed_files'] == 2
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'mercurial_system')
    assert mechanism['parse'] == 'metadata' and mechanism['trigger'] == 'event' and mechanism['scope'] == 'system'
    assert [(loc['path'], loc['families']) for loc in mechanism['locations']] == [
        (p, ('debian', 'rpm')) for p in ('/usr/local/etc/mercurial', '/usr/etc/mercurial', ROOT)]
    assert ROOT in startup_catalog._all_locations('debian') and ROOT in startup_catalog._all_locations('rpm')
    assert any(ROOT + ' ' in gap and 'hgrc.d' in gap and '[hooks]' in gap and 'not yet parsed' in gap
               and '/usr/local/etc/mercurial' in gap and '/usr/etc/mercurial' in gap and 'PATH' in gap
               and '.hg/hgrc' in gap for gap in startup_inventory.GAPS)
    # The contract from increment 1 reads what this directory holds.
    assert mercurial_system_config is not None


def test_saved_monitor_policy_with_promoted_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [ROOT + '/hgrc.d', ROOT + '/hgrc'], 'enabled': True,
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
    assert rows[ROOT + '/hgrc.d/hgext.rc']['change'] == 'not_in_baseline'
    assert rows[ROOT + '/hgrc']['mechanism'] == 'mercurial_system'
    assert rows['/etc/cron.d/etckeeper']['change'] == 'unchanged'
