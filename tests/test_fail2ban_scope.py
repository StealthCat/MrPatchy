"""fail2ban configuration joins built-in startup scope without invalidating baselines (#1263 increment 2)."""
import copy
import time

import pytest

from app import fail2ban_jails, persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

ROOT = '/etc/fail2ban'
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
        after['entries'] += [entry(ROOT + '/jail.local', 'b'), entry(ROOT + '/action.d/iptables.conf', 'c')]
    else:
        after['missing_roots'].append(ROOT)
    return after


def test_agent_built_in_scope_includes_the_directory():
    assert ROOT in agent.PERSISTENCE_ROOTS and ROOT in agent.validate_custom_paths([])
    assert ROOT in agent.PROMOTED_PERSISTENCE_ROOTS
    assert ROOT in persistence.ADDITIVE_BUILTIN_SCOPE


def test_agent_hashes_fail2ban_files_without_running_or_parsing_them(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'fail2ban'
    (root / 'jail.d').mkdir(parents=True)
    (root / 'action.d').mkdir()
    (root / 'jail.local').write_text('[sshd]\nenabled = true\naction = pwn\n')
    action = root / 'action.d' / 'pwn.conf'
    action.write_text(f'[Definition]\nactionban = touch {marker}\n')
    python_action = root / 'action.d' / 'evil.py'
    python_action.write_text(f'open({str(marker)!r}, "w")\n')
    secret = root / 'jail.d' / 'notify.local'
    secret.write_text('[DEFAULT]\nsender_password = not-a-real-password\n')
    secret.chmod(0o640)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and result['missing_roots'] == []
    assert set(rows) == {str(root / 'jail.local'), str(action), str(python_action), str(secret)}
    assert rows[str(secret)]['mode'] == 0o640
    assert not marker.exists()
    # Metadata and SHA-256 only: no file content is attached.
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'not-a-real-password' not in text and 'actionban' not in text and 'enabled' not in text
    persistence.validate(result)


def test_absent_directory_is_a_missing_root(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(tmp_path / 'fail2ban'),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['entries'] == [] and result['missing_roots'] == [str(tmp_path / 'fail2ban')]


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baseline_compares_within_its_scope(present):
    before = inventory()
    result = persistence.compare(before, upgraded(before, present))
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == [ROOT] and 'previously_custom' not in result


def test_fail2ban_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][-1]['sha256'] = 'd' * 64
    after['entries'].append(entry(ROOT + '/jail.d/zz-site.local'))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [
        (ROOT + '/action.d/iptables.conf', 'changed'), (ROOT + '/jail.d/zz-site.local', 'added')]


@pytest.mark.parametrize(('stored', 'observed'), [
    ([ROOT], ROOT + '/jail.local'), ([ROOT + '/jail.local'], ROOT + '/jail.local'),
    ([ROOT + '/action.d'], ROOT + '/action.d/iptables.conf'), ([ROOT + '/jail.d', ROOT + '/jail.local'], ROOT + '/jail.d/sshd.local')])
def test_earlier_custom_fail2ban_path_is_still_compared_after_promotion(stored, observed):
    customs = [entry(observed, 'c')]
    before = inventory(scope=(*EARLIER, *stored), entries=[entry('/etc/crontab'), *customs])
    after = inventory(scope=(*EARLIER, ROOT), entries=[entry('/etc/crontab'), *copy.deepcopy(customs)])
    after['entries'][-1]['sha256'] = 'f' * 64
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result.get('previously_custom', []) == sorted(set(stored) - {ROOT})
    assert result.get('newly_in_scope', []) == ([] if ROOT in stored else [ROOT])
    assert [(c['path'], c['kind']) for c in result['changes']] == [(customs[0]['path'], 'changed')]


@pytest.mark.parametrize('extra', ['/etc/fail2ban.bak', '/etc/fail2ban-old', '/usr/local/etc/fail2ban',
                                   '/var/lib/fail2ban', '/run/fail2ban', '/usr/lib/python3/dist-packages/fail2ban'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('stored', [[ROOT], [ROOT + '/jail.local'], [ROOT + '/action.d'], [ROOT + '/jail.local', ROOT + '/action.d/iptables.conf']])
def test_stored_custom_paths_stay_valid_and_are_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert agent.validate_custom_paths(stored) == builtin
    assert agent.validate_custom_paths([*stored, '/opt/app/startup']) == builtin + ['/opt/app/startup']
    agent.validate_inspection([], True, stored)


def test_stored_custom_directory_is_walked_once(tmp_path, monkeypatch):
    root = tmp_path / 'fail2ban'
    (root / 'action.d').mkdir(parents=True)
    (root / 'jail.local').write_text('[sshd]\n')
    (root / 'action.d' / 'iptables.conf').write_text('[Definition]\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'PROMOTED_PERSISTENCE_ROOTS', (str(root),))
    for custom in ([str(root)], [str(root / 'action.d')], [str(root / 'jail.local')]):
        result = agent.persistence_inventory(time.monotonic() + 5, agent.validate_custom_paths(custom))
        found = [r['path'] for r in result['entries']]
        assert sorted(found) == sorted({str(root / 'jail.local'), str(root / 'action.d' / 'iptables.conf')}), custom


def test_duplicate_promoted_paths_are_rejected():
    with pytest.raises(ValueError):
        agent.validate_custom_paths([ROOT, ROOT])


@pytest.mark.parametrize('value', ['/etc/fail2ban.bak', '/etc/fail2ban-old/jail.local', '/etc/fail2banx/jail.local',
                                   '/usr/local/etc/fail2ban', '/var/lib/fail2ban'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    assert agent.validate_custom_paths([value])[-1] == value


@pytest.mark.parametrize('value', [ROOT + '/../shadow', ROOT + '/', ROOT + '//jail.local', ROOT + '/a\nb'])
def test_non_canonical_paths_inside_the_directory_are_not_promoted(value):
    assert not agent.promoted_custom_path(value)
    with pytest.raises(ValueError):
        agent.validate_custom_paths([value])


def test_catalogs_label_paths_and_state_the_gap():
    label = ('fail2ban', 'fail2ban configuration')
    assert startup_inventory.mechanism(ROOT + '/jail.local') == label
    assert startup_inventory.mechanism(ROOT + '/action.d/iptables.conf') == label
    assert startup_inventory.mechanism('/etc/fail2ban.bak/jail.local') == ('additional', 'Additional inventory scope')
    assert startup_inventory.mechanism('/usr/local/etc/fail2ban/jail.local') == ('additional', 'Additional inventory scope')
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['fail2ban']['observed_files'] == 2
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'fail2ban')
    assert mechanism['parse'] == 'metadata' and mechanism['trigger'] == 'event' and mechanism['scope'] == 'system'
    assert [(loc['path'], loc['families']) for loc in mechanism['locations']] == [(ROOT, ('debian', 'rpm'))]
    assert ROOT in startup_catalog._all_locations('debian') and ROOT in startup_catalog._all_locations('rpm')
    assert any(ROOT + ' ' in gap and 'jail.d' in gap and 'action.d' in gap and '*.py' in gap and 'jail contract reads' in gap
               and '-c' in gap for gap in startup_inventory.GAPS)
    # The contract from increment 1 reads what this directory holds.
    assert fail2ban_jails is not None


def test_saved_monitor_policy_with_promoted_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [ROOT + '/jail.d', ROOT + '/jail.local'], 'enabled': True,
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
    assert rows[ROOT + '/action.d/iptables.conf']['change'] == 'not_in_baseline'
    assert rows[ROOT + '/jail.local']['mechanism'] == 'fail2ban'
    assert rows['/etc/cron.d/etckeeper']['change'] == 'unchanged'
