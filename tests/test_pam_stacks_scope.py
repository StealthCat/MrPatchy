"""PAM service stacks (/etc/pam.d) join built-in startup scope without invalidating baselines (#1564 increment 5)."""
import copy
import time

import pytest

from app import pam_stacks, persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

ROOT = '/etc/pam.d'
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/hosts.allow', '/etc/hosts.deny',
           '/etc/rsnapshot.conf', '/etc/gitconfig', '/etc/kdump.conf', '/etc/kdump', '/etc/auto.master',
           '/etc/request-key.d', '/etc/request-key.conf', '/etc/clamav', '/etc/clamd.d', '/etc/freshclam.conf',
           '/etc/dovecot', '/etc/swanctl', '/etc/strongswan', '/etc/lighttpd', '/etc/dkms',
           '/etc/security/namespace.conf', '/etc/security/namespace.d', '/etc/security/namespace.init')


def entry(path, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0, 'missing_roots': []}


def upgraded(before, present=True):
    after = copy.deepcopy(before)
    after['scope'].append(ROOT)
    if present:
        after['entries'] += [entry(ROOT + '/sshd', 'b'), entry(ROOT + '/common-session', 'c')]
    else:
        after['missing_roots'].append(ROOT)
    return after


def test_agent_built_in_scope_includes_the_directory():
    assert ROOT in agent.PERSISTENCE_ROOTS and ROOT in agent.validate_custom_paths([])
    assert ROOT in agent.PROMOTED_PERSISTENCE_ROOTS
    assert ROOT in persistence.ADDITIVE_BUILTIN_SCOPE
    # The vendor directory needs step-aside handling for saved /usr/lib custom paths and is not built-in yet.
    assert '/usr/lib/pam.d' not in agent.PERSISTENCE_ROOTS and '/usr/lib/pam.d' not in persistence.ADDITIVE_BUILTIN_SCOPE
    # The same directory the PAM-stack contract reads first.
    assert pam_stacks.CONFIG_DIR == ROOT


def test_agent_hashes_stacks_without_reading_or_running_them(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'pam.d'
    root.mkdir()
    sshd = root / 'sshd'
    sshd.write_text(f'session optional pam_exec.so /bin/sh -c "touch {marker}"\n@include common-session\n')
    common = root / 'common-session'
    common.write_text('session required pam_unix.so\nauth optional pam_exec.so expose_authtok /usr/local/bin/hook --token=not-a-real-password\n')
    common.chmod(0o600)
    hidden = root / '.sshd.swp'
    hidden.write_text('x')
    (root / 'login').symlink_to(str(common))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and result['missing_roots'] == []
    assert set(rows) == {str(sshd), str(common), str(hidden), str(root / 'login')}
    assert rows[str(common)]['mode'] == 0o600 and rows[str(root / 'login')]['kind'] == 'symlink'
    assert not marker.exists()
    # Metadata and SHA-256 only: no file content is attached.
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'not-a-real-password' not in text and 'pam_exec' not in text and 'touch' not in text
    persistence.validate(result)


def test_absent_directory_is_a_missing_root(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(tmp_path / 'pam.d'),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['entries'] == [] and result['missing_roots'] == [str(tmp_path / 'pam.d')]


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baseline_compares_within_its_scope(present):
    before = inventory()
    result = persistence.compare(before, upgraded(before, present))
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == [ROOT] and 'previously_custom' not in result


def test_stack_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][-2]['sha256'] = 'd' * 64
    after['entries'].append(entry(ROOT + '/sudo'))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [(ROOT + '/sshd', 'changed'), (ROOT + '/sudo', 'added')]


@pytest.mark.parametrize(('stored', 'observed'), [
    ([ROOT], ROOT + '/sshd'), ([ROOT + '/sshd'], ROOT + '/sshd'),
    ([ROOT + '/sudo', ROOT + '/su'], ROOT + '/su')])
def test_earlier_custom_pam_path_is_still_compared_after_promotion(stored, observed):
    customs = [entry(observed, 'c')]
    before = inventory(scope=(*EARLIER, *stored), entries=[entry('/etc/crontab'), *customs])
    after = inventory(scope=(*EARLIER, ROOT), entries=[entry('/etc/crontab'), *copy.deepcopy(customs)])
    after['entries'][-1]['sha256'] = 'f' * 64
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result.get('previously_custom', []) == sorted(set(stored) - {ROOT})
    assert result.get('newly_in_scope', []) == ([] if ROOT in stored else [ROOT])
    assert [(c['path'], c['kind']) for c in result['changes']] == [(customs[0]['path'], 'changed')]


@pytest.mark.parametrize('extra', ['/usr/lib/pam.d', '/lib/pam.d', '/etc/pam.conf', '/etc/pam.d.bak',
                                   '/etc/security', '/etc/security/limits.conf'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('stored', [[ROOT], [ROOT + '/sshd'], [ROOT + '/sudo', ROOT + '/common-auth']])
def test_stored_custom_paths_stay_valid_and_are_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert agent.validate_custom_paths(stored) == builtin
    assert agent.validate_custom_paths([*stored, '/opt/app/startup']) == builtin + ['/opt/app/startup']
    agent.validate_inspection([], True, stored)


def test_stored_custom_vendor_directory_stays_additional_scope():
    # /usr/lib/pam.d (or an ancestor such as /usr/lib) saved earlier keeps its own walk.
    for value in ('/usr/lib/pam.d', '/usr/lib'):
        assert not agent.promoted_custom_path(value)
        assert agent.validate_custom_paths([value])[-1] == value


def test_stored_custom_directory_is_walked_once(tmp_path, monkeypatch):
    root = tmp_path / 'pam.d'
    root.mkdir()
    (root / 'sshd').write_text('auth include common-auth\n')
    (root / 'common-auth').write_text('auth required pam_unix.so\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'PROMOTED_PERSISTENCE_ROOTS', (str(root),))
    expected = sorted({str(root / 'sshd'), str(root / 'common-auth')})
    for custom in ([str(root)], [str(root / 'sshd')]):
        result = agent.persistence_inventory(time.monotonic() + 5, agent.validate_custom_paths(custom))
        assert sorted(r['path'] for r in result['entries']) == expected, custom


def test_duplicate_promoted_paths_are_rejected():
    with pytest.raises(ValueError):
        agent.validate_custom_paths([ROOT, ROOT])


@pytest.mark.parametrize('value', ['/etc/pam.d.bak', '/etc/pam.dx/sshd', '/etc/pam.conf', '/etc/security/limits.conf'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    assert agent.validate_custom_paths([value])[-1] == value


@pytest.mark.parametrize('value', [ROOT + '/../shadow', ROOT + '/', ROOT + '//sshd', ROOT + '/a\nb'])
def test_non_canonical_paths_inside_the_directory_are_not_promoted(value):
    assert not agent.promoted_custom_path(value)
    with pytest.raises(ValueError):
        agent.validate_custom_paths([value])


def test_catalogs_label_paths_and_state_the_gap():
    label = ('pam_stacks', 'PAM service stacks')
    assert startup_inventory.mechanism(ROOT + '/sshd') == label
    assert startup_inventory.mechanism(ROOT + '/common-session') == label
    # pam_namespace keeps its own labels.
    assert startup_inventory.mechanism('/etc/security/namespace.conf')[0] == 'pam_namespace'
    assert startup_inventory.mechanism('/etc/pam.d.bak/sshd') == ('additional', 'Additional inventory scope')
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['pam_stacks']['observed_files'] == 2
    login = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'login_hooks')
    assert ROOT in [loc['path'] for loc in login['locations']]
    gap = next(g for g in startup_inventory.GAPS if g.startswith('PAM service stacks:'))
    assert 'under /etc/pam.d ' in gap and 'not yet parsed' in gap and '/usr/lib/pam.d' in gap
    assert 'not observed or evaluated' in gap


def test_saved_monitor_policy_with_promoted_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [ROOT + '/sshd', ROOT + '/sudo'], 'enabled': True,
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
    assert rows[ROOT + '/common-session']['change'] == 'not_in_baseline'
    assert rows[ROOT + '/sshd']['mechanism'] == 'pam_stacks'
    assert rows['/etc/cron.d/etckeeper']['change'] == 'unchanged'
