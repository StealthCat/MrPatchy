"""CUPS configuration joins built-in startup scope without invalidating baselines (#1532)."""
import copy
import time

import pytest

from app import persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

CUPS = '/etc/cups'
PRINTERS = '/etc/cups/printers.conf'
FILES_CONF = '/etc/cups/cups-files.conf'
NEW = (CUPS,)
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/kdump.conf', '/etc/auto.master')


def entry(path, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None, missing=()):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0,
            'missing_roots': list(missing)}


def test_agent_built_in_scope_holds_cups_directory():
    assert CUPS in agent.PERSISTENCE_ROOTS and CUPS in agent.PROMOTED_PERSISTENCE_ROOTS
    assert CUPS not in agent.PERSISTENCE_FILES and CUPS not in agent.NESTED_PERSISTENCE_FILES
    assert CUPS not in agent.SYMLINK_RECORDED_ROOTS
    assert '/usr/lib/cups' not in agent.PERSISTENCE_ROOTS
    assert set(NEW) <= set(agent.validate_custom_paths([]))
    assert set(NEW) <= set(persistence.ADDITIVE_BUILTIN_SCOPE)


def test_agent_hashes_cups_files_without_running_backends_or_storing_content(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    cups = tmp_path / 'cups'
    (cups / 'ppd').mkdir(parents=True)
    (cups / 'ssl').mkdir()
    (cups / 'printers.conf').write_text(
        '<Printer office>\nDeviceURI ipp://alice:SECRETPASS@printer.example/ipp/print\nState Idle\n</Printer>\n'
        f'<Printer hook>\nDeviceURI pwn:/{marker}\n</Printer>\n')
    (cups / 'cups-files.conf').write_text('User lp\nGroup lp\nServerBin /usr/lib/cups\n')
    (cups / 'cupsd.conf').write_text('Listen localhost:631\n')
    (cups / 'ppd' / 'office.ppd').write_text('*PPD-Adobe: "4.3"\n')
    (cups / 'ssl' / 'server.key').write_text('-----BEGIN PRIVATE KEY-----\nSECRETKEYMATERIAL\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(cups),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected'
    assert set(rows) == {str(cups / name) for name in
                         ('printers.conf', 'cups-files.conf', 'cupsd.conf', 'ppd/office.ppd', 'ssl/server.key')}
    assert all(row['sha256'] for row in rows.values())
    assert not marker.exists()
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'SECRETPASS' not in text and 'SECRETKEYMATERIAL' not in text and 'DeviceURI' not in text
    persistence.validate(result)


def test_symlinked_printers_conf_is_recorded_not_followed(tmp_path, monkeypatch):
    cups = tmp_path / 'cups'
    cups.mkdir()
    outside = tmp_path / 'outside.conf'
    outside.write_text('<Printer x>\nDeviceURI usb://x\n</Printer>\n')
    (cups / 'printers.conf').symlink_to(outside)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(cups),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(cups / 'printers.conf')]['kind'] == 'symlink'
    assert rows[str(cups / 'printers.conf')]['target'] == str(outside)
    assert str(outside) not in rows


def test_absent_cups_directory_is_missing_not_a_gap(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(tmp_path / 'cups'),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['state'] == 'collected' and not result['entries'] and not result['gaps']
    assert result['missing_roots'] == [str(tmp_path / 'cups')]


@pytest.mark.parametrize('stored', [[CUPS], [PRINTERS], [FILES_CONF], ['/etc/cups/ppd'], ['/etc/cups/ssl'],
                                    ['/etc/sysconfig/network', CUPS], [PRINTERS, '/etc/cups/ppd']])
def test_stored_custom_cups_paths_stay_valid(stored):
    scope = agent.validate_custom_paths(list(stored))
    assert set(NEW) <= set(scope) and len(set(scope)) == len(scope)
    assert not any(path.startswith(CUPS + '/') for path in scope)


@pytest.mark.parametrize('stored', [['/etc'], ['/'], ['/etc/cups/'], ['/etc/cups/../cron.d'], ['/etc/cups/./ppd']])
def test_overlapping_or_noncanonical_custom_paths_are_still_rejected(stored):
    with pytest.raises(ValueError):
        agent.validate_custom_paths(list(stored))


def test_earlier_baseline_compares_within_its_scope_and_lists_new_path():
    before = inventory()
    after = copy.deepcopy(before)
    after['scope'] += list(NEW)
    after['entries'] += [entry(PRINTERS, 'c')]
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['changes'] == []
    assert comparison['newly_in_scope'] == sorted(NEW)


def test_earlier_custom_cups_directory_is_promoted_and_keeps_comparing():
    before = inventory(scope=(*EARLIER, CUPS), entries=[entry('/etc/crontab'), entry(PRINTERS, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(PRINTERS, 'd')])
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and 'newly_in_scope' not in comparison
    assert [(c['path'], c['kind']) for c in comparison['changes']] == [(PRINTERS, 'changed')]


@pytest.mark.parametrize('extra', ['/etc/cups.bak', '/usr/lib/cups', '/usr/lib/cups/backend', '/var/spool/cups',
                                   '/var/cache/cups', '/etc/default/cups', '/usr/share/cups'])
def test_neighbouring_paths_are_not_additive_built_in_scope(extra):
    assert persistence.compare(inventory(), inventory(scope=(*EARLIER, extra)))['note'].startswith('Inventory scope changed')


def test_catalogs_label_paths_and_state_the_gap():
    assert startup_inventory.mechanism(PRINTERS) == ('cups', 'CUPS configuration')
    assert startup_inventory.mechanism('/etc/cups/ppd/office.ppd') == ('cups', 'CUPS configuration')
    assert startup_inventory.mechanism('/etc/cups.bak')[0] == 'additional'
    assert startup_inventory.mechanism('/etc/cupsd.conf')[0] == 'additional'
    gap = next(g for g in startup_inventory.GAPS if g.startswith('CUPS:'))
    assert 'DeviceURI' in gap and 'world-execute' in gap and 'without the user:password part' in gap
    assert 'not yet evaluated' not in gap  # agents report the reduced files and the view evaluates them (#1532 increment 3)
    assert '/usr/lib/cups' in gap and 'cupsd -c' in gap and 'rewrites printers.conf' in gap
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'cups')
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


def test_saved_monitor_policy_with_custom_cups_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [CUPS, '/etc/sysconfig/network'], 'enabled': True, 'interval_hours': 12,
                                 'expected_revision': current['revision']})
    assert saved.status_code == 200, saved.text


def test_startup_view_marks_new_files_and_keeps_custom_directory_compared(admin):
    before = inventory(scope=(*EARLIER, CUPS), entries=[entry('/etc/crontab'), entry(PRINTERS, 'c')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(PRINTERS, 'c'),
                                                       entry(FILES_CONF, 'e')])
    status = store(before, after)
    assert 'newly_in_scope' not in status['comparison']
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[PRINTERS]['change'] == 'unchanged' and rows[PRINTERS]['mechanism'] == 'cups'
    # The earlier custom /etc/cups observed the directory, so a new file in it was added on the host.
    assert rows[FILES_CONF]['change'] == 'added' and rows[FILES_CONF]['mechanism'] == 'cups'


def test_startup_view_lists_cups_files_as_newly_covered_after_upgrade(admin):
    before = inventory(entries=[entry('/etc/crontab')])
    after = inventory(scope=(*EARLIER, *NEW), entries=[entry('/etc/crontab'), entry(PRINTERS, 'c')])
    status = store(before, after)
    assert status['comparison']['newly_in_scope'] == [CUPS]
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    assert rows[PRINTERS]['change'] == 'not_in_baseline' and rows[PRINTERS]['mechanism'] == 'cups'
