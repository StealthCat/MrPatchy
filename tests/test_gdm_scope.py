"""GDM configuration joins built-in startup scope without invalidating baselines (#1405 increment 2)."""
import copy
import time

import pytest

from app import gdm_scripts, persistence, startup_catalog, startup_inventory
from app.db import Host, Session, Setting
from app.incidents import Inspection, PersistenceBaseline, digest
from target import agent

DEBIAN = '/etc/gdm3'
RPM = '/etc/gdm'
ROOTS = (DEBIAN, RPM)
EARLIER = ('/etc/cron.d', '/etc/crontab', '/etc/anacrontab', '/etc/hosts.allow', '/etc/hosts.deny',
           '/etc/rsnapshot.conf', '/etc/gitconfig', '/etc/kdump.conf', '/etc/auto.master',
           '/etc/request-key.d', '/etc/request-key.conf', '/etc/clamav', '/etc/clamd.d', '/etc/freshclam.conf',
           '/etc/dovecot', '/etc/swanctl', '/etc/strongswan', '/etc/lighttpd', '/etc/dkms')


def entry(path, sha='a', mode=0o644):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1, 'sha256': sha * 64}


def inventory(scope=EARLIER, entries=None):
    rows = [entry('/etc/cron.d/etckeeper'), entry('/etc/crontab')] if entries is None else entries
    return {'scope': list(scope), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0, 'missing_roots': []}


def upgraded(before, present=True):
    after = copy.deepcopy(before)
    after['scope'] += list(ROOTS)
    if present:
        after['entries'] += [entry(DEBIAN + '/PostLogin/Default', 'b', 0o755), entry(DEBIAN + '/custom.conf', 'c')]
        after['missing_roots'].append(RPM)
    else:
        after['missing_roots'] += list(ROOTS)
    return after


def test_agent_built_in_scope_includes_both_directories():
    for root in ROOTS:
        assert root in agent.PERSISTENCE_ROOTS and root in agent.validate_custom_paths([])
        assert root in agent.PROMOTED_PERSISTENCE_ROOTS
        assert root in persistence.ADDITIVE_BUILTIN_SCOPE


def test_agent_hashes_gdm_scripts_without_running_or_parsing_them(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'gdm3'
    for phase in ('Init', 'PostLogin', 'PreSession', 'PostSession'):
        (root / phase).mkdir(parents=True)
    script = root / 'PreSession' / 'Default'
    script.write_text(f'#!/bin/sh\ntouch {marker}\n')
    script.chmod(0o755)
    display = root / 'PostLogin' / ':0'
    display.write_text(f'#!/bin/sh\ntouch {marker}\n')
    display.chmod(0o750)
    inert = root / 'PostSession' / 'Default'
    inert.write_text('#!/bin/sh\nexit 0\n')
    conf = root / 'custom.conf'
    conf.write_text('[daemon]\nWaylandEnable=false\n[xdmcp]\nEnable=true\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and result['missing_roots'] == []
    assert set(rows) == {str(script), str(display), str(inert), str(conf)}
    # The mode keeps the execute bits gdm checks before it runs a candidate.
    assert rows[str(script)]['mode'] == 0o755 and rows[str(display)]['mode'] == 0o750
    assert rows[str(inert)]['mode'] & 0o111 == 0
    assert not marker.exists()
    # Metadata and SHA-256 only: no file content is attached.
    assert all(set(row) <= {'path', 'kind', 'uid', 'gid', 'mode', 'size', 'mtime_ns', 'sha256', 'target'}
               for row in result['entries'])
    text = repr(result)
    assert 'WaylandEnable' not in text and 'touch' not in text and 'xdmcp' not in text
    persistence.validate(result)


def test_symlinked_script_is_recorded_not_followed(tmp_path, monkeypatch):
    root = tmp_path / 'gdm'
    (root / 'Init').mkdir(parents=True)
    outside = tmp_path / 'payload'
    outside.write_text('#!/bin/sh\n')
    (root / 'Init' / 'Default').symlink_to(outside)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(root / 'Init' / 'Default')]['kind'] == 'symlink'
    assert rows[str(root / 'Init' / 'Default')]['target'] == str(outside)
    assert str(outside) not in rows


def test_absent_directories_are_missing_roots(tmp_path, monkeypatch):
    roots = (str(tmp_path / 'gdm3'), str(tmp_path / 'gdm'))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', roots)
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    result = agent.persistence_inventory(time.monotonic() + 5)
    assert result['entries'] == [] and sorted(result['missing_roots']) == sorted(roots)


@pytest.mark.parametrize('present', [True, False])
def test_earlier_baseline_compares_within_its_scope(present):
    before = inventory()
    result = persistence.compare(before, upgraded(before, present))
    assert result['state'] == 'compared' and result['changes'] == []
    assert result['newly_in_scope'] == sorted(ROOTS) and 'previously_custom' not in result


def test_gdm_changes_are_reported_once_both_inventories_cover_them():
    before = upgraded(inventory())
    after = copy.deepcopy(before)
    after['entries'][-2]['sha256'] = 'd' * 64
    after['entries'].append(entry(DEBIAN + '/PreSession/Default', 'e', 0o755))
    result = persistence.compare(before, after)
    assert 'newly_in_scope' not in result
    assert [(c['path'], c['kind']) for c in result['changes']] == [
        (DEBIAN + '/PostLogin/Default', 'changed'), (DEBIAN + '/PreSession/Default', 'added')]


@pytest.mark.parametrize(('stored', 'observed'), [
    ([DEBIAN], DEBIAN + '/custom.conf'), ([DEBIAN + '/PostLogin'], DEBIAN + '/PostLogin/Default'),
    ([RPM + '/custom.conf'], RPM + '/custom.conf'), ([RPM + '/PreSession', RPM + '/custom.conf'], RPM + '/PreSession/Default')])
def test_earlier_custom_gdm_path_is_still_compared_after_promotion(stored, observed):
    customs = [entry(observed, 'c')]
    before = inventory(scope=(*EARLIER, *stored), entries=[entry('/etc/crontab'), *customs])
    after = inventory(scope=(*EARLIER, *ROOTS), entries=[entry('/etc/crontab'), *copy.deepcopy(customs)])
    after['entries'][-1]['sha256'] = 'f' * 64
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result.get('previously_custom', []) == sorted(set(stored) - set(ROOTS))
    assert result.get('newly_in_scope', []) == sorted(set(ROOTS) - set(stored))
    assert [(c['path'], c['kind']) for c in result['changes']] == [(customs[0]['path'], 'changed')]


@pytest.mark.parametrize('extra', ['/etc/gdm3.bak', '/etc/gdm-old', '/etc/gdm4', '/usr/share/gdm',
                                   '/var/lib/gdm3', '/run/gdm3', '/etc/X11/xinit'])
def test_unreviewed_neighbouring_paths_remain_non_additive(extra):
    before = inventory()
    after = upgraded(before)
    after['scope'].append(extra)
    result = persistence.compare(before, after)
    assert result['state'] == 'unavailable' and 'scope changed' in result['note']


def test_agent_downgrade_is_not_additive():
    after = inventory()
    assert persistence.compare(upgraded(after), after)['state'] == 'unavailable'


@pytest.mark.parametrize('stored', [[DEBIAN], [RPM], [DEBIAN + '/custom.conf'], [RPM + '/PostSession'],
                                    [DEBIAN + '/PostLogin/Default', RPM + '/Init/Default']])
def test_stored_custom_paths_stay_valid_and_are_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert agent.validate_custom_paths(stored) == builtin
    assert agent.validate_custom_paths([*stored, '/opt/app/startup']) == builtin + ['/opt/app/startup']
    agent.validate_inspection([], True, stored)


def test_stored_custom_directory_is_walked_once(tmp_path, monkeypatch):
    root = tmp_path / 'gdm3'
    (root / 'PreSession').mkdir(parents=True)
    (root / 'custom.conf').write_text('[daemon]\n')
    (root / 'PreSession' / 'Default').write_text('#!/bin/sh\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'PROMOTED_PERSISTENCE_ROOTS', (str(root),))
    for custom in ([str(root)], [str(root / 'PreSession')], [str(root / 'custom.conf')]):
        result = agent.persistence_inventory(time.monotonic() + 5, agent.validate_custom_paths(custom))
        found = [r['path'] for r in result['entries']]
        assert sorted(found) == sorted({str(root / 'custom.conf'), str(root / 'PreSession' / 'Default')}), custom


def test_duplicate_promoted_paths_are_rejected():
    with pytest.raises(ValueError):
        agent.validate_custom_paths([DEBIAN, DEBIAN])


@pytest.mark.parametrize('value', ['/etc/gdm3.bak', '/etc/gdm-old/custom.conf', '/etc/gdmx/Init/Default',
                                   '/etc/gdm4', '/usr/share/gdm', '/var/lib/gdm3'])
def test_sibling_paths_are_not_promoted_and_stay_additional_scope(value):
    assert not agent.promoted_custom_path(value)
    assert agent.validate_custom_paths([value])[-1] == value


@pytest.mark.parametrize('value', [DEBIAN + '/../shadow', DEBIAN + '/', RPM + '//custom.conf', RPM + '/a\nb'])
def test_non_canonical_paths_inside_the_directories_are_not_promoted(value):
    assert not agent.promoted_custom_path(value)
    with pytest.raises(ValueError):
        agent.validate_custom_paths([value])


def test_catalogs_label_paths_and_state_the_gap():
    assert startup_inventory.mechanism(DEBIAN + '/PostLogin/Default') == ('gdm3', 'GDM configuration (Debian family)')
    assert startup_inventory.mechanism(RPM + '/PreSession/Default') == ('gdm', 'GDM configuration')
    assert startup_inventory.mechanism(RPM + '/custom.conf') == ('gdm', 'GDM configuration')
    for other in ('/etc/gdm3.bak/custom.conf', '/etc/gdmx/Init/Default', '/usr/share/gdm/greeter.dconf-defaults'):
        assert startup_inventory.mechanism(other) == ('additional', 'Additional inventory scope')
    rows = {r['id']: r for r in startup_inventory.catalog_rows(upgraded(inventory()))}
    assert rows['gdm3']['observed_files'] == 2 and rows['gdm']['observed_files'] == 0
    mechanism = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'gdm')
    assert mechanism['parse'] == 'metadata' and mechanism['trigger'] == 'login' and mechanism['scope'] == 'system'
    assert [(loc['path'], loc['families']) for loc in mechanism['locations']] == [(DEBIAN, ('debian',)), (RPM, ('rpm',))]
    assert DEBIAN in startup_catalog._all_locations('debian') and RPM in startup_catalog._all_locations('rpm')
    assert any(DEBIAN + ' ' in gap and RPM + ' ' in gap and 'PostLogin' in gap and 'PreSession' in gap
               and 'blocks the login' in gap and 'This view evaluates' in gap for gap in startup_inventory.GAPS)
    # The contract from increment 1 reads what these directories hold.
    assert set(gdm_scripts.PHASES) >= {'Init', 'PostLogin', 'PreSession', 'PostSession'}


def test_saved_monitor_policy_with_promoted_paths_is_accepted(admin):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.commit()
    url = '/api/hosts/one/security/persistence-monitor'
    current = admin.get(url).json()
    saved = admin.put(url, json={'custom_paths': [DEBIAN + '/PostLogin', RPM + '/custom.conf'], 'enabled': True,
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
    assert status['state'] == 'matches' and status['comparison']['newly_in_scope'] == sorted(ROOTS)
    view = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in view['items']}
    assert rows[DEBIAN + '/PostLogin/Default']['change'] == 'not_in_baseline'
    assert rows[DEBIAN + '/custom.conf']['mechanism'] == 'gdm3'
    assert rows['/etc/cron.d/etckeeper']['change'] == 'unchanged'


def test_gdm_coverage_note_attributes_init_to_legacy_xorg_only():
    """#2316: the Startup Files note must not say Init runs for XDMCP displays."""
    note = next(gap for gap in startup_inventory.GAPS if DEBIAN + ' ' in gap and 'PostLogin' in gap)
    assert 'Init when it starts a legacy Xorg display (never for XDMCP' in note
    assert 'legacy Xorg or XDMCP' not in note


def test_coverage_note_says_init_runs_only_for_legacy_xorg_displays():
    """#2316: GDM 46.2 runs Init only from gdm-legacy-display's GdmServer, never for XDMCP displays."""
    note = next(gap for gap in startup_inventory.GAPS if gap.startswith('GDM:'))
    assert 'Init when it starts a legacy Xorg display (never for XDMCP' in note
    assert 'legacy Xorg or XDMCP' not in note
    # The decision belongs to the effective display configuration, including the runtime override.
    assert 'effective GDM display configuration' in note and '/run/gdm/custom.conf' in note
    assert 'which decides whether Init runs at all' not in note
