"""Startup Files evaluates the stored GDM script metadata through app/gdm_scripts (#1405 increment 3)."""
import os
import random
import stat
import time

import pytest

from app import gdm_scripts, startup_inventory
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

DEBIAN = '/etc/gdm3'
RPM = '/etc/gdm'


def regular(path, mode=0o755, sha='a'):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': mode, 'size': 4, 'mtime_ns': 1,
            'sha256': sha * 64}


def link(path, target):
    return {'path': path, 'kind': 'symlink', 'uid': 0, 'gid': 0, 'mode': 0o777, 'size': 4, 'mtime_ns': 1,
            'target': target}


def inventory(entries, state='collected', missing=(), scope=(DEBIAN, RPM)):
    return {'scope': ['/etc/crontab', *scope], 'state': state, 'entries': list(entries),
            'gaps': [] if state == 'collected' else ['/etc/gdm3/Init: Directory depth limit reached'],
            'skipped': 0 if state == 'collected' else 1, 'missing_roots': list(missing)}


def scripts(view):
    return {(p['phase'], s['path'], s['runs_for']) for p in view['phases'] for s in p['scripts']}


def inert(view):
    return {(s['path'], s['skipped_because']) for p in view['phases'] for s in p['inert']}


# Ubuntu 24.04 gdm3 46.2: Init, PreSession and PostSession Default are executable; PostLogin ships a sample.
STOCK = [regular(DEBIAN + '/Init/Default'), regular(DEBIAN + '/PostLogin/Default.sample', 0o644),
         regular(DEBIAN + '/PreSession/Default'), regular(DEBIAN + '/PostSession/Default'),
         regular(DEBIAN + '/custom.conf', 0o644), regular(DEBIAN + '/greeter.dconf-defaults', 0o644)]


def test_stock_debian_directory_runs_the_three_default_scripts():
    view = startup_inventory.gdm_view(inventory(STOCK, missing=(RPM,)), DEBIAN)
    assert view['complete'] and view['gaps'] == [] and view['confdir'] == DEBIAN and view['family'] == 'debian'
    default = 'when_no_display_or_host_script_qualifies'
    assert scripts(view) == {('Init', DEBIAN + '/Init/Default', default),
                             ('PreSession', DEBIAN + '/PreSession/Default', default),
                             ('PostSession', DEBIAN + '/PostSession/Default', default)}
    assert inert(view) == {(DEBIAN + '/PostLogin/Default.sample', 'no_execute_bit')}
    phases = {p['phase']: p for p in view['phases']}
    assert phases['PreSession']['failure_aborts_login'] and not phases['PostSession']['failure_aborts_login']
    assert phases['Init']['env_user'] == 'gdm' and all(p['runs_as'] == 'root' for p in view['phases'])
    assert view['phases'][0]['scripts'][0]['argv'] == [DEBIAN + '/Init/Default']
    assert view['origin'] == 'not_assessed' and view['authorizes_response'] is False


def test_display_and_host_scripts_and_execute_bits():
    entries = [regular(DEBIAN + '/PostLogin/:0', 0o750), regular(DEBIAN + '/PostLogin/Default', 0o644),
               regular(DEBIAN + '/PreSession/kiosk.example', 0o701), regular(DEBIAN + '/Init/kiosk.example', 0o755),
               regular(DEBIAN + '/PostSession/:1/nested', 0o755)]
    view = startup_inventory.gdm_view(inventory(entries), DEBIAN)
    assert view['complete']
    assert scripts(view) == {
        ('PostLogin', DEBIAN + '/PostLogin/:0', 'x11_display_or_ipv6_remote_host_with_this_name'),
        ('PreSession', DEBIAN + '/PreSession/kiosk.example', 'remote_xdmcp_display_from_this_host')}
    # Any execute bit qualifies for root; Init never uses a remote host; a name with rows below it is a directory.
    assert inert(view) == {(DEBIAN + '/PostLogin/Default', 'no_execute_bit'),
                           (DEBIAN + '/Init/kiosk.example', 'name_never_selected'),
                           (DEBIAN + '/PostSession/:1', 'not_regular_file')}


def test_executable_phase_file_runs_for_sessions_without_a_display_name():
    view = startup_inventory.gdm_view(inventory([regular(RPM + '/PreSession')]), RPM)
    assert view['complete'] and view['family'] == 'rpm'
    assert scripts(view) == {('PreSession', RPM + '/PreSession', 'sessions_without_x11_display_name')}


def test_symlinked_candidates_are_blocking_gaps_not_guesses():
    entries = [link(DEBIAN + '/PreSession/Default', '/usr/local/bin/payload'), regular(DEBIAN + '/Init/Default'),
               link(DEBIAN + '/PostLogin', '/srv/postlogin')]
    view = startup_inventory.gdm_view(inventory(entries), DEBIAN)
    assert not view['complete']
    codes = {(g['code'], g.get('path')) for g in view['gaps']}
    assert ('symlink_not_followed', DEBIAN + '/PreSession/Default') in codes
    assert ('symlink_not_followed', DEBIAN + '/PostLogin') in codes
    assert ('candidate_not_observed', DEBIAN + '/PreSession/Default') in codes
    assert ('phase_path_not_observed', DEBIAN + '/PostLogin') in codes
    assert all(s[1] != DEBIAN + '/PreSession/Default' for s in scripts(view))
    assert (('Init', DEBIAN + '/Init/Default', 'when_no_display_or_host_script_qualifies') in scripts(view))


def test_incomplete_inventory_shows_observed_scripts_but_never_claims_absence():
    view = startup_inventory.gdm_view(inventory([regular(DEBIAN + '/PreSession/Default')], state='incomplete'),
                                      DEBIAN)
    assert not view['complete'] and view['gaps'][0] == {'code': 'inventory_incomplete'}
    assert scripts(view) == {('PreSession', DEBIAN + '/PreSession/Default',
                              'when_no_display_or_host_script_qualifies')}
    # Unreported phase directories are unknown, not absent.
    assert {g['path'] for g in view['gaps'] if g['code'] == 'phase_path_not_observed'} == {
        DEBIAN + '/Init', DEBIAN + '/PostLogin', DEBIAN + '/PostSession'}


def test_missing_or_empty_directory_runs_nothing_and_older_scope_is_not_evaluated():
    missing = startup_inventory.gdm_view(inventory([], missing=(DEBIAN,)), DEBIAN)
    assert missing['complete'] and scripts(missing) == set() and missing['directory_present'] is False
    empty = startup_inventory.gdm_view(inventory([]), RPM)
    assert empty['complete'] and scripts(empty) == set() and empty['directory_present'] is True
    assert startup_inventory.gdm_view(inventory([], scope=()), DEBIAN) is None
    assert startup_inventory.gdm_view(inventory([]), '/etc/gdm4') is None


def test_paths_gdm_would_reparse_are_gaps():
    view = startup_inventory.gdm_view(inventory([regular(DEBIAN + "/PostSession/it's here")]), DEBIAN)
    assert not view['complete']
    assert any(g['code'] == 'script_path_reparsed_by_shell_parse_argv' for g in view['gaps'])
    item = view['phases'][3]['scripts'][0]
    assert item['argv'] is None


def test_gap_text_describes_the_evaluation():
    text = next(g for g in startup_inventory.GAPS if g.startswith('GDM:'))
    assert 'not yet evaluated' not in text and 'This view evaluates' in text
    assert 'Symlinked scripts are not followed' in text and 'compiled GDMCONFDIR' in text


def observe(root):
    """What gdm's stat() calls see, read directly from the filesystem: the reference observation."""
    paths, listings = {}, {}

    def one(path):
        try:
            info = os.stat(path)
        except FileNotFoundError:
            return {'state': 'absent'}
        kind = 'regular' if stat.S_ISREG(info.st_mode) else 'directory' if stat.S_ISDIR(info.st_mode) else 'other'
        return {'state': 'present', 'kind': kind,
                **({'executable': bool(info.st_mode & 0o111)} if kind == 'regular' else {})}
    for phase in gdm_scripts.PHASES:
        directory = f'{root}/{phase}'
        paths[directory] = one(directory)
        if paths[directory].get('kind') == 'directory':
            listings[directory] = sorted(os.listdir(directory))
            for name in listings[directory]:
                paths[f'{directory}/{name}'] = one(f'{directory}/{name}')
    return {'confdir': root, 'paths': paths, 'listings': listings}


def strip(view):
    """The run/skip decisions, without hashes, which the reference observation does not carry. An empty
    directory leaves no inventory row, so it is invisible to the view; like an absent name it never runs."""
    def shown(item):
        return not (os.path.isdir(item['path']) and not os.path.islink(item['path']) and not os.listdir(item['path']))
    return [(p['phase'], sorted((s['path'], s['selector'], s.get('runs_for')) for s in p['scripts']),
             sorted((s['path'], s['skipped_because']) for s in p['inert'] if shown(s))) for p in view['phases']]


@pytest.mark.parametrize('seed', range(60))
def test_agent_inventory_evaluates_like_direct_filesystem_observation(tmp_path, monkeypatch, seed):
    """Real agent walk, then the view, against the contract fed by direct stat() of the same tree."""
    rng = random.Random(seed)
    root = tmp_path / 'gdm3'
    root.mkdir()
    (root / 'custom.conf').write_text('[daemon]\n')
    for phase in gdm_scripts.PHASES:
        shape = rng.choice(('dir', 'dir', 'dir', 'absent', 'empty', 'file'))
        target = root / phase
        if shape == 'absent':
            continue
        if shape == 'file':
            target.write_text('#!/bin/sh\n')
            target.chmod(rng.choice((0o755, 0o644)))
            continue
        target.mkdir()
        if shape == 'empty':
            continue
        for name in rng.sample(['Default', ':0', ':1', 'host.example', 'Default.sample', 'fe80::1'], rng.randint(1, 4)):
            if rng.random() < 0.2:
                (target / name).mkdir()
                if rng.random() < 0.5:
                    (target / name / 'inside').write_text('x')
            else:
                (target / name).write_text('#!/bin/sh\n')
                (target / name).chmod(rng.choice((0o755, 0o700, 0o710, 0o701, 0o644, 0o600)))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    report = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert report['state'] == 'collected'
    monkeypatch.setattr(startup_inventory, 'GDM_CONFDIRS', {str(root): 'debian'})
    view = startup_inventory.gdm_view(report, str(root))
    reference = gdm_scripts.evaluate(observe(str(root)))
    assert view['complete'] and reference['complete']
    assert strip(view) == strip(reference)


def test_startup_files_page_attaches_one_evaluation_per_directory(admin):
    entries = [regular('/etc/crontab', 0o644), *STOCK, regular(RPM + '/PostLogin/Default')]
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1,
                         report={'persistence': inventory(entries)}))
        s.commit()
    view = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in view['items']}
    holders = [path for path, row in rows.items() if 'gdm' in row]
    assert holders == [RPM + '/PostLogin/Default', DEBIAN + '/Init/Default']
    assert rows[DEBIAN + '/Init/Default']['gdm']['confdir'] == DEBIAN
    assert rows[RPM + '/PostLogin/Default']['gdm']['phases'][1]['scripts'][0]['path'] == RPM + '/PostLogin/Default'
    assert 'gdm' not in rows['/etc/crontab'] and 'gdm' not in rows[DEBIAN + '/custom.conf']
