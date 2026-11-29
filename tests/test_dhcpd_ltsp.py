"""/etc/ltsp/dhcpd.conf, the file the Debian-family isc-dhcp-server.service passes with -cf when it
exists, is collected, reduced and evaluated in Startup Files (#1593 increment 6)."""
from __future__ import annotations

import copy
import time

import pytest

from app import dhcpd_execute as de
from app import persistence, startup_catalog, startup_inventory
from target import agent
from tests.test_dhcpd_scope import EARLIER, inventory as scoped_inventory, store

CONF = '/etc/dhcp/dhcpd.conf'
LTSP = '/etc/ltsp/dhcpd.conf'
DEFAULTS = '/etc/default/isc-dhcp-server'
SECRET = 'c2VjcmV0LW5vdC1yZWFs'
MAIN_TEXT = 'execute("/usr/local/sbin/main-boot");\non commit { execute("/usr/local/bin/main-lease"); }\n'
LTSP_TEXT = (f'key omapi {{ algorithm hmac-sha256; secret "{SECRET}"; }}\n'
             'execute("/usr/local/sbin/ltsp-boot", "start");\n'
             'subnet 192.0.2.0 netmask 255.255.255.0 { on commit { execute("/usr/local/bin/ltsp-lease", "c"); } }\n')


def _row(path, text=None, kind='regular', **extra):
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1}
    row.update({'sha256': 'a' * 64} if kind == 'regular' else {'target': '/elsewhere'})
    if text is not None:
        row['dhcpd'] = agent.parse_dhcpd(text.encode())
    row.update(extra)
    return row


def _defaults(ltsp_state, interfaces='eth0'):
    report = agent.parse_dhcpd_defaults(f'INTERFACESv4="{interfaces}"\n'.encode())
    report['ltsp'] = {'4': ltsp_state, '6': 'absent'}
    return _row(DEFAULTS, dhcpd_defaults=report)


def _inventory(*entries):
    inv = {'scope': [CONF, DEFAULTS, LTSP], 'state': 'collected', 'gaps': [], 'skipped': 0, 'missing_roots': [],
           'entries': list(entries)}
    persistence.validate(inv)
    return inv


def _view(inv, path):
    return startup_inventory.dhcpd_view(next(e for e in inv['entries'] if e['path'] == path), inv)


def _programs(view):
    return [(p['program'], p['events'], p['run_as']) for p in view['programs']]


def test_ltsp_file_joins_built_in_scope_without_the_ltsp_directory():
    for names in (agent.PERSISTENCE_FILES, agent.NESTED_PERSISTENCE_FILES, agent.PROMOTED_PERSISTENCE_FILES,
                  persistence.ADDITIVE_BUILTIN_SCOPE, agent.validate_custom_paths([])):
        assert LTSP in names
    for other in ('/etc/ltsp', '/etc/ltsp/dhcpd6.conf'):
        assert other not in agent.PERSISTENCE_FILES and other not in agent.PERSISTENCE_ROOTS
        assert other not in persistence.ADDITIVE_BUILTIN_SCOPE
    assert startup_inventory.mechanism(LTSP) == ('dhcpd_ltsp', 'ISC dhcpd LTSP configuration')
    assert startup_inventory.mechanism('/etc/ltsp/ltsp.conf')[0] == 'additional'
    locations = next(m for m in startup_catalog._MECHANISMS if m['id'] == 'dhcpd')['locations']
    assert {'path': LTSP, 'families': ('debian',)}.items() <= next(loc for loc in locations if loc['path'] == LTSP).items()


@pytest.mark.parametrize('stored', [['/etc/ltsp'], [LTSP], ['/etc/ltsp/ltsp.conf']])
def test_saved_custom_ltsp_paths_stay_valid(stored):
    scope = agent.validate_custom_paths(list(stored))
    assert LTSP in scope and len(set(scope)) == len(scope)


def test_agent_reduces_the_ltsp_file_from_the_hashed_bytes_without_running_anything(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    (tmp_path / 'dhcp').mkdir()
    (tmp_path / 'ltsp').mkdir()
    conf = tmp_path / 'dhcp' / 'dhcpd.conf'
    ltsp = tmp_path / 'ltsp' / 'dhcpd.conf'
    six = tmp_path / 'ltsp' / 'dhcpd6.conf'
    conf.write_text(MAIN_TEXT)
    ltsp.write_text(LTSP_TEXT + f'execute("/usr/bin/touch", "{marker}");\n')
    six.write_text('execute("/bin/v6");\n')
    files = (str(conf), str(ltsp), str(six))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'DHCPD_CONF', str(conf))
    monkeypatch.setattr(agent, 'DHCPD_LTSP', {'4': str(ltsp), '6': str(six)})
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert result['state'] == 'collected' and set(rows) == set(files)
    assert not marker.exists() and SECRET not in repr(result)
    assert rows[str(ltsp)]['dhcpd'] == agent.parse_dhcpd(ltsp.read_bytes())
    assert rows[str(conf)]['dhcpd'] == agent.parse_dhcpd(MAIN_TEXT.encode())
    assert 'dhcpd' not in rows[str(six)]
    # The controller accepts the report at its real path and evaluates it there.
    real = {**rows[str(ltsp)], 'path': LTSP}
    view = startup_inventory.dhcpd_view(real, _inventory(real))
    assert ('/usr/bin/touch', ['startup', 'config_test', 'scope_evaluation'], ['root', 'dhcpd']) in _programs(view)
    assert all('dhcpd' not in r for r in agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)['entries'])


def test_symlinked_ltsp_file_is_recorded_without_tokens(tmp_path, monkeypatch):
    target = tmp_path / 'real.conf'
    target.write_text(LTSP_TEXT)
    link = tmp_path / 'dhcpd.conf'
    link.symlink_to(target)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(link),))
    monkeypatch.setattr(agent, 'DHCPD_LTSP', {'4': str(link), '6': str(tmp_path / 'none')})
    row = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)['entries'][0]
    assert row['kind'] == 'symlink' and 'dhcpd' not in row and SECRET not in repr(row)


def test_dhcpd_evaluates_the_ltsp_file_it_reads():
    inv = _inventory(_row(CONF, MAIN_TEXT), _row(LTSP, LTSP_TEXT), _defaults('regular'))
    ltsp = _view(inv, LTSP)
    assert ltsp['config_path'] == LTSP and ltsp['reads_this_file'] is True and ltsp['evaluated_config'] is None
    assert ltsp['command_line']['config_path'] == LTSP and ltsp['command_line']['argv'][-3:] == ['-cf', LTSP, 'eth0']
    assert _programs(ltsp) == [('/usr/local/sbin/ltsp-boot', ['startup', 'config_test', 'scope_evaluation'], ['root', 'dhcpd']),
                               ('/usr/local/bin/ltsp-lease', ['commit'], ['dhcpd'])]
    assert not any(g['code'] == 'config_path_differs' for g in ltsp['gaps'])
    assert ltsp['origin'] == 'not_assessed' and ltsp['authorizes_response'] is False and ltsp['complete'] is False
    main = _view(inv, CONF)
    assert main['reads_this_file'] is False and main['evaluated_config'] == LTSP
    assert {'code': 'config_path_differs', 'line': None, 'detail': LTSP, 'blocking': True} in main['gaps']
    assert SECRET not in repr(ltsp)


def test_ltsp_view_matches_the_contract_over_the_original_text():
    inv = _inventory(_row(LTSP, LTSP_TEXT), _defaults('regular', 'eth0 -user root'))
    view = _view(inv, LTSP)
    direct = de.assess_config([{'path': LTSP, 'state': 'regular', 'text': LTSP_TEXT}], config_path=LTSP, argv=view['command_line']['argv'])
    keep = ('program', 'arguments', 'events', 'scope', 'conditions', 'run_as', 'line')
    assert [{k: p[k] for k in keep} for p in view['programs']] == [{k: p[k] for k in keep} for p in direct['programs']]
    assert view['process_user']['user'] == direct['process_user']['user'] == 'root'
    assert view['root_programs'] == 2


def test_absent_ltsp_state_points_the_ltsp_row_back_to_dhcpd_conf():
    inv = _inventory(_row(CONF, MAIN_TEXT), _row(LTSP, LTSP_TEXT), _defaults('absent'))
    ltsp = _view(inv, LTSP)
    assert ltsp['reads_this_file'] is False and ltsp['evaluated_config'] == CONF
    assert {'code': 'config_path_differs', 'line': None, 'detail': CONF, 'blocking': True} in ltsp['gaps']
    main = _view(inv, CONF)
    assert main['reads_this_file'] is True and main['evaluated_config'] is None


@pytest.mark.parametrize('ltsp_row', [
    None,                                   # not collected (older agent scope)
    _row(LTSP),                             # older agent: hashed, no tokens
    _row(LTSP, kind='symlink'),             # symlink is not followed
    {**_row(LTSP), 'dhcpd': agent.parse_dhcpd(b'\x00')},  # refused (NUL)
])
def test_unevaluated_ltsp_file_stays_not_observed(ltsp_row):
    entries = [_row(CONF, MAIN_TEXT), _defaults('regular')] + ([ltsp_row] if ltsp_row else [])
    main = _view(_inventory(*entries), CONF)
    assert main['reads_this_file'] is False and main['evaluated_config'] is None
    assert {'code': 'config_path_differs', 'line': None, 'detail': LTSP, 'blocking': True} in main['gaps']


def test_cf_target_outside_the_two_files_is_never_marked_evaluated():
    inv = _inventory(_row(CONF, MAIN_TEXT), _row(LTSP, LTSP_TEXT), _defaults('regular', f'eth0 -cf {CONF}'))
    # The later -cf wins; dhcpd reads /etc/dhcp/dhcpd.conf even though the LTSP file exists.
    assert _view(inv, CONF)['reads_this_file'] is True
    other = _inventory(_row(CONF, MAIN_TEXT), _defaults('absent', 'eth0 -cf /srv/d.conf'))
    main = _view(other, CONF)
    assert main['command_line']['config_path'] == '/srv/d.conf' and main['evaluated_config'] is None


def test_unreported_defaults_keep_the_ltsp_choice_unknown():
    inv = _inventory(_row(CONF, MAIN_TEXT), _row(LTSP, LTSP_TEXT))
    for path in (CONF, LTSP):
        view = _view(inv, path)
        assert view['reads_this_file'] is None and view['evaluated_config'] is None
        assert view['command_line']['source'] == 'not_reported'


def test_validator_accepts_only_the_two_dhcpd_configurations():
    report = agent.parse_dhcpd(LTSP_TEXT.encode())
    persistence.validate_dhcpd(copy.deepcopy(report), LTSP)
    for path in ('/etc/ltsp/dhcpd6.conf', '/etc/ltsp/ltsp.conf', '/etc/ltsp/dhcpd.conf.bak', '/etc/dhcp/dhcpd6.conf'):
        with pytest.raises(ValueError):
            persistence.validate_dhcpd(copy.deepcopy(report), path)
    with pytest.raises(ValueError):
        persistence.validate(_inventory_unvalidated(_row(LTSP, LTSP_TEXT, kind='symlink')))
    assert 'dhcpd' not in persistence.metadata(_row(LTSP, LTSP_TEXT))


def _inventory_unvalidated(row):
    if row['kind'] != 'regular':
        row['dhcpd'] = agent.parse_dhcpd(LTSP_TEXT.encode())
    return {'scope': [LTSP], 'state': 'collected', 'gaps': [], 'skipped': 0, 'missing_roots': [], 'entries': [row]}


def test_older_agent_states_and_catalog_labels():
    assert startup_inventory.dhcpd_state(_row(LTSP)) == 'not_reported'
    assert startup_inventory.dhcpd_state(_row('/etc/ltsp/ltsp.conf')) is None
    for text, suffix in ((LTSP_TEXT, '· execute() programs parsed'), (None, '· not reported by this agent version')):
        labels = {r['id']: r['label'] for r in startup_inventory.catalog_rows(_inventory(_row(LTSP, text)))}
        assert labels['dhcpd_ltsp'].endswith(suffix)
    gap = next(g for g in startup_inventory.GAPS if g.startswith('ISC dhcpd:'))
    assert 'the contents of /etc/ltsp/dhcpd.conf' not in gap and '/etc/ltsp/dhcpd.conf, which the Debian-family unit' in gap


def test_earlier_baseline_lists_the_ltsp_file_as_newly_covered():
    before = scoped_inventory()
    after = copy.deepcopy(before)
    after['scope'] += [LTSP]
    after['entries'] += [_row(LTSP)]
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and comparison['changes'] == [] and comparison['newly_in_scope'] == [LTSP]


def test_earlier_custom_ltsp_directory_keeps_comparing_its_files():
    before = scoped_inventory(scope=(*EARLIER, '/etc/ltsp'), entries=[_row('/etc/crontab'), _row(LTSP)])
    after = scoped_inventory(scope=(*EARLIER, '/etc/ltsp', LTSP),
                             entries=[_row('/etc/crontab'), {**_row(LTSP), 'sha256': 'c' * 64}])
    comparison = persistence.compare(before, after)
    assert comparison['state'] == 'compared' and not comparison.get('newly_in_scope')
    assert [(c['path'], c['kind']) for c in comparison['changes']] == [(LTSP, 'changed')]


def test_custom_ltsp_directory_leaves_the_file_to_built_in_scope(tmp_path, monkeypatch):
    root = tmp_path / 'ltsp'
    root.mkdir()
    (root / 'dhcpd.conf').write_text(LTSP_TEXT)
    (root / 'ltsp.conf').write_text('[clients]\n')
    files = (str(root / 'dhcpd.conf'),)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'NESTED_PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'DHCPD_LTSP', {'4': files[0], '6': str(root / 'dhcpd6.conf')})
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True, custom_paths=[str(root)])
    paths = [r['path'] for r in result['entries']]
    assert result['state'] == 'collected' and sorted(paths) == sorted([*files, str(root / 'ltsp.conf')])
    assert len(paths) == len(set(paths)) and 'dhcpd' in next(r for r in result['entries'] if r['path'] == files[0])


def test_startup_files_api_shows_the_evaluated_ltsp_file(admin):
    inv = _inventory(_row(CONF, MAIN_TEXT), _row(LTSP, LTSP_TEXT), _defaults('regular'))
    store(inv, inv)
    body = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in body['items']}
    assert rows[LTSP]['mechanism'] == 'dhcpd_ltsp' and rows[LTSP]['dhcpd_state'] == 'parsed'
    assert rows[LTSP]['dhcpd']['reads_this_file'] is True
    assert [p['program'] for p in rows[LTSP]['dhcpd']['programs']] == ['/usr/local/sbin/ltsp-boot', '/usr/local/bin/ltsp-lease']
    assert rows[CONF]['dhcpd']['evaluated_config'] == LTSP and 'dhcpd' not in rows[DEFAULTS]
    assert SECRET not in repr(body)
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': 'ltsp-lease'}).json()['items']
    assert [r['path'] for r in found] == [LTSP]
