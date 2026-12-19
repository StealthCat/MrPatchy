"""Agent-reported /etc/default/isc-dhcp-server and the dhcpd command line in Startup Files (#1593 increment 5)."""
from __future__ import annotations

import copy
import random
import time

import pytest

from app import dhcpd_command_line as dcl
from app import persistence, startup_inventory
from target import agent

CONF = '/etc/dhcp/dhcpd.conf'
DEFAULTS = '/etc/default/isc-dhcp-server'
SECRET = 'hunter2-not-real'
HOOKS = 'execute("/usr/local/sbin/boot-hook");\non commit { execute("/usr/local/bin/lease-hook", "commit"); }\n'
STOCK = b'''# Defaults for isc-dhcp-server (sourced by /etc/init.d/isc-dhcp-server)

# Path to dhcpd's config file (default: /etc/dhcp/dhcpd.conf).
#DHCPDv4_CONF=/etc/dhcp/dhcpd.conf
#DHCPDv6_CONF=/etc/dhcp/dhcpd6.conf

# Additional options to start dhcpd with.
#	Don't use options -cf or -pf here; use DHCPD_CONF/ DHCPD_PID instead
#OPTIONS=""

# On what interfaces should the DHCP server (dhcpd) serve DHCP requests?
#	Separate multiple interfaces with spaces, e.g. "eth0 eth1".
INTERFACESv4=""
INTERFACESv6=""
'''


def _reported(text, ltsp='absent'):
    report = agent.parse_dhcpd_defaults(text.encode() if isinstance(text, str) else text)
    report['ltsp'] = {'4': ltsp, '6': 'absent'}
    persistence.validate_dhcpd_defaults(report, DEFAULTS)
    return report


def _inventory(defaults_report=None, kind='regular'):
    conf = {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1,
            'sha256': 'a' * 64, 'dhcpd': agent.parse_dhcpd(HOOKS.encode())}
    entries = [conf]
    if kind is not None:
        row = {'path': DEFAULTS, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1}
        row.update({'sha256': 'b' * 64} if kind == 'regular' else {'target': '/elsewhere'})
        if defaults_report is not None:
            row['dhcpd_defaults'] = defaults_report
        entries.append(row)
    inventory = {'scope': [CONF, DEFAULTS], 'state': 'collected', 'gaps': [], 'skipped': 0, 'missing_roots': [],
                 'entries': entries}
    persistence.validate(inventory)
    return inventory


def _view(text, ltsp='absent'):
    inventory = _inventory(_reported(text, ltsp))
    return startup_inventory.dhcpd_view(inventory['entries'][0], inventory)


def _fields(result):
    keep = ('unit_starts', 'reads_config', 'serves_packets', 'stop_reason', 'stop_detail', 'argv', 'config_path',
            'process_user', 'config_test', 'interfaces', 'chroot', 'variables', 'ignored_variables', 'complete')
    out = {k: result[k] for k in keep}
    out['gaps'] = sorted((g['code'], g['blocking']) for g in result['gaps'])
    return out


def _via_agent(text, ltsp='absent'):
    report = _reported(text, ltsp)
    observation = {'state': 'regular', 'text': startup_inventory.dhcpd_defaults_text(report) if report['parsed'] else '\x00'}
    return dcl.assess_command_line(observation, ltsp_config={'state': ltsp})


CASES = [
    STOCK.decode(),
    'INTERFACESv4="eth0"\n',
    'INTERFACESv4="eth0 -user root"\n',
    "INTERFACESv4='eth0 -cf /etc/dhcp/other.conf'\n",
    'INTERFACESv4="eth0 -t"\n',
    'INTERFACESv4="--version"\n',
    'INTERFACESv4="-6"\n',
    'INTERFACESv4="eth0 -chroot /srv"\n',
    'INTERFACESv4="eth*"\n',
    'INTERFACESv4="averyveryverylongname0"\n',
    'INTERFACESv4=eth0 eth1\n',
    'INTERFACESv4="\teth0\t eth1  "\n',
    'INTERFACESv4="eth0 -user"\n',
    'INTERFACESv4="eth0 -play /tmp/t"\n',
    'PATH=/tmp:/usr/bin\nINTERFACESv4="eth0"\n',
    'LD_PRELOAD=/tmp/x.so\n',
    f'BASH_ENV=/tmp/x\nAPI_TOKEN={SECRET}\nINTERFACESv4="eth0"\n',
    'OPTIONS="-user root"\nDHCPDv4_CONF=/x\nINTERFACESv4="eth0"\n',
    'INTERFACESv4="eth0"\nINTERFACESv4="eth1 -user root"\n',
    '; comment\n  # indented comment\n\nINTERFACESv4=""\n',
    'INTERFACESv4="$IF"\n',
    'INTERFACESv4="a\\ b"\n',
    'INTERFACESv4="a"b"\n',
    'export INTERFACESv4=eth0\n',
    'INTERFACESv4="eth0 \\\n',
    'INTERFACESv4="",\n',
    '',
]


@pytest.mark.parametrize('text', CASES)
@pytest.mark.parametrize('ltsp', ['absent', 'regular', 'unknown'])
def test_reduced_defaults_evaluate_exactly_like_the_file(text, ltsp):
    direct = dcl.assess_command_line({'state': 'regular', 'text': text}, ltsp_config={'state': ltsp})
    assert _fields(_via_agent(text, ltsp)) == _fields(direct)


@pytest.mark.parametrize('seed', range(40))
def test_seeded_differential_against_the_contract(seed):
    rng = random.Random(seed)
    words = ['eth0', 'eth1', '-user', 'root', '-group', 'wheel', '-cf', '/x.conf', '-t', '-T', '-f', '-d', '-q',
             '-4', '-6', '-h', '--version', '-chroot', '/srv', '-play', '-x', 'e*', 'a' * 16, '-lf', '/l', '--no-pid']
    names = ['INTERFACESv4', 'INTERFACESv6', 'OPTIONS', 'PATH', 'LD_LIBRARY_PATH', 'FOO', 'DHCPDv4_PID']
    lines = []
    for _ in range(rng.randrange(0, 5)):
        name = rng.choice(names)
        value = ' '.join(rng.choice(words) for _ in range(rng.randrange(0, 5)))
        quote = rng.choice(['"', "'", ''])
        lines.append(rng.choice(['', '# note', f'{name}={quote}{value}{quote}', f'  {name}={quote}{value}{quote}  ']))
    text = '\n'.join(lines) + rng.choice(['', '\n'])
    ltsp = rng.choice(['absent', 'regular', 'not_regular'])
    direct = dcl.assess_command_line({'state': 'regular', 'text': text}, ltsp_config={'state': ltsp})
    assert _fields(_via_agent(text, ltsp)) == _fields(direct)


def test_agent_keeps_only_names_and_interface_values():
    report = agent.parse_dhcpd_defaults(f'API_TOKEN={SECRET}\nOPTIONS="-q {SECRET}"\nINTERFACESv4="eth0"\n'.encode())
    assert report['parsed'] and report['names'] == ['API_TOKEN', 'INTERFACESv4', 'OPTIONS']
    assert report['interfaces'] == {'INTERFACESv4': 'eth0', 'INTERFACESv6': None}
    assert SECRET not in repr(report)
    view = _view(f'API_TOKEN={SECRET}\nINTERFACESv4="eth0"\n')
    assert SECRET not in repr(view)
    gap = next(g for g in view['gaps'] if g['code'] == 'environment_variable_set')
    assert gap['blocking'] and 'API_TOKEN' in gap['detail']


@pytest.mark.parametrize('data', [b'A=1\x00\n', b'\xff\xfe=1\n', b'A=' + b'x' * 70000 + b'\n',
                                  ('INTERFACESv4="' + 'e ' * 2100 + '"\n').encode(),
                                  ''.join(f'V{i}=1\n' for i in range(65)).encode(), ('V' * 129 + '=1\n').encode()])
def test_over_limit_nul_and_non_utf8_files_are_not_parsed(data):
    report = agent.parse_dhcpd_defaults(data)
    assert not report['parsed'] and report['names'] == [] and set(report['interfaces'].values()) == {None}
    persistence.validate_dhcpd_defaults(report, DEFAULTS)
    inventory = _inventory(report)
    view = startup_inventory.dhcpd_view(inventory['entries'][0], inventory)
    assert any(g['code'] == 'defaults_unparsed' and g['blocking'] for g in view['gaps'])
    assert view['process_user']['source'] == 'packaged_unit_default' and view['command_line']['argv'] is None


def _good():
    return {'parsed': True, 'names': ['INTERFACESv4', 'OPTIONS'], 'interfaces': {'INTERFACESv4': 'eth0', 'INTERFACESv6': None},
            'ltsp': {'4': 'absent', '6': 'absent'}}


@pytest.mark.parametrize('mutate', [
    lambda r: r.update(extra=1),
    lambda r: r.update(parsed=1),
    lambda r: r.update(names=['OPTIONS', 'INTERFACESv4']),
    lambda r: r.update(names=['INTERFACESv4', 'INTERFACESv4', 'OPTIONS']),
    lambda r: r.update(names=['INTERFACESv4', 'OPTIONS=x']),
    lambda r: r.update(names=['INTERFACESv4'] + [f'V{i:03d}' for i in range(64)]),
    lambda r: r['interfaces'].update(INTERFACESv4='eth0 "x"'),
    lambda r: r['interfaces'].update(INTERFACESv4='eth0\nPATH=/tmp'),
    lambda r: r['interfaces'].update(INTERFACESv4='$x'),
    lambda r: r['interfaces'].update(INTERFACESv4='a\\b'),
    lambda r: r['interfaces'].update(INTERFACESv4='x' * 4097),
    lambda r: r['interfaces'].update(INTERFACESv6='eth1'),
    lambda r: r['interfaces'].update(INTERFACESv4=None),
    lambda r: r['interfaces'].update(OPTIONS='-q'),
    lambda r: r['ltsp'].update({'4': 'maybe'}),
    lambda r: r.update(ltsp={'4': 'absent'}),
    lambda r: r.update(parsed=False),
])
def test_validation_rejects_malformed_reports(mutate):
    report = _good()
    persistence.validate_dhcpd_defaults(copy.deepcopy(report), DEFAULTS)
    mutate(report)
    with pytest.raises(ValueError):
        persistence.validate_dhcpd_defaults(report, DEFAULTS)


def test_validation_rejects_reports_on_other_files_and_symlinks():
    with pytest.raises(ValueError):
        persistence.validate_dhcpd_defaults(_good(), CONF)
    inventory = _inventory(_good())
    inventory['entries'][1].update(kind='symlink', target='/x')
    inventory['entries'][1].pop('sha256')
    with pytest.raises(ValueError):
        persistence.validate(inventory)


def test_interface_words_change_the_account_and_drop_the_assumption():
    view = _view('INTERFACESv4="eth0 -user root"\n')
    assert view['process_user'] == {'user': 'root', 'group': 'dhcpd', 'source': 'packaged_unit_and_defaults',
                                    'runs_only_if_accounts_exist': True}
    assert not any(g['code'] == 'process_user_unobserved' for g in view['gaps'])
    hook = next(p for p in view['programs'] if p['program'] == '/usr/local/bin/lease-hook')
    assert hook['run_as'] == ['root'] and view['reads_this_file'] is True
    assert view['command_line']['argv'][-3:] == ['eth0', '-user', 'root'] and view['command_line']['source'] == 'reported'
    assert view['authorizes_response'] is False and view['origin'] == 'not_assessed' and view['complete'] is False
    stock = _view(STOCK)
    assert stock['process_user']['user'] == 'dhcpd' and stock['process_user']['source'] == 'packaged_unit_and_defaults'
    assert not [g for g in stock['gaps'] if g['blocking']]


def test_ltsp_and_cf_select_another_file_and_block():
    for text, ltsp, path in (('INTERFACESv4="eth0"\n', 'regular', '/etc/ltsp/dhcpd.conf'),
                             ('INTERFACESv4="eth0 -cf /srv/d.conf"\n', 'absent', '/srv/d.conf')):
        view = _view(text, ltsp)
        assert view['reads_this_file'] is False and view['command_line']['config_path'] == path
        assert {'code': 'config_path_differs', 'line': None, 'detail': path, 'blocking': True} in view['gaps']
    unknown = _view('INTERFACESv4="eth0"\n', 'unknown')
    assert unknown['reads_this_file'] is True and any(g['code'] == 'ltsp_config_not_observed' and g['blocking'] for g in unknown['gaps'])


def test_stopping_arguments_and_config_tests_are_explained():
    stopped = _view('INTERFACESv4="eth0 --version"\n')
    assert stopped['reads_this_file'] is False and stopped['command_line']['stop_reason'] == 'version_or_help'
    assert stopped['command_line']['reads_config'] is False
    test = _view('INTERFACESv4="-t"\n')
    assert test['command_line']['config_test'] is True and test['command_line']['serves_packets'] is False
    assert test['reads_this_file'] is True


def test_older_agents_symlinks_and_unreported_defaults_keep_the_assumption():
    for inventory, source in ((_inventory(None), 'not_reported'), (_inventory(None, kind=None), 'not_reported'),
                              (_inventory(None, kind='symlink'), 'not_followed')):
        view = startup_inventory.dhcpd_view(inventory['entries'][0], inventory)
        assert view['command_line']['source'] == source and view['process_user']['source'] == 'packaged_unit_default'
        assert any(g['code'] == 'process_user_unobserved' for g in view['gaps'])
        assert not any(g['code'] == 'defaults_not_observed' for g in view['gaps'])
        assert view['reads_this_file'] is None
    old = _inventory(None)['entries'][1]
    assert startup_inventory.dhcpd_defaults_state(old) == 'not_reported'
    assert startup_inventory.dhcpd_defaults_state({**old, 'dhcpd_defaults': _good()}) == 'parsed'
    assert startup_inventory.dhcpd_defaults_state(_inventory(None)['entries'][0]) is None
    assert 'dhcpd_defaults' not in persistence.metadata({**old, 'dhcpd_defaults': _good()})


def test_agent_reduces_the_hashed_bytes_and_stats_ltsp_without_running_anything(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'default'
    root.mkdir()
    defaults = root / 'isc-dhcp-server'
    defaults.write_text(f'BASH_ENV={marker}\nAPI_TOKEN={SECRET}\nINTERFACESv4="eth0 -user root"\n')
    (root / 'other').write_text('INTERFACESv4="x"\n')
    ltsp = tmp_path / 'ltsp.conf'
    ltsp.write_text('execute("/bin/ltsp");\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'DHCPD_DEFAULTS', str(defaults))
    monkeypatch.setattr(agent, 'DHCPD_LTSP', {'4': str(ltsp), '6': str(tmp_path / 'missing')})
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists() and SECRET not in repr(result)
    rows = {r['path']: r for r in result['entries']}
    report = rows[str(defaults)]['dhcpd_defaults']
    assert 'dhcpd_defaults' not in rows[str(root / 'other')]
    assert report == {'parsed': True, 'names': ['API_TOKEN', 'BASH_ENV', 'INTERFACESv4'],
                      'interfaces': {'INTERFACESv4': 'eth0 -user root', 'INTERFACESv6': None},
                      'ltsp': {'4': 'regular', '6': 'absent'}}
    view = startup_inventory.dhcpd_view(_inventory(report)['entries'][0], _inventory(report))
    assert view['command_line']['config_path'] == '/etc/ltsp/dhcpd.conf' and view['reads_this_file'] is False
    assert all('dhcpd_defaults' not in r for r in agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)['entries'])


def test_ltsp_state_follows_the_shell_file_test(tmp_path):
    (tmp_path / 'f').write_text('')
    (tmp_path / 'd').mkdir()
    (tmp_path / 'link').symlink_to(tmp_path / 'f')
    (tmp_path / 'dangling').symlink_to(tmp_path / 'none')
    states = {n: agent.dhcpd_ltsp_state(str(tmp_path / n)) for n in ('f', 'd', 'link', 'dangling', 'none', 'f/x')}
    assert states == {'f': 'regular', 'd': 'not_regular', 'link': 'regular', 'dangling': 'absent', 'none': 'absent', 'f/x': 'absent'}


def test_startup_files_api_reports_defaults_state_and_command_line(admin):
    from tests.test_dhcpd_scope import store
    inventory = _inventory(_reported(f'API_TOKEN={SECRET}\nINTERFACESv4="eth0 -user root"\n'))
    inventory['scope'] = [CONF, DEFAULTS]
    store(inventory, inventory)
    body = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in body['items']}
    assert rows[DEFAULTS]['dhcpd_defaults_state'] == 'parsed' and 'dhcpd_defaults' not in rows[DEFAULTS]
    tab = rows[CONF]['dhcpd']
    assert tab['process_user']['user'] == 'root' and tab['command_line']['source'] == 'reported'
    assert SECRET not in repr(body)


def test_environment_whitespace_does_not_create_a_user_override():
    text = 'INTERFACESv4= \t\u00a0-user admin\u00a0 \t\r\n'
    assert _reported(text)['interfaces']['INTERFACESv4'] == '\u00a0-user admin\u00a0'
    direct = dcl.assess_command_line({'state': 'regular', 'text': text}, ltsp_config={'state': 'absent'})
    for result in (direct, _via_agent(text)):
        assert result['process_user']['user'] == 'dhcpd'
        assert result['interfaces'] == ['\u00a0-user', 'admin\u00a0']
