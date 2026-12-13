"""Reduced /etc/default/ifplugd evaluated in Startup Files (#1377 increment 5).

The agent reduces the defaults file, line for line, to the assignments app/ifplugd_init and
app/ifplugd_hotplug read. The reduced text must give the contracts the same result as the full text,
while every other value (comments, unrelated variables, values of presence-only variables) is withheld.
"""
import os
import random
import time

import pytest

from app import ifplugd_hotplug, ifplugd_init, persistence, startup_inventory
from target import agent

DEFAULTS = '/etc/default/ifplugd'
SECRET = 'S3cr3tV4lue'
STOCK = ('# This file may be changed either manually or by running dpkg-reconfigure.\n'
         '#\n# N.B.: dpkg-reconfigure deletes everything from this file except for\n'
         '# the assignments to variables INTERFACES, HOTPLUG_INTERFACES, ARGS and\n# SUSPEND_ACTION.\n\n'
         'INTERFACES="auto"\nHOTPLUG_INTERFACES="all"\nARGS="-q -f -u0 -d10 -w -I"\nSUSPEND_ACTION="stop"\n')
ENTRIES = [{'name': n, 'device': True, 'type_state': 'regular', 'type_text': '1\n'}
           for n in ('eth0', 'eth-x', 'wlan0', 'lo', 'enp1s0')]
NAMES = [e['name'] for e in ENTRIES]


def reduce(text):
    report = agent.reduce_ifplugd_defaults(text.encode('utf-8') if isinstance(text, str) else text)
    persistence.validate_ifplugd_defaults(report, DEFAULTS)
    return report


def outcomes(text):
    config = {'state': 'regular', 'text': text}
    return (ifplugd_init.resolve({'config': config, 'interfaces': ENTRIES}),
            ifplugd_hotplug.resolve({'config': config, 'daemon_executable': True, 'interfaces': NAMES}))


CASES = [
    STOCK,
    '',
    'INTERFACES="eth0 wlan0"\nARGS_eth0="-r /usr/local/bin/hook"\nARGS="-q"\n',
    "INTERFACES=eth0\nARGS='-r /tmp/a b'\"c\"d\n",
    "ARGS=\"it's\"\nINTERFACES=all\nARGS_eth_x='-q  -w'\n",
    'INTERFACES="eth*"\nHOTPLUG_INTERFACES="wlan? eth0"\n',
    'IFPLUGD=/tmp/evil\nDAEMON=/tmp/evil2\nINTERFACES=auto\n',
    f'PATH=/tmp:{SECRET}\nIFS=x\nINTERFACE=eth0\nACTION=add\nHOTPLUG_INTERFACES=all\n',
    'INTERFACES=$(touch /tmp/x)\nARGS=`id`\n. /etc/other\nexport ARGS\n',
    'ARGS="-q \\\\ -w"\nINTERFACES="eth0"\n',
    'ARGS=-n\nARGS_eth0=-n\nINTERFACES=eth0\n',
    '  INTERFACES=eth0 # trailing comment\n\tARGS=-q\n',
    'INTERFACES=eth0 wlan0\n',
    'ARGS="unterminated\nINTERFACES=eth0\n',
    "ARGS=''\nARGS_eth0=\"\"\nINTERFACES=eth0\n",
    'INTERFACES=eth0\r\nARGS=-q\r\n',
    f'API_KEY={SECRET}\nSUSPEND_ACTION="{SECRET}"\nINTERFACES=eth0\n',
]


@pytest.mark.parametrize('text', CASES)
def test_reduced_text_gives_the_contracts_the_same_result(text):
    report = reduce(text)
    assert report['error'] is None
    assert outcomes(report['text']) == outcomes(text)
    assert len(report['text'].split('\n')) == len(text.split('\n'))


def test_seeded_random_defaults_give_the_same_result():
    pieces = ['INTERFACES=', 'HOTPLUG_INTERFACES=', 'ARGS=', 'ARGS_eth0=', 'ARGS_wlan0=', 'ARGS_eth_x=', 'IFPLUGD=',
              'DAEMON=', 'PATH=', 'IFS=', 'OTHER=', '# ', ' ', '\t', '"', "'", 'eth0', 'wlan0', 'all', 'auto', '-q',
              '-r', '/x', '*', '?', '[', '\\', '$', '`', 'it', ' # c', '=', 'é', '-n', ';']
    rng = random.Random(1377)
    for _ in range(3000):
        lines = [''.join(rng.choice(pieces) for _ in range(rng.randint(1, 6))) for _ in range(rng.randint(1, 5))]
        text = '\n'.join(lines)
        report = reduce(text)
        assert outcomes(report['text']) == outcomes(text), text


def test_withheld_values_and_comments_never_leave_the_host():
    text = f'# admin note {SECRET}\nAPI_KEY={SECRET}\nPATH=/opt/{SECRET}\nSUSPEND_ACTION={SECRET}\n' + STOCK
    report = reduce(text)
    assert SECRET not in repr(report)
    lines = report['text'].split('\n')
    assert lines[:4] == ['', '', 'PATH=', '']
    assert 'INTERFACES=auto' in lines and "ARGS='-q -f -u0 -d10 -w -I'" in lines


@pytest.mark.parametrize('value', ['a b', "it's", '"q"', '$HOME', '`id`', '\\', '-r /x', 'é ü', '', "'", "''"])
def test_canonical_quoting_parses_back_exactly(value):
    quoted = agent.ifplugd_quote(value)
    assert ifplugd_init._value(quoted) == (value, '')


@pytest.mark.parametrize('data,error', [(b'A=1\n' * 20000, 'over_limit'), (b'ARGS=-q\x00', 'binary'),
                                        (b'ARGS=\xff', 'not_utf8'), (b'\n' * 5000, 'over_limit')])
def test_refused_files_send_no_text(data, error):
    assert reduce(data) == {'text': None, 'error': error}


@pytest.mark.parametrize('report', [
    {'text': '# comment', 'error': None},
    {'text': 'API_KEY=x', 'error': None},
    {'text': 'PATH=/tmp', 'error': None},
    {'text': 'ARGS=a b', 'error': None},
    {'text': 'ARGS="$x"', 'error': None},
    {'text': 'ARGS', 'error': None},
    {'text': '!!', 'error': None},
    {'text': 'ARGS=x\x00', 'error': None},
    {'text': '\n' * 4096, 'error': None},
    {'text': 'x', 'error': 'binary'},
    {'text': None, 'error': 'other'},
    {'text': None, 'error': None},
    {'text': '', 'error': None, 'extra': 1},
    ['ARGS=x'],
])
def test_validator_rejects_anything_but_the_reduced_forms(report):
    with pytest.raises(ValueError):
        persistence.validate_ifplugd_defaults(report, DEFAULTS)


def test_validator_is_bound_to_the_defaults_path():
    with pytest.raises(ValueError):
        persistence.validate_ifplugd_defaults({'text': '', 'error': None}, '/etc/default/other')


def _row(report=None, kind='regular'):
    row = {'path': DEFAULTS, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1}
    row.update({'sha256': 'b' * 64} if kind == 'regular' else {'target': '/elsewhere'})
    if report is not None:
        row['ifplugd_defaults'] = report
    return row


def test_inventory_validation_and_baseline_metadata():
    report = reduce(STOCK)
    inventory = {'scope': [DEFAULTS], 'state': 'collected', 'entries': [_row(report)], 'gaps': [], 'skipped': 0,
                 'missing_roots': []}
    persistence.validate(inventory)
    assert 'ifplugd_defaults' not in persistence.metadata(_row(report))
    with pytest.raises(ValueError):
        persistence.validate({**inventory, 'entries': [{**_row(kind='symlink'), 'ifplugd_defaults': report}]})
    other = {**_row(report), 'path': '/etc/default/other'}
    with pytest.raises(ValueError):
        persistence.validate({**inventory, 'scope': ['/etc/default'], 'entries': [other]})


def test_state_and_view_for_reduced_refused_and_older_agents():
    assert startup_inventory.ifplugd_defaults_state(_row()) == 'not_reported'
    assert startup_inventory.ifplugd_defaults_state(_row(reduce(b'\x00'))) == 'binary'
    assert startup_inventory.ifplugd_defaults_state(_row(kind='symlink')) is None
    assert startup_inventory.ifplugd_defaults_state({**_row(), 'path': '/etc/default/x'}) is None
    row = _row(reduce(STOCK))
    assert startup_inventory.ifplugd_defaults_state(row) == 'reduced'
    view = startup_inventory.ifplugd_defaults_view(row)
    assert view['variables'] == {'ARGS': '-q -f -u0 -d10 -w -I', 'HOTPLUG_INTERFACES': 'all', 'INTERFACES': 'auto'}
    assert view['boot']['interfaces_mode'] == 'auto' and view['boot']['complete'] is False
    assert {g['code'] for g in view['boot']['gaps']} == {'interfaces_unobserved'}
    assert {g['code'] for g in view['hotplug']['gaps']} == {'interfaces_unobserved', 'daemon_executable_unobserved'}
    assert view['interfaces_observed'] is False and view['origin'] == 'not_assessed'
    assert view['authorizes_response'] is False and view['config_sourced_as_root'] is True


def test_view_reports_overrides_and_non_simple_lines_as_gaps():
    row = _row(reduce(f'IFPLUGD=/tmp/evil\nPATH=/tmp/{SECRET}\n. /etc/x\nINTERFACES="eth0"\nARGS_eth0="-r /hook"\n'))
    view = startup_inventory.ifplugd_defaults_view(row)
    codes = {(g['code'], g.get('line'), g.get('variable'), g.get('daemon')) for g in view['boot']['gaps']}
    assert ('daemon_overridden', None, None, '/tmp/evil') in codes
    assert ('config_changes_shell_environment', None, 'PATH', None) in codes
    assert ('config_not_simple_assignment', '3', None, None) in codes
    assert view['variables'] == {'ARGS_eth0': '-r /hook', 'IFPLUGD': '/tmp/evil', 'INTERFACES': 'eth0'}
    assert SECRET not in repr(view)


def test_agent_reduces_only_the_defaults_file_without_sourcing_it(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'default'
    root.mkdir()
    defaults = root / 'ifplugd'
    defaults.write_text(f'INTERFACES="$(touch {marker})"\nAPI_KEY={SECRET}\n' + STOCK)
    (root / 'other').write_text('ARGS=-q\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'IFPLUGD_DEFAULTS', str(defaults))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists() and SECRET not in repr(result)
    rows = {r['path']: r for r in result['entries']}
    assert 'ifplugd_defaults' not in rows[str(root / 'other')]
    report = rows[str(defaults)]['ifplugd_defaults']
    assert report['error'] is None and report['text'].split('\n')[:2] == ['!', '']
    persistence.validate_ifplugd_defaults(report, DEFAULTS)
    off = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)
    assert all('ifplugd_defaults' not in r for r in off['entries'])


def test_gap_text_states_what_is_and_is_not_evaluated():
    gap = next(g for g in startup_inventory.GAPS if g.startswith('ifplugd:'))
    assert 'other values are withheld' in gap and 'list /sys/class/net read-only' in gap
    assert 'taken at collection time' in gap and '/sys/class/net is not yet observed' not in gap


def test_startup_files_api_reports_the_evaluated_defaults(admin):
    from tests.test_dhcpd_scope import store
    row = _row(reduce(f'API_KEY={SECRET}\nINTERFACES="eth0"\nARGS="-q"\n'))
    inventory = {'scope': [DEFAULTS], 'state': 'collected', 'entries': [row], 'gaps': [], 'skipped': 0,
                 'missing_roots': []}
    store(inventory, inventory)
    body = admin.get('/api/hosts/one/security/startup-inventory').json()
    item = next(r for r in body['items'] if r['path'] == DEFAULTS)
    assert item['ifplugd_defaults_state'] == 'reduced'
    assert item['ifplugd_defaults']['variables'] == {'ARGS': '-q', 'INTERFACES': 'eth0'}
    assert item['ifplugd_defaults']['authorizes_response'] is False
    assert SECRET not in repr(body)


# --- #1377 increment 6: /sys/class/net and the daemon [ -x ] result -----------------------------------------

HOST = {'interfaces': ENTRIES, 'interfaces_error': None, 'daemon_executable': True}


def _inventory(host, report=None):
    inventory = {'scope': [DEFAULTS], 'state': 'collected', 'entries': [_row(report or reduce(STOCK))], 'gaps': [],
                 'skipped': 0, 'missing_roots': []}
    if host is not None:
        inventory['ifplugd_host'] = host
    return inventory


def test_observed_interfaces_resolve_boot_and_hotplug_starts():
    row = _row(reduce(STOCK))
    view = startup_inventory.ifplugd_defaults_view(row, HOST)
    assert view['interfaces_state'] == 'observed' and view['interfaces_observed'] is True
    assert view['interfaces_total'] == len(ENTRIES) and view['daemon_executable'] is True
    assert view['boot']['complete'] is True and view['boot']['gaps'] == []
    assert [s['interface'] for s in view['boot']['starts']] == ['eth-x', 'eth0', 'wlan0']
    assert all(s['args'] == '-q -f -u0 -d10 -w -I' for s in view['boot']['starts'])
    assert view['hotplug']['complete'] is True and view['hotplug']['gaps'] == []
    assert sorted(h['interface'] for h in view['hotplug']['hotplug']) == sorted(NAMES)
    assert view['authorizes_response'] is False and view['origin'] == 'not_assessed'


def test_listed_interfaces_absent_from_sysfs_are_skipped_and_daemon_check_applies():
    row = _row(reduce('INTERFACES="eth0 eth9"\nHOTPLUG_INTERFACES="eth0"\nARGS="-q"\n'))
    view = startup_inventory.ifplugd_defaults_view(row, {**HOST, 'daemon_executable': False})
    assert [s['interface'] for s in view['boot']['starts']] == ['eth0']
    assert view['boot']['skipped'] == [{'interface': 'eth9', 'reason': 'not_present'}]
    assert view['boot']['complete'] is True
    assert view['hotplug']['hotplug'] == [] and view['hotplug']['complete'] is True


def test_withheld_or_missing_listing_keeps_the_blocking_gaps():
    row = _row(reduce(STOCK))
    for host, state in ((None, 'not_reported'),
                        ({'interfaces': None, 'interfaces_error': 'unexpected_name', 'daemon_executable': True},
                         'unexpected_name')):
        view = startup_inventory.ifplugd_defaults_view(row, host)
        assert view['interfaces_state'] == state and view['interfaces_observed'] is False
        assert {g['code'] for g in view['boot']['gaps']} == {'interfaces_unobserved'}
        assert view['boot']['starts'] == [] and view['interfaces'] == []


@pytest.mark.parametrize('host', [
    {'interfaces': [], 'interfaces_error': None},
    {**HOST, 'extra': 1},
    {**HOST, 'daemon_executable': None},
    {**HOST, 'interfaces_error': 'unreadable'},
    {'interfaces': None, 'interfaces_error': 'nope', 'daemon_executable': True},
    {'interfaces': None, 'interfaces_error': None, 'daemon_executable': True},
    {**HOST, 'interfaces': [{'name': 'a/b', 'device': True, 'type_state': 'absent'}]},
    {**HOST, 'interfaces': [{'name': 'a:1', 'device': True, 'type_state': 'absent'}]},
    {**HOST, 'interfaces': [{'name': 'x' * 16, 'device': True, 'type_state': 'absent'}]},
    {**HOST, 'interfaces': [{'name': '\udcff', 'device': True, 'type_state': 'absent'}]},
    {**HOST, 'interfaces': [{'name': '..', 'device': True, 'type_state': 'absent'}]},
    {**HOST, 'interfaces': [{'name': 'e', 'device': 1, 'type_state': 'absent'}]},
    {**HOST, 'interfaces': [{'name': 'e', 'device': True, 'type_state': 'absent', 'type_text': '1'}]},
    {**HOST, 'interfaces': [{'name': 'e', 'device': True, 'type_state': 'regular'}]},
    {**HOST, 'interfaces': [{'name': 'e', 'device': True, 'type_state': 'regular', 'type_text': f'1 {SECRET}'}]},
    {**HOST, 'interfaces': [{'name': 'e', 'device': True, 'type_state': 'odd'}]},
    {**HOST, 'interfaces': [{'name': 'e', 'device': True, 'type_state': 'absent'}] * 2},
    {**HOST, 'interfaces': [{'name': f'e{n}', 'device': True, 'type_state': 'absent'} for n in range(1025)]},
])
def test_validator_rejects_malformed_host_observations(host):
    persistence.validate(_inventory(None))
    with pytest.raises(ValueError):
        persistence.validate(_inventory(host))


def test_validator_binds_the_observation_to_reduced_defaults():
    persistence.validate(_inventory(HOST))
    persistence.validate(_inventory({'interfaces': None, 'interfaces_error': 'unavailable', 'daemon_executable': False}))
    with pytest.raises(ValueError):
        persistence.validate({**_inventory(HOST), 'entries': [_row()]})


def _fake_sysfs(tmp_path):
    net = tmp_path / 'net'
    net.mkdir()
    for name, device, kind in (('eth0', True, '1\n'), ('lo', False, '772\n'), ('wlan0', True, None),
                               ('eth1', True, 'x')):
        directory = net / name
        directory.mkdir()
        if device:
            (directory / 'device').mkdir()
        if kind is not None:
            (directory / 'type').write_text(kind)
    daemon = tmp_path / 'ifplugd'
    daemon.write_text('#!/bin/sh\n')
    daemon.chmod(0o755)
    return net, daemon


def test_agent_observes_sysfs_and_daemon_without_running_anything(tmp_path, monkeypatch):
    net, daemon = _fake_sysfs(tmp_path)
    monkeypatch.setattr(agent, 'IFPLUGD_SYS_NET', str(net))
    monkeypatch.setattr(agent, 'IFPLUGD_DAEMON', str(daemon))
    host = agent.ifplugd_host_observation(time.monotonic() + 5)
    assert host == {'interfaces_error': None, 'daemon_executable': True, 'interfaces': [
        {'name': 'eth0', 'device': True, 'type_state': 'regular', 'type_text': '1\n'},
        {'name': 'eth1', 'device': True, 'type_state': 'unknown'},
        {'name': 'lo', 'device': False, 'type_state': 'regular', 'type_text': '772\n'},
        {'name': 'wlan0', 'device': True, 'type_state': 'absent'}]}
    persistence.validate(_inventory(host))
    daemon.chmod(0o644)
    monkeypatch.setattr(agent, 'IFPLUGD_SYS_NET', str(tmp_path / 'missing'))
    assert agent.ifplugd_host_observation(time.monotonic() + 5)['daemon_executable'] is False
    assert agent.ifplugd_host_observation(time.monotonic() + 5)['interfaces_error'] == 'unavailable'
    (net / 'bad name').mkdir()
    monkeypatch.setattr(agent, 'IFPLUGD_SYS_NET', str(net))
    assert agent.ifplugd_host_observation(time.monotonic() + 5) == {
        'interfaces': None, 'interfaces_error': 'unexpected_name', 'daemon_executable': os.access(daemon, os.X_OK)}
    monkeypatch.setattr(agent, 'IFPLUGD_INTERFACE_LIMIT', 2)
    assert agent.ifplugd_host_observation(time.monotonic() + 5)['interfaces_error'] == 'over_limit'


def test_agent_reports_the_observation_only_with_reduced_defaults(tmp_path, monkeypatch):
    net, daemon = _fake_sysfs(tmp_path)
    root = tmp_path / 'default'
    root.mkdir()
    defaults = root / 'ifplugd'
    defaults.write_text(STOCK)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'IFPLUGD_DEFAULTS', str(defaults))
    monkeypatch.setattr(agent, 'IFPLUGD_SYS_NET', str(net))
    monkeypatch.setattr(agent, 'IFPLUGD_DAEMON', str(daemon))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert [i['name'] for i in result['ifplugd_host']['interfaces']] == ['eth0', 'eth1', 'lo', 'wlan0']
    assert 'ifplugd_host' not in agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)
    defaults.unlink()
    assert 'ifplugd_host' not in agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)


def test_startup_files_api_resolves_interfaces_from_the_observation(admin):
    from tests.test_dhcpd_scope import store
    inventory = _inventory(HOST, reduce(f'API_KEY={SECRET}\nINTERFACES="eth0 eth9"\nARGS="-q"\n'))
    store(inventory, inventory)
    body = admin.get('/api/hosts/one/security/startup-inventory').json()
    item = next(r for r in body['items'] if r['path'] == DEFAULTS)['ifplugd_defaults']
    assert item['interfaces_state'] == 'observed' and item['daemon_executable'] is True
    action = item['boot']['starts'][0].pop('action')
    assert action['state'] == 'unobserved' and action['run'] == '/etc/ifplugd/ifplugd.action'
    assert item['boot']['starts'] == [{'interface': 'eth0', 'args': '-q', 'args_source': 'ARGS',
                                       'daemon': '/usr/sbin/ifplugd'}]
    assert item['boot']['complete'] is True and item['authorizes_response'] is False
    assert SECRET not in repr(body)


def test_interface_actions_use_effective_arguments_and_stored_metadata():
    from app import ifplugd_actions as actions

    row = _row(reduce('INTERFACES="eth0"\nHOTPLUG_INTERFACES="wlan0"\n'
                      'ARGS="-I -x link"\nARGS_eth0="-r /custom -i eth1 -x boot"\n'))
    stock = {'path': actions.DEFAULT_RUN, 'kind': 'regular', 'mode': 0o755,
             'sha256': actions.SHIPPED_SHA256[actions.DEFAULT_RUN]}
    custom = {**stock, 'path': '/custom'}
    view = startup_inventory.ifplugd_defaults_view(row, HOST, [stock, custom])
    boot = view['boot']['starts'][0]['action']
    assert boot['run'] == '/custom' and boot['state'] == 'custom_program'
    assert boot['interface'] == 'eth1' and boot['extra_arg'] == 'boot'
    assert boot['failed_action_stops_daemon']
    hot = view['hotplug']['hotplug'][0]['action']
    assert hot['state'] == 'stock_action' and hot['extra_arg'] == 'link'
    assert not hot['failed_action_stops_daemon']
    assert 'events' not in hot and not view['authorizes_response']


def test_action_selection_does_not_infer_missing_targets_or_follow_links():
    project = startup_inventory._ifplugd_action
    assert project('eth0', '-r /custom', {})['state'] == 'unobserved'
    assert project('eth0', '-r /custom', {'/custom': {'kind': 'symlink'}})['state'] == 'unobserved'
    assert project('eth0', '-r /custom', {'/custom': {'kind': 'regular', 'mode': 420, 'sha256': 'a'*64}})['state'] == 'exec_fails'
    assert project('eth0', '-r /*', {})['state'] == 'unresolved'
    assert project('eth0', '-x ' + 'x' * 4096, {})['state'] == 'unresolved'
    assert project('eth0', '--invalid-option', {})['state'] == 'no_start'
    assert project('eth0', '-I -I', {})['failed_action_stops_daemon']


def test_custom_daemon_does_not_inherit_ifplugd_action_semantics():
    row = _row(reduce('INTERFACES="eth0"\nIFPLUGD=/opt/other\n'))
    boot = startup_inventory.ifplugd_defaults_view(row, HOST)['boot']
    assert not boot['complete']
    assert all(start['action']['state'] == 'unresolved' for start in boot['starts'])
