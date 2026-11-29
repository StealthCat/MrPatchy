"""Tests for the pure ISC dhcpd command-line contract (#1593, increment 4).

Tests marked "native" reproduce runs of isc-dhcp-server 4.4.3-P1-4ubuntu2 on Ubuntu 24.04
(``/bin/sh`` is dash 0.5.12). dhcpd ran as root under the unit's exact shell command with
``INTERFACESv4`` exported, ``timeout 4`` and a per-run ``-pf``/``-lf``::

    /bin/sh -ec 'CONFIG_FILE=a.conf; exec dhcpd -user dhcpd -group dhcpd -f -4 -pf P -lf L
                 -cf $CONFIG_FILE $INTERFACESv4'

``a.conf`` and ``b.conf`` each held one global ``execute("/usr/bin/touch", "<marker>")``,
so a marker shows which file dhcpd read and that its global scope ran (owner root).
"""
from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app import dhcpd_command_line as dc
from app import dhcpd_execute as dx

LTSP_ABSENT = {'state': 'absent'}


def run(text: str, *, ltsp=LTSP_ABSENT, family: int = 4):
    return dc.assess_command_line({'state': 'regular', 'text': text}, ltsp_config=ltsp, family=family)


def codes(result):
    return [g['code'] for g in result['gaps']]


def test_packaged_defaults_file_keeps_the_unit_account_and_config():
    text = ('# Defaults for isc-dhcp-server (sourced by /etc/init.d/isc-dhcp-server)\n'
            '#DHCPDv4_CONF=/etc/dhcp/dhcpd.conf\n#OPTIONS=""\n'
            'INTERFACESv4=""\nINTERFACESv6=""\n')
    result = run(text)
    assert result['complete'] is True and result['gaps'] == []
    assert result['unit_starts'] and result['reads_config'] and result['serves_packets']
    assert result['argv'] == ['dhcpd', '-user', 'dhcpd', '-group', 'dhcpd', '-f', '-4', '-pf',
                              '/run/dhcp-server/dhcpd.pid', '-cf', '/etc/dhcp/dhcpd.conf']
    assert result['config_path'] == '/etc/dhcp/dhcpd.conf'
    assert result['process_user']['user'] == 'dhcpd' and result['process_user']['group'] == 'dhcpd'
    assert result['interfaces'] == [] and result['ignored_variables'] == ['INTERFACESv6']
    assert result['origin'] == 'not_assessed' and result['authorizes_response'] is False


def test_native_interfaces_are_appended_after_the_unit_arguments():
    # native: INTERFACESv4="eth0" -> a.conf read, marker owned by root (global startup run).
    result = run('INTERFACESv4="eth0 eth1"\n')
    assert result['interfaces'] == ['eth0', 'eth1'] and result['argv'][-2:] == ['eth0', 'eth1']
    assert result['complete'] is True


def test_native_later_cf_replaces_the_unit_configuration():
    # native: "eth0 -cf b.conf" -> only b.conf's marker; "-cf b.conf -cf a.conf -t" -> a.conf.
    assert run('INTERFACESv4="eth0 -cf b.conf"\n')['config_path'] == '/b.conf'
    assert run("INTERFACESv4='-cf /srv/b.conf -cf /srv/a.conf'\n")['config_path'] == '/srv/a.conf'


def test_native_later_user_keeps_dhcpd_running_as_root():
    # native: "-user root -t" -> a.conf read, marker owned by root.
    result = run('INTERFACESv4="eth0 -user root"\n')
    assert result['process_user']['user'] == 'root' and result['process_user']['group'] == 'dhcpd'
    assert dx.process_user(result['argv'])['user'] == 'root'
    assert result['process_user']['runs_only_if_accounts_exist'] is True


@pytest.mark.parametrize('word', ['-t', '-T'])
def test_native_config_test_reads_config_but_never_serves(word):
    # native: "-t" and "-T" -> rc=0, a.conf's global execute ran as root, then dhcpd exited.
    result = run('INTERFACESv4=%s\n' % word)
    assert result['reads_config'] is True and result['serves_packets'] is False and result['config_test'] is True


@pytest.mark.parametrize('words,reason', [
    ('-user nosuchuser', None),               # native: "no such user" after argument parsing, no marker
    ('-6', 'both_address_families'),          # native: "cannot run in both IPv4 and IPv6", no marker
    ('--version', 'version_or_help'),         # native: rc=0, no marker
    ('-h', 'version_or_help'),                # native: usage, rc=0, no marker
    ('-cf --help', 'version_or_help'),        # first pass sees --help even as an option value
    ('-x', 'unknown_option'),                 # native: "Unknown command -x", no marker
    ('-4o6 1', 'unknown_option'),             # native: no DHCP4o6 in this build
    ('-cf', 'missing_option_value'),          # native: usage, no marker
    ('aaaaaaaaaaaaaaaa', 'interface_name_too_long'),  # native: "(is 16)", no marker
])
def test_native_stops_before_reading_the_configuration(words, reason):
    result = run('INTERFACESv4="%s"\n' % words)
    if reason is None:
        # The account lookup is not observed: the result says the run depends on it.
        assert result['reads_config'] is True and result['process_user']['user'] == 'nosuchuser'
        assert result['process_user']['runs_only_if_accounts_exist'] is True
        return
    assert result['reads_config'] is False and result['serves_packets'] is False
    assert result['stop_reason'] == reason and result['complete'] is True


def test_native_fifteen_byte_interface_is_accepted():
    # native: "aaaaaaaaaaaaaaa -t" -> marker.
    assert run('INTERFACESv4="aaaaaaaaaaaaaaa"\n')['interfaces'] == ['aaaaaaaaaaaaaaa']


def test_native_chroot_keeps_startup_run_and_is_a_blocking_gap():
    # native: "-chroot /nonexist -t" -> marker (global scope ran as root), then rc=1.
    result = run('INTERFACESv4="-chroot /var/lib/dhcp-jail"\n')
    assert result['reads_config'] is True and result['chroot'] == '/var/lib/dhcp-jail'
    assert 'chroot' in codes(result) and result['complete'] is False


def test_native_trace_playback_is_not_modelled():
    # native: "-play /nofile" -> rc=0, no marker.
    result = run('INTERFACESv4="-play /tmp/trace"\n')
    assert result['reads_config'] is None and 'trace_playback' in codes(result) and not result['complete']


def test_pathname_expansion_is_a_blocking_gap():
    # native: dash expands an unquoted e* against / (the unit's working directory) to "etc".
    result = run('INTERFACESv4="e*"\n')
    assert result['argv'] is None and codes(result) == ['pathname_expansion'] and not result['complete']


def test_defaults_file_absence_skips_the_unit():
    result = dc.assess_command_line({'state': 'absent'})
    assert result['unit_starts'] is False and result['reads_config'] is False
    assert result['stop_reason'] == 'defaults_absent' and result['complete'] is True


@pytest.mark.parametrize('observation,code', [
    (None, 'defaults_not_observed'),
    ({'state': 'unknown'}, 'defaults_state_unknown'),
    ({'state': 'bogus'}, 'defaults_state_unknown'),
    ({'state': 'unreadable'}, 'defaults_unreadable'),
    ({'state': 'regular'}, 'defaults_unparsed'),
    ({'state': 'regular', 'text': 'x' * (dc.MAX_TEXT + 1)}, 'defaults_over_limit'),
])
def test_unobserved_defaults_are_blocking(observation, code):
    result = dc.assess_command_line(observation)
    assert codes(result) == [code] and result['complete'] is False and result['argv'] is None


@pytest.mark.parametrize('text', [
    'INTERFACESv4="eth0\\\n eth1"\n', 'INTERFACESv4=$IF\n', 'INTERFACESv4="a"b"\n',
    'INTERFACESv4=\'eth0" \n', 'export INTERFACESv4=eth0\n', 'INTERFACESv4 = eth0\n',
    'INTERFACESv4=eth0\x00\n', 'OPTIONS="-d \\"x\\""\n', 'INTERFACESv4="\n',
])
def test_lines_this_contract_does_not_read_are_unparsed(text):
    result = run(text)
    assert codes(result) == ['defaults_unparsed'] and result['argv'] is None and not result['complete']


def test_options_is_ignored_by_the_unit_and_last_assignment_wins():
    result = run('OPTIONS="-user root"\nINTERFACESv4="eth0"\n; comment\nINTERFACESv4="eth1"\n')
    assert result['interfaces'] == ['eth1'] and result['process_user']['user'] == 'dhcpd'
    assert result['ignored_variables'] == ['OPTIONS']


def test_path_and_loader_variables_are_blocking_gaps():
    result = run('PATH=/opt/evil:/usr/sbin:/usr/bin\nLD_PRELOAD=/opt/x.so\nINTERFACESv4=eth0\n')
    assert codes(result) == ['path_variable_set', 'loader_variable_set'] and not result['complete']
    assert result['argv'] is not None and result['ignored_variables'] == []


@pytest.mark.parametrize('name', ['BASH_ENV', 'GCONV_PATH', 'PERL5OPT', 'PYTHONPATH', 'NODE_OPTIONS',
                                  'ENV', 'PATH_DHCPD_CONF', 'SOMETHING_NEW'])
def test_any_variable_outside_the_inert_list_is_a_blocking_gap(name):
    # Review of a21f30f: EnvironmentFile= exports every assignment to dhcpd and its root execute() children.
    result = run('INTERFACESv4=eth0\n%s=/tmp/x\n' % name)
    assert codes(result) == ['environment_variable_set'] and not result['complete']
    assert name in result['gaps'][0]['detail'] and name not in result['ignored_variables']
    assert result['argv'] is not None


def test_packaged_sysv_variables_are_inert():
    result = run('INTERFACESv4=eth0\nINTERFACESv6=\nOPTIONS=\nDHCPDv4_CONF=/etc/dhcp/dhcpd.conf\n'
                 'DHCPDv4_PID=/var/run/dhcpd.pid\nDHCPDv6_CONF=/etc/dhcp/dhcpd6.conf\nDHCPDv6_PID=/var/run/d6.pid\n')
    assert result['complete'] is True and codes(result) == []
    assert result['ignored_variables'] == ['DHCPDv4_CONF', 'DHCPDv4_PID', 'DHCPDv6_CONF', 'DHCPDv6_PID',
                                           'INTERFACESv6', 'OPTIONS']


def test_text_limit_counts_utf8_bytes():
    text = 'OPTIONS="' + '\u00e9' * (dc.MAX_TEXT // 2) + '"\n'
    assert len(text) <= dc.MAX_TEXT
    assert codes(run(text)) == ['defaults_over_limit']


def test_ltsp_configuration_replaces_the_default_and_unobserved_is_blocking():
    assert run('INTERFACESv4=eth0\n', ltsp={'state': 'regular'})['config_path'] == '/etc/ltsp/dhcpd.conf'
    result = run('INTERFACESv4=eth0\n', ltsp=None)
    assert result['config_path'] == '/etc/dhcp/dhcpd.conf' and codes(result) == ['ltsp_config_not_observed']
    assert result['complete'] is False


def test_dhcpv6_unit_uses_its_own_variable_family_and_files():
    result = run('INTERFACESv4="-user root"\nINTERFACESv6="eth0"\n', family=6)
    assert result['unit'] == 'isc-dhcp-server6.service' and result['config_path'] == '/etc/dhcp/dhcpd6.conf'
    assert result['process_user']['user'] == 'dhcpd' and result['interfaces'] == ['eth0']
    assert run('INTERFACESv6="-4"\n', family=6)['stop_reason'] == 'both_address_families'
    with pytest.raises(ValueError):
        dc.assess_command_line(None, family=5)


def test_too_many_words_is_blocking():
    result = run('INTERFACESv4="%s"\n' % ' '.join(['e%d' % i for i in range(dc.MAX_WORDS + 1)]))
    assert codes(result) == ['too_many_words'] and result['argv'] is None


def test_module_is_pure():
    tree = ast.parse(Path(dc.__file__).read_text())
    imported = {a.name.split('.')[0] for n in ast.walk(tree) if isinstance(n, (ast.Import, ast.ImportFrom))
                for a in n.names} | {n.module.split('.')[0] for n in ast.walk(tree)
                                     if isinstance(n, ast.ImportFrom) and n.module}
    assert imported <= {'__future__', 're', 'typing', 'annotations', 'Any'}
    assert 'open(' not in Path(dc.__file__).read_text()
