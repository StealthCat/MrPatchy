"""Tests for the effective-unit syslog-ng command line (#1570 increment 9).

The unit fixture is the ``syslog-ng.service`` shipped by Ubuntu 24.04
``syslog-ng-core 4.3.1-2build5`` (``/lib/systemd/system/syslog-ng.service``,
byte for byte). Drop-ins are resolved by ``app.systemd_units.resolve`` exactly
as Startup Files resolves units. The optional tier at the end replays the
refusal rules through ``systemd-analyze verify`` and skips without it.
"""
import os
import shutil
import subprocess
import tempfile

import pytest

from app import syslog_ng_service as ss
from app import systemd_units

DEFAULT, SYSCONFIG = ss.OPTION_FILES
VENDOR = '/usr/lib/systemd/system/syslog-ng.service'
DROPIN_DIR = '/etc/systemd/system/syslog-ng.service.d'

UBUNTU_UNIT = """[Unit]
Description=System Logger Daemon
Documentation=man:syslog-ng(8)
Wants=network.target network-online.target
After=network.target network-online.target

[Service]
Type=notify
ExecStart=/usr/sbin/syslog-ng -F $SYSLOGNG_OPTS
ExecReload=/bin/kill -HUP $MAINPID
EnvironmentFile=-/etc/default/syslog-ng
EnvironmentFile=-/etc/sysconfig/syslog-ng
StandardOutput=journal
StandardError=journal
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""

ABSENT = {DEFAULT: None, SYSCONFIG: None}


def opts(value, path=DEFAULT):
    """One option file whose single SYSLOGNG_OPTS assignment is ``value``."""
    reports = dict(ABSENT)
    reports[path] = {'values': [value], 'error': None}
    return reports


def resolve(*dropins, unit=UBUNTU_UNIT, extra=(), roots=None):
    obs = [{'path': VENDOR, 'kind': 'file', 'text': unit}] if unit is not None else []
    obs += [{'path': f'{DROPIN_DIR}/{i:02d}-test.conf', 'kind': 'file', 'text': text} for i, text in enumerate(dropins)]
    obs += list(extra)
    collected = [root for root, _ in systemd_units.SEARCH_PATHS] if roots is None else roots
    return systemd_units.resolve(obs, collected)


def run(*dropins, reports=ABSENT, **kw):
    return ss.evaluate_unit(resolve(*dropins, **kw), reports)


def kinds(result):
    return [g['kind'] for g in result['gaps']]


def test_packaged_unit_matches_the_option_file_contract():
    for reports in (ABSENT, opts('--no-caps'), opts('--user syslog --group adm', path=SYSCONFIG)):
        result = run(reports=reports)
        baseline = ss.evaluate_reduced(reports)
        for key in ('status', 'argv', 'account', 'cfgfile', 'caps', 'opts', 'opts_source'):
            assert result[key] == baseline[key], key
        assert result['complete'] and result['unit']['packaged_command'] is True
        assert result['unit']['fragment'] == VENDOR and result['unit']['dropins'] == []


def test_dropin_replacing_exec_start_changes_the_account():
    result = run('[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F --user nobody -f /etc/syslog-ng/syslog-ng.conf\n')
    assert result['status'] == 'starts' and result['complete']
    assert result['account'] == {'user': 'nobody', 'group': None, 'source': 'option'}
    assert result['argv'] == ['/usr/sbin/syslog-ng', '-F', '--user', 'nobody', '-f', '/etc/syslog-ng/syslog-ng.conf']
    assert result['unit']['packaged_command'] is False
    assert result['unit']['dropins'] == [f'{DROPIN_DIR}/00-test.conf']


def test_replaced_exec_start_keeps_the_option_variable():
    result = run('[Service]\nExecStart=\nExecStart=-/usr/sbin/syslog-ng -F -e $SYSLOGNG_OPTS\n', reports=opts('--no-caps'))
    assert result['argv'] == ['/usr/sbin/syslog-ng', '-F', '-e', '--no-caps']
    assert result['caps'] == 'disabled' and result['complete']


def test_braced_variable_is_one_word():
    result = run('[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F ${SYSLOGNG_OPTS}\n', reports=opts('--user syslog'))
    # One argument "--user syslog" is not an option syslog-ng knows.
    assert result['status'] == 'rejected' and result['argv'][-1] == '--user syslog'


def test_second_exec_start_without_reset_is_refused():
    result = run('[Service]\nExecStart=/usr/sbin/syslog-ng -F --user nobody\n')
    assert result['status'] == 'not_started' and result['complete']
    assert 'more than one ExecStart=' in result['not_started_reason']
    assert result['account']['user'] is None


def test_exec_start_reset_alone_is_refused():
    result = run('[Service]\nExecStart=\n')
    assert result['status'] == 'not_started' and 'no ExecStart=' in result['not_started_reason']


def test_oneshot_with_two_commands_is_a_gap():
    result = run('[Service]\nType=oneshot\nExecStart=/usr/sbin/syslog-ng -F --user nobody\n')
    assert 'multiple_exec_start' in kinds(result) and result['status'] == 'unresolved' and not result['complete']


def test_masked_unit_does_not_start():
    mask = {'path': '/etc/systemd/system/syslog-ng.service', 'kind': 'symlink', 'target': '/dev/null'}
    result = run(extra=[mask])
    assert result['status'] == 'not_started' and result['unit']['state'] == 'masked' and result['complete']


def test_environment_sets_options_and_environment_files_override_it():
    dropin = '[Service]\nEnvironment=SYSLOGNG_OPTS=--no-caps OTHER=1\n'
    only_env = run(dropin)
    assert only_env['caps'] == 'disabled' and only_env['opts_source'] == 'Environment=' and only_env['complete']
    overridden = run(dropin, reports=opts('--user syslog'))
    assert overridden['caps'] is None and overridden['account']['user'] == 'syslog'
    assert overridden['opts_source'] == DEFAULT


def test_environment_reset_clears_earlier_assignments():
    result = run('[Service]\nEnvironment=SYSLOGNG_OPTS=--no-caps\n', '[Service]\nEnvironment=\n')
    assert result['caps'] is None and result['opts'] is None and result['complete']


def test_quoted_environment_fails_closed():
    result = run('[Service]\nEnvironment="SYSLOG""NG_OPTS=--user nobody"\n')
    assert 'environment_quoting' in kinds(result) and result['status'] == 'unresolved'
    # Quoted lines for other variables are not read and are not a gap.
    assert run('[Service]\nEnvironment="TZ=Etc/UTC"\n')['complete']


def test_environment_file_list_changes():
    reordered = run('[Service]\nEnvironmentFile=\nEnvironmentFile=-/etc/sysconfig/syslog-ng\nEnvironmentFile=-/etc/default/syslog-ng\n',
                    reports={DEFAULT: {'values': ['--user a'], 'error': None}, SYSCONFIG: {'values': ['--user b'], 'error': None}})
    assert reordered['account']['user'] == 'a' and reordered['complete']
    extra = run('[Service]\nEnvironmentFile=-/etc/syslog-ng/env\n')
    assert 'environment_file_not_observed' in kinds(extra) and extra['status'] == 'unresolved'
    glob = run('[Service]\nEnvironmentFile=-/etc/default/syslog-*\n')
    assert 'environment_file_form' in kinds(glob)


def test_required_missing_environment_file_fails_the_start():
    result = run('[Service]\nEnvironmentFile=\nEnvironmentFile=/etc/default/syslog-ng\n')
    assert result['status'] == 'not_started' and 'missing' in result['not_started_reason']


def test_unit_user_runs_the_commands():
    result = run('[Service]\nUser=logger\nGroup=adm\n')
    assert result['account'] == {'user': 'logger', 'group': 'adm', 'source': 'unit'} and result['complete']
    root = run('[Service]\nUser=root\n')
    assert root['account']['source'] == 'package_default'
    both = run('[Service]\nUser=logger\n', reports=opts('--user syslog'))
    assert 'account_combination' in kinds(both) and both['status'] == 'unresolved'
    specifier = run('[Service]\nUser=%u\n')
    assert specifier['account']['user'] == 'root' and specifier['account']['source'] == 'package_default'


@pytest.mark.parametrize('dropin,kind', [
    ('[Service]\nExecStart=\nExecStart=/usr/local/sbin/syslog-ng -F\n', 'exec_program'),
    ('[Service]\nExecStart=\nExecStart=+/usr/sbin/syslog-ng -F\n', 'exec_prefix'),
    ('[Service]\nExecStart=\nExecStart=:/usr/sbin/syslog-ng -F $SYSLOGNG_OPTS\n', 'exec_prefix'),
    ('[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F "--user" nobody\n', 'exec_quoting'),
    ('[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F $OTHER\n', 'exec_variable'),
    ('[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F %H\n', 'unit_incomplete'),
    ('[Service]\nDynamicUser=yes\n', 'dynamic_user'),
    ('[Service]\nRootDirectory=/srv/root\n', 'root_directory'),
])
def test_unmodelled_unit_forms_fail_closed(dropin, kind):
    result = run(dropin)
    assert kind in kinds(result) and not result['complete'] and result['status'] == 'unresolved'


def test_coverage_and_observation_gaps_block():
    assert kinds(ss.evaluate_unit(None, ABSENT)) == ['unit_not_observed']
    partial = run(roots=['/usr/lib/systemd/system'])
    assert 'unit_coverage' in kinds(partial) and partial['status'] == 'unresolved'
    missing = run(unit=None)
    assert 'unit_not_found' in kinds(missing) and missing['status'] == 'unresolved'
    unobserved = run(reports={DEFAULT: None})
    assert 'file_not_observed' in kinds(unobserved) and not unobserved['complete']
    refused = run(reports={DEFAULT: {'values': None, 'error': 'binary'}, SYSCONFIG: None})
    assert 'binary' in kinds(refused) and refused['argv'] is None


def test_gaps_about_other_units_do_not_block():
    timer = {'path': '/etc/systemd/system/orphan.timer', 'kind': 'file', 'text': '[Timer]\nOnCalendar=daily\n'}
    result = run(extra=[timer])
    assert result['complete'], result['gaps']


def test_never_authorizes_and_lists_unit_limitations():
    result = run()
    assert result['origin'] == 'not_assessed' and result['authorizes_response'] is False
    assert not any('unit drop-in' in item for item in result['limitations'])
    assert any('UnsetEnvironment=' in item for item in result['limitations'])


# --- native tier: systemd's own refusal of the drop-in forms -----------------------------------------------

NATIVE_CASES = [
    ('', None),
    ('[Service]\nExecStart=/usr/sbin/syslog-ng -u x\n', 'more than one ExecStart='),
    ('[Service]\nExecStart=\n', 'no ExecStart='),
    ('[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F -u x\n', None),
    ('[Service]\nType=oneshot\nExecStart=/usr/sbin/syslog-ng -u x\n', None),
]


@pytest.mark.skipif(shutil.which('systemd-analyze') is None, reason='systemd-analyze is not installed')
@pytest.mark.parametrize('dropin,refusal', NATIVE_CASES)
def test_refusals_match_systemd_analyze(dropin, refusal):
    with tempfile.TemporaryDirectory() as root:
        unit_dir = os.path.join(root, 'usr/lib/systemd/system')
        os.makedirs(unit_dir)
        os.makedirs(os.path.join(root, DROPIN_DIR.lstrip('/')))
        os.makedirs(os.path.join(root, 'usr/sbin'))
        with open(os.path.join(root, 'usr/sbin/syslog-ng'), 'w') as fh:
            fh.write('#!/bin/sh\n')
        os.chmod(os.path.join(root, 'usr/sbin/syslog-ng'), 0o700)
        with open(os.path.join(unit_dir, 'syslog-ng.service'), 'w') as fh:
            fh.write(UBUNTU_UNIT)
        with open(os.path.join(root, DROPIN_DIR.lstrip('/'), '00-test.conf'), 'w') as fh:
            fh.write(dropin)
        out = subprocess.run(['systemd-analyze', 'verify', f'--root={root}', os.path.join(unit_dir, 'syslog-ng.service')],
                             capture_output=True, text=True, timeout=60)
    refused = 'Refusing' in out.stderr
    assert refused == (refusal is not None), out.stderr
    result = run(dropin) if dropin else run()
    assert (result['status'] == 'not_started') == refused
    if refusal:
        assert refusal in out.stderr and refusal in result['not_started_reason']
