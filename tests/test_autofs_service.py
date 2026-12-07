"""Tests for the autofs service command-line contract (#1375 increment 11).

The unit fixture is the ``autofs.service`` shipped by Ubuntu 24.04
``autofs 5.1.9-1ubuntu4.1`` (``/usr/lib/systemd/system/autofs.service``, byte
for byte). Drop-ins are resolved by ``app.systemd_units.resolve`` exactly as
Startup Files resolves units. The native tier compiles a small C program that
calls glibc's own ``getopt_long`` with automount's option string and table and
compares it with the contract's parser; it skips without a C compiler.
"""
import itertools
import os
import random
import shutil
import subprocess
import tempfile

import pytest

from app import autofs_service as af
from app import systemd_units

DEFAULT, SYSCONFIG = af.ENVIRONMENT_FILES
VENDOR = '/usr/lib/systemd/system/autofs.service'
DROPIN_DIR = '/etc/systemd/system/autofs.service.d'

UBUNTU_UNIT = """[Unit]
Description=Automounts filesystems on demand
After=network.target ypbind.service sssd.service network-online.target remote-fs.target
Wants=network-online.target nfs-client.target
Documentation=man:autofs(8)

[Service]
Type=forking
PIDFile=/run/autofs.pid
EnvironmentFile=-/etc/default/autofs
ExecStart=/usr/sbin/automount $OPTIONS --pid-file /var/run/autofs.pid
ExecReload=/bin/kill -HUP $MAINPID
TimeoutSec=180

[Install]
WantedBy=multi-user.target
"""

ABSENT = {DEFAULT: None, SYSCONFIG: None}


def opts(*values, path=DEFAULT):
    reports = dict(ABSENT)
    reports[path] = {'values': list(values), 'error': None}
    return reports


def resolve(*dropins, unit=UBUNTU_UNIT, extra=(), roots=None):
    obs = [{'path': VENDOR, 'kind': 'file', 'text': unit}] if unit is not None else []
    obs += [{'path': f'{DROPIN_DIR}/{i:02d}-test.conf', 'kind': 'file', 'text': text} for i, text in enumerate(dropins)]
    obs += list(extra)
    collected = [root for root, _ in systemd_units.SEARCH_PATHS] if roots is None else roots
    return systemd_units.resolve(obs, collected)


def run(*dropins, reports=ABSENT, **kw):
    return af.evaluate_unit(resolve(*dropins, **kw), reports)


def kinds(result):
    return [g['kind'] for g in result['gaps']]


def parse(*args):
    gaps = af._Gaps()
    out = af.parse_arguments(list(args), gaps)
    out['gaps'] = [g['kind'] for g in gaps.items]
    return out


# --- packaged unit --------------------------------------------------------------------------------------------

def test_packaged_unit_without_options_reads_the_configured_master_map():
    result = run()
    assert result['status'] == 'starts' and result['complete'], result['gaps']
    assert result['argv'] == ['/usr/sbin/automount', '--pid-file', '/var/run/autofs.pid']
    assert result['master_map'] == {'name': None, 'source': 'configuration'}
    assert result['pid_file'] == '/var/run/autofs.pid'
    assert result['unit']['packaged_command'] is True and result['unit']['fragment'] == VENDOR
    assert result['origin'] == 'not_assessed' and result['authorizes_response'] is False


def test_packaged_options_set_flags_without_changing_the_master_map():
    result = run(reports=opts('--timeout=300 -v -O soft'))
    assert result['status'] == 'starts' and result['complete']
    assert result['master_map'] == {'name': None, 'source': 'configuration'}
    assert result['global_options'] == 'soft' and result['opts_source'] == DEFAULT


def test_last_options_assignment_wins():
    result = run(reports=opts('-v', '-d'))
    assert result['opts'] == '-d' and result['argv'][1] == '-d'


def test_options_naming_a_master_map_stops_option_parsing():
    # REQUIRE_ORDER: the map name stops getopt, so the unit's own --pid-file is left as extra arguments.
    result = run(reports=opts('/etc/auto.custom'))
    assert result['argv'] == ['/usr/sbin/automount', '/etc/auto.custom', '--pid-file', '/var/run/autofs.pid']
    assert result['master_map'] == {'name': '/etc/auto.custom', 'source': 'command_line'}
    assert result['pid_file'] is None
    assert kinds(result) == ['extra_arguments'] and result['status'] == 'unresolved' and not result['complete']


def test_dropin_override_names_the_master_map():
    result = run('[Service]\nExecStart=\nExecStart=/usr/sbin/automount --pid-file /run/autofs.pid auto.site\n')
    assert result['status'] == 'starts' and result['complete'], result['gaps']
    assert result['master_map'] == {'name': 'auto.site', 'source': 'command_line'}
    assert result['unit']['packaged_command'] is False
    assert result['unit']['dropins'] == [f'{DROPIN_DIR}/00-test.conf']


def test_environment_sets_options_and_environment_files_override_it():
    env = run('[Service]\nEnvironment=OPTIONS=-v\n')
    assert env['opts'] == '-v' and env['opts_source'] == 'Environment=' and env['complete']
    both = run('[Service]\nEnvironment=OPTIONS=-v\n', reports=opts('-d'))
    assert both['opts'] == '-d' and both['opts_source'] == DEFAULT


def test_braced_variable_is_one_word():
    result = run('[Service]\nExecStart=\nExecStart=/usr/sbin/automount ${OPTIONS}\n', reports=opts('-v -f'))
    assert result['argv'] == ['/usr/sbin/automount', '-v -f'] and result['status'] == 'rejected'


def test_exit_modes():
    for value, reason in (('-m', 'dumps'), ('--dumpmaps', 'dumps'), ('-U', 'cleans up'), ('-V', 'version'),
                          ('--help', 'usage'), ('-h /etc/auto.other', 'usage')):
        result = run(reports=opts(value))
        assert result['status'] == 'exits' and reason in result['exit_reason'], value
        assert result['master_map'] is None and result['complete'], value


def test_rejected_command_lines():
    for value in ('--bogus', '-x', '--verbose=1', '--d', '-t abc', '--timeout=', '--force-exi=1'):
        result = run(reports=opts(value))
        assert result['status'] == 'rejected' and result['master_map'] is None, (value, result)
        assert result['complete'], value


def test_masked_and_refused_units_do_not_start():
    masked = run(extra=[{'path': '/etc/systemd/system/autofs.service', 'kind': 'symlink', 'target': '/dev/null'}])
    assert masked['status'] == 'not_started' and 'masked' in masked['not_started_reason']
    assert run('[Service]\nExecStart=\n')['status'] == 'not_started'
    two = run('[Service]\nExecStart=/usr/sbin/automount -v\n')
    assert two['status'] == 'not_started' and 'more than one' in two['not_started_reason']
    required = run('[Service]\nEnvironmentFile=\nEnvironmentFile=/etc/default/autofs\n')
    assert required['status'] == 'not_started' and 'no "-" prefix' in required['not_started_reason']


@pytest.mark.parametrize('dropin,reports,kind', [
    ('[Service]\nExecStart=\nExecStart=/usr/local/sbin/automount\n', ABSENT, 'exec_program'),
    ('[Service]\nExecStart=\nExecStart=+/usr/sbin/automount\n', ABSENT, 'exec_prefix'),
    ('[Service]\nExecStart=\nExecStart=/usr/sbin/automount "auto.x"\n', ABSENT, 'exec_quoting'),
    ('[Service]\nExecStart=\nExecStart=/usr/sbin/automount $MAP\n', ABSENT, 'exec_variable'),
    ('[Service]\nEnvironment="OPTIONS=-v auto.x"\n', ABSENT, 'environment_quoting'),
    ('', opts('-v "auto.x"'), 'opts_quoting'),
    ('[Service]\nEnvironmentFile=-/etc/autofs.env\n', ABSENT, 'environment_file_not_observed'),
    ('[Service]\nEnvironmentFile=-/etc/default/*\n', ABSENT, 'environment_file_form'),
    ('[Service]\nUser=nobody\n', ABSENT, 'unit_account'),
    ('[Service]\nDynamicUser=yes\n', ABSENT, 'dynamic_user'),
    ('[Service]\nRootDirectory=/srv/root\n', ABSENT, 'root_directory'),
    ('[Service]\nType=oneshot\nExecStart=/usr/sbin/automount -v\n', ABSENT, 'multiple_exec_start'),
    ('', opts('-D HOST=x'), 'macro_definition'),
    ('', opts('-l debug /home'), 'log_priority_mode'),
    ('', opts('-t 0x10'), 'option_value_unverified'),
    ('', opts('--timeout=-1'), 'option_value_unverified'),
])
def test_unmodelled_forms_fail_closed(dropin, reports, kind):
    result = run(*([dropin] if dropin else []), reports=reports)
    assert kind in kinds(result) and not result['complete'] and result['status'] == 'unresolved', kinds(result)


def test_root_account_is_not_a_gap():
    assert run('[Service]\nUser=root\nGroup=0\n')['complete']


def test_coverage_and_observation_gaps_block():
    assert kinds(af.evaluate_unit(None, ABSENT)) == ['unit_not_observed']
    partial = run(roots=['/usr/lib/systemd/system'])
    assert 'unit_coverage' in kinds(partial) and partial['status'] == 'unresolved'
    missing = run(unit=None)
    assert 'unit_not_found' in kinds(missing) and missing['status'] == 'unresolved'
    unobserved = run(reports={})
    assert 'file_not_observed' in kinds(unobserved) and not unobserved['complete']
    refused = run(reports={DEFAULT: {'values': None, 'error': 'not_utf8'}})
    assert 'invalid_utf8' in kinds(refused) and refused['argv'] is None and refused['master_map'] is None


def test_gaps_about_other_units_do_not_block():
    timer = {'path': '/etc/systemd/system/orphan.timer', 'kind': 'file', 'text': '[Timer]\nOnCalendar=daily\n'}
    assert run(extra=[timer])['complete']


def test_sysconfig_file_counts_only_when_the_unit_reads_it():
    ignored = run(reports=opts('/etc/auto.rpm', path=SYSCONFIG))
    assert ignored['master_map'] == {'name': None, 'source': 'configuration'} and ignored['complete']
    rpm = run('[Service]\nEnvironmentFile=\nEnvironmentFile=-/etc/sysconfig/autofs\n',
              reports=opts('-v auto.rpm', path=SYSCONFIG))
    assert rpm['master_map'] == {'name': 'auto.rpm', 'source': 'command_line'} and rpm['opts_source'] == SYSCONFIG


# --- argument parser ------------------------------------------------------------------------------------------

def test_parser_reads_master_map_after_options():
    assert parse('-v', '--timeout', '60', '/etc/auto.x')['master_map'] == '/etc/auto.x'
    assert parse('--', '-v')['master_map'] == '-v'
    assert parse('-')['master_map'] == '-'
    # -d takes only an attached optional argument; a separate word is the master map.
    assert parse('-d', '3')['master_map'] == '3'
    assert parse('--debug', 'auto.x')['master_map'] == 'auto.x'
    assert parse('--debug=3')['master_map'] is None
    # A required argument may start with '-'.
    assert parse('-p', '-v')['pid_file'] == '-v' and parse('-p', '-v')['master_map'] is None


def test_parser_abbreviations():
    assert parse('--pid', '/run/x')['pid_file'] == '/run/x'
    assert parse('--force')['status'] == 'starts'  # an exact name wins over the longer force-exit
    assert parse('--forc')['status'] == 'rejected'  # force and force-exit
    assert parse('--force-e')['status'] == 'exits'
    assert parse('--fo')['status'] == 'rejected'  # foreground, force, force-exit
    assert parse('--h')['status'] == 'exits'


def test_immediate_exit_precedes_a_later_error_but_not_an_earlier_one():
    assert parse('-V', '--bogus')['status'] == 'exits'
    assert parse('--bogus', '-V')['status'] == 'rejected'
    assert parse('-m', '--bogus')['status'] == 'rejected'


def test_numeric_values():
    assert parse('-t', '600')['status'] == 'starts' and parse('-t', '600')['gaps'] == []
    assert parse('-tabc')['status'] == 'rejected'
    assert parse('--master-wait=')['status'] == 'rejected'
    assert parse('-n', ' 5')['gaps'] == ['option_value_unverified']


def test_first_global_options_value_wins():
    assert parse('-O', 'a', '-O', 'b')['global_options'] == 'a'


# --- native tier: glibc getopt_long over automount's own table -------------------------------------------------

ORACLE = r'''
#include <getopt.h>
#include <stdio.h>
static struct option long_options[] = {
%s
    {0, 0, 0, 0}
};
int main(int argc, char **argv) {
    int opt;
    opterr = 0;
    while ((opt = getopt_long(argc, argv, "%s", long_options, NULL)) != EOF) {
        if (opt == '?' || opt == ':') { printf("ERR\n"); return 0; }
        if (optarg) printf("%%c=%%s\n", opt, optarg); else printf("%%c\n", opt);
        if (opt == 'h' || opt == 'V') { printf("STOP\n"); return 0; }
    }
    for (int i = optind; i < argc; i++) printf("ARG %%s\n", argv[i]);
    return 0;
}
'''

TOKENS = [
    '-h', '-v', '-vf', '-p', '/run/x', '--pid-file', '--pid-file=/x', '--pid', '--d', '--de', '--debug', '--debug=3',
    '-d', '-d3', '--force', '--forc', '--force-exit', '--f', '--fo', '--', '-', 'auto.x', '/etc/auto.y', '-t', '10',
    '-t10', '--timeout=5', '-x', '--bogus', '--verbose=1', '-:', '-+', '-Dx=y', '-D', '--define', '-O', 'opt', '-mV',
    '-Cp', '-pq', '--=x', '--master-wait', '--h', '-W', '--help=x', '-l', 'debug', '--version', '-SrF', '-dv',
    '--dumpmaps', '--neg', '--positive-timeout=1', '-P', '-M5', '--set', '--global-options=ro', '-U',
]


def _expected(args):
    out = af.getopt(args)
    lines = [f'{val}={arg}' if arg is not None else val for val, arg in out['options']]
    if out['error'] is not None:
        return lines + ['ERR']
    if out['options'] and out['options'][-1][0] in af.IMMEDIATE_EXITS:
        return lines + ['STOP']
    return lines + [f'ARG {a}' for a in args[out['optind']:]]


@pytest.fixture(scope='module')
def oracle():
    cc = shutil.which('cc') or shutil.which('gcc')
    if cc is None:
        pytest.skip('no C compiler')
    table = '\n'.join(f'    {{"{name}", {has_arg}, 0, \'{val}\'}},' for name, has_arg, val in af.LONG_OPTIONS)
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, 'oracle.c')
        exe = os.path.join(tmp, 'oracle')
        with open(src, 'w') as fh:
            fh.write(ORACLE % (table, af.SHORT_OPTIONS))
        subprocess.run([cc, '-O0', '-o', exe, src], check=True, capture_output=True)
        os.chmod(exe, 0o700)

        def call(args):
            env = {k: v for k, v in os.environ.items() if k != 'POSIXLY_CORRECT'}
            out = subprocess.run([exe, *args], capture_output=True, text=True, check=True, env=env)
            return out.stdout.splitlines()
        yield call


def test_single_tokens_match_glibc(oracle):
    for token in TOKENS:
        for args in ([token], [token, 'auto.z'], [token, '-v', 'auto.z']):
            assert _expected(args) == oracle(args), args


def test_token_pairs_match_glibc(oracle):
    for a, b in itertools.product(TOKENS[:30], repeat=2):
        args = [a, b, 'tail']
        assert _expected(args) == oracle(args), args


def test_random_command_lines_match_glibc(oracle):
    rng = random.Random(1375)
    for _ in range(400):
        args = [rng.choice(TOKENS) for _ in range(rng.randint(0, 7))]
        assert _expected(args) == oracle(args), args
