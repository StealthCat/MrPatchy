"""Tests for the pure syslog-ng service command-line contract (#1570).

Fixtures come from Ubuntu 24.04 ``syslog-ng-core 4.3.1-2build5`` (its
``/etc/default/syslog-ng``, its ``syslog-ng.service`` and the option table that
``syslog-ng --help-all`` prints). The differential tier at the end compares
the environment-file grammar and the ``$SYSLOGNG_OPTS`` expansion with
systemd's own ``load_env_file`` and ``replace_env_argv`` from
``libsystemd-shared-255.so`` and skips when that library is absent.
"""
import ctypes
import os
import random
import tempfile

import pytest

from app import syslog_ng_service as ss

DEFAULT = ss.OPTION_FILES[0]
SYSCONFIG = ss.OPTION_FILES[1]

# Packaged Ubuntu 24.04 /etc/default/syslog-ng (byte for byte, trailing space included).
UBUNTU_DEFAULT = """# If a variable is not set here, then the corresponding
# parameter will not be changed.
# If a variables is set, then every invocation of
# syslog-ng's init script will set them using dmesg.

# log level of messages which should go to console
# see syslog(3) for details
#
#CONSOLE_LOG_LEVEL=1

# Command line options to syslog-ng
#SYSLOGNG_OPTS="--no-caps"
"""


def run(default=None, sysconfig=None, observed=ss.OPTION_FILES):
    files = {}
    if DEFAULT in observed:
        files[DEFAULT] = default
    if SYSCONFIG in observed:
        files[SYSCONFIG] = sysconfig
    return ss.evaluate(files)


def kinds(result):
    return [g['kind'] for g in result['gaps']]


def test_packaged_default_starts_as_root_with_the_default_configuration():
    r = run(UBUNTU_DEFAULT)
    assert r['argv'] == ['/usr/sbin/syslog-ng', '-F']
    assert r['opts'] is None and r['opts_source'] is None
    assert r['status'] == 'starts' and r['complete'] is True and r['gaps'] == []
    assert r['account'] == {'user': 'root', 'group': None, 'source': 'package_default'}
    assert r['cfgfile'] == ss.DEFAULT_CONFIG
    assert r['origin'] == 'not_assessed' and r['authorizes_response'] is False
    assert r['limitations']


def test_both_files_absent_is_complete():
    r = run(None, None)
    assert r['status'] == 'starts' and r['complete'] is True and r['account']['user'] == 'root'


def test_uncommented_example_disables_caps():
    r = run(UBUNTU_DEFAULT.replace('#SYSLOGNG_OPTS', 'SYSLOGNG_OPTS'))
    assert r['opts'] == '--no-caps' and r['opts_source'] == DEFAULT
    assert r['argv'] == ['/usr/sbin/syslog-ng', '-F', '--no-caps']
    assert r['caps'] == 'disabled' and r['complete'] is True


def test_user_and_group_set_the_account():
    r = run('SYSLOGNG_OPTS="--user syslog -g adm"\n')
    assert r['account'] == {'user': 'syslog', 'group': 'adm', 'source': 'option'}
    assert r['status'] == 'starts' and r['complete'] is True
    r = run("SYSLOGNG_OPTS='--user=logger'\n")
    assert r['account']['user'] == 'logger'


def test_sysconfig_overrides_default_and_last_assignment_wins():
    r = run('SYSLOGNG_OPTS="-u a"\n', 'SYSLOGNG_OPTS="-u b"\nSYSLOGNG_OPTS="-u c"\n')
    assert r['account']['user'] == 'c' and r['opts_source'] == SYSCONFIG
    r = run('SYSLOGNG_OPTS="-u a"\n', '# nothing\nOTHER=1\n')
    assert r['account']['user'] == 'a' and r['opts_source'] == DEFAULT


def test_repeated_option_last_wins():
    assert run('SYSLOGNG_OPTS="-u a --user b"\n')['account']['user'] == 'b'


def test_empty_value_resets_to_no_words():
    r = run('SYSLOGNG_OPTS="-u a"\n', 'SYSLOGNG_OPTS=\n')
    assert r['opts'] == '' and r['argv'] == ['/usr/sbin/syslog-ng', '-F'] and r['account']['user'] == 'root'


def test_export_prefix_does_not_set_the_variable():
    r = run('export SYSLOGNG_OPTS="-u a"\n')
    assert r['opts'] is None and r['account']['user'] == 'root'


def test_escaped_newline_ends_a_comment_since_systemd_254():
    r = run('# note \\\nSYSLOGNG_OPTS=-u bob\n')
    assert r['account']['user'] == 'bob'


def test_unobserved_file_is_a_blocking_gap():
    r = run(observed=(DEFAULT,))
    assert 'file_not_observed' in kinds(r) and r['complete'] is False and r['status'] == 'unresolved'


def test_unknown_option_rejects():
    r = run('SYSLOGNG_OPTS="--bogus"\n')
    assert r['status'] == 'rejected' and r['reject_reason'] == 'unknown option --bogus' and r['complete'] is True
    assert run('SYSLOGNG_OPTS="-Z"\n')['status'] == 'rejected'


def test_missing_value_rejects():
    r = run('SYSLOGNG_OPTS="--no-caps -u"\n')
    assert r['status'] == 'rejected' and r['reject_reason'] == 'missing value for -u'


@pytest.mark.parametrize('opt,reason', [
    ('-s', 'only parses the configuration and exits'), ('--syntax-only', 'only parses the configuration and exits'),
    ('-V', 'prints its version and exits'), ('--help-all', 'prints help and exits'),
    ('--config-id', 'prints the configuration ID and exits'), ('--module-registry', 'prints module information and exits'),
    ('--preprocess-into /tmp/x', 'writes the preprocessed configuration and exits'),
])
def test_exit_modes(opt, reason):
    r = run(f'SYSLOGNG_OPTS="{opt}"\n')
    assert r['status'] == 'exits' and r['exit_reason'] == reason and r['complete'] is True


def test_alternate_and_relative_cfgfile_are_gaps():
    r = run('SYSLOGNG_OPTS="-f /etc/syslog-ng/other.conf"\n')
    assert r['cfgfile'] == '/etc/syslog-ng/other.conf' and 'alternate_config' in kinds(r) and r['complete'] is False
    assert r['status'] == 'starts'
    assert 'relative_config' in kinds(run('SYSLOGNG_OPTS="--cfgfile=x.conf"\n'))
    assert run(f'SYSLOGNG_OPTS="-f {ss.DEFAULT_CONFIG}"\n')['complete'] is True


def test_chroot_and_module_path_are_gaps():
    r = run('SYSLOGNG_OPTS="-C /srv/jail --module-path=/opt/mods"\n')
    assert r['chroot'] == '/srv/jail' and r['module_path'] == '/opt/mods'
    assert {'chroot', 'module_path'} <= set(kinds(r)) and r['complete'] is False


def test_caps_value_is_kept():
    assert run('SYSLOGNG_OPTS="--caps cap_net_bind_service=ep"\n')['caps'] == 'cap_net_bind_service=ep'


def test_short_flag_group_is_read_but_a_group_with_a_value_is_a_gap():
    r = run('SYSLOGNG_OPTS="-Fde"\n')
    assert r['status'] == 'starts' and r['complete'] is True
    r = run('SYSLOGNG_OPTS="-Fu root"\n')
    assert 'option_form' in kinds(r) and r['status'] == 'unresolved'
    assert 'option_form' in kinds(run('SYSLOGNG_OPTS="-uroot"\n'))


@pytest.mark.parametrize('opts,kind', [
    ('--no-caps=yes', 'option_form'), ('-u -d', 'option_form'), ('extra', 'positional_argument'),
    ('-- -u x', 'positional_argument'), ('--worker-threads 4', 'option_value_unverified'),
    ('--fd-limit 4096', 'option_value_unverified'), ('-L debug', 'option_value_unverified'),
])
def test_unmodelled_forms_fail_closed(opts, kind):
    r = run(f'SYSLOGNG_OPTS="{opts}"\n')
    assert kind in kinds(r) and r['complete'] is False


@pytest.mark.parametrize('value', ['"-u \\"a b\\""', "'-u \"a\"'", "'-u \\a'", '"-u\ta\x01"'])
def test_value_quoting_is_not_modelled(value):
    r = run(f'SYSLOGNG_OPTS={value}\n')
    assert 'opts_quoting' in kinds(r) and r['argv'] is None and r['status'] == 'unresolved' and r['complete'] is False


def test_invalid_text_fails_closed():
    assert 'invalid_utf8' in kinds(run(b'SYSLOGNG_OPTS=\xff\n'))
    assert 'binary' in kinds(run('SYSLOGNG_OPTS=-u a\0\n'))
    r = run('#' * (ss.MAX_TEXT + 1))
    assert 'over_limit' in kinds(r) and r['argv'] is None and r['complete'] is False


def test_too_many_words_fail_closed():
    r = run('SYSLOGNG_OPTS=' + ' -d' * (ss.MAX_ARGS + 1) + '\n')
    assert 'over_limit' in kinds(r) and r['complete'] is False


def test_never_authorizes_and_returns_independent_results():
    a = run('SYSLOGNG_OPTS=-u a\n')
    a['limitations'].append('x')
    a['account']['user'] = 'changed'
    b = run('SYSLOGNG_OPTS=-u a\n')
    assert b['account']['user'] == 'a' and 'x' not in b['limitations'] and b['authorizes_response'] is False


# ---------------------------------------------------------------------------
# Differential against systemd 255's own parser.

_LIB = os.environ.get('MRPATCHY_TEST_SYSTEMD_255', '/usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-255.so')


@pytest.fixture(scope='module')
def systemd():
    if 'MRPATCHY_TEST_SYSTEMD_255' not in os.environ and not os.path.exists(_LIB):
        pytest.skip('libsystemd-shared-255.so is not installed')
    lib = ctypes.CDLL(_LIB)
    pp = ctypes.POINTER(ctypes.c_char_p)

    def strv(p):
        out = []
        i = 0
        while p and p[i] is not None:
            out.append(p[i].decode())
            i += 1
        return out

    def load(text):
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(text.encode())
        try:
            ret = pp()
            assert lib.load_env_file(None, f.name.encode(), ctypes.byref(ret)) >= 0
            return strv(ret)
        finally:
            os.unlink(f.name)

    def expand(value):
        argv = (ctypes.c_char_p * 4)(b'/usr/sbin/syslog-ng', b'-F', b'$SYSLOGNG_OPTS', None)
        env = (ctypes.c_char_p * 2)(f'SYSLOGNG_OPTS={value}'.encode(), None)
        ret, unset, bad = pp(), pp(), pp()
        assert lib.replace_env_argv(argv, env, ctypes.byref(ret), ctypes.byref(unset), ctypes.byref(bad)) >= 0
        return strv(ret)

    return load, expand


def _fold(assignments):
    out = {}
    for key, value in assignments:
        out.pop(key, None)
        out[key] = value
    return out


ALPHABET = ['SYSLOGNG_OPTS', 'A', '=', ' ', '\t', '\n', '\r', '#', ';', "'", '"', '\\', '\\\n', 'x', '-u',
            '--no-caps', '$', '`', 'export ', 'é']


def test_environment_file_grammar_matches_systemd(systemd):
    load, _ = systemd
    rng = random.Random(1570)
    cases = [UBUNTU_DEFAULT, UBUNTU_DEFAULT.replace('#SYSLOGNG_OPTS', 'SYSLOGNG_OPTS'), '=a\n', '  K =a\n',
             '#c\\\nK=a\n', 'K="a\\\rb"\n', "K=a'b'\"c\" d \n", 'K=\\\n x\n']
    cases += [''.join(rng.choice(ALPHABET) for _ in range(rng.randint(0, 25))) for _ in range(4000)]
    for text in cases:
        mine = _fold(ss.parse_environment_file(text))
        # A key may itself hold '=' (a line that starts with '='), so compare whole assignments.
        assert sorted(f'{k}={v}' for k, v in mine.items()) == sorted(load(text)), repr(text)


def test_opts_expansion_matches_systemd(systemd):
    _, expand = systemd
    rng = random.Random(15701)
    words = [' ', '\t', '\n', '\r', '\u00a0', '\u2003', '\x0b', '\x0c', '-u', 'x', '--no-caps', '-f', '/a', '--user=r']
    for _ in range(2000):
        value = ''.join(rng.choice(words) for _ in range(rng.randint(0, 8)))
        gaps = ss._Gaps()
        mine = ss.expand_exec_start(value, gaps)
        if mine is None:  # control characters (VT, FF) fail closed instead of being split
            assert [g['kind'] for g in gaps.items] == ['opts_quoting'], repr(value)
            continue
        assert mine == expand(value), repr(value)
        assert gaps.items == []


def test_unicode_space_does_not_split_an_argument():
    r = run('SYSLOGNG_OPTS=-u\u00a0-g adm\n')
    assert r['argv'] == ['/usr/sbin/syslog-ng', '-F', '-u\u00a0-g', 'adm']
    # One argument, read as a short-option group with a value, so it fails closed; no group is set.
    assert r['status'] == 'unresolved' and r['account']['group'] is None and r['complete'] is False
