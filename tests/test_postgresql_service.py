"""Tests for the pure RPM-family PostgreSQL unit data-directory contract (#1597 increment 6).

The unit fixtures are representative of the distribution ``postgresql.service``
and the PGDG ``postgresql-16.service`` shapes (``Environment=PGDATA=...`` and
``ExecStart=... postmaster -D ${PGDATA}``); they are not byte-for-byte package
copies. The native tier compares ``Environment=`` word parsing and
``ExecStart`` expansion with systemd 255's own ``extract_first_word``,
``env_assignment_is_valid`` and ``replace_env_argv`` from
``libsystemd-shared-255.so``, and the unit refusals with ``systemd-analyze
verify``; it skips when they are absent.
"""
import ctypes
import os
import random
import shutil
import subprocess

import pytest

from app import postgresql_service as ps

FEDORA = """[Unit]
Description=PostgreSQL database server
After=network.target

[Service]
Type=notify
User=postgres
Group=postgres
OOMScoreAdjust=-1000
Environment=PG_OOM_ADJUST_FILE=/proc/self/oom_score_adj
Environment=PG_OOM_ADJUST_VALUE=0
Environment=PGDATA=/var/lib/pgsql/data
ExecStartPre=/usr/libexec/postgresql-check-db-dir %N
ExecStart=/usr/bin/postmaster -D ${PGDATA}
ExecReload=/bin/kill -HUP $MAINPID
KillMode=mixed
KillSignal=SIGINT
TimeoutSec=0

[Install]
WantedBy=multi-user.target
"""

PGDG = """[Unit]
Description=PostgreSQL 16 database server
After=syslog.target network-online.target

[Service]
Type=notify
User=postgres
Group=postgres
Environment=PGDATA=/var/lib/pgsql/16/data/
Environment=PG_OOM_ADJUST_FILE=/proc/self/oom_score_adj
Environment=PG_OOM_ADJUST_VALUE=0
ExecStartPre=/usr/pgsql-16/bin/postgresql-16-check-db-dir ${PGDATA}
ExecStart=/usr/pgsql-16/bin/postmaster -D ${PGDATA}
ExecReload=/bin/kill -HUP $MAINPID

[Install]
WantedBy=multi-user.target
"""

DROPIN = '/etc/systemd/system/postgresql.service.d/override.conf'


def _ev(fragment=FEDORA, dropins=(), files=None, **kw):
    return ps.evaluate(fragment, dropins, files, **kw)


def _kinds(result):
    return [g['kind'] for g in result['gaps']]


def test_distribution_unit_starts_collected_data_directory():
    r = _ev()
    assert r['status'] == 'starts' and r['complete'] and not r['gaps']
    assert r['data_directory'] == '/var/lib/pgsql/data' and r['collected'] is True
    assert r['data_directory_source'] == 'argument'
    assert r['pgdata'] == '/var/lib/pgsql/data'
    assert r['pgdata_source'] == {'setting': 'Environment', 'path': '/usr/lib/systemd/system/postgresql.service'}
    assert r['argv'] == ['/usr/bin/postmaster', '-D', '/var/lib/pgsql/data']
    assert r['authorizes_response'] is False and r['origin'] == 'not_assessed'


def test_pgdg_unit_trailing_slash_is_normalized_and_collected():
    r = _ev(PGDG, unit='postgresql-16.service')
    assert r['status'] == 'starts' and r['data_directory'] == '/var/lib/pgsql/16/data' and r['collected']


def test_dropin_relocation_is_reported_not_collected():
    r = _ev(dropins=[(DROPIN, '[Service]\nEnvironment=PGDATA=/srv/pg/data\n')])
    assert r['status'] == 'starts' and r['complete']
    assert r['data_directory'] == '/srv/pg/data' and r['collected'] is False
    assert r['pgdata_source'] == {'setting': 'Environment', 'path': DROPIN}


def test_environment_reset_in_dropin_leaves_pgdata_unset_and_server_rejected():
    r = _ev(dropins=[(DROPIN, '[Service]\nEnvironment=\n')])
    # ${PGDATA} expands to an empty word, so -D has an empty value and nothing names a data directory.
    assert r['status'] == 'rejected' and r['pgdata'] is None


def test_quoted_environment_words_and_later_assignment_wins():
    unit = FEDORA.replace('Environment=PGDATA=/var/lib/pgsql/data',
                          'Environment="PGDATA=/var/lib/pgsql/data" OTHER=1 PGDATA=\'/data/pg main\'')
    r = _ev(unit)
    assert r['pgdata'] == '/data/pg main'
    assert r['data_directory'] == '/data/pg main' and not r['collected']


def test_invalid_environment_words_are_ignored_like_systemd():
    unit = FEDORA.replace('Environment=PGDATA=/var/lib/pgsql/data',
                          'Environment=PGDATA=/var/lib/pgsql/data 1PGDATA=/x PGDATA bad-name=/y')
    r = _ev(unit)
    assert r['data_directory'] == '/var/lib/pgsql/data' and r['complete']


def test_environment_file_overrides_environment():
    d = '[Service]\nEnvironmentFile=-/etc/sysconfig/pgsql/postgresql\n'
    r = _ev(dropins=[(DROPIN, d)], files={'/etc/sysconfig/pgsql/postgresql': 'PGDATA="/opt/pg"\n'})
    assert r['data_directory'] == '/opt/pg' and not r['collected']
    assert r['pgdata_source'] == {'setting': 'EnvironmentFile', 'path': '/etc/sysconfig/pgsql/postgresql'}


def test_optional_missing_environment_file_is_harmless():
    d = '[Service]\nEnvironmentFile=-/etc/sysconfig/pgsql/postgresql\n'
    r = _ev(dropins=[(DROPIN, d)], files={'/etc/sysconfig/pgsql/postgresql': None})
    assert r['status'] == 'starts' and r['data_directory'] == '/var/lib/pgsql/data' and r['complete']


def test_required_missing_environment_file_rejects_the_service():
    d = '[Service]\nEnvironmentFile=/etc/sysconfig/pgsql/postgresql\n'
    r = _ev(dropins=[(DROPIN, d)], files={'/etc/sysconfig/pgsql/postgresql': None})
    assert r['status'] == 'rejected' and 'missing' in r['reason']


def test_unobserved_environment_file_is_a_blocking_gap():
    d = '[Service]\nEnvironmentFile=-/etc/sysconfig/pgsql/postgresql\n'
    r = _ev(dropins=[(DROPIN, d)])
    assert r['status'] == 'unresolved' and not r['complete'] and 'file_not_observed' in _kinds(r)
    # The directory still reflects what was observed, but the result is not complete.
    assert r['data_directory'] == '/var/lib/pgsql/data'


def test_execstart_override_with_reset():
    d = '[Service]\nExecStart=\nExecStart=/usr/bin/postmaster -D /var/lib/pgsql/15/data\n'
    r = _ev(dropins=[(DROPIN, d)])
    assert r['status'] == 'starts' and r['data_directory'] == '/var/lib/pgsql/15/data' and r['collected']


def test_execstart_without_reset_is_refused():
    d = '[Service]\nExecStart=/usr/bin/postmaster -D /srv/x\n'
    r = _ev(dropins=[(DROPIN, d)])
    assert r['status'] == 'rejected' and 'more than one' in r['reason']


def test_execstart_reset_only_is_refused():
    r = _ev(dropins=[(DROPIN, '[Service]\nExecStart=\n')])
    assert r['status'] == 'rejected' and 'no ExecStart' in r['reason']


def test_without_d_postmaster_uses_pgdata_environment():
    r = _ev(FEDORA.replace('-D ${PGDATA}', ''))
    assert r['status'] == 'starts' and r['data_directory_source'] == 'environment'
    assert r['data_directory'] == '/var/lib/pgsql/data'


def test_without_d_or_pgdata_server_exits():
    unit = FEDORA.replace('-D ${PGDATA}', '').replace('Environment=PGDATA=/var/lib/pgsql/data\n', '')
    r = _ev(unit)
    assert r['status'] == 'rejected'


def test_attached_d_and_last_d_wins():
    r = _ev(FEDORA.replace('-D ${PGDATA}', '-D /a -D/var/lib/pgsql/12/data'))
    assert r['data_directory'] == '/var/lib/pgsql/12/data' and r['collected']
    r = _ev(FEDORA.replace('-D ${PGDATA}', '-D/a -D /var/lib/pgsql/13/data'))
    assert r['data_directory'] == '/var/lib/pgsql/13/data'
    r = _ev(FEDORA.replace('-D ${PGDATA}', '-D /a -D /var/lib/pgsql/14/data'))
    assert r['data_directory'] == '/var/lib/pgsql/14/data'


def test_unbraced_variable_splits_into_words():
    unit = FEDORA.replace('-D ${PGDATA}', '-D $PGDATA').replace('PGDATA=/var/lib/pgsql/data', '"PGDATA=/a /b"')
    r = _ev(unit)
    assert r['status'] == 'rejected' and 'positional' in r['reason']
    braced = _ev(FEDORA.replace('PGDATA=/var/lib/pgsql/data', '"PGDATA=/a /b"'))
    assert braced['data_directory'] == '/a /b'


@pytest.mark.parametrize('replacement,kind', [
    ('-D ${PGDATA} -c config_file=/etc/pg.conf', 'postmaster_option'),
    ('-D ${PGDATA} --data_directory=/x', 'postmaster_option'),
    ('-D "${PGDATA}"', 'exec_form'),
    ('-D ${PGDATA}\\\n -p 5433', 'postmaster_option'),
    ('-D $$PGDATA', 'exec_form'),
    ('-D %S/pgsql/data', 'exec_form'),
    ('-D relative/data', 'relative_data_directory'),
    ('-D /var/lib/pgsql/x/../data', 'data_directory_dotdot'),
])
def test_unmodelled_command_lines_fail_closed(replacement, kind):
    r = _ev(FEDORA.replace('-D ${PGDATA}', replacement))
    assert r['status'] == 'unresolved' and not r['complete'] and kind in _kinds(r)
    assert r['data_directory'] is None


@pytest.mark.parametrize('line,kind', [
    ('ExecStart=@/usr/bin/postmaster postgres -D ${PGDATA}', 'exec_prefix'),
    ('ExecStart=:/usr/bin/postmaster -D ${PGDATA}', 'exec_prefix'),
    ('ExecStart=/usr/bin/pg_ctl start -D ${PGDATA}', 'program'),
    ('ExecStart=postmaster -D ${PGDATA}', 'program'),
])
def test_unmodelled_programs_and_prefixes(line, kind):
    r = _ev(FEDORA.replace('ExecStart=/usr/bin/postmaster -D ${PGDATA}', line))
    assert r['status'] == 'unresolved' and kind in _kinds(r)


def test_plain_prefixes_are_accepted():
    r = _ev(FEDORA.replace('ExecStart=/usr/bin/postmaster', 'ExecStart=-+/usr/bin/postmaster'))
    assert r['status'] == 'starts' and r['data_directory'] == '/var/lib/pgsql/data'


@pytest.mark.parametrize('dropin,kind', [
    ('[Service]\nEnvironment=PGDATA=%S/pgsql/data\n', 'specifier'),
    ('[Service]\nEnvironment=PGDATA=/a\\ b\n', 'environment_escape'),
    ('[Service]\nPassEnvironment=PGDATA\n', 'environment_override'),
    ('[Service]\nUnsetEnvironment=PGDATA\n', 'environment_override'),
    ('[Service]\nEnvironmentFile=%E/pg.env\n', 'environment_file_path'),
    ('[Service]\nType=oneshot\n', 'service_type'),
    ('[Service]\nnot a setting\n', 'unit_syntax'),
])
def test_unmodelled_unit_settings_fail_closed(dropin, kind):
    r = _ev(dropins=[(DROPIN, dropin)])
    assert not r['complete'] and r['status'] == 'unresolved' and kind in _kinds(r)


@pytest.mark.parametrize('raw,kind', [
    (b'\xff[Service]\n', 'invalid_utf8'),
    ('[Service]\n\0', 'binary'),
    ('#' * (ps.MAX_TEXT + 1), 'over_limit'),
    (None, 'not_observed'),
])
def test_unreadable_text_fails_closed(raw, kind):
    r = _ev(dropins=[(DROPIN, raw)])
    assert r['status'] == 'unresolved' and kind in _kinds(r) and r['data_directory'] is None


def test_unrelated_specifier_lines_do_not_block():
    r = _ev(FEDORA.replace('Environment=PG_OOM_ADJUST_VALUE=0', 'Environment=X=%n'))
    assert r['complete'] and r['data_directory'] == '/var/lib/pgsql/data'


def test_collected_pattern_matches_startup_inventory():
    from app import startup_inventory as si
    for d in ('/var/lib/pgsql/data', '/var/lib/pgsql/16/data', '/var/lib/pgsql/9.6/data'):
        assert ps.COLLECTED_DATA_DIR.fullmatch(d)
        assert si.POSTGRESQL_MAIN.fullmatch(d + '/postgresql.conf')
    for d in ('/var/lib/pgsql', '/var/lib/pgsql/16/data/x', '/srv/pg/data', '/var/lib/pgsql/1234/data'):
        assert not ps.COLLECTED_DATA_DIR.fullmatch(d)
        assert not si.POSTGRESQL_MAIN.fullmatch(d + '/postgresql.conf')


# ---------------------------------------------------------------------------
# Native tier: systemd 255's own parsers.

_LIB = os.environ.get('MRPATCHY_TEST_SYSTEMD_255', '/usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-255.so')
EXTRACT_CUNESCAPE = 1 << 1
EXTRACT_UNQUOTE = 1 << 5  # systemd 255 extract-word.h (EXTRACT_KEEP_QUOTE is 1 << 4)


@pytest.fixture(scope='module')
def systemd():
    if 'MRPATCHY_TEST_SYSTEMD_255' not in os.environ and not os.path.exists(_LIB):
        pytest.skip('libsystemd-shared-255.so is not installed')
    lib = ctypes.CDLL(_LIB)
    pp = ctypes.POINTER(ctypes.c_char_p)
    lib.extract_first_word.argtypes = [ctypes.POINTER(ctypes.c_char_p), ctypes.POINTER(ctypes.c_char_p),
                                       ctypes.c_char_p, ctypes.c_int]
    lib.env_assignment_is_valid.restype = ctypes.c_bool
    lib.env_assignment_is_valid.argtypes = [ctypes.c_char_p]

    def strv(p):
        out, i = [], 0
        while p and p[i] is not None:
            out.append(p[i].decode())
            i += 1
        return out

    def environ(value):
        """config_parse_environ (systemd 255): extract words, keep valid assignments, stop on error."""
        buf = ctypes.c_char_p(value.encode())
        cur = ctypes.cast(buf, ctypes.c_char_p)
        out = []
        while True:
            word = ctypes.c_char_p()
            r = lib.extract_first_word(ctypes.byref(cur), ctypes.byref(word), None, EXTRACT_CUNESCAPE | EXTRACT_UNQUOTE)
            if r <= 0:
                return out
            if lib.env_assignment_is_valid(word.value):
                out.append(word.value.decode())

    def expand(words, env):
        # A leading program word keeps the result vector non-empty, as in a real ExecStart=.
        words = ['/bin/x', *words]
        argv = (ctypes.c_char_p * (len(words) + 1))(*[w.encode() for w in words], None)
        envp = (ctypes.c_char_p * (len(env) + 1))(*[f'{k}={v}'.encode() for k, v in env.items()], None)
        ret, unset, bad = pp(), pp(), pp()
        assert lib.replace_env_argv(argv, envp, ctypes.byref(ret), ctypes.byref(unset), ctypes.byref(bad)) >= 0
        return strv(ret)[1:]

    return environ, expand


ENV_ALPHABET = ['PGDATA', '=', ' ', '\t', "'", '"', '/var', 'x', '1', '-', '_', 'A=', 'é', ' PGDATA=']


def test_environment_words_match_systemd(systemd):
    environ, _ = systemd
    rng = random.Random(1597)
    cases = ['PGDATA=/a', '"PGDATA=/a b" X=1', "PGDATA='/a", 'A="b c" "D=e', '1A=b _A=c A-B=d', "P='a'\"b\"c=d"]
    cases += [''.join(rng.choice(ENV_ALPHABET) for _ in range(rng.randint(0, 14))) for _ in range(4000)]
    for value in cases:
        words = ps.environment_words(value)
        mine = [w for w in words if ps._assignment(w)]
        assert mine == environ(value), repr(value)


EXEC_ALPHABET = ['$', '{', '}', 'PGDATA', 'X', '/a', '-D', '_', '1', 'x']


def test_execstart_expansion_matches_systemd(systemd):
    _, expand = systemd
    rng = random.Random(15976)
    envs = [{}, {'PGDATA': '/v/data'}, {'PGDATA': '/a  b\tc'}, {'PGDATA': ''}, {'X': 'y', 'PGDATA': ' /p '}]
    words = ['${PGDATA}', '$PGDATA', '-D${PGDATA}', '${X}${PGDATA}/sub', '$UNSET', '${UNSET}x']
    words += [''.join(rng.choice(EXEC_ALPHABET) for _ in range(rng.randint(1, 8))) for _ in range(3000)]
    compared = 0
    for word in words:
        for env in envs:
            mine = ps._expand(word, env, ps._Gaps())
            if mine is None:
                continue
            compared += 1
            assert mine == expand([word], env), (word, env)
    assert compared > 5000


def _verify(tmp_path, text):
    path = tmp_path / 'postgresql.service'
    path.write_text(text)
    out = subprocess.run(['systemd-analyze', 'verify', '--man=no', str(path)], capture_output=True, text=True)
    return out.stdout + out.stderr


@pytest.mark.skipif(not shutil.which('systemd-analyze'), reason='systemd-analyze is not installed')
@pytest.mark.parametrize('dropin,refused', [
    ('', False),
    ('[Service]\nExecStart=/usr/bin/postmaster -D /srv/x\n', True),
    ('[Service]\nExecStart=\n', True),
    ('[Service]\nExecStart=\nExecStart=/usr/bin/postmaster -D /srv/x\n', False),
])
def test_unit_refusal_matches_systemd_analyze(tmp_path, dropin, refused):
    unit = FEDORA.replace('/usr/bin/postmaster', '/bin/true').replace('/usr/libexec/postgresql-check-db-dir', '/bin/true')
    native = unit.replace('[Install]', dropin.replace('[Service]\n', '') + '\n[Install]') if dropin else unit
    out = _verify(tmp_path, native)
    assert ('Refusing' in out) is refused, out
    r = ps.evaluate(FEDORA, [(DROPIN, dropin)] if dropin else [])
    assert (r['status'] == 'rejected') is refused


_SKIP_BASE = '[Service]\nType=notify\nEnvironment=PGDATA=/var/lib/pgsql/data\nExecStart=/usr/bin/postmaster -D ${DATADIR}\n'
_SKIP_DROPIN = '/etc/systemd/system/postgresql.service.d/o.conf'


@pytest.mark.parametrize('env_line', [
    'Environment=DATADIR=/srv/pg\\x2ddata',
    'Environment=DATADIR=%h/data',
])
def test_execstart_reference_to_a_name_a_skipped_line_may_assign_is_a_gap(env_line):
    # Review of d4fef44: systemd starts these with -D /srv/pg-data and -D /root/data.
    r = ps.evaluate(_SKIP_BASE, [(_SKIP_DROPIN, '[Service]\n' + env_line + '\n')])
    assert r['status'] == 'unresolved' and not r['complete']
    assert 'environment_unknown' in _kinds(r) and r['data_directory'] is None
    gap = next(g for g in r['gaps'] if g['kind'] == 'environment_unknown')
    assert gap['path'] == _SKIP_DROPIN and '$DATADIR' in gap['detail']


@pytest.mark.parametrize('form', ['${DATADIR}', '$DATADIR', '/x/${DATADIR}/y'])
def test_both_expansion_forms_check_skipped_names(form):
    base = _SKIP_BASE.replace('-D ${DATADIR}', f'-D {form}')
    r = ps.evaluate(base, [(_SKIP_DROPIN, '[Service]\nEnvironment=DATADIR=%h/data\n')])
    assert r['status'] == 'unresolved' and 'environment_unknown' in _kinds(r)


@pytest.mark.parametrize('env_line', ['Environment=OTHER=/srv/pg\\x2ddata', 'Environment=OTHER=%h/data'])
def test_skipped_line_for_an_unreferenced_name_still_resolves(env_line):
    r = _ev(dropins=[(DROPIN, '[Service]\n' + env_line + '\n')])
    assert r['complete'] and r['status'] == 'starts' and r['data_directory'] == '/var/lib/pgsql/data'


def test_later_modelled_assignment_replaces_a_skipped_name():
    r = ps.evaluate(_SKIP_BASE, [(_SKIP_DROPIN, '[Service]\nEnvironment=DATADIR=%h/data\nEnvironment=DATADIR=/srv/pg\n')])
    assert r['complete'] and r['data_directory'] == '/srv/pg'


def test_environment_file_assignment_replaces_a_skipped_name():
    dropin = '[Service]\nEnvironment=DATADIR=%h/data\nEnvironmentFile=/etc/sysconfig/pg\n'
    r = ps.evaluate(_SKIP_BASE, [(_SKIP_DROPIN, dropin)], {'/etc/sysconfig/pg': 'DATADIR=/srv/pg\n'})
    assert r['complete'] and r['data_directory'] == '/srv/pg'


def test_skip_after_assignment_makes_the_name_unknown_again():
    dropin = '[Service]\nEnvironment=DATADIR=/srv/pg\nEnvironment=X=%h D\\x41TADIR=/elsewhere\n'
    r = ps.evaluate(_SKIP_BASE, [(_SKIP_DROPIN, dropin)])
    assert r['status'] == 'unresolved' and 'environment_unknown' in _kinds(r)


def test_implicit_pgdata_after_an_escaped_skipped_line_is_a_gap():
    # Backslash escapes can spell the name: P\x47DATA assigns PGDATA in systemd.
    base = '[Service]\nEnvironment=PGDATA=/var/lib/pgsql/data\nEnvironment=P\\x47DATA=/srv/pg\nExecStart=/usr/bin/postmaster\n'
    r = ps.evaluate(base)
    assert r['status'] == 'unresolved' and 'environment_unknown' in _kinds(r) and r['data_directory'] is None


@pytest.mark.parametrize('value', ['/srv/"pg data"', "/srv/'pg'", "'/srv/pg\\x'"])
def test_bare_variable_value_with_quotes_or_backslashes_fails_closed(value):
    base = _SKIP_BASE.replace('-D ${DATADIR}', '-D $DATADIR').replace(
        'Type=notify\n', 'Type=notify\nEnvironmentFile=/etc/sysconfig/pg\n')
    r = ps.evaluate(base, [], {'/etc/sysconfig/pg': f'DATADIR={value}\n'})
    assert r['status'] == 'unresolved' and 'exec_form' in _kinds(r) and r['data_directory'] is None


@pytest.mark.parametrize('value, names', [
    ('A=%h/x', {'A'}),
    ('A=x\\x2d B=%n', {'A', 'B'}),
    ('"PGDATA=%h"', {'PGDATA'}),
    ('A="x PGDATA=%h"', {'A', 'PGDATA'}),
    ('A=x\\ PGDATA=y', {'A', 'PGDATA'}),
    ('P\\x47DATA=/x', None),
    ('PGDATA\\x3d/x', None),
    ('P"G"DATA=%h', None),
    ('%i=/x', None),
    ('A=1 %i', None),
    ('bad-name=%h', set()),
])
def test_skipped_names_over_approximate_systemd_word_starts(value, names):
    assert ps.skipped_names(value) == names
