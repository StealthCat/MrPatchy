"""Live differential for the TCP wrappers contract against compiled libwrap (#1390).

``app/tcp_wrappers.py`` follows the Debian/Ubuntu ``tcp-wrappers 7.6.q-33``
source. This test runs that build's own ``tcpdmatch -d`` over generated
``hosts.allow``/``hosts.deny`` pairs in a scratch directory and compares, for
every daemon/client request, what libwrap did with what the contract's parse
says it must do:

* the file and line of the first matching entry (libwrap names the *last*
  physical line of a continued entry; the contract cites the first, so the
  test maps one to the other);
* every option libwrap processed for that entry, in order, with the value it
  passed on, then the option error that stopped the rest (missing option name,
  bad option name, requires value, requires no value, must be at end);
* the access verdict (``granted``, ``denied``, or ``delegated`` for ``twist``);
* that every ``spawn``, ``twist`` or ``aclexec`` libwrap reaches is one the
  contract reports as reachable, so shadowing is never claimed for a command
  libwrap can run.

``tcpdmatch`` is a dry run: it never runs ``spawn``, ``twist`` or ``aclexec``
commands, and it reports a matched ``aclexec`` without its exit status. The
"non-zero ``aclexec`` unmatches the entry" rule is therefore not exercised
here. libwrap logs ``matched:``, ``option:`` and option errors through
``syslog()``, so a small ``LD_PRELOAD`` shim compiled at test time sends them
to stderr. Nothing is written outside ``tmp_path``. Daemon names and literal
IPv4 client addresses are the only list tokens besides ``ALL`` and ``EXCEPT``,
so no request needs DNS, NIS or ident lookups. ``user`` and ``group`` are left
out because ``tcpdmatch`` really calls ``setuid()``/``setgid()`` for them.

The whole module skips when ``tcpdmatch`` (Debian/Ubuntu package ``tcpd``) or a
C compiler is absent. CI installs ``tcpd`` in the SQLite test shards. Recorded
against tcpd/libwrap0 7.6.q-33 on Ubuntu 24.04.
"""
import os
import random
import shutil
import subprocess

import pytest

from app import tcp_wrappers as tw

TCPDMATCH = shutil.which('tcpdmatch') or ('/usr/sbin/tcpdmatch' if os.path.exists('/usr/sbin/tcpdmatch') else None)
CC = shutil.which('cc') or shutil.which('gcc')

pytestmark = pytest.mark.skipif(not (TCPDMATCH and CC), reason='needs tcpdmatch (package tcpd) and a C compiler')

SHIM = r'''
#include <stdarg.h>
#include <stdio.h>
#include <syslog.h>
void vsyslog(int p, const char *f, va_list a) { (void)p; fputs("syslog: ", stderr); vfprintf(stderr, f, a); fputc('\n', stderr); }
void syslog(int p, const char *f, ...) { va_list a; va_start(a, f); vsyslog(p, f, a); va_end(a); }
void __syslog_chk(int p, int g, const char *f, ...) { (void)g; va_list a; va_start(a, f); vsyslog(p, f, a); va_end(a); }
void __vsyslog_chk(int p, int g, const char *f, va_list a) { (void)g; vsyslog(p, f, a); }
'''

DAEMONS = ['sshd', 'in.ftpd']
CLIENTS = ['10.0.0.1', '10.0.0.2']
DAEMON_TOKENS = ['sshd', 'SSHD', 'in.ftpd', 'other', 'ALL', 'all', 'EXCEPT', 'except']
CLIENT_TOKENS = ['10.0.0.1', '10.0.0.2', '10.0.0.3', 'ALL', 'All', 'EXCEPT', '[::1]', '[fe80::1:2]/64']
LIST_SEPARATORS = [' ', ', ', ',', '\t', ' ,  ']
COMMANDS = ['/usr/bin/logger hit', '(/bin/echo a; /bin/echo b) &', '/bin/true', 'echo x\\:y', 'echo a\\\\:b',
            '/opt/check   two  spaces', 'echo [x:y]', '/usr/sbin/q\targ']
GOOD_OPTIONS = [('spawn', True), ('aclexec', True), ('setenv', 'X y'), ('severity', 'auth.info'),
                ('umask', '022'), ('linger', '5'), ('nice', None), ('nice', '5'), ('keepalive', None),
                ('rfc931', None), ('rfc931', '3')]
BAD_OPTIONS = ['bogus', 'spawn', 'keepalive 1', '', 'allow now', 'twist']
ERROR_REASONS = {
    'missing option name': 'missing_option_name',
    'bad option name': 'bad_option_name',
    'requires value': 'option_requires_value',
    'requires no value': 'option_requires_no_value',
    'must be at end': 'option_must_be_at_end',
}


@pytest.fixture(scope='module')
def shim(tmp_path_factory):
    work = tmp_path_factory.mktemp('libwrap_shim')
    (work / 'shim.c').write_text(SHIM)
    subprocess.run([CC, '-shared', '-fPIC', '-o', str(work / 'shim.so'), str(work / 'shim.c')],
                   check=True, capture_output=True)
    return str(work / 'shim.so')


# --------------------------------------------------------------------------- generator


def _keyword(rng, name):
    return rng.choice([name, name.upper(), name.capitalize()])


def _option_text(rng, name, value):
    joiner = rng.choice([' ', '  ', '=', ' = ', '\t'])
    return _keyword(rng, name) + ('' if value is None else joiner + value)


def _options(rng):
    fields = []
    for _ in range(rng.randint(0, 3)):
        name, value = rng.choice(GOOD_OPTIONS)
        if value is True:
            value = rng.choice(COMMANDS)
        fields.append(_option_text(rng, name, value))
    roll = rng.random()
    if roll < 0.12:
        fields.insert(rng.randint(0, len(fields)), rng.choice(BAD_OPTIONS))
    elif roll < 0.30:
        fields.append(_option_text(rng, 'twist', rng.choice(COMMANDS)))
    elif roll < 0.40:
        fields.append(_keyword(rng, rng.choice(['allow', 'deny'])))
    elif roll < 0.45:
        fields.insert(0, _option_text(rng, 'twist', rng.choice(COMMANDS)))
    return fields


def _list(rng, tokens):
    words = [rng.choice(tokens) for _ in range(rng.randint(1, 4))]
    return rng.choice(LIST_SEPARATORS).join(words)


def _entry(rng):
    line = _list(rng, DAEMON_TOKENS) + rng.choice([':', ' : ', ' :']) + _list(rng, CLIENT_TOKENS)
    fields = _options(rng)
    if fields:
        line += rng.choice([':', ' : ']) + rng.choice([':', ' : ']).join(fields)
    if rng.random() < 0.15 and ' ' in line:
        cut = line.index(' ')
        line = line[:cut] + '\\\n' + line[cut:]
    return line


def generate(rng):
    lines = []
    for _ in range(rng.randint(0, 6)):
        roll = rng.random()
        if roll < 0.06:
            lines.append(rng.choice(['#', '# ', ' #', '\t# ']) + _entry(rng))
        elif roll < 0.09:
            lines.append('')
        elif roll < 0.12:
            lines.append('no separator ' + rng.choice(DAEMON_TOKENS))
        elif roll < 0.17:
            # Logical lines of 2046 to 2049 bytes with the newline straddle xgets()'s 2048-byte buffer.
            prefix = rng.choice(['ALL : ALL : spawn ', 'sshd : ALL : twist ', 'ALL : ALL : spawn \\\n'])
            lines.append(prefix + 'x' * (rng.choice([2046, 2047, 2048, 2049, 2100]) - 1 - len(prefix)
                                         + prefix.count('\\\n') * 2))
        else:
            lines.append(_entry(rng))
    text = '\n'.join(lines)
    if lines and rng.random() < 0.9:
        text += '\n'
    return text


# --------------------------------------------------------------------------- oracle


def _lower(value):
    return tw._ascii_lower(value)


def _token_matches(token, item):
    # string_match() for the literal tokens the generator uses: ALL, or a case-insensitive name/address.
    return _lower(token) == 'all' or _lower(token) == _lower(item)


def list_match(tokens, item):
    """libwrap list_match() for literal tokens, including nested EXCEPT."""
    for index, token in enumerate(tokens):
        if _lower(token) == 'except':
            return False
        if _token_matches(token, item):
            rest = tokens[index + 1:]
            for position, later in enumerate(rest):
                if _lower(later) == 'except':
                    return not list_match(rest[position + 1:], item)
            return True
    return False


def _last_lines(text):
    """Map the first physical line of each logical line to its last physical line."""
    out = {}
    lines = text.split('\n')
    first = None
    for number, line in enumerate(lines, 1):
        if first is None:
            first = number
        if not line.endswith('\\'):
            out[first] = number
            first = None
    return out


def expected(result, texts, daemon, client):
    tables = {table['path']: table for table in result['tables']}
    for path, name in ((tw.HOSTS_ALLOW, 'hosts.allow'), (tw.HOSTS_DENY, 'hosts.deny')):
        table = tables[path]
        for entry in table['entries']:
            if list_match(entry['daemons'], daemon) and list_match(entry['clients'], client):
                options = [(item['name'], item['value']) for item in entry['options']]
                error = entry['option_error']['reason'] if entry['option_error'] else None
                names = [item[0] for item in options]
                if error:
                    access = 'denied'
                elif 'twist' in names:
                    access = 'delegated'
                elif path == tw.HOSTS_ALLOW:
                    access = 'denied' if 'deny' in names else 'granted'
                else:
                    access = 'granted' if 'allow' in names else 'denied'
                return {'matched': (name, _last_lines(texts[path])[entry['line']]),
                        'options': options, 'error': error, 'access': access}
        if table['error'] and path == tw.HOSTS_DENY:
            return {'matched': None, 'options': [], 'error': None, 'access': 'denied'}
    return {'matched': None, 'options': [], 'error': None, 'access': 'granted'}


# --------------------------------------------------------------------------- libwrap


def tcpdmatch(shim, workdir, daemon, client):
    run = subprocess.run([TCPDMATCH, '-d', daemon, client], cwd=workdir, capture_output=True,
                         env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C', 'LD_PRELOAD': shim},
                         timeout=10)
    observed = {'matched': None, 'options': [], 'error': None, 'access': None}
    for raw in (run.stdout + run.stderr).decode('utf-8', 'surrogateescape').splitlines():
        line = raw.removeprefix('syslog: ')
        if line.startswith('matched:  '):
            name, _, number = line[len('matched:  '):].rpartition(' line ')
            observed['matched'] = (name, int(number))
        elif line.startswith('option:   '):
            key, _, value = line[len('option:   '):].partition(' ')
            observed['options'].append((_lower(key), value or None))
        elif line.startswith('access:   '):
            observed['access'] = line[len('access:   '):]
        elif line.startswith('error: '):
            reason = next((code for text, code in ERROR_REASONS.items() if text in line), line)
            observed['error'] = reason
    assert observed['access'], run
    return observed


def check(shim, workdir, allow, deny):
    (workdir / 'hosts.allow').write_text(allow)
    (workdir / 'hosts.deny').write_text(deny)
    texts = {tw.HOSTS_ALLOW: allow, tw.HOSTS_DENY: deny}
    result = tw.resolve({'hosts_allow': {'state': 'regular', 'text': allow},
                         'hosts_deny': {'state': 'regular', 'text': deny}})
    reachable = {(c['path'].rsplit('/', 1)[1], c['line'], c['option'], c['command'])
                 for c in result['commands'] if c['reachable']}
    first_lines = {path: {last: first for first, last in _last_lines(text).items()} for path, text in
                   (('hosts.allow', allow), ('hosts.deny', deny))}
    reached = 0
    for daemon in DAEMONS:
        for client in CLIENTS:
            want = expected(result, texts, daemon, client)
            got = tcpdmatch(shim, workdir, daemon, client)
            assert got == want, (daemon, client, allow, deny)
            if got['matched']:
                name, last = got['matched']
                for option, value in got['options']:
                    if option in ('spawn', 'twist', 'aclexec'):
                        assert (name, first_lines[name][last], option, value) in reachable, (allow, deny)
                        reached += 1
    return reached


# --------------------------------------------------------------------------- tests

FIXTURES = [
    ('sshd : 10.0.0.1 : spawn /usr/bin/logger a\nALL : ALL : twist /bin/echo no\n', ''),
    ('', 'ALL : ALL : spawn /bin/echo denied\n'),
    ('ALL EXCEPT in.ftpd : ALL EXCEPT 10.0.0.2 : spawn /bin/a\n', 'ALL : ALL EXCEPT 10.0.0.3 EXCEPT 10.0.0.2 : spawn b\n'),
    ('sshd : \\\n 10.0.0.1 : \\\n spawn /bin/cont\n', ''),
    ('# sshd : ALL : spawn comment\\\nsshd : ALL : spawn swallowed\nin.ftpd : ALL : spawn y\n', ''),
    ('sshd : ALL : spawn first : bogus : spawn never\n', 'ALL : ALL\n'),
    ('sshd : ALL : twist a : spawn b\n', ''),
    ('SPAWN-only : ALL\nAll : all : SPAWN  =  up : Allow\n', 'ALL : ALL : spawn never\n'),
    ('sshd : ALL : spawn a\\:b\\\\:c\n', ''),
    ('no colon here\n[a:b] : ALL : spawn q\nALL : 10.0.0.2 : spawn r\n', ''),
    ('ALL : 10.0.0.2 [::1] [fe80::1:2]/64 : spawn bracketed\n', ''),
    (' # sshd : ALL : spawn indented hash is an entry\n', ''),
    ('ALL : ALL : spawn ' + 'x' * (2047 - 1 - 18) + '\n', 'ALL : ALL : spawn ' + 'x' * (2048 - 1 - 18) + '\n'),
    ('ALL : ALL : spawn no newline', 'ALL : ALL : spawn deny side\n'),
    ('sshd : ALL : spawn ' + 'x' * 2100 + '\nsshd : ALL : spawn after\n', 'sshd : ALL : spawn d\n'),
    ('', 'in.ftpd : ALL : spawn ' + 'y' * 2100 + '\n'),
    ('sshd : ALL : deny\n', 'ALL : ALL : allow\n'),
    ('sshd : ALL : allow now\n', ''),
    ('sshd : ALL :  : spawn x\n', ''),
    ('ALL : ALL : aclexec /bin/false\n', 'ALL : ALL : spawn reachable via aclexec\n'),
]


@pytest.mark.parametrize('allow,deny', FIXTURES)
def test_fixed_rule_sets_match_compiled_libwrap(shim, tmp_path, allow, deny):
    check(shim, tmp_path, allow, deny)


def test_seeded_random_rule_sets_match_compiled_libwrap(shim, tmp_path):
    rng = random.Random(1390)
    reached = 0
    for _ in range(400):
        reached += check(shim, tmp_path, generate(rng), generate(rng))
    # The generator must actually drive libwrap into running commands, not only into misses.
    assert reached > 200


def test_shim_captures_libwrap_logging(shim, tmp_path):
    (tmp_path / 'hosts.allow').write_text('sshd : 10.0.0.1 : spawn /bin/true : bogus\n')
    (tmp_path / 'hosts.deny').write_text('')
    got = tcpdmatch(shim, tmp_path, 'sshd', '10.0.0.1')
    assert got == {'matched': ('hosts.allow', 1), 'options': [('spawn', '/bin/true')],
                   'error': 'bad_option_name', 'access': 'denied'}
