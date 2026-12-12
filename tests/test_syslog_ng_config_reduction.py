"""Agents reduce /etc/syslog-ng configuration to what the command contract reads (#1570 increment 5)."""
import copy
import random
import re
import time

import pytest

from app import persistence
from app.syslog_ng_programs import MAX_REDUCED, MAX_TEXT, REDUCTION_VERSION, reduce_text, resolve
from target import agent

CONF = '/etc/syslog-ng/syslog-ng.conf'
CONFD = '/etc/syslog-ng/conf.d/90-local.conf'


def redact(value):
    return agent.redact_cron_command(value)[0]


def redact_command(value):
    """The agent's command redaction, applied around backtick references."""
    return ''.join(part if index % 2 else redact(part) for index, part in enumerate(re.split(r'(`[^`]*`)', value)))


def agent_reduce(text):
    return agent.syslog_ng_reduce(text)


# A representative configuration: the packaged Ubuntu 24.04 layout plus commands, hooks, a confgen
# generator, secrets in values, comments, escapes and multi-line strings.
SAMPLE = '''@version: 4.3
@include "scl.conf"
@define logger "/usr/bin/logger"
@define db_password "hunter2"
# a comment that mentions password=s3cret
options { chain_hostnames(off); flush_lines(0); use_dns(no); dns_cache(no);
          owner("root"); group("adm"); perm(0640); stats(freq(0)); bad_hostname("^gconfd$"); };
source s_src { system(); internal(); };
source s_tail { program("tail -F /var/log/app.log" flags(no-parse)); };
destination d_prog { program("`logger` -t relay --token=abc123" template("$MSG\\n")); };
destination d_net { network("10.0.0.1" port(6514) transport("tls")
    tls(key-file("/etc/ssl/private/k.pem") cert-file("/etc/ssl/c.pem") peer-verify(yes))
    hook-commands(setup("iptables -I INPUT -p tcp --dport 6514 -j ACCEPT")
                  teardown('iptables -D INPUT -p tcp --dport 6514 -j ACCEPT'))); };
destination d_sql { sql(type(mysql) host("db") username("logger") password("Sup3r!") database("logs")); };
destination d_unused { program("/usr/local/bin/never"); };
filter f_auth { facility(auth, authpriv) and not level(debug); };
log { source(s_src); filter(f_auth); destination(d_prog); destination(d_net); destination(d_sql); };
log { source(s_tail); destination { program("cat >> /tmp/x
  # not a comment"); }; flags(final); };
'''


def resolved(files):
    result = resolve(files, {'/etc/syslog-ng': ['scl.conf', 'syslog-ng.conf', 'conf.d'],
                             '/etc/syslog-ng/conf.d': sorted(p.rsplit('/', 1)[1] for p in files if '/conf.d/' in p)})
    # Details can quote a redacted @define value; the code, file and line are what must not change.
    gaps = [(g['code'], g['path'], g['blocking']) for g in result['gaps']]
    fatal = [(f['code'], f['path'], f['line']) for f in result['fatal']]
    return result['commands'], fatal, result['starts'], result['complete'], gaps


def test_sample_reduction_keeps_commands_and_drops_every_other_value():
    reduced = agent_reduce(SAMPLE)
    assert reduced == reduce_text(SAMPLE, redact)
    assert reduced.count('\n') == SAMPLE.count('\n')
    for secret in ('hunter2', 's3cret', 'Sup3r!', 'abc123', '10.0.0.1', 'k.pem', 'username("logger")', '^gconfd$', '0640'):
        assert secret not in reduced, secret
    assert '@define db_password "[REDACTED]"' in reduced
    assert '--token=[REDACTED]' in reduced
    # Option names, object names and references stay; values are placeholders.
    assert 'destination d_net{network(""port(_)transport("")' in reduced
    assert 'log{source(s_src);filter(_);destination(d_prog)' in reduced
    files = {CONF: SAMPLE, '/etc/syslog-ng/scl.conf': ''}
    original = resolved(files)
    after = resolved({**files, CONF: reduced})
    assert after[1:] == original[1:]
    assert [(c['kind'], c['object'], c['status'], c['line'], c.get('hook')) for c in after[0]] == \
        [(c['kind'], c['object'], c['status'], c['line'], c.get('hook')) for c in original[0]]
    commands = {c['command'] for c in after[0]}
    assert '/usr/bin/logger -t relay --token=[REDACTED]' in commands
    assert 'iptables -D INPUT -p tcp --dport 6514 -j ACCEPT' in commands
    assert 'cat >> /tmp/x\n  # not a comment' in commands
    assert {c['command'] for c in after[0] if c['status'] == 'runs'} >= {'tail -F /var/log/app.log'}
    assert reduce_text(reduced) == reduced


def _random_string(rng):
    chars = ['a', ' ', '\\n', '\\"', '\\\\', '\\x41', '\n', '`v`', '`no`', '$', '#', '(', ')', ';', '{', "'",
             'pass=word', 'é']
    body = ''.join(rng.choice(chars) for _ in range(rng.randint(0, 8)))
    if rng.random() < 0.2:
        return "'" + body.replace("'", '').replace('\\', '') + "'"
    return '"' + body.replace('"', '').rstrip('\\') + '"'


def _random_config(rng):
    """Mostly well-formed configuration with commands, hooks, references, defines and noise."""
    names = ['a', 'b', 'c']
    out = []
    if rng.random() < 0.7:
        out.append('@define v %s' % _random_string(rng))
    if rng.random() < 0.2:
        out.append('@define api_key "k%d"' % rng.randint(0, 9))
    defined = []
    for _ in range(rng.randint(0, 6)):
        context = rng.choice(['source', 'destination'])
        # Mostly distinct names, so many configurations start; sometimes a duplicate, which stops syslog-ng.
        name = rng.choice(names) if rng.random() < 0.15 else '%s%d' % (context[0], len(defined))
        defined.append((context, name))
        drivers = []
        for _ in range(rng.randint(0, 3)):
            driver = rng.choice(['program', 'file', 'network', 'udp', 'program'])
            args = [_random_string(rng) if rng.random() < 0.9 else rng.choice(['x', '`v`', '1'])]
            if rng.random() < 0.3:
                args.append(_random_string(rng))
            if rng.random() < 0.4:
                hooks = ' '.join('%s(%s)' % (rng.choice(['setup', 'startup', 'teardown', 'shutdown', 'other']),
                                             _random_string(rng)) for _ in range(rng.randint(1, 3)))
                args.append('hook-commands(%s)' % hooks)
            if rng.random() < 0.4:
                args.append('%s(%s)' % (rng.choice(['port', 'flags', 'template', 'password']),
                                        rng.choice(['514', 'no-parse, final', _random_string(rng), 'x=y'])))
            drivers.append('%s(%s);' % (driver, rng.choice([' ', '\n', ' # c\n']).join(args)))
        out.append('%s %s {%s};' % (context, name, rng.choice(['\n', ' ']).join(drivers)))
    for _ in range(rng.randint(0, 3)):
        pool = defined if defined and rng.random() < 0.85 else [('filter', n) for n in names + ['`v`']]
        refs = ' '.join('%s(%s);' % rng.choice(pool) for _ in range(rng.randint(0, 3)))
        if rng.random() < 0.3:
            refs += ' destination { program(%s); };' % _random_string(rng)
        out.append('log { %s };' % refs)
    if rng.random() < 0.1:
        out.insert(rng.randint(0, len(out)), rng.choice(['"unterminated', '`open', 'source x { a(b; };']))
    return rng.choice(['\n', '\n\n', ' ']).join(out) + '\n'


def test_resolve_is_unchanged_on_random_configurations():
    rng = random.Random(15705)
    runs = 0
    for _ in range(3000):
        text = _random_config(rng)
        reduced = agent_reduce(text)
        assert reduced == reduce_text(text, redact), repr(text)
        assert reduce_text(reduced) == reduced, repr(text)
        # Line feeds are kept, except after an unterminated string or backtick, where the text stops.
        if reduced.endswith('\n'):
            assert reduced.count('\n') == text.count('\n'), repr(text)
        else:
            assert reduced[-1:] in ('"', "'", '`') and reduced.count('\n') <= text.count('\n'), repr(text)
        files = {CONF: text, '/etc/syslog-ng/scl.conf': ''}
        original = resolved(files)
        after = resolved({**files, CONF: reduced})
        assert after[1:] == original[1:], repr(text)
        # A command that redaction changed is re-encoded with its raw line feeds kept, at its end, so the
        # following lines keep their numbers; every other field is unchanged.
        assert len(after[0]) == len(original[0]), repr(text)
        for got, want in zip(after[0], original[0]):
            if redact_command(want['command']) == want['command']:
                assert got == want, repr(text)
            else:
                # Redaction runs before backtick expansion, so compare what it guarantees.
                assert 'pass=word' not in got['command'] and '[REDACTED]' in got['command'], repr(text)
                assert got['argv'][-1] == got['command']
                assert {**got, 'command': None, 'argv': None} == {**want, 'command': None, 'argv': None}, repr(text)
        runs += sum(c['status'] == 'runs' for c in after[0])
    assert runs > 1000  # the generator exercises running commands, not only syntax errors


def test_token_soup_agent_matches_the_reference_and_is_a_fixed_point():
    rng = random.Random(1570)
    alphabet = ['source', 'destination', 'log', 'program', 'hook-commands', 'setup', 'hook_commands', 'x',
                '(', ')', '{', '}', ';', '"', "'", '`', '\\', '\n', ' ', '#', '@', '@define', '@include', ',',
                '=', '!', 'password=1', '\r', '\t', 'é', '"a\\"b"', "'c'", '`v`', '`a b`']
    for _ in range(20000):
        text = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        reduced = agent_reduce(text)
        assert reduced == reduce_text(text, redact), repr(text)
        assert reduce_text(reduced) == reduced, repr(text)
        assert agent_reduce(reduced) == reduced, repr(text)


def test_values_inside_parentheses_never_survive():
    text = ('destination d { smtp(host("mail") auth(username(u) password(p4ss_word)) header("X", "y") '
            'body(`secret`) other(1.2.3.4:25!%)); };\n')
    reduced = agent_reduce(text)
    assert 'p4ss_word' not in reduced and 'mail' not in reduced and '1.2.3.4' not in reduced
    assert '!' not in reduced and '%' not in reduced
    # A backtick name is a reference to a @define, kept; an invalid name can never resolve and is replaced.
    assert '`secret`' in reduced
    assert agent_reduce('log { source(`a b c`); };') == 'log{source(`?`);};'


def test_redaction_never_hides_a_backtick_reference():
    # A secret pattern would otherwise swallow the name and turn an unresolved command into a running one.
    text = 'destination d { program("x --password=`undefined` y"); };\nlog { destination(d); };\n'
    reduced = agent_reduce(text)
    assert '`undefined`' in reduced
    command = resolve({CONF: reduced})['commands'][0]
    assert command['status'] == 'unresolved' and command['unresolved_backticks'] == ['undefined']
    assert resolve({CONF: text})['commands'][0]['status'] == 'unresolved'


def test_unterminated_input_keeps_the_syntax_error_without_the_remainder():
    text = 'source s { file("/x"); };\ndestination d { program("echo\nsecret=1'
    reduced = agent_reduce(text)
    assert reduced == 'source s{file("");};\ndestination d{program("'
    files = {CONF: text}
    assert resolved({CONF: reduced})[3:] == resolved(files)[3:]


@pytest.mark.parametrize('data,error', [
    (b'a' * (MAX_TEXT + 1), 'over_limit'),
    (b'source s { };\x00', 'binary'),
    (b'\xff\xfe', 'not_utf8'),
    # Within the input limit, but the reduction (pragma lines are kept) exceeds the reduced limit.
    (b'@version: 4.3' + b'x' * MAX_REDUCED, 'over_limit'),
])
def test_agent_refuses_unreadable_files_without_text(data, error):
    assert agent.parse_syslog_ng_config(data) == {'version': REDUCTION_VERSION, 'text': None, 'error': error}


def test_agent_reduces_hashed_files_below_etc_syslog_ng_and_validates(tmp_path, monkeypatch):
    root = tmp_path / 'syslog-ng'
    (root / 'conf.d').mkdir(parents=True)
    (root / 'syslog-ng.conf').write_text(SAMPLE)
    (root / 'conf.d' / '90-local.conf').write_text('destination d { program("x --password hunter2"); };\n')
    (root / 'scl.conf').symlink_to('/usr/share/syslog-ng/include/scl.conf')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'SYSLOG_NG_DIR', str(root) + '/')
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    main = rows[str(root / 'syslog-ng.conf')]
    assert main['syslog_ng'] == {'version': REDUCTION_VERSION, 'text': reduce_text(SAMPLE, redact), 'error': None}
    assert rows[str(root / 'conf.d' / '90-local.conf')]['syslog_ng']['text'] == \
        'destination d{program("x --password [REDACTED]");};\n'
    assert 'syslog_ng' not in rows[str(root / 'scl.conf')]
    for secret in ('hunter2', 's3cret', 'Sup3r!', 'abc123'):
        assert secret not in repr(result)
    plain = agent.persistence_inventory(time.monotonic() + 5)
    assert not any('syslog_ng' in row for row in plain['entries'])
    # The controller validator is bound to the real directory.
    real = copy.deepcopy(result)
    for row in real['entries']:
        row['path'] = row['path'].replace(str(root), '/etc/syslog-ng')
        if 'target' in row:
            row['target'] = '/usr/share/syslog-ng/include/scl.conf'
    real['scope'] = ['/etc/syslog-ng']
    real['missing_roots'] = []
    # On a dpkg host the agent also reports package evidence naming the temporary paths; that evidence is
    # covered by tests/test_syslog_ng_dpkg.py.
    real.pop('syslog_ng_dpkg', None)
    persistence.validate(real)
    assert all('syslog_ng' not in persistence.metadata(row) for row in real['entries'])


# --- controller validation ------------------------------------------------------------------------

GOOD = {'version': REDUCTION_VERSION, 'text': 'destination d{program("x");};\n', 'error': None}


@pytest.mark.parametrize('path,report', [
    ('/etc/syslog-ng', GOOD),
    ('/etc/rsyslog.d/x.conf', GOOD),
    (CONF, {**GOOD, 'extra': 1}),
    (CONF, {**GOOD, 'version': 2}),
    (CONF, {**GOOD, 'version': True}),
    (CONF, {**GOOD, 'text': None}),
    (CONF, {**GOOD, 'text': 7}),
    (CONF, {**GOOD, 'text': 'a\x00'}),
    (CONF, {**GOOD, 'text': '\ud800'}),
    (CONF, {**GOOD, 'text': 'x' * (MAX_REDUCED + 1)}),
    (CONF, {**GOOD, 'error': 'bogus', 'text': None}),
    (CONF, {**GOOD, 'error': 'binary'}),
    # Not a fixed point: a value, a comment, a dropped string's content, extra whitespace.
    (CONF, {**GOOD, 'text': 'destination d{network("10.0.0.1");};'}),
    (CONF, {**GOOD, 'text': 'destination d{udp(port(514));};'}),
    (CONF, {**GOOD, 'text': '# password=1\n'}),
    (CONF, {**GOOD, 'text': 'source  s{};'}),
    (CONF, {**GOOD, 'text': 'source s{a(x,y)};'}),
])
def test_validator_rejects(path, report):
    with pytest.raises(ValueError):
        persistence.validate_syslog_ng_config(report, path)


@pytest.mark.parametrize('report', [
    GOOD,
    {**GOOD, 'text': ''},
    {**GOOD, 'text': None, 'error': 'over_limit'},
    {**GOOD, 'text': None, 'error': 'not_utf8'},
])
def test_validator_accepts(report):
    persistence.validate_syslog_ng_config(report, CONFD)
