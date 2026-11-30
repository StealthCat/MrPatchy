"""Agent-side legacy ipsec.conf statement reduction and controller validation (#1624 increment 8)."""
from __future__ import annotations

import copy
import random
import time

import pytest

from app import persistence, startup_inventory
from app import strongswan_ipsec_conf as sic
from target import agent

CONF = '/etc/ipsec.conf'
SITE = '/etc/ipsec.d/site.conf'
RPM_CONF = '/etc/strongswan/ipsec.conf'
SECRET = 'hunter2-not-real'
LOCAL = ['192.0.2.1']

STOCK_LIKE = f'''# ipsec.conf - strongSwan IPsec configuration file
config setup
\tcharondebug="cfg 2"
\tuniqueids=no

conn %default
\tkeyexchange=ikev2
\tleftfirewall=no

conn site
\tleft=192.0.2.1
\tright=198.51.100.7
\tleftupdown=/usr/local/bin/up.sh "two words" ; logger $PLUTO_VERB # trailing comment
\tpsk={SECRET}
\tauto=start

conn fw
\talso=site
\tleftupdown=
\tleftfirewall=yes
\tauto=add

ca corp
\tcacert="{SECRET}.pem"
\tauto=add

include /etc/ipsec.d/*.conf
'''
SITE_TEXT = '''conn remote
\tleft=198.51.100.9
\tright=192.0.2.1
\trightupdown="multi
line"
\tauto=route
'''


def reduce(text):
    return agent.parse_ipsec_conf(text.encode())


def rebuilt(text):
    return startup_inventory.ipsec_conf_text(reduce(text))


def comparable(result):
    return {k: result[k] for k in ('commands', 'gaps', 'notes', 'files', 'root_commands', 'complete', 'command_sha256',
                                   'config_rejected')}


def test_rebuilt_text_evaluates_exactly_like_the_captured_text():
    raw = {CONF: STOCK_LIKE, SITE: SITE_TEXT}
    directories = {'/etc/ipsec.d': ['site.conf']}
    expected = sic.evaluate(files=raw, directories=directories, local_addresses=LOCAL)
    actual = sic.evaluate(files={p: rebuilt(t) for p, t in raw.items()}, directories=directories, local_addresses=LOCAL)
    assert comparable(actual) == comparable(expected)
    rows = {r['connection']: r for r in actual['commands']}
    assert rows['site']['command'].startswith('/usr/local/bin/up.sh two words') and rows['site']['line'] == 13
    assert rows['fw']['command'] == sic.FIREWALL_COMMAND and rows['fw']['runs']
    assert rows['remote']['side'] == 'right' and rows['remote']['command'] == 'multi\nline' and rows['remote']['file'] == SITE
    for text in (STOCK_LIKE, SITE_TEXT):
        assert SECRET not in repr(reduce(text))


FRAGMENTS = ['conn', 'conn', 'ca', 'config', 'setup', 'include', 'c1', 'c2', '%default', '=', '=', 'auto', 'add', 'route',
             'ignore', 'start', 'bogus', 'also', 'left', 'right', '192.0.2.1', '198.51.100.7', '%any', 'host.example',
             'leftupdown', 'rightupdown', 'leftfirewall', 'rightfirewall', 'yes', 'no', 'YES', 'psk', '/bin/x', 'a;b',
             '$V', '"x y"', '"a\\tb"', '"m\nn"', '"esc\\q"', '"open', '#c', 'x#y', '\n', '\n', '\n', '\n', '\t', '\t',
             ' ', '"inc/a.conf"', 'inc/*.conf', 'inc/b.conf', '"c 1"', '"\\"q"', '"\\\n"', '"="', '\r']
KEYS = ['auto=add', 'auto=start', 'auto=route', 'auto=ignore', 'auto=bad', 'also=c0', 'also=c1', 'also=c2', 'also=c9',
        'left=192.0.2.1', 'left=198.51.100.7', 'left=%any', 'right=192.0.2.1', 'right=198.51.100.7', 'right=host.example',
        'leftupdown=/bin/up', 'leftupdown="x y" z', 'leftupdown=a;b $V', 'leftupdown="m\nn"', 'leftupdown=',
        'rightupdown=/bin/right', 'rightupdown="q \\" r"', 'leftfirewall=yes', 'leftfirewall=no', 'rightfirewall=yes',
        'rightfirewall=1', 'psk=secret', 'ike=aes', 'type=tunnel', 'leftupdown="a\\nb" c', 'rightupdown=c:\\new\\x', 'also="c1"']
BAD = ['mark=a=b', 'x="m\nn" =', '"q"=v', 'left', 'psk="open']


def _text(rng):
    return ''.join(rng.choice(FRAGMENTS) + rng.choice(['', ' ', '\n', '\n\t']) for _ in range(rng.randint(0, 60)))


def _structured(rng):
    lines = []
    for c in range(rng.randint(0, 4)):
        lines.append(rng.choice([f'conn c{c}', 'conn %default', f'conn "c{c}"']))
        lines += ['\t' + rng.choice(BAD if rng.random() < 0.02 else KEYS) for _ in range(rng.randint(0, 6))]
        if rng.random() < 0.3:
            lines.append('')
    if rng.random() < 0.5:
        lines.insert(rng.randrange(len(lines) + 1), rng.choice(['include inc/*.conf', 'include inc/a.conf', 'config setup',
                                                                 'ca x', '\tleft=192.0.2.1', '\tauto=add']))
    if rng.random() < 0.05:
        lines.insert(rng.randrange(len(lines) + 1), rng.choice(['include', 'conn a b', '=', 'conn']))
    return '\n'.join(lines) + '\n'


@pytest.mark.parametrize('seed', range(6))
def test_seeded_differential_against_the_contract(seed):
    rng = random.Random(seed)
    for _ in range(400):
        maker = _text if rng.random() < 0.15 else _structured
        raw = {CONF: maker(rng), '/etc/inc/a.conf': _structured(rng), '/etc/inc/b.conf': _structured(rng), '/etc/inc/c.conf': None,
               '/etc/inc/.hidden.conf': _structured(rng)}
        directories = {'/etc/inc': ['a.conf', 'b.conf', '.hidden.conf']}
        local = rng.choice([None, LOCAL, ['198.51.100.7']])
        expected = sic.evaluate(files=raw, directories=directories, local_addresses=local)
        reports = {p: (None if t is None else reduce(t)) for p, t in raw.items()}
        for report in reports.values():
            if report is not None:
                persistence.validate_ipsec_conf(report, CONF)
        rebuilt_files = {p: (None if r is None else startup_inventory.ipsec_conf_text(r)) for p, r in reports.items()}
        actual = sic.evaluate(files=rebuilt_files, directories=directories, local_addresses=local)
        assert comparable(actual) == comparable(expected), raw
        # Without a redacted command, the rebuilt text is never longer than the file it came from.
        for path, report in reports.items():
            if report is not None and not any(s.get('redacted') for s in report['statements']):
                assert len(rebuilt_files[path]) <= len(raw[path]), raw[path]


def _near_limit(filler, tail='\tleft=192.0.2.1\n'):
    head = 'conn a\n\tright=198.51.100.7\n\tleftupdown=/bin/up\n\tauto=add\n'
    text = head + filler * ((sic.MAX_TEXT - len(head) - len(tail)) // len(filler)) + tail
    return text + '#' * (sic.MAX_TEXT - len(text) - 1) + '\n'


@pytest.mark.parametrize('filler', [
    '\tleft=' + 'h' * 1000 + '\n',                       # bare values the old rebuild quoted
    '\tleft=' + ' '.join(['ab'] * 330) + '\n',            # space-separated words
    '\tleft="' + 'a\n' * 500 + '"\n',                     # literal newlines inside quotes
    '\tleft=' + '"q\\"x" \\y "z w" ' * 60 + '\n',           # escapes and mixed words and strings
])
def test_a_file_at_the_size_limit_rebuilds_within_it_and_evaluates_identically(filler):
    # Review of 91f97b8: quoting every value grew a valid 1 MiB file past the contract's limit, so the
    # rebuilt text lost its connection behind text_too_large while the original evaluated normally.
    text = _near_limit(filler, '\tleftupdown=/bin/up\n\tleft=192.0.2.1\n')
    assert len(text) == sic.MAX_TEXT
    report = reduce(text)
    assert report['parsed'] and not report['truncated']
    persistence.validate_ipsec_conf(report, CONF)
    rebuilt_text = startup_inventory.ipsec_conf_text(report)
    assert rebuilt_text is not None and len(rebuilt_text) <= len(text)
    expected = sic.evaluate(files={CONF: text}, local_addresses=LOCAL)
    actual = sic.evaluate(files={CONF: rebuilt_text}, local_addresses=LOCAL)
    assert comparable(actual) == comparable(expected)
    assert [r['command'] for r in actual['commands']] == ['/bin/up'] and not actual['gaps']


def test_values_need_quotes_only_where_starter_would():
    def value(v):
        return startup_inventory.ipsec_conf_text({'statements': [{'line': 1, 'op': 'conn', 'args': ['a']},
                                                                {'line': 2, 'op': 'set', 'key': 'leftupdown', 'value': v,
                                                                 'redacted': False}]}).split('\n', 1)[1]
    assert value('/bin/up a;b $V') == ' leftupdown=/bin/up a;b $V'
    assert value('a\\b x=y') == ' leftupdown=a\\b"x=y"'
    assert value('a  b') == ' leftupdown=a""b'
    assert value('"q" r # s') == ' leftupdown="\\"q\\""r"#"s'
    assert value('') == value(None) == ' leftupdown='
    # A newline the next statement's line leaves no room for is escaped instead of moving that statement.
    assert startup_inventory.ipsec_conf_text({'statements': [
        {'line': 1, 'op': 'conn', 'args': ['a']}, {'line': 2, 'op': 'set', 'key': 'leftupdown', 'value': 'x\ny\nz', 'redacted': False},
        {'line': 4, 'op': 'set', 'key': 'auto', 'value': 'add', 'redacted': False}]}) == 'conn a\n leftupdown="x\ny\\nz"\n auto=add'


@pytest.mark.parametrize('seed', range(3))
def test_any_value_reads_back_exactly_from_its_rebuilt_text(seed):
    rng = random.Random(seed)
    for _ in range(2000):
        value = ''.join(rng.choice(' ab"\\=#\t\r\n') for _ in range(rng.randint(0, 12)))
        text = startup_inventory.ipsec_conf_text({'statements': [
            {'line': 1, 'op': 'conn', 'args': [value or 'x']},
            {'line': 2, 'op': 'set', 'key': 'leftupdown', 'value': value, 'redacted': False}]})
        tokens = [t for t in sic.tokenize(text, CONF) if t[0] != 'nl']
        assert tokens[0] == ('word', 'conn', 1) and len(tokens[1:2]) == 1 and tokens[1][1] == (value or 'x')
        assert tokens[2][0] == 'indent' and tokens[3][1] == 'leftupdown' and tokens[4][0] == '='
        assert ' '.join(t[1] for t in tokens[5:]) == value and tokens[1][0] in ('word', 'string')
        assert all(t[0] in ('word', 'string') for t in tokens[5:])


def test_a_rebuilt_text_over_the_limit_is_none_instead_of_an_evaluation():
    # Redaction lengthens a command, so a 1 MiB file of commands with many short credentials may not fit.
    text = 'conn a\n' + ('\tleft=' + 'h' * 1024 + '\n') * 600 + ('\tleftupdown=' + '--password x ' * 22 + '\n') * 1399
    text += '#' * (sic.MAX_TEXT - len(text) - 1) + '\n'
    report = reduce(text)
    assert report['parsed'] and not report['truncated'] and all(s['redacted'] for s in report['statements'][601:])
    persistence.validate_ipsec_conf(report, CONF)
    assert startup_inventory.ipsec_conf_text(report) is None
    # So does a report that was not reduced from a bounded file.
    forged = {'parsed': True, 'truncated': False, 'dropped': 0, 'statements': [
        {'line': 1, 'op': 'conn', 'args': ['a']}, {'line': persistence.SWANCTL_LINES, 'op': 'conn', 'args': ['b']}]}
    persistence.validate_ipsec_conf(forged, CONF)
    assert startup_inventory.ipsec_conf_text(forged) is None


def test_values_outside_the_updown_decision_are_dropped_and_commands_redacted():
    report = reduce(f'conn c\n\tleftupdown=/bin/up --password {SECRET}\n\tpsk={SECRET}\n\tleftcert="{SECRET}"\n'
                    f'\tleft=%any\n\tauto=add\n')
    assert SECRET not in repr(report) and report['dropped'] == 2
    assert reduce('conn c\n\tike=\n\tesp=""\n')['dropped'] == 0
    updown = next(s for s in report['statements'] if s.get('key') == 'leftupdown')
    assert updown['value'] == '/bin/up --password [REDACTED]' and updown['redacted'] is True
    kept = {s['key']: s['value'] for s in report['statements'] if s['op'] == 'set'}
    assert kept == {'leftupdown': updown['value'], 'psk': None, 'leftcert': None, 'left': '%any', 'auto': 'add'}
    persistence.validate_ipsec_conf(report, CONF)


@pytest.mark.parametrize('data', [b'a\x00b', b'\xff\xfe conn x', b'#' * (1024 * 1024 + 1)])
def test_nul_non_utf8_and_over_limit_files_are_not_parsed(data):
    assert agent.parse_ipsec_conf(data) == {'parsed': False, 'statements': [], 'truncated': False, 'dropped': 0}


@pytest.mark.parametrize('text,line,at,indented,code', [
    ('conn a\n\tleft="x\n', 2, 2, False, 'unterminated_quote'),
    ('conn a\n\tleft=x=y\n', 2, 2, True, 'syntax'),
    ('conn a\n\tleftupdown="m\n\nn" = z\n', 2, 4, True, 'syntax'),
    ('\tleftupdown="m\nn" =\n', 1, 2, True, 'syntax'),
    ('conn a\nleft=x\n', 2, 2, False, 'syntax'),
    ('conn a\n\t"q"=v\n', 2, 2, True, 'syntax'),
    ('conn a b\n', 1, 1, False, 'syntax'),
    ('include\n', 1, 1, False, 'syntax'),
])
def test_lexing_and_syntax_errors_keep_their_code_and_line(text, line, at, indented, code):
    report = reduce(text)
    assert report['statements'][-1] == {'line': line, 'op': 'error', 'code': code, 'indented': indented, 'at': at}
    persistence.validate_ipsec_conf(report, CONF)
    expected = sic.evaluate(files={CONF: text})
    assert expected['config_rejected']
    assert comparable(sic.evaluate(files={CONF: startup_inventory.ipsec_conf_text(report)})) == comparable(expected)


def test_over_limit_names_values_and_statement_counts_truncate():
    assert reduce('conn ' + 'a' * 1025 + '\n')['truncated']
    assert reduce('conn a\n\tleftupdown=' + 'x' * 513 + '\n')['truncated']
    assert reduce('conn a\n\tleft=' + 'x' * 1025 + '\n')['truncated']
    many = reduce('conn a\n' + '\tike=aes\n' * 2100)
    assert many['truncated'] and len(many['statements']) == 2000 and many['dropped'] == 1999
    persistence.validate_ipsec_conf(many, CONF)


@pytest.mark.parametrize('path', [CONF, RPM_CONF, SITE, '/etc/strongswan/ipsec.d/x.conf'])
def test_reads_the_legacy_ipsec_files_only(path):
    assert agent.ipsec_conf_reads(path) and persistence.ipsec_conf_reads(path)


@pytest.mark.parametrize('path', ['/etc/ipsec.secrets', '/etc/ipsec.d/private/x.conf', '/etc/ipsec.d/cacerts/ca.pem',
                                  '/etc/ipsec.conf.bak', '/etc/strongswan/private/x.conf', '/etc/swanctl/swanctl.conf',
                                  '/etc/strongswan/ipsec.d/private/k.conf'])
def test_other_files_are_not_read(path):
    assert not agent.ipsec_conf_reads(path) and not persistence.ipsec_conf_reads(path)
    with pytest.raises(ValueError):
        persistence.validate_ipsec_conf(reduce('conn a\n'), path)


GOOD = {'parsed': True, 'truncated': False, 'dropped': 0, 'statements': [
    {'line': 1, 'op': 'conn', 'args': ['a']}, {'line': 2, 'op': 'set', 'key': 'leftupdown', 'value': '/bin/up', 'redacted': False},
    {'line': 3, 'op': 'set', 'key': 'psk', 'value': None, 'redacted': False},
    {'line': 4, 'op': 'error', 'code': 'syntax', 'indented': True, 'at': 5}]}


def _set(path, value):
    def mutate(report):
        target = report
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
    return mutate


@pytest.mark.parametrize('mutate', [
    _set(('parsed',), 1), _set(('dropped',), -1), _set(('statements', 0, 'op'), 'section'),
    _set(('statements', 0, 'args'), ['a', 'b']), _set(('statements', 0, 'args'), []),
    _set(('statements', 1, 'line'), 1), _set(('statements', 1, 'value'), None),
    _set(('statements', 1, 'key'), 'a b'), _set(('statements', 1, 'key'), 'a=b'),
    _set(('statements', 2, 'value'), SECRET), _set(('statements', 2, 'redacted'), True),
    _set(('statements', 3, 'at'), 3), _set(('statements', 3, 'code'), 'escape_sequence'),
    _set(('statements', 3, 'indented'), 0), lambda r: r['statements'].append({'line': 9, 'op': 'conn', 'args': ['b']}),
    lambda r: r['statements'][0].update(extra=1), _set(('truncated',), True),
    lambda r: r['statements'].insert(0, {'line': 0, 'op': 'ca', 'args': ['x']}),
    lambda r: r.update(statements=[{'line': 1, 'op': 'config', 'args': ['other']}]),
    lambda r: r.update(statements=[{'line': 1, 'op': 'error', 'code': 'unterminated_quote', 'indented': False, 'at': 2}]),
    lambda r: r.update(parsed=False),
])
def test_validation_rejects_malformed_reports(mutate):
    persistence.validate_ipsec_conf(copy.deepcopy(GOOD), CONF)
    report = copy.deepcopy(GOOD)
    mutate(report)
    with pytest.raises(ValueError):
        persistence.validate_ipsec_conf(report, CONF)


def _row(path, text):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': 'a' * 64, 'ipsec_conf': reduce(text)}


def test_inventory_validation_and_metadata_comparisons():
    row = _row(CONF, STOCK_LIKE)
    assert 'ipsec_conf' not in persistence.metadata(row) and persistence.metadata(row)['sha256'] == row['sha256']
    with pytest.raises(ValueError):
        persistence.validate({'scope': ['/etc/ipsec.conf'], 'entries': [{**row, 'kind': 'symlink', 'target': '/x'}]})


def test_agent_parses_the_hashed_bytes_without_running_anything(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'ipsec.d'
    (root / 'private').mkdir(parents=True)
    conf = tmp_path / 'ipsec.conf'
    conf.write_text(f'conn a\n\tleftupdown=/usr/bin/touch {marker}\n\tpsk={SECRET}\n\tauto=add\ninclude {root}/*.conf\n')
    (root / 'site.conf').write_text('conn b\n\tleftfirewall=yes\n\tauto=route\n')
    (root / 'private' / 'k.conf').write_text(f'{SECRET}\n')
    (root / 'cacert.pem').write_text(f'{SECRET}\n')
    (root / 'link.conf').symlink_to(root / 'site.conf')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    monkeypatch.setattr(agent, 'IPSEC_CONF_FILES', (str(conf),))
    monkeypatch.setattr(agent, 'IPSEC_CONF_DIRS', (str(root),))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists() and SECRET not in repr(result)
    rows = {r['path']: r for r in result['entries']}
    assert all('ipsec_conf' in rows[str(p)] for p in (conf, root / 'site.conf'))
    assert all('ipsec_conf' not in rows[str(root / n)] for n in ('link.conf', 'private/k.conf', 'cacert.pem'))
    text = repr(result).replace(str(root), '/etc/ipsec.d').replace(str(conf), CONF)
    inventory = eval(text)  # noqa: S307 - repr of plain literals produced above
    inventory['scope'] = ['/etc/ipsec.conf', '/etc/ipsec.d']
    persistence.validate(inventory)
    entries = {r['path']: r for r in inventory['entries']}
    files = {p: startup_inventory.ipsec_conf_text(entries[p]['ipsec_conf']) for p in (CONF, SITE)}
    view = sic.evaluate(files=files, directories={'/etc/ipsec.d': ['site.conf', 'link.conf', 'cacert.pem', 'private']})
    assert [(r['connection'], r['runs']) for r in view['commands']] == [('a', True), ('b', True)]
    assert any(g['code'] == 'file_not_observed' and g['file'] == '/etc/ipsec.d/link.conf' for g in view['gaps'])
    without = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)
    assert all('ipsec_conf' not in r for r in without['entries'])
