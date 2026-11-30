"""Agent-reported haproxy.cfg statements evaluate exactly like the full file (#1555 increment 5).

Agents cannot import the controller. They tokenize /etc/haproxy/haproxy.cfg with their own copy of the
parse_line() rules and re-serialize each statement with only the words app/haproxy_programs acts on. The
controller validates the report, rebuilds text at the original line numbers and runs the contract. These
tests compare that path with the contract run on the full original text, over hand-written cases and a
seeded random grammar, check that credentials and other values stay on the host, and check that the
validator rejects reports an agent never produces.
"""
import copy
import json
import random
import time

import pytest

from app import haproxy_programs as hp, persistence, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = persistence.HAPROXY_CONF
# Ubuntu 24.04 haproxy 2.8 /etc/haproxy/haproxy.cfg, with a userlist, a program section, an external check
# and a Lua file added.
PACKAGED = (
    'global\n'
    '\tlog /dev/log\tlocal0\n'
    '\tchroot /var/lib/haproxy\n'
    '\tstats socket /run/haproxy/admin.sock mode 660 level admin\n'
    '\tstats timeout 30s\n'
    '\tuser haproxy\n'
    '\tgroup haproxy\n'
    '\tdaemon\n'
    '\texternal-check\n'
    '\tlua-load /etc/haproxy/auth.lua token=abc\n'
    '\tssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256\n'
    '\n'
    'defaults\n'
    '\tlog\tglobal\n'
    '\tmode\thttp\n'
    '\toption\thttplog\n'
    '\ttimeout connect 5000\n'
    '\terrorfile 400 /etc/haproxy/errors/400.http\n'
    '\n'
    'userlist admins\n'
    '\tuser alice password $6$saltsalt$hashhashhash\n'
    '\tgroup ops users alice\n'
    '\n'
    'backend app\n'
    '\toption external-check\n'
    '\texternal-check command /usr/local/bin/check-app\n'
    '\texternal-check path "/usr/bin:/bin"\n'
    '\tstats auth admin:s3cr3t-stats\n'
    '\tserver web1 192.0.2.10:8080 check\n'
    '\n'
    'program sidecar\n'
    '\tcommand /usr/local/bin/sidecar --listen 127.0.0.1:9000 --password=hunter2\n'
    '\tuser nobody\n'
    '\tno option start-on-reload\n'
)


def _report(text):
    report = agent.parse_haproxy_conf(text.encode('utf-8') if isinstance(text, str) else text)
    persistence.validate_haproxy(report, CONF)
    return report


def _entry(text, report=None):
    return {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text),
            'mtime_ns': 0, 'sha256': '0' * 64, 'haproxy': report or _report(text)}


def _view(text):
    return si.haproxy_view(_entry(text))


def _full(text):
    return hp.evaluate([{'path': CONF, 'text': text}])


def _gaps(gaps):
    return sorted(json.dumps({k: g.get(k) for k in ('code', 'path', 'line')}, sort_keys=True) for g in gaps)


def _same(view, full):
    for key in ('programs', 'external_checks', 'lua_loads', 'lua_prepend_paths', 'master_worker_in_config'):
        assert view[key] == full[key], key
    assert _gaps(view['gaps']) == _gaps(full['gaps'])
    assert view['complete'] == full['complete']


def test_packaged_configuration_matches_the_full_file():
    text = PACKAGED.replace(' --password=hunter2', '').replace(' token=abc', '')
    view = _view(text)
    _same(view, _full(text))
    assert view['program_count'] == 1 and view['external_check_count'] == 1 and view['lua_load_count'] == 1
    program = view['programs'][0]
    assert program['argv'] == ['/usr/local/bin/sidecar', '--listen', '127.0.0.1:9000'] and program['start_on_reload'] is False
    assert program['runs_as']['user'] == 'nobody'
    check = view['external_checks'][0]
    assert check['command'] == '/usr/local/bin/check-app' and check['path_env'] == '/usr/bin:/bin'
    assert check['chroot'] == '/var/lib/haproxy' and check['runs_as']['user'] == 'haproxy'
    assert [s['name'] for s in check['servers']] == ['web1']
    assert view['complete'] is True and view['authorizes_response'] is False and view['origin'] == 'not_assessed'


def test_credentials_and_other_values_stay_on_the_host():
    report = _report(PACKAGED)
    dumped = json.dumps(report)
    for secret in ('$6$saltsalt', 's3cr3t-stats', 'hunter2', 'admin.sock', 'ECDHE', '192.0.2.10', 'ops users', 'abc'):
        assert secret not in dumped, secret
    texts = {s['line']: s['text'] for s in report['statements']}
    assert texts[21] == 'user alice -' and texts[22] == 'group ops -' and texts[28] == 'stats' and texts[29] == 'server web1'
    assert texts[16] == 'option' and texts[2] == 'log' and texts[27] == "external-check path /usr/bin:/bin"
    assert '[REDACTED]' in texts[32] and report['inexact'] == [10, 32]
    view = si.haproxy_view(_entry(PACKAGED, report))
    assert view['complete'] is False
    assert sorted(g['line'] for g in view['gaps'] if g['code'] == 'agent_value_inexact') == [10, 32]


def test_line_errors_reproduce_the_contract_gaps_without_text():
    text = 'global\n  log "${LOGHOST}" local0\n  chroot "/var/lib\n  user "a\\x4"\n  .if 1\n  .endif\n'
    report = _report(text)
    assert [(s['line'], s['error']) for s in report['statements'] if s['text'] is None] == [
        (2, 'environment_variable'), (3, 'quote_unmatched'), (4, 'hex_escape_invalid')]
    assert 'LOGHOST' not in json.dumps(report)
    _same(_view(text), _full(text))


def test_quoted_and_escaped_words_round_trip():
    text = ('global\n master-worker\n lua-load "/etc/haproxy/a b.lua" \'x#y\' "${.LINE}"\n'
            '"program" "p 1"\n command /bin/run\\ me "#notcomment" \'$HOME\'\n user \\x72oot\n')
    view = _view(text)
    _same(view, _full(text))
    assert view['programs'][0]['argv'] == ['/bin/run me', '#notcomment', '$HOME']
    assert view['lua_loads'][0]['args'] == ['x#y', '3'] and view['master_worker_in_config']['line'] == 2


def test_section_pseudo_variable_lines_are_withheld():
    text = 'global\n log "${.SECTION}" x\n'
    report = _report(text)
    assert report['statements'][1] == {'line': 2, 'text': None, 'error': 'agent_line_withheld'}
    view = _view(text)
    assert view['complete'] is False and [g['code'] for g in view['gaps']] == ['agent_line_withheld']


def test_missing_final_lf_nul_bytes_and_undecodable_files():
    for text in ('global\n user x', 'global\n user x\n# trailing', 'program p\n command /x\n'):
        _same(_view(text), _full(text))
    text = 'program p\n command /x\n\x00junk\nprogram q\n'
    report = _report(text)
    assert report['nul_line'] == 3 and all(s['line'] < 3 for s in report['statements'])
    _same(_view(text), _full(text))
    _same(_view(text[:-1]), _full(text[:-1]))
    bad = _report(b'global\n user \xff\n')
    assert bad == {'parsed': False, 'error': 'invalid_utf8', 'statements': [], 'lines': 0, 'final_lf': True,
                   'nul_line': None, 'inexact': [], 'truncated': False}
    assert si.haproxy_state({'path': CONF, 'kind': 'regular', 'haproxy': bad}) == 'undecodable'
    assert si.haproxy_state({'path': CONF, 'kind': 'regular'}) == 'not_reported'
    assert si.haproxy_state({'path': CONF, 'kind': 'symlink'}) == 'not_followed'
    assert si.haproxy_state({'path': '/etc/haproxy/errors/400.http', 'kind': 'regular'}) is None


def test_statement_limit_and_unreported_conf_d_files_are_blocking_gaps():
    report = _report('global\n' + ' user x\n' * 3000)
    assert report['truncated'] is True and len(report['statements']) == agent.HAPROXY_STATEMENTS
    view = si.haproxy_view(_entry('', report))
    assert 'statement_limit_reached' in [g['code'] for g in view['gaps']] and view['complete'] is False
    # A conf.d .cfg file from an agent that does not report its statements (#1555 increment 6).
    inventory = {'state': 'collected', 'gaps': [], 'entries': [
        {'path': '/etc/haproxy/conf.d/10-app.cfg', 'kind': 'regular'}, {'path': '/etc/haproxy/conf.d/README', 'kind': 'regular'}]}
    view = si.haproxy_view(_entry('global\n'), inventory)
    gap = next(g for g in view['gaps'] if g['code'] == 'config_directory_file_not_reported')
    assert gap['blocking'] is True and gap['path'] == '/etc/haproxy/conf.d/10-app.cfg' and view['complete'] is False
    assert len(view['gaps']) == 1 and view['evaluated_files'] == [CONF]


def _mutations():
    base = _report(PACKAGED.replace(' --password=hunter2', ''))
    cases = []

    def case(fn):
        report = copy.deepcopy(base)
        fn(report)
        cases.append(report)

    case(lambda r: r['statements'][1].update(text='log /dev/log local0'))
    case(lambda r: r['statements'][1].update(text='user alice password x'))
    case(lambda r: r['statements'][1].update(text=' log'))
    case(lambda r: r['statements'][1].update(text='log\nlog'))
    case(lambda r: r['statements'][1].update(text='"unterminated'))
    case(lambda r: r['statements'][1].update(text=None, error='bogus'))
    case(lambda r: r['statements'][1].update(text=None, error=None))
    case(lambda r: r['statements'][1].update(text=None, error=False))
    case(lambda r: r['statements'][1].update(text=None, error=['quote_unmatched']))
    case(lambda r: r['statements'][1].update(text=None, error={'quote_unmatched': 1}))
    case(lambda r: r['statements'][1].update(text=['log']))
    case(lambda r: r['statements'][1].update(error='quote_unmatched'))
    case(lambda r: r.update(parsed=False, error=['invalid_utf8'], statements=[], lines=0, final_lf=True))
    case(lambda r: r['statements'].reverse())
    case(lambda r: r.update(lines=1))
    case(lambda r: r.update(inexact=[99]))
    case(lambda r: r.update(nul_line=1))
    case(lambda r: r.update(extra=True))
    case(lambda r: r.update(error='invalid_utf8'))
    case(lambda r: r.update(parsed=False, error='invalid_utf8'))
    case(lambda r: r['statements'][0].update(line=True))
    return cases


@pytest.mark.parametrize('mutated', _mutations())
def test_validator_rejects_reports_agents_never_produce(mutated):
    with pytest.raises(ValueError):
        persistence.validate_haproxy(mutated, CONF)


def test_validator_rejects_other_paths():
    for path in ('/etc/haproxy/other.cfg', '/etc/haproxy/conf.d/a.cfg.cfg', '/etc/haproxy/conf.d/.a.cfg',
                 '/etc/haproxy/conf.d/sub/a.cfg', '/etc/haproxy/conf.d/a.conf'):
        with pytest.raises(ValueError):
            persistence.validate_haproxy(_report('global\n'), path)


def test_whole_inventory_validation_accepts_the_report_and_metadata_drops_it():
    entry = _entry(PACKAGED)
    inventory = {'scope': ['/etc/haproxy'], 'entries': [entry], 'entries_examined': 1, 'skipped': 0, 'gaps': [],
                 'missing_roots': [], 'state': 'collected'}
    persistence.validate(inventory)
    assert 'haproxy' not in persistence.metadata(entry)
    with pytest.raises(ValueError):
        persistence.validate({**inventory, 'entries': [{**entry, 'kind': 'symlink', 'target': '/x'}]})


def test_agent_and_controller_keep_the_same_words():
    for words in (['no', 'option', 'httplog'], ['option', 'httpchk', 'GET', '/'], ['server', 'a', 'b'], ['user'],
                  ['default'], ['.if', '1'], ['listen', 'x', '1.2.3.4:80'], ['uid', '0', '1'], ['bind', ':80']):
        assert agent.haproxy_kept_words(words)[0] == persistence.haproxy_kept_words(words)


def test_agent_tokenizer_matches_the_contract():
    rng = random.Random(15551)
    alphabet = ['a', ' ', '\t', '"', "'", '\\', 'x', '4', '1', '$', '{', '}', '.LINE', '.SECTION', 'HOME', '[*]',
                '#', '-', '\\x41', '\\x0', '\r', 'b c']
    for _ in range(4000):
        line = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 12)))
        try:
            expected = ('ok', hp.parse_line(line, {'.LINE': '7', '.FILE': CONF, '.SECTION': None}))
        except hp._TokenError as error:
            expected = ('error', error.code)
        try:
            words, section = agent.haproxy_words(line, 7)
            got = ('ok', words)
        except agent.HaproxyTokenError as error:
            got, section = ('error', str(error)), False
        assert got == expected or section, line


def test_agent_walk_attaches_statements_to_haproxy_cfg_and_loaded_conf_d_files(tmp_path, monkeypatch):
    root = tmp_path / 'haproxy'
    (root / 'conf.d').mkdir(parents=True)
    (root / 'haproxy.cfg').write_text(PACKAGED)
    (root / 'conf.d' / 'a.cfg').write_text('program x\n command /bin/x\n')
    (root / 'conf.d' / 'a.cfg.cfg').write_text('program y\n command /bin/y\n')
    roots = (str(root),)
    for name, value in (('PERSISTENCE_ROOTS', roots), ('PERSISTENCE_FILES', ()), ('NESTED_PERSISTENCE_FILES', ()),
                        ('NESTED_PERSISTENCE_ROOTS', roots), ('HAPROXY_CONF', str(root / 'haproxy.cfg'))):
        monkeypatch.setattr(agent, name, value)
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(root / 'haproxy.cfg')]['haproxy'] == agent.parse_haproxy_conf(PACKAGED.encode())
    assert rows[str(root / 'conf.d' / 'a.cfg')]['haproxy'] == agent.parse_haproxy_conf(b'program x\n command /bin/x\n')
    assert 'haproxy' not in rows[str(root / 'conf.d' / 'a.cfg.cfg')]
    assert 's3cr3t-stats' not in repr(result) and '$6$saltsalt' not in repr(result)
    plain = agent.persistence_inventory(time.monotonic() + 5)
    assert all('haproxy' not in r for r in plain['entries'])


def test_startup_page_attaches_the_evaluation_and_catalog_counts(admin):
    text = PACKAGED.replace(' --password=hunter2', '').replace(' token=abc', '')
    entries = [_entry(text),
               {'path': '/etc/haproxy/conf.d/10-app.cfg', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4,
                'mtime_ns': 1, 'sha256': 'a' * 64}]
    inv = {'scope': ['/etc/haproxy'], 'state': 'collected', 'entries': entries, 'gaps': [], 'skipped': 0, 'missing_roots': []}
    persistence.validate(inv)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    data = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in data['items']}
    assert rows[CONF]['haproxy_state'] == 'parsed' and rows[CONF]['haproxy']['program_count'] == 1
    assert [g['code'] for g in rows[CONF]['haproxy']['gaps']] == ['config_directory_file_not_reported']
    assert rows['/etc/haproxy/conf.d/10-app.cfg']['haproxy_state'] == 'not_reported'
    labels = {c['id']: c['label'] for c in data['catalog']}
    assert labels['haproxy'].endswith('· 1 program section, 1 external check, 1 Lua file')
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': 'check-app'}).json()['items']
    assert [r['path'] for r in found] == [CONF]


_WORDS = ['global', 'defaults', 'backend b', 'frontend f', 'listen l', 'program p', 'program', 'userlist u',
          'defaults d from x', 'master-worker', 'external-check', 'external-check preserve-env',
          'insecure-fork-wanted', 'no insecure-fork-wanted', 'user haproxy', 'user a b', 'uid 0', 'group g',
          'gid 1 2', 'chroot /jail', 'lua-load /a.lua x', 'lua-load', 'lua-load-per-thread rel.lua',
          'lua-prepend-path /p cpath', 'default-path config', 'default-path origin /o', 'default-path bad',
          'option external-check', 'option external-check x', 'no option external-check', 'option httpchk GET /',
          'option httplog', 'option start-on-reload', 'no option start-on-reload', 'option start-on-reload x',
          'external-check command /bin/c', 'external-check command rel', 'external-check path /bin',
          'external-check command', 'server s 1.2.3.4:80 check', 'server-template t 3 a:1', 'server',
          'command /bin/x -a', 'command', 'command "" y', 'stats auth a:b', 'bind :80', 'log global', 'mode http',
          'no log', 'default mode', 'no bogus', '.if 1', '.if 0', '.if defined(X)', '.elif 1', '.else', '.endif',
          '.warning hi', '.notice', '.diag a b', '.alert', '.bogus', '[scope]', '# comment', '', '"user" "x y"',
          'log "${.LINE}"', 'log "$HOME"', 'log "unterminated', 'log \\x4', 'log "${.SECTION}"']


def test_random_configurations_evaluate_like_the_full_file():
    rng = random.Random(1555)
    compared = 0
    for _ in range(3000):
        lines = [rng.choice(['', ' ', '\t']) + rng.choice(_WORDS) + rng.choice(['', '', ' ', ' # tail', '\r x'])
                 for _ in range(rng.randint(0, 14))]
        text = '\n'.join(lines)
        if rng.random() < 0.8:
            text += '\n'
        report = _report(text)
        if report['inexact'] or any(s['error'] == 'agent_line_withheld' for s in report['statements']):
            continue
        compared += 1
        _same(_view(text), _full(text))
    assert compared > 1500
