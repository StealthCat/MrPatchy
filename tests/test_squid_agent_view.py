"""Agent-reported squid.conf lines evaluate exactly like the full file (#1519 increment 3).

Agents cannot import the controller. They split /etc/squid/squid.conf into the logical lines Squid 6.10
reads with their own copy of the parseOneConfigFile() rules and keep text only for the lines
app/squid_helpers acts on. The controller validates the report, rebuilds text and runs the contract.
These tests compare that path with the contract run on the full original text, over hand-written cases
and a seeded random grammar, check that credentials and other values stay on the host, and check that
the validator rejects reports an agent never produces.
"""
import copy
import json
import random
import time

import pytest

from app import persistence, squid_helpers as sh, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = persistence.SQUID_CONF
# Ubuntu 24.04 squid 6.13 /etc/squid/squid.conf, abridged: the shipped file is about 9000 comment lines
# around these directives.
PACKAGED = (
    '#\tWELCOME TO SQUID 6.13\n'
    '#\t----------------------------\n'
    '#\n'
    '#  TAG: auth_param\n'
    '#\tauth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd\n'
    'acl localnet src 10.0.0.0/8\t# RFC 1918 local private network (LAN)\n'
    'acl SSL_ports port 443\n'
    'acl Safe_ports port 80\t\t# http\n'
    'http_access deny !Safe_ports\n'
    'http_access allow localhost manager\n'
    'http_access deny manager\n'
    'include /etc/squid/conf.d/*.conf\n'
    'http_access allow localhost\n'
    'http_access deny all\n'
    'http_port 3128\n'
    'coredump_dir /var/spool/squid\n'
    'refresh_pattern ^ftp:\t\t1440\t20%\t10080\n'
    'refresh_pattern .\t\t0\t20%\t4320\n'
)
HELPERS = (
    'cachemgr_passwd s3cr3t-manager all\n'
    'url_rewrite_program /usr/local/bin/rewrite \\\n'
    '   --mode fast\n'
    'redirect_program -x\n'
    'store_id_program /usr/lib/squid/storeid_file_rewrite /etc/squid/storeid.db\n'
    'auth_param basic program /usr/lib/squid/basic_ldap_auth -b dc=example -D cn=proxy -w hunter2 -f uid=%s ldap\n'
    'auth_param basic realm Proxy\n'
    'external_acl_type groups ttl=60 %LOGIN /usr/lib/squid/ext_unix_group_acl -p\n'
    'cache_effective_user proxy\n'
    'cache_effective_group proxy\n'
)


def _report(text):
    report = agent.parse_squid_conf(text.encode('utf-8') if isinstance(text, str) else text)
    persistence.validate_squid(report, CONF)
    return report


def _entry(text):
    return {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text),
            'mtime_ns': 0, 'sha256': '0' * 64, 'squid': _report(text)}


def _view(text):
    return si.squid_view(_entry(text))


def _full(text):
    return sh.evaluate({'config': {'path': CONF, 'text': text}, 'includes': {}})


def _gaps(gaps):
    return sorted(json.dumps({k: v for k, v in g.items() if k != 'blocking'}, sort_keys=True) for g in gaps)


def _same(view, full):
    assert view['helpers'] == full['helpers']
    assert view['run_as'] == full['run_as']
    assert _gaps(view['gaps']) == _gaps(full['gaps'])
    assert view['complete'] == full['complete']


def test_packaged_configuration_matches_the_full_file_and_keeps_only_the_include():
    report = _report(PACKAGED)
    assert report['statements'] == [{'line': 12, 'end': 12, 'text': 'include /etc/squid/conf.d/*.conf'}]
    view = _view(PACKAGED)
    _same(view, _full(PACKAGED))
    assert view['helpers'] == [] and view['complete'] is False
    assert [g['code'] for g in view['gaps']] == ['include_not_observed'] and view['gaps'][0]['blocking'] is True
    assert view['run_as']['user_source'] == 'compiled_default'
    assert view['authorizes_response'] is False and view['origin'] == 'not_assessed'


def test_helpers_continuations_aliases_and_run_as_are_reproduced():
    text = HELPERS.replace(' -w hunter2', '')
    view = _view(text)
    _same(view, _full(text))
    assert view['complete'] is True and view['helper_count'] == 4
    rewrite = view['helpers'][0]
    assert rewrite['kind'] == 'url_rewrite' and rewrite['argv'] == ['(rewrite)', '--mode', 'fast', '-x']
    assert [line['line'] for line in rewrite['lines']] == [2, 4]
    assert view['run_as']['user'] == 'proxy' and view['run_as']['group'] == 'proxy'


def test_credentials_and_other_values_stay_on_the_host():
    report = _report(HELPERS)
    dumped = json.dumps(report)
    assert 'hunter2' not in dumped and 's3cr3t-manager' not in dumped and 'cachemgr_passwd' not in dumped
    assert 'realm Proxy' in dumped  # every auth_param line is kept: the contract checks each scheme
    auth = next(s for s in report['statements'] if 'basic_ldap_auth' in (s['text'] or ''))
    assert '-w [REDACTED]' in auth['text'] and auth['line'] in report['inexact']
    view = si.squid_view({**_entry(''), 'squid': report})
    assert {'code': 'agent_value_inexact', 'line': auth['line']}.items() <= next(
        g for g in view['gaps'] if g['code'] == 'agent_value_inexact').items()
    assert view['complete'] is False
    for text in ('auth_param basic program /x -w"a b" -D c', "auth_param basic program /x -w 'a b'",
                 'auth_param basic program /x -wsecret', 'external_acl_type a %LOGIN /x password=abc'):
        statement = _report(text + '\n')['statements'][0]
        assert 'secret' not in statement['text'] and 'a b' not in statement['text'] and 'abc' not in statement['text']


def test_dropped_lines_with_macros_still_report_the_runtime_macro_gap():
    text = 'if ${process_number} = 1\nacl me src ${service_name}\nendif\nvisible_hostname ${process_name}\n'
    report = _report(text)
    assert [s['text'] for s in report['statements']] == ['if ${process_number} = 1', None, 'endif', None]
    assert 'visible_hostname' not in json.dumps(report)
    _same(_view(text), _full(text))


def test_long_lines_and_unmodelled_helpers_match_and_keep_only_names():
    text = ('pinger_program /usr/lib/squid/pinger --secret\n' + 'acl x src ' + 'a' * 9000 + '\n'
            'url_rewrite_program /bin/rw \\\n' + '#' + 'b' * 9000 + '\n' + '  --tail\n')
    report = _report(text)
    assert report['statements'][0]['text'] == 'pinger_program' and report['long_lines'] == [2, 4]
    _same(_view(text), _full(text))
    text = 'logfile_daemon /usr/lib/squid/log_file_daemon ${service_name}-${process_number}\n'
    assert _report(text)['statements'][0]['text'] == 'logfile_daemon ${service_name} ${process_number}'
    _same(_view(text), _full(text))


def test_long_kept_text_and_trailing_backslash_are_cut_and_flagged():
    text = 'url_rewrite_program /bin/rw ' + 'x' * 600 + '\nurl_rewrite_program /bin/rw a\\ \n'
    report = _report(text)
    assert all(len(s['text']) <= persistence.CRON_COMMAND_LIMIT for s in report['statements'])
    assert report['statements'][1]['text'] == 'url_rewrite_program /bin/rw a'
    assert report['inexact'] == [1, 2]
    assert _view(text)['complete'] is False


def test_undecodable_files_and_older_agents_are_explained():
    for data, reason in ((b'url_rewrite_program /x\n\x00', 'nul_byte'), (b'url_rewrite_program /\xff\n', 'invalid_utf8')):
        report = agent.parse_squid_conf(data)
        assert report == {'parsed': False, 'error': reason, 'statements': [], 'long_lines': [], 'inexact': [],
                          'truncated': False}
        persistence.validate_squid(report, CONF)
        assert si.squid_state({'path': CONF, 'kind': 'regular', 'squid': report}) == 'undecodable'
    assert si.squid_state({'path': CONF, 'kind': 'regular'}) == 'not_reported'
    assert si.squid_state({'path': CONF, 'kind': 'symlink'}) == 'not_followed'
    assert si.squid_state({'path': '/etc/squid/conf.d/debian.conf', 'kind': 'regular'}) is None


def test_statement_limit_is_a_blocking_gap():
    text = 'auth_param basic realm x\n' * (agent.SQUID_STATEMENTS + 5)
    report = _report(text)
    assert report['truncated'] is True and len(report['statements']) == agent.SQUID_STATEMENTS
    view = si.squid_view({**_entry(''), 'squid': report})
    assert any(g['code'] == 'statement_limit_reached' and g['blocking'] for g in view['gaps'])
    assert view['complete'] is False


def test_agent_and_controller_rules_agree():
    assert agent.SQUID_CONF == persistence.SQUID_CONF
    assert agent.SQUID_STATEMENTS == persistence.SQUID_STATEMENTS
    assert agent.SQUID_LONG_LINES == persistence.SQUID_LONG_LINES
    assert agent.SQUID_C_SPACE == persistence.SQUID_C_SPACE == sh.C_SPACE
    assert agent.SQUID_W_SPACE == persistence.SQUID_W_SPACE == sh.W_SPACE
    assert agent.SQUID_BUFSIZ == sh.BUFSIZ
    assert agent.SQUID_MACROS == persistence.SQUID_MACROS == sh.MACROS
    assert agent.SQUID_UNMODELLED == persistence.SQUID_UNMODELLED == sh.UNMODELLED_HELPERS
    assert agent.SQUID_HELPERS == persistence.SQUID_HELPERS == set(sh.REDIRECT + sh.STORE_ID) | {'auth_param', 'external_acl_type'}
    assert agent.SQUID_SETTINGS == persistence.SQUID_SETTINGS
    for text in ('if 1', 'if', 'ifx', 'else', 'endif\tx', 'include /x', 'include', 'include\t/x', 'includes /x',
                 'url_rewrite_program', 'url_rewrite_program\vx', 'auth_param basic', 'pinger_program x', 'acl x'):
        assert agent.squid_statement_kind(text) == persistence.squid_statement_kind(text), text


BASE = 'url_rewrite_program /bin/rw a\n'


@pytest.mark.parametrize('mutate', [
    lambda r: r.update(extra=1),
    lambda r: r.update(parsed='yes'),
    lambda r: r.update(error='nul_byte'),
    lambda r: r['statements'][0].update(text='acl secret src 10.0.0.0/8'),
    lambda r: r['statements'][0].update(text='pinger_program /usr/lib/squid/pinger'),
    lambda r: r['statements'][0].update(text='pinger_program\t${process_name}'),
    lambda r: r['statements'][0].update(text='pinger_program ${process_name}x'),
    lambda r: r['statements'][0].update(text='url_rewrite_program /bin/rw\\'),
    lambda r: r['statements'][0].update(text='url_rewrite_program /bin/rw '),
    lambda r: r['statements'][0].update(text=' url_rewrite_program /bin/rw'),
    lambda r: r['statements'][0].update(text='#url_rewrite_program /bin/rw'),
    lambda r: r['statements'][0].update(text='url_rewrite_program /bin/rw\nacl x'),
    lambda r: r['statements'][0].update(text='url_rewrite_program ' + 'x' * 600),
    lambda r: r['statements'][0].update(text=''),
    lambda r: r['statements'][0].update(line=0),
    lambda r: r['statements'][0].update(end=0),
    lambda r: r['statements'].append(dict(r['statements'][0])),
    lambda r: r['statements'][0].update(extra=1),
    lambda r: r.update(inexact=[99]),
    lambda r: r.update(inexact=[1, 1]),
    lambda r: r.update(long_lines=[3, 2]),
    lambda r: r.update(long_lines=list(range(1, 70))),
    lambda r: r.update(statements=r['statements'] * 1100),
    lambda r: (r['statements'][0].update(text=None), r.update(inexact=[1])),
])
def test_validator_rejects_reports_agents_never_produce(mutate):
    report = _report(BASE)
    persistence.validate_squid(copy.deepcopy(report), CONF)
    bad = copy.deepcopy(report)
    mutate(bad)
    with pytest.raises(ValueError):
        persistence.validate_squid(bad, CONF)


def test_validator_rejects_other_paths_and_errors_with_statements():
    # Every /etc/squid file is an include candidate (#1519 increment 4); paths outside it are not.
    persistence.validate_squid(_report(BASE), '/etc/squid/conf.d/debian.conf')
    for path in ('/etc/squidx/squid.conf', '/etc/squid/', '/etc/squid', '/etc/cron.d/squid'):
        with pytest.raises(ValueError):
            persistence.validate_squid(_report(BASE), path)
    with pytest.raises(ValueError):
        persistence.validate_squid({'parsed': False, 'error': 'other', 'statements': [], 'long_lines': [], 'inexact': [],
                                    'truncated': False}, CONF)
    with pytest.raises(ValueError):
        persistence.validate_squid({**_report(BASE), 'parsed': False, 'error': 'nul_byte'}, CONF)


def test_whole_inventory_validation_accepts_the_report_and_metadata_drops_it():
    entry = _entry(PACKAGED + HELPERS)
    inventory = {'scope': ['/etc/squid'], 'entries': [entry], 'entries_examined': 1, 'skipped': 0, 'gaps': [],
                 'missing_roots': [], 'state': 'collected'}
    persistence.validate(inventory)
    assert 'squid' not in persistence.metadata(entry)
    with pytest.raises(ValueError):
        persistence.validate({**inventory, 'entries': [{**entry, 'kind': 'symlink', 'target': '/x'}]})


def test_agent_walk_attaches_lines_to_every_squid_file(tmp_path, monkeypatch):
    squid = tmp_path / 'squid'
    (squid / 'conf.d').mkdir(parents=True)
    (squid / 'squid.conf').write_text(PACKAGED + HELPERS)
    (squid / 'conf.d' / 'debian.conf').write_text('url_rewrite_program /bin/elsewhere\n')
    (squid / 'passwd').write_text('alice:$apr1$hash\n')
    roots = (str(squid),)
    for name, value in (('PERSISTENCE_ROOTS', roots), ('PERSISTENCE_FILES', ()), ('NESTED_PERSISTENCE_FILES', ()),
                        ('NESTED_PERSISTENCE_ROOTS', roots), ('SQUID_CONF', str(squid / 'squid.conf')),
                        ('SQUID_DIR', str(squid))):
        monkeypatch.setattr(agent, name, value)
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(squid / 'squid.conf')]['squid'] == agent.parse_squid_conf((PACKAGED + HELPERS).encode())
    assert rows[str(squid / 'conf.d' / 'debian.conf')]['squid'] == agent.parse_squid_conf(b'url_rewrite_program /bin/elsewhere\n')
    # The password file is reduced too, but none of its lines is a statement the contract reads.
    assert rows[str(squid / 'passwd')]['squid']['statements'] == []
    assert '$apr1$hash' not in repr(result) and 'hunter2' not in repr(result)
    # Without cron job parsing the agent reports metadata only.
    plain = agent.persistence_inventory(time.monotonic() + 5)
    assert all('squid' not in r for r in plain['entries'])


def test_startup_page_attaches_the_evaluation_and_catalog_counts(admin):
    entries = [_entry(PACKAGED + HELPERS.replace(' -w hunter2', '')),
               {'path': '/etc/squid/conf.d/debian.conf', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4,
                'mtime_ns': 1, 'sha256': 'a' * 64}]
    inv = {'scope': ['/etc/squid'], 'state': 'collected', 'entries': entries, 'gaps': [], 'skipped': 0, 'missing_roots': []}
    persistence.validate(inv)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    data = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in data['items']}
    assert rows[CONF]['squid_state'] == 'parsed' and rows[CONF]['squid']['helper_count'] == 4
    # debian.conf comes from an older agent that did not report its lines, so the include stays unobserved.
    assert sorted(g['code'] for g in rows[CONF]['squid']['gaps']) == ['include_not_observed', 'include_not_reported']
    assert 'squid' not in rows['/etc/squid/conf.d/debian.conf'] and 'squid_state' not in rows['/etc/squid/conf.d/debian.conf']
    labels = {c['id']: c['label'] for c in data['catalog']}
    assert labels['squid'].endswith('· 4 parsed helper programs')
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': 'storeid_file_rewrite'}).json()['items']
    assert [r['path'] for r in found] == [CONF]


_PIECES = {
    'directive': ['url_rewrite_program', 'redirect_program', 'store_id_program', 'storeurl_rewrite_program',
                  'auth_param basic program', 'auth_param digest program', 'auth_param basic realm',
                  'auth_param bogus program', 'auth_param', 'external_acl_type g %LOGIN', 'external_acl_type g ttl=5',
                  'external_acl_type', 'cache_effective_user', 'cache_effective_group',
                  'configuration_includes_quoted_values', 'pinger_program', 'logfile_daemon', 'acl x src',
                  'http_port', 'visible_hostname', 'Url_rewrite_program', 'include', 'includex'],
    'value': ['/bin/rw', 'rw', '"/bin/a b"', "'q'", '"bad', '-x', '#tail', 'on', 'off', 'proxy', '/etc/squid/x.conf',
              '${process_name}', '${service_name}', 'parameters("/f")', 'foo(x)', '%SRC', 'a=b', ''],
    'if': ['if true', 'if false', 'if 1 = 1', 'if 1 = 2', 'if ${process_number} = 1', 'if bogus', 'else', 'endif'],
}


def _random_line(rng):
    roll = rng.random()
    if roll < 0.08:
        return '# ' + rng.choice(_PIECES['value'])
    if roll < 0.12:
        return rng.choice(['', '   ', '\t', ' \r'])
    if roll < 0.25:
        return rng.choice(['', ' ', '\t']) + rng.choice(_PIECES['if'])
    words = [rng.choice(_PIECES['directive'])] + [rng.choice(_PIECES['value']) for _ in range(rng.randint(0, 4))]
    line = rng.choice([' ', '  ', '\t']).join(words) + rng.choice(['', '', ' ', '\r junk', '\t'])
    if rng.random() < 0.15:
        line += rng.choice(['\\', ' \\', '\\\\'])
    return rng.choice(['', '', ' ', '\t']) + line


def test_random_configurations_evaluate_like_the_full_file():
    rng = random.Random(1519)
    compared = 0
    for _ in range(2000):
        text = '\n'.join(_random_line(rng) for _ in range(rng.randint(0, 14)))
        if rng.random() < 0.7:
            text += '\n'
        report = _report(text)
        if report['inexact']:
            continue
        compared += 1
        _same(_view(text), _full(text))
    assert compared > 1000
