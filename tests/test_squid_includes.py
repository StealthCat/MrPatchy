"""Squid include files resolve from the startup inventory (#1519 increment 4).

Agents reduce every regular file under /etc/squid with the squid.conf line rules and never expand a glob.
The controller resolves each absolute include word below /etc/squid against a complete inventory with the
glob(3) rules squid uses (per-word sorted matches, * and ? never match a leading dot, no match is fatal) and
hands the matched files to app/squid_helpers. These tests compare that path with the contract run on the
full original files and a real filesystem glob, and check that every include the inventory cannot prove
stays an explicit blocking gap.
"""
import glob
import json
import os
import random
import time

from app import persistence, squid_helpers as sh, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = persistence.SQUID_CONF
DEBIAN = '/etc/squid/conf.d/debian.conf'
PACKAGED = ('acl localnet src 10.0.0.0/8\n'
            'http_access allow localhost manager\n'
            'include /etc/squid/conf.d/*.conf\n'
            'http_access deny all\n'
            'http_port 3128\n')
# Ubuntu 24.04 squid 6.13 /etc/squid/conf.d/debian.conf.
DEBIAN_TEXT = ('#\n# Squid configuration settings for Debian\n#\n\n'
               '# Logs are managed by logrotate on Debian\nlogfile_rotate 0\n\n'
               '# For extra security Debian packages only allow\n# localhost to use the proxy on new installs\n#\n'
               'http_access allow localnet\n')


def _entry(path, text=None, kind='regular', report=True):
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text or ''), 'mtime_ns': 0}
    if kind == 'symlink':
        return {**row, 'target': '/srv/elsewhere'}
    row['sha256'] = '0' * 64
    if report:
        data = text.encode('utf-8') if isinstance(text, str) else text
        row['squid'] = agent.parse_squid_conf(data)
        persistence.validate_squid(row['squid'], path)
    return row


def _inventory(files, state='collected', extra=()):
    entries = [_entry(p, t) for p, t in files.items()] + list(extra)
    inv = {'scope': ['/etc/squid'], 'state': state, 'entries': entries, 'gaps': [] if state == 'collected' else [
        'Inventory: Persistence inventory budget exhausted'], 'skipped': 0,
        'missing_roots': []}
    persistence.validate(inv)
    return inv


def _view(files, **kwargs):
    inv = _inventory(files, **kwargs)
    conf = next(e for e in inv['entries'] if e['path'] == CONF)
    return si.squid_view(conf, inv)


def _codes(view):
    return [g['code'] for g in view['gaps']]


def _full(files, includes):
    return sh.evaluate({'config': {'path': CONF, 'text': files[CONF]}, 'includes': includes})


def _gaps(gaps):
    return sorted(json.dumps({k: v for k, v in g.items() if k != 'blocking'}, sort_keys=True) for g in gaps)


def _same(view, full):
    # The view bounds lists and strings for the page (64 entries, 300 characters) exactly as for squid.conf alone.
    assert view['helpers'] == si._squid_bounded(full['helpers'][:64])
    assert view['run_as'] == full['run_as']
    assert _gaps(view['gaps']) == _gaps(si._squid_bounded(full['gaps'][:100]))
    assert view['complete'] == full['complete']


def test_packaged_conf_d_include_is_resolved_and_complete():
    files = {CONF: PACKAGED, DEBIAN: DEBIAN_TEXT}
    view = _view(files)
    assert view['complete'] is True and view['gaps'] == [] and view['helpers'] == []
    assert view['included_files'] == [DEBIAN] and view['included_file_count'] == 1
    _same(view, _full(files, {'/etc/squid/conf.d/*.conf': [{'path': DEBIAN, 'text': DEBIAN_TEXT}]}))
    assert view['authorizes_response'] is False and view['origin'] == 'not_assessed'
    # Without the inventory (the earlier call shape) the include stays unobserved.
    assert _codes(si.squid_view(_entry(CONF, PACKAGED))) == ['include_not_observed']


def test_helpers_and_run_as_from_included_files_follow_squid_order():
    files = {CONF: 'url_rewrite_program /bin/rw a\ninclude /etc/squid/conf.d/*.conf\nauth_param basic program /bin/last\n'
                   'cache_effective_user late\n',
             '/etc/squid/conf.d/10-first.conf': 'url_rewrite_program b\ncache_effective_user proxy\n',
             '/etc/squid/conf.d/20-second.conf': 'auth_param basic program /bin/early -x\n'
                                                 'external_acl_type g %LOGIN /usr/lib/squid/ext_unix_group_acl -p\n'}
    view = _view(files)
    matches = [{'path': p, 'text': files[p]} for p in ('/etc/squid/conf.d/10-first.conf', '/etc/squid/conf.d/20-second.conf')]
    _same(view, _full(files, {'/etc/squid/conf.d/*.conf': matches}))
    assert view['complete'] is True and view['included_files'] == [m['path'] for m in matches]
    rewrite = view['helpers'][0]
    assert rewrite['argv'] == ['(rw)', 'a', 'b']
    assert [line['file'] for line in rewrite['lines']] == [CONF, '/etc/squid/conf.d/10-first.conf']
    auth = next(h for h in view['helpers'] if h['kind'] == 'auth')
    assert auth['executable'] == '/bin/last'
    assert view['run_as']['user'] == 'late'


def test_glob_rules_hidden_names_wildcards_literals_and_nested_includes():
    files = {CONF: 'include /etc/squid/conf.d/*.conf /etc/squid/extra/?.cfg\ninclude /etc/squid/literal.conf\n',
             '/etc/squid/conf.d/a.conf': 'url_rewrite_program /bin/a\n',
             '/etc/squid/conf.d/.hidden.conf': 'url_rewrite_program /bin/hidden\n',
             '/etc/squid/conf.d/b.conf.dpkg-old': 'url_rewrite_program /bin/old\n',
             '/etc/squid/conf.d/c.conf': 'include /etc/squid/nested/*.conf\n',
             '/etc/squid/nested/n.conf': 'url_rewrite_program n\n',
             '/etc/squid/extra/x.cfg': 'url_rewrite_program x\n',
             '/etc/squid/extra/xy.cfg': 'url_rewrite_program xy\n',
             '/etc/squid/literal.conf': 'store_id_program /bin/store\n'}
    view = _view(files)
    assert view['complete'] is True, view['gaps']
    # Listed in the order squid looks the include words up: all words of one line before any nested include.
    assert view['included_files'] == ['/etc/squid/conf.d/a.conf', '/etc/squid/conf.d/c.conf', '/etc/squid/extra/x.cfg',
                                      '/etc/squid/nested/n.conf', '/etc/squid/literal.conf']
    assert view['helpers'][0]['argv'] == ['(a)', 'n', 'x']
    assert 'hidden' not in json.dumps(view) and '/bin/old' not in json.dumps(view)


def test_no_match_is_squids_fatal_error_only_when_collection_is_complete():
    files = {CONF: PACKAGED}
    view = _view(files)
    assert _codes(view) == ['include_no_match'] and view['complete'] is False
    incomplete = _view(files, state='incomplete')
    assert sorted(_codes(incomplete)) == ['include_collection_incomplete', 'include_not_observed']
    assert all(g['blocking'] for g in incomplete['gaps'])


def test_includes_the_inventory_cannot_prove_stay_blocking_gaps():
    cases = {
        'include /usr/share/squid/x.conf': 'include_outside_collection',
        'include conf.d/*.conf': 'include_outside_collection',
        'include /etc/squid/../squid2/x.conf': 'include_outside_collection',
        'include /etc/squid//conf.d/a.conf': 'include_outside_collection',
        'include /etc/squidx/a.conf': 'include_outside_collection',
        'include /etc/squid/conf.d/[ab].conf': 'include_pattern_unmodelled',
        'include /etc/squid/*/a.conf': 'include_pattern_unmodelled',
    }
    for line, code in cases.items():
        view = _view({CONF: line + '\n', '/etc/squid/conf.d/a.conf': 'url_rewrite_program /bin/a\n'})
        assert sorted(_codes(view)) == sorted(['include_not_observed', code]), line
        assert view['complete'] is False and view['helpers'] == [] and view['included_files'] == []


def test_symlinks_directories_undecodable_and_older_agent_files_are_not_guessed():
    base = {CONF: 'include /etc/squid/conf.d/*\n'}
    link = _view(base, extra=[_entry('/etc/squid/conf.d/a', kind='symlink')])
    assert 'include_behind_symlink' in _codes(link) and 'include_not_observed' in _codes(link)
    linked_dir = _view({CONF: 'include /etc/squid/conf.d/sub/*.conf\n'}, extra=[_entry('/etc/squid/conf.d', kind='symlink')])
    assert 'include_behind_symlink' in _codes(linked_dir)
    directory = _view({**base, '/etc/squid/conf.d/sub/x.conf': 'url_rewrite_program /bin/x\n'})
    gap = next(g for g in directory['gaps'] if g['code'] == 'include_matches_directory')
    assert gap['file'] == '/etc/squid/conf.d/sub' and gap['blocking'] is True and directory['helpers'] == []
    undecodable = _view(base, extra=[_entry('/etc/squid/conf.d/bad', b'url_rewrite_program \xff\n')])
    assert 'include_undecodable' in _codes(undecodable)
    older = _view(base, extra=[_entry('/etc/squid/conf.d/old', 'url_rewrite_program /bin/old\n', report=False)])
    assert 'include_not_reported' in _codes(older) and older['complete'] is False


def test_uncertain_locale_order_is_blocking_but_still_evaluated():
    files = {CONF: 'include /etc/squid/conf.d/*.conf\n',
             '/etc/squid/conf.d/B.conf': 'url_rewrite_program /bin/upper\n',
             '/etc/squid/conf.d/a.conf': 'url_rewrite_program lower\n'}
    view = _view(files)
    assert _codes(view) == ['include_order_uncertain'] and view['complete'] is False
    assert view['helpers'][0]['argv'] == ['(upper)', 'lower']
    for names in (('a-b.conf', 'ab.conf'), ('a_1.conf', 'a.conf'), ('é.conf', 'e.conf')):
        files = {CONF: 'include /etc/squid/conf.d/*.conf\n', **{f'/etc/squid/conf.d/{n}': '' for n in names}}
        assert 'include_order_uncertain' in _codes(_view(files)), names
    plain = {CONF: 'include /etc/squid/conf.d/*.conf\n', '/etc/squid/conf.d/10-a.conf': '',
             '/etc/squid/conf.d/20-b.conf': '', '/etc/squid/conf.d/debian.conf': ''}
    assert _view(plain)['complete'] is True


def test_agent_gaps_in_included_files_name_the_file():
    files = {CONF: PACKAGED, DEBIAN: 'auth_param basic program /usr/lib/squid/basic_ldap_auth -w hunter2 -b dc=x\n'
                                    + 'acl x src ' + 'a' * 9000 + '\n'}
    view = _view(files)
    assert 'hunter2' not in json.dumps(view)
    inexact = next(g for g in view['gaps'] if g['code'] == 'agent_value_inexact')
    assert inexact['file'] == DEBIAN and inexact['line'] == 1 and inexact['blocking'] is True
    long_line = [g for g in view['gaps'] if g['code'] == 'line_too_long']
    assert {g['file'] for g in long_line} == {DEBIAN}
    truncated = {CONF: PACKAGED, DEBIAN: 'url_rewrite_program a\n' * (agent.SQUID_STATEMENTS + 5)}
    assert 'statement_limit_reached' in _codes(_view(truncated))


def test_unread_includes_add_no_gaps_and_self_includes_hit_the_depth_limit():
    files = {CONF: 'if false\ninclude /usr/share/squid/x.conf\nendif\nurl_rewrite_program /bin/rw\n'}
    view = _view(files)
    assert view['complete'] is True and view['gaps'] == []
    loop = {CONF: 'include /etc/squid/loop.conf\n', '/etc/squid/loop.conf': 'include /etc/squid/loop.conf\n'}
    view = _view(loop)
    assert 'include_too_deep' in _codes(view) and view['complete'] is False
    assert view['included_files'] == ['/etc/squid/loop.conf']


def test_startup_page_resolves_includes_and_marks_included_rows(admin):
    inv = _inventory({CONF: PACKAGED, DEBIAN: DEBIAN_TEXT + 'url_rewrite_program /usr/local/bin/rw\n',
                      '/etc/squid/passwd': 'alice:$apr1$hash\n'})
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    data = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in data['items']}
    assert rows[CONF]['squid']['complete'] is True and rows[CONF]['squid']['included_files'] == [DEBIAN]
    assert rows[CONF]['squid']['helper_count'] == 1
    assert rows[DEBIAN]['squid_state'] == 'included_parsed' and rows[DEBIAN]['squid_statements'] == 1
    assert 'squid' not in rows[DEBIAN] and rows['/etc/squid/passwd']['squid_statements'] == 0
    assert '$apr1$hash' not in json.dumps(data)
    labels = {c['id']: c['label'] for c in data['catalog']}
    assert labels['squid'].endswith('· 1 parsed helper program')
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': '/usr/local/bin/rw'}).json()['items']
    assert [r['path'] for r in found] == [DEBIAN]


_NAMES = ['a.conf', 'b.conf', 'c.conf', '10-x.conf', 'z.cfg', '.h.conf', 'q.conf']
_DIRS = ['conf.d', 'more']
_LINES = ['url_rewrite_program /bin/{n}', 'url_rewrite_program {n}', 'store_id_program /bin/{n}',
          'auth_param basic program /bin/{n}', 'cache_effective_user u{n}', 'external_acl_type e{n} %LOGIN /bin/{n}',
          'acl x src {n}', '# include /etc/squid/conf.d/*.conf']
_CONTROL = ['if true', 'if false', 'else', 'endif']
_PATTERNS = ['/etc/squid/{d}/*.conf'] * 4 + ['/etc/squid/{d}/*', '/etc/squid/{d}/?.conf', '/etc/squid/{d}/a.conf',
                                             '/etc/squid/{d}/missing.conf', '/etc/squid/{d}/*.cfg']


def _random_file(rng, depth):
    lines = []
    for _ in range(rng.randint(0, 5)):
        roll = rng.random()
        if roll < 0.06:
            lines.append(rng.choice(_CONTROL))
        elif roll < (0.35 if depth < 1 else 0.06):
            words = [rng.choice(_PATTERNS).format(d=rng.choice(_DIRS)) for _ in range(rng.choice((1, 1, 2)))]
            lines.append('include ' + ' '.join(words))
        else:
            lines.append(rng.choice(_LINES).format(n=rng.randint(0, 9)))
    return '\n'.join(lines) + '\n'


def test_random_multi_file_configurations_match_a_real_glob(tmp_path):
    rng = random.Random(15194)
    compared = resolved = 0
    for case in range(400):
        root = tmp_path / str(case)
        files = {CONF: _random_file(rng, 0)}
        for directory in _DIRS:
            if rng.random() < 0.9:
                for name in rng.sample(_NAMES, rng.randint(1, 4)):
                    files[f'/etc/squid/{directory}/{name}'] = _random_file(rng, 1)
        for path, text in files.items():
            local = root / path[len('/etc/squid/'):]
            local.parent.mkdir(parents=True, exist_ok=True)
            local.write_text(text)
        includes = {}
        for text in files.values():
            for line in text.splitlines():
                if line.startswith('include '):
                    for word in line[8:].split():
                        found = sorted(glob.glob(str(root) + word[len('/etc/squid'):]))
                        includes[word] = [{'path': '/etc/squid' + p[len(str(root)):], 'text': open(p).read()}
                                          for p in found if os.path.isfile(p)]
        view = _view(files)
        if any(g['code'] == 'include_order_uncertain' for g in view['gaps']):
            continue
        compared += 1
        full = _full(files, includes)
        _same(view, full)
        resolved += bool(view['complete'] and view['included_files'] and view['helpers'])
    assert compared > 300 and resolved > 50, (compared, resolved)


# Characters Python's str.split() treats as whitespace but squid's strwordtok (xisspace, ASCII only) keeps in a word.
_NOT_SQUID_SPACE = ('\x1c', '\x1d', '\x1e', '\x1f', '\x85', '\xa0', ' ', '　')


def test_include_words_split_only_on_squid_ascii_whitespace():
    for sep in _NOT_SQUID_SPACE:
        word = '/etc/squid/a.conf' + sep + '/etc/squid/b.conf'
        files = {CONF: 'include ' + word + '\n',
                 '/etc/squid/a.conf': 'http_port 3128\n',
                 '/etc/squid/b.conf': 'http_port 3129\n',
                 # squid reads one word: the file b.conf under the directory "a.conf<sep>".
                 word: 'url_rewrite_program /usr/local/bin/rewriter\n'}
        view = _view(files)
        assert view['included_files'] == [word], repr(sep)
        assert [h['executable'] for h in view['helpers']] == ['/usr/local/bin/rewriter'], repr(sep)
        _same(view, _full(files, {word: [{'path': word, 'text': files[word]}]}))
        # Without the planted file squid finds no match and refuses to start; the two halves are never read.
        del files[word]
        view = _view(files)
        assert _codes(view) == ['include_no_match'] and view['complete'] is False, repr(sep)
        assert view['included_files'] == [], repr(sep)


def test_evaluator_include_words_use_squid_whitespace():
    assert sh.split_words(' a\tb\x0bc\x0cd\re \n') == ['a', 'b', 'c', 'd', 'e']
    assert sh.split_words('a\x1cb\xa0c') == ['a\x1cb\xa0c']
    text = 'url_rewrite_program /bin/x\n'
    result = sh.evaluate({'config': {'path': CONF, 'text': 'include /etc/squid/a.conf\x1c/etc/squid/b.conf\n'},
                          'includes': {'/etc/squid/a.conf': [{'path': '/etc/squid/a.conf', 'text': text}],
                                       '/etc/squid/b.conf': [{'path': '/etc/squid/b.conf', 'text': text}]}})
    assert [g['code'] for g in result['gaps']] == ['include_not_observed'] and result['complete'] is False
    assert result['gaps'][0]['pattern'] == '/etc/squid/a.conf\x1c/etc/squid/b.conf' and result['helpers'] == []
