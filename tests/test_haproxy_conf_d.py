"""The RPM-family unit's /etc/haproxy/conf.d files are evaluated with haproxy.cfg (#1555 increment 6).

The packaged RPM-family haproxy.service starts ``haproxy -Ws -f $CONFIG -f $CFGDIR`` with
CFGDIR=/etc/haproxy/conf.d. HAProxy 2.8 lists a directory argument with scandir(alphasort), skips names that
start with ".", keeps a name only when its first ".cfg" ends it, stat()s the entry (following symlinks and failing
on a broken one) and skips anything that is not a regular file. The files are then parsed after haproxy.cfg as
one configuration, so defaults, default-path and program ids carry across them.

Native evidence (Ubuntu 24.04 haproxy 2.8.30-0ubuntu0.24.04.2, ``haproxy -c -f main.cfg -f conf.d`` with a
``.notice "${.FILE}"`` line in every file, LANG=en_US.UTF-8 and C.utf8 alike): the files were parsed in the
order of NATIVE_ORDER below; .hidden.cfg, x.cfg.cfg, x.cfg~, y.CFG, a FIFO named fifo.cfg and a directory named
sub.cfg were skipped; a symlink link.cfg to a regular file was parsed under its own name; and a broken symlink
zbroken.cfg made HAProxy refuse the configuration. The binary imports scandir and alphasort but not setlocale,
so alphasort compares bytes as in the C locale.
"""
import json
import random
import time

import pytest

from app import haproxy_programs as hp, persistence, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_haproxy_agent_view import _WORDS, _gaps

CONF = persistence.HAPROXY_CONF
DIR = persistence.HAPROXY_CONF_DIR
NATIVE_LISTING = ['b.cfg', 'a.cfg', 'B.cfg', 'ab.cfg', 'a-c.cfg', '_x.cfg', '.hidden.cfg', 'x.cfg.cfg', 'x.cfg~',
                  'y.CFG', '10.cfg', '9.cfg', 'link.cfg', 'fifo.cfg', 'sub.cfg']
NATIVE_ORDER = ['10.cfg', '9.cfg', 'B.cfg', '_x.cfg', 'a-c.cfg', 'a.cfg', 'ab.cfg', 'b.cfg', 'link.cfg']


def _report(text, path):
    report = agent.parse_haproxy_conf(text.encode('utf-8') if isinstance(text, str) else text, path)
    persistence.validate_haproxy(report, path)
    return report


def _entry(path, text=None, kind='regular', report=True):
    entry = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 0, 'mtime_ns': 0, 'sha256': '0' * 64}
    if kind == 'symlink':
        entry['target'] = '/elsewhere'
    if text is not None and report:
        entry['haproxy'] = _report(text, path)
    return entry


def _inventory(entries, state='collected', gaps=()):
    return {'scope': ['/etc/haproxy'], 'state': state, 'entries': entries, 'gaps': list(gaps), 'entries_examined': len(entries),
            'skipped': 0, 'missing_roots': []}


def _view(main, others, **kw):
    entries = [_entry(CONF, main)] + others
    return si.haproxy_view(entries[0], _inventory(entries, **kw))


def _same(view, full):
    for key in ('programs', 'external_checks', 'lua_loads', 'lua_prepend_paths', 'master_worker_in_config'):
        assert view[key] == full[key], key
    assert _gaps([g for g in view['gaps'] if g['code'] != 'config_directory_rpm_unit']) == _gaps(full['gaps'])
    assert view['complete'] == full['complete']


def test_loaded_names_match_native_haproxy_and_agent():
    for name in NATIVE_LISTING + ['.cfg', 'a.cfgx', 'a.conf', 'cfg']:
        path = f'{DIR}/{name}'
        expected = name in NATIVE_ORDER or name in ('fifo.cfg', 'sub.cfg')  # by name; kind is checked separately
        assert persistence.haproxy_loads(path) is expected, name
        assert agent.haproxy_reads(path) is expected, name
    for path in (f'{DIR}/sub.cfg/a.cfg', '/etc/haproxy/a.cfg', '/etc/haproxy/conf.dx/a.cfg', DIR, DIR + '/'):
        assert persistence.haproxy_loads(path) is False and agent.haproxy_reads(path) is False, path
    assert agent.haproxy_reads(CONF) is True


def test_load_order_and_skipped_entries_match_the_native_run():
    # The inventory records regular files and symlinks only: directories are walked (sub.cfg/ holds nothing
    # here) and the FIFO is an excluded non-regular entry, which HAProxy skips as well.
    others = []
    for name in NATIVE_LISTING:
        if name in ('fifo.cfg', 'sub.cfg'):
            continue
        text = f'program p{len(others)}\n command /bin/{name}\n'
        others.append(_entry(f'{DIR}/{name}', text, report=persistence.haproxy_loads(f'{DIR}/{name}')))
    view = _view('global\n', others, gaps=[f'{DIR}/fifo.cfg: Non-regular entry excluded'])
    assert view['evaluated_files'] == [CONF] + [f'{DIR}/{n}' for n in NATIVE_ORDER]
    assert [p['argv'][0] for p in view['programs']] == [f'/bin/{n}' for n in NATIVE_ORDER]
    assert [p['location']['path'] for p in view['programs']] == [f'{DIR}/{n}' for n in NATIVE_ORDER]
    assert view['complete'] is True and [g['code'] for g in view['gaps']] == ['config_directory_rpm_unit']
    assert view['gaps'][0]['blocking'] is False and view['gaps'][0]['detail'].startswith('The RPM-family unit loads 9 .cfg files')
    assert si.haproxy_state(_entry(f'{DIR}/x.cfg.cfg')) is None and si.haproxy_state(_entry(f'{DIR}/.hidden.cfg')) is None


def test_state_carries_across_files_like_the_full_configuration():
    main = ('global\n external-check\n user haproxy\n default-path config\n'
            'defaults\n option external-check\n external-check command /usr/local/bin/check\n')
    first = 'backend app\n server web1 192.0.2.1:80 check\nprogram side\n command /opt/side "${.FILE}"\n'
    second = 'global\n lua-load hook.lua\nprogram side\n command /bin/dup\n'
    paths = [f'{DIR}/10-app.cfg', f'{DIR}/20-dup.cfg']
    view = _view(main, [_entry(paths[1], second), _entry(paths[0], first)])
    full = hp.evaluate([{'path': CONF, 'text': main}, {'path': paths[0], 'text': first}, {'path': paths[1], 'text': second}])
    _same(view, full)
    check = view['external_checks'][0]
    assert check['proxy'] == 'app' and check['command'] == '/usr/local/bin/check' and check['location']['path'] == paths[0]
    assert view['programs'][0]['argv'] == ['/opt/side', paths[0]]
    assert view['lua_loads'][0]['resolved_path'] == f'{DIR}/hook.lua'
    assert 'program_duplicate' in [g['code'] for g in view['gaps']] and view['complete'] is False


def test_unobserved_conf_d_files_are_blocking_gaps():
    cases = [
        ([_entry(f'{DIR}/a.cfg')], 'config_directory_file_not_reported', f'{DIR}/a.cfg'),
        ([_entry(f'{DIR}/a.cfg', b'global\n user \xff\n')], 'config_directory_file_undecodable', f'{DIR}/a.cfg'),
        ([_entry(f'{DIR}/a.cfg', kind='symlink')], 'config_directory_symlink_not_followed', f'{DIR}/a.cfg'),
        ([_entry(DIR, kind='symlink')], 'config_directory_not_followed', DIR),
    ]
    for others, code, path in cases:
        view = _view('global\n', others)
        gap = next(g for g in view['gaps'] if g['code'] == code)
        assert gap['blocking'] is True and gap['path'] == path and view['complete'] is False, code
    for gap in (f'{DIR}/big.cfg: File exceeds 1 MiB inventory limit', f'{DIR}: PermissionError',
                '/etc/haproxy: Custom path inaccessible, symlinked ancestor or replaced directory',
                'Inventory: Persistence inventory budget exhausted'):
        view = _view('global\n', [], state='incomplete', gaps=[gap])
        assert [g['code'] for g in view['gaps']] == ['config_directory_listing_incomplete'] and view['complete'] is False, gap
    for gap in ('/etc/cron.d/x: PermissionError', '/etc/haproxyx: PermissionError', f'{DIR}/fifo.cfg: Non-regular entry excluded'):
        view = _view('global\n', [], state='incomplete', gaps=[gap])
        assert view['gaps'] == [] and view['complete'] is True and view['evaluated_files'] == [CONF], gap


def test_per_file_agent_gaps_name_the_conf_d_file():
    path = f'{DIR}/a.cfg'
    text = 'program p\n command /bin/x --password=hunter2\n log "${.SECTION}"\n'
    view = _view('global\n', [_entry(path, text)])
    found = {(g['code'], g.get('path'), g.get('line')) for g in view['gaps']}
    assert ('agent_value_inexact', path, 2) in found and ('agent_line_withheld', path, 3) in found
    assert 'hunter2' not in json.dumps(view) and view['complete'] is False
    view = _view('global\n', [_entry(path, 'program p\n command /x\n\x00junk\n')])
    assert ('nul_byte', path, 3) in {(g['code'], g.get('path'), g.get('line')) for g in view['gaps']}


def test_dot_file_uses_the_conf_d_path_in_agent_and_controller():
    path = f'{DIR}/a.cfg'
    report = _report('global\n lua-load "${.FILE}.lua"\n', path)
    assert report['statements'][1]['text'] == 'lua-load "${.FILE}.lua"' or report['statements'][1]['text'].startswith('lua-load')
    view = _view('global\n', [_entry(path, 'global\n lua-load "${.FILE}.lua"\n')])
    assert view['lua_loads'][0]['resolved_path'] == path + '.lua'
    words, _ = agent.haproxy_words('x "${.FILE}"', 1, path)
    assert words == ['x', path]


def test_agent_walk_reports_loaded_conf_d_files_only(tmp_path, monkeypatch):
    root = tmp_path / 'haproxy'
    conf_d = root / 'conf.d'
    (conf_d / 'sub.cfg').mkdir(parents=True)
    (root / 'haproxy.cfg').write_text('global\n')
    body = 'program x\n command /bin/x\n userlist u\n user alice password $6$secret\n'
    for name in ('a.cfg', '.hidden.cfg', 'x.cfg.cfg', 'y.CFG', 'README'):
        (conf_d / name).write_text(body)
    (conf_d / 'sub.cfg' / 'b.cfg').write_text(body)
    (conf_d / 'link.cfg').symlink_to(root / 'haproxy.cfg')
    roots = (str(root),)
    for name, value in (('PERSISTENCE_ROOTS', roots), ('PERSISTENCE_FILES', ()), ('NESTED_PERSISTENCE_FILES', ()),
                        ('NESTED_PERSISTENCE_ROOTS', roots), ('HAPROXY_CONF', str(root / 'haproxy.cfg'))):
        monkeypatch.setattr(agent, name, value)
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    with_statements = sorted(p for p, r in rows.items() if 'haproxy' in r)
    assert with_statements == [str(conf_d / 'a.cfg'), str(root / 'haproxy.cfg')]
    assert rows[str(conf_d / 'a.cfg')]['haproxy'] == agent.parse_haproxy_conf(body.encode(), str(conf_d / 'a.cfg'))
    assert rows[str(conf_d / 'link.cfg')]['kind'] == 'symlink' and '$6$secret' not in repr(result)


def test_startup_page_lists_conf_d_programs_with_haproxy_cfg(admin):
    side = f'{DIR}/50-side.cfg'
    entries = [_entry(CONF, 'global\n user haproxy\n'), _entry(side, 'program side\n command /usr/local/bin/side --port 9\n')]
    inv = _inventory(entries)
    persistence.validate(inv)
    assert 'haproxy' not in persistence.metadata(entries[1])
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    data = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in data['items']}
    view = rows[CONF]['haproxy']
    assert view['programs'][0]['id'] == 'side' and view['programs'][0]['location'] == {'path': side, 'line': 1}
    assert view['evaluated_files'] == [CONF, side] and view['complete'] is True
    assert rows[side]['haproxy_state'] == 'parsed' and rows[side]['haproxy_evaluated_with'] == CONF and 'haproxy' not in rows[side]
    labels = {c['id']: c['label'] for c in data['catalog']}
    assert labels['haproxy'].endswith('· 1 program section, 0 external checks, 0 Lua files')
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': '/usr/local/bin/side'}).json()['items']
    assert [r['path'] for r in found] == [side]


def test_conf_d_file_without_an_evaluated_haproxy_cfg_is_not_claimed_as_evaluated(admin):
    side = f'{DIR}/50-side.cfg'
    entries = [_entry(CONF), _entry(side, 'program side\n command /bin/side\n')]
    inv = _inventory(entries)
    persistence.validate(inv)
    with Session() as s:
        s.add(Host(id='two', name='two', address='192.0.2.2', fingerprint='test'))
        s.add(Inspection(id='new2', host_id='two', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    rows = {r['path']: r for r in admin.get('/api/hosts/two/security/startup-inventory').json()['items']}
    assert rows[CONF]['haproxy_state'] == 'not_reported' and rows[side]['haproxy_evaluated_with'] is None


def test_random_multi_file_configurations_evaluate_like_the_full_files():
    rng = random.Random(15556)
    compared = 0
    for _ in range(1500):
        texts = []
        for _ in range(rng.randint(1, 4)):
            lines = [rng.choice(['', ' ', '\t']) + rng.choice(_WORDS) + rng.choice(['', '', ' ', ' # tail'])
                     for _ in range(rng.randint(0, 10))]
            texts.append('\n'.join(lines) + ('\n' if rng.random() < 0.9 else ''))
        names = rng.sample(['00-a.cfg', '10.cfg', '9.cfg', 'B.cfg', 'a.cfg', 'a-b.cfg', '_z.cfg'], len(texts) - 1)
        paths = [CONF] + [f'{DIR}/{n}' for n in names]
        reports = [agent.parse_haproxy_conf(t.encode(), p) for t, p in zip(texts, paths)]
        if any(r['inexact'] or any(s['error'] == 'agent_line_withheld' for s in r['statements']) for r in reports):
            continue
        for report, path in zip(reports, paths):
            persistence.validate_haproxy(report, path)
        entries = [{**_entry(p), 'haproxy': r} for p, r in zip(paths, reports)]
        rng.shuffle(entries)
        main = next(e for e in entries if e['path'] == CONF)
        view = si.haproxy_view(main, _inventory(entries))
        order = [CONF] + sorted(paths[1:], key=lambda p: p.encode())
        full = hp.evaluate([{'path': p, 'text': texts[paths.index(p)]} for p in order])
        _same(view, full)
        assert view['evaluated_files'] == order
        compared += 1
    assert compared > 700


@pytest.mark.parametrize('path', [f'{DIR}/a.cfg', f'{DIR}/10-app.cfg'])
def test_validator_accepts_loaded_conf_d_paths(path):
    assert persistence.validate_haproxy(_report('program p\n command /bin/p\n', path), path) == 2
