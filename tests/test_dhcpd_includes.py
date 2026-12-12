"""Files that /etc/dhcp/dhcpd.conf and /etc/ltsp/dhcpd.conf include are read by agents, validated by the
controller and evaluated in Startup Files (#1593 increment 8)."""
from __future__ import annotations

import copy
import random
import time

import pytest

from app import dhcpd_execute as de
from app import persistence, startup_inventory
from target import agent

CONF = '/etc/dhcp/dhcpd.conf'
LTSP = '/etc/ltsp/dhcpd.conf'
SECRET = 'c2VjcmV0LW5vdC1yZWFs'


def _row(path, text, **extra):
    row = {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1,
           'sha256': 'a' * 64, 'dhcpd': agent.parse_dhcpd(text.encode())}
    row.update(extra)
    return row


def _reader(files):
    """A fake agent reader over {path: text | state}."""
    calls = []

    def read(path, deadline):
        calls.append(path)
        value = files.get(path, 'absent')
        if value in ('absent', 'not_regular', 'unknown'):
            return value, None
        return 'regular', agent.parse_dhcpd(value.encode() if isinstance(value, str) else value)
    read.calls = calls
    return read


def _with_includes(path, text, files):
    row = _row(path, text)
    row['dhcpd_includes'] = agent.dhcpd_includes(row['dhcpd'], path, time.monotonic() + 5, read=_reader(files))
    return row


def _inventory(*entries):
    inv = {'scope': [CONF, LTSP], 'state': 'collected', 'gaps': [], 'skipped': 0, 'missing_roots': [],
           'entries': list(entries)}
    persistence.validate(inv)
    return inv


def _contract(path, text, files):
    records = [{'path': path, 'state': 'regular', 'text': text}]
    for name, value in files.items():
        if value in ('absent', 'not_regular', 'unknown'):
            records.append({'path': name, 'state': {'absent': 'missing'}.get(value, value)})
        else:
            records.append({'path': name, 'state': 'regular', 'text': value})
    return de.assess_config(records, config_path=path, argv=None)


def _programs(items):
    return [(p['program'], p['events'], p['scope'], p['run_as'], p['file'], p['line']) for p in items]


@pytest.mark.parametrize('value,expected', [
    ('/etc/dhcp/extra.conf', '/etc/dhcp/extra.conf'), ('/etc/dhcpd.d/a.conf', '/etc/dhcpd.d/a.conf'),
    ('extra.conf', None), ('/etc/dhcp/../shadow', None), ('/etc/dhcp/./x', None), ('/etc//dhcp/x', None),
    ('/etc/dhcp/', None), ('/etc/', None), ('/usr/local/etc/dhcpd.conf', None), ('/etc/dhcp/x\x00y', None),
    ('/etc/' + 'a' * 4100, None), (None, None),
])
def test_agent_and_controller_agree_on_which_targets_are_opened(value, expected):
    assert agent.dhcpd_include_target(value) == expected
    assert persistence.dhcpd_include_target(value) == expected


def test_agent_follows_includes_depth_first_once_each_and_never_opens_other_targets():
    files = {'/etc/dhcp/a.conf': 'include "/etc/dhcp/b.conf";\nexecute("/bin/a");\n',
             '/etc/dhcp/b.conf': 'include "/etc/dhcp/a.conf";\ninclude "/etc/dhcp/dhcpd.conf";\nexecute("/bin/b");\n',
             '/etc/dhcp/c.conf': 'execute("/bin/c");\n'}
    text = ('include "/etc/dhcp/a.conf";\ninclude "relative.conf";\ninclude "/opt/x.conf";\n'
            'include "/etc/dhcp/c.conf";\ninclude "/etc/dhcp/a.conf";\ninclude "/etc/dhcp/gone.conf";\n'
            # A keyword inside a dropped value never starts retention, so this is not followed.
            f'key k {{ secret "{SECRET}"; }}\noption domain-name "include";\n')
    read = _reader(files)
    out = agent.dhcpd_includes(agent.parse_dhcpd(text.encode()), CONF, time.monotonic() + 5, read=read)
    assert [(i['path'], i['state']) for i in out] == [
        ('/etc/dhcp/a.conf', 'regular'), ('/etc/dhcp/b.conf', 'regular'), ('/etc/dhcp/c.conf', 'regular'),
        ('/etc/dhcp/gone.conf', 'absent')]
    assert read.calls == [i['path'] for i in out]
    assert SECRET not in repr(out)


def test_agent_stops_at_the_contract_depth_and_file_limit():
    chain = {f'/etc/dhcp/d{n}.conf': f'include "/etc/dhcp/d{n + 1}.conf";\n' for n in range(12)}
    out = agent.dhcpd_includes(agent.parse_dhcpd(b'include "/etc/dhcp/d0.conf";\n'), CONF, time.monotonic() + 5,
                               read=_reader(chain))
    # dhcpd_execute follows includes from files nested up to MAX_INCLUDE_DEPTH below the main file.
    assert len(out) == de.MAX_INCLUDE_DEPTH == agent.DHCPD_INCLUDE_DEPTH == persistence.DHCPD_INCLUDE_DEPTH
    many = ''.join(f'include "/etc/dhcp/m{n}.conf";\n' for n in range(40))
    out = agent.dhcpd_includes(agent.parse_dhcpd(many.encode()), CONF, time.monotonic() + 5,
                               read=_reader({f'/etc/dhcp/m{n}.conf': '' for n in range(40)}))
    assert len(out) == agent.DHCPD_INCLUDES == persistence.DHCPD_INCLUDES == de.MAX_INCLUDE_FILES
    assert out[-1]['path'] == '/etc/dhcp/m31.conf'


def test_agent_token_budget_reports_later_files_as_unknown(monkeypatch):
    monkeypatch.setattr(agent, 'DHCPD_INCLUDE_TOKENS', 10)
    files = {'/etc/dhcp/a.conf': 'execute("/bin/a");\n', '/etc/dhcp/b.conf': 'execute("/bin/b", "x", "y");\n'}
    report = agent.parse_dhcpd(b'include "/etc/dhcp/a.conf";\ninclude "/etc/dhcp/b.conf";\n')
    out = agent.dhcpd_includes(report, CONF, time.monotonic() + 5, read=_reader(files))
    assert [(i['path'], i['state']) for i in out] == [('/etc/dhcp/a.conf', 'regular'), ('/etc/dhcp/b.conf', 'unknown')]
    assert out[1]['dhcpd'] is None
    persistence.validate_dhcpd_includes(out, report, CONF)


def test_agent_reads_included_files_without_following_symlinks_or_running_anything(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    etc = tmp_path / 'etc'
    (etc / 'dhcp' / 'dhcpd.d').mkdir(parents=True)
    conf = etc / 'dhcp' / 'dhcpd.conf'
    inc = etc / 'dhcp' / 'dhcpd.d' / 'leases.conf'
    nested = etc / 'dhcp' / 'dhcpd.d' / 'nested.conf'
    real = etc / 'dhcp' / 'real.conf'
    link = etc / 'dhcp' / 'link.conf'
    (etc / 'dhcp' / 'dir.conf').mkdir()
    real.write_text('execute("/bin/should-not-be-read");\n')
    link.symlink_to(real)
    big = etc / 'dhcp' / 'big.conf'
    big.write_bytes(b'#' * (agent.DHCPD_TEXT_LIMIT + 1))
    conf.write_text(''.join(f'include "{p}";\n' for p in (inc, link, etc / 'dhcp' / 'dir.conf', etc / 'dhcp' / 'gone.conf', big)))
    inc.write_text(f'key k {{ secret "{SECRET}"; }}\ninclude "{nested}";\n'
                   'subnet 192.0.2.0 netmask 255.255.255.0 { on commit { execute("/usr/local/bin/lease", "c"); } }\n')
    nested.write_text(f'execute("/usr/bin/touch", "{marker}");\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    monkeypatch.setattr(agent, 'DHCPD_CONF', str(conf))
    monkeypatch.setattr(agent, 'DHCPD_INCLUDE_ROOT', str(etc) + '/')
    row = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)['entries'][0]
    assert [(i['path'], i['state']) for i in row['dhcpd_includes']] == [
        (str(inc), 'regular'), (str(nested), 'regular'), (str(link), 'unknown'),
        (str(etc / 'dhcp' / 'dir.conf'), 'not_regular'), (str(etc / 'dhcp' / 'gone.conf'), 'absent'), (str(big), 'regular')]
    included = {i['path']: i['dhcpd'] for i in row['dhcpd_includes']}
    assert included[str(inc)] == agent.parse_dhcpd(inc.read_bytes())
    assert included[str(nested)] == agent.parse_dhcpd(nested.read_bytes())
    assert included[str(big)]['parsed'] is False and included[str(link)] is None
    assert not marker.exists() and SECRET not in repr(row) and 'should-not-be-read' not in repr(row)
    assert 'dhcpd_includes' not in persistence.metadata(row)
    # Agents without cron_jobs collection reduce nothing.
    assert 'dhcpd_includes' not in agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)['entries'][0]


def test_controller_accepts_agent_reports_and_rejects_anything_else():
    files = {'/etc/dhcp/a.conf': 'include "/etc/dhcp/b.conf";\non commit { execute("/bin/a"); }\n',
             '/etc/dhcp/b.conf': 'execute("/bin/b");\n', '/etc/dhcp/gone.conf': 'absent'}
    row = _with_includes(CONF, 'include "/etc/dhcp/a.conf";\ninclude "/etc/dhcp/gone.conf";\n', files)
    _inventory(row)
    includes = row['dhcpd_includes']

    def bad(mutate):
        changed = copy.deepcopy(row)
        mutate(changed)
        with pytest.raises(ValueError):
            _inventory(changed)

    bad(lambda r: r['dhcpd_includes'].append({'path': '/etc/dhcp/extra.conf', 'state': 'absent', 'dhcpd': None}))
    bad(lambda r: r['dhcpd_includes'].reverse())
    bad(lambda r: r['dhcpd_includes'].pop(1))  # the nested b.conf is missing
    bad(lambda r: r['dhcpd_includes'][0].update(state='missing'))
    bad(lambda r: r['dhcpd_includes'][2].update(dhcpd=copy.deepcopy(includes[1]['dhcpd'])))  # tokens for an absent file
    bad(lambda r: r['dhcpd_includes'][0].update(dhcpd=None))
    bad(lambda r: r['dhcpd_includes'][0].update(extra=1))
    bad(lambda r: r['dhcpd_includes'][1]['dhcpd']['tokens'].append([9, 'string', SECRET]))  # a value agents drop
    bad(lambda r: r['dhcpd_includes'][0].update(path='/etc/dhcp/../shadow'))
    bad(lambda r: r.update(dhcpd_includes={'not': 'a list'}))
    bad(lambda r: r.pop('dhcpd'))
    bad(lambda r: r['dhcpd_includes'].extend(copy.deepcopy(r['dhcpd_includes'][:1])))
    with pytest.raises(ValueError):
        persistence.validate_dhcpd_includes(includes, row['dhcpd'], '/etc/dhcp/dhcpd6.conf')
    with pytest.raises(ValueError):
        persistence.validate_dhcpd(includes[1]['dhcpd'], '/etc/dhcp/b.conf')  # only as an include
    persistence.validate_dhcpd(includes[1]['dhcpd'], '/etc/dhcp/b.conf', included=True)


def test_controller_enforces_the_aggregate_token_budget(monkeypatch):
    files = {'/etc/dhcp/a.conf': 'execute("/bin/a", "1", "2", "3");\n'}
    row = _with_includes(CONF, 'include "/etc/dhcp/a.conf";\n', files)
    _inventory(row)
    monkeypatch.setattr(persistence, 'DHCPD_INCLUDE_TOKENS', 3)
    with pytest.raises(ValueError):
        _inventory(row)


def test_view_evaluates_included_files_and_names_each_file():
    files = {'/etc/dhcp/dhcpd.d/leases.conf': ('subnet 192.0.2.0 netmask 255.255.255.0 {\n'
                                               '  on commit { execute("/usr/local/bin/lease", "c"); }\n}\n'
                                               'include "/etc/dhcp/dhcpd.d/boot.conf";\n'),
             '/etc/dhcp/dhcpd.d/boot.conf': 'execute("/usr/local/sbin/boot");\n',
             '/etc/dhcp/gone.conf': 'absent'}
    text = ('include "/etc/dhcp/dhcpd.d/leases.conf";\n'
            'group { include "/etc/dhcp/dhcpd.d/boot.conf"; }\n'
            'include "local.conf";\n')
    inv = _inventory(_with_includes(CONF, text, files))
    view = startup_inventory.dhcpd_view(inv['entries'][0], inv)
    assert _programs(view['programs']) == [
        ('/usr/local/bin/lease', ['commit'], ['subnet 192.0.2.0 netmask 255.255.255.0'], ['dhcpd'], '/etc/dhcp/dhcpd.d/leases.conf', 2),
        ('/usr/local/sbin/boot', ['startup', 'config_test', 'scope_evaluation'], [], ['root', 'dhcpd'], '/etc/dhcp/dhcpd.d/boot.conf', 1),
        ('/usr/local/sbin/boot', ['scope_evaluation'], ['group'], ['dhcpd'], '/etc/dhcp/dhcpd.d/boot.conf', 1)]
    assert view['includes'] == [{'path': '/etc/dhcp/dhcpd.d/leases.conf', 'state': 'regular', 'followed': True},
                                {'path': '/etc/dhcp/dhcpd.d/boot.conf', 'state': 'regular', 'followed': True}]
    assert view['included_files'] == ['/etc/dhcp/dhcpd.d/leases.conf', '/etc/dhcp/dhcpd.d/boot.conf']
    assert {'code': 'include_relative_path', 'file': CONF, 'line': 3, 'detail': 'local.conf', 'blocking': True} in view['gaps']
    assert not any(g['code'] == 'include' for g in view['gaps'])
    assert view['origin'] == 'not_assessed' and view['authorizes_response'] is False and view['complete'] is False


def test_view_reports_missing_unreadable_unparsed_and_unreported_includes():
    files = {'/etc/dhcp/gone.conf': 'absent', '/etc/dhcp/link.conf': 'unknown', '/etc/dhcp/dir.conf': 'not_regular',
             '/etc/dhcp/binary.conf': b'execute("/bin/x");\x00'}
    text = ''.join(f'include "{p}";\n' for p in files)
    inv = _inventory(_with_includes(CONF, text, files))
    view = startup_inventory.dhcpd_view(inv['entries'][0], inv)
    # A missing include is log_fatal: dhcpd does not start.
    assert view['rejected_by_parser'] is True
    assert {'file': CONF, 'line': 1, 'reason': 'include_file_not_found', 'detail': '/etc/dhcp/gone.conf'} in view['config_errors']
    codes = {(g['code'], g['detail']) for g in view['gaps']}
    assert ('file_state_unknown', '/etc/dhcp/link.conf') in codes and ('include_not_regular', '/etc/dhcp/dir.conf') in codes
    assert ('file_state_unknown', '/etc/dhcp/binary.conf') in codes
    assert [i['state'] for i in view['includes']] == ['absent', 'unknown', 'not_regular', 'unparsed']
    # An older agent reports no includes, so every include stays the blocking "not observed" gap.
    older = _row(CONF, text)
    view = startup_inventory.dhcpd_view(older, _inventory(older))
    assert [g['code'] for g in view['gaps'] if g['code'].startswith('include')] == ['include'] * 4
    assert view['includes'] == [] and view['rejected_by_parser'] is False


def test_lexer_gaps_of_included_files_are_kept_only_when_dhcpd_reads_the_file():
    files = {'/etc/dhcp/odd.conf': 'execute("/bin/x", "\\xZZ");\n', '/etc/dhcp/nested.conf': 'execute("/bin/y", "\\xZZ");\n'}
    files['/etc/dhcp/odd.conf'] += 'include "/etc/dhcp/nested.conf";\n'
    # odd.conf is included inside an on block, which dhcpd rejects without reading it.
    row = _with_includes(CONF, 'include "/etc/dhcp/odd.conf";\n', files)
    view = startup_inventory.dhcpd_view(row, _inventory(row))
    assert {(g['code'], g['file']) for g in view['gaps'] if g['code'] == 'unusual_escape'} == {
        ('unusual_escape', '/etc/dhcp/odd.conf'), ('unusual_escape', '/etc/dhcp/nested.conf')}
    row = _with_includes(CONF, 'on commit { include "/etc/dhcp/odd.conf"; }\n', files)
    view = startup_inventory.dhcpd_view(row, _inventory(row))
    assert not any(g['code'] == 'unusual_escape' for g in view['gaps'])
    assert [i['followed'] for i in view['includes']] == [False, False]


def test_ltsp_configuration_includes_are_followed_too():
    files = {'/etc/ltsp/extra.conf': 'execute("/usr/local/sbin/ltsp-extra");\n'}
    inv = _inventory(_with_includes(LTSP, 'include "/etc/ltsp/extra.conf";\n', files))
    view = startup_inventory.dhcpd_view(inv['entries'][0], inv)
    assert [(p['program'], p['file']) for p in view['programs']] == [('/usr/local/sbin/ltsp-extra', '/etc/ltsp/extra.conf')]


_PROGRAMS = ('/bin/a', '/bin/b', '/usr/local/bin/c')


def _random_tree(rng):
    names = [f'/etc/dhcp/r{n}.conf' for n in range(rng.randint(1, 6))]

    def body(depth):
        out = []
        for _ in range(rng.randint(1, 5)):
            choice = rng.random()
            if choice < 0.35:
                out.append(f'include "{rng.choice(names + ["rel.conf", "/opt/out.conf"])}";')
            elif choice < 0.6:
                out.append(f'execute("{rng.choice(_PROGRAMS)}", "{rng.randint(0, 9)}");')
            elif choice < 0.8 and depth < 2:
                out.append(f'on {rng.choice(("commit", "release", "expiry"))} {{ execute("{rng.choice(_PROGRAMS)}"); }}')
            elif depth < 2:
                out.append('group { ' + ' '.join(body(depth + 1)) + ' }')
        return out
    files = {}
    for name in names:
        roll = rng.random()
        files[name] = 'absent' if roll < 0.1 else 'not_regular' if roll < 0.15 else '\n'.join(body(0)) + '\n'
    return '\n'.join(body(0)) + '\n', files


@pytest.mark.parametrize('seed', range(150))
def test_view_matches_the_contract_over_the_original_texts(seed):
    rng = random.Random(seed)
    text, files = _random_tree(rng)
    row = _with_includes(CONF, text, files)
    inv = _inventory(row)
    view = startup_inventory.dhcpd_view(row, inv)
    expected = _contract(CONF, text, {k: v for k, v in files.items() if any(i['path'] == k for i in row['dhcpd_includes'])})
    assert _programs(view['programs']) == _programs(expected['programs'])
    assert view['rejected_by_parser'] == expected['rejected_by_parser']
    assert view['config_errors'] == expected['config_errors']
    assert [(g['code'], g['file'], g['line']) for g in view['gaps']] == [(g['code'], g['file'], g['line']) for g in expected['gaps']]
