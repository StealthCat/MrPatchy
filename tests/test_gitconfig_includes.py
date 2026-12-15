"""Files /etc/gitconfig includes, read by agents and evaluated in Startup Files (#1535 increment 4).

Agents follow include.path and known includeIf.<condition>.path entries whose exact value resolves, relative to
the including file, to a normalised path below /etc. They read each file once, without following symlinks, depth
first in git's reading order, to git's nesting depth and at most 16 files, and reduce it with the same
parse_git_system_config as /etc/gitconfig, so only entries the contract reads leave the server. The controller
validates the files and evaluates them with app/git_system_config exactly as it evaluates the full texts.
"""
import copy
import random
import subprocess

import pytest

from app import git_system_config as gc, persistence, startup_inventory as si
from target import agent
from tests.test_git_system_config import _git_env, _native_git

CONF = persistence.GIT_SYSTEM_CONFIG
INCLUDED = (
    '[core]\n'
    '\tpager = less -FRX\n'
    '[alias]\n'
    '\tdeploy = !/usr/local/sbin/deploy --all\n'
    '[credential]\n'
    '\thelper = store --file=/root/.git-credentials\n'
    '[http]\n'
    '\textraHeader = Authorization: Bearer topsecrettoken\n'
)


@pytest.fixture
def etc(tmp_path, monkeypatch):
    """A scratch directory standing in for /etc, so the agent's real read path is exercised."""
    root = tmp_path / 'etc'
    root.mkdir()
    monkeypatch.setattr(agent, 'GIT_CONFIG_INCLUDE_ROOT', str(root) + '/')
    monkeypatch.setattr(persistence, 'GIT_CONFIG_INCLUDE_ROOT', str(root) + '/')
    return root


def _agent_includes(main):
    return agent.git_config_includes(agent.parse_git_system_config(main.encode()), float('inf'))


def _entry(main, includes=None):
    report = agent.parse_git_system_config(main.encode())
    row = {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(main),
           'mtime_ns': 0, 'sha256': '0' * 64, 'git_config': report}
    if includes is not None:
        row['git_config_includes'] = includes
    return row


def _validated(row):
    persistence.validate_git_config(row['git_config'], CONF)
    if 'git_config_includes' in row:
        persistence.validate_git_config_includes(row['git_config_includes'], row['git_config'], CONF)
    return row


def _key(items):
    return [(e['kind'], e['command'], e['file'], e['line'], e['condition'], tuple(e['include_chain'])) for e in items]


def test_agent_and_controller_share_the_include_rules():
    assert agent.GIT_CONFIG_INCLUDES == persistence.GIT_CONFIG_INCLUDES == 16
    assert agent.GIT_CONFIG_INCLUDE_DEPTH == persistence.GIT_CONFIG_INCLUDE_DEPTH == gc.MAX_INCLUDE_DEPTH
    assert agent.GIT_CONFIG_INCLUDE_CONDITIONS == persistence.GIT_CONFIG_INCLUDE_CONDITIONS == gc._INCLUDE_CONDITIONS
    assert agent.GIT_CONFIG_INCLUDE_ROOT == persistence.GIT_CONFIG_INCLUDE_ROOT == '/etc/'


def test_include_target_scope():
    cases = {
        ('/etc/gitconfig.d/site', CONF): '/etc/gitconfig.d/site',
        ('gitconfig.d/site', CONF): '/etc/gitconfig.d/site',
        ('site', '/etc/gitconfig.d/a'): '/etc/gitconfig.d/site',
        ('../gitconfig.local', '/etc/gitconfig.d/a'): None,
        ('./site', CONF): None,
        ('/etc/a/../shadow', CONF): None,
        ('/etc//x', CONF): None,
        ('/etc/', CONF): None,
        ('~/.gitconfig', CONF): None,
        ('~root/x', CONF): None,
        ('%(prefix)/etc/gitconfig', CONF): None,
        ('/srv/git/config', CONF): None,
        ('/etc/x\x00y', CONF): None,
        ('', CONF): None,
    }
    for (value, base), expected in cases.items():
        assert persistence.git_config_include_target(value, base) == expected, value
        assert agent.git_config_include_target(value, base) == expected, value
        # Whatever agents open is exactly where the contract resolves the include.
        if expected is not None:
            assert gc._expand_include(value, base) == (expected, None)


def test_before_this_increment_an_include_is_a_blocking_gap():
    view = si.git_system_view(_validated(_entry('[include]\n\tpath = /etc/gitconfig.d/site\n')))
    assert any(g['reason'] == 'include_not_captured' and g['include'] == '/etc/gitconfig.d/site' for g in view['gaps'])
    assert view['includes_reported'] is False and view['complete'] is False


def test_agent_reads_include_and_view_matches_the_full_texts(etc):
    inc = etc / 'gitconfig.d' / 'site'
    inc.parent.mkdir()
    inc.write_text(INCLUDED)
    main = f'[alias]\n\tst = status\n\tup = !git pull\n[include]\n\tpath = {inc}\n[core]\n\teditor = vim\n'
    includes = _agent_includes(main)
    assert [(i['path'], i['state']) for i in includes] == [(str(inc), 'regular')]
    reported = repr(includes)
    assert 'topsecrettoken' not in reported
    assert includes[0]['git_config']['withheld'] == 1
    row = _validated(_entry(main, includes))
    view = si.git_system_view(row)
    full = gc.assess_system_gitconfig({CONF: main, str(inc): INCLUDED})
    assert _key(view['executions']) == _key(full['executions'])
    assert {(e['kind'], e['file']) for e in view['executions']} >= {
        ('alias', CONF), ('alias', str(inc)), ('pager', str(inc)), ('credential_helper', str(inc)), ('editor', CONF)}
    assert view['complete'] is True and view['gaps'] == [] and view['includes_reported'] is True
    assert view['included_files'] == [{'path': str(inc), 'state': 'read', 'git_refuses_file': False}]
    assert [i['followed'] for i in view['includes']] == [True]
    assert view['withheld_entries'] == 1
    assert '/usr/local/sbin/deploy' in si.git_system_text_search(row)


def test_nested_relative_conditional_and_cyclic_includes(etc):
    (etc / 'git').mkdir()
    (etc / 'git' / 'a').write_text('[include]\n\tpath = b\n[alias]\n\ta = !run-a\n')
    (etc / 'git' / 'b').write_text(f'[includeIf "gitdir:/srv/"]\n\tpath = c\n[include]\n\tpath = {CONF}\n')
    (etc / 'git' / 'c').write_text('[core]\n\tsshCommand = ssh -i /etc/deploy_key\n[include]\n\tpath = a\n')
    main = f'[includeIf "unknown:x"]\n\tpath = {etc / "git" / "never"}\n[include]\n\tpath = {etc / "git" / "a"}\n'
    includes = _agent_includes(main)
    assert [i['path'].rsplit('/', 1)[1] for i in includes] == ['a', 'b', 'c']
    view = si.git_system_view(_validated(_entry(main, includes)))
    full = gc.assess_system_gitconfig({CONF: main, **{str(etc / 'git' / n): (etc / 'git' / n).read_text() for n in 'abc'}})
    assert _key(view['executions']) == _key(full['executions'])
    ssh = next(e for e in view['executions'] if e['kind'] == 'ssh_command')
    assert ssh['condition'] == 'gitdir:/srv/' and ssh['conditional'] is True
    # git itself refuses a configuration whose includes nest past depth 10 (here a cycle).
    assert any(g['reason'] == 'include_depth_exceeded' for g in view['gaps']) and view['complete'] is False
    assert any(w['reason'] == 'unknown_include_condition' for w in view['warnings'])


def test_missing_symlinked_directory_and_out_of_scope_includes(etc, tmp_path):
    (etc / 'real').write_text(INCLUDED)
    (etc / 'link').symlink_to(etc / 'real')
    (etc / 'dir').mkdir()
    outside = tmp_path / 'outside'
    outside.write_text(INCLUDED)
    main = ''.join(f'[include]\n\tpath = {p}\n' for p in (etc / 'gone', etc / 'link', etc / 'dir', outside)) + \
        '[include]\n\tpath = ~/.gitconfig.site\n'
    includes = _agent_includes(main)
    assert [(i['path'].rsplit('/', 1)[1], i['state'], i['git_config']) for i in includes] == [
        ('gone', 'absent', None), ('link', 'unknown', None), ('dir', 'not_regular', None)]
    view = si.git_system_view(_validated(_entry(main, includes)))
    reasons = {(g['reason'], g.get('file') if g['reason'].startswith('included_file') else g.get('include')) for g in view['gaps']}
    # git silently skips a missing include; the others are not evaluated, so they stay blocking gaps.
    assert ('include_not_captured', str(etc / 'gone')) not in reasons
    assert {('included_file_unknown', str(etc / 'link')), ('included_file_not_regular', str(etc / 'dir')),
            ('include_not_captured', str(outside)), ('include_per_user_path', '~/.gitconfig.site')} <= reasons
    assert [i['state'] for i in view['included_files']] == ['absent', 'unknown', 'not_regular']
    assert view['executions'] == [] and view['complete'] is False


def test_redacted_and_whitespace_dependent_values_are_not_opened(etc):
    (etc / 'a\tb').write_text(INCLUDED)
    (etc / 'a b').write_text(INCLUDED)
    main = f'[include]\n\tpath = {etc}/a\tb\n[include]\n\tpath = https://user:pw@{etc}/x\n'
    report = agent.parse_git_system_config(main.encode())
    assert report['whitespace_dependent'] == [2] and report['inexact'] == [4]
    assert _agent_includes(main) == []


def test_syntax_error_in_an_included_file_is_shown(etc):
    (etc / 'bad').write_text('[alias]\n\tok = !fine\n[broken\n')
    main = f'[include]\n\tpath = {etc / "bad"}\n[core]\n\tpager = less\n'
    includes = _agent_includes(main)
    syntax = includes[0]['git_config']['syntax_error']
    assert syntax is not None and includes[0]['git_config']['entries'] == []
    view = si.git_system_view(_validated(_entry(main, includes)))
    assert view['git_refuses_file'] is False
    assert view['git_refuses_include']['file'] == str(etc / 'bad') and view['git_refuses_include']['line'] == syntax['line']
    assert view['included_files'][0]['git_refuses_file'] is True and view['complete'] is False


def test_oversized_and_undecodable_included_files(etc):
    (etc / 'big').write_bytes(b'#' * (agent.GIT_CONFIG_TEXT_LIMIT + 1))
    (etc / 'nul').write_bytes(b'[alias]\n\tx = !a\x00\n')
    main = f'[include]\n\tpath = {etc / "big"}\n[include]\n\tpath = {etc / "nul"}\n'
    includes = _agent_includes(main)
    assert [(i['state'], i['git_config']['error']) for i in includes] == [('regular', 'over_limit'), ('regular', 'nul_byte')]
    view = si.git_system_view(_validated(_entry(main, includes)))
    reasons = {(g['reason'], g.get('file')) for g in view['gaps']}
    assert {('included_file_over_limit', str(etc / 'big')), ('included_file_undecodable', str(etc / 'nul'))} <= reasons
    assert view['complete'] is False


def test_file_limit_duplicates_and_depth_limit(etc):
    names = [etc / f'f{n}' for n in range(20)]
    for name in names:
        name.write_text('[alias]\n\tx = !a\n')
    main = ''.join(f'[include]\n\tpath = {n}\n' for n in [names[0], *names])
    assert [i['path'] for i in _agent_includes(main)] == [str(n) for n in names[:16]]
    chain = [etc / f'd{n}' for n in range(12)]
    for here, nxt in zip(chain, chain[1:]):
        here.write_text(f'[include]\n\tpath = {nxt}\n')
    chain[-1].write_text('[alias]\n\tdeep = !deep\n')
    includes = _agent_includes(f'[include]\n\tpath = {chain[0]}\n')
    # Depth 1 to 10 are read, as git reads them; git dies on an eleventh level, which stays unread and blocking.
    assert [i['path'] for i in includes] == [str(p) for p in chain[:10]]
    view = si.git_system_view(_validated(_entry(f'[include]\n\tpath = {chain[0]}\n', includes)))
    assert {'reason': 'include_not_captured', 'file': str(chain[9]), 'line': 2, 'include': str(chain[10]),
            'blocking': True} in view['gaps'] and view['complete'] is False


def test_random_include_trees_match_the_full_texts(etc):
    rng = random.Random(1535)
    keys = ['[alias]\n\t{n} = !cmd-{n}\n', '[core]\n\tpager = pager-{n}\n', '[credential]\n\thelper = h-{n}\n',
            '[user]\n\tname = u{n}\n', '[core]\n\teditor = ed-{n}\n']
    for case in range(150):
        names = [f'g{case}_{i}' for i in range(rng.randint(1, 7))]
        texts = {}
        for name in names:
            parts = []
            for k in range(rng.randint(0, 4)):
                roll = rng.random()
                if roll < 0.3:
                    target = rng.choice(names + ['missing'])
                    path = target if rng.random() < 0.5 else str(etc / target)
                    head = '[include]' if rng.random() < 0.7 else '[includeIf "onbranch:main"]'
                    parts.append(f'{head}\n\tpath = {path}\n')
                else:
                    parts.append(rng.choice(keys).format(n=f'{name}{k}'))
            texts[str(etc / name)] = ''.join(parts)
            (etc / name).write_text(texts[str(etc / name)])
        main = ''.join(f'[include]\n\tpath = {etc / n}\n' for n in rng.sample(names, rng.randint(1, len(names))))
        includes = _agent_includes(main)
        view = si.git_system_view(_validated(_entry(main, includes)))
        files = {CONF: main, **texts, **({str(etc / 'missing'): None})}
        full = gc.assess_system_gitconfig(files)
        assert _key(view['executions']) == _key(full['executions']), case
        assert view['complete'] == full['complete'], case


def _valid_row():
    # Exercise the actual /etc boundary in controller tests, independently of the
    # host running pytest. The collector tests above exercise real file reads.
    files = {'/etc/a': f'[include]\n\tpath = b\n{INCLUDED}', '/etc/b': '[alias]\n\tb = !b\n'}

    def read(path, deadline):
        if path not in files:
            return 'absent', None
        return 'regular', agent.parse_git_system_config(files[path].encode())

    main = '[include]\n\tpath = /etc/a\n[include]\n\tpath = /etc/gone\n'
    report = agent.parse_git_system_config(main.encode())
    return _entry(main, agent.git_config_includes(report, float('inf'), read=read))


@pytest.mark.parametrize('mutate', [
    lambda r: r['git_config_includes'].append(copy.deepcopy(r['git_config_includes'][0])),
    lambda r: r['git_config_includes'].clear(),
    lambda r: r['git_config_includes'].pop(1),
    lambda r: r['git_config_includes'].reverse(),
    lambda r: r['git_config_includes'][0].update(path='/etc/other'),
    lambda r: r['git_config_includes'][0].update(state='symlink'),
    lambda r: r['git_config_includes'][0].update(state='absent'),
    lambda r: r['git_config_includes'][2].update(git_config={}),
    lambda r: r['git_config_includes'][0].update(extra=1),
    lambda r: r['git_config_includes'][0]['git_config']['entries'].append(
        {'line': 99, 'section': 'http', 'subsection': None, 'key': 'extraheader', 'value': 'x'}),
    lambda r: r['git_config_includes'][0]['git_config']['entries'][0].update(value='elsewhere'),
    lambda r: r['git_config_includes'].__setitem__(0, {**r['git_config_includes'][0], 'path': '/srv/a'}),
])
def test_validator_rejects_reports_agents_never_send(mutate):
    row = _valid_row()
    assert [i['path'].rsplit('/', 1)[1] for i in row['git_config_includes']] == ['a', 'b', 'gone']
    _validated(copy.deepcopy(row))
    mutate(row)
    with pytest.raises(ValueError):
        _validated(row)


def test_included_entries_validate_outside_scope_only_when_included(etc):
    report = agent.parse_git_system_config(INCLUDED.encode())
    with pytest.raises(ValueError, match='outside /etc/gitconfig'):
        persistence.validate_git_config(report, str(etc / 'x'))
    persistence.validate_git_config(report, str(etc / 'x'), included=True)
    with pytest.raises(ValueError, match='outside /etc/gitconfig'):
        persistence.validate_git_config(report, '/srv/x', included=True)


def test_whole_inventory_validation_and_metadata():
    row = _valid_row()
    inventory = {'scope': [CONF], 'entries': [row], 'entries_examined': 1, 'skipped': 0, 'gaps': [],
                 'missing_roots': [], 'state': 'collected'}
    persistence.validate(inventory)
    assert 'git_config_includes' not in persistence.metadata(row)
    with pytest.raises(ValueError, match='require parsed git configuration'):
        persistence.validate({**inventory, 'entries': [{k: v for k, v in row.items() if k != 'git_config'}]})
    with pytest.raises(ValueError, match='do not match'):
        persistence.validate({**inventory, 'entries': [{**row, 'git_config_includes': []}]})



def test_real_persistence_inventory_reads_includes_without_running_anything(etc, monkeypatch):
    import time
    marker = etc / 'ran'
    conf = etc / 'gitconfig'
    (etc / 'gitconfig.d').mkdir()
    conf.write_text(f'[alias]\n\tst = !/usr/bin/touch {marker}\n[include]\n\tpath = gitconfig.d/site\n')
    (etc / 'gitconfig.d' / 'site').write_text(f'[core]\n\teditor = /usr/bin/touch {marker}\n'
                                               f'\tfsmonitor = /usr/bin/touch {marker}\n')
    monkeypatch.setattr(agent, 'GIT_SYSTEM_CONFIG', str(conf))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    row = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)['entries'][0]
    assert [(i['path'], i['state']) for i in row['git_config_includes']] == [(str(etc / 'gitconfig.d' / 'site'), 'regular')]
    assert [e['key'] for e in row['git_config_includes'][0]['git_config']['entries']] == ['editor', 'fsmonitor']
    assert not marker.exists()
    assert 'git_config_includes' not in agent.persistence_inventory(time.monotonic() + 5)['entries'][0]


@pytest.mark.skipif(not _native_git(), reason='native Git unavailable')
@pytest.mark.parametrize('override', [False, True])
def test_native_git_and_collector_agree_on_nested_precedence(etc, override):
    # Read the same files with Git and the agent. Do not use the host system
    # configuration, global overrides or a repository's local config.
    system = etc / 'gitconfig'
    first = etc / 'first.conf'
    second = etc / 'second.conf'
    first.write_text('[core]\n pager = first\n[include]\n path = second.conf\n')
    second.write_text('[core]\n pager = nested\n[http]\n extraHeader = private-placeholder\n')
    main = f'[core]\n pager = initial\n[include]\n path = {first}\n path = {etc / "absent"}\n'
    if override:
        main += '[core]\n pager = last\n'
    system.write_text(main)
    proc = subprocess.run(['git', 'config', '--system', '--includes', '--get', 'core.pager'],
                          cwd=etc, env=_git_env(str(system), str(etc)), check=True,
                          timeout=10, capture_output=True, text=True)
    includes = _agent_includes(system.read_text())
    row = _validated(_entry(main, includes))
    view = si.git_system_view(row)
    assert view['complete'] and not view['authorizes_response']
    assert [item['state'] for item in view['included_files']] == ['read', 'read', 'absent']
    assert [e['command'] for e in view['executions'] if e['kind'] == 'pager'] == [proc.stdout.strip()]
    assert proc.stdout.strip() == ('last' if override else 'nested')
    assert view['withheld_entries'] == 1
    assert 'private-placeholder' not in repr((row, view, si.git_system_text_search(row)))
