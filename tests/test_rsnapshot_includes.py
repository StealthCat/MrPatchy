"""rsnapshot include_conf files read by agents and evaluated in Startup Files (#1530 increment 6).

Agents read, one level deep and without following symlinks, the regular files that /etc/rsnapshot.conf names
with an exact absolute include_conf path below /etc. They mask every directive name rsnapshot 1.4.5 does not
know, and every line with no tab, so an include that names an unrelated file never sends its text. The controller
validates the files and evaluates them with app/rsnapshot_commands in rsnapshot's order.
"""
import copy
import os

import pytest

from app import persistence, rsnapshot_commands as rc, startup_inventory as si
from target import agent

CONF = persistence.RSNAPSHOT_CONF
MAIN = (
    'config_version\t1.2\n'
    'snapshot_root\t/srv/snap/\n'
    'retain\talpha\t2\n'
    'include_conf\t{inc}\n'
    'backup\t/srv/src/\tlocal/\n'
)
INCLUDED = (
    '# site hooks\n'
    'cmd_preexec\t/usr/local/sbin/pre-backup --quiet\n'
    'backup_script\t/usr/local/bin/dump_db.sh\tlocal/db/\n'
    'cmd_rsync\t/opt/rsync/bin/rsync\n'
    'verbose\t\t2\n'
)


@pytest.fixture
def etc(tmp_path, monkeypatch):
    """A scratch directory standing in for /etc, so the agent's real read path is exercised."""
    root = tmp_path / 'etc'
    root.mkdir()
    monkeypatch.setattr(agent, 'RSNAPSHOT_INCLUDE_ROOT', str(root) + '/')
    monkeypatch.setattr(persistence, 'RSNAPSHOT_INCLUDE_ROOT', str(root) + '/')
    return root


def _entry(main, includes=None):
    report = agent.parse_rsnapshot_conf(main.encode())
    row = {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(main),
           'mtime_ns': 0, 'sha256': '0' * 64, 'rsnapshot': report}
    if includes is not None:
        row['rsnapshot_includes'] = includes
    return row


def _agent_includes(main):
    return agent.rsnapshot_includes(agent.parse_rsnapshot_conf(main.encode()), float('inf'))


def _validated(row):
    persistence.validate_rsnapshot(row['rsnapshot'], CONF)
    if 'rsnapshot_includes' in row:
        persistence.validate_rsnapshot_includes(row['rsnapshot_includes'], row['rsnapshot'], CONF)
    return row


def test_known_directives_agree_with_the_contract():
    assert agent.RSNAPSHOT_KNOWN == persistence.RSNAPSHOT_KNOWN
    contract = set(rc._OTHER_KEYS) | set(rc.PROGRAM_KEYS) | set(rc.LVM_KEYS) | {
        'include_conf', 'cmd_preexec', 'cmd_postexec', 'backup_script', 'backup_exec'}
    assert agent.RSNAPSHOT_KNOWN == contract


def test_include_path_scope():
    ok = persistence.rsnapshot_include_path
    assert ok('/etc/rsnapshot.d/site.conf') == '/etc/rsnapshot.d/site.conf'
    for bad in ('etc/x.conf', '/etc/', '/etc', '/etc//x', '/etc/./x', '/etc/a/../shadow', '/srv/x.conf',
                '`/usr/bin/gen`', '/etc/x\x00'):
        assert ok(bad) is None, bad
        assert agent.rsnapshot_include_path(bad) is None, bad


def test_before_this_increment_an_include_is_a_blocking_gap():
    view = si.rsnapshot_view(_validated(_entry(MAIN.format(inc='/etc/rsnapshot.d/site.conf'))))
    assert {'reason': 'file_not_observed', 'path': '/etc/rsnapshot.d/site.conf', 'blocking': True} in view['gaps']
    assert view['complete'] is False and view['commands'] == []


def test_agent_reads_include_and_view_shows_its_commands(etc):
    inc = etc / 'site.conf'
    inc.write_text(INCLUDED)
    main = MAIN.format(inc=inc)
    includes = _agent_includes(main)
    assert [i['path'] for i in includes] == [str(inc)] and includes[0]['state'] == 'regular'
    assert includes[0]['rsnapshot']['inexact'] == []
    row = _validated(_entry(main, includes))
    view = si.rsnapshot_view(row)
    full = rc.assess_config([{'path': CONF, 'state': 'regular', 'text': main},
                             {'path': str(inc), 'state': 'regular', 'text': INCLUDED}])
    assert [(c['kind'], c['command'], c['file'], c['line']) for c in view['commands']] == [
        (c['kind'], c['command'], c['file'], c['line']) for c in full['commands']]
    assert {c['kind'] for c in view['commands']} >= {'cmd_preexec', 'backup_script'}
    assert any(p['key'] == 'cmd_rsync' and p['path'] == '/opt/rsync/bin/rsync' for p in view['programs'])
    assert view['gaps'] == [] and view['complete'] is True and view['rejected_by_parser'] is False
    assert [f['path'] for f in view['files']] == [CONF, str(inc)]
    assert '/usr/local/bin/dump_db.sh' in si.rsnapshot_text_search(row)


def test_unrelated_file_text_is_masked(etc):
    secret = etc / 'shadow'
    secret.write_text('root:$6$saltsalt$hashhashhash:19000:0:99999:7:::\n'
                      'alice\t*\tsupersecret\n'
                      'cmd_postexec\t/usr/local/bin/after\n')
    main = MAIN.format(inc=secret)
    includes = _agent_includes(main)
    reported = repr(includes)
    assert 'saltsalt' not in reported and 'alice' not in reported and 'supersecret' not in reported
    statements = includes[0]['rsnapshot']['statements']
    assert [(s['directive'], s['values']) for s in statements] == [
        ('unknown_directive', []), ('unknown_directive', None), ('cmd_postexec', ['/usr/local/bin/after'])]
    assert includes[0]['rsnapshot']['inexact'] == [1, 2]
    view = si.rsnapshot_view(_validated(_entry(main, includes)))
    # rsnapshot rejects the file either way; masking only changes the text quoted in the error.
    assert view['rejected_by_parser'] is True
    assert {(e['file'], e['line']) for e in view['config_errors']} >= {(str(secret), 1), (str(secret), 2)}
    assert {'reason': 'agent_value_inexact', 'line': 1, 'file': str(secret), 'blocking': True} in view['gaps']


@pytest.mark.skipif(os.name != 'posix', reason='symlinks and directories on a POSIX filesystem')
def test_missing_symlinked_and_directory_includes(etc):
    (etc / 'real.conf').write_text(INCLUDED)
    (etc / 'link.conf').symlink_to(etc / 'real.conf')
    (etc / 'dir.conf').mkdir()
    main = ''.join(f'include_conf\t{etc / n}\n' for n in ('gone.conf', 'link.conf', 'dir.conf'))
    includes = _agent_includes(main)
    assert [(i['path'].rsplit('/', 1)[1], i['state'], i['rsnapshot']) for i in includes] == [
        ('gone.conf', 'absent', None), ('link.conf', 'unknown', None), ('dir.conf', 'not_regular', None)]
    view = si.rsnapshot_view(_validated(_entry(main, includes)))
    # A missing include makes rsnapshot reject the configuration; the symlink is not followed, so it is a gap.
    assert view['rejected_by_parser'] is True
    assert view['config_errors'][0]['reason'] == 'include_conf_file_not_readable'
    assert view['complete'] is False


def test_nested_and_out_of_scope_includes_are_not_read(etc, tmp_path):
    (etc / 'a.conf').write_text(f'include_conf\t{etc / "b.conf"}\n')
    (etc / 'b.conf').write_text(INCLUDED)
    outside = tmp_path / 'outside.conf'
    outside.write_text(INCLUDED)
    main = f'include_conf\t{etc / "a.conf"}\ninclude_conf\t{outside}\ninclude_conf\trelative.conf\n'
    includes = _agent_includes(main)
    assert [i['path'] for i in includes] == [str(etc / 'a.conf')]
    view = si.rsnapshot_view(_validated(_entry(main, includes)))
    unobserved = {g['path'] for g in view['gaps'] if g['reason'] == 'file_not_observed'}
    assert str(etc / 'b.conf') in unobserved and view['commands'] == []


def test_include_limit_and_duplicates(etc):
    names = [etc / f'{n}.conf' for n in range(20)]
    for name in names:
        name.write_text('verbose\t1\n')
    main = ''.join(f'include_conf\t{n}\n' for n in [names[0], *names])
    includes = _agent_includes(main)
    assert [i['path'] for i in includes] == [str(n) for n in names[:persistence.RSNAPSHOT_INCLUDES]]


def _valid_row(monkeypatch):
    # Controller validation uses the actual /etc scope on every test host.
    inc = '/etc/site.conf'

    def read(path, deadline):
        assert path == inc
        return 'regular', agent.parse_rsnapshot_conf(INCLUDED.encode(), known=agent.RSNAPSHOT_KNOWN)

    monkeypatch.setattr(agent, 'read_rsnapshot_include', read)
    main = MAIN.format(inc=inc)
    return _entry(main, _agent_includes(main))


@pytest.mark.parametrize('mutate', [
    lambda r: r['rsnapshot_includes'].append(copy.deepcopy(r['rsnapshot_includes'][0])),
    lambda r: r['rsnapshot_includes'].clear(),
    lambda r: r['rsnapshot_includes'][0].update(path='/etc/other.conf'),
    lambda r: r['rsnapshot_includes'][0].update(state='symlink'),
    lambda r: r['rsnapshot_includes'][0].update(state='absent'),
    lambda r: r['rsnapshot_includes'][0].update(extra=1),
    lambda r: r['rsnapshot_includes'][0]['rsnapshot']['statements'][0].update(directive='alice'),
    lambda r: r['rsnapshot_includes'][0]['rsnapshot']['statements'][-1].update(directive='unknown_directive'),
    lambda r: r['rsnapshot_includes'][0]['rsnapshot'].update(parsed=False, error='nul_byte', statements=[], inexact=[]),
])
def test_validator_rejects_reports_agents_never_send(monkeypatch, mutate):
    row = _valid_row(monkeypatch)
    _validated(copy.deepcopy(row))
    mutate(row)
    with pytest.raises(ValueError):
        _validated(row)


def test_whole_inventory_validation_and_metadata(monkeypatch):
    row = _valid_row(monkeypatch)
    inventory = {'scope': [CONF], 'entries': [row], 'entries_examined': 1, 'skipped': 0, 'gaps': [],
                 'missing_roots': [], 'state': 'collected'}
    persistence.validate(inventory)
    assert 'rsnapshot_includes' not in persistence.metadata(row)
    with pytest.raises(ValueError, match='require parsed rsnapshot'):
        persistence.validate({**inventory, 'entries': [{k: v for k, v in row.items() if k != 'rsnapshot'}]})
    with pytest.raises(ValueError, match='do not match'):
        persistence.validate({**inventory, 'entries': [{**row, 'rsnapshot_includes': []}]})
