import time

import pytest

from app import persistence
from target import agent
from tests.test_rsnapshot_levels import BASE, TWO, _inventory, _view

ALT = '/etc/rsnapshot.d/db.conf'
COMMAND = '/usr/bin/rsnapshot -c ' + ALT + ' beta'


def capture(monkeypatch, content, files=None):
    report = _inventory(BASE + TWO)
    cron = report['entries'][0]
    cron['cron'] = agent.parse_cron(f'0 4 * * * root {COMMAND}\n'.encode(), 'system')

    def read(path, deadline):
        if path == ALT:
            text = content
        elif files is None:
            assert path == '/etc/other.conf'
            return 'absent', None
        else:
            text = files[path]
        return 'regular', agent.parse_rsnapshot_conf(text.encode(), known=agent.RSNAPSHOT_KNOWN)

    monkeypatch.setattr(agent, 'read_rsnapshot_include', read)
    agent.rsnapshot_alternates(report, time.monotonic()+5)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('content, expected', [
    ('retain\tbeta\t3\n', 'lowest_level'),
    ('retain\tgamma\t4\n', 'unknown_level'),
    ('include_conf\t/etc/other.conf\n', 'config_rejected'),
    ('retain\tbeta\t-1\n', 'config_rejected'),
])
def test_job_uses_own_levels(monkeypatch, content, expected):
    report = capture(monkeypatch, BASE + content)
    view = _view(report)
    job = view['invocations'][0]
    assert job['config_state'] == 'alternate_config_observed'
    assert job['level_check'] == expected
    assert view['levels']['levels'][1]['name'] == 'beta'
    del report['rsnapshot_alternates']
    if 'rsnapshot_alternate_includes' in report:
        with pytest.raises(ValueError):
            persistence.validate(report)
        del report['rsnapshot_alternate_includes']
    assert _view(report)['invocations'][0]['config_state'] == 'alternate_config_not_collected'


def test_refuse_unbound_config(monkeypatch):
    report = capture(monkeypatch, BASE)
    report['rsnapshot_alternates'][0]['path'] = '/etc/other.conf'
    with pytest.raises(ValueError):
        persistence.validate(report)


def test_fixed_scope_exact_jobs_and_budget():
    jobs = [{'command': COMMAND, 'account': 'root', flag: True}
            for flag in ('command_truncated', 'redacted', 'shell_truncated')]
    jobs.append({'command': COMMAND, 'account': 'backup'})
    jobs.extend({'account': 'root', 'command': cmd} for cmd in (
        COMMAND.replace(ALT, '/etc/shadow'), COMMAND.replace(ALT, '/etc/rsnapshot.d/../secret.conf'),
        COMMAND.replace(ALT, 'relative.conf'), COMMAND + ' | mail', COMMAND.replace(ALT, '$CONF'),
    ))
    entries = [{'cron': {'jobs': jobs}}]
    for paths in (agent.rsnapshot_alternate_paths, persistence.rsnapshot_alternate_paths):
        assert paths(entries) == []
    jobs.extend({'account': 'root', 'command': COMMAND.replace('db.conf', f'{n}.conf')} for n in reversed(range(6)))
    for paths in (agent.rsnapshot_alternate_paths, persistence.rsnapshot_alternate_paths):
        assert paths(entries) == [f'/etc/rsnapshot.d/{n}.conf' for n in range(4)]


def test_bound_nested_alternate_and_legacy(monkeypatch):
    report = capture(monkeypatch, BASE + 'include_conf\t/etc/one\n', {
        '/etc/one': 'include_conf\t/etc/two\n', '/etc/two': 'retain\tbeta\t2\n'})
    graph = report['rsnapshot_alternate_includes'][ALT]
    assert [row['path'] for row in graph] == ['/etc/one', '/etc/two']
    assert _view(report)['invocations'][0]['level_check'] == 'lowest_level'
    graph.reverse()
    with pytest.raises(ValueError):
        persistence.validate(report)
    graph.reverse()
    graph.pop()
    with pytest.raises(ValueError):
        persistence.validate(report)
    report['rsnapshot_alternate_includes'] = {'/etc/unrelated': graph}
    with pytest.raises(ValueError):
        persistence.validate(report)
    del report['rsnapshot_alternate_includes']
    persistence.validate(report)
    assert _view(report)['invocations'][0]['level_check'] == 'not_checked'


def test_alternate_cycle_and_out_of_scope(monkeypatch):
    report = capture(monkeypatch, BASE + 'include_conf\t/etc/one\n',
                     {'/etc/one': f'include_conf\t{ALT}\n'})
    assert len(report['rsnapshot_alternate_includes'][ALT]) == 1
    assert _view(report)['invocations'][0]['level_check'] == 'config_rejected'
    for path in ('relative', '/etc/../secret', '/var/private', '`/bin/false`'):
        report = capture(monkeypatch, BASE + f'include_conf\t{path}\n', {})
        assert 'rsnapshot_alternate_includes' not in report
        assert _view(report)['invocations'][0]['level_check'] == 'not_checked'


def test_alternate_file_budget_is_shared_and_cannot_be_extended(monkeypatch):
    report = _inventory(BASE + TWO)
    paths = ['/etc/rsnapshot.d/a.conf', ALT]
    commands = [COMMAND.replace(ALT, path) for path in paths]
    report['entries'][0]['cron'] = agent.parse_cron(
        ''.join(f'0 4 * * * root {cmd}\n' for cmd in commands).encode(), 'system')
    files = {path: BASE + ''.join(f'include_conf\t/etc/level{i}\n' for i in range(10)) for path in paths}
    files.update({f'/etc/level{i}': f'retain\tlevel{i}\t2\n' for i in range(10)})

    def read(path, deadline):
        return 'regular', agent.parse_rsnapshot_conf(files[path].encode(), known=agent.RSNAPSHOT_KNOWN)

    monkeypatch.setattr(agent, 'read_rsnapshot_include', read)
    agent.rsnapshot_alternates(report, time.monotonic()+5)
    persistence.validate(report)
    graphs = report['rsnapshot_alternate_includes']
    assert [len(graphs[p]) for p in paths] == [10, 6]
    assert _view(report)['invocations'][1]['level_check'] == 'not_checked'
    graphs[ALT].append(graphs[paths[0]][6])
    with pytest.raises(ValueError):
        persistence.validate(report)
