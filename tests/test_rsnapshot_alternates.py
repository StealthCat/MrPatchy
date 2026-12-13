import time

import pytest

from app import persistence
from target import agent
from tests.test_rsnapshot_levels import BASE, TWO, _inventory, _view

ALT = '/etc/rsnapshot.d/db.conf'
COMMAND = '/usr/bin/rsnapshot -c ' + ALT + ' beta'


def capture(monkeypatch, content):
    report = _inventory(BASE + TWO)
    cron = report['entries'][0]
    cron['cron'] = agent.parse_cron(f'0 4 * * * root {COMMAND}\n'.encode(), 'system')

    def read(path, deadline):
        assert path == ALT
        return 'regular', agent.parse_rsnapshot_conf(content.encode(), known=agent.RSNAPSHOT_KNOWN)

    monkeypatch.setattr(agent, 'read_rsnapshot_include', read)
    agent.rsnapshot_alternates(report, time.monotonic()+5)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('content, expected', [
    ('retain\tbeta\t3\n', 'lowest_level'),
    ('retain\tgamma\t4\n', 'unknown_level'),
    ('include_conf\t/etc/other.conf\n', 'not_checked'),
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
