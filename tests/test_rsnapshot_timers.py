import time

import pytest

from app import persistence
from target import agent
from tests.test_rsnapshot_levels import BASE, TWO, _inventory, _view

OUTPUT = """Id=nightly.timer
LoadState=loaded
ActiveState=active
Triggers=rsnapshot@beta.service

Id=rsnapshot@beta.service
LoadState=loaded
User=
DynamicUser=no
RootDirectory=
RootImage=
ExecStart={ path=/usr/bin/rsnapshot ; argv[]=/usr/bin/rsnapshot beta ; ignore_errors=no ; pid=0 ; status=0 }
"""


def observe(monkeypatch, text):
    def bounded(args, **kwargs):
        assert args[:4] == ['/usr/bin/systemctl', 'show', '--no-pager', '--all']
        assert args[-3:] == ['--', '*.timer', 'rsnapshot*.service']
        assert kwargs['timeout'] <= 2 and kwargs['limit'] == 65536
        return text, '', 0
    monkeypatch.setattr(agent._bridge(), 'bounded', bounded)
    return agent.rsnapshot_timers(time.monotonic()+4)


def test_trigger_is_not_a_cron_job(monkeypatch):
    report = _inventory(BASE + TWO)
    prior = _view(report)
    assert prior['timers'] is None
    report['rsnapshot_timers'] = observe(monkeypatch, OUTPUT)
    updated = _view(report)
    assert updated['backup_runs'] == prior['backup_runs']
    timer, = updated['timers']
    assert timer['timer'] == 'nightly.timer' and timer['active'] is True
    assert timer['level'] == 'beta' and timer['runs'] == 'rotation_only'
    assert timer['account'] == 'root'
    assert updated['authorizes_response'] is False


@pytest.mark.parametrize('source, replacement', [
    ('rsnapshot beta', 'rsnapshot -c /private/SECRET alpha'),
    ('rsnapshot beta', 'rsnapshot beta ; SECRET'),
    ('RootImage=', 'RootImage=/SECRET'),
    ('DynamicUser=no', 'DynamicUser=yes'),
])
def test_unsupported_command_or_namespace_remains_unknown(monkeypatch, source, replacement):
    rows = observe(monkeypatch, OUTPUT.replace(source, replacement))
    assert 'SECRET' not in repr(rows)
    assert rows[0]['level'] is None and rows[0]['account'] is None


def test_invalid_observations_and_deadline(monkeypatch):
    assert observe(monkeypatch, OUTPUT + '\n' + OUTPUT) is None
    assert agent.rsnapshot_timers(time.monotonic()) is None
    assert observe(monkeypatch, OUTPUT.replace('rsnapshot@beta.service', 'other.service')) == []
    report = _inventory(BASE + TWO)
    rows = report['rsnapshot_timers'] = observe(monkeypatch, OUTPUT)
    for key, value in [('level', 'beta ; SECRET'), ('service', '../x'), ('account', 'a=b'),
                       ('active', 1), ('command', 'SECRET')]:
        report['rsnapshot_timers'] = [{**rows[0], key: value}]
        with pytest.raises(ValueError):
            persistence.validate(report)
