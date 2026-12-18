import time

import pytest

from app import persistence, startup_inventory
from target import agent
from tests.test_runit_view import codes, debian, inventory

OUTPUT = ('Id=runit.service\nLoadState=loaded\nActiveState=active\n'
          'UnitFileState=enabled\nFragmentPath=/usr/lib/systemd/system/runit.service\n')


def inspect(monkeypatch, output):
    def query(argv, **kw):
        assert argv[:3] == ['systemctl', 'show', '--no-pager']
        assert argv[-1] == 'runit.service'
        assert kw['timeout'] <= 2 and kw['limit'] == 4096
        return output, ''

    monkeypatch.setattr(agent._bridge(), 'bounded', query)
    return agent.runit_systemd(time.monotonic() + 5)


@pytest.mark.parametrize('prefix,origin', [('/usr/lib', 'vendor'), ('/lib', 'vendor'), ('/etc', 'local'),
                                           ('/run', 'runtime'), ('/opt/private', 'unknown')])
def test_manager_state_independent_of_local_links(monkeypatch, prefix, origin):
    assert agent.STARTUP_UNIT_VALUES == persistence.STARTUP_UNIT_VALUES
    unit = inspect(monkeypatch, OUTPUT.replace('/usr/lib', prefix))
    assert unit == {'load': 'loaded', 'active': 'active', 'enabled': 'enabled', 'origin': origin}
    data = dict(inventory(debian()), runit_runtime={'pid1': 'systemd'}, runit_unit=unit)
    persistence.validate(data)
    view = startup_inventory.runit_view(data)
    assert view['boot']['manager'] == unit
    assert view['boot']['state'] == 'not_observed'
    assert codes(view)['supervisor_not_observed']
    assert not view['authorizes_response']


@pytest.mark.parametrize('bad', ['', OUTPUT + 'Id=runit.service\n', OUTPUT.replace('runit.', 'other.'),
                                 OUTPUT.replace('enabled', 'new value'), 'broken'])
def test_invalid_output(monkeypatch, bad):
    assert inspect(monkeypatch, bad) is None


def test_missing_unit(monkeypatch):
    unit = inspect(monkeypatch, 'Id=runit.service\nLoadState=not-found\nActiveState=inactive\n'
                   'FragmentPath=\nUnitFileState=\n')
    assert unit == {'load': 'not-found', 'active': 'inactive', 'enabled': 'unknown', 'origin': 'unknown'}
    data = dict(inventory(debian()), runit_unit=unit)
    with pytest.raises(ValueError, match='runit systemd'):
        persistence.validate(data)
    data['runit_runtime'] = {'pid1': 'systemd'}
    unit['origin'] = '/opt/private'
    with pytest.raises(ValueError, match='runit systemd'):
        persistence.validate(data)


def test_budget_and_failure(monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError

    monkeypatch.setattr(agent._bridge(), 'bounded', unavailable)
    assert agent.runit_systemd(time.monotonic() - 1) is None
    assert agent.runit_systemd(time.monotonic() + 5) is None
