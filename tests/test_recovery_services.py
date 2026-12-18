"""Service persistence evidence shared by release and patch recovery."""
import json

import pytest

from target import release


def properties(unit, **changes):
    row = dict(Id=unit, UnitFileState='static', RequiredBy='', WantedBy='',
               BoundBy='', UpheldBy='', TriggeredBy='', BusName='')
    row.update(changes)
    return '\n'.join(k+'='+v for k,v in row.items() if v is not None)


def inspect(units, metadata, bus=''):
    def run(args, timeout):
        if args[:2] == ['systemctl', 'list-units']:
            return ''.join(unit+' loaded active running Test\n' for unit in units)
        if args[:2] == ['systemctl', 'show']:
            assert args[args.index('--')+1:] == sorted(units)
            if isinstance(metadata, Exception):
                raise metadata
            return metadata
        assert args[0] == 'busctl' and args[-1] == 'ListActivatableNames'
        if isinstance(bus, Exception):
            raise bus
        return bus
    return release.required_services(run)


def test_only_confirmed_on_demand_units_can_disappear():
    units = ['web.service','packagekit.service','fwupd.service','dbus.service','logind.service',
             'maintenance.service','socket.service','path.service','standalone.service']
    records = [
        properties(units[0], UnitFileState='enabled', TriggeredBy='web.socket'),
        properties(units[1], BusName='org.freedesktop.PackageKit'),
        properties(units[2], BusName='org.freedesktop.fwupd'),
        properties(units[3], WantedBy='multi-user.target', TriggeredBy='dbus.socket'),
        properties(units[4], RequiredBy='sessions.target', BusName='org.freedesktop.login1'),
        properties(units[5], TriggeredBy='maintenance.timer'),
        properties(units[6], TriggeredBy='worker.socket', UnitFileState='disabled'),
        properties(units[7], TriggeredBy='worker.path'),
        properties(units[8], UnitFileState='disabled')]
    bus = json.dumps({'type':'as','data':[['org.freedesktop.PackageKit','org.freedesktop.fwupd',
                                           'org.freedesktop.login1']]})
    assert inspect(units,'\n\n'.join(records),bus) == [
        'dbus.service','logind.service','standalone.service','web.service']


@pytest.mark.parametrize('reply', [FileNotFoundError(), 'bad', '{}', '{"type":"as","data":[[1]]}',
                                   '{"type":"as","data":[["something.else"]]}'])
def test_bus_name_alone_is_not_activation_evidence(reply):
    unit = 'service.service'
    assert inspect([unit], properties(unit, BusName='org.example.Service'), reply) == [unit]


@pytest.mark.parametrize('metadata', [RuntimeError(), '', 'bad', properties('wrong.service'),
    properties('test.service', UpheldBy=None, TriggeredBy='test.timer'),
    properties('test.service', UnitFileState='generated', TriggeredBy='test.timer'),
    properties('test.service', BoundBy='boot.service', TriggeredBy='test.socket'),
    properties('test.service', UpheldBy='boot.service', TriggeredBy='test.socket'),
    properties('test.service', TriggeredBy='test.socket')+'\nId=test.service'])
def test_unknown_or_persistent_service_stays_required(metadata):
    assert inspect(['test.service'], metadata) == ['test.service']
