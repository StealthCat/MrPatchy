"""D-Bus package evidence, custom order and explicit file review."""
from pathlib import PurePosixPath
import stat
import time
from types import SimpleNamespace

import pytest

from app import persistence, startup_ai, startup_packages
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_dbus_startup_view import ubuntu, LOCAL, USR
from tests.test_startup_packages import unowned


@pytest.mark.parametrize('complete', [True, False])
def test_walk_order_requires_every_capture(complete, monkeypatch):
    names = ['z.service', 'a.service']
    class Listing:
        def __enter__(self):
            return iter(SimpleNamespace(name=name, stat=lambda **kw: SimpleNamespace(st_mode=stat.S_IFREG))
                        for name in names)
        def __exit__(self, *args):
            pass
    monkeypatch.setattr(agent.os, 'scandir', lambda fd: Listing())
    monkeypatch.setattr(agent, 'scan_excluded', lambda path: False)
    report = dict(entries_examined=0, entries=[], dbus_service_order={})
    for _, directory, name in agent.scan_entries(42, PurePosixPath(USR), report, time.monotonic()+5, pytest.fail):
        if complete or name == names[0]:
            report['entries'].append(dict(path=str(directory/name), kind='regular', dbus_service={}))
    assert report['dbus_service_order'] == ({USR:names} if complete else {})
    inv = ubuntu()
    inv['scope'].remove(USR)
    inv['scope'].append('/usr/share')
    persistence.validate(inv)


def test_package_labels_and_private_advisory(admin):
    inv = ubuntu()
    paths = [e['path'] for e in inv['entries']]
    assert all(agent.startup_package_group(p)=='dbus' for p in paths)
    inv['startup_dpkg'] = {'dbus': unowned(paths)}
    persistence.validate(inv)
    with Session() as s:
        s.add(Host(id='bus', name='bus', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='latest', host_id='bus', created=time.time()-1, report={'persistence':inv}))
        s.commit()
        plan = startup_ai.file_review(s, 'bus', inv)
    rows = admin.get('/api/hosts/bus/security/startup-inventory').json()['items']
    assert all(row['package_origin']['provenance']=='custom' for row in rows)
    review = {item['path']:item for item in plan['items']}
    assert review[LOCAL+'/org.example.Planted.service']['dbus_system']['root'] is True
    assert 'dbus_system' not in review[USR+'/org.example.Planted.service']
    assert '/bin/sh' not in repr(plan) and 'dpkg-query:' not in repr(plan)


def test_rpm_evidence_is_bound_to_service_files(monkeypatch):
    inv = ubuntu()
    path = inv['entries'][0]['path']
    calls = []
    def bounded(argv, **kw):
        calls.append(argv[-1])
        return path+'\t8\t'+'b'*64+'\n', '', 0
    monkeypatch.setattr(agent, '_bridge', lambda: SimpleNamespace(bounded=bounded))
    inv['dbus_host'] = {'rpm':agent.dbus_rpm([path, USR+'/*.service', '/etc/passwd'], time.monotonic()+5)}
    persistence.validate(inv)
    assert calls==[path]
    assert startup_packages.evaluate(inv)[0][path]['provenance']=='modified'
    inv['dbus_host']['rpm']['/etc/passwd']=None
    with pytest.raises(ValueError):
        persistence.validate(inv)
