"""CUPS scheduler identity, classes, alternate ServerBin and private review."""
from contextlib import nullcontext
import io
from pathlib import PurePosixPath
from types import SimpleNamespace
import time

import pytest

from app import persistence, startup_inventory, startup_ai
from app.db import Session, Host
from app.incidents import Inspection
from target import agent
from tests.test_cups_agent_view import _entry, _inventory, FILES, PRINTERS, ACCOUNTS
from tests.test_startup_packages import unowned


def test_scheduler_reads_real_uid_only(monkeypatch):
    class Listing:
        def __enter__(self):
            return iter([SimpleNamespace(name='42')])
        def __exit__(self,*args):
            pass
    monkeypatch.setattr(agent.os,'scandir',lambda path:Listing())
    monkeypatch.setattr(agent.os,'readlink',lambda path:'/usr/sbin/cupsd')
    monkeypatch.setattr(agent,'open',lambda path,mode:io.BytesIO(b'Uid:\t27\t0\t0\t0\n'),raising=False)
    assert agent.cups_scheduler(time.monotonic()+2)=={'state':'observed','uid':27}
    assert agent.cups_scheduler(0)=={'state':'unknown','uid':None}


def test_class_counts_hide_members_and_reject_partial():
    data=b'<DefaultClass department>\nPrinter confidential\nPrinter second\n</Class>\n'
    assert agent.cups_classes(data)=={'classes':1,'memberships':2}
    for invalid in (data[:-10], data+data, b'<Class a>\n<Class b>\n</Class>\n', b'Printer outside\n'):
        assert agent.cups_classes(invalid) is None


def test_alternate_bin_needs_selected_root(monkeypatch):
    printers=_entry(PRINTERS,'<Printer local>\nDeviceURI probe://host/q\n</Printer>\n')
    settings=_entry(FILES,'ServerBin /opt/cups\n')
    settings['cups']['observed']['/opt/cups']={'mode':0o40755,'uid':0}
    report=printers['cups']['observed']
    with monkeypatch.context() as m:
        m.setattr(agent,'Path',PurePosixPath)
        m.setattr(agent,'scan_root',lambda path:nullcontext(42))
        m.setattr(agent,'os',SimpleNamespace(
            fstat=lambda fd:SimpleNamespace(st_mode=0o40755,st_uid=0),
            stat=lambda name,**kwargs:SimpleNamespace(st_mode=0o100700,st_uid=0)))
        agent.cups_alternate([printers,settings],[],time.monotonic()+2)
        assert '/opt/cups/backend' not in report
        agent.cups_alternate([printers,settings],['/opt/cups'],time.monotonic()+2)
    assert report['/opt/cups/backend/probe']['mode']==0o100700
    persistence.validate(_inventory(printers,settings))
    assert startup_inventory.cups_view(_inventory(printers,settings))['backends'][0]['executable']=='/opt/cups/backend/probe'


def test_scheduler_evidence_and_private_review(admin):
    printers=_entry(PRINTERS,'<Printer office>\nDeviceURI probe://alice:secret@host/q\n</Printer>\n')
    files=_entry(FILES,'User lp\nGroup lp\n')
    printers['cups']['observed']={'/usr/lib/cups/backend':{'mode':0o40755,'uid':0},
                                  '/usr/lib/cups/backend/probe':{'mode':0o100755,'uid':0}}
    printers['cups']['accounts']=files['cups']['accounts']=ACCOUNTS
    inv=_inventory(printers,files)
    inv['cups_host']={'state':'observed','uid':27}
    inv['startup_dpkg']={'cups':unowned([FILES])}
    persistence.validate(inv)
    view=startup_inventory.cups_view(inv)
    assert view['backends'][0]['run_uid']==27 and not view['root_backends']
    with Session() as session:
        session.add(Host(id='print',name='print',address='192.0.2.1',fingerprint='test'))
        session.add(Inspection(id='print-new',host_id='print',created=time.time()-1,report={'persistence':inv}))
        session.commit()
        plan=startup_ai.file_review(session,'print',inv)
    assert 'secret' not in repr(plan) and 'host/q' not in repr(plan) and 'office' not in repr(plan)
    assert plan['items'] and all(i['cups_backends']['scheduler_seen'] for i in plan['items'])
    assert any(i.get('package_origin',{}).get('provenance')=='custom' for i in plan['items'])
    inv['cups_host']['uid']=True
    with pytest.raises(ValueError):
        persistence.validate(inv)
