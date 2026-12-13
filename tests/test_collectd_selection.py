"""Use stored collectd selection without granting new access to file contents."""
import io
import time
from types import SimpleNamespace

import pytest

from app import persistence, startup_inventory, startup_ai
from app.db import Host, Session
from app.incidents import Inspection
from target import agent


MAIN = '/opt/site/collectd/collectd.conf'
DROP = '/opt/site/collectd/extra.conf'


@pytest.mark.parametrize('args, expected', [
    (['-f'], ('default', None)),
    (['-C', MAIN], ('explicit', MAIN)),
    (['-P', '/run/collectd.pid', '-C'+MAIN], ('explicit', MAIN)),
    (['-C', 'relative'], ('unknown', None)),
    (['-C', MAIN, '-C', DROP], ('unknown', None)),
    (['-C'], ('unknown', None)),
    (['-C', '/opt/../private'], ('unknown', None)),
])
def test_arguments(args, expected):
    assert agent.collectd_command([b'collectd']+[a.encode() for a in args]) == expected


def test_uncaptured_path_stays_private(monkeypatch):
    class Listing:
        def __enter__(self):
            return iter([SimpleNamespace(name='123')])
        def __exit__(self, *args):
            pass
    def opened(path, mode):
        return io.BytesIO(b'collectd\n' if path.endswith('/comm') else
                          b'collectd\0-C\0'+MAIN.encode()+b'\0')
    monkeypatch.setattr(agent.os, 'scandir', lambda path: Listing())
    monkeypatch.setattr(agent, 'open', opened, raising=False)
    assert agent.collectd_process(set(), time.monotonic()+1)=={'config':None,'selection':'uncaptured'}
    assert agent.collectd_process({MAIN}, time.monotonic()+1)=={'config':MAIN,'selection':'explicit'}


def receipt():
    files = {MAIN:'LoadPlugin exec\nInclude "'+DROP+'"\n',
             DROP:'<Plugin exec>\nExec "root" "/bin/local-only" "private-option"\n</Plugin>\n'}
    rows = [dict(path=p, kind='regular', uid=0, gid=0, mode=420, size=len(body),
                 mtime_ns=1, sha256='a'*64, collectd=agent.parse_collectd(body.encode()))
            for p,body in files.items()]
    return dict(entries=rows, scope=['/opt/site/collectd'], gaps=[], skipped=0,
                missing_roots=[], state='collected',
                collectd_host=dict(selection='explicit', config=MAIN, rpm={MAIN:'b'*64}))


def test_explicit_include_rpm_and_manual_advisory(admin):
    inv = receipt()
    assert agent.collectd_extra(MAIN, inv['scope']) and not agent.collectd_extra(MAIN, [])
    assert not agent.collectd_extra('/opt/site/private.conf', ['/opt/site'])
    persistence.validate(inv)
    view = startup_inventory.collectd_view(inv, MAIN)
    assert view['selection']=='explicit'
    assert view['programs'][0]['file']==DROP
    assert view['programs'][0]['refused']=='root_user'
    with Session() as session:
        session.add(Host(id='cd', name='cd', address='192.0.2.1', fingerprint='test'))
        session.add(Inspection(id='latest', host_id='cd', created=time.time()-1, report={'persistence':inv}))
        session.commit()
        plan = startup_ai.file_review(session, 'cd', inv)
    page = admin.get('/api/hosts/cd/security/startup-inventory').json()
    rows = {item['path']:item for item in page['items']}
    assert rows[MAIN]['package_origin']['provenance']=='modified'
    assert rows[MAIN]['collectd']['selection']=='explicit'
    assert len(plan['items'])==plan['total']==2
    review = {item['path']:item for item in plan['items']}
    assert review[DROP]['collectd_programs'][0]['configured_start'] is False
    assert 'local-only' not in repr(plan) and 'private-option' not in repr(plan)


@pytest.mark.parametrize('bad', [{'selection':'unknown'}, {'config':'/etc/shadow'},
                                 {'rpm':{'/etc/shadow':None}}, {'argv':['private']}])
def test_refuse_unbound_or_raw_process_data(bad):
    inv = receipt()
    inv['collectd_host'].update(bad)
    with pytest.raises(ValueError):
        persistence.validate(inv)
