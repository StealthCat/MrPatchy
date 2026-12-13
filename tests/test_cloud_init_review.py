from types import SimpleNamespace
import stat
import time

import pytest

from app import cloud_init_provenance, persistence, startup_ai, startup_packages
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_cloud_init_view import ROOT, _inventory, _listed
from tests.test_fail2ban_reduction import entry
from tests.test_startup_packages import unowned

SCRIPT = ROOT + '/per-boot/.init'


def inventory():
    inv = _inventory({'per-boot':_listed([{'name':'.init','type':'file','mode':0o755}]),
                      'per-instance':{'state':'absent'},'per-once':{'state':'absent'}})
    inv['entries'] = [dict(entry(SCRIPT),mode=0o755)]
    inv['cloud_init_host'] = dict(package='installed', disabled='absent', finished='present',
                                  instance='unknown', once='present')
    return inv


@pytest.mark.parametrize('path', [SCRIPT, ROOT+'/vendor/run', ROOT+'/per-once/backup~',
                                  ROOT+'/per-instance/check', ROOT+'/per-boot/..', ROOT+'/other/script',
                                  ROOT+'/per-boot/x/y', ROOT+'/per-once/\n'])
def test_scope(path):
    assert cloud_init_provenance.script_path(path) == (agent.startup_package_group(path)=='cloud_init')


def test_observations_are_bounded_and_do_not_read_marker_contents(monkeypatch):
    def marker(path):
        if path.endswith('boot-finished'):
            return SimpleNamespace(st_mode=stat.S_IFREG)
        if 'sem/' in path:
            raise PermissionError()
        raise FileNotFoundError()
    def query(args, **kwargs):
        assert args[0]=='dpkg-query' and args[-1]=='cloud-init'
        assert kwargs['timeout'] <= 3
        return 'install ok installed\n','',0
    monkeypatch.setattr(agent._bridge(),'bounded',query)
    monkeypatch.setattr(agent,'os',SimpleNamespace(lstat=marker))
    context = agent.cloud_init_context(time.monotonic()+5,False,None)
    assert context == dict(package='installed',disabled='absent',finished='present',instance='unknown',once='unknown')
    assert set(agent.cloud_init_context(0,False,None).values()) == {'unknown'}


@pytest.mark.parametrize('bad', [{'package':'trusted'}, {'disabled':1}, {'once':None}, {'raw':'private'},
                                 {'rpm':{'/etc/shadow':None}}, {'rpm':{SCRIPT:'invalid'}}])
def test_unbound_evidence(bad):
    inv = inventory()
    inv['cloud_init_host'].update(bad)
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_rpm_local_matches_remain_unverified():
    inv = inventory()
    inv['cloud_init_host']['rpm'] = {SCRIPT:'a'*64}
    persistence.validate(inv)
    record = startup_packages.evaluate(inv)[0][SCRIPT]
    assert record['provenance']=='unverifiable' and record['basis']=='rpm_local_match'


def test_startup_view_and_advisory_projection(admin):
    inv = inventory()
    inv['startup_dpkg']={'cloud_init':unowned([SCRIPT])}
    persistence.validate(inv)
    with Session() as session:
        session.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        session.add(Inspection(id='new', host_id='one', created=time.time()-1, report={'persistence':inv}))
        session.commit()
        plan = startup_ai.file_review(session,'one',inv)
    view = admin.get('/api/hosts/one/security/startup-inventory').json()
    cloud = view['cloud_init']
    assert cloud['host']['once']=='present' and cloud['directories'][0]['scripts'][0]['package_origin']['provenance']=='custom'
    assert plan['items'][0]['cloud_init']==dict(frequency='always',order=1,hidden_name=True,mount_unobserved=False)
    assert plan['items'][0]['package_origin']['provenance']=='custom'
    assert 'boot-finished' not in repr(plan) and 'dpkg-query:' not in repr((view,plan))


def test_optional_context_never_displaces_file_evidence(monkeypatch):
    inv = inventory()
    monkeypatch.setattr(agent, 'SECURITY_INSPECTION_REPORT_LIMIT', 1)
    agent.trim_startup_packages({'persistence':inv})
    assert 'cloud_init_host' not in inv and 'cloud_init_scripts' in inv
    assert inv['entries'][0]['path']==SCRIPT


def test_dpkg_and_rpm_reports_cannot_be_combined():
    inv = inventory()
    inv['cloud_init_host']['rpm'] = {SCRIPT:None}
    inv['startup_dpkg']={'cloud_init':unowned([SCRIPT])}
    with pytest.raises(ValueError):
        persistence.validate(inv)
