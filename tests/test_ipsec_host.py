from contextlib import nullcontext
from io import BytesIO
import time
from types import SimpleNamespace

import pytest

from app import persistence, startup_ai, startup_packages
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_strongswan_ipsec_view import CONF, SITE, MAIN, SITE_TEXT, _inventory, _row, _by_name, _view
from tests.test_startup_packages import unowned


def receipt():
    inv = _inventory([_row(CONF, MAIN), _row(SITE, SITE_TEXT)])
    inv['ipsec_host'] = {'daemons':['charon','starter'], 'uid':123, 'limited':False, 'local':['192.0.2.1']}
    persistence.validate(inv)
    return inv


def test_only_known_literal_matches_leave_host(monkeypatch):
    inv = receipt()
    def query(args, **kwargs):
        assert args == ['ip','-j','address','show'] and kwargs['timeout'] <= 2
        return '[{"addr_info":[{"local":"192.0.2.1"},{"local":"203.0.113.111"}]}]', '', 0
    monkeypatch.setattr(agent._bridge(),'bounded',query)
    assert agent.ipsec_local_matches(inv['entries'], time.monotonic()+4)==['192.0.2.1']
    assert agent.ipsec_local_matches(inv['entries'], 0) is None
    monkeypatch.setattr(agent._bridge(),'bounded',lambda *a,**k: ('[{}]', '', 0))
    assert agent.ipsec_local_matches(inv['entries'], time.monotonic()+4) is None


def test_packaged_daemon_and_effective_uid(monkeypatch):
    def exe(path):
        return {'1':'/usr/lib/ipsec/charon','2':'/tmp/starter','3':'/usr/libexec/ipsec/pluto'}[path.split('/')[2]]
    entries=[SimpleNamespace(name=str(i)) for i in (1,2,3)]
    monkeypatch.setattr(agent,'os',SimpleNamespace(scandir=lambda p:nullcontext(entries),readlink=exe))
    monkeypatch.setattr(agent,'open',lambda p,mode:BytesIO(b'Uid:\t0\t123\t0\t0\n'),raising=False)
    assert agent.ipsec_daemons(time.monotonic()+1)=={'daemons':['charon','pluto'],'uid':123,'limited':False}
    assert agent.ipsec_daemons(0)['limited']


@pytest.mark.parametrize('change', [
    {'uid':True}, {'uid':-1}, {'daemons':['pluto']}, {'daemons':['bad']},
    {'local':['192.0.2.55']}, {'local':['192.0.2.1']*2}, {'limited':1}, {'rpm':{'/etc/unrelated':None}}])
def test_host_evidence_requires_bound_values(change):
    inv = receipt()
    inv['ipsec_host'].update(change)
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_remote_end_and_non_root_daemon():
    view = _view(receipt())
    remote = _by_name(view)['remote']
    assert remote['side']=='right' and remote['uid']==123 and not view['root_commands']
    gaps={g['code'] for g in view['gaps']}
    assert 'charon_not_root' in gaps and 'ipsec_implementation_not_observed' not in gaps
    assert 'local_addresses_not_observed' not in gaps and 'charon_uid_assumed' not in gaps


def test_pluto_does_not_confirm_starter():
    inv = receipt()
    inv['ipsec_host'].update(daemons=['pluto'],uid=None)
    persistence.validate(inv)
    view = _view(inv)
    assert not view['root_commands']
    assert any(g['code']=='ipsec_implementation_conflict' and g['blocking'] for g in view['gaps'])


def test_advisory_metadata_excludes_endpoints_and_text(admin):
    inv = receipt()
    inv['startup_dpkg']={'strongswan':unowned([SITE,CONF])}
    persistence.validate(inv)
    assert startup_packages.evaluate(inv)[0][CONF]['provenance']=='custom'
    with Session() as session:
        session.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        session.add(Inspection(id='new', host_id='one', created=time.time()-1, report={'persistence':inv}))
        session.commit()
        review=startup_ai.file_review(session,'one',inv)
    items={i['path']:i for i in review['items']}
    assert items[SITE]['ipsec_hooks']['hook_settings']==['rightupdown']
    assert items[CONF]['ipsec_hooks']['root_account'] is False
    assert all(value not in repr(review) for value in ('192.0.2.1','198.51.100.7','/usr/local','hunter2','dpkg-query'))


@pytest.mark.parametrize('path', [CONF, SITE, '/etc/strongswan.conf','/etc/swanctl/swanctl.conf',
                                  '/etc/strongswan/swanctl/conf.d/demo.conf','/etc/ipsec.d/private/secret.conf',
                                  '/etc/swanctl/private/key.conf','/etc/ipsec.secrets'])
def test_configuration_paths(path):
    from app.strongswan_provenance import config_path
    assert config_path(path) == (agent.startup_package_group(path)=='strongswan')
    if 'private' in path or 'secrets' in path:
        assert not config_path(path)


def test_rpm_does_not_assert_local_digest_is_trusted():
    inv = receipt()
    inv['ipsec_host']['rpm']={CONF:'a'*64}
    persistence.validate(inv)
    records,_ = startup_packages.evaluate(inv)
    assert records[CONF]['provenance']=='unverifiable'
    assert records[SITE]['provenance']=='unknown'
