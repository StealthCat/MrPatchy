"""Recorded device excerpt: Richard Hughes, Red Hat Developer (2023-10-06).
https://developers.redhat.com/articles/2023/10/06/use-fwupd-deploy-linux-firmware-updates-and-more
Only selected fields are retained; updates/errors/private canaries below are synthetic.
"""
import copy
import json
import subprocess
from pathlib import Path

import pytest

from app import firmware_collection, ssh
from app.db import Host, Session
from target import bridge

RECORDED = json.loads((Path(__file__).parent / 'fixtures/fwupd-devices-recorded.json').read_text())
DEVICE = RECORDED['Devices'][0]['DeviceId']


def outputs():
    devices = copy.deepcopy(RECORDED)
    devices['Devices'][0].update(Serial='PRIVATE-SERIAL', InstanceIds=['PRIVATE-INSTANCE'], CompositeId='PRIVATE-COMPOSITE')
    updates = {'Devices': [dict(devices['Devices'][0], Releases=[{'Version': '52.0', 'Flags': [], 'Uri': 'https://secret/token', 'Serial': 'PRIVATE-RELEASE'}])]}
    return devices, updates


def install_fake(monkeypatch, output=None):
    calls=[]
    monkeypatch.setattr(Path, 'is_file', lambda p: p.as_posix()=='/usr/bin/fwupdmgr')
    values=iter(output or [(json.dumps(value),'',0) for value in outputs()])
    def run(args, **kwargs):
        calls.append((args, kwargs))
        value=next(values)
        if isinstance(value, Exception):raise value
        return value
    monkeypatch.setattr(bridge,'bounded',run)
    return calls


def wire():
    devices, updates=outputs()
    return {'version':1,'collection_status':'ok','tool_present':True,'exit_code':0,
            'devices':devices,'updates':updates,'observed_at':1000}


def host():
    with Session() as s:
        s.add(Host(id='firmware-host', name='Test', address='192.0.2.1', fingerprint='test'));s.commit()


def test_fixed_bridge_commands_bounds_and_wire_privacy(monkeypatch):
    calls=install_fake(monkeypatch)
    result=bridge.handle({'action':'firmware-inventory'})
    assert [args for args,_ in calls]==[['/usr/bin/fwupdmgr','get-devices','--json'],['/usr/bin/fwupdmgr','get-updates','--json']]
    for _,kw in calls:
        assert kw['timeout']==10 and kw['limit']==1_000_000
        assert kw['stdin']==subprocess.DEVNULL and kw['return_status'] is True
        assert kw['env']=={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LC_ALL':'C'}
    assert result['collection_status']=='ok'
    assert result['devices']['Devices'][0]['DeviceId']==DEVICE
    assert all(secret not in json.dumps(result) for secret in ('PRIVATE-', 'secret/token', 'Serial', 'InstanceIds', 'CompositeId', 'Uri'))
    with pytest.raises(ValueError):bridge.handle({'action':'firmware-inventory','command':'install'})
    assert len(calls)==2


@pytest.mark.parametrize('value,status',[
    (('', 'Not authorized PRIVATE', 1),'permission_denied'),
    (('Permission denied PRIVATE', '', 1),'permission_denied'),
    (('', 'PRIVATE error', 1),'collection_failed'),
    (subprocess.TimeoutExpired('fixed',10),'timeout'),
    (PermissionError('PRIVATE'),'permission_denied'),
    (RuntimeError('Operation output exceeded limit'),'output_limit'),
    (('not JSON','PRIVATE',0),'invalid_json'),
    (('', '', 2),'invalid_json'),
    (('{"Devices":"invalid"}', '',0),'malformed_output'),
    (('{"Devices":[null]}', '',0),'malformed_output'),
])
def test_distinct_bounded_bridge_failure_statuses(monkeypatch,value,status):
    install_fake(monkeypatch,[value])
    result=bridge.firmware_inventory()
    assert result['collection_status']==status
    assert result['devices'] is None and 'PRIVATE' not in json.dumps(result)
    assert firmware_collection.report(result,now=1000)['status'] not in ('verified_current','update_available')


def test_missing_tool_and_oversized_device_count(monkeypatch):
    monkeypatch.setattr(Path,'is_file',lambda p:False)
    assert bridge.firmware_inventory()['collection_status']=='missing_tool'
    install_fake(monkeypatch,[(json.dumps({'Devices':[{}]*513}),'',0)])
    assert bridge.firmware_inventory()['collection_status']=='output_limit'


def test_nothing_to_do_with_valid_empty_json_is_not_a_failure_or_current(monkeypatch):
    install_fake(monkeypatch,[(json.dumps(RECORDED),'',0),('{"Devices":[]}','',2)])
    result=firmware_collection.report(bridge.firmware_inventory())
    assert result['collection_status']=='ok'
    assert result['status']=='no_matching_release'  # catalog age was not queried/refreshed
    install_fake(monkeypatch,[('{"Devices":[]}','',2),('{"Devices":[]}','',2)])
    assert firmware_collection.report(bridge.firmware_inventory())['status']=='no_vendor_support'


def test_api_uses_existing_classification_and_redacts_again():
    result=firmware_collection.report(wire(),now=1001)
    assert result['status']=='update_available' and result['collection_status']=='ok'
    assert result['devices'][0]['version']=='51.63'
    assert 'PRIVATE' not in json.dumps(result) and 'secret/token' not in json.dumps(result)
    assert firmware_collection.report(wire(),now=1000+8*86400)['status']=='stale_unknown'
    assert firmware_collection.report(None)['collection_status']=='malformed_output'


def test_admin_live_read_is_parameterless_and_does_not_persist(admin,monkeypatch):
    host();calls=[]
    monkeypatch.setattr(ssh,'call',lambda h,payload,**kw:calls.append((h.id,payload,kw)) or wire())
    response=admin.get('/api/hosts/firmware-host/firmware')
    assert response.status_code==200 and response.json()['collection_status']=='ok'
    assert calls==[('firmware-host',{'action':'firmware-inventory'},{'timeout':30})]
    with Session() as s:assert s.get(Host,'firmware-host').inventory=={}


@pytest.mark.parametrize('changes',[{'enabled':False},{'deleted_at':1000}])
def test_inactive_hosts_never_contact_target(admin,monkeypatch,changes):
    host()
    with Session() as s:
        h=s.get(Host,'firmware-host')
        for key,value in changes.items():setattr(h,key,value)
        s.commit()
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('Inactive target contacted'))
    assert admin.get('/api/hosts/firmware-host/firmware').status_code==409


def test_old_helper_transport_failure_is_bounded_unknown(admin,monkeypatch):
    host()
    def fail(*a,**kw):raise ssh.RemoteFailure('Unsupported action PRIVATE')
    monkeypatch.setattr(ssh,'call',fail)
    response=admin.get('/api/hosts/firmware-host/firmware')
    assert response.status_code==200
    assert response.json()['collection_status']=='transport_failed'
    assert 'PRIVATE' not in response.text


@pytest.mark.parametrize('role',['viewer','operator'])
def test_non_admin_cannot_trigger_live_probe(admin,monkeypatch,role):
    from tests.test_route_roles import session_for
    host();reader=session_for(admin,role)
    monkeypatch.setattr(ssh,'call',lambda *a,**kw:pytest.fail('Unauthorized target call'))
    assert reader.get('/api/hosts/firmware-host/firmware').status_code==403


def test_second_query_failure_discards_partial_inventory(monkeypatch):
    install_fake(monkeypatch,[(json.dumps(RECORDED),'',0),('','Permission denied PRIVATE',1)])
    value=bridge.firmware_inventory()
    assert value['collection_status']=='permission_denied' and value['devices'] is None
    assert firmware_collection.report(value)['devices']==[]


@pytest.mark.parametrize('extra',[{'refresh':True},{'force':True},{'path':'/tmp/evil'},{'args':['install']}])
def test_extra_bridge_arguments_are_rejected_before_running(monkeypatch,extra):
    monkeypatch.setattr(bridge,'bounded',lambda *a,**kw:pytest.fail('Unexpected command'))
    with pytest.raises(ValueError):bridge.handle({'action':'firmware-inventory',**extra})


@pytest.mark.parametrize('changes',[
    {'observed_at':float('nan')},{'observed_at':float('inf')},{'observed_at':True},
    {'observed_at':10**400},{'tool_present':False},{'exit_code':False},
    {'exit_code':1},{'collection_status':[]},{'version':True},
    {'devices':None},{'updates':{'Devices':'bad'}},
])
def test_malformed_wire_metadata_is_unknown(changes):
    result=firmware_collection.report({**wire(),**changes},now=1001)
    assert result['collection_status']=='malformed_output'
    assert result['status']=='collection_failed' and not result['devices']


def test_bridge_is_in_deployment_hashes(monkeypatch):
    import hashlib
    from types import SimpleNamespace
    monkeypatch.setattr(ssh,'public_key',lambda _: 'ssh-ed25519 AAAA')
    expected=ssh.expected_files(SimpleNamespace(id='fixture',baseline={}))
    assert expected['/usr/local/lib/mrpatchy/bridge.py']==hashlib.sha256((ssh.TARGET/'bridge.py').read_bytes()).hexdigest()
