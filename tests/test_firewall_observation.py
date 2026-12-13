"""Bounded, read-only firewall inventory with synthetic command results."""
import json
import time

import pytest

from app import posture_evidence
from target import bridge


def fixture(family='inet', policy='drop', expressions=None):
    rows=[{'metainfo':{'json_schema_version':1}},
          {'table':{'family':family,'name':'private-network'}},
          {'chain':{'family':family,'table':'private-network','name':'private-chain',
                    'type':'filter','hook':'input','policy':policy}}]
    if expressions:
        rows.append({'rule':{'family':family,'table':'private-network','chain':'private-chain',
                             'expr':expressions,'comment':'private diagnostic'}})
    return {'nftables':rows}


def observe(monkeypatch, payload, legacy=b'', error=None, other=False):
    def run(args, **opts):
        assert args==['/usr/sbin/nft','--json','list','ruleset']
        assert opts['limit']==1048576 and opts['timeout']==3
        if error:
            raise error
        return json.dumps(payload),'',0

    def units(names):
        return [dict(Id=name,LoadState='loaded',UnitFileState='enabled',
                     ActiveState='active' if other or name=='nftables.service' else 'inactive')
                for name in names]

    monkeypatch.setattr(bridge,'audit_binary',lambda name:'/usr/sbin/'+name)
    monkeypatch.setattr(bridge,'bounded',run)
    monkeypatch.setattr(bridge,'audit_units',units)
    monkeypatch.setattr(bridge,'mac_read',lambda p,limit:b'0' if p.endswith('disable') else legacy)
    raw=bridge.firewall_posture()
    assert 'private' not in repr(raw)
    value=posture_evidence.check_snapshot('firewall',raw,time.time())
    return raw, value.get('report',{})


def test_native_defaults_terminal_rules_and_uncertain_boot(monkeypatch):
    raw,report=observe(monkeypatch,fixture())
    assert report['state']=='pass'
    raw,report=observe(monkeypatch,fixture(expressions=[{'accept':None}]))
    assert raw['inbound_default']==dict(ipv4='accept',ipv6='accept')
    assert report['state']=='fail'
    raw,report=observe(monkeypatch,fixture('ip','accept',[{'counter':{}},{'drop':None}]))
    assert raw['inbound_default']==dict(ipv4='drop',ipv6='accept')
    raw,report=observe(monkeypatch,fixture('inet','accept'),legacy=b'filter')
    assert not raw['complete'] and report['state']=='unknown'
    raw,report=observe(monkeypatch,fixture(),other=True)
    assert report['state']=='unknown' and raw['backends'][0]['enabled_at_boot'] is None


def test_dormant_unresolved_and_malformed(monkeypatch):
    data=fixture()
    data['nftables'][1]['table']['flags']=['dormant']
    raw,report=observe(monkeypatch,data)
    assert not raw['backends'][0]['active'] and report['state']=='fail'
    raw,report=observe(monkeypatch,fixture(expressions=[{'jump':{'target':'private'}}]))
    assert not raw['complete'] and report['state']=='unknown'
    for bad in ({}, {'nftables':[]},fixture(policy='other'),fixture(expressions=[{'drop':None,'accept':None}])):
        raw,report=observe(monkeypatch,bad)
        assert 'error' in raw and not report


@pytest.mark.parametrize('error',[TimeoutError('private'), PermissionError('private')])
def test_unavailable_is_never_compliant(monkeypatch,error):
    raw,report=observe(monkeypatch,fixture(),error=error)
    assert raw['error']=='collection_failed' and not report


def test_service_query_groups_do_not_overlap(monkeypatch):
    from tests.test_audit_posture_collector import show, unit
    requested=[]
    def command(args,limit):
        assert args[1:3]==['show','--no-pager']
        requested.append(tuple(args[4:]))
        return show([unit(name) for name in args[4:]]),0
    monkeypatch.setattr(bridge,'audit_binary',lambda name:'/usr/bin/systemctl')
    monkeypatch.setattr(bridge,'audit_command',command)
    group=('nftables.service','ufw.service','firewalld.service')
    assert len(bridge.audit_units(group))==3
    assert len(bridge.audit_units())==len(bridge.AUDIT_UNITS)
    assert requested==[group,bridge.AUDIT_UNITS]


def test_duplicate_json_key_is_rejected():
    with pytest.raises(ValueError):
        bridge.firewall_nft('{"nftables":[],"nftables":[{"metainfo":{"json_schema_version":1}}]}')
