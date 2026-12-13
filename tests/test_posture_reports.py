"""Read-only server posture checks, minimized before inventory retention."""
import time
from types import SimpleNamespace

import pytest

from app import posture_evidence, worker
from app.db import Host, HostPostureFamily, Session
from target import agent
from tests import test_posture_accounts as accounts, test_posture_audit as audit, test_posture_firewall as firewall, test_posture_sudo as sudo
from tests.test_mac_posture_evidence import add_host
from tests.test_route_roles import session_for


def checks(at):
    return {name:module.ev(version=1,collected_at=at) for name,module in
            [('accounts',accounts),('audit',audit),('sudo',sudo),('firewall',firewall)]}


def test_agent_removes_names_and_paths_and_fails_independently():
    raw=checks(time.time())
    helper=SimpleNamespace(account_posture=lambda:raw['accounts'],sudo_posture=lambda:raw['sudo'])
    result=agent.inventory_posture_checks(helper)
    assert 'alice' not in repr(result) and 'backup' not in repr(result) and '/srv/private' not in repr(result)
    assert result['audit']['error']=='collection_failed'
    for family in ('accounts','sudo'):
        assert posture_evidence.check_snapshot(family,result[family],time.time())['report']['state']=='pass'


def test_projection_preserves_counts_and_discards_raw_data(admin,monkeypatch):
    add_host('checks')
    raw=checks(time.time())
    raw['sudo']['rules'].append(dict(principal='secret-user',nopasswd=True,all_commands=True))
    raw['accounts']['accounts'].append(accounts.acct('private-name',0))
    inv={'status':'','keys':{},'files':{},'collected':time.time(),'posture_checks':raw}
    with Session() as s:
        worker.save_inventory(s,s.get(Host,'checks'),inv)
        s.commit()
        assert 'posture_checks' not in s.get(Host,'checks').inventory
        stored=repr([r.evidence for r in s.query(HostPostureFamily).filter_by(host_id='checks')])
        for secret in ('secret-user','private-name','/srv/private','alice','backup'):
            assert secret not in stored
    monkeypatch.setattr(worker.ssh,'call',lambda *a,**kw:pytest.fail('no target I/O'))
    url='/api/hosts/checks/posture/checks'
    for role in ('viewer','operator'):
        client=session_for(admin,role)
        assert client.post(url,json={}).status_code==405
        reports=client.get(url).json()['checks']
        assert {r['ruleset']:r['state'] for r in reports}=={'accounts':'fail','sudo':'fail','audit':'pass','firewall':'pass'}
        assert all(r['measured']=='1 affected' for c in reports for r in c['results'] if r['state']=='fail')
    assert admin.get('/api/hosts/missing/posture/checks').status_code==404


def test_invalid_expired_and_changed_rules_are_unknown(admin):
    add_host('checks')
    now=time.time()
    with Session() as s:
        def write(raw):
            posture_evidence.store_checks(s,'checks',raw)
            s.commit()
            return {r['ruleset']:r['state'] for r in posture_evidence.report_checks(s,'checks')['checks']}
        assert set(write(checks(now-90000)).values())=={'unknown'}
        assert set(write(checks(now)).values())=={'pass'}
        raw=checks(now)
        raw['audit'].update(error='sensitive diagnostic')
        raw['accounts'].update(accounts=[])
        raw['sudo'].update(version=True)
        raw['firewall'].update(version=True)
        assert set(write(raw).values())=={'unknown'}
        assert set(write(checks(now-30)).values())=={'unknown'}
        assert set(write(checks(now+1)).values())=={'pass'}
        s.get(HostPostureFamily,('checks','audit')).rule_version=0
        s.commit()
        assert posture_evidence.report_checks(s,'checks')['checks'][-1]['state']=='unknown'
        assert set(write(None).values())=={'unknown'}
