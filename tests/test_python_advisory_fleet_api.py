"""Read-only fleet PyPI advisory exposure over stored scans (#2678, part of #336)."""
import time

import httpx
import pytest

from app import advisories, python_advisory_fleet, python_advisory_results as par, ssh
from app.db import Host, Session, Setting
from tests.test_python_advisory_results import ADV, Transport
from tests.test_python_dependency_evidence import LOCAL, SITE, add_host, dist, env, report, store

FLEET='/api/python-advisories/fleet'


def scan(client,host_id):
    response=client.post(f'/api/operations/{host_id}/python-advisories')
    assert response.status_code==200,response.text
    return response.json()['result']


def seed(host_id,dists=None,environments=None,at=None):
    add_host(host_id);at=at or int(time.time())-60
    dists=dists if dists is not None else [dist('Jinja2','3.1.2','pip'),dist('requests','2.31.0','pip')]
    environments=environments if environments is not None else [env(LOCAL,dists)]
    assert store(report(at,environments),host_id=host_id)['outcome']=='stored'
    return at


def fleet(client):
    response=client.get(FLEET)
    assert response.status_code==200,response.text
    return response.json()


def unknown(body):
    return {u['server']:u['reasons'] for u in body['unknown_servers']}


def affected(body,adv=ADV):
    [row]=[a for a in body['advisories'] if a['advisory']==adv]
    return row


def test_no_servers_lists_nothing_as_complete(admin):
    body=fleet(admin)
    assert body['complete_servers']==[] and body['unknown_servers']==[] and body['advisories']==[]
    assert body['ecosystem']=='PyPI' and body['max_age']>0


def test_complete_scans_list_affected_servers_and_never_a_safe_list(admin,monkeypatch):
    seed('py-a');seed('py-b',[dist('requests','2.31.0','pip')]);Transport(monkeypatch)
    assert scan(admin,'py-a')['complete'] is True and scan(admin,'py-b')['complete'] is True
    body=fleet(admin)
    assert body['complete_servers']==['py-a','py-b'] and body['unknown_servers']==[]
    row=affected(body)
    assert [s['server'] for s in row['affected']]==['py-a'] and row['affected'][0]['components']
    assert row['result_counts']['affected']==1
    # No "not affected" server list exists anywhere in the response.
    assert 'not_affected' not in row and 'py-b' not in repr(row)


def test_server_without_a_stored_scan_is_unknown_not_unaffected(admin,monkeypatch):
    seed('py-a');seed('py-none');Transport(monkeypatch)
    scan(admin,'py-a')
    body=fleet(admin)
    assert unknown(body)=={'py-none':['match_missing']}
    assert body['complete_servers']==['py-a']
    assert affected(body)['unknown_servers']==1
    assert any('unknown' in gap for gap in body['gaps'])


def test_transport_failure_scan_is_incomplete_and_unknown(admin,monkeypatch):
    seed('py-fail');Transport(monkeypatch,send_error=httpx.ConnectError('down'))
    result=scan(admin,'py-fail')
    # Before #2678 a failed scan stored no results and nothing marked it unknown fleet-wide.
    assert result['complete'] is False and result['results']==[]
    body=fleet(admin)
    assert unknown(body)=={'py-fail':['scan_incomplete']} and body['complete_servers']==[]


def test_partial_evidence_scan_keeps_affected_rows_but_server_is_unknown(admin,monkeypatch):
    seed('py-part',environments=[env(LOCAL,[dist('Jinja2','3.1.2','pip')]),
                                 env(SITE,accessible=False,reason='permission_denied')])
    Transport(monkeypatch)
    assert scan(admin,'py-part')['complete'] is False
    body=fleet(admin)
    assert unknown(body)=={'py-part':['coverage_not_complete','scan_incomplete']}
    assert [s['server'] for s in affected(body)['affected']]==['py-part']


def test_newer_evidence_makes_a_complete_scan_stale(admin,monkeypatch):
    at=seed('py-old');Transport(monkeypatch)
    scan(admin,'py-old')
    assert store(report(at+30,[env(LOCAL,[dist('Jinja2','3.1.3','pip')])]),host_id='py-old')['outcome']=='stored'
    body=fleet(admin)
    assert unknown(body)=={'py-old':['scan_stale']} and body['complete_servers']==[]


def test_failed_latest_probe_is_not_complete_coverage(admin,monkeypatch):
    seed('py-probe');Transport(monkeypatch)
    scan(admin,'py-probe')
    store({'probe_error':'timeout'},host_id='py-probe')
    assert unknown(fleet(admin))=={'py-probe':['coverage_not_complete']}


@pytest.mark.parametrize('value',[[],'x',{'results':'nope'},{'results':[{'advisory':ADV}],'complete':True}])
def test_malformed_stored_scans_never_abort_or_count_as_complete(admin,monkeypatch,value):
    seed('py-bad');seed('py-ok');Transport(monkeypatch)
    scan(admin,'py-ok')
    with Session() as s:
        s.merge(Setting(key=par.PREFIX+'py-bad',value=value));s.commit()
    body=fleet(admin)
    assert body['complete_servers']==['py-ok']
    assert 'py-bad' in unknown(body)


def test_non_bool_complete_is_treated_as_incomplete(admin,monkeypatch):
    seed('py-x');Transport(monkeypatch)
    scan(admin,'py-x')
    with Session() as s:
        row=s.get(Setting,par.PREFIX+'py-x');row.value={**row.value,'complete':'yes'};s.commit()
    assert unknown(fleet(admin))=={'py-x':['scan_incomplete']}


def test_disabled_and_deleted_servers_are_excluded(admin,monkeypatch):
    seed('py-on');seed('py-off');seed('py-gone');Transport(monkeypatch)
    for host_id in ('py-on','py-off','py-gone'):scan(admin,host_id)
    with Session() as s:
        s.get(Host,'py-off').enabled=False;s.get(Host,'py-gone').deleted_at=int(time.time());s.commit()
    body=fleet(admin)
    assert body['servers_checked']==1 and body['complete_servers']==['py-on']


def test_read_is_admin_only_and_sends_nothing(admin,monkeypatch):
    from tests.test_route_roles import session_for
    seed('py-a');Transport(monkeypatch)
    scan(admin,'py-a')
    def refuse(*a,**k):raise AssertionError('no network or server call')
    monkeypatch.setattr(advisories,'osv_querybatch',refuse);monkeypatch.setattr(advisories,'_fetch_records',refuse)
    monkeypatch.setattr(ssh,'call',refuse)
    with Session() as s:before=s.get(Setting,par.PREFIX+'py-a').value
    assert fleet(admin)['complete_servers']==['py-a']
    with Session() as s:assert s.get(Setting,par.PREFIX+'py-a').value==before
    for role in ('viewer','operator'):assert session_for(admin,role).get(FLEET).status_code==403


def test_pure_rollup_keeps_old_behaviour_without_scan_state():
    entry={'coverage':{'status':'complete'},'match':{'results':[],'truncated':False,'rejected':0,'conflicts':[]}}
    assert python_advisory_fleet.summarize({'s1':entry})['complete_servers']==['s1']
    for scan_state,reasons in (({'complete':True,'stale':False},None),
                               ({'complete':False,'stale':False},['scan_incomplete']),
                               ({'complete':True,'stale':True},['scan_stale']),
                               ({'complete':1,'stale':False},['scan_malformed']),
                               (None,['scan_malformed'])):
        out=python_advisory_fleet.summarize({'s1':{**entry,'scan':scan_state}})
        if reasons is None:assert out['complete_servers']==['s1']
        else:assert out['unknown_servers'][0]['reasons']==reasons
