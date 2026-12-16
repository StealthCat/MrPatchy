"""Stored SELinux/AppArmor posture projection, API and inventory field (#2474)."""
import time
from types import SimpleNamespace

import pytest
from sqlalchemy import event, inspect

from app import posture_evidence, posture_mac, worker
from app.db import Host, HostPostureFamily, Session, engine, init
from target import agent

ENFORCING={"present":True,"mode":"enforcing","config_mode":"enforcing"}
ABSENT={"present":False}
APPARMOR={"present":True,"enabled":True,"enforce":12,"complain":0}


def collection_time():
    # Fractional seconds that are exact in both JSON backends.
    return int(time.time())+0.125


def evidence(at=None,**fields):
    return {"version":1,"collected_at":collection_time() if at is None else at,
            "source":"selinuxfs, /etc/selinux/config, AppArmor securityfs",
            "selinux":ENFORCING,"apparmor":ABSENT,**fields}


def add_host(host_id="mac-host",**fields):
    with Session() as s:
        s.add(Host(id=host_id,name="MAC host",address="192.0.2.7",fingerprint="test",**fields));s.commit()


def stored_state(host_id="host"):
    with Session() as s:return posture_evidence.report_mac(s,host_id)


def test_inventory_persists_projection_and_strips_it_from_revisions(admin):
    add_host()
    now=collection_time()
    inv={"status":"","files":{},"keys":{},"collected":now,"mac_posture":evidence(now)}
    with Session() as s:
        h=s.get(Host,"mac-host");worker.save_inventory(s,h,inv);s.commit()
        assert "mac_posture" not in s.get(Host,"mac-host").inventory
    response=admin.get("/api/hosts/mac-host/posture/mac")
    assert response.status_code==200
    body=response.json()
    assert body["state"]=="pass" and body["ruleset"]=="mac" and body["version"]==posture_mac.RULESET_VERSION
    assert body["collected_at"]==now and body["evidence_collected_at"]==now
    assert len(body["results"])==len(posture_mac.MAC_RULES)
    assert "not benchmark certification" in body["coverage"]


def test_missing_projection_is_unknown_not_compliant(admin):
    add_host()
    body=admin.get("/api/hosts/mac-host/posture/mac").json()
    assert body["state"]=="unknown" and body["counts"]["pass"]==0
    assert body["evidence_collected_at"] is None and body["collection_rule_version"] is None


def test_inventory_from_an_older_helper_is_reported_as_unavailable(admin):
    # An inventory without the field comes from a helper that predates the collector.
    add_host()
    with Session() as s:
        h=s.get(Host,"mac-host")
        worker.save_inventory(s,h,{"status":"","files":{},"keys":{},"collected":collection_time()});s.commit()
    body=admin.get("/api/hosts/mac-host/posture/mac").json()
    assert body["state"]=="unknown" and body["counts"]["pass"]==0
    assert all("Update target helpers" in row["reason"] for row in body["results"])


@pytest.mark.parametrize("raw,reason",[
    (None,"Update target helpers"),
    ("text","Update target helpers"),
    (evidence(extra="x"),"Unsupported"),
    (evidence(version=2),"Unsupported"),
    (evidence(version=True),"Unsupported"),
    (evidence(at=float("nan")),"no valid collection time"),
    (evidence(at=10**30),"no valid collection time"),
    (evidence(at="1"),"no valid collection time"),
    (evidence(error="collection_failed"),"could not be read"),
    (evidence(error="helper_unavailable"),"Update target helpers"),
    (evidence(error="private /etc detail"),"collection failed"),
    (evidence(error=["x"]),"collection failed"),
    (evidence(selinux="enforcing"),"malformed"),
    (evidence(selinux={"present":True,"mode":"enforcing","secret":"x"}),"malformed"),
    (evidence(selinux={"present":"yes","mode":"enforcing"}),"malformed"),
    (evidence(selinux={"present":True,"mode":"x"*5000}),"malformed"),
    (evidence(selinux={"present":True,"mode":1}),"malformed"),
    (evidence(apparmor={"present":True,"enabled":True,"enforce":posture_mac.MAX_PROFILES+1,"complain":0}),"malformed"),
    (evidence(apparmor={"present":True,"enabled":True,"enforce":-1,"complain":0}),"malformed"),
    (evidence(apparmor={"present":True,"enabled":True,"enforce":True,"complain":0}),"malformed"),
    (evidence(apparmor={"present":True,"enabled":1,"enforce":1,"complain":0}),"malformed"),
])
def test_unbounded_or_unsupported_evidence_is_stored_as_an_error(admin,raw,reason):
    with Session() as s:
        posture_evidence.store_mac(s,"host",raw);s.commit()
        stored=s.get(HostPostureFamily,("host","mac")).evidence
    assert set(stored)<={"source","collected_at","error"} and reason in stored["error"]
    assert "private" not in str(stored) and "secret" not in str(stored) and len(str(stored))<500
    body=stored_state()
    assert body["state"]=="unknown" and body["counts"]["pass"]==0


def test_unchecked_frameworks_are_kept_unchecked():
    body=posture_evidence.normalize_mac(evidence(selinux=None,apparmor=None))
    assert body["selinux"] is None and body["apparmor"] is None and "error" not in body
    assert posture_mac.evaluate_mac(body,time.time())["state"]=="unknown"


def test_older_success_cannot_replace_newer_evidence_or_hide_a_failure(admin):
    now=collection_time()
    with Session() as s:
        posture_evidence.store_mac(s,"host",evidence(now));s.commit()
        posture_evidence.store_mac(s,"host",evidence(now-60,selinux={"present":True,"mode":"permissive","config_mode":"enforcing"}));s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="pass"
        posture_evidence.store_mac(s,"host",evidence(now+1,error="collection_failed"));s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="unknown"
        posture_evidence.store_mac(s,"host",evidence(now-30));s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="unknown"
        posture_evidence.store_mac(s,"host",evidence(now+2,selinux={"present":True,"mode":"permissive","config_mode":"enforcing"}));s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="fail"


def test_future_dated_evidence_does_not_block_recovery(admin):
    now=collection_time()
    with Session() as s:
        posture_evidence.store_mac(s,"host",evidence(now+10000));s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="unknown"
        posture_evidence.store_mac(s,"host",evidence(now));s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="pass"


def test_stale_evidence_and_rule_version_drift_are_unknown(admin):
    with Session() as s:
        posture_evidence.store_mac(s,"host",evidence(time.time()-2*86400));s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="unknown"
        posture_evidence.store_mac(s,"host",evidence());s.commit()
        assert posture_evidence.report_mac(s,"host")["state"]=="pass"
        s.get(HostPostureFamily,("host","mac")).rule_version=0;s.commit()
        body=posture_evidence.report_mac(s,"host")
    assert body["state"]=="unknown" and "Rule version changed" in body["results"][0]["reason"]


def test_failed_apparmor_and_selinux_states_fail_with_remediation(admin):
    raw=evidence(selinux=ABSENT,apparmor={"present":True,"enabled":True,"enforce":0,"complain":4})
    with Session() as s:posture_evidence.store_mac(s,"host",raw);s.commit()
    body=stored_state()
    assert body["state"]=="fail"
    failed=[row for row in body["results"] if row["state"]=="fail"]
    assert failed and all(row["remediation"] for row in failed)


def test_ssh_and_mac_projections_are_independent(admin):
    with Session() as s:
        posture_evidence.store_mac(s,"host",evidence());s.commit()
        assert posture_evidence.report(s,"host")["state"]=="unknown"
        assert posture_evidence.report_mac(s,"host")["state"]=="pass"


def test_route_roles_no_remote_calls_and_missing_or_deleted_servers(admin,monkeypatch):
    from tests.test_route_roles import session_for
    from app import ssh
    monkeypatch.setattr(ssh,"call",lambda *a,**kw:pytest.fail("GET must not contact target"))
    add_host(enabled=False)
    for role in ("viewer","operator"):
        reader=session_for(admin,role)
        assert reader.get("/api/hosts/mac-host/posture/mac").status_code==200
        assert reader.post("/api/hosts/mac-host/posture/mac",json={}).status_code==405
    assert admin.get("/api/hosts/missing/posture/mac").status_code==404
    with Session() as s:s.get(Host,"mac-host").deleted_at=time.time();s.commit()
    assert session_for(admin,"viewer").get("/api/hosts/mac-host/posture/mac").status_code in (403,404)


def test_endpoint_reads_only_the_bounded_projection(admin):
    add_host(inventory={"large":"x"*1000000})
    statements=[]
    def record(conn,cursor,statement,parameters,context,executemany):statements.append(statement.lower())
    event.listen(engine,"before_cursor_execute",record)
    try:assert admin.get("/api/hosts/mac-host/posture/mac").status_code==200
    finally:event.remove(engine,"before_cursor_execute",record)
    assert not any("hosts.inventory" in statement for statement in statements)


def test_new_table_is_additive_and_idempotent(admin):
    HostPostureFamily.__table__.drop(engine)
    init();init()
    assert "host_posture_families" in inspect(engine).get_table_names()


def fake_bridge(**fields):
    base={"rpm_backend":lambda:True,"rpm_module":lambda:SimpleNamespace(local_inventory=lambda:{"collected":1}),
          "ssh_posture":lambda:{"collected_at":2}}
    return SimpleNamespace(**{**base,**fields})


def test_agent_rpm_inventory_carries_mac_posture(monkeypatch):
    monkeypatch.setattr(agent,"_bridge",lambda:fake_bridge(mac_posture=lambda:{"version":1,"selinux":ENFORCING}))
    monkeypatch.setattr(agent,"reboot_state",lambda:{})
    assert agent.inventory()["mac_posture"]=={"version":1,"selinux":ENFORCING}


def test_agent_debian_inventory_carries_mac_posture(monkeypatch):
    monkeypatch.setattr(agent,"_bridge",lambda:fake_bridge(rpm_backend=lambda:False,mac_posture=lambda:{"version":1,"apparmor":APPARMOR}))
    monkeypatch.setattr(agent.glob,"glob",lambda *a:[])
    monkeypatch.setattr(agent.subprocess,"check_output",lambda args,**kw:"amd64" if args[-1]=="--print-architecture" else "")
    monkeypatch.setattr(agent,"read",lambda path:"")
    monkeypatch.setattr(agent,"reboot_state",lambda:{})
    assert agent.inventory()["mac_posture"]["apparmor"]==APPARMOR


def test_agent_reports_an_older_or_failing_bridge_without_claiming_status(monkeypatch):
    monkeypatch.setattr(agent,"reboot_state",lambda:{})
    monkeypatch.setattr(agent,"_bridge",lambda:fake_bridge())
    old=agent.inventory()["mac_posture"]
    assert old["error"]=="helper_unavailable" and "selinux" not in old and "apparmor" not in old
    def broken():raise OSError("/sys private detail")
    monkeypatch.setattr(agent,"_bridge",lambda:fake_bridge(mac_posture=broken))
    failed=agent.inventory()["mac_posture"]
    assert failed["error"]=="collection_failed" and "private" not in str(failed)
    with Session() as s:
        posture_evidence.store_mac(s,"agent-host",failed);s.commit()
        assert posture_evidence.report_mac(s,"agent-host")["state"]=="unknown"


def test_container_scope_reason_and_unknown_rules():
    raw={'version':1, 'collected_at':time.time(), 'error':'container_scope'}
    stored=posture_evidence.normalize_mac(raw)
    assert 'container' in stored['error']
    report=posture_mac.evaluate_mac(stored,time.time())
    assert report['state']=='unknown' and report['counts']['pass']==0


def test_real_bridge_output_round_trips_through_the_projection(monkeypatch,tmp_path):
    from target import bridge
    enforce=tmp_path/"enforce";enforce.write_text("1\n")
    config=tmp_path/"config";config.write_text("SELINUX=enforcing\n")
    for marker in ("container","docker","podman"):
        monkeypatch.setitem(bridge.MAC_PATHS,marker,str(tmp_path/marker))
    monkeypatch.setitem(bridge.MAC_PATHS,"selinux_enforce",str(enforce))
    monkeypatch.setitem(bridge.MAC_PATHS,"selinux_config",str(config))
    monkeypatch.setitem(bridge.MAC_PATHS,"apparmor_module",str(tmp_path/"missing"))
    raw=bridge.handle({"action":"mac-posture"})
    stored=posture_evidence.normalize_mac(raw)
    assert "error" not in stored and stored["selinux"]["mode"]=="enforcing" and stored["apparmor"]=={"present":False}
    assert posture_mac.evaluate_mac(stored,time.time())["state"]=="pass"
