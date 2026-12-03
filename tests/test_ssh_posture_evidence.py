"""Read-only SSH posture collection and persisted projection (#1942)."""
import time
import subprocess
from pathlib import Path
import pytest
from app import posture, worker
from app.db import Host, Session
from target import bridge

GOOD={"permitrootlogin":"prohibit-password","passwordauthentication":"no","permitemptypasswords":"no","pubkeyauthentication":"yes","x11forwarding":"no","maxauthtries":"3"}


def collection_time():
    # Retain fractional-second coverage with a value exact in both JSON backends.
    return int(time.time())+0.125


def test_bridge_collects_only_allowlisted_settings(monkeypatch):
    calls=[]
    def fake(args,**kwargs):
        calls.append((args,kwargs))
        return "\n".join(k+" "+v for k,v in GOOD.items())+"\nhostkey /secret/key\nbanner private-data\n", "", 0
    monkeypatch.setattr(bridge,"bounded",fake)
    monkeypatch.setattr(Path,"is_file",lambda p:p.as_posix()=="/usr/sbin/sshd")
    result=bridge.handle({"action":"ssh-posture"})
    assert result["settings"]==GOOD and result["collected_at"]>0
    assert "secret" not in str(result) and "private-data" not in str(result)
    [(args,kw)]=calls
    assert args==["/usr/sbin/sshd","-T"] and kw["timeout"]==10 and kw["limit"]==32768
    assert kw["stdin"] is subprocess.DEVNULL and kw["return_status"] is True
    assert set(kw["allowed_codes"])==set(range(256))
    assert kw["env"]=={"PATH":"/usr/sbin:/usr/bin:/sbin:/bin","LC_ALL":"C"}
    with pytest.raises(ValueError):bridge.handle({"action":"ssh-posture","command":"touch /tmp/no"})


def test_projection_missing_evidence_is_unknown(admin):
    with Session() as s:
        s.add(Host(id="posture-host",name="Host",address="192.0.2.1",fingerprint="test"));s.commit()
    response=admin.get("/api/hosts/posture-host/posture")
    assert response.status_code==200
    assert response.json()["state"]=="unknown"
    assert len(response.json()["results"])==len(posture.SSH_RULES)


def test_inventory_persists_posture_projection(admin):
    now=collection_time()
    inv={"status":"","files":{},"keys":{},"collected":now,"ssh_posture":{"version":1,"collected_at":now,"settings":GOOD}}
    with Session() as s:
        h=Host(id="posture-host",name="Host",address="192.0.2.1",fingerprint="test");s.add(h);s.commit()
        worker.save_inventory(s,h,inv);s.commit()
    response=admin.get("/api/hosts/posture-host/posture")
    assert response.status_code==200 and response.json()["state"]=="pass"
    assert response.json()["collected_at"]==now and response.json()["version"]==posture.RULESET_VERSION


@pytest.mark.parametrize("out,err,code,error",[
    ("", "private permission error",1,"collection_failed"),
    ("passwordauthentication no\npasswordauthentication yes", "",0,"malformed_output"),
    ("passwordauthentication no", "",0,"malformed_output"),
    ("passwordauthentication no unexpected", "",0,"malformed_output"),
])
def test_bridge_failure_never_returns_raw_diagnostics(monkeypatch,out,err,code,error):
    monkeypatch.setattr(Path,"is_file",lambda p:True)
    monkeypatch.setattr(bridge,"bounded",lambda *a,**kw:(out,err,code))
    result=bridge.ssh_posture()
    assert result["error"]==error and result["settings"]=={}
    assert "private" not in str(result)


@pytest.mark.parametrize("failure",[TimeoutError("private timeout"),OSError("private error"),RuntimeError("private oversized output")])
def test_bridge_exceptions_are_unknown_and_sanitized(monkeypatch,failure):
    monkeypatch.setattr(Path,"is_file",lambda p:True)
    def fail(*a,**kw):raise failure
    monkeypatch.setattr(bridge,"bounded",fail)
    result=bridge.ssh_posture()
    assert result["error"] and result["settings"]=={} and "private" not in str(result)


def test_missing_daemon_stays_unknown(monkeypatch):
    from app import posture_evidence
    monkeypatch.setattr(Path,"is_file",lambda p:False)
    result=bridge.ssh_posture()
    assert posture.evaluate_ssh(posture_evidence.normalize(result),time.time())["state"]=="unknown"


@pytest.mark.parametrize("change",[
    {"collected_at":float("nan")},{"collected_at":True},{"collected_at":time.time()+10000},
    {"collected_at":time.time()-100000},{"settings":{}},{"settings":{**GOOD,"maxauthtries":"invalid"}},
    {"error":["untrusted secret"]},{"version":True},{"version":99},{"applicable":False},{"error":[]},{"collected_at":10**500},{"collected_at":float("inf")},{"extra":"untrusted secret"},
])
def test_malformed_stale_and_future_evidence_never_passes(change):
    from app import posture_evidence
    raw={"version":1,"collected_at":time.time(),"settings":GOOD,**change}
    evidence=posture_evidence.normalize(raw)
    assert posture.evaluate_ssh(evidence,time.time())["state"]=="unknown"
    assert "untrusted secret" not in str(evidence)


def test_posture_refresh_does_not_duplicate_inventory_history(admin):
    from app.db import InventoryRevision
    from sqlalchemy import select,func
    now=collection_time()
    with Session() as s:
        h=Host(id="posture-host",name="Host",address="192.0.2.1",fingerprint="test");s.add(h);s.commit()
        inv={"status":"","files":{},"collected":now,"ssh_posture":{"version":1,"collected_at":now,"settings":GOOD}}
        worker.save_inventory(s,h,inv);s.commit()
        inv["ssh_posture"]={"version":1,"collected_at":now+1,"settings":GOOD}
        worker.save_inventory(s,h,inv);s.commit()
        assert s.scalar(select(func.count()).select_from(InventoryRevision))==1
        assert "ssh_posture" not in h.inventory
    assert admin.get("/api/hosts/posture-host/posture").json()["collected_at"]==now+1


def test_read_roles_retained_hosts_and_no_remote_calls(admin,monkeypatch):
    from tests.test_route_roles import session_for
    from app import ssh
    monkeypatch.setattr(ssh,"call",lambda *a,**kw:pytest.fail("GET must not contact target"))
    with Session() as s:
        s.add(Host(id="posture-host",name="Host",address="192.0.2.1",fingerprint="test",enabled=False));s.commit()
    for role in ("viewer","operator"):
        reader=session_for(admin,role)
        assert reader.get("/api/hosts/posture-host/posture").status_code==200
        assert reader.post("/api/hosts/posture-host/posture",json={}).status_code==405
    assert admin.get("/api/hosts/missing/posture").status_code==404


def test_store_rollback_rule_drift_and_older_evidence(admin):
    from app import posture_evidence
    from app.db import HostPosture
    now=collection_time()
    with Session() as s:
        posture_evidence.store(s,"host",{"version":1,"collected_at":now,"settings":GOOD});s.commit()
        posture_evidence.store(s,"host",{"version":1,"collected_at":now-60,"settings":{**GOOD,"passwordauthentication":"yes"}});s.commit()
        assert posture_evidence.report(s,"host")["state"]=="pass"
        posture_evidence.store(s,"host",{"version":1,"collected_at":now+1,"error":"collection_failed"});s.rollback()
        assert posture_evidence.report(s,"host")["state"]=="pass"
        s.get(HostPosture,"host").rule_version=0;s.commit()
        assert posture_evidence.report(s,"host")["state"]=="unknown"


def test_agent_inventory_includes_posture_on_rpm(monkeypatch):
    from target import agent
    from types import SimpleNamespace
    fake=SimpleNamespace(rpm_backend=lambda:True,rpm_module=lambda:SimpleNamespace(local_inventory=lambda:{"collected":1}),ssh_posture=lambda:{"collected_at":2})
    monkeypatch.setattr(agent,"_bridge",lambda:fake)
    monkeypatch.setattr(agent,"reboot_state",lambda:{})
    assert agent.inventory()["ssh_posture"]=={"collected_at":2}


def test_new_projection_table_is_additive_and_idempotent(admin):
    from app.db import HostPosture,engine,init
    HostPosture.__table__.drop(engine)
    init();init()
    from sqlalchemy import inspect
    assert "host_posture" in inspect(engine).get_table_names()



def test_agent_debian_inventory_collects_posture(monkeypatch):
    from target import agent
    from types import SimpleNamespace
    monkeypatch.setattr(agent,"_bridge",lambda:SimpleNamespace(rpm_backend=lambda:False,ssh_posture=lambda:{"version":1,"settings":GOOD}))
    monkeypatch.setattr(agent.glob,"glob",lambda *a:[])
    monkeypatch.setattr(agent.subprocess,"check_output",lambda args,**kw:"amd64" if args[-1]=="--print-architecture" else "")
    monkeypatch.setattr(agent,"read",lambda path:"")
    monkeypatch.setattr(agent,"reboot_state",lambda:{})
    assert agent.inventory()["ssh_posture"]["settings"]==GOOD


def test_failed_and_future_collection_can_recover(admin):
    from app import posture_evidence
    now=collection_time()
    with Session() as s:
        posture_evidence.store(s,"host",{"version":1,"collected_at":now+10000,"settings":GOOD});s.commit()
        assert posture_evidence.report(s,"host")["state"]=="unknown"
        posture_evidence.store(s,"host",{"version":1,"collected_at":now,"settings":GOOD});s.commit()
        assert posture_evidence.report(s,"host")["state"]=="pass"


def test_endpoint_uses_bounded_projection_not_full_inventory(admin):
    from app.db import engine
    from sqlalchemy import event
    with Session() as s:
        s.add(Host(id="posture-host",name="Host",address="192.0.2.1",fingerprint="test",inventory={"large":"x"*1000000}));s.commit()
    statements=[]
    def record(conn,cursor,statement,parameters,context,executemany):statements.append(statement.lower())
    event.listen(engine,"before_cursor_execute",record)
    try:assert admin.get("/api/hosts/posture-host/posture").status_code==200
    finally:event.remove(engine,"before_cursor_execute",record)
    assert not any("hosts.inventory" in statement for statement in statements)



def test_old_success_cannot_hide_a_newer_failed_collection(admin):
    from app import posture_evidence
    now=collection_time()
    with Session() as s:
        posture_evidence.store(s,"host",{"version":1,"collected_at":now,"error":"collection_failed"});s.commit()
        posture_evidence.store(s,"host",{"version":1,"collected_at":now-60,"settings":GOOD});s.commit()
        assert posture_evidence.report(s,"host")["state"]=="unknown"
        posture_evidence.store(s,"host",{"version":1,"collected_at":now+1,"settings":GOOD});s.commit()
        assert posture_evidence.report(s,"host")["state"]=="pass"
