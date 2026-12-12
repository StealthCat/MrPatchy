"""Fleet SSH posture rollup (#2415): every server evaluated as its own report, unverified never passes."""
import time
import pytest
from app import posture, posture_evidence
from app.db import Host, HostPosture, Session

GOOD={"permitrootlogin":"prohibit-password","passwordauthentication":"no","permitemptypasswords":"no","pubkeyauthentication":"yes","x11forwarding":"no","maxauthtries":"3"}


@pytest.fixture(autouse=True)
def database(client):
    """The client fixture creates a fresh database for every test."""


def add(host_id,evidence=None,*,name=None,enabled=True,deleted_at=0,rule_version=posture.RULESET_VERSION):
    with Session() as s:
        s.add(Host(id=host_id,name=name or host_id,address="192.0.2.1",fingerprint="test",enabled=enabled,deleted_at=deleted_at))
        if evidence is not None:s.add(HostPosture(host_id=host_id,evidence=evidence,rule_version=rule_version))
        s.commit()


def ok(now=None,**settings):
    return {"source":"sshd -T (global defaults)","collected_at":int(now or time.time()),"settings":{**GOOD,**settings}}


def rollup(**kw):
    with Session() as s:
        return posture_evidence.fleet(s,s.query(Host).all(),**kw)


def test_each_state_is_counted_once_and_unverified_never_passes():
    now=time.time()
    add("pass",ok(now))
    add("fail",ok(now,passwordauthentication="yes",x11forwarding="yes"))
    add("missing")
    add("stale",ok(now-posture.DEFAULT_MAX_AGE-60))
    add("future",ok(now+3600))
    add("error",{"source":"sshd","settings":{},"collected_at":int(now),"error":"SSH daemon tooling is unavailable"})
    add("absent",{"source":"sshd","settings":{},"collected_at":int(now),"applicable":False})
    add("old-version",ok(now),rule_version=posture.RULESET_VERSION+1)
    result=rollup(now=now)
    assert result["counts"]=={"total":8,"pass":1,"fail":1,"unknown":5,"not_applicable":1}
    states={row["host_id"]:row["state"] for row in result["servers"]}
    assert states=={"fail":"fail","missing":"unknown","stale":"unknown","future":"unknown","error":"unknown","old-version":"unknown"}
    assert result["servers"][0]["host_id"]=="fail"
    assert result["servers"][0]["failing_rules"]==["ssh.passwordauthentication","ssh.x11forwarding"]
    rules={row["rule"]:row for row in result["rules"]}
    assert rules["ssh.passwordauthentication"]["fail"]==1 and rules["ssh.permitrootlogin"]["fail"]==0
    assert all(row["unknown"]==5 for row in rules.values())
    assert result["coverage"]==posture_evidence.COVERAGE and result["truncated"] is False


def test_rollup_matches_each_server_report(admin):
    add("a",ok(maxauthtries="6"));add("b");add("c",ok())
    fleet=admin.get("/api/posture/ssh").json()
    listed={row["host_id"]:row for row in fleet["servers"]}
    for host_id in ("a","b","c"):
        own=admin.get(f"/api/hosts/{host_id}/posture").json()
        if own["state"]=="pass":assert host_id not in listed;continue
        row=listed[host_id]
        assert row["state"]==own["state"]
        assert row["failing_rules"]==[r["rule"] for r in own["results"] if r["state"]=="fail"]
        assert row["evidence_collected_at"]==own["evidence_collected_at"]


def test_measured_values_are_not_repeated():
    add("a",ok(permitrootlogin="yes"))
    row=rollup()["servers"][0]
    assert "yes" not in str(row) and set(row)=={"host_id","name","state","failing_rules","unknown_rules","evidence_collected_at"}


@pytest.mark.parametrize("at",[posture.MAX_COLLECTED_AT,2**62,1e300,-1,True])
def test_out_of_range_stored_times_are_unknown_without_raising(at):
    # Values both SQLite and MySQL JSON columns can store.
    add("odd",{**ok(),"collected_at":at})
    result=rollup()
    assert result["counts"]["unknown"]==1 and result["counts"]["pass"]==0
    assert result["servers"][0]["evidence_collected_at"] is None


@pytest.mark.parametrize("at",[10**400,float("nan"),float("inf")])
def test_unstorable_times_are_unknown_without_raising(at):
    # MySQL refuses these JSON values, so evaluate an unsaved projection row directly.
    row=HostPosture(host_id="odd",evidence={**ok(),"collected_at":at},rule_version=posture.RULESET_VERSION)
    result=posture_evidence._evaluate(row,time.time())
    assert result["state"]=="unknown" and result["evidence_collected_at"] is None


def test_disabled_and_deleted_servers_are_excluded(admin):
    add("live",ok(passwordauthentication="yes"))
    add("off",ok(passwordauthentication="yes"),enabled=False)
    add("gone",ok(passwordauthentication="yes"),deleted_at=time.time())
    for result in (rollup(),admin.get("/api/posture/ssh").json()):
        assert result["counts"]["total"]==1 and [row["host_id"] for row in result["servers"]]==["live"]


def test_listing_is_bounded_failures_first():
    for index in range(5):add(f"u{index}")
    for index in range(3):add(f"f{index}",ok(passwordauthentication="yes"))
    result=rollup(limit=4)
    assert result["truncated"] is True and result["counts"]["total"]==8
    assert [row["state"] for row in result["servers"]]==["fail"]*3+["unknown"]


def test_projection_rows_load_in_chunks_not_per_server(monkeypatch):
    for index in range(5):add(f"h{index}",ok())
    monkeypatch.setattr(posture_evidence,"_CHUNK",2)
    with Session() as s:
        calls=[]
        original=s.scalars
        monkeypatch.setattr(s,"scalars",lambda *a,**kw:calls.append(a) or original(*a,**kw))
        monkeypatch.setattr(s,"get",lambda *a,**kw:pytest.fail("per-server lookup"))
        result=posture_evidence.fleet(s,s.query(Host).all())
    sizes=[len(next(iter(stmt.compile().params.values()))) for (stmt,*_) in calls]
    assert sizes==[2,2,1] and result["counts"]["pass"]==5


def test_route_requires_authentication(client):
    assert client.get("/api/posture/ssh").status_code==401
