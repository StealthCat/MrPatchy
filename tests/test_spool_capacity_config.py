"""Per-server agent spool capacity and free-space reserve (#1937, part of #107)."""
import json
import os
import time
from types import SimpleNamespace

import pytest

from app import agent_spool_health, main
from app.db import Audit, Session, Setting
from target import agent, bridge


MB = 1_000_000
DEFAULT_CAPACITY = 48_000_000


def reset_agent(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    monkeypatch.setattr(agent, "SPOOL_CONFIG_CACHE", {"identity": object()})


def write_config(tmp_path, contents, mode=0o600):
    path = tmp_path / "spool.json"
    path.write_text(json.dumps(contents))
    path.chmod(mode)
    return path


def simulate_restart(monkeypatch):
    """A new agent process: no cached configuration and no prepared database handle."""
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    monkeypatch.setattr(agent, "SPOOL_CONFIG_CACHE", {"identity": object()})


def batch(pid, size):
    return [{"pid": pid, "evidence": "x" * size}]


def queued_pids(snapshot):
    return [item["pid"] for event in snapshot["events"] for item in event["processes"]]


def all_queued_pids(tmp_path):
    import sqlite3
    with sqlite3.connect(tmp_path / "events.db") as db:
        rows = db.execute("SELECT payload FROM events ORDER BY rowid").fetchall()
    return [item["pid"] for (payload,) in rows for item in json.loads(payload)["processes"]]


def test_missing_configuration_keeps_previous_defaults(tmp_path, monkeypatch):
    reset_agent(tmp_path, monkeypatch)
    assert agent.spool_settings() == {"batch_limit_bytes": 256 * 1024, "capacity_bytes": DEFAULT_CAPACITY, "reserve_bytes": 0}
    agent.spool(batch(1, 10), time.time())
    spool = agent.pending_events()["spool"]
    assert spool["capacity_bytes"] == DEFAULT_CAPACITY
    assert spool["reserve"] == {"reserve_bytes": 0, "free_bytes": None, "evicted_batches": 0, "unmeasured": 0}


def test_default_settings_keep_the_version_1_file_for_older_agents():
    assert agent.spool_config_document(32 * 1024) == {"version": 1, "batch_limit_bytes": 32 * 1024}
    assert agent.spool_config_document(32 * 1024, DEFAULT_CAPACITY, 0) == {"version": 1, "batch_limit_bytes": 32 * 1024}
    assert agent.spool_config_document(32 * 1024, 8 * MB, 0) == {
        "version": 2, "batch_limit_bytes": 32 * 1024, "capacity_bytes": 8 * MB, "reserve_bytes": 0}


def test_configured_capacity_evicts_oldest_first_and_is_reported(tmp_path, monkeypatch):
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, {"version": 2, "batch_limit_bytes": 1024 * 1024, "capacity_bytes": 8 * MB, "reserve_bytes": 0})
    for pid in range(10):
        agent.spool(batch(pid, 900_000), time.time())

    spool = agent.pending_events()["spool"]
    assert spool["capacity_bytes"] == 8 * MB
    assert spool["queued_bytes"] <= 8 * MB
    assert all_queued_pids(tmp_path) == list(range(10))[-spool["pending"]:]
    lost = 10 - spool["pending"]
    assert lost >= 1
    assert spool["drop_reasons"]["capacity"] == {"batches": lost, "observations": lost}
    assert spool["dropped"] == lost and spool["dropped_observations"] == lost
    assert spool["reserve"]["evicted_batches"] == 0


def test_reserve_shortfall_evicts_oldest_first_under_capacity_reason(tmp_path, monkeypatch):
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, {"version": 2, "batch_limit_bytes": 64 * 1024, "capacity_bytes": DEFAULT_CAPACITY, "reserve_bytes": 10 * MB})
    free = {"bytes": 20 * MB}
    monkeypatch.setattr(agent, "spool_free_bytes", lambda statvfs=None: free["bytes"])
    for pid in range(4):
        agent.spool(batch(pid, 40_000), time.time())
    assert all_queued_pids(tmp_path) == [0, 1, 2, 3]

    # Another process fills the disk to 20 kB below the reserve. The ~40 kB append
    # has no free database pages to reuse, so it would grow the file into the
    # reserve: the oldest batch goes to offset that growth. Evicting more would
    # not free disk space, because SQLite keeps deleted pages for reuse.
    free["bytes"] = 10 * MB - 20_000
    agent.spool(batch(4, 40_000), time.time())

    snapshot = agent.pending_events()
    spool = snapshot["spool"]
    remaining = all_queued_pids(tmp_path)
    assert remaining == list(range(5))[-len(remaining):]  # oldest first
    evicted = 5 - len(remaining)
    assert evicted == 1
    assert spool["drop_reasons"]["capacity"] == {"batches": evicted, "observations": evicted}
    assert spool["reserve"]["evicted_batches"] == evicted
    assert spool["reserve"]["reserve_bytes"] == 10 * MB
    assert spool["pending"] == len(remaining)
    assert spool["queued_bytes"] == sum(len(json.dumps({"processes": batch(pid, 40_000)}, separators=(",", ":")).encode()) for pid in remaining)


def test_reserve_rotates_instead_of_draining_under_an_external_deficit(tmp_path, monkeypatch):
    """An external deficit below the reserve must not drain the queue tick after tick.

    Review of c984f4e: deleted rows' pages stay in SQLite's freelist, so after the
    first eviction the file stopped growing while every tick still evicted two
    batches until the queue was empty, without freeing any disk space.
    """
    import sqlite3
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, {"version": 2, "batch_limit_bytes": 64 * 1024, "capacity_bytes": DEFAULT_CAPACITY, "reserve_bytes": 10 * MB})
    free = {"bytes": 20 * MB}
    monkeypatch.setattr(agent, "spool_free_bytes", lambda statvfs=None: free["bytes"])
    for pid in range(8):
        agent.spool(batch(pid, 40_000), time.time())
    assert agent.pending_events()["spool"]["pending"] == 8

    # Another process holds free space just below the reserve from now on.
    free["bytes"] = 10 * MB - 20_000
    path = tmp_path / "events.db"

    def file_bytes():
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            return db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]

    agent.spool(batch(100, 40_000), time.time())
    after_first = file_bytes()
    pending = [agent.pending_events()["spool"]["pending"]]
    for tick in range(1, 8):
        agent.spool(batch(100 + tick, 40_000), time.time())
        pending.append(agent.pending_events()["spool"]["pending"])

    spool = agent.pending_events()["spool"]
    # The queue rotates at constant length instead of draining: each append evicts
    # one batch whose freed pages it reuses, never two (c984f4e lost two per tick).
    assert pending == [8] * 8, pending
    lost = 16 - spool["pending"]
    assert lost == 8
    # The file does not grow into the reserve.
    assert file_bytes() <= after_first
    remaining = all_queued_pids(tmp_path)
    assert remaining == list(range(100, 108))  # oldest first
    assert spool["drop_reasons"]["capacity"] == {"batches": lost, "observations": lost}
    assert spool["reserve"]["evicted_batches"] == lost


def test_reserve_evicts_nothing_when_free_pages_already_absorb_the_append(tmp_path, monkeypatch):
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, {"version": 2, "batch_limit_bytes": 64 * 1024, "capacity_bytes": DEFAULT_CAPACITY, "reserve_bytes": 10 * MB})
    free = {"bytes": 20 * MB}
    monkeypatch.setattr(agent, "spool_free_bytes", lambda statvfs=None: free["bytes"])
    for pid in range(6):
        agent.spool(batch(pid, 40_000), time.time())
    # Delivery acknowledges two batches; their pages stay reusable inside the file.
    delivered = [event["id"] for event in agent.pending_events()["events"][:2]]
    agent.acknowledge(delivered)

    free["bytes"] = 10 * MB - 20_000
    for pid in (6, 7):
        agent.spool(batch(pid, 40_000), time.time())

    spool = agent.pending_events()["spool"]
    assert all_queued_pids(tmp_path) == [2, 3, 4, 5, 6, 7]
    assert spool["dropped"] == 0 and spool["reserve"]["evicted_batches"] == 0


def test_reserve_drops_new_batches_too_when_disk_stays_below_reserve(tmp_path, monkeypatch):
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, {"version": 2, "batch_limit_bytes": 64 * 1024, "capacity_bytes": DEFAULT_CAPACITY, "reserve_bytes": 10 * MB})
    monkeypatch.setattr(agent, "spool_free_bytes", lambda statvfs=None: 1 * MB)
    agent.spool(batch(1, 100) + batch(2, 100), time.time())

    spool = agent.pending_events()["spool"]
    assert spool["pending"] == 0 and spool["queued_bytes"] == 0
    # The loss is counted, never silent.
    assert spool["drop_reasons"]["capacity"] == {"batches": 1, "observations": 2}
    assert spool["reserve"]["evicted_batches"] == 1


def test_unmeasurable_free_space_keeps_events_and_is_counted(tmp_path, monkeypatch):
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, {"version": 2, "batch_limit_bytes": 64 * 1024, "capacity_bytes": DEFAULT_CAPACITY, "reserve_bytes": 10 * MB})
    monkeypatch.setattr(agent, "spool_free_bytes", lambda statvfs=None: None)
    agent.spool(batch(1, 100), time.time())
    spool = agent.pending_events()["spool"]
    assert spool["pending"] == 1 and spool["dropped"] == 0
    assert spool["reserve"]["unmeasured"] == 1 and spool["reserve"]["free_bytes"] is None


def test_free_space_uses_unprivileged_available_blocks(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    seen = []

    def statvfs(path):
        seen.append(path)
        return SimpleNamespace(f_bavail=7, f_bfree=99, f_frsize=4096)

    assert agent.spool_free_bytes(statvfs) == 7 * 4096
    assert seen == [str(tmp_path)]

    def failing(path):
        raise OSError("gone")

    assert agent.spool_free_bytes(failing) is None


def test_settings_survive_agent_restart(tmp_path, monkeypatch):
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, {"version": 2, "batch_limit_bytes": 1024 * 1024, "capacity_bytes": 8 * MB, "reserve_bytes": 2 * MB})
    monkeypatch.setattr(agent, "spool_free_bytes", lambda statvfs=None: 1_000 * MB)
    for pid in range(5):
        agent.spool(batch(pid, 900_000), time.time())

    simulate_restart(monkeypatch)
    for pid in range(5, 10):
        agent.spool(batch(pid, 900_000), time.time())

    spool = agent.pending_events()["spool"]
    assert spool["capacity_bytes"] == 8 * MB and spool["reserve"]["reserve_bytes"] == 2 * MB
    assert spool["queued_bytes"] <= 8 * MB
    assert all_queued_pids(tmp_path) == list(range(10))[-spool["pending"]:]
    assert spool["drop_reasons"]["capacity"]["batches"] == 10 - spool["pending"]


@pytest.mark.parametrize("contents", [
    {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 8 * MB - 1, "reserve_bytes": 0},
    {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 1_000 * MB + 1, "reserve_bytes": 0},
    {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 8 * MB, "reserve_bytes": -1},
    {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 8 * MB, "reserve_bytes": 64_000 * MB + 1},
    {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": True, "reserve_bytes": 0},
    {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 8 * MB},
    {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 8 * MB, "reserve_bytes": 0, "extra": 1},
    {"version": 1, "batch_limit_bytes": 65536, "capacity_bytes": 8 * MB},
    {"version": 3, "batch_limit_bytes": 65536, "capacity_bytes": 8 * MB, "reserve_bytes": 0},
])
def test_agent_refuses_invalid_capacity_configuration(tmp_path, monkeypatch, contents):
    reset_agent(tmp_path, monkeypatch)
    write_config(tmp_path, contents)
    with pytest.raises(ValueError, match="spool"):
        agent.spool_settings()


def test_bridge_writes_capacity_and_reserve_and_reports_them(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(bridge, "ROOT", tmp_path)
    monkeypatch.setattr(bridge, "spool_service_active", lambda: True, raising=False)
    monkeypatch.setattr(bridge, "run", lambda command, **kwargs: calls.append(command) or "")

    result = bridge.handle({"action": "spool-config", "batch_limit_bytes": 65536, "capacity_bytes": 100 * MB, "reserve_bytes": 500 * MB})

    assert result == {"configured": True, "version": 1, "batch_limit_bytes": 65536, "capacity_bytes": 100 * MB, "reserve_bytes": 500 * MB}
    assert json.loads((tmp_path / "spool.json").read_text()) == {
        "version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 100 * MB, "reserve_bytes": 500 * MB}
    assert (tmp_path / "spool.json").stat().st_mode & 0o777 == 0o600
    assert bridge.handle({"action": "spool-config-status"}) == {
        "version": 1, "batch_limit_bytes": 65536, "capacity_bytes": 100 * MB, "reserve_bytes": 500 * MB, "active": True}
    assert calls == [["systemctl", "restart", "mrpatchy-agent"]]


@pytest.mark.parametrize("capacity,reserve", [(8 * MB - 1, 0), (True, 0), ("8000000", 0), (8 * MB, -1), (8 * MB, 64_000 * MB + 1), (8 * MB, 1.5)])
def test_bridge_rejects_invalid_capacity_without_changing_previous(tmp_path, monkeypatch, capacity, reserve):
    previous = write_config(tmp_path, {"version": 1, "batch_limit_bytes": 65536}).read_bytes()
    calls = []
    monkeypatch.setattr(bridge, "ROOT", tmp_path)
    monkeypatch.setattr(bridge, "run", lambda command, **kwargs: calls.append(command) or "")
    with pytest.raises(ValueError, match="Spool capacity"):
        bridge.handle({"action": "spool-config", "batch_limit_bytes": 65536, "capacity_bytes": capacity, "reserve_bytes": reserve})
    assert (tmp_path / "spool.json").read_bytes() == previous
    assert calls == []


def test_bridge_restart_failure_restores_previous_capacity(tmp_path, monkeypatch):
    path = write_config(tmp_path, {"version": 2, "batch_limit_bytes": 65536, "capacity_bytes": 9 * MB, "reserve_bytes": 0})
    previous = path.read_bytes()
    monkeypatch.setattr(bridge, "ROOT", tmp_path)
    monkeypatch.setattr(bridge, "spool_service_active", lambda: True, raising=False)
    calls = []

    def service(command, **kwargs):
        calls.append(command)
        if len(calls) == 1:
            assert json.loads(path.read_bytes())["capacity_bytes"] == 20 * MB
            raise RuntimeError("restart failed")

    monkeypatch.setattr(bridge, "run", service)
    with pytest.raises(RuntimeError, match="previous configuration and service state restored"):
        bridge.handle({"action": "spool-config", "batch_limit_bytes": 65536, "capacity_bytes": 20 * MB, "reserve_bytes": 0})
    assert path.read_bytes() == previous


def create_host(admin):
    response = admin.post("/api/hosts", json={"name": "Spool capacity target", "address": "192.0.2.45"})
    assert response.status_code == 200
    return response.json()["id"]


def confirming_bridge(calls):
    def remote(host, payload, **kwargs):
        calls.append(payload)
        return {"configured": True, "version": 1, "batch_limit_bytes": payload["batch_limit_bytes"],
                "capacity_bytes": payload.get("capacity_bytes", DEFAULT_CAPACITY), "reserve_bytes": payload.get("reserve_bytes", 0)}
    return remote


def test_admin_api_applies_persists_and_audits_capacity(admin, monkeypatch):
    host_id = create_host(admin)
    calls = []
    monkeypatch.setattr(main.ssh, "call", confirming_bridge(calls))
    body = {"batch_limit_bytes": 65536, "capacity_bytes": 200 * MB, "reserve_bytes": 1_000 * MB}
    response = admin.put(f"/api/operations/{host_id}/spool", json=body)
    assert response.status_code == 200
    assert response.json() == {"configured": True, "version": 1, **body}
    assert calls == [{"action": "spool-config", **body}]
    with Session() as session:
        assert session.get(Setting, "spool:" + host_id).value == {"version": 1, **body}
        record = session.query(Audit).filter_by(action="configure agent spool").one()
        assert record.detail == f"{host_id} batch_limit_bytes=65536 capacity_bytes=200000000 reserve_bytes=1000000000"


def test_changing_only_the_batch_limit_keeps_confirmed_capacity(admin, monkeypatch):
    host_id = create_host(admin)
    calls = []
    monkeypatch.setattr(main.ssh, "call", confirming_bridge(calls))
    assert admin.put(f"/api/operations/{host_id}/spool", json={"batch_limit_bytes": 65536, "capacity_bytes": 200 * MB, "reserve_bytes": 5 * MB}).status_code == 200
    response = admin.put(f"/api/operations/{host_id}/spool", json={"batch_limit_bytes": 32768})
    assert response.status_code == 200
    assert calls[-1] == {"action": "spool-config", "batch_limit_bytes": 32768, "capacity_bytes": 200 * MB, "reserve_bytes": 5 * MB}


def test_older_bridge_is_accepted_only_for_default_capacity(admin, monkeypatch):
    host_id = create_host(admin)

    def old_bridge(host, payload, **kwargs):
        if payload["action"] == "spool-config":
            return {"configured": True, "version": 1, "batch_limit_bytes": payload["batch_limit_bytes"]}
        return {"version": 1, "batch_limit_bytes": 65536, "active": True}

    monkeypatch.setattr(main.ssh, "call", old_bridge)
    assert admin.put(f"/api/operations/{host_id}/spool", json={"batch_limit_bytes": 65536}).status_code == 200
    response = admin.put(f"/api/operations/{host_id}/spool", json={"batch_limit_bytes": 65536, "capacity_bytes": 200 * MB})
    assert response.status_code == 502
    with Session() as session:
        assert session.get(Setting, "spool:" + host_id).value["capacity_bytes"] == DEFAULT_CAPACITY
        record = session.query(Audit).filter_by(action="configure agent spool failed").one()
        assert "observed_capacity_bytes=48000000" in record.detail


@pytest.mark.parametrize("field,value", [
    ("capacity_bytes", 8 * MB - 1), ("capacity_bytes", 1_000 * MB + 1), ("capacity_bytes", True), ("capacity_bytes", "9000000"),
    ("reserve_bytes", -1), ("reserve_bytes", 64_000 * MB + 1), ("reserve_bytes", 1.5),
])
def test_admin_api_rejects_out_of_bounds_capacity_without_contacting_target(admin, monkeypatch, field, value):
    host_id = create_host(admin)
    calls = []
    monkeypatch.setattr(main.ssh, "call", lambda *args, **kwargs: calls.append(args) or {})
    response = admin.put(f"/api/operations/{host_id}/spool", json={"batch_limit_bytes": 65536, field: value})
    assert response.status_code == 422
    assert calls == []


def test_spool_health_reports_effective_capacity_and_reserve():
    host = SimpleNamespace(id="h1", deleted_at=0, enabled=True, telemetry={"collected": time.time(), "spool": {
        "pending": 2, "queued_bytes": 4 * MB, "capacity_bytes": 8 * MB, "batch_limit_bytes": 65536, "dropped": 3,
        "dropped_observations": 3, "drop_reasons": {"oversize": {"batches": 0, "observations": 0},
                                                    "capacity": {"batches": 3, "observations": 3}, "unclassified_batches": 0},
        "reserve": {"reserve_bytes": 5 * MB, "free_bytes": 6 * MB, "evicted_batches": 2, "unmeasured": 0, "private": "x"}}})
    body = agent_spool_health.health(host)
    assert body["queue"]["capacity_bytes"] == 8 * MB
    assert body["queue"]["utilization_percent"] == 50.0
    assert body["queue"]["reserve"] == {"reserve_bytes": 5 * MB, "free_bytes": 6 * MB, "evicted_batches": 2, "unmeasured": 0}
    assert body["loss"]["by_reason"]["capacity"] == {"batches": 3, "observations": 3}
