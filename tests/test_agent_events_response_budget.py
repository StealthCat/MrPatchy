"""Bounded transmit bytes for each agent events response (#1936, part of #106)."""
import json
import sqlite3
import time
import uuid

import pytest

from app import agent_spool_health as health
from app import worker
from app.db import Host
from target import agent

MIB = 1024 * 1024


@pytest.fixture
def spool_root(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    return tmp_path


def queue(root, sizes):
    """Insert batches whose payload is exactly each given byte size, in order."""
    with agent.spool_db() as db:
        ids = []
        for size in sizes:
            base = json.dumps({"processes": [], "pad": ""})
            payload = json.dumps({"processes": [], "pad": "x" * (size - len(base))})
            assert len(payload.encode()) == size
            eid = str(uuid.uuid4())
            db.execute("INSERT INTO events VALUES (?,?,?)", (eid, time.time(), payload))
            agent.spool_counter(db, "queued_bytes", size)
            agent.spool_counter(db, "queued_count")
            ids.append(eid)
    return ids


def sizes_of(result):
    return [len(json.dumps({k: v for k, v in e.items() if k not in ("id", "observed")}).encode()) for e in result["events"]]


def test_default_budget_is_two_mebibytes_and_reported():
    assert agent.SPOOL_RESPONSE_BUDGET_BYTES == 2 * MIB
    # The budget always admits at least two batches at the largest configurable size.
    assert agent.SPOOL_RESPONSE_BUDGET_BYTES >= 2 * agent.MAX_SPOOL_BATCH_BYTES


def test_many_small_batches_keep_the_eight_batch_limit_and_order(spool_root):
    ids = queue(spool_root, [1000] * 12)
    result = agent.pending_events()
    assert [e["id"] for e in result["events"]] == ids[:8]
    assert result["spool"]["response_bytes"] == 8000
    assert result["spool"]["response_budget_bytes"] == 2 * MIB
    assert result["spool"]["pending"] == 12 and result["spool"]["queued_bytes"] == 12000


def test_several_max_size_batches_stop_before_the_budget(spool_root):
    ids = queue(spool_root, [agent.MAX_SPOOL_BATCH_BYTES] * 5)
    result = agent.pending_events()
    assert [e["id"] for e in result["events"]] == ids[:2]
    assert result["spool"]["response_bytes"] == 2 * agent.MAX_SPOOL_BATCH_BYTES <= 2 * MIB
    # Counters describe the whole spool, not just this response.
    assert result["spool"]["pending"] == 5
    assert result["spool"]["queued_bytes"] == 5 * agent.MAX_SPOOL_BATCH_BYTES


def test_budget_stops_at_first_batch_that_would_exceed_it_without_reordering(spool_root):
    ids = queue(spool_root, [600 * 1024, 900 * 1024, 700 * 1024, 100])
    result = agent.pending_events()
    # 600K + 900K fit; 700K would exceed 2 MiB. The small 100-byte batch behind it is
    # not pulled forward, so spool order is preserved.
    assert [e["id"] for e in result["events"]] == ids[:2]
    assert result["spool"]["response_bytes"] == 1500 * 1024


def test_one_batch_is_returned_even_when_it_alone_exceeds_the_budget(spool_root, monkeypatch):
    monkeypatch.setattr(agent, "SPOOL_RESPONSE_BUDGET_BYTES", 4096)
    ids = queue(spool_root, [8192, 100])
    result = agent.pending_events()
    assert [e["id"] for e in result["events"]] == ids[:1]
    assert result["spool"]["response_bytes"] == 8192
    assert result["spool"]["response_budget_bytes"] == 4096


def test_payloads_are_not_truncated_or_split(spool_root):
    queue(spool_root, [MIB - 7, MIB - 7, 50])
    result = agent.pending_events()
    assert sizes_of(result) == [MIB - 7, MIB - 7]
    assert all(e["pad"] == "x" * len(e["pad"]) for e in result["events"])


def test_empty_spool_reports_zero_response_bytes(spool_root):
    result = agent.pending_events()
    assert result["events"] == []
    assert result["spool"]["response_bytes"] == 0 and result["spool"]["pending"] == 0
    assert result["spool"]["response_budget_bytes"] == 2 * MIB


def test_acknowledgement_and_counters_are_unchanged(spool_root):
    queue(spool_root, [agent.MAX_SPOOL_BATCH_BYTES] * 3)
    first = agent.pending_events()
    agent.acknowledge([e["id"] for e in first["events"]])
    second = agent.pending_events()
    assert second["spool"]["pending"] == 1
    assert second["spool"]["queued_bytes"] == agent.MAX_SPOOL_BATCH_BYTES
    db = sqlite3.connect(spool_root / "events.db")
    try:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 1
    finally:
        db.close()


class FakeSession:
    def commit(self):
        pass


def test_controller_drain_catches_up_and_acknowledges_only_received_ids(spool_root, monkeypatch):
    queue(spool_root, [agent.MAX_SPOOL_BATCH_BYTES] * 5)
    acked, responses = [], []

    def call(host, request, timeout=None):
        if request["action"] == "ack":
            acked.append(list(request["ids"]))
            return agent.acknowledge(request["ids"])
        response = agent.pending_events()
        responses.append(response)
        return response

    monkeypatch.setattr(worker.ssh, "call", call)
    monkeypatch.setattr(worker, "ingest_events", lambda s, h, snapshot: [e["id"] for e in snapshot["events"]])
    first = agent.pending_events()
    worker.drain_events(FakeSession(), object(), first)
    sent = [[e["id"] for e in r["events"]] for r in [first, *responses]]
    assert acked == sent and [len(ids) for ids in acked] == [2, 2, 1]
    assert agent.pending_events()["spool"]["pending"] == 0


def test_spool_health_passes_budget_fields_and_tolerates_legacy_agents():
    report = {"pending": 3, "queued_bytes": 100, "capacity_bytes": 48_000_000, "batch_limit_bytes": 262_144}
    legacy = health.health(Host(id="old", telemetry={"collected": time.time(), "spool": dict(report)}))
    assert legacy["status"] == "fresh"
    assert legacy["queue"]["response_bytes"] is None and legacy["queue"]["response_budget_bytes"] is None
    current = health.health(Host(id="new", telemetry={"collected": time.time(), "spool": {
        **report, "response_bytes": 2 * MIB, "response_budget_bytes": 2 * MIB}}))
    assert current["queue"]["response_bytes"] == 2 * MIB
    assert current["queue"]["response_budget_bytes"] == 2 * MIB
    malformed = health.health(Host(id="bad", telemetry={"collected": time.time(), "spool": {
        **report, "response_bytes": -1, "response_budget_bytes": "2097152"}}))
    assert malformed["queue"]["response_bytes"] is None and malformed["queue"]["response_budget_bytes"] is None
