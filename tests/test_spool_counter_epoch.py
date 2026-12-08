"""Spool identity survives process restarts while replacement begins a new epoch."""
import sqlite3
import time

import pytest

from app import worker
from app.db import Host, Session
from target import agent


@pytest.fixture
def spool_path(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    return tmp_path / "events.db"


def test_reopening_the_same_spool_keeps_its_epoch(spool_path, monkeypatch):
    with sqlite3.connect(spool_path) as legacy:
        legacy.execute("CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER)")
        legacy.execute("INSERT INTO counters VALUES ('dropped', 12)")
    first = agent.pending_events()["spool"]
    assert first["dropped"] == 12
    assert len(first["counter_epoch"]) == 32

    monkeypatch.setattr(agent, "SPOOL_READY", set())
    restarted = agent.pending_events()["spool"]
    assert restarted["dropped"] == 12
    assert restarted["counter_epoch"] == first["counter_epoch"]


def test_rebuilding_a_spool_starts_a_new_counter_epoch(spool_path):
    first = agent.pending_events()["spool"]
    spool_path.unlink()
    replacement = agent.pending_events()["spool"]
    assert replacement["counter_epoch"] != first["counter_epoch"]
    assert replacement["dropped"] == 0


def report(epoch, batches, observations):
    return {
        "counter_epoch": epoch,
        "dropped": batches,
        "dropped_observations": observations,
        "drop_reasons": {"capacity": {"batches": batches, "observations": observations}},
    }


@pytest.mark.parametrize("same_count", [True, False])
def test_replacement_never_subtracts_losses_from_the_old_spool(same_count):
    previous = report("a" * 32, 5, 15)
    current = report("b" * 32, 5 if same_count else 8, 16)
    count = current["dropped"]
    finding = worker.spool_loss_issue(current, previous)
    assert f"{count} new observation batches lost (16 observations): {count} spool capacity" in finding
    assert worker.spool_loss_issue(current, current) is None


@pytest.mark.parametrize("epoch", ["a" * 32, None, "unknown-format"])
def test_unchanged_or_unknown_epoch_uses_existing_counter_delta(epoch):
    old = report("a" * 32, 4, 8)
    current = report(epoch, 5, 10)
    finding = worker.spool_loss_issue(current, old)
    assert "1 new observation batch lost (2 observations): 1 spool capacity" in finding


@pytest.mark.parametrize("epoch,expected", [("b" * 32, "b" * 32), (None, None), ("untrusted value", None)])
def test_host_spool_health_returns_only_a_validated_epoch(admin, epoch, expected):
    with Session() as session:
        session.add(Host(id="epoch", name="epoch", address="192.0.2.1", fingerprint="", telemetry={
            "collected": time.time(),
            "spool": {**report(epoch, 1, 4), "pending": 0, "queued_bytes": 0, "capacity_bytes": 48_000_000},
        }))
        session.commit()

    response = admin.get("/api/hosts/epoch/spool-health")
    assert response.status_code == 200
    assert response.json()["loss"]["counter_epoch"] == expected
