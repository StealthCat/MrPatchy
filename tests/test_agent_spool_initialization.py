"""Collector and bridge spool initialization on existing databases."""
from contextlib import closing
import sqlite3

from target import agent


def test_initialized_spool_can_be_read_during_a_wal_write(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    proc = {"executable": "/bin/x", "sha256": "a" * 64, "uid": "0", "connections": []}
    agent.spool([proc], 50.0)
    before = agent.pending_events()["spool"]

    connect = sqlite3.connect

    def without_wait(*args, **kwargs):
        kwargs["timeout"] = 0
        return connect(*args, **kwargs)

    monkeypatch.setattr(agent.sqlite3, "connect", without_wait)
    monkeypatch.setattr(agent, "SPOOL_READY", set())  # First request by a new bridge process.
    with closing(connect(tmp_path / "events.db")) as writer:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("UPDATE counters SET value=9 WHERE name='queued_count'")
        during = agent.pending_events()["spool"]
        writer.rollback()

    assert during["pending"] == before["pending"] == 1
    assert during["queued_bytes"] == before["queued_bytes"]
    assert during["oldest_observed"] == 50


def test_spool_repairs_a_missing_counter_on_first_read(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    proc = {"executable": "/bin/x", "sha256": "a" * 64, "uid": "0", "connections": []}
    agent.spool([proc], 50.0)
    before = agent.pending_events()["spool"]
    with agent.spool_db() as db:
        db.execute("DELETE FROM counters WHERE name='queued_count'")

    monkeypatch.setattr(agent, "SPOOL_READY", set())
    recovered = agent.pending_events()["spool"]
    assert recovered["pending"] == before["pending"] == 1
    assert recovered["queued_bytes"] == before["queued_bytes"]
