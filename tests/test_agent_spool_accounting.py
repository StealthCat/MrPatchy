"""Agent spool byte accounting, eBPF hash cache and capacity behaviour (#186)."""
import sqlite3
import time

from target import agent


def true_totals(path):
    db = sqlite3.connect(path)
    try:
        return db.execute("SELECT COALESCE(SUM(length(CAST(payload AS BLOB))),0),count(*) FROM events").fetchone()
    finally:
        db.close()


def test_running_totals_match_table_through_spool_ack_and_eviction(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    monkeypatch.setattr(agent, "SPOOL_CAPACITY_BYTES", 2000)
    proc = {"executable": "/bin/x" * 20, "sha256": "a" * 64, "uid": "0", "connections": [], "capture": "ebpf"}
    for _ in range(30):
        agent.spool([proc], time.time())
        info = agent.pending_events()["spool"]
        size, count = true_totals(tmp_path / "events.db")
        assert (info["queued_bytes"], info["pending"]) == (size, count)
        assert size <= 2000
    assert agent.pending_events()["spool"]["dropped"] > 0
    ids = [e["id"] for e in agent.pending_events()["events"][:3]]
    agent.acknowledge(ids)
    agent.acknowledge(ids)  # repeated ack must not double-subtract
    info = agent.pending_events()["spool"]
    assert (info["queued_bytes"], info["pending"]) == true_totals(tmp_path / "events.db")


def test_existing_spool_without_totals_is_measured_once(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    db = sqlite3.connect(tmp_path / "events.db")
    db.execute("CREATE TABLE events (id TEXT PRIMARY KEY, observed REAL, payload TEXT)")
    db.execute("CREATE TABLE counters (name TEXT PRIMARY KEY, value INTEGER)")
    db.execute("INSERT INTO events VALUES ('a'||hex(randomblob(16)),1,'{\"processes\":[]}')")
    db.commit()
    db.close()
    info = agent.pending_events()["spool"]
    assert (info["queued_bytes"], info["pending"]) == true_totals(tmp_path / "events.db")
    assert info["pending"] == 1


def test_ebpf_process_reuses_hash_for_unchanged_binary(tmp_path):
    binary = tmp_path / "bin"
    binary.write_bytes(b"payload")
    proc = tmp_path / "proc" / "42"
    proc.mkdir(parents=True)
    (proc / "exe").symlink_to(binary)
    cache = {}
    first = agent.ebpf_process(f"42\t0\t{binary}\n", tmp_path / "proc", cache)
    assert first["identity_verified"] and len(cache) == 1
    second = agent.ebpf_process(f"42\t0\t{binary}\n", tmp_path / "proc", cache)
    assert second["sha256"] == first["sha256"] and len(cache) == 1
    binary.write_bytes(b"changed payload")  # size/mtime change invalidates the entry
    third = agent.ebpf_process(f"42\t0\t{binary}\n", tmp_path / "proc", cache)
    assert third["sha256"] != first["sha256"]


def test_ebpf_hash_cache_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "EBPF_HASH_CACHE_LIMIT", 2)
    proc = tmp_path / "proc" / "7"
    proc.mkdir(parents=True)
    cache = {}
    for i in range(5):
        binary = tmp_path / f"b{i}"
        binary.write_bytes(bytes([i]) * (i + 1))
        link = proc / "exe"
        if link.is_symlink():
            link.unlink()
        link.symlink_to(binary)
        agent.ebpf_process(f"7\t0\t{binary}\n", tmp_path / "proc", cache)
        assert len(cache) <= 2


def test_concurrent_duplicate_ack_decrements_once(tmp_path, monkeypatch):
    """A second acknowledgement that read the row before the first deleted it must not subtract again."""
    import contextlib
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    proc = {"executable": "/bin/x", "sha256": "a" * 64, "uid": "0", "connections": [], "capture": "ebpf"}
    agent.spool([proc], time.time())
    agent.spool([proc], time.time())
    target_id = agent.pending_events()["events"][0]["id"]
    real = agent.spool_db

    class Racing:
        """Lets a competing acknowledgement fully complete right after our SELECT."""
        def __init__(self, db):
            self.db = db
            self.raced = False

        def execute(self, sql, *args):
            result = self.db.execute(sql, *args)
            if sql.startswith("SELECT length") and not self.raced:
                self.raced = True
                agent.spool_db = real
                try:
                    agent.acknowledge([target_id])
                finally:
                    agent.spool_db = racing
            return result

        def __getattr__(self, name):
            return getattr(self.db, name)

    @contextlib.contextmanager
    def racing():
        with real() as db:
            yield Racing(db)

    monkeypatch.setattr(agent, "spool_db", racing)
    agent.acknowledge([target_id])
    monkeypatch.setattr(agent, "spool_db", real)
    info = agent.pending_events()["spool"]
    assert (info["queued_bytes"], info["pending"]) == true_totals(tmp_path / "events.db")
    assert info["pending"] == 1


def test_delivery_receipt_tracks_only_removed_batches(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    clock = [100.0]
    monkeypatch.setattr(agent.time, "time", lambda: clock[0])
    proc = {"executable": "/bin/x", "sha256": "a" * 64, "uid": "0", "connections": []}

    initial = agent.pending_events()["spool"]
    assert initial["acknowledged_batches"] == 0
    assert initial["last_acknowledged_at"] is None
    agent.spool([proc], 95.0)
    agent.spool([proc], 96.0)
    ids = [item["id"] for item in agent.pending_events()["events"]]

    agent.acknowledge([ids[0], ids[0], "0" * 36])
    clock[0] = 200.0
    monkeypatch.setattr(agent, "SPOOL_READY", set())  # Reopen the on-disk spool after a restart.
    agent.acknowledge([ids[0]])
    report = agent.pending_events()["spool"]
    assert (report["acknowledged_batches"], report["last_acknowledged_at"]) == (1, 100)
    assert report["pending"] == 1

    agent.acknowledge([ids[1]])
    report = agent.pending_events()["spool"]
    assert (report["acknowledged_batches"], report["last_acknowledged_at"]) == (2, 200)
    assert report["pending"] == 0


def test_spool_reports_oldest_batch_delay_for_the_last_real_ack(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, "ROOT", tmp_path)
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    clock = [100.0]
    monkeypatch.setattr(agent.time, "time", lambda: clock[0])
    proc = {"executable": "/bin/x", "sha256": "a" * 64, "uid": "0", "connections": []}
    assert agent.pending_events()["spool"]["last_acknowledged_oldest_delay_ms"] is None
    for observed in (95.75, 96.5, 300.0):
        agent.spool([proc], observed)
    ids = [item["id"] for item in agent.pending_events()["events"]]

    agent.acknowledge([ids[1], ids[0]])
    assert agent.pending_events()["spool"]["last_acknowledged_oldest_delay_ms"] == 4250

    clock[0] = 200.0
    monkeypatch.setattr(agent, "SPOOL_READY", set())
    agent.acknowledge([ids[0]])
    assert agent.pending_events()["spool"]["last_acknowledged_oldest_delay_ms"] == 4250

    agent.acknowledge([ids[2]])
    report = agent.pending_events()["spool"]
    assert report["last_acknowledged_oldest_delay_ms"] is None
    assert report["last_acknowledged_at"] == 200
    assert report["acknowledged_batches"] == 3
