"""Whole event batches must fit a bounded serialized events response (#1936)."""
import json
import uuid
from types import SimpleNamespace

import pytest

from target import agent


@pytest.fixture
def queue(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    monkeypatch.setattr(agent, 'SPOOL_READY', set())
    return tmp_path


def seed(payloads):
    ids = [str(uuid.uuid4()) for _ in payloads]
    with agent.spool_db() as db:
        db.executemany('INSERT INTO events VALUES (?,?,?)',
                       [(identifier, 10 + index, json.dumps({'processes': payload}))
                        for index, (identifier, payload) in enumerate(zip(ids, payloads))])
        # Measure seeded rows just as restart migration does.
        db.execute('DELETE FROM counters')
    agent.SPOOL_READY.clear()
    return ids


def encoded_size(report):
    return len(json.dumps(report).encode())


def test_max_size_batches_cannot_form_an_eight_megabyte_response(queue):
    ids = seed([[{'evidence': 'x' * 1_000_000}] for _ in range(8)])
    report = agent.pending_events()
    assert encoded_size(report) <= 2 * 1024 * 1024
    assert [row['id'] for row in report['events']] == ids[:2]
    assert report['spool']['pending'] == 8
    assert report['spool']['dropped'] == 0



def test_exact_budget_keeps_batch_and_one_extra_byte_defers_it(queue, monkeypatch):
    # Freeze report-clock digits so the exact JSON boundary is deterministic.
    monkeypatch.setattr(agent.time, 'time', lambda: 1_800_000_000.0)
    ids = seed([[{'evidence': 'x' * 1_000_000}] for _ in range(2)])
    report = agent.pending_events()
    # A payload rewrite can grow SQLite's freelist and change the number of
    # digits in storage counters. Keep the initial sample in both envelopes.
    storage = report['spool']['storage']
    monkeypatch.setattr(agent, 'spool_storage', lambda db: storage)
    padding = 2 * 1024 * 1024 - encoded_size(report)
    payload = {'processes': [{'evidence': 'x' * (1_000_000 + padding)}]}
    with agent.spool_db() as db:
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(payload), ids[1]))
        db.execute('DELETE FROM counters')
    agent.SPOOL_READY.clear()
    report = agent.pending_events()
    assert report['spool']['response_bytes'] == encoded_size(report) == 2 * 1024 * 1024
    assert [row['id'] for row in report['events']] == ids
    payload['processes'][0]['evidence'] += 'x'
    with agent.spool_db() as db:
        db.execute('UPDATE events SET payload=? WHERE id=?', (json.dumps(payload), ids[1]))
        db.execute('DELETE FROM counters')
    agent.SPOOL_READY.clear()
    report = agent.pending_events()
    assert [row['id'] for row in report['events']] == ids[:1]
    assert report['spool']['pending'] == 2 and report['spool']['dropped'] == 0
    assert report['spool']['response_bytes'] == encoded_size(report)
    # Confirm the deferred envelope would fit with exactly one more byte.
    monkeypatch.setattr(agent, 'EVENT_RESPONSE_BUDGET_BYTES', 2 * 1024 * 1024 + 1)
    expanded = agent.pending_events()
    assert [row['id'] for row in expanded['events']] == ids
    assert encoded_size(expanded) == 2 * 1024 * 1024 + 1


def test_small_batches_retain_eight_batch_limit_and_exact_wire_accounting(queue):
    ids = seed([[{'evidence': '界\n"' * 20}] for _ in range(10)])
    report = agent.pending_events()
    assert [row['id'] for row in report['events']] == ids[:8]
    assert report['spool']['response_bytes'] == encoded_size(report)
    assert report['spool']['response_budget_bytes'] == 2 * 1024 * 1024


def test_empty_queue_reports_envelope_bytes_and_no_loss(queue):
    report = agent.pending_events()
    assert report['events'] == []
    assert report['spool']['response_bytes'] == encoded_size(report)
    assert report['spool']['pending'] == report['spool']['dropped'] == 0


def test_large_legacy_first_batch_makes_progress_without_splitting(queue):
    payload = [{'evidence': 'x' * (3 * 1024 * 1024)}]
    ids = seed([payload, [{'pid': 2}]])
    report = agent.pending_events()
    assert [row['id'] for row in report['events']] == ids[:1]
    assert report['events'][0]['processes'] == payload
    assert report['spool']['response_bytes'] == encoded_size(report)
    assert report['spool']['response_bytes'] > report['spool']['response_budget_bytes']
    agent.acknowledge(ids[:1])
    assert [row['id'] for row in agent.pending_events()['events']] == ids[1:]


@pytest.mark.parametrize('legacy', [False, True])
def test_controller_drains_only_received_ids_with_old_or_bounded_agent(admin, queue, monkeypatch, legacy):
    from app import worker
    from app.db import Session
    payloads = [[{'executable': '/bin/demo', 'sha256': 'a' * 64, 'uid': '0',
                  'connections': [], 'capture': 'ebpf', 'evidence': 'x' * 700_000}] for _ in range(7)]
    ids = seed(payloads)
    acknowledged, received = [], []
    def events():
        report = agent.pending_events()
        if legacy:
            report['spool'].pop('response_bytes', None)
            report['spool'].pop('response_budget_bytes', None)
        received.extend(row['id'] for row in report['events'])
        return report
    def call(host, request, **kwargs):
        if request['action'] == 'events':
            return events()
        assert request['action'] == 'ack'
        assert request['ids'] == received[len(acknowledged):len(acknowledged) + len(request['ids'])]
        acknowledged.extend(request['ids'])
        return agent.acknowledge(request['ids'])
    monkeypatch.setattr(worker.ssh, 'call', call)
    # Avoid storing large synthetic evidence; retain the actual commit/ack loop.
    monkeypatch.setattr(worker, 'ingest_events', lambda s, h, report: [row['id'] for row in report['events']])
    with Session() as s:
        worker.drain_events(s, SimpleNamespace(id='budget-host'), events(), budget=30)
    assert acknowledged == received == ids
    assert agent.pending_events()['spool']['pending'] == 0
