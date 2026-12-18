"""Exercise real agent and controller commits with an in-process JSON transport (#106)."""
import json
import math
import os
import time
from types import SimpleNamespace

import pytest

from app import ssh, worker
from app.db import Observation, Session
from target import agent, bridge


@pytest.mark.parametrize('profile', ['steady', 'burst', 'slow'])
@pytest.mark.parametrize('codec', ['plain', *ssh.event_codecs()])
def test_oldest_event_to_durable_ack(admin, tmp_path, monkeypatch, profile, codec):
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    monkeypatch.setattr(agent, 'SPOOL_READY', set())
    offered = [] if codec == 'plain' else [codec]
    host = SimpleNamespace(id='ack-workload')
    arrivals, acknowledged, delays, sizes = {}, [], [], []
    measured = os.getenv('MRPATCHY_ACK_BENCH') == '1'
    groups, width = (8, 4) if profile == 'steady' else (1, 32)
    pause = 0.05 if measured and profile == 'slow' else 0
    retries = 0
    cpu = time.process_time()

    def fetch():
        original = agent.pending_events()
        assert original['spool']['response_bytes'] <= agent.EVENT_RESPONSE_BUDGET_BYTES
        wire = json.dumps(bridge.event_reply({'event_codecs': offered}, original)).encode()
        sizes.append(len(wire))
        reply = json.loads(wire)
        assert reply.get('event_frame', {}).get('codec', 'plain') == codec
        decoded = ssh.decode_event_reply(reply, offered)
        assert decoded == original
        if pause:
            time.sleep(pause)
        return decoded

    def transport(h, request, timeout):
        nonlocal retries
        assert h is host and timeout > 0
        if request['action'] == 'events':
            return fetch()
        assert request['action'] == 'ack'
        # A separate database connection must see every new ID before removal.
        with Session() as reader:
            committed = {r.evidence['id'] for r in reader.query(Observation).filter_by(host_id=h.id)}
        assert set(request['ids']) <= committed
        if profile == 'slow' and not retries:
            retries += 1
            raise TimeoutError('simulated disconnect before ACK delivery')
        reply = agent.acknowledge(request['ids'])
        finished = time.monotonic()
        for identifier in request['ids']:
            delays.append(finished - arrivals[identifier])
            acknowledged.append(identifier)
        return reply

    monkeypatch.setattr(worker, 'event_transport', transport)
    for group in range(groups):
        starts = []
        for n in range(width):
            starts.append(time.monotonic())
            process = {'capture': 'ebpf' if n % 2 else 'sample', 'uid': 1000,
                       'sha256': 'a' * 64, 'executable': '/fixture/event', 'payload': 'x' * 2048,
                       'sequence': group * width + n}
            agent.spool([process], time.time())
            if measured and profile == 'steady':
                time.sleep(0.025)
        with agent.spool_db() as db:
            ordered = [row[0] for row in db.execute('SELECT id FROM events ORDER BY rowid')]
        assert len(ordered) == width
        arrivals.update(zip(ordered, starts))
        if profile == 'slow':
            with Session() as session, pytest.raises(TimeoutError):
                worker.drain_events(session, host, fetch())
            assert agent.pending_events()['spool']['pending'] == width
        with Session() as session:
            assert worker.drain_events(session, host, fetch(), budget=60) == 'caught_up'
    assert list(arrivals) == acknowledged
    with Session() as reader:
        assert reader.query(Observation).filter_by(host_id=host.id).count() == len(arrivals)
    stats = agent.pending_events()['spool']
    assert stats['pending'] == stats['dropped'] == 0
    assert stats['acknowledged_observations'] == len(arrivals)
    if measured:
        import resource
        print(json.dumps({'profile': profile, 'codec': codec, 'wire_bytes': sum(sizes),
                          'responses': len(sizes), 'peak_rss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                          'cpu_ms': round(1000 * (time.process_time() - cpu)),
                          'oldest_ms': round(max(delays) * 1000),
                          'p95_ms': round(sorted(delays)[math.ceil(len(delays) * .95) - 1] * 1000)}))
