"""Bounded TCP delivery during continued appends and lost acknowledgment replies (#106)."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import math
import os
import random
import socket
import time
from types import SimpleNamespace

import pytest

from app import ssh, worker
from app.db import Observation, Session
from target import agent, bridge


@pytest.mark.parametrize('codec', ['plain', *ssh.event_codecs()])
def test_event_stream(admin, tmp_path, monkeypatch, codec):
    extended = os.environ.get('MRPATCHY_ACK_BENCH') == '1'
    total = (24576 if os.getenv('MRPATCHY_ACK_SOAK') == '1' else 1024) if extended else 64
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    monkeypatch.setattr(agent, 'SPOOL_READY', set())
    host = SimpleNamespace(id='event-stream')
    offered = [] if codec == 'plain' else [codec]
    rng = random.Random(106)
    started = time.monotonic()
    cpu = time.process_time()
    arrivals, sent, delays = [], [], {'ebpf': [], 'poll': []}
    sizes = []
    rounds = 0
    lost = 0

    def append(count):
        for _ in range(min(count, total - len(arrivals))):
            seq = len(arrivals)
            source = 'ebpf' if seq % 4 else 'poll'
            event = dict(sequence=seq, capture=source, executable='/fixture/event', uid=1000,
                         sha256='a'*64, payload=rng.getrandbits(4096).to_bytes(512,'big').hex())
            arrivals.append(time.monotonic())
            agent.spool([event], time.time())

    def serve(sock):
        with sock.makefile('rb') as reader:
            while line := reader.readline(4096):
                req = json.loads(line)
                if req['action'] == 'events':
                    report = agent.pending_events()
                    assert report['spool']['response_bytes'] <= agent.EVENT_RESPONSE_BUDGET_BYTES
                    reply = bridge.event_reply(req, report)
                else:
                    assert req['action'] == 'ack'
                    reply = agent.acknowledge(req['ids'])
                wire = json.dumps(reply).encode() + b'\n'
                assert len(wire) <= agent.EVENT_RESPONSE_BUDGET_BYTES + 1
                sock.sendall(wire)

    def transport(h, request, timeout):
        nonlocal lost, rounds
        assert h is host and timeout > 0
        if request['action'] == 'events':
            request = dict(request, event_codecs=offered)
        else:
            assert request['action'] == 'ack'
            keys = [hashlib.sha256((host.id + eid).encode()).hexdigest() for eid in request['ids']]
            with Session() as reader:
                rows = reader.query(Observation).filter(Observation.id.in_(keys))
                committed = {row.id: row.evidence for row in rows}
            batch = [committed[key]['processes'][0] for key in keys]
            # More data arrives while the committed prefix is waiting for its ACK.
            append(8)
            if extended:
                time.sleep(.01)
        outgoing = json.dumps(request).encode() + b'\n'
        client.sendall(outgoing)
        incoming = stream.readline(agent.EVENT_RESPONSE_BUDGET_BYTES + 2)
        sizes.append(len(incoming) + len(outgoing))
        reply = json.loads(incoming)
        if request['action'] == 'events':
            decoded = ssh.decode_event_reply(reply, offered)
            if decoded['events']:
                assert reply.get('event_frame', {}).get('codec', 'plain') == codec
            return decoded
        finished = time.monotonic()
        for process in batch:
            seq = process['sequence']
            sent.append(seq)
            delays[process['capture']].append(finished - arrivals[seq])
        rounds += 1
        if rounds % 7 == 1:
            lost += 1
            raise EOFError('response lost after durable removal')
        return reply

    monkeypatch.setattr(worker, 'event_transport', transport)
    append(24)
    with socket.socket() as listener:
        listener.settimeout(10)
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname(), timeout=30)
        peer, address = listener.accept()
        assert address == client.getsockname()
    peer.settimeout(30)
    with peer, client, client.makefile('rb') as stream, ThreadPoolExecutor(1) as pool:
        server = pool.submit(serve, peer)
        try:
            for _ in range(total):
                snapshot = transport(host, {'action':'events'}, 30)
                if not snapshot['events']:
                    break
                try:
                    with Session() as session:
                        worker.drain_events(session,host,snapshot,max_batches=3,budget=30)
                except EOFError as exc:
                    assert 'durable removal' in str(exc)
        finally:
            client.shutdown(socket.SHUT_WR)
            server.result(timeout=30)
    elapsed = time.monotonic() - started
    assert lost and sent == list(range(total))
    with Session() as reader:
        assert reader.query(Observation).filter_by(host_id=host.id).count() == total
    stats = agent.pending_events()['spool']
    assert stats['dropped'] == stats['pending'] == 0
    assert stats['acknowledged_observations'] == total
    assert len(delays['poll']) == total // 4
    if extended:
        import resource
        print(json.dumps(dict(codec=codec, events=total, discarded_receipts=lost, wire_bytes=sum(sizes),
            events_per_second=round(total/elapsed, 1), cpu_ms=round((time.process_time()-cpu)*1000),
            peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
            p95_ms={k:round(sorted(v)[math.ceil(.95*len(v))-1]*1000) for k,v in delays.items()},
            max_ms=round(max(map(max,delays.values()))*1000))))
