"""A process with thousands of sockets keeps a spooled record with a reduced, counted connection list."""
import json
from app import worker
from target import agent

LIMIT = agent.DEFAULT_SPOOL_BATCH_BYTES
LISTENER = {'protocol': 'tcp', 'local': '0.0.0.0', 'local_port': 443, 'remote': '0.0.0.0', 'remote_port': 0, 'state': '0A'}


def process(count, provenance=()):
    established = [{'protocol': 'tcp', 'local': '192.0.2.10', 'local_port': 443, 'remote': '198.51.100.%d' % (i % 250),
                    'remote_port': 20000+i, 'state': '01'} for i in range(count)]
    return {'pid': 900, 'executable': '/usr/sbin/haproxy', 'sha256': 'b'*64, 'identity_verified': True, 'uid': '0',
            'network_namespace': 4026531840, 'connections': established+[LISTENER], 'provenance': list(provenance)}


def test_record_oversized_by_its_connections_is_spooled_with_a_counted_reduction():
    small = {'pid': 1, 'executable': '/sbin/init', 'sha256': 'a'*64, 'uid': '0', 'connections': [], 'provenance': []}
    batches, oversize = agent.spool_payloads([small, process(5000)], LIMIT)
    assert oversize == 0 and all(len(batch.encode()) <= LIMIT for batch in batches)
    records = [record for batch in batches for record in json.loads(batch)['processes']]
    assert records[0] == small
    kept = records[1]['connections']
    assert 0 < len(kept) < 5001 and len(kept)+records[1]['connections_omitted'] == 5001
    assert kept[0] == LISTENER  # listening sockets are kept in preference to established connections
    assert {key: value for key, value in records[1].items() if key not in ('connections', 'connections_omitted')} == \
           {key: value for key, value in process(5000).items() if key != 'connections'}


def test_records_that_fit_are_unchanged():
    record = process(2000)
    batches, oversize = agent.spool_payloads([record], LIMIT)
    assert oversize == 0 and json.loads(batches[0])['processes'] == [record]


def test_record_still_too_large_without_connections_is_counted_as_oversize():
    huge = [{'kind': 'library', 'path': '/' + 'p'*4000, 'identity_verified': False, 'error': 'x'} for _ in range(128)]
    assert agent.spool_payloads([process(10, huge)], LIMIT) == ([], 1)
    no_connections = {**process(0, huge), 'connections': []}
    assert agent.spool_payloads([no_connections], LIMIT) == ([], 1)


def test_reduced_connection_list_is_marked_in_behavior_evidence():
    batches, _ = agent.spool_payloads([process(5000)], LIMIT)
    reduced = json.loads(batches[0])['processes'][0]
    assert worker.behavior_evidence(reduced)['connections_truncated'] is True
    assert 'connections_truncated' not in worker.behavior_evidence(process(3))
    assert 'connections_truncated' not in worker.behavior_evidence({**process(3), 'connections_omitted': 0})
