"""Collector event and telemetry times out of range are rejected clearly (#2416)."""
import time
import uuid
import pytest
from sqlalchemy import func, select
from app import worker
from app.db import Behavior, Host, Observation, Session
from app.posture import MAX_COLLECTED_AT

HOST = 'time-bounds-host'
OUT_OF_RANGE = [10**400, -10**400, 10**30, -10**30, MAX_COLLECTED_AT, -MAX_COLLECTED_AT,
                float('nan'), float('inf'), float('-inf')]


@pytest.fixture
def host(admin):
    with Session() as s:
        s.add(Host(id=HOST, name='Time bounds', address='192.0.2.31', fingerprint='pin', state='online',
                   last_seen=time.time(), baseline={'fixture': 'a' * 64}))
        s.commit()


def event(observed):
    return {'id': str(uuid.uuid4()), 'observed': observed,
            'processes': [{'executable': '/usr/bin/true', 'sha256': 'b' * 64, 'uid': 0, 'connections': []}]}


def counts():
    with Session() as s:
        return (s.scalar(select(func.count()).select_from(Observation).where(Observation.host_id == HOST)),
                s.scalar(select(func.count()).select_from(Behavior).where(Behavior.host_id == HOST)))


@pytest.mark.parametrize('observed', OUT_OF_RANGE)
def test_out_of_range_event_time_is_a_clear_rejection_without_writes(host, observed):
    with Session() as s, pytest.raises(ValueError, match='Invalid event time'):
        worker.ingest_events(s, s.get(Host, HOST), {'events': [event(observed)]})
    assert counts() == (0, 0)


@pytest.mark.parametrize('observed', [1, 123.5, -1, 10**9])
def test_in_range_event_times_are_still_accepted(host, observed):
    with Session() as s:
        ids = worker.ingest_events(s, s.get(Host, HOST), {'events': [event(observed)]})
        s.commit()
    assert len(ids) == 1 and counts() == (1, 1)


def test_future_event_time_keeps_its_existing_rejection(host):
    with Session() as s, pytest.raises(ValueError, match='Invalid event time'):
        worker.ingest_events(s, s.get(Host, HOST), {'events': [event(time.time() + 3600)]})


@pytest.mark.parametrize('name', ['collected', 'hashed_at'])
@pytest.mark.parametrize('value', OUT_OF_RANGE)
def test_out_of_range_telemetry_time_is_a_clear_rejection(host, name, value):
    telemetry = {'collected': time.time(), 'hashed_at': time.time(), name: value}
    with Session() as s, pytest.raises(ValueError, match='Invalid telemetry timestamp: ' + name):
        worker.ingest(s, s.get(Host, HOST), {'telemetry': telemetry}, include_inventory=False)
    with Session() as s:
        assert s.get(Host, HOST).telemetry in ({}, None)


def test_missing_hashed_at_default_zero_is_still_a_valid_time():
    assert worker.collector_time(0) and worker.collector_time(0.0)


@pytest.mark.parametrize('value', [10**400, -10**400, float('nan')])
def test_oversized_ebpf_diagnostic_times_do_not_raise(value):
    status = {'state': 'active', 'instance': 'a', 'since': 100}
    # A non-comparable time keeps the diagnostic current rather than raising.
    assert worker.ebpf_diagnostic_current(status, {'instance': 'a', 'at': value}) is True
    assert worker.ebpf_diagnostic_current({**status, 'since': value}, {'instance': 'a', 'at': 50}) is True


def test_ebpf_diagnostic_before_activation_is_still_stale():
    status = {'state': 'active', 'instance': 'a', 'since': 100}
    assert worker.ebpf_diagnostic_current(status, {'instance': 'a', 'at': 50}) is False
    assert worker.ebpf_diagnostic_current(status, {'instance': 'a', 'at': 150}) is True
