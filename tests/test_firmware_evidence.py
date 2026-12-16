"""Snapshot age, size and identity boundaries without a transport."""
from types import SimpleNamespace

import pytest

from app import firmware_evidence as evidence
from app.db import HostFirmware
from app.firmware_inventory import DEFAULT_MAX_AGE


def host():
    return SimpleNamespace(id='test', name='Server', lifecycle_revision='first',
                           fingerprint='pinned', address='192.0.2.6', port=22)


def report(*ids):
    devices = [{'device_id': key, 'malformed': False, 'status': 'no_matching_release'} for key in ids]
    return {'observed_at': 100, 'collection': {'status': 'ok', 'updates': 'ok'},
            'classification': {'devices': devices}}


def saved():
    h = host()
    row = HostFirmware(host_id=h.id)
    s = SimpleNamespace(get=lambda model, key: row)
    evidence.record(s, h, report('a'), 90)
    return s, h, row


def test_only_fresh_matching_snapshots_are_current():
    s, h, row = saved()
    assert not evidence.describe(h, row, 100 + DEFAULT_MAX_AGE)['stale']
    for now in (99, 101 + DEFAULT_MAX_AGE):
        assert evidence.describe(h, row, now)['stale']
    for attr in ('fingerprint', 'port', 'lifecycle_revision', 'address', 'id'):
        other = host()
        setattr(other, attr, 'changed')
        assert evidence.snapshot(s, other)['evidence'] is None


@pytest.mark.parametrize('ids', [(), (None,), ('x', 'x')])
def test_incomplete_snapshot_preserves_previous_devices(ids):
    s, h, row = saved()
    previous = row.evidence
    evidence.record(s, h, report(*ids), 105)
    assert row.evidence == previous
    assert row.outcome == 'incomplete_inventory'
    assert evidence.describe(h, row, 106)['stale']


def test_older_attempt_and_oversized_evidence_never_replace_good_data(monkeypatch):
    s, h, row = saved()
    previous = row.evidence
    evidence.record(s, h, None, 89)
    assert row.outcome == 'ok'
    monkeypatch.setattr(evidence, 'MAX_BYTES', 10)
    evidence.record(s, h, report('b'), 104)
    assert row.outcome == 'output_limit' and row.evidence == previous
