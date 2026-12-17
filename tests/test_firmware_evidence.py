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


def versioned(version, **overrides):
    data = report('a')
    device = data['classification']['devices'][0]
    device.update(version=version, version_format='pair', plugin='test', guids=['g1', 'g2'], protocols=['a', 'b'])
    device.update(overrides)
    return data


@pytest.mark.parametrize('fields,kind', [
    ({'guids': ['g2','g1'], 'protocols': ['b','a']}, 'version_changed'),
    ({'guids': ['g3']}, 'identity_changed'), ({'plugin': 'new'}, 'identity_changed'),
    ({'parent_id': 'other'}, 'identity_changed'), ({'version_format': 'quad'}, 'version_uncertain'),
    ({'device_id': 'new'}, 'new_id'),
])
def test_compare_saved_devices_without_joining_across_ids(fields, kind):
    s, h, row = saved()
    evidence.record(s, h, versioned('2.0'), 101)
    evidence.record(s, h, None, 102)
    data = versioned('1.1', **fields)
    evidence.record(s, h, data, 103)
    change, = row.evidence['comparison']['changes']
    assert 'comparison' not in data
    assert row.summary['changes'] == {kind: 1}
    assert change['kind'] == kind
    if kind == 'version_changed':
        assert change['before'] == '2.0' and change['after'] == '1.1'
    else:
        assert 'before' not in change and 'after' not in change
    if kind == 'new_id':
        assert row.evidence['missing_since_previous'] == ['a']


@pytest.mark.parametrize('old,new,version', [(None, None, '2'), ('unknown', 'unknown', '2'), ('pair', 'quad', '1')])
def test_version_comparison_requires_stable_known_format(old, new, version):
    s, h, row = saved()
    evidence.record(s, h, versioned('1', version_format=old), 101)
    evidence.record(s, h, versioned(version, version_format=new), 102)
    assert row.summary['changes'] == {'version_uncertain': 1}


def test_enrollment_change_resets_comparison():
    s, h, row = saved()
    h.lifecycle_revision = 'next'
    evidence.record(s, h, versioned('1'), 110)
    assert 'comparison' not in row.evidence and 'changes' not in row.summary
    assert row.evidence['missing_since_previous'] == []


def test_full_evidence_bound_includes_comparison(monkeypatch):
    import json
    s, h, row = saved()
    old = row.evidence
    new = report('b')
    monkeypatch.setattr(evidence, 'MAX_BYTES', len(json.dumps(new).encode()) + 1)
    evidence.record(s, h, new, 110)
    assert row.outcome == 'output_limit' and row.evidence == old
