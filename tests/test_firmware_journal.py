"""Exercise the real controller schema on both configured database backends."""
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from sqlalchemy import inspect, select

from app import db, firmware_journal as journal, firmware_operation as contract
from tests.test_firmware_operation import req


def key():
    return contract.bind_operation(req())['operation_id']


def snapshot():
    with db.Session() as session:
        row = session.scalars(select(journal.FirmwareOperation)).one()
        return row.state, row.outcome, row.created_at, row.updated_at


def writing():
    journal.record_intent(key(), req())
    journal.advance(key(), 'queued', 'preflight')
    journal.advance(key(), 'preflight', 'writing')


def test_schema_registration_is_additive_and_keeps_existing_intent(client):
    table = journal.FirmwareOperation.__table__
    assert table.name in inspect(db.engine).get_table_names()
    row, created = journal.record_intent(key(), req())
    assert created and (row.host_id, row.device_id, row.release_version) == ('h1', 'd1', '2.0')
    before = snapshot()
    db.register_models()
    db.Base.metadata.create_all(db.engine)
    assert snapshot() == before
    with pytest.raises(journal.JournalConflict):
        journal.record_intent(key(), req(policy_digest='changed'))
    with pytest.raises(ValueError):
        journal.record_intent(key().upper(), req())
    assert snapshot() == before


def test_illegal_or_stale_transition_leaves_timestamps_unchanged(client):
    writing()
    before = snapshot()
    for old, new in [('writing', 'queued'), ('writing', 'failed'), ('preflight', 'staged'),
                     ('writing', 'unknown'), ('verifying', 'succeeded')]:
        with pytest.raises(journal.JournalConflict):
            journal.advance(key(), old, new)
        assert snapshot() == before


@pytest.mark.parametrize('receipt', [None, {}, {'write_started': False, 'receipt_valid': False},
    {'receipt_valid': True, 'device_present': True, 'running_version': '1.0',
     'expected_version': '1.0', 'history_confirms': True}])
def test_uncertain_or_wrong_release_is_terminal_even_on_resubmission(client, receipt):
    writing()
    result = journal.record_observation(key(), 'writing', receipt)
    assert result['state'] == 'recovery_required'
    before = snapshot()
    assert before[:2] == ('recovery_required', result['reason'])
    row, created = journal.record_intent(key(), req())
    assert not created and row.state == 'recovery_required'
    for state in contract.STATES:
        with pytest.raises(journal.JournalConflict):
            journal.advance(key(), 'recovery_required', state)
    assert snapshot() == before


@pytest.mark.parametrize('started', [False, None, 1])
def test_write_phase_does_not_override_contradictory_receipt(client, started):
    writing()
    journal.advance(key(), 'writing', 'verifying')
    result = journal.record_observation(key(), 'verifying', {
        'write_started': started, 'receipt_valid': True, 'device_present': True,
        'activation_pending': False, 'running_version': '2.0', 'history_confirms': True})
    assert result['state'] == 'recovery_required'


def test_only_verified_activation_can_succeed(client, monkeypatch):
    writing()
    receipt = {'receipt_valid': True, 'device_present': True, 'activation_pending': True, 'write_started': True}
    journal.record_observation(key(), 'writing', receipt)
    assert snapshot()[0] == 'pending_activation'
    journal.advance(key(), 'pending_activation', 'verifying')
    with pytest.raises(journal.JournalConflict):
        journal.advance(key(), 'verifying', 'succeeded')
    with pytest.raises(journal.JournalConflict):
        journal.record_observation(key(), 'verifying', dict(receipt, activation_pending=False,
                                   running_version='2.0', history_confirms=True))
    assert snapshot()[0] == 'verifying'
    from tests.test_firmware_verification import NOW
    monkeypatch.setattr(journal.time, 'time', lambda: NOW)
    journal.record_activation(key(), req(), **evidence())
    assert snapshot()[:2] == ('succeeded', 'verified')
    with pytest.raises(journal.JournalConflict):
        journal.record_activation(key(), req(), **evidence())


def evidence():
    from tests.test_firmware_verification import SUBMITTED, before_device, collection, history_row
    return dict(receipt=dict(operation_id=key(), receipt_valid=True, submitted_at=SUBMITTED, write_started=True),
                before=before_device(DeviceId='d1'), after=collection([before_device(DeviceId='d1', Version='2.0')]),
                history=collection([history_row(DeviceId='d1', release={'Checksum':['a'*64]})]))


@pytest.mark.parametrize('case', ['wrong_operation', 'no_receipt', 'no_write', 'checksum', 'before_write',
                                  'nonfinite', 'other_device', 'missing_history', 'old_release'])
def test_journal_requires_correlated_activation_evidence(client, monkeypatch, case):
    from tests.test_firmware_verification import NOW, SUBMITTED
    monkeypatch.setattr(journal.time, 'time', lambda: NOW)
    writing()
    journal.advance(key(), 'writing', 'verifying')
    data = evidence()
    if case == 'wrong_operation':
        data['receipt']['operation_id'] = 'f'*64
    elif case == 'no_receipt':
        data['receipt'] = None
    elif case == 'no_write':
        data['receipt']['write_started'] = False
    elif case == 'checksum':
        data['history']['devices']['Devices'][0]['Releases'][0]['Checksum'] = ['b'*64]
        data['receipt']['artifact_checksums'] = ['b'*64]
    elif case == 'before_write':
        data['after']['observed_at'] = SUBMITTED + 1
    elif case == 'nonfinite':
        data['receipt']['submitted_at'] = float('nan')
    elif case == 'other_device':
        data['after']['devices']['Devices'][0]['Plugin'] = 'different'
    elif case == 'missing_history':
        data['history'] = None
    else:
        data['after']['devices']['Devices'][0]['Version'] = '1.0'
    report = journal.record_activation(key(), req(), **data)
    assert report['outcome']['state'] == snapshot()[0] == 'recovery_required'
    if case == 'before_write':
        assert 'device_read_predates_write' in report['reasons']


def test_wrong_binding_cannot_change_journal_and_pending_is_not_success(client, monkeypatch):
    from tests.test_firmware_verification import NOW
    monkeypatch.setattr(journal.time, 'time', lambda: NOW)
    writing()
    journal.advance(key(), 'writing', 'verifying')
    before = snapshot()
    with pytest.raises(journal.JournalConflict):
        journal.record_activation(key(), req(enrollment_id='new'), **evidence())
    data = evidence()
    data['before']['DeviceId'] = 'other'
    with pytest.raises(journal.JournalConflict):
        journal.record_activation(key(), req(), **data)
    with pytest.raises(journal.JournalConflict):
        journal.advance(key(), 'verifying', 'pending_activation')
    assert snapshot() == before
    data = evidence()
    data['history']['devices']['Devices'][0]['UpdateState'] = 'needs-reboot'
    journal.record_activation(key(), req(), **data)
    assert snapshot()[0] == 'pending_activation'
    journal.advance(key(), 'pending_activation', 'verifying')
    journal.record_activation(key(), req(), **evidence())
    assert snapshot()[:2] == ('succeeded', 'verified')


def test_duplicate_submissions_and_competing_transitions_have_one_winner(client):
    gate = Barrier(2, timeout=10)

    def submit(_):
        gate.wait()
        return journal.record_intent(key(), req())[1]

    def transition(target):
        gate.wait()
        try:
            journal.advance(key(), 'queued', target)
            return target
        except journal.JournalConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(submit, range(2))) == [False, True]
        results = list(pool.map(transition, ('preflight', 'failed')))
    assert results.count(None) == 1
    assert snapshot()[0] in results
