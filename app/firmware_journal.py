"""Persist reviewed firmware intent and receipts. No hardware or dispatch authority."""
import re
import time

from sqlalchemy import Double, String, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, mapped_column

from . import firmware_operation as contract
from .db import Base, Session


class FirmwareOperation(Base):
    __tablename__ = 'firmware_operations'
    # The reviewed operation ID *is* the canonical digest, including policy and enrollment.
    operation_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    host_id: Mapped[str] = mapped_column(String(contract.MAX_TEXT))
    device_id: Mapped[str] = mapped_column(String(contract.MAX_TEXT))
    release_version: Mapped[str] = mapped_column(String(contract.MAX_TEXT))
    state: Mapped[str] = mapped_column(String(32))
    outcome: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[float] = mapped_column(Double)
    updated_at: Mapped[float] = mapped_column(Double)


class JournalConflict(ValueError):
    """The submitted intent or expected state does not match the durable operation."""


def _check_id(operation_id):
    # Require canonical spelling even on case-insensitive MySQL collations.
    if not isinstance(operation_id, str) or not re.fullmatch('[0-9a-f]{64}', operation_id):
        raise ValueError('Invalid firmware operation ID')


def record_intent(operation_id, request):
    """Return the current record and whether this call created it. Never reset an existing row."""
    _check_id(operation_id)
    if not contract.approval_valid(operation_id, request):
        raise JournalConflict('Firmware request does not match the reviewed digest')
    now = time.time()
    row = FirmwareOperation(
        operation_id=operation_id, host_id=request['host_id'].strip(),
        device_id=request['device_id'].strip(), release_version=request['release_version'].strip(),
        state='queued', outcome='', created_at=now, updated_at=now,
    )
    with Session() as session:
        try:
            session.add(row)
            session.commit()
            return row, True
        except IntegrityError:
            session.rollback()
            existing = session.get(FirmwareOperation, operation_id)
            if existing is None:
                raise
            return existing, False


def _move(session, operation_id, expected, target, reason):
    if not contract.can_transition(expected, target):
        raise JournalConflict('Illegal firmware operation transition')
    changed = session.execute(update(FirmwareOperation).where(
        FirmwareOperation.operation_id == operation_id,
        FirmwareOperation.state == expected,
    ).values(state=target, outcome=reason, updated_at=time.time()))
    if changed.rowcount != 1:
        raise JournalConflict('Firmware operation is missing or has changed')
    session.commit()


def advance(operation_id, expected, target):
    """Record an intermediate step or a pre-write failure. Final write outcomes need evidence."""
    _check_id(operation_id)
    if target == 'succeeded' or (expected == 'verifying' and target == 'pending_activation') or (target == 'failed' and expected not in contract.CANCELLABLE_STATES):
        raise JournalConflict('A post-write outcome requires a receipt')
    with Session() as session:
        _move(session, operation_id, expected, target,
              {'failed': 'not_executed', 'recovery_required': 'uncertain'}.get(target, ''))


def record_observation(operation_id, expected, observation):
    """Bind verification to the stored release. Never persist arbitrary provider output."""
    _check_id(operation_id)
    with Session() as session:
        row = session.get(FirmwareOperation, operation_id)
        if row is None or row.state != expected:
            raise JournalConflict('Firmware operation is missing or has changed')
        if isinstance(observation, dict):
            observation = dict(observation, expected_version=row.release_version)
            if expected in ('writing', 'pending_activation', 'verifying'):
                # Entering the write phase establishes risk, not proof of execution.
                if observation.get('write_started') is not True:
                    observation['write_started'] = None
        result = contract.classify_outcome(observation)
        if result['state'] == 'succeeded':
            raise JournalConflict('Activation requires independent device and history evidence')
        _move(session, operation_id, expected, result['state'], result['reason'])
        return result


def record_activation(operation_id, request, *, receipt, before, after, history):
    """Finalize verification using independently collected evidence, never caller verdicts.

    The trusted receipt reader must validate the target receipt before setting
    receipt_valid. Only the reviewed request can supply the version and digest.
    """
    from .firmware_verification import verify_activation

    _check_id(operation_id)
    if not contract.approval_valid(operation_id, request):
        raise JournalConflict('Firmware request does not match the reviewed digest')
    checksum = request['artifact_sha256'].strip().lower()
    if not re.fullmatch('[0-9a-f]{64}', checksum):
        raise JournalConflict('Firmware verification requires the reviewed SHA-256')
    with Session() as session:
        row = session.get(FirmwareOperation, operation_id)
        if not row or row.state != 'verifying':
            raise JournalConflict('Firmware operation is missing or has changed')
        if (row.host_id != request['host_id'].strip() or row.device_id != request['device_id'].strip()
                or row.release_version != request['release_version'].strip()):
            raise JournalConflict('Firmware journal does not match the reviewed request')
        if not isinstance(before, dict) or before.get('DeviceId') != row.device_id:
            raise JournalConflict('Firmware baseline does not match the reviewed device')
        receipt = receipt if isinstance(receipt, dict) else {}
        operation = {
            'expected_version': row.release_version,
            'artifact_checksums': [checksum],
            'receipt_valid': receipt.get('operation_id') == operation_id and receipt.get('receipt_valid') is True,
            'submitted_at': receipt.get('submitted_at'),
            # The journal has crossed the write boundary. A contradictory
            # "not started" is uncertainty, not proof that nothing happened.
            'write_started': True if receipt.get('write_started') is True else None,
        }
        result = verify_activation(operation, before, after, history, now=time.time())
        outcome = result['outcome']
        _move(session, operation_id, 'verifying', outcome['state'], outcome['reason'])
        return result
