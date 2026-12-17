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
    if target == 'succeeded' or (target == 'failed' and expected not in contract.CANCELLABLE_STATES):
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
        _move(session, operation_id, expected, result['state'], result['reason'])
        return result
