"""Durable Idempotency-Key records for queue submissions (#2478, part of #337).

The pure decision rules live in app/idempotency.py. This module stores one record
per (authenticated identity, key) and commits it in the same transaction as the work
it describes. A rejected submission therefore stores nothing, and a replay returns
the original result without queuing or auditing again. Only a digest of the key is
stored; the raw key is never persisted, logged or echoed.
"""
import hashlib
import time

from fastapi import HTTPException
from sqlalchemy import Double, JSON, String, delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, mapped_column

from . import idempotency
from .db import Base, Session

HEADER = 'Idempotency-Key'
REPLAYED_HEADER = 'Idempotency-Replayed'
TTL = 24 * 3600
PRUNE_BATCH = 200


class IdempotencyRecord(Base):
    __tablename__ = 'idempotency_records'
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    identity: Mapped[str] = mapped_column(String(160), index=True)
    fingerprint: Mapped[str] = mapped_column(String(64))
    result: Mapped[dict] = mapped_column(JSON)
    created: Mapped[float] = mapped_column(Double)
    expires: Mapped[float] = mapped_column(Double, index=True)


def record_id(identity, key):
    return hashlib.sha256(('idempotency\0' + identity + '\0' + key).encode()).hexdigest()


def prepare(identity, key, action, targets, payload=None):
    """Validate the header value and bind it to this exact submission; 422 on a bad key."""
    try:
        idempotency.valid_key(key)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    return {'id': record_id(identity, key), 'identity': identity,
            'fingerprint': idempotency.fingerprint(identity, targets, payload or {}, action)}


def lookup(session, request, now=None):
    """Return (decision, result) for a prepared request against its live stored record."""
    now = time.time() if now is None else now
    row = session.get(IdempotencyRecord, request['id'])
    if row is None or row.expires <= now:
        return idempotency.NEW, None
    return idempotency.decide({'fingerprint': row.fingerprint, 'result': row.result, 'complete': True},
                              request['fingerprint'])


def stage(session, request, result, now=None):
    """Add the record to the caller's open transaction, replacing an expired one."""
    now = time.time() if now is None else now
    # Delete only rows this read found. Deleting an absent primary key takes a MySQL gap
    # lock, and two first submissions of one key would then deadlock instead of one
    # failing cleanly on the duplicate key and replaying the winner.
    expired = select(IdempotencyRecord.id).where(IdempotencyRecord.identity == request['identity'],
                                                 IdempotencyRecord.expires <= now).limit(PRUNE_BATCH)
    stale = set(session.scalars(expired))
    stale.update(session.scalars(select(IdempotencyRecord.id).where(IdempotencyRecord.id == request['id'],
                                                                    IdempotencyRecord.expires <= now)))
    if stale:
        session.execute(delete(IdempotencyRecord).where(IdempotencyRecord.id.in_(sorted(stale)),
                                                        IdempotencyRecord.expires <= now))
    session.add(IdempotencyRecord(id=request['id'], identity=request['identity'],
                                  fingerprint=request['fingerprint'], result=result,
                                  created=now, expires=now + TTL))


def conflict():
    return HTTPException(422, 'Idempotency key was already used for a different request')


def replayed(session, request):
    """Resolve a submission against a committed record; None means none exists yet."""
    decision, result = lookup(session, request)
    if decision == idempotency.CONFLICT:
        raise conflict()
    if decision == idempotency.REPLAY:
        return result
    return None


def run(request, execute):
    """Run execute(session, record) at most once per live (identity, key).

    execute must call record(session, result) immediately before its own commit so
    the record and the work commit together. Returns (result, replayed).
    """
    with Session() as session:
        prior = replayed(session, request)
    if prior is not None:
        return prior, True
    try:
        return execute(lambda session, result: stage(session, request, result)), False
    except IntegrityError:
        # A concurrent submission with the same key committed first. Its work and
        # record are the only ones kept; this attempt's transaction rolled back.
        with Session() as session:
            prior = replayed(session, request)
        if prior is None:
            raise
        return prior, True
