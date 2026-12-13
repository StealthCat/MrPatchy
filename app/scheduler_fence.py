"""Fence scheduler writes on the MySQL primary, alongside the session election."""
from contextlib import contextmanager
from dataclasses import dataclass
import logging
import threading
import uuid

from sqlalchemy import event, select, text, update

from . import ha_ownership
from .db import SchedulerOwnership, Session

log = logging.getLogger(__name__)
TTL = 60
LOCAL = threading.local()


class LeadershipLost(RuntimeError):
    """The caller must roll back the entire producer transaction."""


@dataclass(frozen=True)
class Token:
    name: str
    connection_id: int
    owner: str
    epoch: int

    def identity(self):
        return {'owner': self.owner, 'epoch': self.epoch}


def _locked(connection, name):
    record = connection.execute(select(SchedulerOwnership.record).where(
        SchedulerOwnership.role == 'scheduler').with_for_update()).scalar_one_or_none()
    if record is None:
        raise LeadershipLost('Scheduler ownership row missing')
    # A timestamp selected in the locking statement could predate a long wait.
    now, holder, caller = connection.execute(text(
        'SELECT UNIX_TIMESTAMP(CURRENT_TIMESTAMP(6)), IS_USED_LOCK(:name), CONNECTION_ID()'
    ), {'name': name}).one()
    return record, float(now), holder, caller


def elect(connection, name, previous=None):
    """Only the connection holding GET_LOCK may supersede an old lease."""
    try:
        record, now, holder, caller = _locked(connection, name)
        if holder != caller:
            raise LeadershipLost('Scheduler election lost')
        if previous is None:
            if ha_ownership.held(record, now):
                # A new GET_LOCK holder proves the previous session no longer
                # owns this role. Revoke and increment under the same row lock.
                record = ha_ownership.revoke(record)
            record, identity, reason = ha_ownership.acquire(record, uuid.uuid4().hex, now, TTL)
            if identity is None:
                raise LeadershipLost('Scheduler acquisition refused: ' + reason)
            token = Token(name, caller, identity['owner'], identity['epoch'])
        else:
            if previous.connection_id != caller or previous.name != name:
                raise LeadershipLost('Scheduler connection changed')
            record, reason = ha_ownership.renew(record, previous.identity(), now, TTL)
            if reason != 'renewed':
                raise LeadershipLost('Scheduler renewal refused: ' + reason)
            token = previous
        connection.execute(update(SchedulerOwnership).where(
            SchedulerOwnership.role == 'scheduler').values(record=record))
        connection.commit()  # GET_LOCK is session-scoped.
    except Exception:
        connection.rollback()
        raise
    if previous is None:
        log.info('Scheduler acquired epoch %d', token.epoch)
    return token


@contextmanager
def producing(token):
    """Scope the synchronous producers, including their private sessions."""
    previous = getattr(LOCAL, 'active', None)
    LOCAL.active = (token,)
    try:
        yield
    finally:
        LOCAL.active = previous


@contextmanager
def independent():
    previous = getattr(LOCAL, 'active', None)
    LOCAL.active = None
    try:
        yield
    finally:
        LOCAL.active = previous


def _verify(connection, token):
    if not isinstance(token, Token):
        raise LeadershipLost('Missing scheduler authority')
    record, now, holder, _ = _locked(connection, token.name)
    if holder != token.connection_id or not ha_ownership.side_effects_allowed(record, token.identity(), now):
        raise LeadershipLost('Scheduler epoch %d lost' % token.epoch)


@event.listens_for(Session, 'before_commit')
def _before_commit(session):
    # Only producer commits enter here. Explicit flushes in a tick have not
    # committed, so any denial still rolls back their jobs and bookkeeping.
    active = getattr(LOCAL, 'active', None)
    if active is None or session.get_bind().dialect.name not in ('mysql', 'mariadb'):
        return
    connection = session.connection()
    _verify(connection, active[0])
    session.flush()
    # The flush may have waited for unrelated locks. Recheck the database
    # clock and election after the last write, retaining FOR UPDATE to commit.
    _verify(connection, active[0])
