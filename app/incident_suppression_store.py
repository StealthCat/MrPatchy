"""Stored, administrator-managed incident suppressions (#2377, part of #343).

Each row keeps one sealed record from ``incident_suppression``. Every create and
revoke goes through that contract. The ``state`` and ``expires_at`` columns only
index the record; decisions read the verified record itself, so a row whose
record no longer verifies never suppresses anything.

Nothing here changes an incident's state, evidence, ``updated`` time or plans,
publishes or resolves a notification, or authorizes any response. Applying
``evaluate`` to notifications and attention counts is a later slice.
"""
import time
from uuid import uuid4

from pydantic import BaseModel, Field
from sqlalchemy import Double, JSON, String, select
from sqlalchemy.orm import Mapped, mapped_column

from . import incident_suppression as contract
from . import incidents
from .db import Base, Host, audit


class IncidentSuppression(Base):
    __tablename__ = 'security_incident_suppressions'
    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    incident_id: Mapped[str] = mapped_column(String(64), index=True)
    host_id: Mapped[str] = mapped_column(String(36), index=True)
    state: Mapped[str] = mapped_column(String(16))
    created: Mapped[float] = mapped_column(Double)
    expires_at: Mapped[float] = mapped_column(Double)
    record: Mapped[dict] = mapped_column(JSON)


class SuppressionInput(BaseModel):
    model_config = {'extra': 'forbid'}
    server_ids: list[str] = Field(min_length=1, max_length=contract.MAX_SERVERS)
    owner: str = Field(min_length=1, max_length=contract.MAX_ACTOR)
    reason: str = Field(min_length=10, max_length=contract.MAX_TEXT)
    # Whole seconds: a JSON round trip through MySQL then returns the exact
    # value the record digest was computed over.
    expires_at: int = Field(strict=True, gt=0, le=253402300799)
    expected_fingerprint: str | None = Field(default=None, pattern=r'^[0-9a-f]{64}$')


class RevokeInput(BaseModel):
    model_config = {'extra': 'forbid'}
    expected_digest: str = Field(pattern=r'^[0-9a-f]{64}$')
    note: str = Field(min_length=10, max_length=contract.MAX_TEXT)


class Conflict(contract.SuppressionRefused):
    """The write conflicts with stored state (HTTP 409)."""


def _now():
    return int(time.time())


def _view(row, incident, now):
    record = row.record
    verified = contract.verify(record)
    result = contract.evaluate(record, incident.host_id, incident.evidence, now)
    view = {'id': row.id, 'incident_id': row.incident_id, 'verified': verified, 'evaluation': result}
    if verified:
        view.update({key: record[key] for key in ('server_ids', 'owner', 'reason', 'created_by', 'created_at',
                                                  'expires_at', 'state', 'revoked_by', 'revoked_at', 'revoke_note',
                                                  'fingerprint', 'fingerprint_digest', 'history', 'digest')})
    return view


def listing(s, incident, now=None):
    now = _now() if now is None else now
    rows = s.scalars(select(IncidentSuppression).where(IncidentSuppression.incident_id == incident.id)
                     .order_by(IncidentSuppression.created.desc(), IncidentSuppression.id))
    return [_view(row, incident, now) for row in rows]


def _locked_incident(s, incident):
    # Serialize suppression writes for one incident across controllers.
    host_id = incident.host_id
    row = s.scalar(select(incidents.Incident).where(incidents.Incident.id == incident.id)
                   .with_for_update().execution_options(populate_existing=True))
    if row is None or row.host_id != host_id:
        raise Conflict('Incident no longer exists on this server')
    return row


def _active(s, incident, now):
    for row in s.scalars(select(IncidentSuppression).where(
            IncidentSuppression.incident_id == incident.id, IncidentSuppression.state == 'active',
            IncidentSuppression.expires_at > now).with_for_update().execution_options(populate_existing=True)):
        record = row.record
        if contract.verify(record) and record['state'] == 'active' and record['expires_at'] > now:
            return row
    return None


def _check_scope(s, server_ids):
    ids = sorted(set(server_ids))
    found = set(s.scalars(select(Host.id).where(Host.id.in_(ids), Host.deleted_at == 0)))
    missing = [item for item in ids if item not in found]
    if missing:
        raise contract.SuppressionRefused('Every server in the scope must be an existing server')


def _check_owner(s, owner):
    from .identity import User
    user = s.get(User, owner.strip())
    if not user or not user.enabled or user.role != 'admin':
        raise contract.SuppressionRefused('Owner must be an enabled administrator')


def create(s, incident, body, actor, actor_roles, now=None):
    now = _now() if now is None else now
    incident = _locked_incident(s, incident)
    if body.expected_fingerprint is not None and contract.fingerprint_digest(incident.evidence) != body.expected_fingerprint:
        raise Conflict('Detection changed. Reload the records and review the new evidence.')
    if _active(s, incident, now) is not None:
        raise Conflict('This incident already has an active suppression; revoke it before creating another')
    _check_scope(s, body.server_ids)
    _check_owner(s, body.owner)
    record = contract.create(uuid4().hex, incident.host_id, incident.evidence, body.server_ids, body.owner,
                             body.reason, actor, actor_roles, now, body.expires_at)
    row = IncidentSuppression(id=record['id'], incident_id=incident.id, host_id=incident.host_id,
                              state=record['state'], created=now, expires_at=record['expires_at'], record=record)
    s.add(row)
    incidents.event(s, incident.id, actor, 'suppression-created', {
        'suppression_id': record['id'], 'server_ids': record['server_ids'], 'owner': record['owner'],
        'expires_at': record['expires_at'], 'fingerprint_digest': record['fingerprint_digest'],
        'reason': record['reason'], 'digest': record['digest']})
    audit(s, 'security incident suppression created', f'{incident.id} {record["id"]} {actor}')
    return _view(row, incident, now)


def revoke(s, incident, suppression_id, body, actor, actor_roles, now=None):
    """Return the revoked view, or None when the incident has no such suppression."""
    now = _now() if now is None else now
    incident = _locked_incident(s, incident)
    row = s.scalar(select(IncidentSuppression).where(IncidentSuppression.id == suppression_id).with_for_update())
    if row is None or row.incident_id != incident.id:
        return None
    try:
        record = contract.revoke(row.record, body.expected_digest, actor, actor_roles, body.note, now)
    except contract.StaleRecord as error:
        raise Conflict(str(error)) from error
    row.record = record
    row.state = record['state']
    incidents.event(s, incident.id, actor, 'suppression-revoked', {
        'suppression_id': row.id, 'note': record['revoke_note'], 'digest': record['digest']})
    audit(s, 'security incident suppression revoked', f'{incident.id} {row.id} {actor}')
    return _view(row, incident, now)
