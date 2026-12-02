"""Revisioned storage for reviewed rollout ring definitions."""
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import Integer, JSON, String, delete, select, update
from sqlalchemy.orm import Mapped, mapped_column

from . import rollout_rings
from .db import Base, audit


class RolloutRingDefinition(Base):
    __tablename__ = 'rollout_ring_definitions'
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    revision: Mapped[int] = mapped_column(Integer)
    definition: Mapped[dict] = mapped_column(JSON)


class DefinitionInput(BaseModel):
    model_config = {'extra': 'forbid'}
    name: str = Field(pattern=r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
    definition: dict

    @field_validator('name')
    @classmethod
    def canonical_name(cls, value):
        return value.lower()

    @field_validator('definition')
    @classmethod
    def normalize_definition(cls, value):
        definition = rollout_rings.validate(value)
        if not definition['rings'][0]['canary']:
            raise ValueError('Mark the first ring as the canary')
        return definition


class RevisionInput(DefinitionInput):
    expected_revision: int = Field(strict=True, ge=1, le=2**31 - 1)


class RevisionConflict(ValueError):
    pass


def detail(row):
    return {'id': row.id, 'name': row.name, 'revision': row.revision, 'definition': row.definition}


def get(session, ring_id):
    row = session.get(RolloutRingDefinition, ring_id)
    return detail(row) if row is not None else None


def summaries(session, limit, offset):
    rows = session.execute(select(RolloutRingDefinition.id, RolloutRingDefinition.name,
                                  RolloutRingDefinition.revision)
                           .order_by(RolloutRingDefinition.name).offset(offset).limit(limit))
    return [{'id': row.id, 'name': row.name, 'revision': row.revision} for row in rows]


def create(session, body, actor):
    row = RolloutRingDefinition(id=uuid4().hex, name=body.name, revision=1, definition=body.definition)
    session.add(row)
    audit(session, 'rollout ring definition created', f'{row.id} revision 1 by {actor}')
    return detail(row)


def replace(session, ring_id, body, actor):
    changed = session.execute(update(RolloutRingDefinition).where(
        RolloutRingDefinition.id == ring_id, RolloutRingDefinition.revision == body.expected_revision
    ).values(name=body.name, definition=body.definition, revision=RolloutRingDefinition.revision + 1))
    if changed.rowcount != 1:
        if get(session, ring_id) is None:
            return None
        raise RevisionConflict('Ring definition changed. Reload it before saving.')
    revision = body.expected_revision + 1
    audit(session, 'rollout ring definition updated', f'{ring_id} revision {revision} by {actor}')
    return {'id': ring_id, 'name': body.name, 'revision': revision, 'definition': body.definition}


def remove(session, ring_id, expected_revision, actor):
    changed = session.execute(delete(RolloutRingDefinition).where(
        RolloutRingDefinition.id == ring_id, RolloutRingDefinition.revision == expected_revision
    ))
    if changed.rowcount != 1:
        if get(session, ring_id) is None:
            return False
        raise RevisionConflict('Ring definition changed. Reload it before deleting.')
    audit(session, 'rollout ring definition deleted', f'{ring_id} revision {expected_revision} by {actor}')
    return True
