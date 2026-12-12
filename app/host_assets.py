"""Persist descriptive server metadata; no group or operational authority (#1941)."""
import json
import uuid
from fastapi import HTTPException
from pydantic import BaseModel, Field, StrictStr, model_validator
from sqlalchemy import inspect, select, text, update
from . import asset_groups
from .db import Host, audit


class AssetInput(BaseModel):
    model_config = {'extra': 'forbid'}
    tags: list[StrictStr] = Field(default_factory=list, max_length=asset_groups.MAX_TAGS)
    service: StrictStr | None = Field(default=None, max_length=64)
    site: StrictStr = Field(default='', max_length=64)
    owner: StrictStr = Field(default='', max_length=64)
    environment: StrictStr = Field(default='', max_length=64)
    criticality: StrictStr = Field(default='', max_length=64)

    @model_validator(mode='after')
    def valid_asset(self):
        asset_groups.normalize_asset(self.model_dump())
        return self


class AssetUpdate(BaseModel):
    model_config = {'extra': 'forbid'}
    asset: AssetInput
    expected_revision: StrictStr = Field(max_length=36)


def migrate(connection):
    """Additive, resumable startup migration under the existing single-owner rule.

    JSON is nullable for old MySQL 8 releases without JSON column defaults.
    ORM inserts use a fresh dict; stored NULL is read as empty metadata.
    """
    columns = {column['name'] for column in inspect(connection).get_columns('hosts')}
    if 'asset' not in columns:
        connection.execute(text('ALTER TABLE hosts ADD COLUMN asset JSON'))
    if 'asset_revision' not in columns:
        connection.execute(text("ALTER TABLE hosts ADD COLUMN asset_revision VARCHAR(36) NOT NULL DEFAULT ''"))
    connection.execute(text('UPDATE hosts SET asset=:empty WHERE asset IS NULL'),
                       {'empty': json.dumps(asset_groups.normalize_asset({}))})


def replace(session, host_id, expected_revision, value, actor):
    row = session.execute(select(Host.asset, Host.asset_revision, Host.enabled, Host.deleted_at)
                          .where(Host.id == host_id)).one_or_none()
    if row is None:
        raise HTTPException(404, 'Server not found')
    if not row.enabled or row.deleted_at:
        raise HTTPException(409, 'Server management is disabled or deleted')
    if row.asset_revision != expected_revision:
        raise HTTPException(409, 'Asset details changed. Reload the server before editing again.')
    old = asset_groups.normalize_asset(row.asset or {})
    # Older clients do not send service. Only an explicit blank clears it.
    if value.get('service') is None and 'service' in old:
        value = dict(value, service=old['service'])
    value = asset_groups.normalize_asset(value)
    changed = old != value
    revision = str(uuid.uuid4()) if changed else expected_revision
    result = session.execute(update(Host).where(
        Host.id == host_id, Host.asset_revision == expected_revision,
        Host.enabled.is_(True), Host.deleted_at == 0,
    ).values(asset=value, asset_revision=revision).execution_options(synchronize_session=False))
    if result.rowcount != 1:
        raise HTTPException(409, 'Server status or asset details changed. Reload before editing again.')
    if changed:
        audit(session, 'host-asset-update', json.dumps({
            'host_id': host_id, 'actor': actor, 'old': old, 'new': value, 'revision': revision,
        }, ensure_ascii=True, sort_keys=True))
    return {'asset': value, 'asset_revision': revision}
