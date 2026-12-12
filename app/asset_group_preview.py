"""Read-only asset group membership and effective-policy preview (#2523, part of #334).

Evaluates draft group definitions with the pure ``asset_groups`` contract against the
stored metadata of active servers. Nothing is persisted, audited or started: groups and
metadata still grant no permissions, and no host, job, schedule or policy row changes.
"""
from typing import Literal, Union

from fastapi import HTTPException
from pydantic import BaseModel, Field, StrictBool, StrictInt, StrictStr, field_validator
from sqlalchemy import select

from . import asset_groups
from .db import Host

MAX_GROUPS = 50
MAX_CONDITIONS = 20
MAX_IN_VALUES = 50
MAX_STATIC_HOSTS = 500
MAX_POLICY_KEYS = 32
MAX_LISTED_MEMBERS = 200

PolicyValue = Union[StrictBool, StrictInt, StrictStr]


class ConditionInput(BaseModel):
    model_config = {'extra': 'forbid'}
    field: StrictStr = Field(max_length=32)
    op: Literal['eq', 'in', 'has', 'min'] = 'eq'
    value: Union[StrictStr, list[StrictStr]]

    @field_validator('value')
    @classmethod
    def bounded_value(cls, value):
        values = value if isinstance(value, list) else [value]
        if len(values) > MAX_IN_VALUES:
            raise ValueError(f'at most {MAX_IN_VALUES} values per condition')
        if any(len(item) > 64 for item in values):
            raise ValueError('condition values must be at most 64 characters')
        return value


class GroupInput(BaseModel):
    model_config = {'extra': 'forbid'}
    id: StrictStr = Field(max_length=32)
    kind: Literal['static', 'rule']
    parent: StrictStr = Field(default='', max_length=32)
    priority: StrictInt = 0
    policy: dict[StrictStr, PolicyValue] = Field(default_factory=dict)
    hosts: list[StrictStr] = Field(default_factory=list, max_length=MAX_STATIC_HOSTS)
    match: Literal['all', 'any'] = 'all'
    conditions: list[ConditionInput] = Field(default_factory=list, max_length=MAX_CONDITIONS)

    @field_validator('hosts')
    @classmethod
    def bounded_hosts(cls, hosts):
        if any(len(host) > 36 for host in hosts):
            raise ValueError('host ids must be at most 36 characters')
        return hosts

    @field_validator('policy')
    @classmethod
    def bounded_policy(cls, policy):
        if len(policy) > MAX_POLICY_KEYS:
            raise ValueError(f'at most {MAX_POLICY_KEYS} policy keys')
        for key, value in policy.items():
            if not asset_groups.TAG.match(key):
                raise ValueError('policy keys must be lowercase letters, digits and . _ : -')
            if isinstance(value, str) and len(value) > 128:
                raise ValueError('policy values must be at most 128 characters')
            if isinstance(value, int) and not isinstance(value, bool) and abs(value) > 10**12:
                raise ValueError('policy numbers must be within +/-10^12')
        return policy


class PreviewInput(BaseModel):
    model_config = {'extra': 'forbid'}
    groups: list[GroupInput] = Field(min_length=1, max_length=MAX_GROUPS)
    host_id: StrictStr = Field(default='', max_length=36)


def _contract_group(group):
    raw = {'id': group.id, 'kind': group.kind, 'parent': group.parent,
           'priority': group.priority, 'policy': dict(group.policy)}
    if group.kind == 'static':
        if group.conditions:
            raise ValueError('static groups take hosts, not conditions')
        raw['hosts'] = list(group.hosts)
    else:
        if group.hosts:
            raise ValueError('rule groups take conditions, not hosts')
        raw['match'] = group.match
        raw['conditions'] = [c.model_dump() for c in group.conditions]
    return raw


def _active_assets(session):
    """Active servers only; stored metadata that no longer validates counts as unreadable."""
    rows = session.execute(select(Host.id, Host.name, Host.asset).where(
        Host.enabled.is_(True), Host.deleted_at == 0)).all()
    names, assets, unreadable = {}, {}, []
    for row in rows:
        try:
            assets[row.id] = asset_groups.normalize_asset(row.asset or {})
        except ValueError:
            unreadable.append(row.id)
            continue
        names[row.id] = row.name
    return names, assets, sorted(unreadable)


def preview(session, body):
    groups = [_contract_group_or_422(group) for group in body.groups]
    names, assets, unreadable = _active_assets(session)
    if body.host_id in unreadable:
        raise HTTPException(409, 'Stored asset details for this server are not valid; save them again first')
    if body.host_id and body.host_id not in names:
        raise HTTPException(404, 'Server not found or not active')
    try:
        members = asset_groups.membership(groups, assets)
        host = asset_groups.effective_policy(body.host_id, groups, assets) if body.host_id else None
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return {
        'read_only': True,
        'servers_evaluated': len(assets),
        'unreadable_servers': unreadable,
        'groups': [{
            'id': gid,
            'member_count': len(ids),
            'members': [{'id': hid, 'name': names[hid]} for hid in ids[:MAX_LISTED_MEMBERS]],
            'members_truncated': len(ids) > MAX_LISTED_MEMBERS,
        } for gid, ids in members.items()],
        'host': host,
    }


def _contract_group_or_422(group):
    try:
        raw = _contract_group(group)
        asset_groups.validate_group(raw)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return raw
