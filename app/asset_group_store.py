"""Review and save descriptive asset groups, without delegating permissions."""
import hashlib
import json
import uuid

from fastapi import HTTPException
from pydantic import BaseModel, Field, ValidationError

from . import asset_groups
from .asset_group_preview import GroupInput, MAX_GROUPS, MAX_LISTED_MEMBERS, _contract_group_or_422
from .db import Host, Setting, audit
from sqlalchemy import select

KEY = 'asset-groups:v1'
# Before and after definitions must fit in the portable audit TEXT column.
MAX_BYTES = 24000


class Draft(BaseModel):
    model_config = {'extra': 'forbid'}
    groups: list[GroupInput] = Field(max_length=MAX_GROUPS)
    expected_revision: str = Field(pattern=r'^(?:[0-9a-f]{32})?$')
    host_id: str = Field(default='', max_length=36)


class Save(Draft):
    review: str = Field(pattern=r'^[0-9a-f]{64}$')


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True)


def digest(value):
    return hashlib.sha256(encode(value).encode()).hexdigest()


def load(s):
    row = s.get(Setting, KEY)
    if not row:
        return [], ''
    try:
        data = row.value
        draft = Draft(groups=data['groups'], expected_revision=data['revision'])
        groups = [_contract_group_or_422(group) for group in draft.groups]
        asset_groups.membership(groups, {})
        if not draft.expected_revision or groups != data['groups'] or len(encode(groups)) > MAX_BYTES:
            raise ValueError()
        return groups, draft.expected_revision
    except (TypeError, KeyError, ValidationError, ValueError, HTTPException):
        raise HTTPException(409, 'Saved asset groups are malformed') from None


def describe(s, body=None, actor=None):
    before, revision = load(s)
    if body and body.expected_revision != revision:
        raise HTTPException(409, 'Asset groups changed. Reload before editing.')
    groups = before if body is None else [_contract_group_or_422(g) for g in body.groups]
    if len(encode(groups)) > MAX_BYTES:
        raise HTTPException(422, 'Group definitions exceed the 24,000 byte limit')
    names, assets, versions = {}, {}, {}
    for row in s.execute(select(Host.id, Host.name, Host.asset, Host.asset_revision, Host.lifecycle_revision)
                         .where(Host.enabled.is_(True), Host.deleted_at == 0).order_by(Host.id)):
        try:
            assets[row.id] = asset_groups.normalize_asset(row.asset or {})
        except (ValueError, TypeError, AttributeError):
            raise HTTPException(409, 'Repair invalid asset details for '+row.name+' before reviewing groups') from None
        names[row.id] = row.name
        versions[row.id] = (row.asset_revision, row.lifecycle_revision)
    host_id = body.host_id if body else ''
    if host_id and host_id not in assets:
        raise HTTPException(409, 'Selected server is no longer active')
    try:
        previous = asset_groups.membership(before, assets)
        members = asset_groups.membership(groups, assets)
        host = asset_groups.effective_policy(host_id, groups, assets) if host_id else None
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    previous_static = {g['id']: set(g['hosts']) for g in before if g['kind'] == 'static'}
    for group in groups:
        unknown = set(group.get('hosts', [])) - assets.keys() - previous_static.get(group['id'], set())
        if unknown:
            raise HTTPException(422, 'New static members must be active servers')
    changes = asset_groups.membership_diff(previous, members)
    # Bind every member and every active asset revision, including hosts outside the displayed sample.
    review = digest([revision, groups, versions, names, members, host_id, host])
    if actor is not None:
        if not isinstance(body, Save) or body.review != review:
            raise HTTPException(409, 'Membership or draft changed. Preview again before saving.')
        next_revision = uuid.uuid4().hex
        s.merge(Setting(key=KEY, value={'revision': next_revision, 'groups': groups}))
        counts = {gid: {k: len(ids) for k, ids in delta.items()} for gid, delta in changes.items()}
        audit(s, 'asset groups saved', encode({'actor': actor, 'previous_revision': revision,
              'revision': next_revision, 'before': before, 'after': groups, 'review': review,
              'membership_digest': digest(members), 'changes': counts}))
        s.commit()
        revision = next_revision
    return {'revision': revision, 'groups': groups, 'host': host, 'grants_access': False,
            'review': review if actor is None and body else None, 'servers_evaluated': len(names),
            'membership': [{'id': gid, 'count': len(ids), 'truncated': len(ids) > MAX_LISTED_MEMBERS,
                            'members': [{'id': i, 'name': names[i]} for i in ids[:MAX_LISTED_MEMBERS]]}
                           for gid, ids in members.items()],
            'changes': [{'id': gid, 'added': len(d['added']), 'removed': len(d['removed'])}
                        for gid, d in sorted(changes.items())]}


def refresh_binding(session, host, grant):
    """Bind the one approved target and policy without copying policy values into a job."""
    groups, revision = load(session)
    try:
        policy = asset_groups.effective_policy(host.id, groups, {host.id: host.asset or {}})
    except (ValueError, TypeError, AttributeError, KeyError):
        raise HTTPException(409, 'Cannot verify asset policy for service refresh') from None
    return digest({'version': 1, 'server': host.id, 'grant': grant,
                   'trust': [host.address, host.port, host.fingerprint],
                   'lifecycle': host.lifecycle_revision, 'asset': host.asset_revision,
                   'group_revision': revision, 'effective': policy})


def refresh_refusal(session, job):
    from . import service_tokens

    grant = job.payload.get('_service_token')
    host = session.execute(select(Host.id, Host.address, Host.port, Host.fingerprint, Host.lifecycle_revision,
                                  Host.asset, Host.asset_revision).where(Host.id == job.host_id,
                                  Host.enabled.is_(True), Host.deleted_at == 0)).one_or_none()
    if (not host or not host.fingerprint or host.id != job.host_id or
            not service_tokens.refresh_allowed(session, grant, host.id)):
        return 'Service refresh permission or server trust is no longer valid'
    try:
        binding = refresh_binding(session, host, grant)
    except HTTPException:
        return 'Service refresh cancelled because the asset policy could not be verified'
    if job.payload.get('_asset_binding') != binding:
        return 'Server identity, asset or group policy changed. Review and submit a new refresh.'
    return None
