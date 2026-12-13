"""Named service credentials with explicit viewer routes and optional refresh grants."""
import hashlib
import json
import re
import secrets
import time

from fastapi import HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import Double, String, case, or_, select, update
from sqlalchemy.orm import Mapped, mapped_column
from starlette.routing import compile_path

from .db import Base, Host, Session, Setting, audit
from .security import token_hash

MAX_LIFETIME = 90 * 86400
MAX_OVERLAP = 86400
READ_ROUTES = frozenset({
    '/api/hosts',
    '/api/hosts/{host_id}/packages',
    '/api/hosts/{host_id}/spool-health',
})
REFRESH_ROUTE = '/api/hosts/{host_id}/actions/refresh'
REFRESH_PATH = compile_path(REFRESH_ROUTE)[0]
READ_PATHS = tuple(compile_path(path)[0] for path in READ_ROUTES)
_TOKEN = re.compile(r'mpst_([rsa-f0-9][a-f0-9]{31})\.([A-Za-z0-9_-]{43})')
_ID = re.compile(r'[rsa-f0-9][a-f0-9]{31}')
_DUMMY_HASH = '0' * 64


class ServiceToken(Base):
    __tablename__ = 'service_tokens'
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    name: Mapped[str] = mapped_column(String(80))
    secret_hash: Mapped[str] = mapped_column(String(64))
    created: Mapped[float] = mapped_column(Double)
    expires: Mapped[float] = mapped_column(Double)
    last_used: Mapped[float | None] = mapped_column(Double)
    revoked: Mapped[float | None] = mapped_column(Double)


class IssueToken(BaseModel):
    model_config = {'extra': 'forbid', 'str_strip_whitespace': True}
    group_id: str | None = Field(default=None, pattern=r'^[a-z0-9][a-z0-9._:-]{0,31}$')
    allow_refresh: bool = Field(default=False, strict=True)
    host_ids: list[str] | None = Field(default=None, min_length=1, max_length=100)
    name: str = Field(min_length=1, max_length=80, pattern=r'^[^\x00-\x1f\x7f]+$')
    expires_in_seconds: int = Field(strict=True, ge=1, le=MAX_LIFETIME)


class RotateToken(BaseModel):
    model_config = {'extra': 'forbid'}
    expires_in_seconds: int = Field(strict=True, ge=1, le=MAX_LIFETIME)
    # How long the predecessor keeps working while clients switch over. It never extends
    # the predecessor beyond its own expiry; 0 revokes it at once.
    overlap_seconds: int = Field(strict=True, ge=0, le=MAX_OVERLAP)


def scope(ids=None, refresh=False, group=None):
    result = {'role': 'viewer', 'methods': ['GET'], 'routes': sorted(READ_ROUTES)}
    if ids is not None:
        result['host_ids'] = ids
    if group and ids:
        result['group_id'] = group
    if refresh and ids:
        result['post_routes'] = [REFRESH_ROUTE]
        result['methods'].append('POST')
    return result


_SCOPE = 'service-hosts:'


def _scoped_id(digest, ids, refresh=False, group=None):
    # Previous servers reject the non-hex prefix. Missing scope cannot become fleet access.
    binding = json.dumps([digest, ids] if group is None else [digest, ids, group], separators=(',', ':')).encode()
    return ('r' if refresh else 's') + hashlib.sha256(binding).hexdigest()[:31]


def _selection(row, saved):
    if not row.id.startswith(('s','r')):
        return None
    ids = saved.get('host_ids') if isinstance(saved, dict) else None
    group = saved.get('group_id') if isinstance(saved, dict) else None
    if group is not None and (not isinstance(group, str) or not re.fullmatch('[a-z0-9][a-z0-9._:-]{0,31}', group)):
        return []
    if (not isinstance(ids, list) or not 1 <= len(ids) <= 100
            or any(not isinstance(i, str) or not 1 <= len(i) <= 36 for i in ids)
            or ids != sorted(set(ids)) or _scoped_id(row.secret_hash, ids, row.id.startswith('r'), group) != row.id):
        return []
    return ids


def _members(session, ids, group):
    from . import asset_groups, asset_group_store

    # Evaluate only approved candidates, even when the live rule matches the entire fleet.
    try:
        groups, _ = asset_group_store.load(session)
        assets = dict(session.execute(select(Host.id, Host.asset).where(
            Host.id.in_(ids), Host.enabled.is_(True), Host.deleted_at == 0)).all())
        matches = asset_groups.membership(groups, {k: v or {} for k, v in assets.items()}).get(group, [])
        return sorted(set(ids).intersection(matches))
    except (HTTPException, ValueError, TypeError, AttributeError, KeyError):
        return []


def selection(session, token_id):
    if not token_id.startswith(('s','r')):
        return None
    row = session.get(ServiceToken, token_id)
    saved = session.get(Setting, _SCOPE + token_id)
    ids = _selection(row, saved.value) if row and saved else []
    if ids and saved.value.get('group_id'):
        return _members(session, ids, saved.value['group_id'])
    return ids


def _usable(now):
    # `revoked` holds the revocation time. A rotation with an overlap schedules it in the
    # future, so the predecessor keeps working until then and can never be rotated again.
    return (or_(ServiceToken.revoked.is_(None), ServiceToken.revoked > now), ServiceToken.expires > now)


def _state(row, now):
    if row.revoked is not None and row.revoked <= now:
        return 'revoked'
    if row.expires <= now:
        return 'expired'
    return 'rotating' if row.revoked is not None else 'active'


def public(row):
    return {**{key: getattr(row, key) for key in ('id', 'name', 'created', 'expires', 'last_used', 'revoked')},
            'state': _state(row, time.time())}


def _create(session, name, lifetime, now, ids=None, refresh=False, group=None):
    uid, secret = secrets.token_hex(16), secrets.token_urlsafe(32)
    row = ServiceToken(id=uid, name=name, secret_hash=token_hash(secret), created=now, expires=now + lifetime)
    if ids is not None:
        row.id = _scoped_id(row.secret_hash, ids, refresh, group)
        saved = {'host_ids': ids}
        if group:
            saved['group_id'] = group
        session.add(Setting(key=_SCOPE + row.id, value=saved))
    session.add(row)
    return row, f'mpst_{row.id}.{secret}'


def issue(session, body, actor):
    ids = body.host_ids
    if ids is None and 'host_ids' in body.model_fields_set:
        raise ValueError('Omit host_ids for fleet access or select enabled servers.')
    if ids is not None:
        if len(set(ids)) != len(ids) or any(not 1 <= len(i) <= 36 for i in ids):
            raise ValueError('Select distinct server IDs.')
        ids = sorted(ids)
        found = session.scalars(select(Host.id).where(Host.id.in_(ids), Host.enabled.is_(True), Host.deleted_at == 0))
        if sorted(found) != ids:
            raise ValueError('Only enabled servers can be selected.')
    if 'group_id' in body.model_fields_set and (not body.group_id or not ids or _members(session, ids, body.group_id) != ids):
        raise ValueError('Select enabled servers that currently belong to the chosen asset group.')
    if body.allow_refresh and ids is None:
        raise ValueError('Refresh requires an explicit server selection.')
    row, token = _create(session, body.name, body.expires_in_seconds, time.time(), ids, body.allow_refresh, body.group_id)
    audit(session, 'service token created', f'{row.id} by {actor}')
    return {**public(row), 'token': token, 'scope': scope(ids, body.allow_refresh, body.group_id)}


def rotate(session, token_id, body, actor):
    """Replace a usable token with a successor of the same name and scope.

    Returns (status, result): 404 for an unknown or malformed ID, 409 when the token is
    revoked, expired or already rotated, else 201 with the one-time successor secret. The
    predecessor change is conditional on it being unrotated and usable, so concurrent
    rotations or a concurrent revocation can never yield two successors or revive it."""
    if not _ID.fullmatch(token_id):
        return 404, None
    now = time.time()
    deadline = now + body.overlap_seconds
    changed = session.execute(update(ServiceToken).where(
        ServiceToken.id == token_id, ServiceToken.revoked.is_(None), ServiceToken.expires > now
    ).values(revoked=case((ServiceToken.expires < deadline, ServiceToken.expires), else_=deadline))
        .execution_options(synchronize_session=False)).rowcount
    old = session.get(ServiceToken, token_id)
    if changed != 1:
        return (404 if old is None else 409), None
    session.refresh(old)
    ids = selection(session, token_id)
    if ids == []:
        return 409, None
    group = None
    if ids:
        saved = session.get(Setting, _SCOPE + token_id).value
        ids = _selection(old, saved)
        group = saved.get('group_id')
    row, token = _create(session, old.name, body.expires_in_seconds, now, ids, old.id.startswith('r'), group)
    audit(session, 'service token rotated', f'{token_id} -> {row.id} by {actor}')
    return 201, {**public(row), 'token': token, 'scope': scope(ids, old.id.startswith('r'), group), 'replaces': public(old)}


def list_tokens(session, limit, offset):
    rows = session.execute(select(ServiceToken, Setting.value).outerjoin(
        Setting, Setting.key == _SCOPE + ServiceToken.id).order_by(
        ServiceToken.created.desc(), ServiceToken.id).offset(offset).limit(limit))
    return [public(row) | {'scope': scope(_selection(row, ids), row.id.startswith('r'),
                                         ids.get('group_id') if isinstance(ids, dict) else None)} for row, ids in rows]


def revoke(session, token_id, actor):
    if not _ID.fullmatch(token_id):
        return None
    # A scheduled revocation from a rotation can be brought forward, never postponed.
    now = time.time()
    result = session.execute(update(ServiceToken).where(
        ServiceToken.id == token_id, or_(ServiceToken.revoked.is_(None), ServiceToken.revoked > now)
    ).values(revoked=now).execution_options(synchronize_session=False))
    if result.rowcount == 1:
        audit(session, 'service token revoked', f'{token_id} by {actor}')
    row = session.get(ServiceToken, token_id)
    if row is not None:
        session.refresh(row)
    return public(row) if row else None


def has_bearer(headers):
    return any(value.split(None, 1)[0].lower() == 'bearer'
               for value in headers.getlist('authorization') if value.strip())


def refresh_allowed(session, token_id, host_id):
    if not isinstance(token_id, str) or not token_id.startswith('r') or not _ID.fullmatch(token_id):
        return False
    usable = session.scalar(select(ServiceToken.id).where(ServiceToken.id == token_id, *_usable(time.time())))
    return bool(usable and host_id in selection(session, token_id))


def may_dispatch(request):
    if request.method == 'POST':
        return bool(REFRESH_PATH.fullmatch(request.url.path))
    return request.method == 'GET' and any(path.fullmatch(request.url.path) for path in READ_PATHS)


def denied_route():
    with Session() as session:
        audit(session, 'service token denied', 'route outside service token scope')
        session.commit()


def identify(session, headers):
    values = headers.getlist('authorization')
    parts = values[0].split() if len(values) == 1 else []
    match = _TOKEN.fullmatch(parts[1]) if len(parts) == 2 and parts[0].lower() == 'bearer' else None
    row = session.get(ServiceToken, match[1]) if match else None
    supplied_hash = token_hash(match[2]) if match else _DUMMY_HASH
    matched = secrets.compare_digest(row.secret_hash if row else _DUMMY_HASH, supplied_hash)
    now = time.time()
    if not (row and matched and (row.revoked is None or row.revoked > now) and row.expires > now):
        audit(session, 'service token rejected', 'invalid, expired or revoked credential')
        session.commit()
        return None
    return row.id


def record_use(session, token_id, route_path):
    # Recheck expiry and revocation at the write. A concurrent revocation that
    # wins the update cannot be overwritten by this request.
    now = time.time()
    used = case((or_(ServiceToken.last_used.is_(None), ServiceToken.last_used < now), now),
                else_=ServiceToken.last_used)
    changed = session.execute(update(ServiceToken).where(
        ServiceToken.id == token_id, *_usable(now)
    ).values(last_used=used)).rowcount
    if changed == 1:
        method = 'POST' if route_path == REFRESH_ROUTE else 'GET'
        audit(session, 'service token used', f'{token_id} {method} {route_path}')
        session.commit()
        return True
    audit(session, 'service token rejected', 'invalid, expired or revoked credential')
    session.commit()
    return False
