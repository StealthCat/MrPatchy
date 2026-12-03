"""Named service credentials restricted to an explicit viewer GET allowlist."""
import re
import secrets
import time

from pydantic import BaseModel, Field
from sqlalchemy import Double, String, case, or_, select, update
from sqlalchemy.orm import Mapped, mapped_column
from starlette.routing import compile_path

from .db import Base, Session, audit
from .security import token_hash

MAX_LIFETIME = 90 * 86400
READ_ROUTES = frozenset({
    '/api/hosts',
    '/api/hosts/{host_id}/packages',
    '/api/hosts/{host_id}/spool-health',
})
READ_PATHS = tuple(compile_path(path)[0] for path in READ_ROUTES)
_TOKEN = re.compile(r'mpst_([a-f0-9]{32})\.([A-Za-z0-9_-]{43})')
_ID = re.compile(r'[a-f0-9]{32}')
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
    name: str = Field(min_length=1, max_length=80, pattern=r'^[^\x00-\x1f\x7f]+$')
    expires_in_seconds: int = Field(strict=True, ge=1, le=MAX_LIFETIME)


def public(row):
    return {key: getattr(row, key) for key in ('id', 'name', 'created', 'expires', 'last_used', 'revoked')}


def issue(session, body, actor):
    uid, secret = secrets.token_hex(16), secrets.token_urlsafe(32)
    now = time.time()
    row = ServiceToken(id=uid, name=body.name, secret_hash=token_hash(secret),
                       created=now, expires=now + body.expires_in_seconds)
    session.add(row)
    audit(session, 'service token created', f'{uid} by {actor}')
    return {**public(row), 'token': f'mpst_{uid}.{secret}'}


def list_tokens(session, limit, offset):
    rows = session.scalars(select(ServiceToken).order_by(
        ServiceToken.created.desc(), ServiceToken.id).offset(offset).limit(limit))
    return [public(row) for row in rows]


def revoke(session, token_id, actor):
    if not _ID.fullmatch(token_id):
        return None
    result = session.execute(update(ServiceToken).where(
        ServiceToken.id == token_id, ServiceToken.revoked.is_(None)
    ).values(revoked=time.time()).execution_options(synchronize_session=False))
    if result.rowcount == 1:
        audit(session, 'service token revoked', f'{token_id} by {actor}')
    row = session.get(ServiceToken, token_id)
    return public(row) if row else None


def has_bearer(headers):
    return any(value.split(None, 1)[0].lower() == 'bearer'
               for value in headers.getlist('authorization') if value.strip())


def may_dispatch(request):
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
    if not (row and matched and row.revoked is None and row.expires > now):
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
        ServiceToken.id == token_id, ServiceToken.revoked.is_(None), ServiceToken.expires > now
    ).values(last_used=used)).rowcount
    if changed == 1:
        audit(session, 'service token used', f'{token_id} GET {route_path}')
        session.commit()
        return True
    audit(session, 'service token rejected', 'invalid, expired or revoked credential')
    session.commit()
    return False
