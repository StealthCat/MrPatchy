"""Display-only controller serving eligibility for deployment health (#1972, part of #451).

Evaluates each retained controller self-report (``controller_registry``) through the pure membership
contract (``controller_membership``) and reports one of these states with a fixed reason:

* ``eligible`` — fresh heartbeat, same version, membership protocol and schema fingerprint as the
  instance answering the request.
* ``stale`` — heartbeat expired or from the future (clock skew is not health).
* ``stopped`` — the controller reported a graceful stop.
* ``incompatible`` — version, protocol or schema differs from the answering instance.
* ``identity_collision`` — more than one stored record claims the same controller identity.
* ``invalid`` — malformed or missing evidence; never treated as eligible or healthy.
* ``missing`` — listed in ``MRPATCHY_EXPECTED_CONTROLLER_IDS`` but not registered.

Nothing here promotes, demotes, fences or routes a controller. Desired/observed serving roles are not
stored yet, so the membership record carries fixed placeholder role fields and only freshness and
compatibility are evaluated. Reasons are fixed text; reported values other than the identity, version and
heartbeat are never copied.
"""
import hashlib
import math
import re
import time

from sqlalchemy import select

from . import controller_membership as membership
from . import controller_registry as registry
from .db import Base, Session, Setting
from .worker_registry import FRESH_SECONDS, source_version

# Version of the membership evidence carried in a controller self-report. Increment when the meaning of the
# evidence fields changes so older and newer controllers are reported as incompatible rather than eligible.
PROTOCOL = 1
LIST_LIMIT = 50
STATES = ('eligible', 'stale', 'stopped', 'incompatible', 'identity_collision', 'invalid', 'missing')
NOTICE = ('Display only. No controller is promoted, demoted, fenced or routed from this result, and serving '
          'roles, leadership and load-balancer membership are not assessed. Several instances on one host are '
          'not host redundancy.')
REASONS = {
    'eligible': 'Fresh heartbeat with the same version, membership protocol and schema as the instance answering this page.',
    'stale': 'Heartbeat expired or is dated in the future, so serving eligibility cannot be established.',
    'stopped': 'Controller reported a graceful stop; it is not eligible to serve.',
    'version': 'Reported version differs from the instance answering this page.',
    'protocol': 'Reported membership protocol differs from the instance answering this page.',
    'schema': 'Reported database schema fingerprint differs from the instance answering this page.',
    'identity_collision': 'More than one stored registration claims this controller identity, so none of them is eligible.',
    'invalid': 'Registration evidence is missing or malformed, so this controller is not eligible.',
    'legacy': 'Registration predates membership evidence (protocol and schema were not reported); restart the controller on this version.',
    'missing': 'Expected controller has no registration, so it is not eligible.',
}

def schema_fingerprint():
    """Stable integer fingerprint of the shared ORM tables, columns and types this code expects.

    Recomputed per call (a few hundred columns) so no process-local cache is introduced.
    """
    parts = sorted(f'{table.name}.{column.name}:{column.type.__class__.__name__}'
                   for table in Base.metadata.tables.values() for column in table.columns)
    return int(hashlib.sha256('\n'.join(parts).encode()).hexdigest()[:12], 16)


def evidence():
    """Fields a controller adds to its self-report so peers can evaluate it."""
    return {'protocol': PROTOCOL, 'schema': schema_fingerprint()}


def _number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0 else None


def _member(data):
    """Map a stored self-report to a membership record, or ``None`` when evidence is malformed."""
    started, heartbeat = _number(data.get('started')), _number(data.get('heartbeat'))
    if started is None or heartbeat is None:
        return None
    member = {
        'id': data.get('id'), 'boot': int(started), 'domain': 'undeclared', 'version': data.get('version'),
        'protocol': data.get('protocol'), 'schema': data.get('schema'), 'heartbeat': heartbeat,
        # Roles are not stored yet (#451 later slices); fixed placeholders satisfy the record shape only.
        'desired': 'standby', 'observed': 'standby', 'ready': False,
    }
    return member if membership.member_valid(member) else None


def evaluate(data, now, deployment, duplicated=False):
    """Classify one stored registration value. Returns ``(state, reason_key)``."""
    if not isinstance(data, dict) or not isinstance(data.get('id'), str) or not re.fullmatch(registry.IDENTITY, data['id']):
        return 'invalid', 'invalid'
    if duplicated:
        return 'identity_collision', 'identity_collision'
    if data.get('state') == 'stopped':
        return 'stopped', 'stopped'
    heartbeat = _number(data.get('heartbeat'))
    if heartbeat is None:
        return 'invalid', 'invalid'
    if not 0 <= now - heartbeat <= FRESH_SECONDS:
        return 'stale', 'stale'
    version = data.get('version')
    if isinstance(version, str) and membership._version(version) is not None and version != deployment['version']:
        return 'incompatible', 'version'
    if data.get('protocol') is None and data.get('schema') is None and membership._version(version) is not None:
        return 'invalid', 'legacy'
    member = _member(data)
    if member is None or data.get('state') != 'reporting':
        return 'invalid', 'invalid'
    if not membership.is_fresh(member, now, FRESH_SECONDS):
        return 'stale', 'stale'
    if member['protocol'] != deployment['protocol']:
        return 'incompatible', 'protocol'
    if not membership.compatible(deployment, member):
        return 'incompatible', 'schema'
    return 'eligible', 'eligible'


def _scan(s):
    rows = list(s.scalars(select(Setting).where(Setting.key.startswith(registry.PREFIX))
                          .order_by(Setting.key).limit(registry.SCAN_LIMIT + 1)))
    return rows[:registry.SCAN_LIMIT], len(rows) > registry.SCAN_LIMIT


def summary(now=None):
    now = time.time() if now is None else now
    deployment = {'version': source_version(), **evidence()}
    with Session() as s:
        rows, truncated = _scan(s)
        # Expected identities are always read so they cannot fall outside a truncated scan.
        seen = {row.key for row in rows}
        for identity in registry._expected_identities():
            row = s.get(Setting, registry.record_key(identity))
            if row is not None and row.key not in seen:
                seen.add(row.key)
                rows.append(row)
        values = [(row.key, row.value if isinstance(row.value, dict) else {}) for row in rows]
    claims = {}
    for _, data in values:
        if isinstance(data.get('id'), str):
            claims[data['id']] = claims.get(data['id'], 0) + 1
    items = []
    for key, data in values:
        identity = data.get('id') if isinstance(data.get('id'), str) and re.fullmatch(registry.IDENTITY, data['id']) else None
        if identity is not None and key != registry.record_key(identity) and claims.get(identity, 0) < 2:
            state, reason = 'invalid', 'invalid'  # record stored under another identity's key
        else:
            state, reason = evaluate(data, now, deployment, duplicated=identity is not None and claims[identity] > 1)
        heartbeat = _number(data.get('heartbeat'))
        items.append({'id': identity or key[len(registry.PREFIX):], 'state': state, 'reason': REASONS[reason],
                      'incompatibility': reason if reason in ('version', 'protocol', 'schema') else None,
                      'heartbeat': heartbeat, 'age_seconds': max(0, now - heartbeat) if heartbeat is not None else None})
    expected, error = registry.expected_controllers(now)
    present = [{'id': item['id']} for item in items]
    for identity in (membership.missing_expected([row['id'] for row in expected], present) or []) if not error else []:
        items.append({'id': identity, 'state': 'missing', 'reason': REASONS['missing'], 'incompatibility': None,
                      'heartbeat': None, 'age_seconds': None})
    counts = {name: 0 for name in STATES}
    for item in items:
        counts[item['state']] += 1
    # Eligible first, then newest report; missing and undated evidence last.
    items.sort(key=lambda item: (item['state'] != 'eligible', -(item['heartbeat'] or -1), item['id']))
    return {'items': items[:LIST_LIMIT], 'more': len(items) > LIST_LIMIT, 'truncated': truncated, 'counts': counts,
            'eligible': counts['eligible'], 'fresh_seconds': FRESH_SECONDS, 'protocol': PROTOCOL,
            'expectation_error': error, 'display_only': True, 'notice': NOTICE}
