"""Latest explicit fwupd snapshot per active enrollment. No remote I/O."""
import hashlib
import json
import time
from collections import Counter

from sqlalchemy import delete, select
from sqlalchemy.orm import load_only

from .db import FirmwareObservation, Host, HostFirmware
from .firmware_inventory import DEFAULT_MAX_AGE, reconcile_disconnected

MAX_BYTES = 2_000_000
HISTORY_LIMIT = 10


def scope(host):
    fields = [host.id, host.lifecycle_revision, host.fingerprint, host.address, host.port]
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def record(session, host, result, started):
    """Caller serializes per host. A failed attempt never replaces the last good evidence."""
    row = session.get(HostFirmware, host.id)
    key = scope(host)
    if row is None:
        row = HostFirmware(host_id=host.id)
        session.add(row)
    elif row.scope == key and row.attempted > started:
        return
    if row.scope != key:
        row.scope, row.evidence, row.summary, row.collected = key, None, {}, 0
    _apply(row, result, started)
    return row


def _apply(row, result, started):
    row.attempted = started
    row.outcome = 'transport_failed'
    if result is None:
        return
    collection = result['collection']
    row.outcome = collection['status']
    if row.outcome != 'ok':
        return
    devices = result['classification']['devices']
    ids = [d['device_id'] for d in devices]
    if not devices or not all(ids) or len(ids) != len(set(ids)) or any(d['malformed'] for d in devices):
        row.outcome = 'incomplete_inventory'
        return
    if len(json.dumps(result).encode()) > MAX_BYTES:
        row.outcome = 'output_limit'
        return
    old = (row.evidence or {}).get('classification', {}).get('devices', [])
    missing = reconcile_disconnected({d['device_id'] for d in old}, devices)
    row.evidence = {**result, 'missing_since_previous': sorted(missing)}
    row.collected = result['observed_at']
    row.summary = {'devices': len(ids), 'statuses': dict(Counter(d['status'] for d in devices)),
                   'missing_since_previous': len(missing)}
    if collection['updates'] != 'ok':
        row.outcome = 'updates_' + collection['updates']


def record_attempt(session, host, result, started):
    """Serialize under the same host lock as the latest snapshot. Failed attempts own no evidence."""
    row = record(session, host, result, started)
    if row is None:
        return
    obs = FirmwareObservation
    accepted = row.outcome == 'ok' or row.outcome.startswith('updates_')
    session.add(obs(host_id=host.id, scope=row.scope, attempted=started, outcome=row.outcome,
                    collected=row.collected if accepted else 0, summary=row.summary if accepted else {},
                    evidence=row.evidence if accepted else None))
    session.flush()
    cutoff = session.scalar(select(obs.id).where(obs.host_id == host.id)
                            .order_by(obs.id.desc()).offset(HISTORY_LIMIT).limit(1))
    expired = obs.scope != row.scope
    if cutoff is not None:
        expired = expired | (obs.id <= cutoff)
    session.execute(delete(obs).where(obs.host_id == host.id, expired))


def history(session, host, observation_id=None):
    obs = FirmwareObservation
    query = select(obs).where(obs.host_id == host.id, obs.scope == scope(host))
    now = time.time()
    if observation_id is not None:
        row = session.scalar(query.where(obs.id == observation_id))
        if row is None:
            return None
        return {**describe(host, row, now), 'id': row.id, 'evidence': row.evidence}
    query = query.options(load_only(obs.id, obs.scope, obs.attempted, obs.collected, obs.outcome,
                                    obs.summary)).order_by(obs.id.desc()).limit(HISTORY_LIMIT)
    return {'limit': HISTORY_LIMIT, 'items': [
        {**describe(host, row, now), 'id': row.id} for row in session.scalars(query)]}


def describe(host, row, now):
    base = {'host_id': host.id, 'name': host.name, 'outcome': 'not_collected',
            'attempted': None, 'collected': None, 'stale': True, 'summary': {}}
    if row is None or row.scope != scope(host):
        return base
    fresh = row.outcome == 'ok' and row.collected and 0 <= now - row.collected <= DEFAULT_MAX_AGE
    return {**base, 'attempted': row.attempted, 'outcome': row.outcome,
            'collected': row.collected or None, 'stale': not fresh, 'summary': row.summary}


def fleet(session, offset, limit):
    # Never load multi-megabyte device reports for the list.
    query = (select(Host, HostFirmware).outerjoin(HostFirmware, Host.id == HostFirmware.host_id)
             .where(Host.enabled.is_(True), Host.deleted_at == 0)
             .options(load_only(Host.id, Host.name, Host.lifecycle_revision, Host.address, Host.port, Host.fingerprint),
                      load_only(HostFirmware.scope, HostFirmware.attempted, HostFirmware.collected,
                                HostFirmware.outcome, HostFirmware.summary))
             .order_by(Host.name, Host.id).offset(offset).limit(limit + 1))
    rows = session.execute(query).all()
    now = time.time()
    return {'items': [describe(h, r, now) for h, r in rows[:limit]], 'more': len(rows) > limit}


def snapshot(session, host):
    row = session.get(HostFirmware, host.id)
    info = describe(host, row, time.time())
    return {**info, 'evidence': row.evidence if info['collected'] else None}
