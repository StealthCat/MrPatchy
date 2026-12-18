"""Latest explicit fwupd snapshot per active enrollment. No remote I/O."""
import hashlib
import json
import time
import threading
from collections import Counter

from sqlalchemy import delete, select
from sqlalchemy.orm import load_only

from .db import FirmwareObservation, Host, HostFirmware, Session, Setting, audit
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


def _changes(previous, devices):
    """Compare observations within one enrollment. Never join across device IDs."""
    changes = []
    for device in devices:
        key = device['device_id']
        prior = previous.get(key)
        change = {'device_id': key}
        if prior is None:
            change['kind'] = 'new_id'
        elif (set(prior.get('guids') or []) != set(device.get('guids') or [])
              or set(prior.get('protocols') or []) != set(device.get('protocols') or [])
              or any(prior.get(k) != device.get(k) for k in ('plugin', 'parent_id', 'vendor'))):
            change['kind'] = 'identity_changed'
        elif prior.get('version_format') != device.get('version_format'):
            change['kind'] = 'version_uncertain'
        elif prior.get('version') != device.get('version'):
            if (not device.get('guids') or not device.get('plugin') or not prior.get('version')
                    or not device.get('version') or device.get('version_format') in (None, '', 'unknown')):
                change['kind'] = 'version_uncertain'
            else:
                change.update(kind='version_changed', before=prior['version'], after=device['version'])
        else:
            continue
        changes.append(change)
    return changes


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
    old = (row.evidence or {}).get('classification', {}).get('devices', [])
    previous = {d['device_id']: d for d in old}
    missing = reconcile_disconnected(set(previous), devices)
    snapshot = {**result, 'missing_since_previous': sorted(missing)}
    if previous:
        snapshot['comparison'] = {'observed_at': row.collected, 'changes': _changes(previous, devices)}
    if len(json.dumps(snapshot).encode()) > MAX_BYTES:
        row.outcome = 'output_limit'
        return
    row.evidence = snapshot
    row.collected = result['observed_at']
    row.summary = {'devices': len(ids), 'statuses': dict(Counter(d['status'] for d in devices)),
                   'missing_since_previous': len(missing)}
    if previous:
        row.summary['changes'] = dict(Counter(c['kind'] for c in snapshot['comparison']['changes']))
    if collection['updates'] != 'ok':
        row.outcome = 'updates_' + collection['updates']


def record_attempt(session, host, result, started):
    """Serialize under the same host lock as the latest snapshot. Failed attempts own no evidence."""
    row = record(session, host, result, started)
    if row is None:
        return
    obs = FirmwareObservation
    accepted = row.outcome == 'ok' or row.outcome.startswith('updates_')
    if accepted:
        setting = session.get(Setting, assignment_key(host))
        if setting and isinstance(setting.value, dict):
            data = setting.value
            saved = data.get('devices')
            if isinstance(saved, dict) and saved:
                present = {device_identity(d) for d in row.evidence['classification']['devices']
                           if d.get('status') != 'disconnected'} if data.get('scope') == row.scope else set()
                retained = {k: v for k, v in saved.items() if k in present}
                if retained != saved:
                    setting.value = {**data, 'devices': retained, 'updated': time.time_ns()}
                    audit(session, 'firmware classes invalidated', json.dumps({
                        'host_id': host.id, 'count': len(saved) - len(retained), 'scope': row.scope}))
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
    from . import firmware_notifications
    firmware_notifications.record_safely(session, host, row)


def _device_matches(snapshot, term):
    changes = {c['device_id']: c for c in snapshot.get('comparison', {}).get('changes', [])}
    for device in snapshot['classification']['devices']:
        key = device['device_id']
        change = changes.get(key, {})
        fields = [device.get(k) for k in ('device_id', 'name', 'vendor', 'version', 'staged_version')]
        if any(term in value.casefold() for value in [*fields, change.get('before')] if isinstance(value, str)):
            yield {'device_id': key, 'name': device.get('name'), 'vendor': device.get('vendor'),
                   'version': device.get('version'), 'staged_version': device.get('staged_version'),
                   'before': change.get('before'), 'change': change.get('kind'), 'status': device['status']}
    for key in snapshot.get('missing_since_previous', []):
        if term in key.casefold():
            yield {'device_id': key, 'status': 'missing_since_previous'}


def history(session, host, observation_id=None, search=''):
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
    if search:
        items = []
        without_evidence = 0
        for row in session.scalars(query):
            snapshot = row.evidence
            if not snapshot:
                without_evidence += 1
                continue
            matches = list(_device_matches(snapshot, search.casefold()))
            if matches:
                items.append({**describe(host, row, now), 'id': row.id,
                              'matches': matches[:20], 'omitted': max(0, len(matches) - 20)})
        return {'limit': HISTORY_LIMIT, 'items': items, 'without_evidence': without_evidence}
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


DAILY_INTERVAL = 86400
_daily_slot = threading.BoundedSemaphore(1)


def daily_key(host_id):
    return 'firmware-daily:' + host_id


def enabled(host, value):
    return isinstance(value, dict) and value.get('enabled') is True and value.get('scope') == scope(host)


def daily_check(host_id):
    """Only after a successful full poll, with host lock and lifecycle guard held."""
    from . import firmware_collection, host_lifecycle, operations, ssh
    if not _daily_slot.acquire(False):
        return
    try:
        started = time.time()
        with Session() as s:
            setting = s.get(Setting, daily_key(host_id))
            if not setting:
                return
            host = s.get(Host, host_id)
            if (not host_lifecycle.active(host) or not enabled(host, setting.value)
                    or host.state != 'online' or not host.baseline or host.integrity
                    or operations.host_quarantined(s, host_id)):
                return
            key = scope(host)
            last = s.scalar(select(HostFirmware.attempted).where(
                HostFirmware.host_id == host_id, HostFirmware.scope == key))
            if last is not None and started - last < DAILY_INTERVAL:
                return
            s.expunge(host)
        try:
            raw = ssh.call(host, dict(firmware_collection.PASSIVE_REQUEST), timeout=firmware_collection.TIMEOUT,
                           lifecycle_blocking=False)
            result = firmware_collection.summarize(raw)
        except (host_lifecycle.Busy, host_lifecycle.Inactive):
            return
        except Exception:
            result = None
        with Session() as s:
            host = s.get(Host, host_id, with_for_update=True)
            setting = s.get(Setting, daily_key(host_id))
            if (not host_lifecycle.active(host) or scope(host) != key or not setting
                    or not enabled(host, setting.value) or operations.host_quarantined(s, host_id)):
                return
            record_attempt(s, host, result, started)
            audit(s, 'daily firmware snapshot', host_id + ' ' + s.get(HostFirmware, host_id).outcome)
            s.commit()
    finally:
        _daily_slot.release()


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
    settings = dict(session.execute(select(Setting.key, Setting.value).where(
        Setting.key.in_([daily_key(h.id) for h, _ in rows[:limit]]))).all())
    return {'items': [{**describe(h, r, now), 'scope': scope(h),
                       'daily': enabled(h, settings.get(daily_key(h.id)))}
                      for h, r in rows[:limit]], 'more': len(rows) > limit}


def review_context(host, row, layers, revision, now):
    """Bind a read-only preview to one enrollment, saved device list and policy revision."""
    if layers is None or describe(host, row, now)['stale'] or not isinstance(row.evidence, dict):
        return None
    classification = row.evidence.get('classification')
    devices = classification.get('devices') if isinstance(classification, dict) else None
    if not isinstance(devices, list) or not devices:
        return None
    ids = set()
    for device in devices:
        key = device.get('device_id') if isinstance(device, dict) else None
        if not isinstance(key, str) or not key.strip() or key in ids or device.get('malformed'):
            return None
        ids.add(key)
    classes = sorted({layer['device_class'] for layer in layers
                      if 'device_class' in layer and layer.get('host_id', host.id) == host.id})
    binding = [row.scope, float(row.collected).hex(), devices, revision, layers]
    token = hashlib.sha256(json.dumps(binding, sort_keys=True).encode()).hexdigest()
    return {'token': token, 'classes': classes}


def assignment_key(host):
    return 'firmware-classes:' + host.id


def device_identity(device):
    """The same stable fields used for history, excluding firmware versions."""
    guids = device.get('guids')
    protocols = device.get('protocols') or []
    if (not isinstance(guids, list) or not guids or not isinstance(protocols, list)
            or not all(isinstance(v, str) and v.strip() for v in guids + protocols)
            or not isinstance(device.get('plugin'), str) or not device['plugin'].strip()):
        return None
    values = [device.get(k) for k in ('device_id', 'plugin', 'parent_id', 'vendor')]
    return hashlib.sha256(json.dumps([values, sorted(guids), sorted(protocols)]).encode()).hexdigest()


def assignment_context(session, host, row, layers, revision, now):
    context = review_context(host, row, layers, revision, now)
    if not context or not context['classes']:
        return context
    setting = session.get(Setting, assignment_key(host))
    data = setting.value if setting else None
    saved = {}
    if isinstance(data, dict) and data.get('scope') == row.scope and isinstance(data.get('devices'), dict):
        saved = data['devices']
    assignments = []
    for device in row.evidence['classification']['devices']:
        identity = device_identity(device)
        value = saved.get(identity) if identity else None
        assignments.append({'eligible': bool(identity) and device.get('status') != 'disconnected',
                            'device_class': value if value in context['classes'] else None})
    token = hashlib.sha256(json.dumps([context['token'], data], sort_keys=True).encode()).hexdigest()
    return {**context, 'token': token, 'assignments': assignments}


def snapshot(session, host):
    row = session.get(HostFirmware, host.id)
    info = describe(host, row, time.time())
    result = {**info, 'evidence': row.evidence if info['collected'] else None}
    if not info['stale']:
        from . import firmware_policy_store as store
        try:
            layers = store.load(session)
            result['policy_review'] = assignment_context(session, host, row, layers, store.revision(session), time.time())
        except ValueError:
            result['policy_review'] = None
    return result


def compliance_fleet(session):
    """Fold bounded pages within one fresh, repeatable transaction and one evaluation time."""
    from . import firmware_compliance as compliance

    if session.in_transaction():
        raise ValueError('Use a fresh session for the fleet snapshot.')
    dialect = session.get_bind().dialect.name
    if dialect == 'sqlite':
        connection = session.connection()
        if not connection.connection.driver_connection.in_transaction:
            connection.exec_driver_sql('BEGIN')
    elif dialect in ('mysql', 'mariadb'):
        session.connection(execution_options={'isolation_level': 'REPEATABLE READ'})
    else:
        raise ValueError('A consistent firmware report requires SQLite or MySQL.')

    now = time.time()
    deadline = time.monotonic() + 30
    items, revisions = [], []
    result = compliance.fleet_report([], [])
    result.update(format='mrpatchy.firmware-compliance-fleet.v1', evaluated_at=now, items=items)
    coverage = result['coverage']
    while True:
        limit = min(20, compliance.MAX_HOSTS - len(items))
        if limit < 1:
            raise ValueError('The active fleet exceeds the firmware report size limit. Use page reports.')
        page = compliance_page(session, len(items), limit, evaluated_at=now)
        if time.monotonic() > deadline:
            raise ValueError('The fleet check exceeded 30 seconds. No partial report was generated.')
        if result.setdefault('policy_revision', page['policy_revision']) != page['policy_revision']:
            raise ValueError('Policy changed during the report. Check again.')
        revisions.append(page['page_revision'])
        items.extend(page['items'])
        for field in ('host_counts', 'device_counts'):
            for category, count in page[field].items():
                result[field][category] += count
        for key in ('expected', 'reported', 'malformed'):
            coverage[key] += page['coverage'][key]
        for key in ('missing', 'duplicates', 'unexpected'):
            coverage[key].extend(page['coverage'][key])
        if not page['complete']:
            result.update(complete=False, reason='coverage_gaps')
        if not page['more']:
            break
        if len(page['items']) != limit:
            raise ValueError('Firmware report page is incomplete. Check again.')
    result['fleet_revision'] = hashlib.sha256(json.dumps(revisions).encode()).hexdigest()
    return result


def compliance_page(session, offset, limit, *, evaluated_at=None):
    """One saved-inventory page. Never infer a class or carry stale devices into totals."""
    from . import firmware_compliance as compliance, firmware_policy_store as store
    now = time.time() if evaluated_at is None else evaluated_at
    revision = store.revision(session)
    try:
        layers = store.load(session)
    except ValueError:
        layers = None
    hosts = session.scalars(select(Host).where(Host.enabled.is_(True), Host.deleted_at == 0)
        .options(load_only(Host.id, Host.name, Host.lifecycle_revision, Host.address, Host.port, Host.fingerprint))
        .order_by(Host.name, Host.id).offset(offset).limit(limit + 1)).all()
    items, reports, bindings = [], [], []
    for host in hosts[:limit]:
        # Keep only a single snapshot in memory while building compact totals.
        row = session.get(HostFirmware, host.id)
        info = describe(host, row, now)
        item = {'host_id': host.id, 'name': host.name, 'collected': info['collected'],
                'category': 'stale_unknown', 'reason': None, 'device_counts': {}}
        items.append(item)
        if info['stale']:
            item['reason'] = 'snapshot_expired' if info['outcome'] == 'ok' else info['outcome']
            continue
        if layers is None:
            item['reason'] = 'invalid_policy'
            continue
        context = assignment_context(session, host, row, layers, revision, now)
        if not context or row.evidence.get('missing_since_previous'):
            item['reason'] = 'incomplete_inventory'
            continue
        bindings.append(context['token'])
        assignments = context.get('assignments', [])
        if any(not a['eligible'] or a['device_class'] is None for a in assignments):
            item['reason'] = 'device_class_review_required'
            continue
        collection = row.evidence['classification']
        policies, by_class = {}, {}
        for index, device in enumerate(collection['devices']):
            cls = assignments[index]['device_class'] if assignments else None
            if cls not in by_class:
                preview = store.preview(layers, host.id, cls, None, now)
                by_class[cls] = preview['effective'] if preview['layers_applied'] else None
            policies[device['device_id']] = by_class[cls]
        report = compliance.evaluate_host(host.id, collection, policies, now, observed_at=row.collected)
        if not report['devices']:
            item['reason'] = 'incomplete_inventory'
            continue
        item.update(category=report['category'], device_counts=report['device_counts'])
        reports.append({'host_id': host.id, 'category': report['category'],
                        'devices': [{'category': d['category']} for d in report['devices']]})
    result = compliance.fleet_report(reports, [h.id for h in hosts[:limit]])
    page = {**result, 'items': items, 'offset': offset, 'limit': limit, 'more': len(hosts) > limit,
            'policy_revision': revision, 'format': 'mrpatchy.firmware-compliance-page.v1'}
    # Bind the reviewed page to its enrollments without disclosing transport identity.
    binding = json.dumps([page, [scope(h) for h in hosts[:limit]], bindings], sort_keys=True)
    return {**page, 'evaluated_at': now, 'page_revision': hashlib.sha256(binding.encode()).hexdigest()}
