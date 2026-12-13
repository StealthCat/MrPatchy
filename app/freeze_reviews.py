"""Admin-reviewed exceptions for a single server, operation and active freeze."""
import json
import math
import time
import uuid

from . import freeze_exceptions as rules, freezes
from .db import Setting, audit

KEY = 'freeze:reviews'
LIMIT = 100


def records(s):
    row = s.get(Setting, KEY)
    if not row:
        return []
    items = row.value.get('records') if isinstance(row.value, dict) else None
    if (not isinstance(items, list) or len(items) > LIMIT or not all(map(rules.verify, items))
            or len({r['id'] for r in items}) != len(items)):
        return None
    return items


def invalidate(s, actor):
    row = s.get(Setting, KEY)
    if row:
        audit(s, 'freeze exceptions cleared', json.dumps({'actor': actor, 'reason': 'Freeze calendar edited',
              'ids': [r['id'] for r in records(s) or []]}))
        s.delete(row)


def snapshot(s, now):
    active = freezes.in_force(s, now)
    items = records(s)
    return {'valid': active is not None and items is not None,
            'active': [dict(row, digest=rules.freeze_digest(row)) for row in active or []],
            'records': [dict(row, status=rules.status(row, now)) for row in items or []]}


def change(s, actor, body):
    now = round(time.time(), 3)
    view = snapshot(s, now)
    if not view['valid']:
        raise rules.StaleRecord('Cannot verify freeze policy or review records')
    items = records(s)
    active = {row['digest']: row for row in view['active']}
    if body.action == 'request':
        if body.digest not in active:
            raise rules.StaleRecord('Freeze changed or ended')
        freeze = active[body.digest].copy()
        del freeze['digest']
        expires = min(freeze['end'], now + body.minutes*60)
        record = rules.request_exception(uuid.uuid4().hex, freeze, [body.host_id], [body.operation],
                                         actor, body.note, now, math.floor(expires*1000)/1000)
        items = [r for r in items if rules.status(r, now) in ('pending', 'approved')]
        if len(items) >= LIMIT:
            raise rules.ExceptionRefused('At most 100 active requests are allowed')
        items.append(record)
    else:
        index = next((i for i, r in enumerate(items) if r['digest'] == body.digest), None)
        if index is None:
            raise rules.StaleRecord('Review changed or ended')
        original = items[index]
        if body.action == 'revoke':
            record = rules.revoke_exception(original, body.digest, actor, ['admin'], body.note, now)
        else:
            if original['freeze_digest'] not in active:
                raise rules.StaleRecord('Freeze changed or ended')
            record = rules.review_exception(original, body.digest, actor, ['admin'], body.action, body.note, now)
        items = list(items)
        items[index] = record
    s.merge(Setting(key=KEY, value={'records': items}))
    audit(s, 'freeze exception '+body.action, json.dumps(record, sort_keys=True))
    s.commit()


def dispatch(s, host_id, action, now, cache=None):
    cache = {} if cache is None else cache
    if '*freeze' not in cache:
        cache['*freeze'] = freezes.in_force(s, now)
    active = cache['*freeze']
    if not freezes.host_blocked(active, host_id):
        return False, []
    if not active:
        return True, []
    if '*reviews' not in cache:
        cache['*reviews'] = records(s) if s is not None else []
    result = rules.evaluate(active, cache['*reviews'], host_id, action.replace('-', '_'), now)
    return result['gate'] == 'blocked', [r['exception_id'] for r in result['excepted']]


def before_change(s, job):
    # End the read snapshot after potentially slow remote preflight. Never interrupt recovery.
    s.commit()
    s.expire_all()
    blocked, reviews = dispatch(s, job.host_id, job.action, time.time())
    if blocked:
        raise ValueError('Change freeze now blocks this operation. No changes submitted.')
    if reviews:
        audit(s, 'freeze exceptions confirmed', json.dumps({'job': job.id, 'server': job.host_id,
              'operation': job.action, 'exceptions': reviews}))
        s.commit()


def preview(s, host_id, rows, now):
    """Only shorten currently covered intervals until their last matching review expires."""
    if not rows:
        return rows, []
    active = [r for r in rows if r['start'] <= now < r['end']]
    result = rules.evaluate(active, records(s), host_id, 'patch', now)
    ends = {r['freeze_digest']: r['expires_at'] for r in result['excepted']}
    remaining = []
    for row in rows:
        start = ends.get(rules.freeze_digest(row), row['start'])
        if start < row['end']:
            remaining.append(dict(row, start=start))
    return remaining, result['excepted']
