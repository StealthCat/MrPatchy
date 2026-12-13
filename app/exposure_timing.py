"""Bounded read-only projection of advisory version-resolution times for administrators."""
import hashlib
import json
import time

from fastapi import HTTPException
from sqlalchemy import select

from . import exposure_fix_times as times, fleet_queries, reboot_status
from .advisories import ExposureHistory as Exposure
from .db import Host, config

MAX_COHORT = 50000
DAY = 86400
FRESHNESS = 7 * DAY
BUCKETS = ('fixed', 'resolved_after_reopen', 'resolved_not_listed', 'open', 'stale', 'invalid')


def report(s, days, bucket='', offset=0, limit=50, as_of=None, revision=''):
    current = time.time()
    end = current if as_of is None else as_of
    if bucket and bucket not in BUCKETS:
        raise HTTPException(400, 'Unknown exposure classification')
    if not current-3600 <= end <= current or bool(revision) != (as_of is not None):
        raise HTTPException(409, 'Refresh the report before continuing')
    start = end-days*DAY
    # Only classification fields enter the aggregate. Never silently sample a denominator.
    query = (select(Exposure.id, Exposure.host_id, Exposure.first_affected_at, Exposure.last_observed_at,
                    Exposure.resolved_at, Exposure.resolved_status, Exposure.reopened)
             .join(Host, Host.id == Exposure.host_id)
             .where(Host.deleted_at == 0, Host.enabled.is_(True),
                    Exposure.first_affected_at >= start, Exposure.first_affected_at < end)
             .order_by(Exposure.first_affected_at, Exposure.id).limit(MAX_COHORT+1))
    rows = [dict(row) for row in s.execute(query).mappings()]
    if len(rows) > MAX_COHORT:
        raise HTTPException(422, 'More than 50,000 exposures in this window. Choose fewer days.')
    token = hashlib.sha256(f'v1/{days}/{end}'.encode())
    selected = []
    for row in rows:
        token.update(json.dumps(row, sort_keys=True, separators=(',', ':')).encode())
        category, duration = times._classify(row, start, end, end, FRESHNESS)
        if not bucket or category == bucket:
            selected.append((row['id'], category, duration))
    if revision and revision != token.hexdigest():
        raise HTTPException(409, 'Exposure history changed. Refresh the report.')
    summary = times.summarize(rows, start, end, end, FRESHNESS)
    page = selected[offset:offset+limit]
    details = {}
    if page:
        fresh = fleet_queries.fresh_condition(s, current, current-fleet_queries.freshness_window(config(s)))
        detail = (select(Exposure.id, Exposure.host_id, Host.name, Exposure.advisory_id, Exposure.package,
                         Exposure.first_affected_at, Exposure.first_affected_version, Exposure.last_observed_at,
                         Exposure.resolved_at, Exposure.resolved_version, Exposure.resolved_status,
                         Exposure.reopened, Host.inventory['reboot'].label('reboot'),
                         Host.inventory['collected'].as_float().label('collected'), fresh.label('fresh'))
                  .join(Host, Host.id == Exposure.host_id)
                  .where(Host.deleted_at == 0, Host.enabled.is_(True), Exposure.id.in_([x[0] for x in page])))
        for row in s.execute(detail).mappings():
            item = dict(row)
            reboot = reboot_status.evaluate({'reboot': item.pop('reboot'), 'collected': item.pop('collected')})
            item['reboot_observed'] = reboot['observed']
            item['reboot_state'] = reboot['state'] if item.pop('fresh') else 'unknown'
            details[item['id']] = item
        if len(details) != len(page):
            raise HTTPException(409, 'Membership changed. Refresh the report.')
    return {**summary, 'revision': token.hexdigest(), 'definition_version': 1,
            'bucket': bucket, 'offset': offset, 'limit': limit, 'matching_rows': len(selected),
            'servers_in_window': len({row['host_id'] for row in rows}),
            'reboot_coverage': reboot_status.GAP, 'inventory_checked_at': current,
            'items': [dict(details[key], category=category, duration_seconds=duration)
                      for key, category, duration in page]}
