"""Bounded read-only projection of advisory version-resolution times for administrators."""
import hashlib
import json
import re
import time

from fastapi import HTTPException
from sqlalchemy import case, func, select

from . import advisories, fleet_queries, reboot_status
from . import exposure_fix_times as times
from .advisories import ExposureHistory as Exposure
from .db import Host, config

MAX_COHORT = 50000
DAY = 86400
FRESHNESS = 7 * DAY
BUCKETS = ('fixed', 'resolved_after_reopen', 'resolved_not_listed', 'open', 'stale', 'invalid')


def installed_source(item, inventory, fresh):
    # Compare the advisory's source version across all installed architectures.
    # A binary version can include a rebuild suffix absent from its source version.
    if not fresh:
        return {'state': 'stale_inventory'}
    if not inventory or not isinstance(inventory, dict) or not inventory.get('status'):
        return {'state': 'inventory_unavailable'}
    if not item['resolved_version'] or item['resolved_status'] not in advisories.RESOLVED_STATUSES:
        return {'state': 'no_explicit_resolution'}
    if not item['reboot_observed'] or item['reboot_observed'] < item['resolved_at']:
        return {'state': 'inventory_predates_resolution'}
    versions = set()
    binaries = set()
    try:
        if inventory.get('package_manager') == 'rpm' or not item['ecosystem'] or (
                advisories.ecosystem(inventory.get('os', ''), inventory) != item['ecosystem']):
            return {'state': 'ecosystem_unverified'}
        for record in advisories.paragraphs(inventory['status']):
            status = record['Status'].split()
            if len(status) != 3:
                return {'state': 'inventory_unavailable'}
            if status[-1] in ('not-installed', 'config-files'):
                continue
            name, version = advisories.source_identity(record)
            if name != item['package']:
                continue
            identity = record['Package'], record['Architecture']
            if (not all(identity) or identity in binaries or status[1:] != ['ok', 'installed']
                    or not version or len(version) > 240 or any(c.isspace() for c in version)):
                return {'state': 'package_unverified'}
            binaries.add(identity)
            versions.add(version)
    except (ValueError, TypeError, KeyError, AttributeError):
        return {'state': 'inventory_unavailable'}
    if not versions:
        return {'state': 'source_not_observed'}
    if len(versions) > 1:
        return {'state': 'mixed_versions', 'binary_count': len(binaries)}
    version = versions.pop()
    if version != item['resolved_version']:
        return {'state': 'different_version', 'version': version, 'binary_count': len(binaries)}
    result = {'state': 'matches_resolution', 'version': version, 'binary_count': len(binaries),
              'reboot_marker': _reboot_marker(inventory, binaries)}
    releases = set()
    for name, _ in binaries:
        match = re.fullmatch(r'linux-image-(?:unsigned-)?([0-9][a-z0-9.+-]{0,63})', name)
        if match:
            releases.add(match[1])
    if releases:
        digest = inventory.get('kernel_release_digest')
        result['kernel_release'] = 'unknown'
        if isinstance(digest, str) and re.fullmatch('[0-9a-f]{64}', digest) and digest != '0' * 64:
            matches = any(hashlib.sha256(r.encode('ascii')).hexdigest() == digest for r in releases)
            result['kernel_release'] = 'name_matches' if matches else 'name_differs'
    return result


def _reboot_marker(inventory, binaries):
    # The marker names binary packages, not advisory source packages. A match
    # cannot establish which version requested the reboot or what is running.
    marker = reboot_status.evaluate(inventory)
    if marker['state'] != 'required':
        return 'no_marker' if marker['state'] == 'not_required' else 'unknown'
    if not marker['packages']:
        return 'incomplete'
    requested = set(marker['packages'])
    for name, arch in binaries:
        if name in requested or f'{name}:{arch}' in requested:
            return 'binary_listed'
    return 'incomplete' if marker['packages_truncated'] else 'no_match'


def report(s, days, bucket='', offset=0, limit=50, as_of=None, revision='', inspect_id=''):
    current = time.time()
    end = current if as_of is None else as_of
    if bucket and bucket not in BUCKETS:
        raise HTTPException(400, 'Unknown exposure classification')
    if not current-3600 <= end <= current or bool(revision) != (as_of is not None):
        raise HTTPException(409, 'Refresh the report before continuing')
    start = end-days*DAY
    # Only classification fields enter the aggregate. Never silently sample a denominator.
    fields = (Exposure.id, Exposure.host_id, Exposure.first_affected_at, Exposure.last_observed_at,
              Exposure.resolved_at, Exposure.resolved_status, Exposure.reopened, Exposure.ecosystem,
              Exposure.advisory_id, Exposure.package, Exposure.first_affected_version, Exposure.resolved_version)
    query = (select(*fields)
             .join(Host, Host.id == Exposure.host_id)
             .where(Host.deleted_at == 0, Host.enabled.is_(True),
                    Exposure.first_affected_at >= start, Exposure.first_affected_at < end)
             .order_by(Exposure.first_affected_at, Exposure.id).limit(MAX_COHORT+1))
    token = hashlib.sha256(f'v2/{days}/{end}'.encode())
    rows, selected, expected = [], [], {}

    def fingerprint(row):
        return hashlib.sha256(json.dumps([row[f.key] for f in fields], separators=(',', ':')).encode()).digest()

    with s.execute(query.execution_options(yield_per=500)) as stream:
        for row in stream.mappings():
            if len(rows) == MAX_COHORT:
                raise HTTPException(422, 'More than 50,000 exposures in this window. Choose fewer days.')
            digest = fingerprint(row)
            token.update(digest)
            rows.append({f.key: row[f.key] for f in fields[:7]})
            category, duration = times._classify(rows[-1], start, end, end, FRESHNESS)
            if not bucket or category == bucket:
                if offset <= len(selected) < offset+limit:
                    expected[row['id']] = digest
                selected.append((row['id'], category, duration))
    if revision and revision != token.hexdigest():
        raise HTTPException(409, 'Exposure history changed. Refresh the report.')
    summary = times.summarize(rows, start, end, end, FRESHNESS)
    page = selected[offset:offset+limit]
    if inspect_id and not any(key == inspect_id and category in ('fixed', 'resolved_after_reopen')
                              for key, category, _ in page):
        raise HTTPException(409, 'Select an explicitly resolved exposure on this page')
    # The exposure cohort is pinned across pages. Inventory is evaluated again
    # for each request, including exports and pages with no matching rows.
    fresh_after = current - fleet_queries.freshness_window(config(s))
    details = {}
    if page:
        fresh = fleet_queries.fresh_condition(s, current, fresh_after)
        extra = []
        if inspect_id:
            extra.extend([Host.fingerprint, Host.lifecycle_revision])
            extra.append(case(((Exposure.id == inspect_id) & (func.length(Host.inventory) <= 16*1024*1024),
                               Host.inventory)).label('evidence'))
        detail = (select(*fields, Host.name, *extra, Host.inventory['reboot'].label('reboot'),
                         Host.inventory['collected'].as_float().label('collected'), fresh.label('fresh'))
                  .join(Host, Host.id == Exposure.host_id)
                  .where(Host.deleted_at == 0, Host.enabled.is_(True), Exposure.id.in_([x[0] for x in page])))
        for row in s.execute(detail).mappings():
            if fingerprint(row) != expected.get(row['id']):
                raise HTTPException(409, 'Exposure evidence changed. Refresh the report.')
            item = dict(row)
            reboot = reboot_status.evaluate({'reboot': item.pop('reboot'), 'collected': item.pop('collected')})
            item['reboot_observed'] = reboot['observed']
            available = item.pop('fresh')
            item['reboot_state'] = reboot['state'] if available else 'unknown'
            evidence = item.pop('evidence', None)
            if inspect_id:
                identity = item.pop('fingerprint'), item.pop('lifecycle_revision')
                if item['id'] == inspect_id:
                    from . import boot_observations
                    item['installed_source'] = installed_source(item, evidence, available)
                    if item['installed_source']['state'] == 'matches_resolution':
                        item['boot_change'] = boot_observations.transition(s, item, evidence, identity, current)
            details[item['id']] = item
        if len(details) != len(page):
            raise HTTPException(409, 'Membership changed. Refresh the report.')
    return {**summary, 'revision': token.hexdigest(), 'definition_version': 2,
            'bucket': bucket, 'offset': offset, 'limit': limit, 'matching_rows': len(selected),
            'servers_in_window': len({row['host_id'] for row in rows}),
            'reboot_coverage': reboot_status.GAP, 'inventory_checked_at': current,
            'inventory_fresh_after': fresh_after,
            'items': [dict(details[key], category=category, duration_seconds=duration)
                      for key, category, duration in page]}
