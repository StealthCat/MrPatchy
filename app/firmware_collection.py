"""Read-only fwupd collection result for one server (#1959, part of #397).

The ``firmware-inventory`` bridge action reads devices, cached updates and
runtime metadata without a metadata refresh. This module validates that
untrusted target report and passes it to the pure
``firmware_inventory.classify_collection`` contract. Every collection failure keeps
its own status, and missing or empty output is never classified as current.
It performs no I/O, persistence, refresh, staging or installation.
"""
from __future__ import annotations

import json
import re
import time
from collections import Counter
from typing import Any

from . import firmware_inventory

def security_report(report, *, now=None):
    """Revalidate the fixed bridge projection without forwarding remote errors."""
    from . import firmware_hsi
    from target.bridge import firmware_security_fields
    if not isinstance(report, dict) or type(report.get('version')) is not int or report['version'] != 1:
        report = {}
    observed = report.get('observed_at')
    if type(observed) not in (int, float) or not 0 < observed < 2**53:
        observed = None
    data = {'tool_present': report.get('tool_present'), 'observed_at': observed,
            'permission_denied': report.get('permission_denied') is True}
    payload = report.get('payload')
    projected = None
    if report.get('failure') == 'timeout':
        data['error'] = 'The fwupd host security query timed out.'
    elif (report.get('tool_present') is True and type(report.get('exit_code')) is int
          and report['exit_code'] == 0 and 'failure' not in report and isinstance(payload, dict)
          and 'Error' not in payload):
        projected = firmware_security_fields(payload)
        data.update(exit_code=0, output=json.dumps(projected), fwupd_version=report.get('fwupd_version'),
                    hsi=report.get('hsi'))
    else:
        data['error'] = 'The helper could not read fwupd security attributes.'
    result = firmware_hsi.classify_collection(data, now=now)
    if projected:
        for attr, row in zip(result['attributes'], projected['SecurityAttributes']):
            attr['rule_version'] = row.get('Version')
    return {**result, 'authorizes_change': False}


REQUEST = {'action': 'firmware-inventory'}
PASSIVE_REQUEST = {'action': 'firmware-inventory-passive'}
# Two 30-second listings, up to 14 seconds of context and 15 of optional checks, plus transport.
TIMEOUT = 100
SECTION_STATUSES = (
    'ok', 'service_not_active', 'nothing_to_do', 'permission_denied', 'daemon_unavailable', 'timeout',
    'output_limit', 'empty_output', 'invalid_json', 'malformed_output', 'failed',
)
COLLECTION_STATUSES = ('missing_tool', 'not_collected', *SECTION_STATUSES)
REASONS = {
    'missing_tool': 'fwupdmgr is not installed',
    'service_not_active': 'Automatic check skipped because the fwupd service was not confirmed active',
    'not_collected': 'the listing did not run',
    'nothing_to_do': 'fwupdmgr reported nothing to do without a listing',
    'permission_denied': 'fwupdmgr was refused permission',
    'daemon_unavailable': 'the fwupd daemon could not be reached',
    'timeout': 'fwupdmgr did not finish within its time limit',
    'output_limit': 'fwupdmgr output exceeded its size limit',
    'empty_output': 'fwupdmgr returned no output',
    'invalid_json': 'fwupdmgr returned invalid JSON',
    'malformed_output': 'fwupdmgr listing is missing, malformed or exceeds a field limit',
    'failed': 'fwupdmgr failed',
    'inconsistent': 'Device and update listings are incomplete or disagree. Check connected devices and retry',
}


def _section(raw: Any, *, updates=False) -> dict[str, Any]:
    """Return one section's status and payload; anything unexpected fails closed."""
    if raw is None:
        return {'status': 'not_collected', 'exit_code': None, 'payload': None}
    if not isinstance(raw, dict) or raw.get('status') not in SECTION_STATUSES:
        return {'status': 'malformed_output', 'exit_code': None, 'payload': None}
    code = raw.get('exit_code')
    code = code if type(code) is int else None
    payload = raw.get('payload')
    status = raw['status']
    if status == 'ok':
        if (code not in ((0, 2) if updates else (0,)) or not isinstance(payload, dict)
                or not isinstance(payload.get('Devices'), list) or (code == 2 and payload['Devices'])):
            return {'status': 'malformed_output', 'exit_code': code, 'payload': None}
        if len(payload['Devices']) > firmware_inventory.MAX_DEVICES:
            return {'status': 'output_limit', 'exit_code': code, 'payload': None}
        from target.bridge import firmware_listing_in_bounds
        if (any(not isinstance(row, dict) for row in payload['Devices'])
                or not firmware_listing_in_bounds(payload['Devices'])):
            return {'status': 'malformed_output', 'exit_code': code, 'payload': None}
        return {'status': status, 'exit_code': code, 'payload': payload}
    return {'status': status, 'exit_code': code, 'payload': None}


def _consistent(devices, updates):
    """Live listings must agree on identity before showing any release."""
    rows = [firmware_inventory.normalize_device(d) for d in devices['Devices']]
    if any(not row or row['malformed'] or not row['device_id'] for row in rows):
        return False
    counts = Counter(d['device_id'] for d in rows)
    if len(counts) != len(rows):
        return False
    indexed = {d['device_id']: d for d in rows}
    seen = set()
    for raw in updates['Devices']:
        candidate = firmware_inventory.normalize_device(raw)
        if not candidate or candidate['malformed'] or not candidate['releases']:
            return False
        key = candidate['device_id']
        if not key or counts[key] != 1 or key in seen or len(candidate['releases']) != len(raw['Releases']):
            return False
        seen.add(key)
        current = indexed[key]
        if firmware_inventory.identity_conflicts(current, candidate):
            return False
    return True


def _relationships(devices, raw):
    """Derive only links within one observation. Avoid returning quadratic lists of siblings."""
    indexed = {d['device_id']: d for d in devices if d['device_id']}
    unique = len(indexed) == len(devices) == len(raw)
    groups = {}
    if unique:
        for item in raw:
            group = item.get('CompositeGroup')
            if type(group) is int and 1 <= group <= firmware_inventory.MAX_DEVICES:
                groups.setdefault(group, []).append(item.get('DeviceId'))
    # Assign fresh numbers to groups with observed peers. Ignore raw group tokens.
    membership = {}
    for group, ids in enumerate(groups.values(), 1):
        if len(ids) > 1 and all(isinstance(key, str) and key in indexed for key in ids):
            membership.update(dict.fromkeys(ids, group))
    for device in devices:
        device['composite_group'] = membership.get(device['device_id'])
        parent = device['parent_id']
        state = 'resolved' if parent else 'not_reported'
        seen = {device['device_id']}
        while parent:
            if not unique or parent not in indexed:
                state = 'unresolved'
                break
            if parent in seen:
                state = 'cycle'
                break
            seen.add(parent)
            parent = indexed[parent]['parent_id']
        device['parent_state'] = state


def _catalogs(raw, now):
    from target.bridge import firmware_catalog_fields
    from . import firmware_remotes
    fields = firmware_catalog_fields(raw)
    if fields is None or not 1 <= now < 2**63:
        return None
    inventory = firmware_remotes.classify_collection(json.dumps({'Remotes': fields}), now=int(now))
    if inventory['status'] not in ('collected', 'empty'):
        return None
    settings = {item['Id']: item for item in fields}
    result = []
    for row in inventory['remotes']:
        item = settings[row['id']]
        source = {key: row[key] for key in ('id', 'kind', 'enabled', 'metadata_age_seconds',
                                            'metadata_status', 'signing', 'trust')}
        source.update(approval_required=item.get('ApprovalRequired'),
                      automatic_reports=item.get('AutomaticReports'),
                      automatic_security_reports=item.get('AutomaticSecurityReports'))
        result.append(source)
    return result


def _context(raw):
    if not isinstance(raw, dict) or type(raw.get('version')) is not int or raw['version'] != 1:
        return None
    result = {'version': 1}
    for key in ('id', 'version_id', 'architecture'):
        value = raw.get(key)
        pattern = r'[a-zA-Z0-9_][-a-zA-Z0-9_]{0,31}' if key == 'architecture' else r'[a-z0-9][a-z0-9._-]{0,47}'
        if isinstance(value, str) and re.fullmatch(pattern, value):
            result[key] = value
    if raw.get('service') in ('masked', 'not-found', 'active', 'inactive', 'failed', 'activating', 'deactivating'):
        result['service'] = raw['service']
    if raw.get('environment') in ('container', 'vm', 'none_detected'):
        result['environment'] = raw['environment']
    return result


def _runtime(raw):
    if not isinstance(raw, dict) or type(raw.get('version')) is not int or raw['version'] != 1:
        return None
    result = {'version': 1}
    for key in ('compile', 'runtime', 'daemon'):
        value = raw.get(key)
        if isinstance(value, str) and re.fullmatch(r'[0-9][0-9A-Za-z._+~-]{0,47}', value):
            result[key] = value
    plugins = raw.get('plugins')
    if isinstance(plugins, dict) and len(plugins) <= 512:
        for name, flags in plugins.items():
            if not isinstance(name, str) or not re.fullmatch('[a-zA-Z0-9_-]{1,80}', name):
                break
            if not isinstance(flags, list) or len(flags) > 32:
                break
            if not all(isinstance(f, str) and re.fullmatch('[a-z0-9_-]{1,64}', f) for f in flags):
                break
        else:
            result['plugins'] = plugins
    return result


def _operation_checks(devices, updates, classification):
    """Receipt-time observations, never an authorization or a declaration of freshness."""
    checks = {op: 'not_probed' if supported else 'unsupported'
              for op, supported in firmware_inventory.provider_capabilities('fwupd').items()}
    checks['enumerate'] = devices['status']
    checks['discover'] = updates['status']
    if devices['status'] == 'ok':
        rows = classification['devices']
        ids = {row['device_id'] for row in rows}
        if not devices['payload']['Devices']:
            checks['enumerate'] = 'empty'
        elif (len(ids) != len(devices['payload']['Devices']) or not all(ids)
              or any(row['malformed'] for row in rows)):
            checks['enumerate'] = 'incomplete_inventory'
    if updates['status'] == 'ok' and not updates['payload']['Devices']:
        checks['discover'] = 'empty'
    return {'version': 1, 'operations': checks}


def summarize(report: Any, *, now: float | None = None, advisories: bool = False) -> dict[str, Any]:
    """Classify one live bridge report. ``observed_at`` is the controller's receipt
    time, so a skewed target clock cannot make the result look fresh."""
    now = time.time() if now is None else now
    if (not isinstance(report, dict) or type(report.get('version')) is not int
            or report['version'] != 1 or not isinstance(report.get('tool_present'), bool)):
        devices = updates = {'status': 'malformed_output', 'exit_code': None, 'payload': None}
        tool_present = None
    else:
        tool_present = report['tool_present']
        devices = _section(report.get('devices')) if tool_present else {'status': 'missing_tool', 'exit_code': None, 'payload': None}
        updates = _section(report.get('updates'), updates=True) if tool_present else {'status': 'missing_tool', 'exit_code': None, 'payload': None}
    collected = devices['status'] == 'ok'
    if not collected and updates['status'] == 'ok':
        updates = {'status': 'inconsistent', 'exit_code': None, 'payload': None}
    status = 'missing_tool' if tool_present is False else devices['status']
    if collected and updates['status'] == 'ok' and not _consistent(devices['payload'], updates['payload']):
        updates = {**updates, 'status': 'inconsistent'}
    evidence = {
        'tool_present': tool_present is not False,
        'exit_code': 0 if collected else (devices['exit_code'] or 1),
        'devices': devices['payload'],
        'updates': updates['payload'] if collected and updates['status'] == 'ok' else None,
        'observed_at': now,
        'error': None if collected else 'collection ' + status + ': ' + REASONS.get(status, 'failed'),
    }
    classification = firmware_inventory.classify_collection(evidence, now=now)
    assessment = {}
    if advisories:
        from . import firmware_advisories
        assessment['advisories'] = None
        if collected and report.get('advisory_branches') is True and updates['status'] == 'ok':
            active = {row['DeviceId']: row.get('Branch') for row in evidence['devices']['Devices']}
            if all(row.get('Branch') == active.get(row['DeviceId']) for row in evidence['updates']['Devices']):
                result = firmware_advisories.evaluate(evidence, now=now)
                # Bound the interactive report independently of the provider response.
                remaining = 256
                for item in result['devices']:
                    item['unverified_count'] = len(item.pop('unverified_references'))
                    refs = item['references']
                    if len(refs) > remaining:
                        item['partial'] = True
                        result['complete'] = False
                        item['omitted'] = len(refs) - remaining
                        del refs[remaining:]
                    remaining -= len(refs)
                result['summary']['exposed_references'] = result['summary']['exposed_references'][:256]
                assessment['advisories'] = result
    if collected:
        _relationships(classification['devices'], devices['payload']['Devices'])
    checks = _operation_checks(devices, updates, classification)
    staged = {}
    if collected and 'pending_history' in report:
        from target.bridge import firmware_staged_records
        matches = firmware_staged_records(devices['payload']['Devices'], report['pending_history'])
        checks['operations']['history'] = 'failed' if matches is None else 'ok' if matches else 'no_match'
        staged = {r['DeviceId']: r['Releases'][0]['Version'] for r in matches or []}
    # Defense in depth: a release URI can carry credentials or tokens, so none is
    # returned even when an older or altered target sends one.
    for device in classification['devices']:
        device['staged_version'] = staged.get(device['device_id']) if device['status'] == 'pending_activation' else None
        for release in device['releases'] + device['available_releases']:
            release['uri'] = None
    return {
        'provider': 'fwupd',
        'context': _context(report.get('context')) if tool_present is not None else None,
        'runtime': _runtime(report.get('runtime')) if collected else None,
        'catalogs': _catalogs(report.get('catalogs'), now) if collected else None,
        'observed_at': now,
        'collection': {
            'status': status,
            'devices': devices['status'],
            'updates': updates['status'],
            'reason': None if collected else REASONS.get(status, REASONS['failed']),
            'updates_reason': None if updates['status'] == 'ok' else REASONS.get(updates['status'], REASONS['failed']),
        },
        'classification': classification,
        **assessment,
        'operation_checks': checks,
        'capabilities': firmware_inventory.provider_capabilities('fwupd'),
    }
