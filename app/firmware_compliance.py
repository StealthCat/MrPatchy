"""Pure firmware compliance report contract (#2304, part of #400).

Joins the fwupd collection classification from ``app.firmware_inventory`` with
effective per-device policies from ``app.firmware_policy`` and reports one
category per device, a category per host and a fleet roll-up with coverage
gaps and source limits. It performs no I/O, persistence or scheduling and
never authorizes a firmware operation.

Every input that is stale, failed, malformed, unrecognized or outside the
evidence fwupd provides fails closed: it is reported as something other than
``verified_compliant``.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from app import firmware_inventory, firmware_policy

CONTRACT_VERSION = 1
MAX_DEVICES = firmware_inventory.MAX_DEVICES
MAX_HOSTS = 10000
MAX_TEXT = 256

CATEGORIES = (
    'verified_compliant', 'noncompliant', 'pending_activation',
    'policy_conflict', 'exempt', 'no_policy', 'unsupported', 'stale_unknown',
)
# A host takes the first category present among its devices. Unsupported and
# exempt devices never hide another category, and a host is verified compliant
# only when no device needs attention or lacks evidence or policy.
HOST_PRECEDENCE = (
    'noncompliant', 'policy_conflict', 'stale_unknown', 'pending_activation',
    'no_policy', 'verified_compliant', 'exempt', 'unsupported',
)
_STALE_STATUSES = frozenset({'collection_failed', 'disconnected', 'stale_unknown'})
_UPDATE_STATUSES = frozenset({'update_available', 'blocked_requirements'})
_EXEMPT_STATES = frozenset({'excluded', 'excepted', 'deferred'})
# fwupd's ``needs-reboot`` and ``needs-shutdown`` device flags describe how a
# device applies firmware (UEFI capsule devices always carry ``needs-reboot``),
# so only ``needs-activation`` or a pending update state mark staged firmware.
_PENDING_STATES = frozenset({'pending', 'needs-reboot'})
_FAILED_STATES = frozenset({'failed', 'failed-transient'})
_EMPTY_COVERAGE = {'expected': 0, 'reported': 0, 'missing': [], 'unexpected': [],
                   'duplicates': [], 'malformed': 0}
_HOST_STATUS = {
    'missing_tool': 'unsupported',
    'no_vendor_support': 'unsupported',
    'collection_failed': 'stale_unknown',
}

SOURCE_LIMITS = (
    {'code': 'fwupd_only',
     'detail': 'Only devices that fwupd reports are covered; firmware that fwupd '
               'does not manage is not assessed.'},
    {'code': 'version_format',
     'detail': 'Installed versions are compared only as plain dotted numbers; '
               'any other version format is reported as unknown.'},
    {'code': 'observation_time',
     'detail': 'Times are when the agent collected evidence, not when firmware '
               'was installed.'},
    {'code': 'pending_activation',
     'detail': 'A staged update stays pending until fwupd stops reporting it as '
               'waiting for activation or a reboot.'},
)


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:MAX_TEXT] if value else None


def _record(device: Mapping[str, Any], category: str, reasons: list[str],
            policy_state: str | None = None) -> dict[str, Any]:
    status = device.get('status')
    update_state = device.get('update_state')
    return {
        'device_id': _text(device.get('device_id')),
        'name': _text(device.get('name')),
        'installed_version': _text(device.get('version')),
        'category': category,
        'reasons': reasons,
        'policy_state': policy_state,
        'device_status': status if isinstance(status, str) else None,
        'update_available': status in _UPDATE_STATUSES,
        'last_update_failed': update_state in _FAILED_STATES,
    }


def evaluate_device(device: Any, policy: Any, now: float) -> dict[str, Any]:
    """Categorize one classified device against its effective policy.

    ``device`` is one entry of ``classify_collection(...)['devices']`` and
    ``policy`` is the ``resolve_effective_policy`` result for it, or None when
    no policy applies.
    """
    if not isinstance(device, Mapping):
        return _record({}, 'stale_unknown', ['device_record_malformed'])
    status = device.get('status')
    if status not in firmware_inventory.STATUSES:
        return _record(device, 'stale_unknown', ['device_status_unknown'])
    if status in _STALE_STATUSES:
        return _record(device, 'stale_unknown', [status])
    flags = device.get('flags')
    flags = flags if isinstance(flags, (list, tuple)) else []
    pending = []
    if 'needs-activation' in flags:
        pending.append('needs_activation')
    if device.get('update_state') in _PENDING_STATES:
        pending.append(f"update_state_{device['update_state'].replace('-', '_')}")
    if pending:
        return _record(device, 'pending_activation', pending)
    if status == 'no_vendor_support':
        return _record(device, 'unsupported', ['not_updatable'])
    if policy is None:
        return _record(device, 'no_policy', ['no_policy'])
    if (not isinstance(policy, Mapping)
            or policy.get('contract_version') != firmware_policy.CONTRACT_VERSION):
        return _record(device, 'policy_conflict', ['policy_contract_mismatch'])
    try:
        result = firmware_policy.evaluate_device(dict(policy), device.get('version'), now)
    except (AttributeError, KeyError, TypeError, ValueError):
        return _record(device, 'policy_conflict', ['policy_malformed'])
    state = result.get('state')
    reasons = list(result.get('reasons') or [])
    if state == 'excluded':
        return _record(device, 'exempt', reasons, state)
    if policy.get('conflicts'):
        conflicts = [f'conflict_{c}' for c in policy['conflicts'] if isinstance(c, str)]
        return _record(device, 'policy_conflict', conflicts or ['policy_conflict'], state)
    if state in _EXEMPT_STATES:
        return _record(device, 'exempt', reasons, state)
    if state == 'unknown_version':
        return _record(device, 'stale_unknown', reasons, state)
    if state == 'compliant' and result.get('compliant') is True:
        return _record(device, 'verified_compliant', reasons, state)
    if reasons == ['no_requirement_defined']:
        return _record(device, 'no_policy', reasons, state)
    return _record(device, 'noncompliant', reasons, state)


def _counts(categories: list[str]) -> dict[str, int]:
    return {c: categories.count(c) for c in CATEGORIES}


def _host_category(categories: list[str]) -> str:
    for category in HOST_PRECEDENCE:
        if category in categories:
            return category
    return 'stale_unknown'


def evaluate_host(host_id: Any, collection: Any, policies: Any, now: float, *,
                  observed_at: Any = None) -> dict[str, Any]:
    """Categorize every device of one host's ``classify_collection`` result.

    ``policies`` maps fwupd device IDs to effective policies. ``observed_at``
    is the collection time, kept as an observation time only.
    """
    observed = (float(observed_at) if isinstance(observed_at, (int, float))
                and not isinstance(observed_at, bool) else None)
    base = {
        'contract_version': CONTRACT_VERSION,
        'host_id': _text(host_id) if isinstance(host_id, str) else (
            host_id if isinstance(host_id, int) and not isinstance(host_id, bool)
            else None),
        'observed_at': observed,
        'installed_at': None,
        'authorizes_firmware_operation': False,
    }
    reasons: list[str] = []
    if not isinstance(collection, Mapping):
        return {**base, 'category': 'stale_unknown', 'reasons': ['collection_malformed'],
                'devices': [], 'device_counts': _counts([])}
    status = collection.get('status')
    devices = collection.get('devices')
    # classify_collection's overall status summarizes its devices, so a host
    # status decides the category only when no device was reported.
    if status in _HOST_STATUS and not devices:
        reason = _text(collection.get('reason'))
        return {**base, 'category': _HOST_STATUS[status],
                'reasons': [status] + ([reason] if reason else []),
                'devices': [], 'device_counts': _counts([])}
    if status not in firmware_inventory.STATUSES or not isinstance(devices, list) or not devices:
        return {**base, 'category': 'stale_unknown', 'reasons': ['collection_malformed'],
                'devices': [], 'device_counts': _counts([])}
    if len(devices) > MAX_DEVICES:
        return {**base, 'category': 'stale_unknown', 'reasons': ['too_many_devices'],
                'devices': [], 'device_counts': _counts([])}
    if not isinstance(policies, Mapping):
        reasons.append('policies_malformed')
        policies = {}
    counts = {}
    for device in devices:
        key = device.get('device_id') if isinstance(device, Mapping) else None
        if isinstance(key, str):
            counts[key] = counts.get(key, 0) + 1
    records = []
    for device in devices:
        device_id = device.get('device_id') if isinstance(device, Mapping) else None
        if isinstance(device_id, str) and counts[device_id] > 1:
            records.append(_record(device, 'stale_unknown', ['duplicate_device_id']))
            continue
        policy = policies.get(device_id) if isinstance(device_id, str) else None
        records.append(evaluate_device(device, policy, now))
    categories = [r['category'] for r in records]
    return {**base, 'category': _host_category(categories), 'reasons': reasons,
            'devices': records, 'device_counts': _counts(categories)}


def _host_key(value: Any) -> bool:
    return isinstance(value, str) or (isinstance(value, int) and not isinstance(value, bool))


def fleet_report(host_reports: Any, expected_host_ids: Any = None) -> dict[str, Any]:
    """Roll host reports up into per-category device and host counts.

    Expected hosts without a report are coverage gaps counted as
    ``stale_unknown``. Reports for hosts outside ``expected_host_ids`` and
    duplicate reports are listed, not counted.
    """
    base = {'contract_version': CONTRACT_VERSION,
            'source_limits': [dict(item) for item in SOURCE_LIMITS],
            'authorizes_firmware_operation': False}
    if not isinstance(host_reports, (list, tuple)) or len(host_reports) > MAX_HOSTS:
        return {**base, 'complete': False, 'reason': 'host_reports_malformed_or_too_many',
                'host_counts': _counts([]), 'device_counts': _counts([]),
                'coverage': _EMPTY_COVERAGE}
    expected = None
    if expected_host_ids is not None:
        if (not isinstance(expected_host_ids, (list, tuple, set, frozenset))
                or len(expected_host_ids) > MAX_HOSTS
                or not all(_host_key(h) for h in expected_host_ids)):
            return {**base, 'complete': False, 'reason': 'expected_hosts_malformed_or_too_many',
                    'host_counts': _counts([]), 'device_counts': _counts([]),
                    'coverage': _EMPTY_COVERAGE}
        expected = set(expected_host_ids)
    by_host: dict[Any, Mapping[str, Any]] = {}
    duplicates: list[Any] = []
    unexpected: list[Any] = []
    malformed = 0
    for report in host_reports:
        host_id = report.get('host_id') if isinstance(report, Mapping) else None
        if not _host_key(host_id) or report.get('category') not in CATEGORIES:
            malformed += 1
            continue
        if host_id in by_host:
            duplicates.append(host_id)
            continue
        if expected is not None and host_id not in expected:
            unexpected.append(host_id)
            continue
        by_host[host_id] = report
    missing = sorted((expected or set()) - set(by_host), key=str)
    host_categories = [r['category'] for r in by_host.values()] + ['stale_unknown'] * len(missing)
    device_categories = [d.get('category') for r in by_host.values()
                         for d in (r.get('devices') or []) if isinstance(d, Mapping)]
    device_categories = [c if c in CATEGORIES else 'stale_unknown' for c in device_categories]
    complete = not (missing or duplicates or unexpected or malformed)
    return {**base, 'complete': complete,
            'reason': None if complete else 'coverage_gaps',
            'host_counts': _counts(host_categories),
            'device_counts': _counts(device_categories),
            'coverage': {'expected': len(expected) if expected is not None else len(by_host),
                         'reported': len(by_host), 'missing': missing,
                         'unexpected': sorted(set(unexpected), key=str),
                         'duplicates': sorted(set(duplicates), key=str),
                         'malformed': malformed}}
