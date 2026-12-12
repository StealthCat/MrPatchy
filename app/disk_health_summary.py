"""Pure SMART/NVMe disk health summary contract (#2351, part of #342).

Takes one captured collection of ``smartctl --json=c -a <device>`` outputs and
summarises each disk's health in fixed findings. It never reads a device, runs a
command, changes the server or authorizes a response action.

Input is a mapping:

* ``source``: must be ``'smartctl_json'``. Any other source is an explicit gap.
* ``collected_at``: when the collection finished, as an ISO 8601 string with an
  offset or as epoch seconds.
* ``error``: ``None`` or a collector error code: ``tool_missing``,
  ``permission_denied``, ``timeout`` or ``unsupported``.
* ``truncated``: whether the collector stopped before every device was read.
* ``devices``: a list of ``{'device': '/dev/sda', 'output': '<smartctl JSON>'}``.

Field names and exit-status bits follow smartmontools 7.4:

* ``smartctl.exit_status`` is the ``smartctl.h`` bitmask. Bit 0 is a command-line
  or internal error, bit 1 a device open or identify failure, bit 2 a failed
  SMART command, bit 3 ``SMART STATUS`` FAILING, bit 4 a prefailure attribute at
  or below its threshold, bit 5 an attribute that failed now (usage) or in the
  past, bit 6 errors in the device error log and bit 7 errors in the self-test
  log.
* ``smart_status.passed`` is the overall health. For NVMe it is ``critical
  warning == 0`` and ``smart_status.nvme.value`` holds the warning byte
  (``nvmeprint.cpp`` ``print_critical_warning``).
* ``ata_smart_attributes.table[]`` has ``id``, ``thresh``, ``when_failed``
  (``"now"``, ``"past"`` or ``""``), ``flags.prefailure`` and ``raw.value``
  (``ataprint.cpp``).
* ``nvme_smart_health_information_log`` has ``critical_warning``,
  ``available_spare``, ``available_spare_threshold``, ``percentage_used`` and
  ``media_errors``.

Only ATA attribute IDs 5 (reallocated sectors), 197 (pending sectors) and 198
(offline uncorrectable) are read by raw value. Their meaning is the smartd
default; a vendor can use those IDs differently, so they are ``attention``,
never ``failing``.

Any coverage gap makes the summary incomplete. An incomplete result without
findings is ``unknown``, never ``clear`` or ``healthy``. Serial numbers, model
names and WWNs are never copied into the result. The result carries
``authorization: False`` and no remediation.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

CONTRACT_VERSION = 1
SOURCE = 'smartctl_json'
COLLECTION_COMMAND = 'smartctl --json=c -a <device>'

DEFAULT_MAX_AGE_SECONDS = 24 * 3600
FUTURE_TOLERANCE_SECONDS = 300
MAX_DEVICES = 64
MAX_DEVICE_OUTPUT_BYTES = 1024 * 1024
MAX_TOTAL_OUTPUT_BYTES = 8 * 1024 * 1024

COLLECTOR_ERRORS = ('tool_missing', 'permission_denied', 'timeout', 'unsupported')

# smartctl.h return-code bits.
EXIT_COMMAND = 0x01
EXIT_DEVICE = 0x02
EXIT_SMART_COMMAND = 0x04
EXIT_STATUS_FAILING = 0x08
EXIT_PREFAIL_ATTRIBUTE = 0x10
EXIT_AGE_OR_PAST_ATTRIBUTE = 0x20
EXIT_ERROR_LOG = 0x40
EXIT_SELF_TEST_LOG = 0x80

DEVICE_NAME = re.compile(r'/dev/[A-Za-z0-9][A-Za-z0-9._/:-]{0,62}')
PROTOCOLS = ('ATA', 'SCSI', 'ATA+SCSI', 'NVMe')

GAP_REASONS = {
    'unsupported_source': 'The collection does not come from smartctl JSON output, so disk health is unknown.',
    'tool_missing': 'smartctl is not installed on the server, so disk health is unknown.',
    'permission_denied': 'The collector could not read the disks, so disk health is unknown.',
    'timeout': 'Reading disk health timed out, so disk health is unknown.',
    'unsupported': 'The server has no disks smartctl can read, so disk health is unknown.',
    'invalid_collection': 'The collection is malformed, so disk health is unknown.',
    'missing_collection_time': 'The collection time is missing or invalid, so disk health is unknown.',
    'future_collection': 'The collection time is in the future, so disk health is unknown.',
    'stale': 'The collection is older than the allowed age, so current disk health is unknown.',
    'truncated': 'The collector stopped before every disk was read, so some disks are unknown.',
    'no_devices': 'The collection lists no disks, so disk health is unknown.',
    'too_many_devices': 'The collection lists more disks than the limit, so only part of it was read.',
    'output_too_large': 'A disk report or the whole collection exceeds the size limit and was not read.',
    'duplicate_device': 'A disk is listed more than once; only its first report was read.',
    'device_gaps': 'Some disks could not be fully read. See each disk for the reason.',
}

DEVICE_GAP_REASONS = {
    'invalid_device': 'The disk entry or its device name is malformed.',
    'malformed_output': 'The smartctl output is not a readable JSON report.',
    'command_failed': 'smartctl reported a command-line or internal error.',
    'device_open_failed': 'smartctl could not open or identify the disk.',
    'smart_command_failed': 'A SMART command failed or returned a checksum error.',
    'smart_unavailable': 'The disk does not support SMART or has it disabled.',
    'missing_overall_status': 'smartctl did not report an overall SMART status.',
    'invalid_fields': 'Some health fields have unexpected types and were not read.',
}

# (code, severity, device status, reason). Fixed order.
FINDINGS: tuple[tuple[str, str, str, str], ...] = (
    ('smart_status_failed', 'high', 'failing',
     'The disk reports that its overall SMART health check failed. Replace or back up the disk before patching.'),
    ('prefail_attribute_failing', 'high', 'failing',
     'A prefailure attribute is at or below its threshold now. The disk may fail soon.'),
    ('nvme_reliability_degraded', 'high', 'failing',
     'The NVMe controller reports that reliability is degraded by media or internal errors.'),
    ('nvme_media_read_only', 'high', 'failing',
     'The NVMe media is in read-only mode. Writes, including package installs, will fail.'),
    ('nvme_volatile_backup_failed', 'high', 'failing',
     'The NVMe volatile memory backup device has failed.'),
    ('nvme_pmr_unreliable', 'high', 'failing',
     'The NVMe persistent memory region has become unreliable.'),
    ('nvme_spare_below_threshold', 'high', 'attention',
     'Available spare capacity is below the threshold the drive sets.'),
    ('pending_sectors', 'high', 'attention',
     'Sectors are waiting to be reallocated (attribute 197). Reads from them can fail.'),
    ('offline_uncorrectable', 'high', 'attention',
     'Sectors could not be corrected during offline scans (attribute 198).'),
    ('self_test_errors', 'high', 'attention',
     'The disk self-test log records a failed self-test.'),
    ('usage_attribute_failing', 'medium', 'attention',
     'A usage or wear attribute is at or below its threshold now.'),
    ('attribute_failed_in_past', 'medium', 'attention',
     'An attribute was at or below its threshold in the past.'),
    ('reallocated_sectors', 'medium', 'attention',
     'The disk has reallocated sectors (attribute 5). Watch for growth.'),
    ('nvme_temperature_warning', 'medium', 'attention',
     'The NVMe controller reports a temperature outside its thresholds.'),
    ('nvme_media_errors', 'medium', 'attention',
     'The NVMe controller has recorded unrecovered media errors.'),
    ('nvme_endurance_used', 'medium', 'attention',
     'The NVMe endurance estimate is at or above 100% used.'),
    ('nvme_other_warning', 'medium', 'attention',
     'The NVMe critical warning has bits this contract does not recognise.'),
    ('error_log_entries', 'low', 'attention',
     'The disk error log records errors. Check whether they are recent.'),
)
_FINDING = {code: (severity, status, reason) for code, severity, status, reason in FINDINGS}

# NVMe critical warning bits (NVMe base specification, smartmontools nvmeprint.cpp).
NVME_WARNING_BITS = (
    (0x01, 'nvme_spare_below_threshold'),
    (0x02, 'nvme_temperature_warning'),
    (0x04, 'nvme_reliability_degraded'),
    (0x08, 'nvme_media_read_only'),
    (0x10, 'nvme_volatile_backup_failed'),
    (0x20, 'nvme_pmr_unreliable'),
)
ATA_SECTOR_ATTRIBUTES = {5: 'reallocated_sectors', 197: 'pending_sectors', 198: 'offline_uncorrectable'}


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')


def _epoch(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value) if value >= 0 else None
    if isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return None
        return parsed.timestamp()
    return None


def _uint(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _get(obj: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _device_result(name: str | None, protocol: str | None, findings: list[str], gaps: list[str],
                   values: dict[str, int]) -> dict[str, Any]:
    ordered_findings = [code for code, *_ in FINDINGS if code in findings]
    ordered_gaps = [g for g in DEVICE_GAP_REASONS if g in gaps]
    if any(_FINDING[code][1] == 'failing' for code in ordered_findings):
        status = 'failing'
    elif ordered_findings:
        status = 'attention'
    elif ordered_gaps:
        status = 'unknown'
    else:
        status = 'healthy'
    return {
        'device': name,
        'protocol': protocol,
        'status': status,
        'complete': not ordered_gaps,
        'findings': [{'code': c, 'severity': _FINDING[c][0], 'reason': _FINDING[c][2]} for c in ordered_findings],
        'gaps': [{'code': g, 'reason': DEVICE_GAP_REASONS[g]} for g in ordered_gaps],
        'values': dict(sorted(values.items())),
    }


def _ata_findings(report: dict[str, Any], findings: list[str], gaps: list[str], values: dict[str, int]) -> None:
    table = _get(report, 'ata_smart_attributes', 'table')
    if table is None:
        return
    if not isinstance(table, list):
        gaps.append('invalid_fields')
        return
    for attr in table:
        attr_id = _uint(_get(attr, 'id'))
        if attr_id is None:
            gaps.append('invalid_fields')
            continue
        when_failed = _get(attr, 'when_failed')
        prefailure = _get(attr, 'flags', 'prefailure')
        if when_failed == 'now':
            findings.append('prefail_attribute_failing' if prefailure is True else 'usage_attribute_failing')
        elif when_failed == 'past':
            findings.append('attribute_failed_in_past')
        elif when_failed not in (None, ''):
            gaps.append('invalid_fields')
        code = ATA_SECTOR_ATTRIBUTES.get(attr_id)
        if code is None:
            continue
        raw = _get(attr, 'raw', 'value')
        if raw is None:
            continue
        raw = _uint(raw)
        if raw is None:
            gaps.append('invalid_fields')
            continue
        values[code] = raw
        if raw > 0:
            findings.append(code)


def _nvme_findings(report: dict[str, Any], findings: list[str], gaps: list[str], values: dict[str, int]) -> None:
    log = report.get('nvme_smart_health_information_log')
    if log is None:
        return
    if not isinstance(log, dict):
        gaps.append('invalid_fields')
        return
    fields = {}
    for key in ('critical_warning', 'available_spare', 'available_spare_threshold', 'percentage_used',
                'media_errors'):
        if key not in log:
            continue
        value = _uint(log[key])
        if value is None:
            gaps.append('invalid_fields')
            continue
        fields[key] = value
        values['nvme_' + key] = value
    warning = fields.get('critical_warning')
    if warning is not None:
        for bit, code in NVME_WARNING_BITS:
            if warning & bit:
                findings.append(code)
        if warning & ~0x3f:
            findings.append('nvme_other_warning')
    spare, threshold = fields.get('available_spare'), fields.get('available_spare_threshold')
    if spare is not None and threshold is not None and spare < threshold:
        findings.append('nvme_spare_below_threshold')
    if fields.get('percentage_used', 0) >= 100:
        findings.append('nvme_endurance_used')
    if fields.get('media_errors', 0) > 0:
        findings.append('nvme_media_errors')


def summarise_device(entry: Any) -> dict[str, Any]:
    """Summarise one ``{'device', 'output'}`` entry."""
    findings: list[str] = []
    gaps: list[str] = []
    values: dict[str, int] = {}
    name = _get(entry, 'device')
    output = _get(entry, 'output')
    if not isinstance(name, str) or not DEVICE_NAME.fullmatch(name) or '..' in name:
        return _device_result(None, None, [], ['invalid_device'], values)
    if not isinstance(output, str):
        return _device_result(name, None, [], ['malformed_output'], values)
    try:
        report = json.loads(output)
    except ValueError:
        report = None
    exit_status = _uint(_get(report, 'smartctl', 'exit_status'))
    if not isinstance(report, dict) or exit_status is None or exit_status > 0xff:
        return _device_result(name, None, [], ['malformed_output'], values)

    protocol = _get(report, 'device', 'protocol')
    protocol = protocol if protocol in PROTOCOLS else None
    if exit_status & EXIT_COMMAND:
        gaps.append('command_failed')
    if exit_status & EXIT_DEVICE:
        gaps.append('device_open_failed')
    if exit_status & EXIT_SMART_COMMAND:
        gaps.append('smart_command_failed')
    if exit_status & EXIT_STATUS_FAILING:
        findings.append('smart_status_failed')
    if exit_status & EXIT_PREFAIL_ATTRIBUTE:
        findings.append('prefail_attribute_failing')
    if exit_status & EXIT_AGE_OR_PAST_ATTRIBUTE:
        findings.append('attribute_failed_in_past')
    if exit_status & EXIT_ERROR_LOG:
        findings.append('error_log_entries')
    if exit_status & EXIT_SELF_TEST_LOG:
        findings.append('self_test_errors')

    support = report.get('smart_support')
    if isinstance(support, dict) and (support.get('available') is False or support.get('enabled') is False):
        gaps.append('smart_unavailable')
    passed = _get(report, 'smart_status', 'passed')
    if passed is False:
        findings.append('smart_status_failed')
    elif passed is not True:
        gaps.append('missing_overall_status')

    _ata_findings(report, findings, gaps, values)
    _nvme_findings(report, findings, gaps, values)
    # Bit 5 covers both "usage attribute failing now" and "failed in the past".
    # When the attribute table names it as failing now, the past finding is
    # only kept if a table entry says "past".
    if 'usage_attribute_failing' in findings and exit_status & EXIT_AGE_OR_PAST_ATTRIBUTE:
        table = _get(report, 'ata_smart_attributes', 'table')
        if not (isinstance(table, list) and any(_get(a, 'when_failed') == 'past' for a in table)):
            findings = [f for f in findings if f != 'attribute_failed_in_past']
    return _device_result(name, protocol, findings, gaps, values)


def _result(status: str, gaps: list[str], collected_at: float | None,
            devices: list[dict[str, Any]], totals: dict[str, int]) -> dict[str, Any]:
    ordered = [g for g in GAP_REASONS if g in gaps]
    return {
        'contract_version': CONTRACT_VERSION,
        'source': SOURCE,
        'collection_command': COLLECTION_COMMAND,
        'status': status,
        'complete': not ordered,
        'collected_at': _iso(collected_at) if collected_at is not None else None,
        'gaps': [{'code': g, 'reason': GAP_REASONS[g]} for g in ordered],
        'devices': devices,
        'totals': totals,
        'authorization': False,
        'remediation': None,
    }


def summarise(collection: Any, *, now: float, max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS) -> dict[str, Any]:
    """Summarise one smartctl collection evaluated at ``now`` (epoch seconds)."""
    totals = {'devices_listed': 0, 'devices_read': 0, 'failing': 0, 'attention': 0, 'healthy': 0, 'unknown': 0}
    if not isinstance(collection, dict):
        return _result('unknown', ['invalid_collection'], None, [], totals)

    gaps: list[str] = []
    if collection.get('source') != SOURCE:
        gaps.append('unsupported_source')
    error = collection.get('error')
    if error is not None:
        gaps.append(error if error in COLLECTOR_ERRORS else 'invalid_collection')
    collected_at = _epoch(collection.get('collected_at'))
    if collected_at is None:
        gaps.append('missing_collection_time')
    elif collected_at > now + FUTURE_TOLERANCE_SECONDS:
        gaps.append('future_collection')
        collected_at = None
    elif now - collected_at > max_age_seconds:
        gaps.append('stale')
    truncated = collection.get('truncated', False)
    if not isinstance(truncated, bool):
        gaps.append('invalid_collection')
    elif truncated:
        gaps.append('truncated')
    entries = collection.get('devices', [])
    if not isinstance(entries, list):
        gaps.append('invalid_collection')
        entries = []

    unreadable = {'unsupported_source', 'invalid_collection', 'missing_collection_time', 'future_collection',
                  *COLLECTOR_ERRORS}
    if unreadable.intersection(gaps) or collected_at is None:
        return _result('unknown', gaps, collected_at, [], totals)

    totals['devices_listed'] = len(entries)
    if not entries:
        gaps.append('no_devices')
    if len(entries) > MAX_DEVICES:
        gaps.append('too_many_devices')
        entries = entries[:MAX_DEVICES]

    devices: list[dict[str, Any]] = []
    seen: set[str] = set()
    total_bytes = 0
    for entry in entries:
        output = _get(entry, 'output')
        size = len(output.encode('utf-8', errors='replace')) if isinstance(output, str) else 0
        if size > MAX_DEVICE_OUTPUT_BYTES or total_bytes + size > MAX_TOTAL_OUTPUT_BYTES:
            if 'output_too_large' not in gaps:
                gaps.append('output_too_large')
            continue
        total_bytes += size
        name = _get(entry, 'device')
        if isinstance(name, str) and name in seen:
            if 'duplicate_device' not in gaps:
                gaps.append('duplicate_device')
            continue
        if isinstance(name, str):
            seen.add(name)
        device = summarise_device(entry)
        devices.append(device)
        totals['devices_read'] += 1
        totals[device['status']] += 1
        if not device['complete'] and 'device_gaps' not in gaps:
            gaps.append('device_gaps')

    if totals['failing']:
        status = 'failing'
    elif totals['attention']:
        status = 'attention'
    elif gaps:
        status = 'unknown'
    else:
        status = 'clear'
    return _result(status, gaps, collected_at, devices, totals)
