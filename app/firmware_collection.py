"""Read-only fwupd collection result for one server (#1959, part of #397).

The ``firmware-inventory`` bridge action runs only ``fwupdmgr get-devices`` and
``fwupdmgr get-updates`` without a metadata refresh. This module validates that
untrusted target report and passes it to the pure
``firmware_inventory.classify_collection`` contract. Every collection failure keeps
its own status, and missing or empty output is never classified as current.
It performs no I/O, persistence, refresh, staging or installation.
"""
from __future__ import annotations

import time
from typing import Any

from . import firmware_inventory

REQUEST = {'action': 'firmware-inventory'}
# Two bounded 30-second listings on the target, plus transport overhead.
TIMEOUT = 90
SECTION_STATUSES = (
    'ok', 'nothing_to_do', 'permission_denied', 'daemon_unavailable', 'timeout',
    'output_limit', 'empty_output', 'invalid_json', 'malformed_output', 'failed',
)
COLLECTION_STATUSES = ('missing_tool', 'not_collected', *SECTION_STATUSES)
REASONS = {
    'missing_tool': 'fwupdmgr is not installed',
    'not_collected': 'the listing did not run',
    'nothing_to_do': 'fwupdmgr reported nothing to do without a listing',
    'permission_denied': 'fwupdmgr was refused permission',
    'daemon_unavailable': 'the fwupd daemon could not be reached',
    'timeout': 'fwupdmgr did not finish within its time limit',
    'output_limit': 'fwupdmgr output exceeded its size limit',
    'empty_output': 'fwupdmgr returned no output',
    'invalid_json': 'fwupdmgr returned invalid JSON',
    'malformed_output': 'fwupdmgr JSON has no device list',
    'failed': 'fwupdmgr failed',
}


def _section(raw: Any) -> dict[str, Any]:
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
        if code not in (0, 2) or not isinstance(payload, dict) or not isinstance(payload.get('Devices'), list):
            return {'status': 'malformed_output', 'exit_code': code, 'payload': None}
        return {'status': status, 'exit_code': code, 'payload': payload}
    return {'status': status, 'exit_code': code, 'payload': None}


def summarize(report: Any, *, now: float | None = None) -> dict[str, Any]:
    """Classify one live bridge report. ``observed_at`` is the controller's receipt
    time, so a skewed target clock cannot make the result look fresh."""
    now = time.time() if now is None else now
    if not isinstance(report, dict) or report.get('version') != 1 or not isinstance(report.get('tool_present'), bool):
        devices = updates = {'status': 'malformed_output', 'exit_code': None, 'payload': None}
        tool_present = None
    else:
        tool_present = report['tool_present']
        devices = _section(report.get('devices')) if tool_present else {'status': 'missing_tool', 'exit_code': None, 'payload': None}
        updates = _section(report.get('updates')) if tool_present else {'status': 'missing_tool', 'exit_code': None, 'payload': None}
    collected = devices['status'] == 'ok'
    status = 'missing_tool' if tool_present is False else devices['status']
    classification = firmware_inventory.classify_collection({
        'tool_present': tool_present is not False,
        'exit_code': 0 if collected else (devices['exit_code'] or 1),
        'devices': devices['payload'],
        'updates': updates['payload'] if collected and updates['status'] == 'ok' else None,
        'observed_at': now,
        'error': None if collected else 'collection ' + status + ': ' + REASONS.get(status, 'failed'),
    }, now=now)
    # Defense in depth: a release URI can carry credentials or tokens, so none is
    # returned even when an older or altered target sends one.
    for device in classification['devices']:
        for release in device.get('releases', []):
            release['uri'] = None
    return {
        'provider': 'fwupd',
        'observed_at': now,
        'collection': {
            'status': status,
            'devices': devices['status'],
            'updates': updates['status'],
            'reason': None if collected else REASONS.get(status, REASONS['failed']),
            'updates_reason': None if updates['status'] == 'ok' else REASONS.get(updates['status'], REASONS['failed']),
        },
        'classification': classification,
        'capabilities': firmware_inventory.provider_capabilities('fwupd'),
    }
