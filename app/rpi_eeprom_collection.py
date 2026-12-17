"""Read-only Raspberry Pi boot-EEPROM collection result for one server (#1964, part of #402).

The ``rpi-eeprom-status`` bridge action reads the board model and, only on a
board with a boot EEPROM, runs ``rpi-eeprom-update`` without any flag,
``vcgencmd bootloader_version`` and ``systemctl is-active``/``is-enabled`` for the
auto-update unit. This module validates that untrusted target report and passes it
to the pure ``rpi_eeprom.classify_collection`` contract. A non-Pi or unsupported
board is ``unsupported_model``, a missing tool is ``missing_tool`` (distinct from a
failed run), and empty or unrecognized output is never current. It performs no
I/O, persistence, staging, applying or cancelling.
"""
from __future__ import annotations

import re
import time
from typing import Any

from . import rpi_eeprom

REQUEST = {'action': 'rpi-eeprom-status'}
# One 30-second status read, a 10-second version read and two 5-second unit reads,
# plus transport overhead.
TIMEOUT = 90
SECTION_STATUSES = ('completed', 'timeout', 'output_limit', 'failed', 'missing_tool')
_ACTIVE = {'active': True, 'reloading': True, 'inactive': False, 'failed': False}
_UNIT_STATE = re.compile(r'[a-z-]{1,32}')
_VERSION = re.compile(r'^\s*version\s+([0-9a-f]{7,64})\b(?:\s*\(([a-z-]{1,32})\))?', re.IGNORECASE | re.MULTILINE)
_NUMBER = {'timestamp': re.compile(r'^\s*timestamp\s+(\d{1,12})\s*$', re.MULTILINE),
           'update_time': re.compile(r'^\s*update-time\s+(\d{1,12})\s*$', re.MULTILINE)}


def _section(raw: Any) -> dict[str, Any] | None:
    """Return one validated command section, or None when it is malformed."""
    if not isinstance(raw, dict) or raw.get('status') not in SECTION_STATUSES:
        return None
    code = raw.get('exit_code')
    output = raw.get('output')
    if isinstance(output, str) and len(output.encode('utf-8', errors='replace')) > rpi_eeprom.MAX_OUTPUT:
        return {'status': 'output_limit', 'exit_code': None, 'output': None}
    return {'status': raw['status'], 'exit_code': code if type(code) is int else None,
            'output': output[:rpi_eeprom.MAX_OUTPUT] if isinstance(output, str) else None}


def bootloader_version(raw: Any) -> dict[str, Any]:
    """Parse ``vcgencmd bootloader_version``; the running bootloader is reported, never trusted as current."""
    section = _section(raw)
    out: dict[str, Any] = {'status': 'malformed_output', 'version': None, 'build': None,
                           'timestamp': None, 'update_time': None}
    if section is None:
        return out
    if section['status'] != 'completed':
        return {**out, 'status': section['status']}
    text = section['output'] or ''
    match = _VERSION.search(text)
    if section['exit_code'] != 0 or match is None:
        return {**out, 'status': 'failed' if section['exit_code'] != 0 else 'malformed_output'}
    out.update(status='ok', version=match.group(1).lower(),
               build=match.group(2).lower() if match.group(2) else None)
    for key, pattern in _NUMBER.items():
        number = pattern.search(text)
        out[key] = int(number.group(1)) if number else None
    return out


def _unit_state(value: Any) -> str | None:
    return value if isinstance(value, str) and _UNIT_STATE.fullmatch(value) else None


def _unsupported(base: dict[str, Any]) -> dict[str, Any]:
    return {**base, 'status': 'unsupported_model', 'healthy': False,
            'reason': 'board has no supported boot EEPROM'}


def summarize(report: Any, *, now: float | None = None) -> dict[str, Any]:
    """Classify one live bridge report. ``observed_at`` is the controller's receipt
    time, so a skewed target clock cannot make the result look fresh."""
    now = time.time() if now is None else now
    valid = (isinstance(report, dict) and type(report.get('version')) is int and report['version'] == 1
             and isinstance(report.get('supported_model'), bool) and isinstance(report.get('tool_present'), bool))
    model = report.get('model') if valid and isinstance(report.get('model'), str) else None
    service = report.get('service') if valid and isinstance(report.get('service'), dict) else {}
    service_state = {'active': _unit_state(service.get('active')), 'enabled': _unit_state(service.get('enabled'))}
    result: dict[str, Any] = {
        'provider': 'rpi-eeprom', 'observed_at': now, 'model': model[:128] if model else None,
        'auto_update_service': service_state,
        'bootloader_version': bootloader_version(report.get('bootloader_version') if valid else None),
        'capabilities': rpi_eeprom.provider_capabilities(),
    }
    if not valid:
        classification = rpi_eeprom.classify_collection(
            {'tool_present': True, 'exit_code': None, 'output': '', 'observed_at': now}, now=now)
        classification['reason'] = 'malformed collection report'
        return {**result, 'classification': classification}
    if not report['supported_model']:
        base = rpi_eeprom.classify_collection({'tool_present': False}, now=now)
        return {**result, 'classification': _unsupported(base)}
    if not report['tool_present']:
        return {**result, 'classification': rpi_eeprom.classify_collection({'tool_present': False}, now=now)}
    status = _section(report.get('status'))
    if status is None or status['status'] == 'missing_tool':
        classification = rpi_eeprom.classify_collection(
            {'tool_present': True, 'exit_code': None, 'output': '', 'observed_at': now}, now=now)
        classification['reason'] = 'malformed collection report'
        return {**result, 'classification': classification}
    classification = rpi_eeprom.classify_collection({
        'tool_present': True,
        'exit_code': status['exit_code'] if status['status'] == 'completed' else None,
        'output': status['output'] or '',
        'observed_at': now,
        'service_active': _ACTIVE.get(service_state['active']),
        'timed_out': status['status'] == 'timeout',
    }, now=now)
    running = result['bootloader_version']['timestamp']
    if classification['healthy'] and running is not None and running != classification['detail']['current_epoch']:
        classification.update(status='stale_unknown', healthy=False,
                              reason='running bootloader and EEPROM tool report different build times')
    if status['status'] == 'output_limit':
        classification['reason'] = 'rpi-eeprom-update output exceeded its size limit'
    return {**result, 'classification': classification}
