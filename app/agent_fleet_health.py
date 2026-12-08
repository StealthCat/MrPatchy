"""Read-only, redacted fleet view of managed endpoint-agent health (roadmap H).

The view reuses the retained per-server agent verification written by
``agent_maintenance.inspect`` and the telemetry collection time. It never runs
an inspection, queues a repair, or changes policy or authorization.
"""
import math
import time

from sqlalchemy import select
from sqlalchemy.orm import load_only

from .agent_spool_health import STALE_SECONDS as TELEMETRY_STALE_SECONDS
from .db import Host, Session, Setting

PAGE_SIZE = 50
VERIFICATION_STALE_SECONDS = 600
CLOCK_SKEW_SECONDS = 120
SYSTEMD_UNIT = '/etc/systemd/system/mrpatchy-agent.service'
HEALTH_ORDER = ('offline', 'degraded', 'unknown', 'healthy')
_RANK = {name: index for index, name in enumerate(HEALTH_ORDER)}
VERIFICATION_STATES = ('current', 'outdated', 'drifted', 'blocked', 'unavailable')
GAPS = [
    'Only enabled, non-deleted servers are listed. Disabled servers are not monitored.',
    'Verification is a periodic read-only receipt over the management connection, not independent attestation of a compromised host.',
    'Deployment type is shown only when the retained receipt names the expected systemd unit; otherwise it is not verified.',
    'Resource metrics are the agent\'s own root file system and memory observations from the retained telemetry; they are advisory, never change the health state and are not shown when telemetry is missing or future-dated.',
    'Clock synchronization is the kernel\'s own NTP discipline flag and error estimate read by the agent; it does not compare the server clock with the controller or name the time source, and older agents do not send it.',
    'Readiness and alerts for endpoint agents are not assessed here.',
]
LOW_AVAILABLE_PERCENT = 10
_MAX_COUNT = 2 ** 63 - 1
UNINTERPRETABLE = 'The retained agent records could not be interpreted, so this server\'s agent state is unknown.'


def _timestamp(value):
    """Return a positive finite epoch time, or None. Never raises for oversized integers (#1195)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int):
        if value <= 0:
            return None
        try:
            value = float(value)
        except OverflowError:  # beyond float range: unknown, exactly like an infinite float
            return None
    return value if math.isfinite(value) and value > 0 else None


def _count(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= _MAX_COUNT:
        return None
    return value


def _capacity(entry, unit):
    """Validate one collected capacity record; anything inconsistent is unknown (None)."""
    if not isinstance(entry, dict) or entry.get('state') != 'collected' or entry.get('unit') != unit:
        return None
    total, available = _count(entry.get('total')), _count(entry.get('available'))
    if total is None or available is None or total == 0 or available > total:
        return None
    used = entry.get('used', total - available)
    used = _count(used)
    if used is None or used > total:
        return None
    return {'total': total, 'available': available,
            'available_percent': round(available * 100 / total, 1), 'used_percent': round(used * 100 / total, 1)}


def _pressure(entry):
    """Return the validated PSI ``some avg60`` percentage, or None when unknown."""
    if not isinstance(entry, dict) or entry.get('state') != 'collected' or entry.get('unit') != 'percent-stalled':
        return None
    some = entry.get('some')
    value = some.get('avg60') if isinstance(some, dict) else None
    # Compare bounds before any float conversion: an integer beyond float range must be unknown, not raise (#1195).
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if not 0 <= value <= 100:
        return None
    return round(float(value), 2)


_CLOCK_STATES = ('synchronized', 'unsynchronized')
_CLOCK_LIMIT = 10 ** 12


def _microseconds(value, signed=False):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    # Only floats can be non-finite; math.isfinite() on an int beyond float range raises OverflowError.
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if abs(value) > _CLOCK_LIMIT or (value < 0 and not signed):
        return None
    return float(value)


def _clock(entry):
    """Validate the agent's kernel clock-discipline record; anything inconsistent is unknown (None)."""
    if not isinstance(entry, dict) or entry.get('state') not in _CLOCK_STATES or entry.get('unit') != 'microseconds':
        return None
    unsync = entry.get('kernel_unsync')
    if not isinstance(unsync, bool):
        return None
    max_error = _microseconds(entry.get('max_error'))
    estimated = _microseconds(entry.get('estimated_error'))
    offset = _microseconds(entry.get('offset'), signed=True)
    if max_error is None or estimated is None or offset is None:
        return None
    synchronized = entry['state'] == 'synchronized'
    if synchronized != (max_error < 16_000_000):
        return None  # contradicts the maxerror rule the agent applies (STA_UNSYNC is informational)
    return {'synchronized': synchronized, 'max_error_ms': round(max_error / 1000, 3),
            'estimated_error_ms': round(estimated / 1000, 3), 'offset_ms': round(offset / 1000, 3)}


def _record(telemetry, key):
    record = telemetry.get(key)
    return record if isinstance(record, dict) and record.get('version') == 1 else None


# The fixed paths the agent may report in ``mount_capacity`` (target/agent.py SEPARATE_MOUNTS, #2089).
SEPARATE_MOUNT_PATHS = ('/boot', '/boot/efi', '/var')


def separate_mounts(telemetry):
    """Validate the agent's separate-mount capacity record. Pure and redacted.

    Returns None when the record is absent (older agents) or malformed as a whole (wrong
    version, not a list, an unexpected or duplicated path). Otherwise returns one entry per
    fixed path: ``{'mount': 'separate', 'disk': ..., 'inodes': ..., 'inodes_applicable': bool}`` with
    validated capacity (``None`` when unknown), ``{'mount': 'not-separate'}``, or ``{'mount': 'unknown'}`` for a
    path the agent could not read or did not report.
    """
    record = _record(telemetry, 'mount_capacity') if isinstance(telemetry, dict) else None
    paths = record.get('paths') if record is not None else None
    if not isinstance(paths, list) or len(paths) > len(SEPARATE_MOUNT_PATHS):
        return None
    result = {}
    for entry in paths:
        path = entry.get('path') if isinstance(entry, dict) else None
        if path not in SEPARATE_MOUNT_PATHS or path in result:
            return None
        mount = entry.get('mount')
        if mount == 'separate':
            gaps = entry.get('gaps')
            # File systems without inode accounting (vfat EFI partitions) report f_files=0; the agent
            # records that as an 'unsupported' inode gap, which is not-applicable rather than unknown.
            unsupported = isinstance(gaps, list) and {'signal': 'inodes', 'reason': 'unsupported'} in gaps
            result[path] = {'mount': 'separate', 'disk': _capacity(entry.get('bytes'), 'bytes'),
                            'inodes': _capacity(entry.get('inodes'), 'inodes'),
                            'inodes_applicable': not unsupported}
        elif mount == 'not-separate':
            result[path] = {'mount': 'not-separate'}
        else:
            result[path] = {'mount': 'unknown'}
    return {path: result.get(path, {'mount': 'unknown'}) for path in SEPARATE_MOUNT_PATHS}


def resources(telemetry, telemetry_state):
    """Summarize the agent's retained resource observations. Pure, advisory and redacted.

    Only validated numbers are returned; malformed, inconsistent or agent-reported
    unknown signals are ``None``. Nothing here changes the health classification.
    """
    empty = {'disk': None, 'inodes': None, 'memory': None, 'cpu_pressure_avg60': None,
             'memory_pressure_avg60': None, 'clock': None, 'attention': []}
    if telemetry_state not in ('fresh', 'stale') or not isinstance(telemetry, dict):
        return {'state': 'unavailable', **empty}
    device, pressure = _record(telemetry, 'device_health'), _record(telemetry, 'resource_pressure')
    sync = _record(telemetry, 'clock_sync')
    if device is None and pressure is None and sync is None:
        return {'state': 'absent', **empty}
    result = {'state': 'present', **empty}
    if device is not None:
        result['disk'] = _capacity(device.get('bytes'), 'bytes')
        result['inodes'] = _capacity(device.get('inodes'), 'inodes')
    if pressure is not None:
        memory = _capacity(pressure.get('memory_capacity'), 'bytes')
        result['memory'] = None if memory is None else {
            key: memory[key] for key in ('total', 'available', 'available_percent')}
        result['cpu_pressure_avg60'] = _pressure(pressure.get('cpu'))
        result['memory_pressure_avg60'] = _pressure(pressure.get('memory'))
    if sync is not None:
        result['clock'] = _clock(sync)
    for key, code in (('disk', 'disk-space-low'), ('inodes', 'disk-inodes-low'), ('memory', 'memory-low')):
        if result[key] is not None and result[key]['available_percent'] <= LOW_AVAILABLE_PERCENT:
            result['attention'].append(code)
    if result['clock'] is not None and not result['clock']['synchronized']:
        result['attention'].append('clock-unsynchronized')
    return result


def _deployment_type(status):
    report = status.get('report') if isinstance(status, dict) else None
    if isinstance(report, dict) and report.get('unit_path') == SYSTEMD_UNIT and status.get('state') != 'unavailable':
        return 'systemd'
    return None


def telemetry_state(telemetry, now):
    """Return (state, collected) for retained telemetry: fresh, stale, missing or invalid (future-dated)."""
    collected = _timestamp(telemetry.get('collected') if isinstance(telemetry, dict) else None)
    if collected is not None and collected > now + CLOCK_SKEW_SECONDS:
        return 'invalid', collected
    if collected is None:
        return 'missing', None
    return ('stale' if now - collected > TELEMETRY_STALE_SECONDS else 'fresh'), collected


def classify(host, status, now):
    """Classify one server's agent from retained records. Pure; returns redacted fields only."""
    telemetry, collected = telemetry_state(host.telemetry, now)
    status = status if isinstance(status, dict) else None
    state = status.get('state') if status else None
    state = state if state in VERIFICATION_STATES else None
    checked = _timestamp(status.get('checked')) if status else None
    issues = status.get('issues') if status else None
    issue_count = len(issues) if isinstance(issues, list) else 0
    age = None if checked is None else max(0.0, now - checked)
    row = {
        'host_id': host.id, 'name': host.name,
        'deployment_type': _deployment_type(status),
        'verification': {'state': state, 'checked': checked, 'age_seconds': None if age is None else math.floor(age),
                         'issue_count': issue_count},
        'telemetry': {'state': telemetry, 'collected': collected if telemetry != 'invalid' else None},
        'resources': resources(host.telemetry, telemetry),
    }

    def result(health, reason):
        row['health'] = health
        row['reason'] = reason
        return row

    if host.state == 'enrolling':
        return result('unknown', 'Enrollment is incomplete, so the agent has not been verified yet.')
    if state == 'unavailable':
        return result('offline', 'The last live agent verification could not be completed over the management connection.')
    if host.state == 'offline':
        return result('offline', 'The last telemetry collection failed; the server is marked offline.')
    if status is None or state is None or checked is None:
        return result('unknown', 'No valid agent verification has been recorded yet.')
    if checked > now + CLOCK_SKEW_SECONDS:
        return result('unknown', 'The recorded verification time is in the future; the current state cannot be trusted.')
    if age > VERIFICATION_STALE_SECONDS:
        return result('unknown', f'The last verification is older than {VERIFICATION_STALE_SECONDS} seconds; the current state is unknown.')
    if state == 'blocked':
        return result('degraded', 'Verification found changes that need administrator review before repair.')
    if state == 'drifted':
        return result('degraded', 'Verification found unexpected managed-file or service drift.')
    if state == 'outdated':
        return result('degraded', 'Managed helpers are verified but outdated.')
    if telemetry == 'invalid':
        return result('unknown', 'Telemetry reports a future collection time; freshness cannot be verified.')
    if telemetry != 'fresh':
        return result('degraded', f'The agent is verified, but telemetry is {telemetry} (older than {TELEMETRY_STALE_SECONDS} seconds or absent).')
    return result('healthy', 'The agent is verified current and telemetry is fresh.')


def _unknown_row(host):
    return {'host_id': host.id, 'name': host.name, 'deployment_type': None,
            'verification': {'state': None, 'checked': None, 'age_seconds': None, 'issue_count': 0},
            'telemetry': {'state': 'missing', 'collected': None},
            'resources': resources(None, 'missing'), 'health': 'unknown', 'reason': UNINTERPRETABLE}


def _classify_guarded(host, status, now):
    """One host's malformed retained record must not hide agent health for the whole fleet (#1195)."""
    try:
        return classify(host, status, now)
    except (ArithmeticError, TypeError, ValueError):
        return _unknown_row(host)


def page(offset=0, now=None):
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError('Offset must be a non-negative integer')
    now = time.time() if now is None else now
    with Session() as s:
        query = select(Host).options(load_only(Host.id, Host.name, Host.state, Host.telemetry)).where(
            Host.deleted_at == 0, Host.enabled == True)  # noqa: E712
        hosts = s.scalars(query).all()
        keys = ['agent-status:' + host.id for host in hosts]
        statuses = {}
        for start in range(0, len(keys), 500):
            for row in s.scalars(select(Setting).where(Setting.key.in_(keys[start:start + 500]))):
                statuses[row.key[len('agent-status:'):]] = row.value
        rows = [_classify_guarded(host, statuses.get(host.id), now) for host in hosts]
    rows.sort(key=lambda row: (_RANK[row['health']], (row['name'] or '').lower(), row['host_id']))
    counts = {name: 0 for name in HEALTH_ORDER}
    for row in rows:
        counts[row['health']] += 1
    items = rows[offset:offset + PAGE_SIZE]
    return {'generated_at': now, 'items': items, 'offset': offset, 'limit': PAGE_SIZE, 'total': len(rows),
            'more': offset + PAGE_SIZE < len(rows), 'counts': counts,
            'verification_stale_seconds': VERIFICATION_STALE_SECONDS,
            'telemetry_stale_seconds': TELEMETRY_STALE_SECONDS,
            'low_available_percent': LOW_AVAILABLE_PERCENT, 'gaps': GAPS}
