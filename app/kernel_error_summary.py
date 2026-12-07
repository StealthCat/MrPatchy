"""Pure kernel-error summary contract for device health (#2346, part of #342).

Takes one captured ``journalctl --dmesg --output=json --no-pager --since=@<epoch>``
collection and summarises recognised kernel error messages in fixed
categories. It never reads a log, runs a command, changes the server or
authorizes a response action.

Input is a mapping:

* ``source``: must be ``'journal'``. Any other source is an explicit gap.
* ``collected_at``: when the collection finished, as an ISO 8601 string with an
  offset or as epoch seconds.
* ``window_seconds``: how far back the collection asked for (60 seconds to
  30 days).
* ``error``: ``None`` or a collector error code: ``tool_missing``,
  ``permission_denied``, ``timeout`` or ``unsupported``.
* ``truncated``: whether the collector stopped reading before the end.
* ``output``: journald JSON export, one object per line.

Each journald entry is read from ``MESSAGE`` (a string, or a byte array for
non-UTF-8 text), ``PRIORITY`` (``"0"``..``"7"``), ``__REALTIME_TIMESTAMP``
(microseconds since the epoch) and the optional ``_BOOT_ID``.

Recognised messages count at any priority because several (for example
``invoked oom-killer``) are logged below ``err``. An unrecognised message
counts as ``other_error`` only at priority ``err`` (3) or above.

Any coverage gap makes the summary incomplete. An incomplete summary without
findings is ``unknown``, never ``clear``. Findings stay ``attention`` whether or
not coverage is complete. The result carries ``authorization: False`` and no
remediation.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

CONTRACT_VERSION = 1
SOURCE = 'journal'
COLLECTION_COMMAND = 'journalctl --dmesg --output=json --no-pager --since=@<epoch>'

MIN_WINDOW_SECONDS = 60
MAX_WINDOW_SECONDS = 30 * 24 * 3600
DEFAULT_MAX_AGE_SECONDS = 24 * 3600
FUTURE_TOLERANCE_SECONDS = 300
MAX_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_LINES = 5000
MAX_LINE_BYTES = 16 * 1024
MAX_SAMPLES = 3
MAX_SAMPLE_CHARS = 240
ERR_PRIORITY = 3

COLLECTOR_ERRORS = ('tool_missing', 'permission_denied', 'timeout', 'unsupported')

GAP_REASONS = {
    'unsupported_source': 'The collection does not come from the systemd journal, so it cannot be read by this contract.',
    'tool_missing': 'journalctl is not available on the server, so kernel messages are unknown.',
    'permission_denied': 'The collector could not read the kernel journal, so kernel messages are unknown.',
    'timeout': 'Reading the kernel journal timed out, so kernel messages are unknown.',
    'unsupported': 'The server does not keep a readable kernel journal, so kernel messages are unknown.',
    'invalid_collection': 'The collection is malformed, so kernel messages are unknown.',
    'missing_collection_time': 'The collection time is missing or invalid, so kernel messages are unknown.',
    'future_collection': 'The collection time is in the future, so kernel messages are unknown.',
    'stale': 'The collection is older than the allowed age, so current kernel messages are unknown.',
    'invalid_window': 'The collection window is missing or outside 60 seconds to 30 days.',
    'truncated': 'The collector stopped before the end of the journal, so later messages are unknown.',
    'output_too_large': 'The output exceeds the size or line limit, so only part of it was read.',
    'malformed_entries': 'Some journal lines could not be read.',
    'future_entries': 'Some entries are dated after the collection time and were not counted.',
}

# Fixed order. The first category whose pattern matches wins, so a filesystem
# error that mentions I/O counts once, as filesystem.
CATEGORIES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ('hardware', 'high',
     'Hardware or machine-check errors were reported. Check the vendor hardware diagnostics before patching or rebooting.',
     (r'\[Hardware Error\]', r'\bMachine check events logged\b', r'\bmce: .*\berror\b',
      r'\bEDAC\b.*\b(?:CE|UE)\b', r'\bPCIe Bus Error\b', r'\bAER: .*\b(?:Uncorrected|Corrected)\b.*\berror\b')),
    ('filesystem', 'high',
     'A file system reported errors or was shut down. Check it before installing packages.',
     (r'\bEXT[234]-fs (?:error|warning)\b', r'\bEXT[234]-fs \([^)]*\): (?:error|ext[234]_\w+:\d+: )',
      r'\bXFS \([^)]*\): (?:Corruption|Metadata corruption|metadata I/O error|Log I/O Error|'
      r'Filesystem has been shut down|xfs_do_force_shutdown)',
      r'\bBTRFS (?:error|critical)\b', r'\bRemounting filesystem read-only\b', r'\bFAT-fs \([^)]*\): error\b')),
    ('storage_io', 'high',
     'A disk or storage controller reported I/O errors. Check the device before patching.',
     (r'\bI/O error\b', r'\bblk_update_request\b', r'\bcritical medium error\b', r'\bUnrecovered read error\b',
      r'\bnvme\d+(?:n\d+)?: (?:I/O \d+ QID \d+ timeout|controller is down|Device not ready|Removing after probe failure)',
      r'\bata\d+(?:\.\d+)?: (?:exception Emask|failed command|hard resetting link|SError)',
      r'\bsd \S+: \[\w+\] (?:tag#\d+ )?(?:FAILED Result|Sense Key : (?:Medium|Hardware) Error)')),
    ('kernel_fault', 'high',
     'The kernel reported an internal fault. The server may be unstable until it is restarted.',
     (r'\bKernel panic\b', r'\bkernel BUG at\b', r'^BUG: ', r'\bOops: ', r'\bgeneral protection fault\b',
      r'\bUnable to handle kernel\b', r'\bWARNING: CPU: \d+ PID: \d+')),
    ('lockup', 'high',
     'A CPU or task stopped responding for a long time. Check load and hardware before patching.',
     (r'\bsoft lockup\b', r'\bhard LOCKUP\b', r'\btask \S+:\d+ blocked for more than \d+ seconds\b',
      r'\brcu(?:_\w+)?: INFO: rcu_\w+ (?:self-)?detected stalls?\b', r'\bdetected stalls? on CPUs?/tasks\b')),
    ('out_of_memory', 'medium',
     'The kernel killed processes because memory ran out. Package scripts can be killed the same way.',
     (r'\bOut of memory: Killed process\b', r'\binvoked oom-killer\b', r'\boom-kill:',
      r'\bMemory cgroup out of memory\b', r'\boom_reaper: reaped process\b')),
)
OTHER_CATEGORY = ('other_error', 'low',
                  'Other kernel errors were logged. Review them on the server if the server misbehaves.')

_COMPILED = tuple((name, severity, guidance, tuple(re.compile(p) for p in patterns))
                  for name, severity, guidance, patterns in CATEGORIES)
_CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f]+')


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


def _message(value: Any) -> str | None:
    if isinstance(value, str):
        return value
    if isinstance(value, list) and value and all(isinstance(b, int) and not isinstance(b, bool) and 0 <= b <= 255
                                                 for b in value):
        return bytes(value).decode('utf-8', errors='replace')
    return None


def _sample(text: str) -> str:
    cleaned = _CONTROL.sub(' ', text).strip()
    if len(cleaned) > MAX_SAMPLE_CHARS:
        cleaned = cleaned[:MAX_SAMPLE_CHARS - 1] + '…'
    return cleaned


def classify(message: str) -> str | None:
    """Return the first matching category name, or None when unrecognised."""
    for name, _severity, _guidance, patterns in _COMPILED:
        if any(p.search(message) for p in patterns):
            return name
    return None


def _entry(line: str) -> tuple[str, int, float, str | None] | None:
    try:
        obj = json.loads(line)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    message = _message(obj.get('MESSAGE'))
    priority = obj.get('PRIORITY')
    stamp = obj.get('__REALTIME_TIMESTAMP')
    boot = obj.get('_BOOT_ID')
    if message is None or not isinstance(priority, str) or not re.fullmatch(r'[0-7]', priority):
        return None
    if not isinstance(stamp, str) or not re.fullmatch(r'\d{1,19}', stamp):
        return None
    if boot is not None and not (isinstance(boot, str) and re.fullmatch(r'[0-9a-f]{32}', boot)):
        return None
    return message, int(priority), int(stamp) / 1_000_000, boot


def _result(status: str, gaps: list[str], collected_at: float | None, window: int | None,
            categories: list[dict[str, Any]], totals: dict[str, int]) -> dict[str, Any]:
    ordered = [g for g in GAP_REASONS if g in gaps]
    return {
        'contract_version': CONTRACT_VERSION,
        'source': SOURCE,
        'collection_command': COLLECTION_COMMAND,
        'status': status,
        'complete': not ordered,
        'collected_at': _iso(collected_at) if collected_at is not None else None,
        'window_seconds': window,
        'window_start': _iso(collected_at - window) if collected_at is not None and window else None,
        'gaps': [{'code': g, 'reason': GAP_REASONS[g]} for g in ordered],
        'categories': categories,
        'totals': totals,
        'authorization': False,
        'remediation': None,
    }


def _empty_totals() -> dict[str, int]:
    return {'lines_read': 0, 'counted': 0, 'ignored_below_err': 0, 'outside_window': 0,
            'future': 0, 'malformed': 0}


def summarise(collection: Any, *, now: float, max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS) -> dict[str, Any]:
    """Summarise one kernel-journal collection evaluated at ``now`` (epoch seconds)."""
    totals = _empty_totals()
    if not isinstance(collection, dict):
        return _result('unknown', ['invalid_collection'], None, None, [], totals)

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
    window = collection.get('window_seconds')
    if isinstance(window, bool) or not isinstance(window, int) or not MIN_WINDOW_SECONDS <= window <= MAX_WINDOW_SECONDS:
        gaps.append('invalid_window')
        window = None
    truncated = collection.get('truncated', False)
    if not isinstance(truncated, bool):
        gaps.append('invalid_collection')
    elif truncated:
        gaps.append('truncated')
    output = collection.get('output', '')
    if not isinstance(output, str):
        gaps.append('invalid_collection')
        output = ''

    unreadable = {'unsupported_source', 'invalid_collection', 'missing_collection_time',
                  'future_collection', 'invalid_window', *COLLECTOR_ERRORS}
    if unreadable.intersection(gaps) or collected_at is None or window is None:
        return _result('unknown', gaps, collected_at, window, [], totals)

    raw = output.encode('utf-8', errors='replace')
    if len(raw) > MAX_OUTPUT_BYTES:
        gaps.append('output_too_large')
        output = raw[:MAX_OUTPUT_BYTES].decode('utf-8', errors='ignore')
        output = output[:output.rfind('\n') + 1] if '\n' in output else ''
    lines = [line for line in output.split('\n') if line.strip()]
    if len(lines) > MAX_LINES:
        if 'output_too_large' not in gaps:
            gaps.append('output_too_large')
        lines = lines[:MAX_LINES]

    start = collected_at - window
    found: dict[str, dict[str, Any]] = {}
    for line in lines:
        totals['lines_read'] += 1
        entry = _entry(line) if len(line.encode('utf-8', errors='replace')) <= MAX_LINE_BYTES else None
        if entry is None:
            totals['malformed'] += 1
            continue
        message, priority, stamp, boot = entry
        if stamp > collected_at + FUTURE_TOLERANCE_SECONDS:
            totals['future'] += 1
            continue
        if stamp < start or stamp > collected_at:
            totals['outside_window'] += 1
            continue
        name = classify(message)
        if name is None:
            if priority > ERR_PRIORITY:
                totals['ignored_below_err'] += 1
                continue
            name = OTHER_CATEGORY[0]
        totals['counted'] += 1
        record = found.setdefault(name, {'count': 0, 'first': stamp, 'last': stamp, 'boots': set(), 'samples': []})
        record['count'] += 1
        record['first'] = min(record['first'], stamp)
        record['last'] = max(record['last'], stamp)
        record['boots'].add(boot)
        sample = _sample(message)
        if len(record['samples']) < MAX_SAMPLES and sample and sample not in record['samples']:
            record['samples'].append(sample)
    if totals['malformed']:
        gaps.append('malformed_entries')
    if totals['future']:
        gaps.append('future_entries')

    categories = []
    for name, severity, guidance, _patterns in (*_COMPILED, (*OTHER_CATEGORY, ())):
        record = found.get(name)
        if record is None:
            continue
        categories.append({
            'category': name,
            'severity': severity,
            'count': record['count'],
            'first_seen': _iso(record['first']),
            'last_seen': _iso(record['last']),
            'boot_count': len(record['boots'] - {None}),
            'samples': record['samples'],
            'guidance': guidance,
        })
    if categories:
        status = 'attention'
    elif gaps:
        status = 'unknown'
    else:
        status = 'clear'
    return _result(status, gaps, collected_at, window, categories, totals)
