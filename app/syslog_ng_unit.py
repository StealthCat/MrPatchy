"""Pure syslog-ng.service unit evidence contract (#1570 increment 10).

Defines what an agent must observe, and what it may keep, so that the
controller can resolve the effective ``syslog-ng.service`` with
``app.systemd_units.resolve`` and evaluate its command line:

- ``observation_paths`` lists, for every systemd system search directory, the
  fragment path and the drop-in directories systemd reads for the unit:
  ``syslog-ng.service.d``, the dash-prefix ``syslog-.service.d`` and the
  unit-type ``service.d``. Aliases are not derived here; an alias symlink in a
  search directory adds its own drop-in directories, so callers pass the alias
  names they observed.
- ``reduce_unit_text`` keeps only what the resolver and the syslog-ng
  command-line evaluation read: section headers, ``[Service]`` settings in
  ``KEPT_SERVICE_KEYS``, the ``[Install]`` unit names that decide whether the
  unit is static, and ``Environment=`` lines that are empty resets or
  name ``SYSLOGNG_OPTS``. Descriptions, documentation, other settings and other
  environment variables are dropped. An unquoted line keeps only its
  ``SYSLOGNG_OPTS=`` words; a quoted or escaped one becomes the fixed
  ``"SYSLOGNG_OPTS=withheld"`` so it still yields the same quoting gap without
  carrying other values. Parse problems are kept as fixed marker lines, and an
  empty (masking) file stays empty while any other file stays non-empty.

The reduced unit is only for the syslog-ng command-line evaluation: its
resolved ``exec`` map holds ExecStart= alone, so it must not replace the
general Startup Files unit record (ExecStartPre=, ExecReload= and the other
commands are dropped).

The reduction is a fixed point: reducing reduced text returns it unchanged,
so a controller can reject an agent report that holds anything more. It
performs no I/O, runs nothing and never authorizes a response action.
"""
from __future__ import annotations

import posixpath
from collections.abc import Iterable
from typing import Any

from . import systemd_units

REDUCTION_VERSION = 1
UNIT_NAME = 'syslog-ng.service'
VARIABLE = 'SYSLOGNG_OPTS'
MAX_TEXT = systemd_units.MAX_TEXT
KEPT_SECTIONS = ('Unit', 'Service', 'Install')
KEPT_SERVICE_KEYS = frozenset({'ExecStart', 'EnvironmentFile', 'Type', 'User', 'Group',
                               'DynamicUser', 'RootDirectory'})
# The resolver's enablement state (static versus disabled) reads these unit names.
KEPT_INSTALL_KEYS = frozenset({'WantedBy', 'RequiredBy', 'Alias'})
WITHHELD_ENVIRONMENT = '"SYSLOGNG_OPTS=withheld"'
# Marker lines that reproduce systemd_units.parse_unit_text problems without the original text.
_MALFORMED = 'malformed'
_OVERLONG_KEY = 'Overlong'
_MARKER_SECTION = '[X-Reduced-Problems]'  # never a kept section, so markers survive re-reduction once
_NON_EMPTY = '[Unit]'


def dropin_dirs(name: str) -> list[str]:
    """Drop-in directory names systemd reads for one unit name, most specific first."""
    parts = systemd_units.parse_name(name)
    if parts is None:
        raise ValueError('invalid unit name')
    return systemd_units._dropin_dirs(parts)


def observation_paths(aliases: Iterable[str] = ()) -> dict[str, Any]:
    """Paths an agent must observe for ``syslog-ng.service`` and the given alias names.

    ``units`` are fragment (or symlink) paths; ``dropin_dirs`` are directories
    whose ``*.conf`` entries are drop-ins. Every system search directory is
    listed, highest precedence first.
    """
    names = [UNIT_NAME]
    for alias in aliases:
        parts = systemd_units.parse_name(alias)
        if parts is None or parts['type'] != 'service' or parts['instance'] is not None:
            raise ValueError('invalid alias')
        if alias not in names:
            names.append(alias)
    dirs: list[str] = []
    for name in names:
        for d in dropin_dirs(name):
            if d not in dirs:
                dirs.append(d)
    roots = [root for root, _ in systemd_units.SEARCH_PATHS]
    return {
        'units': [posixpath.join(root, name) for root in roots for name in names],
        'dropin_dirs': [posixpath.join(root, d) for root in roots for d in dirs],
    }


def _logical_lines(text: str) -> tuple[list[str], bool]:
    """Lines as systemd_units.parse_unit_text joins them, and whether a continuation dangles."""
    out: list[str] = []
    pending = ''
    for raw in text.splitlines():
        line = pending + raw.strip() if pending else raw.strip()
        pending = ''
        if line.endswith('\\'):
            pending = line[:-1].rstrip() + ' '
            continue
        out.append(line)
    return out, bool(pending)


def _reduce_environment(value: str) -> str | None:
    """The kept form of one Environment= value, or None to drop it."""
    if value == '':
        return ''
    if VARIABLE not in value.replace('"', '').replace("'", ''):
        return None
    if any(ch in value for ch in '\'"\\%$'):
        return WITHHELD_ENVIRONMENT
    words = [w for w in value.split() if w.partition('=')[0] == VARIABLE and '=' in w]
    return ' '.join(words) if words else None


def reduce_unit_text(text: str) -> str | None:
    """Reduce one unit fragment or drop-in; None when the text is over ``MAX_TEXT`` characters."""
    if not isinstance(text, str):
        raise TypeError('unit text must be a string')
    if len(text) > MAX_TEXT:
        return None
    if text.strip() == '':
        return ''
    lines, dangling = _logical_lines(text)
    out: list[str] = []
    problems: set[str] = set()
    current: str | None = None
    for line in lines:
        if not line or line[0] in '#;':
            continue
        if line.startswith('[') and line.endswith(']'):
            current = line[1:-1].strip()
            if current in KEPT_SECTIONS:
                out.append(f'[{current}]')
            continue
        if '=' not in line or current is None:
            problems.add('malformed_line')
            continue
        key, value = (part.strip() for part in line.split('=', 1))
        if not key:
            problems.add('malformed_line')
            continue
        if len(value) > systemd_units.MAX_VALUE:
            problems.add('overlong_value')
            continue
        if current == 'Install' and key in KEPT_INSTALL_KEYS:
            out.append(f'{key}={value}')
        if current != 'Service':
            continue
        if key in KEPT_SERVICE_KEYS:
            out.append(f'{key}={value}')
        elif key == 'Environment':
            kept = _reduce_environment(value)
            if kept is not None:
                out.append(f'Environment={kept}')
    # Markers go first (before any section) or into a trailing section that is never kept, so
    # they never change which section a kept setting belongs to.
    head = [_MALFORMED] if 'malformed_line' in problems else []
    tail: list[str] = []
    if 'overlong_value' in problems:
        tail += [_MARKER_SECTION, f'{_OVERLONG_KEY}=' + 'x' * (systemd_units.MAX_VALUE + 1)]
    if dangling:
        tail += [_MARKER_SECTION, _OVERLONG_KEY + '=\\']
    reduced = head + out + tail
    if not reduced:
        reduced = [_NON_EMPTY]
    return '\n'.join(reduced) + '\n'


def is_reduced(text: Any) -> bool:
    """Whether ``text`` is exactly what ``reduce_unit_text`` emits for some unit text."""
    return isinstance(text, str) and len(text) <= MAX_TEXT and reduce_unit_text(text) == text
