"""Pure D-Bus system-bus activation contract (roadmap F slice).

When a client asks the system bus for a well-known name that nobody owns yet
(``StartServiceByName`` or a message with auto-start), ``dbus-daemon
--system`` looks the name up in the activation entries it loaded from the
system service directories. On a systemd host (``--systemd-activation``) an
entry with ``SystemdService=`` is handed to systemd, which starts that unit;
the unit's own contract then decides what runs. Otherwise the daemon runs the
setuid-root ``dbus-daemon-launch-helper <name>``. The helper re-reads
``<name>.service`` itself, checks ``Name``, and ``execv``-s ``Exec`` as
``User`` (often ``root``). Any local client can trigger this, so these files
are on-demand execution triggers.

This module turns captured service-directory listings and file bytes into
those routes and commands. It performs no I/O, never runs the bus, the helper
or a program, never looks up an account and never authorizes a response
action. ``origin`` is ``not_assessed``; no result is a safety verdict.

Semantics follow dbus 1.14.10 (Ubuntu 24.04 ``dbus 1.14.10-4ubuntu4.1``):

- **Directories** (``dbus-sysdeps-util-unix.c``
  ``_dbus_get_standard_system_servicedirs``): ``<standard_system_servicedirs/>``
  is ``/usr/local/share``, ``/usr/share``, ``DBUS_DATADIR`` (``/usr/share``,
  a duplicate the config parser drops) and ``/lib``, each with
  ``/dbus-1/system-services``. A caller with a different ``system.conf``
  passes its own ordered list. A missing or unreadable directory is skipped.
- **Daemon entries** (``bus/activation.c`` ``update_directory``,
  ``update_desktop_file_entry``): directories are read in order and entries in
  ``readdir`` order. Only names ending ``.service`` are considered. A file that
  fails to load, lacks ``Name`` or ``Exec``, or offers a name that an earlier
  file already offered, is skipped. The first entry for a name wins. A file name
  other than ``<Name>.service`` is still loaded; the daemon only warns that it
  "will not work with system bus activation".
- **File format** (``bus/desktop-file.c``): files over 128 KiB, invalid UTF-8
  or NUL bytes fail to load. Lines end at LF, CR or CRLF. A line starting with
  ``#`` or containing only space/tab/CR/FF (up to the next LF) is skipped. A
  line starting with ``[`` must end with ``]`` and name a section of ASCII
  without controls or brackets. Other lines before any section fail the file.
  A key is ``[A-Za-z0-9-]+``; a key followed by ``[`` is a localized key and
  ignored. Spaces (not tabs) are allowed around ``=``. Values keep trailing
  whitespace and unescape ``\\s \\t \\n \\r \\\\``; any other escape or a
  trailing backslash fails the file. Duplicate sections and keys are kept, and
  lookups return the first ``[D-BUS Service]`` section and its first matching key.
- **Route** (``bus_activation_activate_service``): with systemd activation, an
  entry with ``SystemdService`` is handed to that unit and
  ``org.freedesktop.systemd1`` itself only waits. Otherwise an entry without
  ``User`` is refused ("Cannot do system-bus activation with no user") and the
  helper is run.
- **Helper** (``bus/activation-helper.c``): for each directory in order it
  tries ``<dir>/<name>.service``. A missing or unloadable file means trying the
  next directory. The first loaded file must have ``Name`` equal to the
  requested name, and ``Exec`` and ``User``, or activation fails. The helper
  clears the environment, switches to ``User`` (``getpwnam``, ``initgroups``)
  and ``execv``-s the argv. ``argv[0]`` is not searched in ``PATH``.
- **argv** (``dbus/dbus-shell.c`` ``_dbus_shell_parse_argv``): a GLib-derived
  tokenizer with dbus quirks. Space and tab separate words. LF always ends a
  word, even an empty one. The final word is always kept, even when empty.
  An unquoted ``#`` starts a comment anywhere and consumes the next LF.
  Backslash-LF is removed and other backslashes are kept for unquoting. An
  unclosed quote or a trailing backslash refuses the command line. Unquoting
  then removes quotes; inside double quotes a backslash escapes only
  ``" \\ ` $`` and LF.

Not modeled, so the result can only over-report: whether the account exists,
whether ``execv`` succeeds, bus policy (``<allow send_destination>``) that may
refuse the triggering message, AppArmor/SELinux mediation, and units started
by systemd (see the systemd contracts).
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Iterable, Mapping, Sequence

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('dbus-1.14.10',)
SECTION = 'D-BUS Service'
SUFFIX = '.service'
HELPER = '/usr/lib/dbus-1.0/dbus-daemon-launch-helper'
MAX_FILE_BYTES = 128 * 1024
MAX_FILES = 1024
SYSTEMD_NAME = 'org.freedesktop.systemd1'
DEFAULT_SERVICE_DIRS = (
    '/usr/local/share/dbus-1/system-services',
    '/usr/share/dbus-1/system-services',
    '/lib/dbus-1/system-services',
)
BLOCKING_GAPS = frozenset({'unobserved_directory', 'unobserved_file', 'input_limit'})

_KEY = re.compile(r'[A-Za-z0-9-]+')
_ESCAPES = {'s': ' ', 't': '\t', 'n': '\n', 'r': '\r', '\\': '\\'}


class LoadError(ValueError):
    """``bus_desktop_file_load`` refuses the file."""


class ArgvError(ValueError):
    """``_dbus_shell_parse_argv`` refuses the command line."""


_LINE_END = re.compile(r'\r\n|\r|\n')
_NOT_BLANK = re.compile(r'[^ \t\r\f]')


def _lines(text: str) -> Iterable[tuple[int, int, int]]:
    """Yield ``(start, end, next)`` per line, ending at LF, CR or CRLF.

    One forward pass: each character is examined once, so the cost is
    linear in the file length whatever mix of line ends it uses.
    """
    pos = 0
    n = len(text)
    for m in _LINE_END.finditer(text):
        yield pos, m.start(), m.end()
        pos = m.end()
    if pos < n:
        yield pos, n, n


class _BlankScanner:
    """Port of ``is_blank_line``: it scans to the next LF, not CR.

    Queries arrive at increasing positions (line starts), so the first
    character outside ``' \\t\\r\\f'`` at or after the last query is cached
    and only searched again once a query passes it.  The total scan is
    therefore linear in the file length, even for CR-only files whose
    LF-scoped span covers every following line.
    """

    def __init__(self, text: str) -> None:
        self._text = text
        self._stop = -1  # first non-blank-set index >= last query, or len

    def __call__(self, pos: int) -> bool:
        if self._stop < pos:
            m = _NOT_BLANK.search(self._text, pos)
            self._stop = m.start() if m else len(self._text)
        stop = self._stop
        return stop >= len(self._text) or self._text[stop] == '\n'


def _is_blank(text: str, pos: int) -> bool:
    """Single-query form of :class:`_BlankScanner`."""
    return _BlankScanner(text)(pos)


def _unescape(value: str) -> str:
    out = []
    i = 0
    while i < len(value):
        c = value[i]
        if c == '\\':
            i += 1
            if i >= len(value):
                raise LoadError('escape_at_end')
            if value[i] not in _ESCAPES:
                raise LoadError('invalid_escape')
            out.append(_ESCAPES[value[i]])
        else:
            out.append(c)
        i += 1
    return ''.join(out)


def load(data: bytes) -> list[tuple[str, list[tuple[str, str]]]]:
    """Port of ``bus_desktop_file_load``; returns ordered sections and lines."""
    if len(data) > MAX_FILE_BYTES:
        raise LoadError('too_large')
    if b'\x00' in data:
        raise LoadError('invalid_utf8')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise LoadError('invalid_utf8') from exc
    sections: list[tuple[str, list[tuple[str, str]]]] = []
    is_blank = _BlankScanner(text)
    for start, end, _next in _lines(text):
        if text.startswith('[', start):
            if end - start <= 2 or text[end - 1] != ']':
                raise LoadError('invalid_section_header')
            name = text[start + 1:end - 1]
            if any(ord(c) <= 0x1f or ord(c) >= 0x7f or c in '[]' for c in name):
                raise LoadError('invalid_section_name')
            sections.append((name, []))
            continue
        if is_blank(start) or text.startswith('#', start):
            continue
        if not sections:
            raise LoadError('key_before_section')
        m = _KEY.match(text, start, end)
        if not m:
            raise LoadError('empty_key')
        p = m.end()
        if p < end and text[p] == '[':
            continue  # localized key, ignored
        while p < end and text[p] == ' ':
            p += 1
        if p < end and text[p] != '=':
            raise LoadError('invalid_key')
        if p == end:
            raise LoadError('no_equals')
        p += 1
        while p < end and text[p] == ' ':
            p += 1
        sections[-1][1].append((m.group(0), _unescape(text[p:end])))
    return sections


def get(sections: Sequence[tuple[str, Sequence[tuple[str, str]]]], key: str,
        section: str = SECTION) -> str | None:
    """First matching section, then its first matching key (``lookup_line``)."""
    for name, lines in sections:
        if name == section:
            for k, v in lines:
                if k == key:
                    return v
            return None
    return None


def _tokenize(line: str) -> list[str]:
    tokens: list[str] = []
    token: list[str] = []
    quote = ''
    quoted = False
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if quote == '\\':
            if c != '\n':
                token += ['\\', c]
            quote = ''
        elif quote == '#':
            while i < n and line[i] != '\n':
                i += 1
            quote = ''
            if i >= n:
                break
            c = line[i]
        elif quote:
            if c == quote and not (quote == '"' and quoted):
                quote = ''
            token.append(c)
        elif c == '\n':
            tokens.append(''.join(token))
            token = []
        elif c in ' \t':
            if token:
                tokens.append(''.join(token))
                token = []
        elif c in '\'"':
            token.append(c)
            quote = c
        elif c in '#\\':
            quote = c
        else:
            token.append(c)
        quoted = (not quoted) if c == '\\' else False
        i += 1
    tokens.append(''.join(token))
    if quote:
        raise ArgvError('unclosed_quotes')
    return tokens


def _unquote(token: str) -> str:
    out: list[str] = []
    i = 0
    n = len(token)
    while i < n:
        while i < n and token[i] not in '"\'':
            if token[i] == '\\':
                i += 1
                if i < n:
                    if token[i] != '\n':
                        out.append(token[i])
                    i += 1
            else:
                out.append(token[i])
                i += 1
        if i >= n:
            break
        q = token[i]
        i += 1
        closed = False
        while i < n:
            c = token[i]
            if c == q:
                i += 1
                closed = True
                break
            if q == '"' and c == '\\':
                i += 1
                if i < n and token[i] in '"\\`$\n':
                    out.append(token[i])
                    i += 1
                else:
                    out.append('\\')
                continue
            out.append(c)
            i += 1
        if not closed:
            raise ArgvError('unclosed_quotes')
    return ''.join(out)


def parse_argv(line: str) -> list[str]:
    """Port of ``_dbus_shell_parse_argv``."""
    return [_unquote(t) for t in _tokenize(line)]


def _join(directory: str, name: str) -> str:
    return directory.rstrip('/') + '/' + name if directory != '/' else '/' + name


def _read(path: str, files: Mapping[str, bytes | str], absent: set[str],
          gaps: list[dict[str, str]]) -> tuple[str, Any]:
    """Return ``('loaded', sections)``, ``('missing', None)``,
    ``('error', code)`` or ``('unobserved', None)``."""
    if path in absent:
        return 'missing', None
    if path not in files:
        gaps.append({'code': 'unobserved_file', 'path': path})
        return 'unobserved', None
    raw = files[path]
    if isinstance(raw, Mapping):
        # A reduced record from an agent (see ``inputs_from_inventory``).
        if not raw['loaded']:
            return 'error', raw['error']
        if raw['redacted']:
            gaps.append({'code': 'exec_redacted', 'path': path})
        keys = raw['keys']
        return 'loaded', [(SECTION, [(k, keys[k]) for k in REDUCED_KEYS if keys.get(k) is not None])]
    data = raw.encode('utf-8', 'surrogateescape') if isinstance(raw, str) else bytes(raw)
    try:
        return 'loaded', load(data)
    except LoadError as exc:
        return 'error', str(exc)


REDUCED_KEYS = ('Name', 'Exec', 'User', 'SystemdService', 'AssumedAppArmorLabel')


def inputs_from_inventory(inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Build ``assess`` inputs from a validated agent startup inventory (#1874 increment 3).

    Newer agents reduce each captured top-level ``*.service`` regular file to
    its load outcome and the first ``[D-BUS Service]`` value of each of
    ``REDUCED_KEYS`` (the only keys this contract reads), and report
    ``dbus_service_order``: each fully listed default directory's captured
    names in ``readdir`` order, ``[]`` when it does not exist. A directory
    without an order is unobserved. A captured symlink, a file without a
    reduction, or a truncated reduction stays out of ``files`` and so is an
    ``unobserved_file`` gap. A redacted ``Exec`` is a non-blocking
    ``exec_redacted`` gap, because the reported argv is then not exact.
    """
    order = inventory.get('dbus_service_order')
    directories: dict[str, list[str] | None] = {}
    files: dict[str, Mapping[str, Any]] = {}
    rows = {row['path']: row for row in inventory.get('entries', ())}
    for directory in DEFAULT_SERVICE_DIRS:
        names = order.get(directory) if isinstance(order, Mapping) else None
        directories[directory] = None if names is None else list(names)
        for name in names or ():
            row = rows.get(_join(directory, name))
            record = row.get('dbus_service') if row and row.get('kind') == 'regular' else None
            if record is not None and not record['truncated']:
                files[_join(directory, name)] = record
    return {'files': files, 'directories': directories, 'absent': []}


def assess(files: Mapping[str, Any],
           directories: Mapping[str, Sequence[str] | None],
           absent: Iterable[str] = (),
           service_dirs: Sequence[str] = DEFAULT_SERVICE_DIRS,
           systemd_activation: bool = True) -> dict[str, Any]:
    """Return which programs system-bus activation starts, and as whom.

    ``directories`` maps each observed service directory to its entry names in
    ``readdir`` order (``[]`` for a missing directory), or ``None`` when the
    listing was not captured. ``files`` maps observed file paths to bytes.
    ``absent`` lists paths known not to exist or not to be readable regular
    files (directories, dangling links). ``service_dirs`` is the effective
    ordered ``<servicedir>`` list; ``systemd_activation`` mirrors
    ``--systemd-activation``.
    """
    absent_set = set(absent)
    gaps: list[dict[str, str]] = []
    dirs: list[str] = []
    for d in service_dirs:
        if d not in dirs:
            dirs.append(d)

    examined = 0
    entries: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, Any]] = []
    for d in dirs:
        names = directories.get(d)
        if names is None:
            gaps.append({'code': 'unobserved_directory', 'path': d})
            continue
        for fname in names:
            if not fname.endswith(SUFFIX):
                continue
            examined += 1
            if examined > MAX_FILES:
                gaps.append({'code': 'input_limit', 'path': d})
                break
            path = _join(d, fname)
            state, value = _read(path, files, absent_set, gaps)
            if state != 'loaded':
                if state == 'error':
                    skipped.append({'path': path, 'reason': 'load_error', 'detail': value})
                continue
            name = get(value, 'Name')
            exec_line = get(value, 'Exec')
            if name is None or exec_line is None:
                skipped.append({'path': path, 'reason': 'missing_name' if name is None else 'missing_exec'})
                continue
            if name in entries:
                skipped.append({'path': path, 'reason': 'name_already_loaded', 'name': name,
                                'winner': entries[name]['path']})
                continue
            entries[name] = {
                'path': path,
                'name': name,
                'exec': exec_line,
                'user': get(value, 'User'),
                'systemd_service': get(value, 'SystemdService'),
                'assumed_apparmor_label': get(value, 'AssumedAppArmorLabel'),
                'canonical_file_name': fname == name + SUFFIX,
            }

    services = []
    for name in sorted(entries):
        entry = entries[name]
        services.append(_route(entry, dirs, directories, files, absent_set, gaps, systemd_activation))

    complete = not any(g['code'] in BLOCKING_GAPS for g in gaps)
    result = {
        'contract_version': CONTRACT_VERSION,
        'source_versions': list(SOURCE_VERSIONS),
        'status': 'complete' if complete else 'incomplete',
        'complete': complete,
        'gaps': gaps,
        'service_dirs': dirs,
        'systemd_activation': bool(systemd_activation),
        'trigger': 'bus_name_request',
        'services': services,
        'skipped_files': skipped,
        'not_modeled': ['account_existence', 'execv_success', 'bus_send_policy',
                        'lsm_mediation', 'systemd_unit_contents'],
        'origin': 'not_assessed',
        'verdict': None,
    }
    result['fingerprint'] = hashlib.sha256(
        json.dumps(result, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return result


def _route(entry: dict[str, Any], dirs: Sequence[str],
           directories: Mapping[str, Sequence[str] | None], files: Mapping[str, bytes | str],
           absent: set[str], gaps: list[dict[str, str]], systemd_activation: bool) -> dict[str, Any]:
    name = entry['name']
    record: dict[str, Any] = {'name': name, 'daemon_entry': entry}
    if systemd_activation and name == SYSTEMD_NAME:
        record.update(route='waits_for_systemd', runs=False, reason='systemd_connects_itself')
        return record
    if systemd_activation and entry['systemd_service'] is not None:
        record.update(route='systemd_unit', runs=True, unit=entry['systemd_service'],
                      run_as='per_unit')
        return record
    if entry['user'] is None:
        record.update(route='launch_helper', runs=False, reason='no_user_in_daemon_entry')
        return record
    record.update(route='launch_helper', helper_argv=[HELPER, name])
    tried = []
    for d in dirs:
        path = _join(d, name + SUFFIX)
        listing = directories.get(d)
        if listing is None:
            state, value = 'unobserved', None  # gap already recorded for the directory
        elif name + SUFFIX not in listing:
            state, value = 'missing', None
        else:
            state, value = _read(path, files, absent, gaps)
        tried.append({'path': path, 'state': state, **({'detail': value} if state == 'error' else {})})
        if state == 'unobserved':
            record.update(runs=None, reason='helper_file_unobserved', helper_tried=tried)
            return record
        if state != 'loaded':
            continue
        record['helper_tried'] = tried
        record['helper_file'] = path
        file_name = get(value, 'Name')
        exec_line = get(value, 'Exec')
        user = get(value, 'User')
        if file_name is None:
            record.update(runs=False, reason='helper_missing_name')
        elif file_name != name:
            record.update(runs=False, reason='helper_name_mismatch', helper_name=file_name)
        elif exec_line is None:
            record.update(runs=False, reason='helper_missing_exec')
        elif user is None:
            record.update(runs=False, reason='helper_missing_user')
        else:
            try:
                argv = parse_argv(exec_line)
            except ArgvError as exc:
                record.update(runs=False, reason='exec_not_parsable', detail=str(exc))
                return record
            record.update(runs=True, exec=exec_line, argv=argv, run_as=user,
                          account_resolution='not_assessed', environment='cleared_with_starter_vars',
                          executable_absolute=argv[0].startswith('/'),
                          differs_from_daemon_entry=path != entry['path'])
        return record
    record.update(runs=False, reason='helper_file_not_found', helper_tried=tried)
    return record
