"""Pure strongSwan legacy ``ipsec.conf`` updown contract (roadmap F slice, #1624 increment 6).

The legacy ``ipsec starter`` (``strongswan-starter.service``) reads
``/etc/ipsec.conf`` and every file it includes, and sends each connection
with ``auto=add``, ``auto=route`` or ``auto=start`` to charon over the stroke
socket. charon's updown plugin then runs the local end's ``leftupdown`` (or
``rightupdown``) command as root through ``/bin/sh -c "2>&1 <command>"``
every time that connection's CHILD_SA comes up or goes down, exactly as for a
swanctl ``updown`` (``app/strongswan_updown.py``). ``leftfirewall=yes`` makes
it run the packaged ``ipsec _updown iptables`` script instead.

This module turns captured ``ipsec.conf`` text and captured directory
listings for ``include`` patterns into the command charon runs for each loaded
connection, from which end, as which account. It performs no I/O, never runs
starter, charon or a script and never authorizes a response action.

The rules follow strongSwan 5.9.13, checked against native runs of Ubuntu
24.04 ``strongswan-starter``/``strongswan-charon 5.9.13-2ubuntu4.24.04.5``
that read the ``leftupdown=``/``rightupdown=`` values charon logs for every
``received stroke: add connection`` (``charondebug cfg 2``):

- A connection loads only for ``auto=add``, ``route`` or ``start``; the
  default is ``ignore``.
- Effective settings: a connection's own value beats every ``also=`` section
  (recursively, the included section's own value beating its own ``also=``),
  which beats ``conn %default``, wherever ``%default`` appears in the file.
  Sections with the same name merge, and a later value of a key wins.
- An ``also=`` naming a missing section, or an ``also=`` loop, is fatal:
  starter loads no connection at all ("unable to start strongSwan -- fatal
  errors in config"). So are a syntax error (an unquoted ``=`` inside a value,
  an unindented setting) and an unterminated quoted string.
- ``leftfirewall=yes`` sends ``ipsec _updown iptables``. ``leftfirewall=yes``
  together with a non-empty effective ``leftupdown`` (from any layer) makes
  starter ignore that connection ("cannot have both leftfirewall and
  leftupdown"), and likewise for the right end. An empty ``leftupdown=``
  sends no command.
- A value is a sequence of unquoted words and double-quoted strings joined
  by single spaces. ``#`` outside quotes starts a comment, even inside a word.
  In quotes, ``\\n`` and ``\\t`` are a newline and a tab and any other
  ``\\x`` is ``x``. A quoted value may span lines; unlike swanctl, the
  connection still loads and the shell runs each line.
- ``include`` patterns are relative to the including file's directory; glob
  matches load in sorted order, hidden names are skipped and a pattern with
  no match includes nothing.
- An unknown keyword is reported but the connection still loads. A value
  other than exactly ``yes``/``no`` for ``leftfirewall``/``rightfirewall``
  (``YES``, ``1``), or an unknown ``auto`` value, makes starter ignore the
  connection ("bad argument value").
- Settings after an ``include`` line belong to the last section the included
  file opened.
- charon swaps the ends when ``left`` is not a local address and ``right``
  is ("left is other host, swapping ends"), and then runs ``rightupdown``.
  When neither is local it assumes ``left``. ``left`` unset or a ``%``
  value (``%any``, ``%defaultroute``) is treated as local.

Which end is local is decided only from ``local_addresses`` (IP literals the
caller observed on the host). Without them, or with a hostname end, a
connection whose ``left`` is a specific address has an unresolved end, a
blocking gap. Unobserved files or listings, unsupported include patterns,
NUL bytes, over-limit input (including an ``also=`` chain deeper than
``MAX_ALSO_DEPTH``), a fatal parse, a multi-name ``also`` and a non-root or invalid daemon
uid are blocking gaps. Whether charon loads the updown plugin, whether the
connection's other settings are accepted and whether tunnels ever come up are
not assessed. ``origin`` is always ``not_assessed`` and
``authorizes_response`` is always false.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import posixpath
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSION = 'strongSwan 5.9.13 (Ubuntu 24.04 strongswan-starter 5.9.13-2ubuntu4.24.04.5)'

DEFAULT_CONFIG = '/etc/ipsec.conf'
FIREWALL_COMMAND = 'ipsec _updown iptables'
LOADING_AUTO = frozenset({'add', 'route', 'start'})
AUTO_VALUES = LOADING_AUTO | {'ignore'}
FIREWALL_VALUES = {'yes': True, 'no': False}
MAX_DEPTH = 10
MAX_ALSO_DEPTH = 32
MAX_TEXT = 1024 * 1024
MAX_FILES = 512
MAX_CONNECTIONS = 2000
UID_MAX = 0xFFFFFFFF
QUOTED_ESCAPES = {'n': '\n', 't': '\t'}
SHELL_META = set(';&|<>`$()*?[]{}~\'"\\\n')
SIDES = ('left', 'right')
_SPACE = ' \t\r'


class _Fatal(Exception):
    def __init__(self, code: str, **detail: Any) -> None:
        super().__init__(code)
        self.detail = {'code': code, **detail}


class _Log:
    def __init__(self) -> None:
        self.gaps: list[dict[str, Any]] = []
        self.notes: list[dict[str, Any]] = []

    def gap(self, code: str, **detail: Any) -> None:
        entry = {'code': code, 'blocking': True, **detail}
        if entry not in self.gaps:
            self.gaps.append(entry)

    def note(self, code: str, **detail: Any) -> None:
        entry = {'code': code, **detail}
        if entry not in self.notes:
            self.notes.append(entry)


def tokenize(text: str, path: str) -> list[tuple[str, Any, int]]:
    """Return ('indent'|'word'|'string'|'='|'nl', value, line) tokens; raise _Fatal on a lexing error."""
    out: list[tuple[str, Any, int]] = []
    i, line, n = 0, 1, len(text)
    bol = True
    while i < n:
        ch = text[i]
        if ch == '\n':
            out.append(('nl', None, line))
            line += 1
            i += 1
            bol = True
            continue
        if ch in _SPACE:
            if bol:
                out.append(('indent', None, line))
            while i < n and text[i] in _SPACE:
                i += 1
            bol = False
            continue
        bol = False
        if ch == '#':
            while i < n and text[i] != '\n':
                i += 1
        elif ch == '=':
            out.append(('=', None, line))
            i += 1
        elif ch == '"':
            start_line = line
            i += 1
            buf: list[str] = []
            while True:
                if i >= n:
                    raise _Fatal('unterminated_quote', file=path, line=start_line)
                ch = text[i]
                if ch == '"':
                    i += 1
                    break
                if ch == '\\' and i + 1 < n:
                    nxt = text[i + 1]
                    buf.append(QUOTED_ESCAPES.get(nxt, nxt))
                    line += nxt == '\n'
                    i += 2
                    continue
                if ch == '\n':
                    line += 1
                buf.append(ch)
                i += 1
            out.append(('string', ''.join(buf), start_line))
        else:
            start = i
            while i < n and text[i] not in '\n#="' and text[i] not in _SPACE:
                i += 1
            out.append(('word', text[start:i], line))
    return out


class _Reader:
    def __init__(self, files: Mapping[str, Any], directories: Mapping[str, Any], log: _Log) -> None:
        self.files = files
        self.directories = directories
        self.log = log
        self.read: list[str] = []
        self.sections: dict[tuple[str, str], dict[str, dict[str, Any]]] = {}
        self.order: list[str] = []
        # Native 5.9.13: settings after an include belong to the last section the included file opened.
        self.current: dict[str, dict[str, Any]] | None = None

    def load(self, path: str, depth: int) -> None:
        if depth > MAX_DEPTH:
            self.log.gap('include_depth', file=path, limit=MAX_DEPTH)
            return
        if path not in self.files:
            self.log.gap('file_not_observed', file=path)
            return
        raw = self.files[path]
        if raw is None:
            self.log.note('file_absent', file=path)
            return
        if isinstance(raw, bytes):
            raw = raw.decode('utf-8', 'surrogateescape')
        if len(self.read) >= MAX_FILES:
            self.log.gap('too_many_files', limit=MAX_FILES)
            return
        if len(raw) > MAX_TEXT:
            self.log.gap('text_too_large', file=path, limit=MAX_TEXT)
            return
        if '\x00' in raw:
            self.log.gap('nul_byte', file=path)
            return
        self.read.append(path)
        self._parse(tokenize(raw, path), path, depth)

    def _include(self, pattern: str, path: str, line: int, depth: int) -> None:
        if not pattern.startswith('/'):
            pattern = posixpath.join(posixpath.dirname(path), pattern)
        pattern = posixpath.normpath(pattern)
        directory, base = posixpath.split(pattern)
        if any(c in directory for c in '*?[') or '\\' in pattern or not base:
            self.log.gap('include_pattern_unsupported', file=path, line=line, pattern=pattern)
            return
        if not any(c in base for c in '*?['):
            self.load(pattern, depth + 1)
            return
        if directory not in self.directories:
            self.log.gap('directory_not_observed', directory=directory, file=path, line=line)
            return
        names = self.directories[directory]
        if names is None:
            self.log.note('include_no_match', file=path, line=line, pattern=pattern)
            return
        matched = False
        for name in sorted(names):
            if name.startswith('.') and not base.startswith('.'):
                continue
            if fnmatch.fnmatchcase(name, base):
                matched = True
                self.load(posixpath.join(directory, name), depth + 1)
        if not matched:
            self.log.note('include_no_match', file=path, line=line, pattern=pattern)

    def _parse(self, tokens: list[tuple[str, Any, int]], path: str, depth: int) -> None:
        i, n = 0, len(tokens)
        while i < n:
            kind, _value, line = tokens[i]
            if kind == 'nl':
                i += 1
                continue
            j = i
            while j < n and tokens[j][0] != 'nl':
                j += 1
            stmt = tokens[i:j]
            i = j
            if stmt[0][0] == 'indent':
                stmt = stmt[1:]
                if not stmt:
                    continue
                if self.current is None or len(stmt) < 2 or stmt[0][0] != 'word' or stmt[1][0] != '=':
                    raise _Fatal('syntax', file=path, line=line)
                values = stmt[2:]
                if any(t[0] not in ('word', 'string') for t in values):
                    raise _Fatal('syntax', file=path, line=next(t[2] for t in values if t[0] == '='))
                self.current[stmt[0][1]] = {'value': ' '.join(t[1] for t in values), 'file': path, 'line': line}
                continue
            if any(t[0] not in ('word', 'string') for t in stmt) or stmt[0][0] != 'word':
                raise _Fatal('syntax', file=path, line=line)
            keyword, args = stmt[0][1], [t[1] for t in stmt[1:]]
            if keyword == 'include' and args:
                self._include(' '.join(args), path, line, depth)
            elif keyword in ('conn', 'ca') and len(args) == 1:
                key = (keyword, args[0])
                if key not in self.sections:
                    self.sections[key] = {}
                    if keyword == 'conn':
                        self.order.append(args[0])
                self.current = self.sections[key]
            elif keyword == 'config' and args == ['setup']:
                self.current = self.sections.setdefault(('config', 'setup'), {})
            else:
                raise _Fatal('syntax', file=path, line=line)


def _also_targets(name: str, conns: Mapping[str, Mapping[str, Any]], log: _Log) -> list[str]:
    also = conns[name].get('also')
    if also is None:
        return []
    targets = also['value'].split()
    if len(targets) != 1:
        log.gap('also_value_unverified', connection=name, value=also['value'], file=also['file'],
                line=also['line'])
    for target in targets:
        if target not in conns:
            raise _Fatal('also_missing', connection=name, section=target, file=also['file'], line=also['line'])
    return targets


def _also_depths(conns: Mapping[str, Mapping[str, Any]], log: _Log) -> dict[str, int]:
    """Longest also= chain below every section, without recursion; raise _Fatal for a missing section or a loop."""
    depth: dict[str, int] = {}
    for start in conns:
        if start in depth:
            continue
        active: set[str] = {start}
        stack: list[tuple[str, list[str]]] = [(start, _also_targets(start, conns, log))]
        while stack:
            name, pending = stack[-1]
            if pending:
                target = pending.pop()
                if target in active:
                    also = conns[name]['also']
                    raise _Fatal('also_loop', connection=name, section=target, file=also['file'],
                                 line=also['line'])
                if target not in depth:
                    active.add(target)
                    stack.append((target, _also_targets(target, conns, log)))
                continue
            stack.pop()
            active.discard(name)
            depth[name] = max((depth[t] + 1 for t in conns[name]['also']['value'].split()), default=0) \
                if 'also' in conns[name] else 0
    return depth


def _effective(name: str, conns: Mapping[str, Mapping[str, Any]], cache: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Own keys, then also= sections (recursively). Callers pass only sections whose chain is within
    MAX_ALSO_DEPTH, so recursion stays shallow; resolved sections are cached."""
    if name in cache:
        return cache[name]
    merged: dict[str, Any] = {}
    also = conns[name].get('also')
    for target in also['value'].split() if also is not None else []:
        for key, entry in _effective(target, conns, cache).items():
            merged.setdefault(key, entry)
    cache[name] = {**merged, **{k: v for k, v in conns[name].items() if k != 'also'}}
    return cache[name]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _local_side(settings: Mapping[str, Any], local: frozenset[str] | None) -> tuple[str | None, str]:
    def addresses(side: str) -> list[str] | None:
        entry = settings.get(side)
        if entry is None or not entry['value'].strip():
            return None
        return [part.strip() for part in entry['value'].split(',') if part.strip()]

    left, right = addresses('left'), addresses('right')
    if left is None or any(a.startswith('%') for a in left):
        return 'left', 'left_any'
    if local is None:
        return None, 'local_addresses_not_observed'
    if any(not _is_ip(a) for a in left):
        return None, 'left_not_ip_literal'
    if any(str(ipaddress.ip_address(a)) in local for a in left):
        return 'left', 'left_is_local'
    if right is not None and any(not a.startswith('%') and not _is_ip(a) for a in right):
        return None, 'right_not_ip_literal'
    if right is not None and any(_is_ip(a) and str(ipaddress.ip_address(a)) in local for a in right):
        return 'right', 'right_is_local_swapped'
    return 'left', 'neither_local_assume_left'


def _end(settings: Mapping[str, Any], side: str) -> dict[str, Any]:
    updown = settings.get(f'{side}updown')
    firewall = settings.get(f'{side}firewall')
    # Native 5.9.13: only exactly "yes" or "no" is accepted; any other value ignores the connection.
    bad = firewall is not None and firewall['value'] not in FIREWALL_VALUES
    flag = firewall is not None and FIREWALL_VALUES.get(firewall['value'], False)
    command = updown['value'] if updown is not None and updown['value'] else None
    end: dict[str, Any] = {'firewall': flag, 'conflict': bool(flag and command), 'bad_value': bad}
    if flag:
        end.update(command=FIREWALL_COMMAND, source=f'{side}firewall', file=firewall['file'], line=firewall['line'])
    elif command is not None:
        end.update(command=command, source=f'{side}updown', file=updown['file'], line=updown['line'])
    else:
        end.update(command=None, source=None, file=None, line=None)
    return end


def _fingerprint(rows: list[dict[str, Any]]) -> str:
    canonical = json.dumps([[r['connection'], r['side'], r['command'], r['uid'], r['runs']] for r in rows],
                           ensure_ascii=False, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8', 'surrogateescape')).hexdigest()


def evaluate(*, files: Mapping[str, str | bytes | None], directories: Mapping[str, Sequence[str] | None]
             | None = None, config_path: str = DEFAULT_CONFIG, charon_uid: int = 0,
             local_addresses: Iterable[str] | None = None) -> dict[str, Any]:
    """Return the updown command charon runs for each loaded ipsec.conf connection, and as which account.

    ``files`` maps absolute paths to captured text, or ``None`` when the path
    does not exist; ``directories`` maps absolute directories to their entry
    names, or ``None`` when absent. A path in neither mapping is unobserved.
    ``local_addresses`` are the IP literals observed on the host; when
    omitted, a connection with a specific ``left`` address has an unresolved
    local end.
    """
    log = _Log()
    uid: int | None = charon_uid
    if not isinstance(charon_uid, int) or isinstance(charon_uid, bool) or not 0 <= charon_uid <= UID_MAX:
        log.gap('charon_uid_invalid')
        uid = None
    elif charon_uid != 0:
        log.gap('charon_not_root', uid=charon_uid)
    local: frozenset[str] | None = None
    if local_addresses is not None:
        parsed = set()
        for address in local_addresses:
            if isinstance(address, str) and _is_ip(address):
                parsed.add(str(ipaddress.ip_address(address)))
            else:
                log.gap('local_address_invalid', value=str(address)[:64])
        local = frozenset(parsed)

    path = posixpath.normpath(config_path)
    reader = _Reader(files or {}, directories or {}, log)
    fatal: dict[str, Any] | None = None
    rows: list[dict[str, Any]] = []
    try:
        reader.load(path, 0)
        conns = {name: keys for (kind, name), keys in reader.sections.items() if kind == 'conn'}
        defaults = conns.pop('%default', {})
        names = [name for name in reader.order if name != '%default']
        depths = _also_depths(conns, log)
        cache: dict[str, dict[str, Any]] = {}
        effective: dict[str, dict[str, Any] | None] = {}
        for name in names:
            if depths[name] > MAX_ALSO_DEPTH:
                # Not a native limit: this contract stops resolving and reports the connection as unassessed.
                log.gap('also_depth', connection=name, depth=depths[name], limit=MAX_ALSO_DEPTH)
                effective[name] = None
            else:
                effective[name] = _effective(name, conns, cache)
    except _Fatal as exc:
        fatal = exc.detail
        # Native 5.9.13: a fatal error makes starter load no connection at all. This lexer is an approximation
        # of starter's, so the rejection is also a blocking gap rather than a verified "nothing runs".
        log.gap('config_rejected', **{('reason' if k == 'code' else k): v for k, v in fatal.items()})
        effective, names = {}, []

    for name in names:
        if len(rows) >= MAX_CONNECTIONS:
            log.gap('too_many_connections', limit=MAX_CONNECTIONS)
            break
        if effective[name] is None:
            continue
        settings = {**defaults, **effective[name]}
        auto_entry = settings.get('auto')
        auto = 'ignore' if auto_entry is None else auto_entry['value']
        ends = {side: _end(settings, side) for side in SIDES}
        ignored = None
        if auto not in AUTO_VALUES:
            # Native 5.9.13: "bad argument value", and starter ignores the connection.
            ignored = {'reason': 'bad_argument_value', 'setting': 'auto', 'value': auto,
                       'file': auto_entry['file'], 'line': auto_entry['line']}
        elif auto not in LOADING_AUTO:
            continue
        for side in SIDES:
            if ignored is None and ends[side]['bad_value']:
                entry = settings[f'{side}firewall']
                ignored = {'reason': 'bad_argument_value', 'setting': f'{side}firewall', 'value': entry['value'],
                           'file': entry['file'], 'line': entry['line']}
        conflict = [side for side in SIDES if ends[side]['conflict']]
        if ignored is None and conflict:
            ignored = {'reason': 'firewall_and_updown', 'sides': conflict}
        side, side_reason = _local_side(settings, local)
        if side is None and ignored is None:
            log.gap('local_end_unresolved', connection=name, reason=side_reason)
        chosen = ends[side] if side is not None else {'command': None, 'source': None, 'file': None, 'line': None}
        command = chosen['command']
        meta = sorted({c for c in command if c in SHELL_META}) if command else []
        if ignored is not None:
            log.note('connection_ignored', connection=name, **ignored)
        elif command and '\n' in command:
            log.note('multiline_command', connection=name, file=chosen['file'], line=chosen['line'])
        words = command.split() if command else []
        rows.append({
            'connection': name,
            'child': name,
            'auto': auto,
            'side': side,
            'side_reason': side_reason,
            'command': command,
            'argv': ['/bin/sh', '-c', '2>&1 ' + command] if command else None,
            'program': words[0] if words and not meta else None,
            'shell_metacharacters': meta,
            'source': chosen['source'],
            'file': chosen['file'],
            'line': chosen['line'],
            'uid': uid,
            'connection_ignored': ignored is not None,
            'ignored_reason': None if ignored is None else ignored['reason'],
            'runs': bool(command) and ignored is None and side is not None,
            'ends': {s: {k: ends[s][k] for k in ('command', 'source', 'file', 'line', 'firewall', 'conflict')}
                     for s in SIDES},
        })
    if rows:
        log.note('connection_load_not_assessed')
    log.note('updown_plugin_load_not_assessed')
    blocking = [gap for gap in log.gaps if gap['blocking']]
    return {
        'command_sha256': _fingerprint(rows),
        'contract': 'strongswan_ipsec_conf_updown',
        'contract_version': CONTRACT_VERSION,
        'source_version': SOURCE_VERSION,
        'complete': not blocking,
        'config_path': path,
        'config_rejected': fatal,
        'charon_uid': uid,
        'files': reader.read,
        'commands': rows,
        'root_commands': [i for i, r in enumerate(rows) if r['runs'] and r['uid'] == 0],
        'shell_note': 'charon runs each command through /bin/sh -c, so shell syntax and variables apply',
        'gaps': log.gaps,
        'notes': log.notes,
        'origin': 'not_assessed',
        'authorizes_response': False,
    }
