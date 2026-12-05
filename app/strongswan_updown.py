"""Pure strongSwan swanctl updown contract (roadmap F slice, #1624).

charon's ``updown`` plugin runs the ``updown`` command of a CHILD_SA's
configuration each time that CHILD_SA comes up or goes down (and on related
events such as rekeying of a virtual IP). ``swanctl --load-conns``, which the
packaged ``strongswan.service`` runs after the daemon starts, reads
``/etc/swanctl/swanctl.conf`` and every file it includes, so a new ``updown``
line in a drop-in makes the daemon run a new shell command as root on the
next tunnel event.

This module turns captured ``swanctl.conf`` text and captured directory
listings for ``include`` patterns into the commands the updown plugin runs,
for which connection and child, as which account. It performs no I/O, never
runs charon, swanctl or a script and never authorizes a response action.

The rules follow strongSwan 5.9.13, checked against native runs of Ubuntu
24.04 ``charon-systemd``/``strongswan-swanctl 5.9.13-2ubuntu4.24.04.5``: two
daemons in separate network namespaces with the ``kernel-libipsec`` plugin
established each CHILD_SA, and the updown script recorded its uid, its parent
process command line and its arguments:

- The command runs as ``/bin/sh -c "2>&1 <command>"`` with charon's uid
  (0 for the packaged service), so shell syntax applies: ``;`` ran a second
  command and ``$VAR`` was expanded.
- A value is a sequence of unquoted words and double-quoted strings joined by
  single spaces: ``a"b c"d  e`` became ``a b c d e``. Quotes are consumed, so
  quoting inside the value does not reach the shell; a fully quoted value
  keeps single quotes and ``\\"`` escapes for the shell. ``#`` starts a
  comment, ``,`` is literal, and the value ends at a newline or ``}``.
- A later ``updown`` for the same child replaces an earlier one, including
  one from an ``include``d file processed later. Sections with the same name
  merge.
- A value containing a newline (a multi-line quoted string) makes swanctl
  discard the whole connection ("invalid value for: updown, config
  discarded"), so none of its children run anything.
- ``include`` patterns are relative to the including file's directory; the
  default ``swanctl.conf`` includes ``conf.d/*.conf``. A pattern with no
  match includes nothing. An empty pattern (``include ""``) is ignored
  ("no include pattern specified, ignored") and the rest of the file loads.

Unobserved files or listings, unsupported include patterns, unknown escapes,
unbalanced quotes or braces, NUL bytes, over-limit input and a non-root or
invalid daemon uid are blocking gaps, and ``complete`` is false whenever one
is present. Whether a connection's other settings load and whether its
tunnels ever come up are not assessed. ``origin`` is always ``not_assessed``
and ``authorizes_response`` is always false.

Whether charon loads the updown plugin at all (#1624 increment 4) is assessed
only when the caller passes ``strongswan_conf_path``; otherwise
``updown_plugin.state`` is ``not_assessed``. ``strongswan.conf`` uses the same
settings syntax and include rules as ``swanctl.conf``. Native runs of
``charon-systemd`` 5.9.13-2ubuntu4.24.04.5, reading its ``loaded plugins:``
log line, showed:

- Every setting is read under the ``charon-systemd`` namespace first, then
  ``charon``, key by key: ``charon-systemd.plugins.updown.load = yes`` beats
  ``charon.plugins.updown.load = no``.
- ``load_modular`` is true only for ``yes``, ``true``, ``enabled`` or ``1``
  (any case); unset, ``no`` or any other value means false. The packaged
  file sets ``charon { load_modular = yes }``.
- Modular loading ignores the ``load`` list and loads the plugin only when
  ``plugins.updown.load`` is a true word, or an integer (``strtol`` base 0,
  whole value) other than zero: ``yes``, ``2``, ``-1``, ``0x1`` and ``010``
  load it; ``no``, ``on``, ``garbage``, ``00``, ``2x``, ``1.5``, an empty
  value and a missing key do not.
- Non-modular loading takes the whitespace-separated ``load`` list, or the
  built-in list (which includes updown) when ``load`` is unset. Names are
  case-sensitive, a trailing ``!`` only marks a plugin critical, and a comma
  is part of a name. The plugin is then dropped only when
  ``plugins.updown.load`` is ``no``, ``false``, ``disabled`` or ``0``.
- An absent ``strongswan.conf`` or one with a syntax error makes charon abort
  ("abort initialization due to invalid configuration"), so no updown
  command runs; this contract reports such a parse failure as a blocking gap
  with state ``unknown``, because its lexer accepts some text charon rejects.

When the plugin is not loaded every command row has ``runs`` false and
``plugin_loaded`` false.

``updown_plugin_decision`` makes the same decision on its own for the legacy
``ipsec.conf`` path (#1624 increment 10). There strongSwan starter runs the
``charon`` daemon, not ``charon-systemd``. Only ``charon-systemd`` registers
the ``charon-systemd`` to ``charon`` settings fallback (upstream
``src/charon-systemd/charon-systemd.c``: ``lib->settings->add_fallback(
lib->settings, "%s", "charon", lib->ns)``), so for ``daemon='charon'`` only the
``charon`` namespace is read and ``charon-systemd`` settings are ignored. The
plugin loader, ``load_modular`` and the built-in list are shared libstrongswan
code, so the other rules are unchanged.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import posixpath
from collections.abc import Mapping, Sequence
from typing import Any

CONTRACT_VERSION = 3
SOURCE_VERSION = 'strongSwan 5.9.13 (Ubuntu 24.04 strongswan-swanctl 5.9.13-2ubuntu4.24.04.5)'

DEFAULT_CONFIG = '/etc/swanctl/swanctl.conf'
DEFAULT_STRONGSWAN_CONF = '/etc/strongswan.conf'
NAMESPACES = ('charon-systemd', 'charon')
# Settings namespaces each daemon reads, in lookup order; only charon-systemd falls back to charon.
DAEMON_NAMESPACES = {'charon-systemd': NAMESPACES, 'charon': ('charon',)}
BOOL_TRUE = frozenset({'1', 'yes', 'true', 'enabled'})
BOOL_FALSE = frozenset({'0', 'no', 'false', 'disabled'})
INT_MIN, INT_MAX = -2 ** 31, 2 ** 31 - 1
MAX_DEPTH = 10
MAX_TEXT = 1024 * 1024
MAX_FILES = 512
MAX_COMMANDS = 2000
UID_MAX = 0xFFFFFFFF
ESCAPES = {'"': '"', '\\': '\\', 'n': '\n', 't': '\t', 'r': '\r'}
SHELL_META = set(';&|<>`$()*?[]{}~\'"\\\n')
_SPACE = ' \t\r'


class _Gaps:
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


def tokenize(text: str, path: str, log: _Gaps) -> list[tuple[str, Any, int]] | None:
    """Return ('word'|'string'|'{'|'}'|'='|'nl', value, line) tokens, or None on a lexing gap."""
    out: list[tuple[str, Any, int]] = []
    i, line, n = 0, 1, len(text)
    while i < n:
        ch = text[i]
        if ch == '\n':
            out.append(('nl', None, line))
            line += 1
            i += 1
        elif ch in _SPACE:
            i += 1
        elif ch == '#':
            while i < n and text[i] != '\n':
                i += 1
        elif ch in '{}=':
            out.append((ch, None, line))
            i += 1
        elif ch == '"':
            start_line = line
            i += 1
            buf: list[str] = []
            while True:
                if i >= n:
                    log.gap('unterminated_quote', file=path, line=start_line)
                    return None
                ch = text[i]
                if ch == '"':
                    i += 1
                    break
                if ch == '\\':
                    if i + 1 >= n or text[i + 1] not in ESCAPES:
                        log.gap('escape_sequence', file=path, line=line)
                        return None
                    buf.append(ESCAPES[text[i + 1]])
                    i += 2
                    continue
                if ch == '\n':
                    line += 1
                buf.append(ch)
                i += 1
            out.append(('string', ''.join(buf), start_line))
        else:
            start = i
            while i < n and text[i] not in '\n#{}="' and text[i] not in _SPACE:
                i += 1
            out.append(('word', text[start:i], line))
    return out


class _Reader:
    def __init__(self, files: Mapping[str, Any], directories: Mapping[str, Any], log: _Gaps) -> None:
        self.files = files
        self.directories = directories
        self.log = log
        self.read: list[str] = []

    def load(self, path: str, section: dict[str, Any], depth: int) -> None:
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
        tokens = tokenize(raw, path, self.log)
        if tokens is not None:
            self._parse(tokens, path, section, depth)

    def _include(self, pattern: str, path: str, line: int, section: dict[str, Any], depth: int) -> None:
        if not pattern:
            # Native 5.9.13: "no include pattern specified, ignored"; the rest of the file still loads (#1680).
            self.log.note('include_pattern_empty', file=path, line=line)
            return
        if not pattern.startswith('/'):
            pattern = posixpath.join(posixpath.dirname(path), pattern)
        pattern = posixpath.normpath(pattern)
        directory, base = posixpath.split(pattern)
        if any(c in directory for c in '*?[') or '\\' in pattern or not base:
            self.log.gap('include_pattern_unsupported', file=path, line=line, pattern=pattern)
            return
        if not any(c in base for c in '*?['):
            # A literal path is included only when it exists.
            if pattern in self.files and self.files[pattern] is None:
                return
            self.load(pattern, section, depth + 1)
            return
        if directory not in self.directories:
            self.log.gap('directory_not_observed', directory=directory, file=path, line=line)
            return
        names = self.directories[directory]
        if names is None:
            return
        # glob(3) sorts matches and skips names starting with '.' unless the pattern does.
        for name in sorted(names):
            if name.startswith('.') and not base.startswith('.'):
                continue
            if fnmatch.fnmatchcase(name, base):
                self.load(posixpath.join(directory, name), section, depth + 1)

    def _parse(self, tokens: list[tuple[str, Any, int]], path: str, root: dict[str, Any], depth: int) -> None:
        stack = [root]
        i, n = 0, len(tokens)
        while i < n:
            kind, value, line = tokens[i]
            if kind == 'nl':
                i += 1
                continue
            if kind == '}':
                if len(stack) == 1:
                    self.log.gap('unbalanced_braces', file=path, line=line)
                    return
                stack.pop()
                i += 1
                continue
            if kind not in ('word', 'string'):
                self.log.gap('syntax', file=path, line=line)
                return
            nxt = tokens[i + 1][0] if i + 1 < n else None
            if kind == 'word' and value == 'include' and nxt in ('word', 'string'):
                j = i + 1
                parts = []
                while j < n and tokens[j][0] in ('word', 'string'):
                    parts.append(tokens[j][1])
                    j += 1
                self._include(' '.join(parts), path, line, stack[-1], depth)
                i = j
                continue
            if nxt == '{':
                child = stack[-1]['sections'].setdefault(value, {'sections': {}, 'keys': {}})
                stack.append(child)
                i += 2
                continue
            if nxt == '=':
                j = i + 2
                parts = []
                while j < n and tokens[j][0] in ('word', 'string'):
                    parts.append(tokens[j][1])
                    j += 1
                if j < n and tokens[j][0] in ('=', '{'):
                    self.log.gap('syntax', file=path, line=tokens[j][2])
                    return
                stack[-1]['keys'][value] = {'value': ' '.join(parts), 'file': path, 'line': line}
                i = j
                continue
            self.log.gap('syntax', file=path, line=line)
            return
        if len(stack) != 1:
            self.log.gap('unbalanced_braces', file=path, line=tokens[-1][2] if tokens else 1)


def _setting(root: Mapping[str, Any], *path: str, namespaces: Sequence[str] = NAMESPACES) -> dict[str, Any] | None:
    """Return the entry for ``<namespace>.<path>``, with charon-systemd falling back to charon."""
    for namespace in namespaces:
        node: Mapping[str, Any] | None = root['sections'].get(namespace)
        for name in path[:-1]:
            if node is None:
                break
            node = node['sections'].get(name)
        if node is not None and path[-1] in node['keys']:
            return {**node['keys'][path[-1]], 'namespace': namespace}
    return None


def _as_bool(value: str) -> bool | None:
    lowered = value.lower()
    if lowered in BOOL_TRUE:
        return True
    if lowered in BOOL_FALSE:
        return False
    return None


def _as_int(value: str) -> int | None:
    """``strtol(value, &end, 0)`` that must consume the whole value; None when it does not."""
    text = value.lstrip(' \t\n\r\f\v')
    sign = ''
    if text[:1] in '+-' and text:
        sign, text = text[0], text[1:]
    if not text:
        return None
    try:
        if text[:2].lower() == '0x':
            number = int(text[2:], 16) if text[2:] and all(c in '0123456789abcdefABCDEF' for c in text[2:]) else None
        elif text[0] == '0':
            number = int(text, 8) if all(c in '01234567' for c in text) else None
        else:
            number = int(text, 10) if text.isdigit() and text.isascii() else None
    except ValueError:
        return None
    if number is None:
        return None
    return -number if sign == '-' else number


def _where(entry: Mapping[str, Any] | None) -> dict[str, Any]:
    if entry is None:
        return {}
    return {'setting': f"{entry['namespace']}.{entry['key']}", 'value': entry['value'], 'file': entry['file'],
            'line': entry['line']}


def _plugin_state(root: Mapping[str, Any], log: _Gaps, namespaces: Sequence[str] = NAMESPACES) -> dict[str, Any]:
    """Decide whether the daemon reading ``namespaces`` loads the updown plugin from a parsed strongswan.conf."""
    def get(*path: str) -> dict[str, Any] | None:
        entry = _setting(root, *path, namespaces=namespaces)
        return None if entry is None else {**entry, 'key': '.'.join(path)}

    modular_entry = get('load_modular')
    modular = modular_entry is not None and _as_bool(modular_entry['value']) is True
    load_entry = get('plugins', 'updown', 'load')
    base = {'mode': 'modular' if modular else 'static', 'load_modular': _where(modular_entry),
            'plugin_load': _where(load_entry)}
    if modular:
        if load_entry is None:
            return {**base, 'state': 'not_loaded', 'reason': 'plugin_load_unset'}
        value = load_entry['value']
        flag = _as_bool(value)
        if flag is not None:
            return {**base, 'state': 'loaded' if flag else 'not_loaded',
                    'reason': 'plugin_load_true' if flag else 'plugin_load_false'}
        number = _as_int(value)
        if number is not None and not INT_MIN <= number <= INT_MAX:
            log.gap('plugin_load_value_out_of_range', **_where(load_entry))
            return {**base, 'state': 'unknown', 'reason': 'plugin_load_value_out_of_range'}
        if number:
            return {**base, 'state': 'loaded', 'reason': 'plugin_load_priority'}
        return {**base, 'state': 'not_loaded', 'reason': 'plugin_load_not_true'}
    list_entry = get('load')
    base['load_list'] = _where(list_entry)
    if list_entry is not None:
        names = {name[:-1] if name.endswith('!') else name for name in list_entry['value'].split()}
        if 'updown' not in names:
            return {**base, 'state': 'not_loaded', 'reason': 'not_in_load_list'}
    if load_entry is not None and _as_bool(load_entry['value']) is False:
        return {**base, 'state': 'not_loaded', 'reason': 'plugin_load_false'}
    return {**base, 'state': 'loaded',
            'reason': 'in_load_list' if list_entry is not None else 'built_in_plugin_list'}


def _command_row(conn: str, child: str, entry: Mapping[str, Any], uid: int | None) -> dict[str, Any]:
    command = entry['value']
    words = command.split()
    meta = sorted({c for c in command if c in SHELL_META})
    discarded = '\n' in command
    return {
        'connection': conn,
        'child': child,
        'command': command,
        'argv': ['/bin/sh', '-c', '2>&1 ' + command],
        'program': words[0] if words and not meta else None,
        'shell_metacharacters': meta,
        'uid': uid,
        'file': entry['file'],
        'line': entry['line'],
        'connection_discarded': discarded,
        'runs': not discarded and bool(words),
    }


def _fingerprint(rows: list[dict[str, Any]]) -> str:
    canonical = json.dumps([[r['connection'], r['child'], r['command'], r['uid'], r['runs']] for r in rows],
                           ensure_ascii=False, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8', 'surrogateescape')).hexdigest()


def updown_plugin_decision(*, files: Mapping[str, str | bytes | None],
                           directories: Mapping[str, Sequence[str] | None] | None = None,
                           strongswan_conf_path: str = DEFAULT_STRONGSWAN_CONF,
                           daemon: str = 'charon-systemd') -> dict[str, Any]:
    """Decide whether ``daemon`` (``charon-systemd`` or ``charon``) loads the updown plugin.

    ``files`` and ``directories`` have the same meaning as for ``evaluate``.
    Returns ``updown_plugin`` (``state`` ``loaded``, ``not_loaded`` or
    ``unknown``, the deciding settings and the files read) with the gaps and
    notes reached on the way. Never runs charon and never authorizes a response.
    """
    if daemon not in DAEMON_NAMESPACES:
        raise ValueError(f'unsupported daemon: {daemon!r}')
    log = _Gaps()
    # An empty mapping can still answer absence (an observed-absent strongswan.conf), so only None means none.
    files = {} if files is None else files
    directories = {} if directories is None else directories
    conf_path = posixpath.normpath(strongswan_conf_path)
    plugin: dict[str, Any] = {'state': 'unknown', 'config_path': conf_path}
    settings: dict[str, Any] = {'sections': {}, 'keys': {}}
    # A separate log, so a gap identical to one from swanctl.conf (deduplicated) still counts here.
    conf_log = _Gaps()
    conf_reader = _Reader(files, directories, conf_log)
    observed = files.get(conf_path, '') is not None
    conf_reader.load(conf_path, settings, 0)
    if conf_path in files and not observed:
        # Native: charon aborts without strongswan.conf, so nothing runs.
        log.note('strongswan_conf_absent', file=conf_path)
        plugin.update(state='not_loaded', reason='strongswan_conf_absent')
    elif not conf_log.gaps:
        plugin.update(_plugin_state(settings, log, DAEMON_NAMESPACES[daemon]), config_path=conf_path)
    for entry in conf_log.gaps:
        log.gap(**entry)
    for entry in conf_log.notes:
        log.note(**entry)
    plugin['files'] = conf_reader.read
    return {'updown_plugin': plugin, 'gaps': log.gaps, 'notes': log.notes, 'daemon': daemon,
            'origin': 'not_assessed', 'authorizes_response': False}


def evaluate(*, files: Mapping[str, str | bytes | None], directories: Mapping[str, Sequence[str] | None]
             | None = None, config_path: str = DEFAULT_CONFIG, charon_uid: int = 0,
             strongswan_conf_path: str | None = None) -> dict[str, Any]:
    """Return the updown commands charon runs for swanctl connections, and as which account.

    ``files`` maps absolute paths to captured text, or ``None`` when the path
    does not exist; ``directories`` maps absolute directories to their entry
    names, or ``None`` when absent. A path in neither mapping is unobserved.
    ``charon_uid`` is the daemon's uid (0 for the packaged service).
    ``strongswan_conf_path`` (normally ``DEFAULT_STRONGSWAN_CONF``), when
    given, is read from the same mappings to decide whether the updown plugin
    loads; when omitted that question is ``not_assessed``.
    """
    log = _Gaps()
    uid: int | None = charon_uid
    if not isinstance(charon_uid, int) or isinstance(charon_uid, bool) or not 0 <= charon_uid <= UID_MAX:
        log.gap('charon_uid_invalid')
        uid = None
    elif charon_uid != 0:
        log.gap('charon_not_root', uid=charon_uid)
    root: dict[str, Any] = {'sections': {}, 'keys': {}}
    reader = _Reader(files or {}, directories or {}, log)
    reader.load(posixpath.normpath(config_path), root, 0)

    plugin: dict[str, Any] = {'state': 'not_assessed'}
    if strongswan_conf_path is not None:
        decision = updown_plugin_decision(files=files, directories=directories,
                                          strongswan_conf_path=strongswan_conf_path)
        plugin = decision['updown_plugin']
        for entry in decision['gaps']:
            log.gap(**entry)
        for entry in decision['notes']:
            log.note(**entry)

    rows: list[dict[str, Any]] = []
    connections = root['sections'].get('connections', {'sections': {}})['sections']
    for conn_name, conn in connections.items():
        children = conn['sections'].get('children', {'sections': {}})['sections']
        conn_rows = []
        for child_name, child in children.items():
            entry = child['keys'].get('updown')
            if entry is None:
                continue
            if len(rows) + len(conn_rows) >= MAX_COMMANDS:
                log.gap('too_many_commands', limit=MAX_COMMANDS)
                break
            row = _command_row(conn_name, child_name, entry, uid)
            if not row['command'].strip():
                log.note('updown_empty', connection=conn_name, child=child_name, file=entry['file'],
                         line=entry['line'])
            conn_rows.append(row)
        if any(r['connection_discarded'] for r in conn_rows):
            log.note('connection_discarded', connection=conn_name, reason='updown_contains_newline')
            for r in conn_rows:
                r['connection_discarded'] = True
                r['runs'] = False
        rows.extend(conn_rows)
    loaded = {'loaded': True, 'not_loaded': False}.get(plugin['state'])
    for r in rows:
        r['plugin_loaded'] = loaded
        if loaded is False:
            r['runs'] = False
    if connections:
        log.note('connection_load_not_assessed')
    if plugin['state'] == 'not_assessed':
        log.note('updown_plugin_load_not_assessed')
    elif plugin['state'] == 'not_loaded':
        log.note('updown_plugin_not_loaded', reason=plugin['reason'])
    blocking = [gap for gap in log.gaps if gap['blocking']]
    return {
        'command_sha256': _fingerprint(rows),
        'contract': 'strongswan_updown',
        'contract_version': CONTRACT_VERSION,
        'source_version': SOURCE_VERSION,
        'complete': not blocking,
        'config_path': posixpath.normpath(config_path),
        'charon_uid': uid,
        'files': reader.read,
        'updown_plugin': plugin,
        'commands': rows,
        'root_commands': [i for i, r in enumerate(rows) if r['runs'] and r['uid'] == 0],
        'shell_note': 'charon runs each command through /bin/sh -c, so shell syntax and variables apply',
        'gaps': log.gaps,
        'notes': log.notes,
        'origin': 'not_assessed',
        'authorizes_response': False,
    }
