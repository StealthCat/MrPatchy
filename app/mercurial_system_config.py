"""Pure Mercurial system configuration contract (roadmap F slice, #1932).

Every ``hg`` process reads the system-wide configuration before the user's
own files. Its ``[hooks]`` shell commands run as the invoking user on
repository events, ``python:`` hooks and ``[extensions]`` load Python code into
the hg process, and ``!`` aliases in ``[alias]`` run shell commands. A change
there therefore runs code for every account that uses hg.

This module turns captured file text and directory listings into the effective
system configuration's hooks (in run order), extensions and shell aliases. It
performs no I/O, never runs hg or a shell, gives no safety verdict
(``origin: not_assessed``) and never authorizes a response action.

Semantics follow Mercurial 6.7.4, reimplemented independently:

- **Files** (``scmposix.systemrcpath``/``_rcfiles``, ``rcutil.rccomponents``):
  ``<prefix>/etc/mercurial`` first, where ``<prefix>`` is the parent of the
  directory in ``sys.argv[0]`` *as invoked* (the PATH-found path, with no
  symlink resolution), unless that is ``/``; then ``/etc/mercurial``. A
  symlinked ``hg`` (``/usr/local/bin/hg`` -> a venv) therefore reads the
  symlink's prefix, and the prefix can differ per account ``PATH``. Each
  contributes ``hgrc`` and then every ``hgrc.d`` entry ending in ``.rc`` in
  sorted byte order (dot files included). An ``hgrc.d`` that cannot be listed
  (absent, or a regular file) contributes no entries (``_rcfiles`` catches
  ``OSError``). Paths are normalized. A file that cannot be opened is skipped
  (``ui.readconfig``).
  ``HGRCPATH`` replaces all of this and is outside this contract, as are the
  package's bundled ``mercurial/defaultrc/*.rc`` resources, which
  ``rcutil.rccomponents`` loads before the system files.
- **Parsing** (``config.parse``/``read``): a UTF-8 BOM on line 1 is dropped;
  ``[section]`` starts a section (text after ``]`` is ignored); ``name = value``
  sets an item; an indented non-comment line continues the last item; comment
  lines (``;``/``#``) are skipped, also inside a continuation; ``%unset name``
  removes an item; ``%include path`` reads a path relative to the including
  file's directory into the same configuration and silently skips a missing
  file (only ``ENOENT``: including a directory, or a path through a regular
  file, is a ``cannot include`` error). Any other line is a parse error, which aborts every hg command
  (``starts: false``).
- **Merging** (``config.update``): each top-level file is parsed on its own,
  then its ``%unset`` names are removed and its items assigned in order.
  Sections are ``util.sortdict``: assigning an item, including a continuation
  line, moves it to the end of its section.
- **Hooks** (``hook._allhooks``/``_hookitems``): names starting ``priority.``
  or ``tonative.`` or containing ``:`` are not hooks. Hooks run in descending
  ``priority.<name>`` order (default 0), then configuration order. A hook with
  an empty command never runs. The event is the name before the first ``.``.
- **Extensions** (``extensions.loadall``/``load``): names containing ``:`` are
  sub-options; a value starting ``!`` disables the extension; a ``hgext.``/
  ``hgext/`` prefix is stripped; the historic built-ins are ignored; a second
  entry with an already-loaded short name is skipped; a non-empty value is a
  file path, otherwise the module is imported by name. ``loadpath`` opens a
  relative path against the hg process's working directory.
- **Shell aliases** (``dispatch.cmdalias``): ``[alias]`` items whose name has
  no ``:`` and whose definition starts with ``!``.

Fail-closed rules (``complete: False``): an unobserved file or listing, a path
with ``..``, NUL bytes, invalid UTF-8, over-limit input, an include chain
deeper than ``MAX_INCLUDE_DEPTH`` (Mercurial itself has no loop detection),
an include or extension path that ``util.expandpath`` would expand (``$`` or a
leading ``~``), an extension path that is not absolute (it resolves against
whatever directory hg runs in: ``extension_path_relative``) and a hook
priority that is not an integer (every hook event then aborts the command).
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import re
from collections.abc import Iterable, Mapping
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('6.7.4',)
SYSTEM_DIR = '/etc/mercurial'
DEFAULT_HG = '/usr/bin/hg'
MAX_FILES = 512
MAX_TEXT = 1048576
MAX_INCLUDE_DEPTH = 32
BUILTIN_EXTENSIONS = frozenset({
    'hbisect', 'bookmarks', 'color', 'parentrevspec', 'progress', 'interhg',
    'inotify', 'hgcia', 'shelve',
})

BLOCKING = frozenset({
    'file_not_observed', 'path_traversal', 'file_nul', 'file_invalid_utf8',
    'too_large', 'include_limit', 'path_host_dependent', 'invalid_hook_priority',
    'extension_path_relative',
})

# config.parse, applied to bytes as Mercurial does (``\s`` is ASCII only).
_SECTION_RE = re.compile(rb'\[([^\[]+)\]')
_ITEM_RE = re.compile(rb'([^=\s][^=]*?)\s*=\s*(.*\S|)')
_CONT_RE = re.compile(rb'\s+(\S|\S.*\S)\s*$')
_EMPTY_RE = re.compile(rb'(;|#|\s*$)')
_COMMENT_RE = re.compile(rb'(;|#)')
_UNSET_RE = re.compile(rb'%unset\s+(\S+)')
_INCLUDE_RE = re.compile(rb'%include\s+(\S|\S.*\S)\s*$')


class _Unresolved(Exception):
    def __init__(self, code: str, detail: str = ''):
        super().__init__(code)
        self.code = code
        self.detail = detail


class _ParseError(Exception):
    def __init__(self, message: str, location: str):
        super().__init__(message)
        self.message = message
        self.location = location


class _FS:
    """Observed files (text or bytes) and complete directory listings."""

    def __init__(self, files: Mapping[str, Any], listed_dirs: Iterable[str]):
        self.files: dict[str, bytes] = {}
        self.bad: dict[str, str] = {}
        self.dirs = {posixpath.normpath(d) for d in listed_dirs}
        self.total = 0
        self.reads = 0
        self.missing = set()
        for path, raw in files.items():
            key = posixpath.normpath(path)
            if isinstance(raw, str):
                raw = raw.encode('utf-8', 'surrogatepass')
            if not isinstance(raw, bytes):
                self.bad[key] = 'file_not_observed'
                continue
            if b'\0' in raw:
                self.bad[key] = 'file_nul'
                continue
            try:
                raw.decode('utf-8')
            except UnicodeDecodeError:
                self.bad[key] = 'file_invalid_utf8'
                continue
            self.files[key] = raw

    @staticmethod
    def _key(path: str) -> str:
        if '..' in path.split('/'):
            raise _Unresolved('path_traversal', path)
        return posixpath.normpath(path)

    def _observed_absent(self, key: str) -> bool:
        """True when a listed ancestor shows ``key`` (or its parent) missing."""
        if any(key == root or key.startswith(root + '/') for root in self.missing):
            return True
        prefix = key + '/'
        if any(p.startswith(prefix) for p in (*self.files, *self.bad, *self.dirs)):
            return False
        child, parent = key, posixpath.dirname(key)
        while child != parent:
            if parent in self.dirs:
                return child not in self.dirs
            child, parent = parent, posixpath.dirname(parent)
        return False

    def file_ancestor(self, path: str) -> str | None:
        """A captured regular file that is a strict ancestor of ``path``."""
        key = self._key(path)
        parent = posixpath.dirname(key)
        while parent != key:
            if parent in self.files or parent in self.bad:
                return parent
            key, parent = parent, posixpath.dirname(parent)
        return None

    def is_dir(self, path: str) -> bool:
        return self._key(path) in self.dirs

    def read(self, path: str) -> bytes | None:
        """Return file bytes, ``None`` when observed absent, else a gap."""
        self.reads += 1
        if self.reads > 4096:
            raise _Unresolved('include_limit', path)
        key = self._key(path)
        if key in self.bad:
            raise _Unresolved(self.bad[key], path)
        if key in self.files:
            self.total += len(self.files[key])
            if self.total > MAX_TEXT:
                raise _Unresolved('too_large', path)
            return self.files[key]
        if key in self.dirs or self._observed_absent(key):
            return None
        raise _Unresolved('file_not_observed', path)

    def listdir(self, directory: str) -> list[str] | None:
        """Sorted entry names, or ``None`` when the directory is absent.

        A path captured as a regular file also gives ``None``: listing it
        raises ``OSError`` (ENOTDIR), which ``scmposix._rcfiles`` swallows.
        """
        key = self._key(directory)
        if key not in self.dirs:
            if key in self.files or self.bad.get(key) in ('file_nul', 'file_invalid_utf8'):
                return None
            if key not in self.bad and self._observed_absent(key):
                return None
            raise _Unresolved('file_not_observed', directory + '/')
        names = {posixpath.basename(p) for p in list(self.files) + list(self.bad)
                 if posixpath.dirname(p) == key}
        names |= {posixpath.basename(d) for d in self.dirs if posixpath.dirname(d) == key and d != key}
        return sorted(names, key=lambda n: n.encode('utf-8', 'surrogatepass'))


def _host_dependent(path: bytes) -> bool:
    return b'$' in path or path.startswith(b'~')


def _text(value: bytes) -> str:
    return value.decode('utf-8', 'surrogatepass')


class _Config:
    """One ``config.config`` object: ordered sections of (value, source)."""

    def __init__(self) -> None:
        self.data: dict[bytes, dict[bytes, tuple[bytes, str]]] = {}
        self.unset: list[tuple[bytes, bytes]] = []

    def set(self, section: bytes, item: bytes, value: bytes, source: str) -> None:
        # util.sortdict: assigning an existing key moves it to the end.
        items = self.data.setdefault(section, {})
        items.pop(item, None)
        items[item] = (value, source)

    def get(self, section: bytes, item: bytes) -> bytes | None:
        hit = self.data.get(section, {}).get(item)
        return None if hit is None else hit[0]

    def read(self, fs: _FS, path: str, depth: int) -> None:
        data = fs.read(path)
        if data is None:
            raise FileNotFoundError(path)
        self._parse(fs, path, data, depth)

    def _parse(self, fs: _FS, src: str, data: bytes, depth: int) -> None:
        section = b''
        item = None
        cont = False
        for line, raw in enumerate(data.splitlines(True), 1):
            if line == 1 and raw.startswith(b'\xef\xbb\xbf'):
                raw = raw[3:]
            if cont:
                if _COMMENT_RE.match(raw):
                    continue
                m = _CONT_RE.match(raw)
                if m:
                    value = self.get(section, item) + b'\n' + m.group(1)
                    self.set(section, item, value, f'{src}:{line}')
                    continue
                item = None
                cont = False
            m = _INCLUDE_RE.match(raw)
            if m:
                rel = m.group(1)
                if _host_dependent(rel):
                    raise _Unresolved('path_host_dependent', f'{src}:{line} %include {_text(rel)}')
                target = posixpath.normpath(posixpath.join(posixpath.dirname(src), _text(rel)))
                if depth >= MAX_INCLUDE_DEPTH:
                    raise _Unresolved('include_limit', f'{src}:{line}')
                if fs.is_dir(target):
                    raise _ParseError(f'cannot include {target} (Is a directory)', f'{src}:{line}')
                if fs.file_ancestor(target) is not None:
                    # open() raises ENOTDIR, which config.parse does not swallow.
                    raise _ParseError(f'cannot include {target} (Not a directory)', f'{src}:{line}')
                try:
                    self.read(fs, target, depth + 1)
                except FileNotFoundError:
                    pass
                continue
            if _EMPTY_RE.match(raw):
                continue
            m = _SECTION_RE.match(raw)
            if m:
                section = m.group(1)
                self.data.setdefault(section, {})
                continue
            m = _ITEM_RE.match(raw)
            if m:
                item = m.group(1)
                cont = True
                self.set(section, item, m.group(2), f'{src}:{line}')
                continue
            m = _UNSET_RE.match(raw)
            if m:
                name = m.group(1)
                if self.get(section, name) is not None:
                    del self.data[section][name]
                self.unset.append((section, name))
                continue
            message = _text(raw.rstrip())
            if raw.startswith(b' '):
                message = 'unexpected leading whitespace: ' + message
            raise _ParseError(message, f'{src}:{line}')

    def update(self, src: _Config) -> None:
        for section, name in src.unset:
            self.data.get(section, {}).pop(name, None)
        for section, items in src.data.items():
            dest = self.data.setdefault(section, {})
            for key, value in items.items():
                dest.pop(key, None)
                dest[key] = value


def system_rc_paths(fs: _FS, hg_executable: str = DEFAULT_HG) -> list[str]:
    roots = []
    prefix = posixpath.dirname(posixpath.dirname(hg_executable))
    if prefix != '/':
        roots.append(posixpath.join(prefix, 'etc/mercurial'))
    roots.append(SYSTEM_DIR)
    paths = []
    for root in roots:
        paths.append(posixpath.normpath(posixpath.join(root, 'hgrc')))
        rcdir = posixpath.join(root, 'hgrc.d')
        names = fs.listdir(rcdir)
        if names is not None:
            paths += [posixpath.normpath(posixpath.join(rcdir, n)) for n in names if n.endswith('.rc')]
    return paths


def _hooks(cfg: _Config) -> list[dict[str, Any]]:
    items = cfg.data.get(b'hooks', {})
    entries = []
    for name, (cmd, source) in items.items():
        if name.startswith(b'priority.') or name.startswith(b'tonative.') or b':' in name:
            continue
        prio_raw = cfg.get(b'hooks', b'priority.' + name)
        priority = 0
        if prio_raw is not None:
            try:
                priority = int(prio_raw)
            except ValueError:
                raise _Unresolved('invalid_hook_priority', f'hooks.priority.{_text(name)}') from None
        entries.append((-priority, len(entries), name, cmd, source))
    out = []
    for neg, _, name, cmd, source in sorted(entries):
        if not cmd:
            kind = 'disabled'
        elif cmd.startswith(b'python:'):
            kind = 'python'
        else:
            kind = 'shell'
        out.append({'name': _text(name), 'event': _text(name.split(b'.')[0]),
                    'priority': -neg, 'kind': kind, 'command': _text(cmd), 'source': source})
    return out


def _extensions(cfg: _Config) -> list[dict[str, Any]]:
    out = []
    loaded: set[bytes] = set()
    for name, (path, source) in cfg.data.get(b'extensions', {}).items():
        if b':' in name:
            continue
        entry: dict[str, Any] = {'name': _text(name), 'value': _text(path), 'source': source}
        short = name[6:] if name.startswith((b'hgext.', b'hgext/')) else name
        entry['short_name'] = _text(short)
        if path[:1] == b'!':
            entry['load'] = 'disabled'
        elif short in {b.encode() for b in BUILTIN_EXTENSIONS}:
            entry['load'] = 'builtin_ignored'
        elif short in loaded:
            entry['load'] = 'already_loaded'
        else:
            loaded.add(short)
            if path:
                if _host_dependent(path):
                    raise _Unresolved('path_host_dependent', f'extensions.{_text(name)}')
                if not posixpath.isabs(_text(path)):
                    raise _Unresolved('extension_path_relative', f'extensions.{_text(name)}')
                entry['load'] = 'path'
                entry['path'] = posixpath.normpath(_text(path))
            else:
                entry['load'] = 'module'
        out.append(entry)
    return out


def _shell_aliases(cfg: _Config) -> list[dict[str, Any]]:
    return [{'name': _text(name), 'command': _text(value[1:]), 'source': source}
            for name, (value, source) in cfg.data.get(b'alias', {}).items()
            if b':' not in name and value.startswith(b'!')]


def _digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def assess(files: Mapping[str, Any] | None, listed_dirs: Iterable[str] | None,
           hg_executable: str = DEFAULT_HG, *, missing_roots: Iterable[str] = ()) -> dict[str, Any]:
    """Resolve the system Mercurial configuration's hooks, extensions and aliases.

    ``files`` maps absolute paths to captured text (``str`` or ``bytes``).
    ``listed_dirs`` names every directory whose full listing was observed; a
    file in a listed directory that is not in ``files`` is observed absent.
    ``hg_executable`` is the absolute path hg is invoked by (its
    ``sys.argv[0]``, normally the PATH-found path), *not* the
    symlink-resolved binary: Mercurial derives ``<prefix>`` from the path as
    invoked. A relative path depends on the working directory and is a gap.
    """
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': list(SOURCE_VERSIONS),
        'complete': False, 'gaps': [], 'rc_files': [], 'loaded_files': [], 'starts': None,
        'parse_error': None, 'hooks': [], 'extensions': [], 'shell_aliases': [],
        'origin': 'not_assessed', 'verdict': None,
    }
    if files is None or listed_dirs is None:
        result['gaps'].append({'code': 'file_not_observed', 'detail': SYSTEM_DIR, 'blocking': True})
        return result
    if len(files) > MAX_FILES:
        result['gaps'].append({'code': 'too_large', 'detail': 'files', 'blocking': True})
        return result
    if not posixpath.isabs(hg_executable) or '..' in hg_executable.split('/'):
        result['gaps'].append({'code': 'file_not_observed', 'detail': 'hg_executable', 'blocking': True})
        return result
    fs = _FS(files, listed_dirs)
    fs.missing = set(missing_roots)
    merged = _Config()
    try:
        rc_files = system_rc_paths(fs, hg_executable)
        result['rc_files'] = rc_files
        for path in rc_files:
            if fs.is_dir(path):
                continue  # open() fails and ui.readconfig skips it
            local = _Config()
            try:
                local.read(fs, path, 0)
            except FileNotFoundError:
                continue
            result['loaded_files'].append(path)
            merged.update(local)
        result['starts'] = True
        result['hooks'] = _hooks(merged)
        result['extensions'] = _extensions(merged)
        result['shell_aliases'] = _shell_aliases(merged)
    except _ParseError as exc:
        result['starts'] = False
        result['parse_error'] = {'location': exc.location, 'message': exc.message[:512]}
    except _Unresolved as exc:
        result['gaps'].append({'code': exc.code, 'detail': exc.detail, 'blocking': exc.code in BLOCKING})
        result.update(starts=None, hooks=[], extensions=[], shell_aliases=[])
        return result
    result['complete'] = not any(g['blocking'] for g in result['gaps'])
    result['digest'] = _digest({k: result[k] for k in
                                ('loaded_files', 'starts', 'parse_error', 'hooks', 'extensions', 'shell_aliases')})
    return result
