"""Pure fail2ban jail contract (roadmap F slice, #1263).

``fail2ban-server`` runs as root. ``fail2ban-client start`` reads the jail
configuration under ``/etc/fail2ban``, starts every enabled jail and gives each
one the actions it names. A ``<name>`` action resolves to ``action.d/<name>``
files whose ``actionban``/``actionstart``/... values are shell commands run as
root; a ``<name>.py`` action is Python code loaded into the root server.

This module turns captured ``/etc/fail2ban`` file text and directory listings
into which jails are enabled, from which effective files in load order, and
which action specs each enabled jail names. It performs no I/O, never runs
fail2ban or a shell and never authorizes a response action. Resolving the
``action.d`` command text is a follow-up slice.

Semantics follow fail2ban 1.0.2 (Ubuntu ``1.0.2-3ubuntu0.1``) ``fail2ban/client``
``configreader.py``, ``configparserinc.py``, ``jailreader.py`` and
``jailsreader.py``. This is an independent reimplementation over the standard
library ``configparser``, with the same parser options upstream uses
(``inline_comment_prefixes=';'``, ``BasicInterpolation`` plus ``__name__`` and
``%(section/option)s`` mapping):

- **Load order.** ``jail.conf``, sorted ``jail.d/*.conf``, ``jail.local``,
  sorted ``jail.d/*.local``; only files that exist are kept. Globs skip names
  starting with ``.``.
- **Includes.** Every file is preceded by its ``[INCLUDES] before=`` files and
  followed by its ``after=`` files (newline-separated, relative to the
  including file's directory, recursive), and a file is followed by its sibling
  ``.local``. A path already on the ``seen`` chain is skipped, and include lists
  are cached per file list as upstream's ``share_config`` does.
- **Merging.** Later files update ``[DEFAULT]`` and each section key by key;
  overridden earlier values are kept in ``KNOWN/<section>``. A section named
  ``name?cond`` appends ``?cond`` to each of its keys and merges into ``name``.
- **Jails.** Every section except ``INCLUDES`` (and ``DEFAULT``) is a jail.
  ``enabled``, ``backend`` and ``filter`` are read first; only enabled jails
  go on. An invalid ``filter`` or ``action`` spec, or a filter or action with
  no ``.conf``/``.d/*.conf``/``.local``/``.d/*.local`` file, is a per-jail
  ``config_error``: that jail is skipped and the others still start.
  ``name.py`` actions become ``addaction`` with ``action.d/<name>.py`` and are
  never read by the client.

Fail-closed rules (``complete: False``): an unobserved file or directory, a
path with ``..``, NUL bytes, text that is not UTF-8, over-limit input, a parse
or interpolation error that makes upstream raise, any interpolation in an
enabled jail that reads ``known/`` values a filter would supply, and an
enabled jail's ``action`` option list that upstream's backtracking
``splitWithOptions`` regex could split more than one way
(``action_syntax_unresolved``; the scanner here is linear). Filter and
action file contents are not evaluated in this slice, so any enabled jail that
reads one carries the blocking ``definitions_not_evaluated`` gap. The
``logpath`` glob check in ``convert()`` (which can stop the whole start) is not
modeled. ``origin`` is always ``not_assessed`` and no result is a safety
verdict.
"""
from __future__ import annotations

import configparser
import hashlib
import json
import posixpath
import re
from collections.abc import Iterable, Mapping
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('1.0.2',)
FAIL2BAN_VERSION = '1.0.2'
BASEDIR = '/etc/fail2ban'
MAX_FILES = 512
MAX_TEXT = 1048576
MAX_INCLUDE_RESULTS = 4096
MAX_INCLUDE_DEPTH = 32

BLOCKING = frozenset({
    'file_not_observed', 'path_traversal', 'file_nul', 'file_invalid_utf8',
    'too_large', 'parse_error', 'interpolation_error', 'include_limit',
    'known_values_not_evaluated', 'definitions_not_evaluated', 'action_syntax_unresolved',
})

_SECTION_OPTNAME_CRE = re.compile(r'^([\w\-]+)/([^\s>]+)$')
_SECTION_OPTSUBST_CRE = re.compile(r'%\(([\w\-]+/([^\)]+))\)s')
_CONDITIONAL_RE = re.compile(r'^(\w+)(\?.+)$')
# helpers.py OPTION_CRE / OPTION_EXTRACT_CRE (1.0.2). OPTION_SPLIT_CRE is
# replaced by the linear ``split_with_options`` scanner below.
_OPTION_CRE = re.compile(r'^([^\[]+)(?:\[(.*)\])?\s*$', re.DOTALL)
_OPTION_EXTRACT_CRE = re.compile(
    r'\s*([\w\-_\.]+)=(?:"([^"]*)"|\'([^\']*)\'|([^,\]]*))(?:,|\]\s*\[|$|(?P<wrngA>.+))|,?\s*$|(?P<wrngB>.+)',
    re.DOTALL)
_KEY_CHARS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.')

# jailreader.py _configOpts1st and _configOpts (with FilterReader._configOpts).
_OPTS_FIRST = (('enabled', 'bool', False), ('backend', 'string', 'auto'), ('filter', 'string', ''))
_OPTS_SECOND = (
    ('enabled', 'bool', False), ('backend', 'string', 'auto'), ('maxretry', 'int', None),
    ('maxmatches', 'int', None), ('findtime', 'string', None), ('bantime', 'string', None),
    ('bantime.increment', 'bool', None), ('bantime.factor', 'string', None),
    ('bantime.formula', 'string', None), ('bantime.multipliers', 'string', None),
    ('bantime.maxtime', 'string', None), ('bantime.rndtime', 'string', None),
    ('bantime.overalljails', 'bool', None), ('ignorecommand', 'string', None),
    ('ignoreself', 'bool', None), ('ignoreip', 'string', None), ('ignorecache', 'string', None),
    ('filter', 'string', ''), ('logtimezone', 'string', None), ('logencoding', 'string', None),
    ('logpath', 'string', None), ('action', 'string', ''),
    ('usedns', 'string', None), ('prefregex', 'string', None), ('ignoreregex', 'string', None),
    ('failregex', 'string', None), ('maxlines', 'int', None), ('datepattern', 'string', None),
    ('journalmatch', 'string', None),
)


class _Unresolved(Exception):
    def __init__(self, code: str, detail: str = ''):
        super().__init__(code)
        self.code = code
        self.detail = detail


class _JailDefError(Exception):
    pass


def _as_bool(val: Any) -> bool:
    return bool(val) if not isinstance(val, str) else val.lower() in ('1', 'on', 'true', 'yes')


class _FS:
    """Observed files and complete directory listings."""

    def __init__(self, files: Mapping[str, Any], listed_dirs: Iterable[str],
                 uncaptured: Mapping[str, str] | None = None, observed_trees: Iterable[str] = (), *, basedir=BASEDIR):
        if not isinstance(basedir, str) or not basedir.startswith('/') or basedir.startswith('//') or basedir == '/' or posixpath.normpath(basedir) != basedir:
            raise ValueError('Expected a normalized absolute fail2ban directory')
        self.basedir = basedir
        self.files: dict[str, str] = {}
        self.bad: dict[str, str] = {}
        self.dirs = {posixpath.normpath(d) for d in listed_dirs}
        self.trees = tuple(posixpath.normpath(t) for t in observed_trees)
        # Files known to exist whose text was not captured: existence checks
        # succeed, reading one is the named blocking gap.
        self.uncaptured = {posixpath.normpath(p): code for p, code in (uncaptured or {}).items()}
        for path, raw in files.items():
            key = posixpath.normpath(path)
            if isinstance(raw, bytes):
                if b'\0' in raw:
                    self.bad[key] = 'file_nul'
                    continue
                try:
                    raw = raw.decode('utf-8')
                except UnicodeDecodeError:
                    self.bad[key] = 'file_invalid_utf8'
                    continue
            if not isinstance(raw, str):
                self.bad[key] = 'file_not_observed'
                continue
            if '\0' in raw:
                self.bad[key] = 'file_nul'
                continue
            # open() in text mode translates universal newlines.
            self.files[key] = raw.replace('\r\n', '\n').replace('\r', '\n')

    def listed(self, key: str) -> bool:
        if key in self.dirs:
            return True
        # Inside a fully walked tree, but never at or behind a file the walk did not open (a symlink).
        return (any(key == t or key.startswith(t + '/') for t in self.trees)
                and not any(key == u or key.startswith(u + '/') for u in self.uncaptured))

    def _key(self, path: str) -> str:
        if '..' in path.split('/'):
            raise _Unresolved('path_traversal', path)
        return posixpath.normpath(path)

    def exists(self, path: str) -> bool:
        if path.endswith('/'):
            return False  # a directory: open() fails and configparser skips it
        key = self._key(path)
        if key in self.bad:
            raise _Unresolved(self.bad[key], path)
        if key in self.files or key in self.uncaptured:
            return True
        if self.listed(posixpath.dirname(key)):
            return False
        raise _Unresolved('file_not_observed', path)

    def text(self, path: str) -> str | None:
        if not self.exists(path):
            return None
        key = self._key(path)
        if key not in self.files:
            raise _Unresolved(self.uncaptured[key], path)
        return self.files[key]

    def glob(self, directory: str, suffix: str) -> list[str]:
        key = self._key(directory)
        if not self.listed(key):
            raise _Unresolved('file_not_observed', directory + '/*' + suffix)
        names = []
        for path in list(self.files) + list(self.bad) + list(self.uncaptured):
            if posixpath.dirname(path) == key:
                base = posixpath.basename(path)
                if base.endswith(suffix) and not base.startswith('.'):
                    names.append(directory + '/' + base)
        return sorted(names)


class _Interpolation(configparser.BasicInterpolation):
    def _interpolate_some(self, parser, option, accum, rest, section, map, depth):
        if section:
            map = map.copy()
            map['__name__'] = section
            parser._map_section_options(section, option, rest, map)
        return super()._interpolate_some(parser, option, accum, rest, section, map, depth)


class _Parser(configparser.ConfigParser):
    def __init__(self, ctx: _Ctx):
        super().__init__(interpolation=_Interpolation(), inline_comment_prefixes=';')
        self._ctx = ctx
        self.track_known = False
        self.known_refs: list[str] = []

    # -- configparserinc.SafeConfigParserWithIncludes ---------------------
    def _map_section_options(self, section, option, rest, defaults):
        if '/' not in rest or '%(' not in rest:
            return
        for sopt, opt in _SECTION_OPTSUBST_CRE.findall(rest):
            if self.track_known and 'known' in sopt.lower():
                self.known_refs.append(sopt)
            if sopt in defaults:
                continue
            sec = sopt[:~len(opt)]
            seclwr = sec.lower()
            usedef = False
            v = None
            if seclwr != 'default':
                if seclwr == 'known':
                    try:
                        v = self._sections['KNOWN/' + section][opt]
                    except KeyError:
                        usedef = True
                else:
                    try:
                        secd = self._sections[sec]
                    except KeyError:
                        continue
                    try:
                        v = secd[opt]
                    except KeyError:
                        usedef = True
            else:
                usedef = True
            if usedef:
                try:
                    v = self._defaults[opt]
                except KeyError:
                    continue
            defaults[sopt] = v

    def read_single(self, path: str) -> bool:
        text = self._ctx.fs.text(path)
        if text is None:
            return False
        self._ctx.bytes_read += len(text)
        if self._ctx.bytes_read > MAX_TEXT:
            raise _Unresolved('too_large', path)
        try:
            self.read_string(text, source=path)
        except configparser.Error as exc:
            raise _Unresolved('parse_error', f'{path}: {type(exc).__name__}') from exc
        return True

    def options_with_default(self, section: str) -> set:
        return set(self._sections[section].keys()) | set(self._defaults)

    def merge_section(self, section: str, options: Mapping[str, Any], pref: str = '') -> None:
        sec = self._sections.setdefault(section, {})
        if not pref:
            sec.update(options)
            return
        sec.update({pref + k: v for k, v in options.items() if not k.startswith(pref) and k != '__name__'})


class _Ctx:
    def __init__(self, fs: _FS):
        self.fs = fs
        self.bytes_read = 0
        self.file_cache: dict[str, tuple[_Parser, bool]] = {}
        self.inc_cache: dict[str, list[str]] = {}
        self.include_results = 0

    def single(self, path: str) -> tuple[_Parser, bool]:
        hit = self.file_cache.get(path)
        if hit is None:
            cfg = _Parser(self)
            hit = (cfg, cfg.read_single(path))
            self.file_cache[path] = hit
        return hit

    def expand_local(self, filenames: list[str]) -> list[str]:
        out = []
        for name in filenames:
            out.append(name)
            local = posixpath.splitext(name)[0] + '.local'
            if local not in filenames and self.fs.exists(local):
                out.append(local)
        return out

    def includes(self, filenames: list[str], seen: list[str]) -> list[str]:
        filenames = self.expand_local(filenames)
        key = '\x01'.join(filenames)
        cached = self.inc_cache.get(key)
        if cached is not None:
            return cached
        full: list[str] = []
        for name in filenames:
            full += self._includes_one(name, seen)
        self.inc_cache[key] = full
        self.include_results += len(full)
        if self.include_results > MAX_INCLUDE_RESULTS:
            raise _Unresolved('include_limit', key)
        return full

    def _includes_one(self, resource: str, seen: list[str]) -> list[str]:
        # A sibling .local is never checked against ``seen``, so upstream can
        # recurse until Python's RecursionError; stop well before that.
        if len(seen) > MAX_INCLUDE_DEPTH:
            raise _Unresolved('include_limit', resource)
        parser, ok = self.single(resource)
        if not ok:
            return []
        rdir = posixpath.dirname(resource)
        lists: dict[str, list[str]] = {'before': [], 'after': []}
        if 'INCLUDES' in parser.sections():
            for opt in ('before', 'after'):
                if opt in parser.options_with_default('INCLUDES'):
                    try:
                        value = parser.get('INCLUDES', opt)
                    except configparser.Error as exc:
                        raise _Unresolved('interpolation_error', f'{resource} [INCLUDES] {opt}') from exc
                    for res in value.split('\n'):
                        r = res if posixpath.isabs(res) else posixpath.join(rdir, res)
                        if r in seen:
                            continue
                        lists[opt] += self.includes([r], seen + [resource])
        return lists['before'] + [resource] + lists['after']


def _config_files(fs: _FS, name: str) -> list[str]:
    base = posixpath.join(fs.basedir, name)
    candidates = [base + '.conf'] + fs.glob(base + '.d', '.conf') + [base + '.local'] + fs.glob(base + '.d', '.local')
    return [c for c in candidates if fs.exists(c)]


def _read_main(ctx: _Ctx) -> tuple[_Parser, list[str]]:
    return read_files(ctx, _config_files(ctx.fs, 'jail'))


def read_files(ctx: _Ctx, config_files: list[str]) -> tuple[_Parser, list[str]]:
    """``SafeConfigParserWithIncludes.read`` over ``config_files`` and their includes."""
    main = _Parser(ctx)
    full = ctx.includes(config_files, []) if config_files else []
    loaded = []
    for path in full:
        cfg, ok = ctx.single(path)
        if not ok:
            continue
        loaded.append(path)
        main._defaults.update(cfg._defaults)
        for n, s in cfg._sections.items():
            cond = _CONDITIONAL_RE.match(n)
            if cond:
                n, suffix = cond.groups()
                s = {k + suffix: v for k, v in s.items() if k != '__name__'}
            s2 = main._sections.get(n)
            if isinstance(s2, dict):
                main.merge_section('KNOWN/' + n, {k: v for k, v in s2.items() if k in s}, '')
                s2.update(s)
            else:
                main._sections[n] = dict(s)
    return main, loaded


def _get_options(cfg: _Parser, section: str, template) -> dict[str, Any]:
    values: dict[str, Any] = {}
    for name, kind, default in template:
        try:
            v = cfg.get(section, name)
        except configparser.NoOptionError:
            if default is not None:
                values[name] = default
            continue
        except configparser.Error as exc:
            raise _Unresolved('interpolation_error', f'[{section}] {name}') from exc
        values[name] = v
        if kind == 'bool':
            values[name] = _as_bool(v)
        elif kind == 'int':
            try:
                values[name] = int(v)
            except ValueError:
                values[name] = default
    return values


def extract_options(option: str) -> tuple[str, dict[str, str]]:
    match = _OPTION_CRE.match(option)
    if not match:
        raise ValueError('unexpected option syntax')
    name, optstr = match.groups()
    opts: dict[str, str] = {}
    if optstr:
        for m in _OPTION_EXTRACT_CRE.finditer(optstr):
            if m.group('wrngA') or m.group('wrngB'):
                raise ValueError('unexpected option syntax')
            opt = m.group(1)
            if not opt:
                continue
            value = next(val for val in m.group(2, 3, 4) if val is not None)
            opts[opt.strip()] = value.strip()
    return name, opts


class _SplitUnresolved(ValueError):
    pass


def _is_key_char(ch: str) -> bool:
    # ``[\w\-_\.]`` in upstream's pattern; ``\w`` is Unicode-aware (``isalnum``).
    return ch in _KEY_CHARS or ch.isalnum()


def _split_bracket(text: str, pos: int) -> int:
    """Return the index just past the closing ``]`` of the first-choice parse.

    ``pos`` is the index of the opening ``[``. Each step takes the alternative
    upstream's backtracking regex tries first; any point where that first
    choice fails (where the regex would start backtracking) raises
    ``_SplitUnresolved`` instead of exploring alternatives.
    """
    n = len(text)
    i = pos + 1
    while i < n and text[i].isspace():
        i += 1
    while True:
        if i >= n:
            raise _SplitUnresolved('unterminated option list')
        if not _is_key_char(text[i]):
            if text[i] == ']':
                return i + 1
            raise _SplitUnresolved('unexpected option character')
        while i < n and _is_key_char(text[i]):
            i += 1
        if i >= n or text[i] != '=':
            raise _SplitUnresolved('option without =')
        i += 1
        quoted = False
        if i < n and text[i] in '"\'':
            close = text.find(text[i], i + 1)
            if close >= 0:
                i = close + 1
                quoted = True
        if not quoted:
            while i < n and text[i] not in ',]':
                i += 1
        while i < n and text[i].isspace():
            i += 1
        if i < n and text[i] == ',':
            i += 1
        elif i < n and text[i] == ']':
            j = i + 1
            while j < n and text[j].isspace():
                j += 1
            if j < n and text[j] == '[':
                i = j + 1
        while i < n and text[i].isspace():
            i += 1


def split_with_options(option: str) -> list[str]:
    """Split an ``action`` value like upstream ``splitWithOptions`` (1.0.2).

    Upstream uses ``re.findall`` with a pattern whose ambiguous option list
    backtracks exponentially (CodeQL ``py/redos``). This linear scanner follows
    the regex's first-choice path for every token, which is exactly what the
    regex returns whenever that path succeeds. When it would fail and the regex
    would backtrack into alternative splits, ``_SplitUnresolved`` is raised and
    the caller reports a blocking gap instead of guessing.
    """
    text = option
    n = len(text)
    out: list[str] = []
    i = 0
    while i < n:
        if text[i].isspace():
            i += 1
            continue
        start = i
        if text[i] == '[':
            while i < n and not text[i].isspace():
                i += 1
            out.append(text[start:i])
            continue
        while i < n and text[i] != '[' and not text[i].isspace():
            i += 1
        j = i
        while j < n and text[j].isspace():
            j += 1
        if j < n and text[j] == '[' and ']' in text[j:]:
            i = _split_bracket(text, j)
        elif j < n and text[j] == '[' and j == i:
            # No ``]`` remains, so no option list can match: the regex falls
            # back to ``\S+``.
            while i < n and not text[i].isspace():
                i += 1
            out.append(text[start:i])
            continue
        elif j == i:
            out.append(text[start:i])
            continue
        # Trailing ``\s*`` then the ``(?=\s|$)`` lookahead: keep the whitespace
        # run except its last character, or all of it at the end of the text.
        j = i
        while j < n and text[j].isspace():
            j += 1
        if j == n:
            end = n
        elif j > i:
            end = j - 1
        else:
            raise _SplitUnresolved('option list not followed by whitespace')
        out.append(text[start:end])
        i = end
    return out


def _definition_files(fs: _FS, kind: str, name: str) -> list[str]:
    return _config_files(fs, posixpath.join(kind, name))


def server_settings(files, uncaptured, observed_trees, *, basedir=BASEDIR):
    """Resolve the configured server settings independently of jail evaluation."""
    fs = _FS(files, [], uncaptured, observed_trees, basedir=basedir)
    try:
        paths = _config_files(fs, 'fail2ban')
        if not paths:
            return {'state': 'absent'}
        cfg, loaded = read_files(_Ctx(fs), paths)
        if not cfg.has_section('Definition'):
            return {'state': 'unavailable', 'reason': 'missing_definition'}
        defaults = {'socket': '/var/run/fail2ban/fail2ban.sock', 'pidfile': '/var/run/fail2ban/fail2ban.pid',
                    'loglevel': 'INFO', 'logtarget': 'STDERR', 'syslogsocket': 'auto', 'allowipv6': 'auto',
                    'dbfile': '/var/lib/fail2ban/fail2ban.sqlite3', 'dbpurgeage': '1d'}
        settings = {k: cfg.get('Definition', k, fallback=v) for k, v in defaults.items()}
        for section, option in (('Definition', 'dbmaxmatches'), ('Thread', 'stacksize')):
            if cfg.has_option(section, option):
                settings[option] = cfg.getint(section, option)
        if any(len(str(v)) > 1024 for v in settings.values()):
            return {'state': 'unavailable', 'reason': 'too_large'}
        return {'state': 'configured', 'files': loaded, 'settings': settings}
    except _Unresolved as exc:
        return {'state': 'unavailable', 'reason': exc.code}
    except (ValueError, RecursionError, configparser.Error):
        return {'state': 'unavailable', 'reason': 'invalid_setting'}


def filter_options(fs, paths, first, options):
    """Read filter defaults and interpolated properties as data, without compiling patterns."""
    from . import fail2ban_actions as actions
    cfg, loaded = read_files(_Ctx(fs), paths)
    init = dict(options)
    if not init.get('logtype') and 'logtype' not in cfg._sections.get('Definition', {}):
        init['logtype'] = 'journal' if first.get('backend', '').startswith('systemd') else 'file'
    params = {**first, **init}
    values = {}
    for key in ('usedns', 'prefregex', 'ignoreregex', 'failregex', 'maxlines', 'datepattern', 'journalmatch'):
        if key not in params:
            try:
                values[key] = actions._get(cfg, 'Definition', key, params)
            except configparser.NoSectionError:
                values[key] = None
            except configparser.NoOptionError:
                pass
    for key in cfg._sections.get('Definition', {}):
        if key not in values:
            values[key] = actions._get(cfg, 'Definition', key)
    for key in cfg._sections.get('Init', {}):
        value = actions._get(cfg, 'Init', key)
        if not key.startswith('known/'):
            init['known/' + key] = value
        init.setdefault(key, value)
    def lookup(ref):
        try:
            return actions._get_ex(cfg, 'Definition', ref, params)
        except (configparser.NoSectionError, configparser.NoOptionError):
            return None
    try:
        combined = actions.substitute_recursive_tags({**values, **init}, addrepl=lookup)
    except actions._RecursiveTags as exc:
        raise _Unresolved('recursive_tags', 'filter') from exc
    if combined.get('maxlines') is not None:
        try:
            combined['maxlines'] = int(combined['maxlines'])
        except (TypeError, ValueError) as exc:
            raise _Unresolved('invalid_maxlines', 'filter') from exc
    return loaded, combined


def _jail(cfg: _Parser, fs: _FS, name: str, any_filter: list[bool], resolve_action=None, resolve_filter=None) -> dict[str, Any]:
    first = _get_options(cfg, name, _OPTS_FIRST)
    out: dict[str, Any] = {'jail': name, 'enabled': bool(first.get('enabled')),
                           'filter': None, 'actions': [], 'status': 'not_started',
                           'config_error': None, 'definition_files': []}
    if not out['enabled']:
        return out
    try:
        flt = first['filter']
        if flt:
            try:
                fname, fopts = extract_options(flt)
            except ValueError as exc:
                raise _JailDefError('invalid_filter') from exc
            files = _definition_files(fs, 'filter.d', fname)
            out['filter'] = {'name': fname, 'options': fopts, 'files': files}
            if not files:
                raise _JailDefError('filter_not_found')
            out['definition_files'] += files
            any_filter[0] = True
            if resolve_filter:
                try:
                    loaded, properties = resolve_filter(files, first, fopts)
                    cfg.merge_section(name, properties, 'known/')
                    out['definition_files'].extend(p for p in loaded if p not in out['definition_files'])
                    out['filter'].update(files=loaded, resolved=True,
                                         patterns=len(str(properties.get('failregex') or '').splitlines()),
                                         ignored=len(str(properties.get('ignoreregex') or '').splitlines()),
                                         journal=bool(properties.get('journalmatch')))
                except _Unresolved as exc:
                    out['filter'].update(resolved=False, reason=exc.code)
        cfg.track_known = bool(flt) and not out['filter'].get('resolved')
        cfg.known_refs = []
        try:
            second = _get_options(cfg, name, _OPTS_SECOND)
        except _Unresolved:
            # The filter's known/ values may be what upstream interpolates here.
            if not cfg.known_refs:
                raise
        finally:
            cfg.track_known = False
        if cfg.known_refs:
            raise _Unresolved('known_values_not_evaluated', f'[{name}] ' + ', '.join(sorted(set(cfg.known_refs))))
        try:
            action_specs = split_with_options(second.get('action', ''))
        except _SplitUnresolved as exc:
            raise _Unresolved('action_syntax_unresolved', f'[{name}] {exc}') from exc
        for act in action_specs:
            act = act.strip()
            if not act:
                continue
            try:
                aname, aopts = extract_options(act)
            except ValueError as exc:
                raise _JailDefError('invalid_action') from exc
            if aname.endswith('.py'):
                actname = aopts.pop('actname', posixpath.splitext(aname)[0])
                out['actions'].append({'kind': 'python', 'name': aname, 'actname': actname,
                                       'options': aopts,
                                       'path': posixpath.join(fs.basedir, 'action.d', aname),
                                       'runs_as': 'root'})
                continue
            n = aopts.get('name', name)
            actname = aopts.get('actname')
            if actname is None:
                actname = aname
                if n != name:
                    actname += n[len(name):] if n.startswith(name) else '-' + n
            files = _definition_files(fs, 'action.d', aname)
            if not files:
                raise _JailDefError('action_not_found')
            out['definition_files'] += files
            out['actions'].append({'kind': 'command', 'name': aname, 'actname': actname,
                                   'options': aopts, 'files': files, 'runs_as': 'root'})
            if resolve_action is not None:
                item = out['actions'][-1]
                resolution = resolve_action(name, act, second)
                item['resolution'] = resolution
                if resolution['complete']:
                    item['files'] = resolution['files']
                    out['definition_files'].extend(p for p in item['files'] if p not in out['definition_files'])
    except _JailDefError as exc:
        out['status'] = 'config_error'
        out['config_error'] = str(exc)
        out['actions'] = []
        return out
    out['status'] = 'starts'
    return out


def _digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()


def assess(files: Mapping[str, Any] | None, listed_dirs: Iterable[str] | None,
           uncaptured: Mapping[str, str] | None = None, observed_trees: Iterable[str] = (), *, resolve_actions=False, resolve_filters=False, basedir=BASEDIR) -> dict[str, Any]:
    """Resolve enabled fail2ban jails and their action specs.

    ``files`` maps absolute paths under ``/etc/fail2ban`` to captured text
    (``str`` or ``bytes``); ``listed_dirs`` names every directory whose full
    file listing was observed (an observed-empty or absent directory is listed
    with no files). A file outside both is unobserved. ``uncaptured`` maps
    files known to exist but whose text was not captured to the blocking gap
    code reported if the contract has to read one (#1263 increment 3): a
    filter or action file only needs to exist, a jail file must be read.
    Every directory at or below an ``observed_trees`` root counts as listed,
    except at or behind an ``uncaptured`` path (a symlink is not followed).
    """
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': list(SOURCE_VERSIONS),
        'complete': False, 'gaps': [], 'loaded_files': [], 'jails': [],
        'reader_ok': None, 'origin': 'not_assessed', 'verdict': None,
    }
    if files is None or listed_dirs is None:
        result['gaps'].append({'code': 'file_not_observed', 'detail': BASEDIR, 'blocking': True})
        return result
    if len(files) + len(uncaptured or ()) > MAX_FILES:
        result['gaps'].append({'code': 'too_large', 'detail': 'files', 'blocking': True})
        return result
    listed_dirs, observed_trees = tuple(listed_dirs), tuple(observed_trees)
    fs = _FS(files, listed_dirs, uncaptured, observed_trees, basedir=basedir)
    remaining_actions, remaining_bytes = 64, 131072
    remaining_filters = 64

    def resolve_filter(paths, first, options):
        nonlocal remaining_filters
        if remaining_filters == 0:
            raise _Unresolved('filter_review_limit')
        remaining_filters -= 1
        return filter_options(fs, paths, first, options)


    def resolve_one(jail, spec, options):
        from . import fail2ban_actions
        nonlocal remaining_actions, remaining_bytes
        code = 'action_review_limit'
        if remaining_actions and remaining_bytes > 0:
            remaining_actions -= 1
            action = fail2ban_actions.resolve(files, listed_dirs, jail, spec, options, uncaptured, observed_trees, basedir=basedir)
            if action['complete'] and action['status'] == 'starts':
                summary = {k: action[k] for k in ('complete', 'files', 'commands', 'flags', 'runtime_tags')}
                variants = fail2ban_actions.family_templates(action)
                if variants is None:
                    return {'complete': False, 'reason': 'family_substitution_failed'}
                if any(v != action['commands'] for v in variants.values()):
                    summary['families'] = variants
                ban = variants['inet4'].get('actionban')
                if ban and '<' in ban:
                    try:
                        example = fail2ban_actions.ticket_preview(ban, {
                            'ip':'192.0.2.1', 'family':'inet4', 'failures':'3', 'time':'1700000000',
                            'fq-hostname':'host.example', 'sh-hostname':'host'}, {'fport':'22','fid':'sample'})
                        if example != ban:
                            summary['example'] = example
                    except ValueError:
                        pass
                remaining_bytes -= len(json.dumps(summary))
                if remaining_bytes >= 0:
                    return summary
            elif action['gaps']:
                code = action['gaps'][0]['code']
            else:
                code = 'action_config_error'
        return {'complete': False, 'reason': code}

    ctx = _Ctx(fs)
    any_filter = [False]
    try:
        cfg, loaded = _read_main(ctx)
        result['loaded_files'] = loaded
        cfg._defaults.update({'fail2ban_version': FAIL2BAN_VERSION, 'fail2ban_confpath': basedir})
        status = 0
        for sec in [s for s in cfg.sections() if not s.startswith('KNOWN/')]:
            if sec == 'INCLUDES':
                continue
            jail = _jail(cfg, fs, sec, any_filter, resolve_one if resolve_actions else None,
                         resolve_filter if resolve_filters else None)
            result['jails'].append(jail)
            if jail['status'] == 'starts':
                status |= 1
            elif jail['status'] == 'config_error':
                status |= 2
        result['reader_ok'] = bool(status & 1) or not (status & 2)
    except _Unresolved as exc:
        result['gaps'].append({'code': exc.code, 'detail': exc.detail, 'blocking': True})
        result['jails'] = []
        result['reader_ok'] = None
        return result
    pending = sorted({f for j in result['jails'] if j['status'] == 'starts' for f in j['definition_files']})
    if resolve_filters:
        pending = sorted({p for j in result['jails'] for a in j['actions'] for p in (a.get('files') or [a['path']])})
        for j in result['jails']:
            f = j['filter']
            if f and not f.get('resolved') and len(result['gaps']) < 96:
                result['gaps'].append({'code': f.get('reason', 'filter_not_resolved'),
                                       'detail': j['jail'] + ' / ' + f['name'], 'blocking': True})
    if resolve_actions:
        pending = [] if resolve_filters else sorted({p for j in result['jails'] for p in (j['filter'] or {}).get('files', [])})
        for j in result['jails']:
            for a in j['actions']:
                if not a.get('resolution', {}).get('complete') and len(result['gaps']) < 96:
                    result['gaps'].append({'code': a.get('resolution', {}).get('reason', 'python_action_code'),
                                           'detail': j['jail'] + ' / ' + a['name'], 'blocking': True})
    if pending:
        result['gaps'].append({'code': 'definitions_not_evaluated', 'detail': ', '.join(pending),
                               'blocking': True})
    result['complete'] = not any(g['blocking'] for g in result['gaps'])
    result['digest'] = _digest({k: result[k] for k in ('loaded_files', 'jails', 'reader_ok')})
    return result
