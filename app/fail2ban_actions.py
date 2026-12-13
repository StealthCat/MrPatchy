"""Pure fail2ban command-action contract (roadmap F slice, #1263 increment 5).

``fail2ban-server`` runs as root. For every enabled jail, ``fail2ban-client``
reads each ``action.d/<name>`` command action and sends the server its
``actionstart``, ``actioncheck``, ``actionban``, ``actionunban``,
``actionflush``, ``actionstop`` (and related) command templates plus the
action's properties. The server later runs those templates through a shell as
root, filling the remaining ``<tag>`` placeholders at run time.

:func:`resolve` turns captured ``/etc/fail2ban`` text into exactly what
fail2ban 1.0.2's client sends the server for one command action: the files it
loaded in order, the command templates after client-side ``<tag>``
substitution, the boolean flags, the properties, and for each command the
``<tag>`` names still left for the server. It performs no I/O, never runs
fail2ban or a shell, and never authorizes a response action.

Semantics follow fail2ban 1.0.2 (Ubuntu ``1.0.2-3ubuntu0.1``)
``client/actionreader.py``, ``client/configreader.py``
(``DefinitionInitConfigReader``), ``client/configparserinc.py`` and
``helpers.py`` (``substituteRecursiveTags``). This is an independent
reimplementation that reuses :mod:`app.fail2ban_jails`' reader:

- **Files.** ``action.d/<name>.conf``, sorted ``action.d/<name>.d/*.conf``,
  ``action.d/<name>.local``, sorted ``action.d/<name>.d/*.local``; only files
  that exist, each with its ``[INCLUDES]`` and sibling ``.local``. No file
  means upstream's ``Unable to read action``: a per-jail ``config_error``.
- **Init options.** The jail's ``action[k=v,...]`` options, with ``name``
  defaulting to the jail name and ``actname`` derived as upstream does.
- **Definition options.** Each known command/flag key not supplied by the
  jail or the action options is read from ``[Definition]`` with the merged
  jail and init options as interpolation ``vars``. With no ``[Definition]``
  section at all, upstream sets every key to ``None`` and streams ``None``
  (substitution keeps a value it did not change); this is reproduced.
- **[Init].** Its own keys become ``known/<key>`` and, unless already given,
  ``<key>`` init options.
- **Tags.** ``<tag>`` references are substituted recursively over the
  combined options, falling back to any ``[Definition]`` option (with the
  same ``vars``). ``matches``, ``ipmatches``, ``ipjailmatches``, ``timeout``,
  ``bantime`` and the base name of every ``name?cond`` option are left for the
  server. A self-reference or more than 25 replacements of one tag fail the
  action, as upstream does.

Fail-closed rules (``complete: False``): an unobserved file or directory, a
``..`` path, NUL bytes, invalid UTF-8, over-limit input, parse errors,
interpolation errors and unresolvable recursive tags. A ``*.py`` action is
Python code the client never reads; it is reported, not resolved. Server-side
run-time substitution (ticket tags, ``?family=`` variants, ``<known/...>``
property lookups and callable properties) is not modeled here. ``origin`` is
always ``not_assessed`` and no result is a safety verdict.
"""
from __future__ import annotations

import configparser
import hashlib
import json
import posixpath
import re
from typing import Any, Iterable, Mapping

from . import fail2ban_jails as fj

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('1.0.2',)

# ActionReader._configOpts, in upstream order: name -> type.
CONFIG_OPTS: tuple[tuple[str, str], ...] = (
    ('actionstart', 'string'), ('actionstart_on_demand', 'bool'), ('actionstop', 'string'),
    ('actionflush', 'string'), ('actionreload', 'string'), ('actioncheck', 'string'),
    ('actionrepair', 'string'), ('actionrepair_on_unban', 'bool'), ('actionban', 'string'),
    ('actionprolong', 'string'), ('actionreban', 'string'), ('actionunban', 'string'),
    ('norestored', 'bool'),
)
_CONFIG_NAMES = frozenset(n for n, _ in CONFIG_OPTS)
COMMAND_OPTS = tuple(n for n, t in CONFIG_OPTS if t == 'string')
FLAG_OPTS = tuple(n for n, t in CONFIG_OPTS if t == 'bool')
# CommandAction._escapedTags plus the convert() extras.
IGNORED_TAGS = frozenset({'matches', 'ipmatches', 'ipjailmatches', 'timeout', 'bantime'})
MAX_TAG_REPLACE_COUNT = 25
MAX_OPTION_TEXT = 262144

_TAG_CRE = re.compile(r'<([^ <>]+)>')


class _RecursiveTags(Exception):
    pass


def substitute_recursive_tags(inptags: Mapping[str, Any], ignore: Iterable[str] = (),
                              addrepl=None, *, conditional="") -> dict[str, str]:
    """Upstream ``substituteRecursiveTags`` with optional family selection: replace
    ``<tag>`` in each value by other values (or ``addrepl(tag)``), repeating
    while embedded tags keep changing. Unknown tags stay as they are."""
    ignore = set(ignore)
    tags: dict[str, Any] = dict(inptags)
    order = list(tags)
    done: set[str] = set()
    counts: dict[str, dict[str, int]] = {}
    while True:
        again = False
        for tag in order:
            if tag in ignore or tag in done:
                continue
            value = original = str(tags[tag])
            seen = counts.get(tag, {})
            m = _TAG_CRE.search(value)
            while m:
                ref = m.group(1)
                if ref in ignore:
                    m = _TAG_CRE.search(value, m.end())
                    continue
                if ref == tag or seen.get(ref, 1) > MAX_TAG_REPLACE_COUNT:
                    raise _RecursiveTags(tag)
                repl = tags.get(ref + '?' + conditional) if conditional else None
                if repl is None:
                    repl = tags.get(ref)
                if repl is None and addrepl is not None:
                    repl = addrepl(ref)
                if repl is None:
                    m = _TAG_CRE.search(value, m.end())
                    continue
                token = '<%s>' % ref
                delta = len(str(repl)) - len(token)
                if delta > 0 and len(value) + value.count(token) * delta > MAX_OPTION_TEXT:
                    raise fj._Unresolved('too_large', tag)
                value = value.replace(token, str(repl))
                if len(value) > MAX_OPTION_TEXT:
                    raise fj._Unresolved('too_large', tag)
                seen[ref] = seen.get(ref, 0) + 1
                m = _TAG_CRE.search(value, m.start())
            if original != value:
                if _TAG_CRE.search(value):
                    counts[tag] = seen
                    again = True
                tags[tag] = value
            if '<' not in value:
                done.add(tag)
        if not again:
            return tags


def _get(cfg: fj._Parser, section: str, option: str, vars: Mapping[str, Any] | None = None) -> str:
    try:
        return cfg.get(section, option, vars=vars)
    except (configparser.NoSectionError, configparser.NoOptionError):
        raise
    except (configparser.Error, ValueError, RecursionError) as exc:
        raise fj._Unresolved('interpolation_error', f'[{section}] {option}') from exc


def _get_ex(cfg: fj._Parser, section: str, option: str, vars: Mapping[str, Any]) -> str:
    """``SafeConfigParserWithIncludes.get_ex``: ``sec/opt`` names read that section first."""
    sopt = fj._SECTION_OPTNAME_CRE.search(option) if '/' in option else None
    if sopt:
        sec, opt = sopt.group(1), sopt.group(2)
        lowered = sec.lower()
        if lowered == 'known':
            candidates: tuple[str, ...] = ('KNOWN/' + section, section)
        else:
            candidates = (sec,) if lowered != 'default' else ('DEFAULT',)
        for candidate in candidates:
            try:
                return _get(cfg, candidate, opt)
            except (configparser.NoSectionError, configparser.NoOptionError):
                pass
    return _get(cfg, section, option, vars)


def _derive_names(jail: str, init: dict[str, str], aname: str) -> str:
    n = init.get('name')
    if n is None:
        init['name'] = n = jail
    actname = init.get('actname')
    if actname is None:
        actname = aname
        if n != jail:
            actname += n[len(jail):] if n.startswith(jail) else '-' + n
        init['actname'] = actname
    return actname


def _evaluate(cfg: fj._Parser, jail: str, aname: str, init: dict[str, str],
              jail_options: Mapping[str, Any]) -> dict[str, Any]:
    actname = _derive_names(jail, init, aname)
    # getOptions(pOpts=jail options): init options override the jail's.
    popts = {**jail_options, **init} if init else dict(jail_options)
    opts: dict[str, Any] = {}
    for name, _kind in CONFIG_OPTS:
        if name in popts:
            continue
        try:
            opts[name] = _get(cfg, 'Definition', name, popts)
        except configparser.NoSectionError:
            opts[name] = None
        except configparser.NoOptionError:
            pass
    if cfg.has_section('Init'):
        for opt in list(cfg._sections['Init']):
            if opt == '__name__':
                continue
            v = None
            if not opt.startswith('known/'):
                v = _get(cfg, 'Init', opt)
                init['known/' + opt] = v
            if opt not in init:
                if v is None:
                    v = _get(cfg, 'Init', opt)
                init[opt] = v

    # getCombined(ignore=escaped tags | {timeout, bantime}).
    combined = {**opts, **init} if init else opts
    ignore = set(IGNORED_TAGS)
    for key in combined:
        cond = fj._CONDITIONAL_RE.match(key)
        if cond:
            ignore.add(cond.group(1))
    cache: dict[str, str | None] = {}

    def comb_option(ref: str) -> str | None:
        if ref not in cache:
            try:
                cache[ref] = _get_ex(cfg, 'Definition', ref, popts)
            except (configparser.NoSectionError, configparser.NoOptionError):
                cache[ref] = None
        return cache[ref]

    try:
        values = substitute_recursive_tags(combined, ignore, comb_option) if combined else {}
    except _RecursiveTags as exc:
        raise fj._Unresolved('recursive_tags', f'{aname}: {exc}') from exc
    for name, kind in CONFIG_OPTS:
        if kind == 'bool' and values.get(name) is not None:
            values[name] = fj._as_bool(values[name])

    # convert(): the stream fail2ban-client sends fail2ban-server.
    multi = [[k, v] for k, v in values.items() if k in _CONFIG_NAMES and not k.startswith('known/')]
    multi += [[k, v] for k, v in init.items() if k not in _CONFIG_NAMES and not k.startswith('known/')]
    stream: list[list[Any]] = [['set', jail, 'addaction', actname]]
    if len(multi) > 1:
        stream.append(['multi-set', jail, 'action', actname, multi])
    elif multi:
        stream.append(['set', jail, 'action', actname] + multi[0])

    commands = {k: v for k, v in multi if k in COMMAND_OPTS}
    return {
        'actname': actname,
        'commands': commands,
        'flags': {k: v for k, v in multi if k in FLAG_OPTS},
        'properties': {k: v for k, v in multi if k not in _CONFIG_NAMES},
        'runtime_tags': {k: sorted(set(_TAG_CRE.findall(v))) for k, v in commands.items() if isinstance(v, str)},
        'stream': stream,
    }


def resolve(files: Mapping[str, Any] | None, listed_dirs: Iterable[str] | None, jail: str,
            action: str, jail_options: Mapping[str, Any] | None = None,
            uncaptured: Mapping[str, str] | None = None,
            observed_trees: Iterable[str] = (), *, basedir=fj.BASEDIR) -> dict[str, Any]:
    """Resolve one jail ``action`` spec (``name[k=v,...]``) to what the server runs.

    ``files``, ``listed_dirs``, ``uncaptured`` and ``observed_trees`` have
    :func:`app.fail2ban_jails.assess`' meaning. ``jail_options`` are the
    jail's resolved options (upstream's ``pOpts``), used as interpolation
    ``vars`` and overridden by the action's own options.
    """
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': list(SOURCE_VERSIONS),
        'complete': False, 'gaps': [], 'jail': jail, 'action': None, 'kind': None,
        'actname': None, 'status': None, 'config_error': None, 'files': [],
        'commands': {}, 'flags': {}, 'properties': {}, 'runtime_tags': {}, 'stream': [],
        'runs_as': 'root', 'origin': 'not_assessed', 'verdict': None, 'authorizes_response': False,
    }

    def fail(code: str, detail: str) -> dict[str, Any]:
        result['gaps'].append({'code': code, 'detail': detail, 'blocking': True})
        return result

    if files is None or listed_dirs is None:
        return fail('file_not_observed', fj.BASEDIR + '/action.d')
    if len(files) + len(uncaptured or ()) > fj.MAX_FILES:
        return fail('too_large', 'files')
    try:
        aname, aopts = fj.extract_options(action.strip())
    except (ValueError, AttributeError):
        result['status'] = 'config_error'
        result['config_error'] = 'invalid_action'
        result['complete'] = True
        return result
    result['action'] = aname
    if aname.endswith('.py'):
        result['kind'] = 'python'
        result['actname'] = aopts.pop('actname', posixpath.splitext(aname)[0])
        result['properties'] = aopts
        result['status'] = 'starts'
        result['files'] = [posixpath.join(basedir, 'action.d', aname)]
        return fail('python_action_code', result['files'][0])
    result['kind'] = 'command'
    jail_options = dict(jail_options or {})
    try:
        fs = fj._FS(files, listed_dirs, uncaptured, observed_trees, basedir=basedir)
        ctx = fj._Ctx(fs)
        config_files = fj._definition_files(fs, 'action.d', aname)
        if not config_files:
            result['status'] = 'config_error'
            result['config_error'] = 'action_not_found'
            result['complete'] = True
            return result
        cfg, loaded = fj.read_files(ctx, config_files)
        result['files'] = loaded
        result.update(_evaluate(cfg, jail, aname, dict(aopts), jail_options))
    except fj._Unresolved as exc:
        for key in ('commands', 'flags', 'properties', 'runtime_tags'):
            result[key] = {}
        result['stream'] = []
        return fail(exc.code, exc.detail)
    result['status'] = 'starts'
    result['complete'] = True
    result['digest'] = hashlib.sha256(json.dumps(
        {k: result[k] for k in ('jail', 'action', 'files', 'stream')}, sort_keys=True).encode()).hexdigest()
    return result


def family_templates(action):
    """Select static server properties without obtaining tickets or host information."""
    props = {**action['properties'], **action['commands']}
    variants = {}
    # Ticket matches can contain arbitrary log text. Never interpolate real events here.
    escaped = {'matches', 'ipmatches', 'ipjailmatches'}
    for family in ('inet4', 'inet6'):
        condition = 'family=' + family
        try:
            resolved = substitute_recursive_tags(props, escaped, conditional=condition)
        except (_RecursiveTags, fj._Unresolved):
            return None
        commands = {}
        for key in action['commands']:
            value = resolved.get(key + '?' + condition, resolved[key])
            if not isinstance(value, str):
                continue
            value = value.replace('<br>', '\n').replace('<sp>', ' ')
            commands[key] = value
        variants[family] = commands
    return variants


def ticket_preview(template, values, captures):
    """Substitute simple ticket values once. Never construct shell assignments for unsafe text."""
    def safe(value):
        text = str(value)
        if not re.fullmatch(r'[a-zA-Z0-9_.:@/+%-]{0,128}', text):
            raise ValueError('Ticket value requires runtime escaping')
        return text
    if len(template) > MAX_OPTION_TEXT or template.count('<') > 512:
        raise ValueError('Template exceeds preview limits')
    text = _TAG_CRE.sub(lambda m: safe(values[m[1]]) if m[1] in values else m[0], template)
    def capture(match):
        key = match[1].lower()
        return safe(captures.get({'port': 'fport', 'id': 'fid'}.get(key, key), ''))
    return re.sub(r'<F-([A-Z0-9_-]+)>', capture, text)
