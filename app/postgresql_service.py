"""Pure RPM-family PostgreSQL unit data-directory contract (roadmap F slice, #1597 increment 6).

On the RPM family the server's data directory, and so the ``postgresql.conf``
and ``postgresql.auto.conf`` it reads, comes from its systemd unit. The
distribution unit (``postgresql.service``) and the PGDG units
(``postgresql-<major>.service``) set ``Environment=PGDATA=...`` and start
``postmaster -D ${PGDATA}``. Administrators relocate a cluster with a drop-in
(``systemctl edit``) that sets another ``PGDATA``, or with an
``EnvironmentFile=``. Agents collect only ``/var/lib/pgsql/data`` and
``/var/lib/pgsql/<version>/data`` (#1597 increment 5), so a relocated cluster is
not what Startup Files evaluates.

This module takes the captured text of one such unit's fragment, its drop-ins
in the order systemd applies them (``app/systemd_units`` computes that order)
and the files its ``EnvironmentFile=`` lines name, and reports the ``-D``
directory postmaster starts with and whether agents collect that directory. It
performs no I/O, never runs systemd, a shell or PostgreSQL, and never
authorizes a response action.

Rules (systemd 255 ``systemd.exec(5)``/``systemd.service(5)``, PostgreSQL 16
``postmaster`` option parsing):

- List settings accumulate across the fragment and drop-ins in order; an empty
  assignment (``Environment=``, ``EnvironmentFile=``, ``ExecStart=``) resets
  the list.
- Each ``Environment=`` value is split into words at ASCII whitespace, with
  single and double quotes grouping words (systemd ignores the rest of the
  value from an unterminated quote on). A word that is not ``NAME=value``
  with a valid name is ignored, as systemd ignores it. A later assignment of
  a name replaces an earlier one.
- ``EnvironmentFile=`` files are read after all ``Environment=`` settings, in
  order, with systemd's environment-file grammar
  (``app/syslog_ng_service.parse_environment_file``), so their assignments
  win. A ``-`` prefix makes a missing file harmless; a missing file without it
  makes the unit fail to start.
- Exactly one ``ExecStart=`` must remain for a non-``oneshot`` service, or
  systemd refuses the unit. ``${NAME}`` inside a word is replaced by the value
  (empty when unset); a word that is exactly ``$NAME`` is replaced by the
  value split at whitespace (no word when unset or empty).
- postmaster takes ``-D dir`` or ``-Ddir``; the last one wins. Without ``-D``
  it uses ``PGDATA`` from its environment, and with neither it exits without
  starting. A positional argument also makes it exit.

Fail-closed rules: an unobserved environment file, unparsable or over-limit
text, invalid UTF-8 or NUL bytes, ``%`` specifiers, backslashes in a value
that names ``PGDATA``, an ``ExecStart=`` reference to (or, without ``-D``,
postmaster's use of) a name that a skipped ``Environment=`` line may assign
(``skipped_names``), a bare ``$NAME`` whose value holds quotes or
backslashes, quotes, backslashes, ``%`` specifiers or ``$``
forms other than ``${NAME}``/``$NAME`` in ``ExecStart=``, the ``@`` and ``:``
command prefixes, a program that is not ``postgres``/``postmaster``, any
postmaster option other than ``-D`` (``-c``, ``--name=value`` and the others
can change which files load), ``PassEnvironment=``/``UnsetEnvironment=``
naming ``PGDATA``, a ``oneshot`` service and a relative data directory are
blocking gaps. A result with any gap is ``unresolved``. ``origin`` is always
``not_assessed``, ``authorizes_response`` is always false and no result is a
safety verdict.
"""
from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from .syslog_ng_service import parse_environment_file
from .systemd_units import parse_unit_text

CONTRACT_VERSION = 1
SOURCE_VERSIONS = {'systemd': '255', 'postgresql': '16'}
VARIABLE = 'PGDATA'
MAX_TEXT = 65536
MAX_DROPINS = 64
MAX_ARGS = 128
STATUSES = ('starts', 'rejected', 'unresolved')
# The data directories agents collect (#1597 increment 5); keep in step with startup_inventory.POSTGRESQL_MAIN.
COLLECTED_DATA_DIR = re.compile(r'/var/lib/pgsql/(?:[0-9]{1,3}(?:\.[0-9]{1,2})?/)?data')
PROGRAMS = frozenset({'postgres', 'postmaster'})
LIMITATIONS = (
    'Manager-wide DefaultEnvironment= and the environment systemd itself passes are not observed.',
    'Whether the unit is installed, enabled or running, and which drop-ins exist, come from the caller.',
    'The data directory is not checked to exist, and a data_directory setting in postgresql.conf is evaluated separately.',
)

_WHITESPACE = ' \t\n\r'
_NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
_KEYS = ('Environment', 'EnvironmentFile', 'ExecStart', 'PassEnvironment', 'UnsetEnvironment')
_PREFIXES = '-+!:@|'


class _Gaps:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, kind: str, detail: str, path: str | None = None) -> None:
        gap = {'kind': kind, 'detail': detail}
        if path:
            gap['path'] = path
        if gap not in self.items:
            self.items.append(gap)


def _decode(raw: Any, path: str, gaps: _Gaps) -> str | None:
    if isinstance(raw, bytes):
        if len(raw) > MAX_TEXT:
            gaps.add('over_limit', 'The file is larger than the contract reads.', path)
            return None
        try:
            raw = raw.decode('utf-8')
        except UnicodeDecodeError:
            gaps.add('invalid_utf8', 'The file is not valid UTF-8; how systemd reads it is not modelled.', path)
            return None
    if not isinstance(raw, str):
        gaps.add('not_observed', 'The file text was not captured.', path)
        return None
    if len(raw.encode('utf-8', 'surrogatepass')) > MAX_TEXT:
        gaps.add('over_limit', 'The file is larger than the contract reads.', path)
        return None
    if '\0' in raw:
        gaps.add('binary', 'The file holds NUL bytes, which systemd does not read as text.', path)
        return None
    return raw


def environment_words(value: str) -> list[str] | None:
    """Words of one ``Environment=`` value (quotes group, ASCII whitespace separates), or None for backslashes."""
    if '\\' in value:
        return None
    words: list[str] = []
    word: list[str] = []
    in_word = False
    quote = ''
    for ch in value:
        if quote:
            if ch == quote:
                quote = ''
            else:
                word.append(ch)
        elif ch in '\'"':
            quote, in_word = ch, True
        elif ch in _WHITESPACE:
            if in_word:
                words.append(''.join(word))
                word, in_word = [], False
        else:
            word.append(ch)
            in_word = True
    # Without EXTRACT_RELAX an unterminated quote is invalid syntax: systemd keeps the words before it.
    if in_word and not quote:
        words.append(''.join(word))
    return words


def skipped_names(value: str) -> set[str] | None:
    """Names an ``Environment=`` value this contract skips may assign, or None for any name.

    systemd splits the value into words at unquoted, unescaped whitespace, so
    each of its words starts at the start of a raw whitespace-separated chunk;
    escapes and quotes only join chunks. A chunk whose text before its first
    ``=`` is a plain name (after any opening quotes) can only assign that
    name. Escapes, quotes or ``%`` specifiers before the ``=``, or in a chunk
    without one (``\\x3d`` spells ``=``), can spell any name.
    """
    names: set[str] = set()
    for chunk in value.split():
        prefix, eq, _ = chunk.partition('=')
        if not eq:
            if any(ch in chunk for ch in '\\%'):
                return None
            continue
        prefix = prefix.lstrip('\'"')
        if _NAME.fullmatch(prefix):
            names.add(prefix)
        elif any(ch in prefix for ch in '\\%\'"'):
            return None
    return names


def _assignment(word: str) -> tuple[str, str] | None:
    name, eq, value = word.partition('=')
    if not eq or not _NAME.fullmatch(name):
        return None
    if any(ord(ch) < 32 and ch not in '\t\n' or ord(ch) == 127 for ch in value):
        return None
    return name, value


def _merged(layers: Sequence[tuple[str, str]], gaps: _Gaps) -> dict[str, Any]:
    out: dict[str, Any] = {key: [] for key in _KEYS}
    out['Type'] = None
    for path, text in layers:
        sections, problems = parse_unit_text(text)
        for problem in sorted(set(problems)):
            gaps.add('unit_syntax', f'The unit file has a line systemd may read differently ({problem}).', path)
        service = sections.get('Service', {})
        for key in _KEYS:
            for value in service.get(key, ()):
                out[key] = [] if value == '' else out[key] + [(path, value)]
        if service.get('Type'):
            out['Type'] = service['Type'][-1]
    return out


def _expand(word: str, env: Mapping[str, str], gaps: _Gaps,
            unknown: Callable[[str], str | None] = lambda name: None) -> list[str] | None:
    """systemd's ``$NAME``/``${NAME}`` expansion of one ExecStart word.

    ``unknown(name)`` returns the path of a skipped ``Environment=`` line that
    may have assigned ``name``, or None; referencing such a name is a blocking gap.
    """
    def known(name: str) -> bool:
        path = unknown(name)
        if path is not None:
            gaps.add('environment_unknown',
                     f'ExecStart references ${name}, which a skipped Environment= line may assign; its value is not modelled.',
                     path)
            return False
        return True

    if word.startswith('$') and _NAME.fullmatch(word[1:]):
        if not known(word[1:]):
            return None
        value = env.get(word[1:], '')
        if any(ch in value for ch in '\'"\\'):
            # systemd splits a bare $NAME value with EXTRACT_UNQUOTE|EXTRACT_RELAX, which this does not model.
            gaps.add('exec_form', f'ExecStart word {word!r} expands to a value with quotes or backslashes; systemd\'s splitting of it is not modelled.')
            return None
        return [w for w in re.split('[ \t\n\r]+', value) if w]
    out: list[str] = []
    i = 0
    while i < len(word):
        if word[i] != '$':
            out.append(word[i])
            i += 1
            continue
        m = re.match(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}', word[i:])
        if not m:
            gaps.add('exec_form', f'ExecStart word {word!r} uses a $ form other than ${{NAME}} or $NAME; it is not modelled.')
            return None
        if not known(m.group(1)):
            return None
        out.append(env.get(m.group(1), ''))
        i += m.end()
    return [''.join(out)]


def evaluate(fragment: Any, dropins: Sequence[tuple[str, Any]] = (),
             environment_files: Mapping[str, Any] | None = None, *,
             unit: str = 'postgresql.service', fragment_path: str | None = None) -> dict[str, Any]:
    """Evaluate the data directory one PostgreSQL unit starts postmaster with.

    ``fragment`` is the winning unit file's captured text. ``dropins`` lists
    ``(path, text)`` for each applicable drop-in in systemd's order.
    ``environment_files`` maps each ``EnvironmentFile=`` path to its captured
    text, or to None when the file is observed to be absent; a path that is not
    a key was not observed.
    """
    gaps = _Gaps()
    files = environment_files or {}
    fragment_path = fragment_path or f'/usr/lib/systemd/system/{unit}'
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': dict(SOURCE_VERSIONS), 'unit': unit,
        'status': 'unresolved', 'reason': None, 'pgdata': None, 'pgdata_source': None, 'argv': None,
        'data_directory': None, 'data_directory_source': None, 'collected': False,
        'origin': 'not_assessed', 'authorizes_response': False, 'limitations': list(LIMITATIONS),
    }

    def done() -> dict[str, Any]:
        result['gaps'] = gaps.items
        if gaps.items and result['status'] == 'starts':
            result['status'] = 'unresolved'
        result['complete'] = not gaps.items and result['status'] != 'unresolved'
        return result

    layers: list[tuple[str, str]] = []
    text = _decode(fragment, fragment_path, gaps)
    if text is None:
        return done()
    layers.append((fragment_path, text))
    if len(dropins) > MAX_DROPINS:
        gaps.add('over_limit', 'The unit has more drop-ins than the contract reads.')
        return done()
    for path, raw in dropins:
        text = _decode(raw, path, gaps)
        if text is None:
            return done()
        layers.append((path, text))
    merged = _merged(layers, gaps)

    # Environment= first, in order; a later assignment of a name replaces an earlier one.
    # A skipped line (a % specifier or backslash escapes) leaves the names it may
    # assign unknown until a later modelled assignment replaces them.
    env: dict[str, str] = {}
    tainted: dict[str, str] = {}
    all_tainted_by: str | None = None
    assigned_since: set[str] = set()

    def assign(name: str, assigned: str) -> None:
        env[name] = assigned
        tainted.pop(name, None)
        assigned_since.add(name)

    def skip(path: str, value: str) -> None:
        nonlocal all_tainted_by, assigned_since
        names = skipped_names(value)
        if names is None:
            all_tainted_by, assigned_since = path, set()
        else:
            tainted.update(dict.fromkeys(names, path))

    for path, value in merged['Environment']:
        if '%' in value:
            if VARIABLE in value:
                gaps.add('specifier', 'An Environment= line naming PGDATA uses a % specifier; expansion is not modelled.', path)
            skip(path, value)
            continue
        words = environment_words(value)
        if words is None:
            if VARIABLE in value:
                gaps.add('environment_escape', 'An Environment= line naming PGDATA uses backslash escapes; they are not modelled.', path)
            skip(path, value)
            continue
        for word in words:
            pair = _assignment(word)
            if pair:
                assign(*pair)
                if pair[0] == VARIABLE:
                    result['pgdata_source'] = {'setting': 'Environment', 'path': path}

    # EnvironmentFile= files are loaded after Environment= and override it.
    for path, value in merged['EnvironmentFile']:
        optional = value.startswith('-')
        name = value[1:] if optional else value
        if '%' in name or not name.startswith('/'):
            gaps.add('environment_file_path', f'EnvironmentFile={value} is not a plain absolute path; it is not modelled.', path)
            continue
        if name not in files:
            gaps.add('file_not_observed', 'This environment file was not observed, so an assignment in it may be missing.', name)
            continue
        raw = files[name]
        if raw is None:
            if not optional:
                result['status'] = 'rejected'
                result['reason'] = f'the environment file {name} is missing, so systemd does not start the service'
                return done()
            continue
        text = _decode(raw, name, gaps)
        if text is None:
            continue
        for key, assigned in parse_environment_file(text):
            pair = _assignment(f'{key}={assigned}')
            if pair:
                assign(*pair)
                if pair[0] == VARIABLE:
                    result['pgdata_source'] = {'setting': 'EnvironmentFile', 'path': name}

    for key in ('PassEnvironment', 'UnsetEnvironment'):
        for path, value in merged[key]:
            if any(w == VARIABLE or w.startswith(VARIABLE + '=') for w in value.split()):
                gaps.add('environment_override', f'{key}= names PGDATA; it is not modelled.', path)
    result['pgdata'] = env.get(VARIABLE)

    def unknown(name: str) -> str | None:
        if name in tainted:
            return tainted[name]
        return all_tainted_by if all_tainted_by is not None and name not in assigned_since else None

    if merged['Type'] == 'oneshot':
        gaps.add('service_type', 'Type=oneshot is not how PostgreSQL units start the server; it is not modelled.')
        return done()
    starts = merged['ExecStart']
    if len(starts) != 1:
        result['status'] = 'rejected'
        result['reason'] = ('the unit has no ExecStart=' if not starts else
                            'the unit has more than one ExecStart=') + ', so systemd refuses to load it'
        return done()
    exec_path, line = starts[0]
    command = line.lstrip(_PREFIXES)
    prefixes = line[:len(line) - len(command)]
    if '@' in prefixes or ':' in prefixes:
        gaps.add('exec_prefix', f'ExecStart uses the {prefixes!r} prefix, which changes argv[0] or disables expansion; it is not modelled.', exec_path)
        return done()
    if any(ch in command for ch in '\'"\\%'):
        gaps.add('exec_form', 'ExecStart holds quotes, backslashes or % specifiers; systemd\'s word splitting and specifiers are not modelled.', exec_path)
        return done()
    argv: list[str] = []
    for word in (w for w in re.split('[ \t\n\r]+', command) if w):
        expanded = _expand(word, env, gaps, unknown)
        if expanded is None:
            return done()
        argv.extend(expanded)
    if len(argv) > MAX_ARGS:
        gaps.add('over_limit', 'ExecStart has more words than the contract reads.', exec_path)
        return done()
    result['argv'] = argv
    if not argv or not argv[0].startswith('/') or posixpath.basename(argv[0]) not in PROGRAMS:
        gaps.add('program', 'ExecStart does not run postgres or postmaster by absolute path; the command line is not modelled.', exec_path)
        return done()

    data_dir: str | None = None
    source = None
    i = 1
    while i < len(argv):
        arg = argv[i]
        i += 1
        if arg == '-D':
            if i >= len(argv):
                result['status'] = 'rejected'
                result['reason'] = 'postmaster -D has no value, so the server exits without starting'
                return done()
            data_dir, source = argv[i], 'argument'
            i += 1
        elif arg.startswith('-D'):
            data_dir, source = arg[2:], 'argument'
        elif arg.startswith('-') and arg != '-':
            gaps.add('postmaster_option', f'postmaster option {arg!r} can change which configuration loads; it is not modelled.', exec_path)
            return done()
        else:
            result['status'] = 'rejected'
            result['reason'] = f'postmaster rejects the positional argument {arg!r} and exits'
            return done()
    if data_dir is None and unknown(VARIABLE) is not None:
        gaps.add('environment_unknown', 'Without -D postmaster uses PGDATA, which a skipped Environment= line may assign; its value is not modelled.',
                 unknown(VARIABLE))
        return done()
    if data_dir is None and result['pgdata']:
        data_dir, source = result['pgdata'], 'environment'
    if not data_dir:
        result['status'] = 'rejected'
        result['reason'] = 'neither -D nor PGDATA names a data directory, so the server exits without starting'
        return done()
    if not data_dir.startswith('/'):
        gaps.add('relative_data_directory', f'The data directory {data_dir!r} is relative to the service working directory; it is not modelled.', exec_path)
        return done()
    if '..' in data_dir.split('/'):
        gaps.add('data_directory_dotdot', f'The data directory {data_dir!r} has a .. component, which a symlink can redirect; it is not modelled.', exec_path)
        return done()
    normalized = posixpath.normpath(data_dir)
    if normalized.startswith('//'):
        normalized = '/' + normalized.lstrip('/')
    result['data_directory'] = normalized
    result['data_directory_source'] = source
    result['collected'] = bool(COLLECTED_DATA_DIR.fullmatch(normalized))
    result['status'] = 'starts'
    return done()
