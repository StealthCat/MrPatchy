"""Pure autofs map-source resolution contract for program maps (roadmap F slice, #1375).

automount(8) runs as root. For each master-map entry it resolves the entry's map
source. When that source resolves to a *program map*, automount runs the
program as root every time a key under the mount point is looked up, with argv
``[program, key]`` and the mount point as its working directory. This module
turns already-tokenized master-map entries, captured ``stat`` observations and
the configured ``automount:`` nsswitch sources into the program each entry would
run. It performs no I/O, never runs automount or a map program and never
authorizes a response action.

The rules follow ``daemon/lookup.c`` and ``modules/lookup_program.c`` in autofs
5.1.9 as built by Ubuntu 24.04 (``autofs_5.1.9-1ubuntu4.1``, ``--with-mapdir=/etc``):

- An entry with an explicit ``program`` type runs its map name only when the
  name is an absolute path and ``access(X_OK)`` succeeds, which normally requires a
  regular file with an execute bit for root with DAC override. An explicit
  provider-context access observation can further restrict this. Otherwise the program module refuses the
  map and nothing runs.
- An explicit ``file`` type is always read as a text map, never executed. A
  relative name is looked up as ``/etc/<name>``.
- ``hosts`` is the built-in hosts map. Other explicit types (``yp``, ``nis``,
  ``nisplus``, ``ldap``, ``ldaps``, ``sss``, ``hesiod``, ``dir``) read a map
  whose contents this capture cannot observe.
- With no type, a name starting ``//`` is an LDAP map. Any other absolute name
  is ``stat``-ed: a missing or non-regular path is not found, and a regular file
  whose *owner* execute bit (``S_IEXEC``) is set is a program map; otherwise it
  is a text file map.
- With no type and a relative name, the ``automount:`` nsswitch sources are
  tried in order (``files`` when nsswitch has no ``automount`` entry). For
  ``files`` a name containing ``/`` is not found, otherwise ``/etc/<name>`` is
  resolved as above; not found moves on to the next source. Any other source is
  a remote lookup this capture cannot observe. ``sss`` is skipped for amd-format
  maps.

Fail-closed rules: an unobserved ``stat``, a remote or LDAP source that could
answer, an amd-format relative name (its ``search_path`` comes from
configuration this contract does not read), a ``multi`` map, and any captured
text map that contains a ``+`` include or an autofs submount mark the result
incomplete. A text map whose contents were not captured is also incomplete,
because its includes and submounts can name further program maps. ``origin``
is always ``not_assessed`` and no result is a safety verdict.

``read_master`` (increment 2) reads the master map as automount does: the
``read_one`` record splitter, ``+`` includes with self-include and depth-16
limits, ``+dir:`` ``*.autofs`` directories in ``versionsort`` order, typed and
nsswitch master sources and the ``auto_master`` fallback. ``parse_entry`` and
``entries_from_records`` (increment 3) parse each record with a fail-closed
subset of the ``daemon/master_tok.l``/``daemon/master_parse.y`` grammar and
apply the ``-null``, duplicate and amd-section bookkeeping of
``master_parse_entry``; ``evaluate_master`` runs all three steps.
"""
from __future__ import annotations

import posixpath
import re
from collections.abc import Iterable, Mapping
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('5.1.9',)
MAP_DIR = '/etc'
RUN_AS = 'root'
DEFAULT_NSS_SOURCES = ('files',)
MAX_ENTRIES = 512
MAX_GAPS = 64
MAX_TEXT = 262144
S_IEXEC = 0o100
ANY_EXEC = 0o111

NSS_SOURCES = frozenset({'files', 'yp', 'nis', 'ldap', 'nisplus', 'hesiod', 'sss'})
REMOTE_TYPES = frozenset({'yp', 'nis', 'nisplus', 'ldap', 'ldaps', 'sss', 'hesiod', 'dir'})
STAT_KINDS = ('regular', 'directory', 'other', 'missing')

BLOCKING = frozenset({
    'stat_not_observed', 'execute_access_unknown', 'remote_source_unobserved', 'amd_search_path_unobserved', 'multi_map_not_modelled',
    'map_text_not_observed', 'nested_map_unresolved', 'over_limit', 'invalid_entry', 'gaps_truncated',
})

NOT_OBSERVED = (
    'Whether autofs is installed, enabled and running, and which master map it was started with.',
    'The master map grammar, master-map includes and /etc/auto.master.d; entries are passed in tokenized.',
    'Map program behaviour: what a program prints, which keys are looked up and how often.',
    ('The program environment: map macros are exported with an AUTOFS_ prefix unless '
     'force_standard_program_map_env is set in autofs.conf.'),
    'The contents of NIS, NIS+, LDAP, SSSD and Hesiod maps.',
)

# A key that starts with "+" includes another map; "-fstype=autofs" mounts a
# sub-map, which can itself be a program map. Either can name further programs.
_NESTED = re.compile(r'(^\s*\+)|fstype\s*=\s*autofs', re.MULTILINE)


def _gap(gaps: list[dict[str, Any]], code: str, detail: str, **extra: Any) -> None:
    if len(gaps) >= MAX_GAPS:
        if not any(g['code'] == 'gaps_truncated' for g in gaps):
            gaps[-1] = {'code': 'gaps_truncated', 'detail': 'More gaps exist than are listed.', 'blocking': True}
        return
    gaps.append({'code': code, 'detail': detail, 'blocking': code in BLOCKING, **extra})


def _stat(stats: Mapping[str, Any], path: str) -> dict[str, Any] | None:
    seen = stats.get(path)
    if not isinstance(seen, Mapping) or seen.get('kind') not in STAT_KINDS:
        return None
    mode = seen.get('mode')
    if seen['kind'] != 'missing' and (not isinstance(mode, int) or isinstance(mode, bool) or mode < 0):
        return None
    return {'kind': seen['kind'], 'mode': mode if isinstance(mode, int) else 0}


def _classify_path(path: str, stats: Mapping[str, Any]) -> str | None:
    """``read_file_source_instance``: program, file or not_found; None when unobserved."""
    seen = _stat(stats, path)
    if seen is None:
        return None
    if seen['kind'] != 'regular':
        return 'not_found'
    return 'program' if seen['mode'] & S_IEXEC else 'file'


def _text_map(path: str, texts: Mapping[str, Any], gaps: list[dict[str, Any]], mount: str) -> None:
    text = texts.get(path)
    if not isinstance(text, str):
        _gap(gaps, 'map_text_not_observed', 'A text map was not captured; its includes and submounts can name '
             'further program maps.', path=path, mount_point=mount)
    elif len(text) > MAX_TEXT or '\x00' in text:
        _gap(gaps, 'over_limit', 'A captured text map is over the size limit or binary.', path=path,
             mount_point=mount)
    elif _NESTED.search(text):
        _gap(gaps, 'nested_map_unresolved', 'A text map includes another map or mounts an autofs sub-map; '
             'those maps are not resolved here.', path=path, mount_point=mount)


def _resolve_entry(entry: Mapping[str, Any], stats: Mapping[str, Any], texts: Mapping[str, Any],
                   sources: tuple[str, ...], gaps: list[dict[str, Any]]) -> dict[str, Any]:
    mount = entry.get('mount_point')
    mtype = entry.get('type')
    fmt = entry.get('format')
    name = entry.get('map')
    out: dict[str, Any] = {'mount_point': mount, 'type': mtype, 'format': fmt, 'map': name,
                           'resolved': None, 'path': None, 'program': None}

    if not isinstance(mount, str) or not mount.startswith('/') or \
            (mtype is not None and not isinstance(mtype, str)) or (fmt is not None and not isinstance(fmt, str)) or \
            (name is not None and (not isinstance(name, str) or not name)) or \
            (name is None and mtype != 'hosts'):
        out['resolved'] = 'invalid'
        _gap(gaps, 'invalid_entry', 'A master-map entry is malformed.', mount_point=mount)
        return out

    def program(path: str) -> None:
        # Mode selects the module. Access under the actual automounter's
        # credentials can still prevent the program module from opening it.
        observed = stats[path]
        if 'execute_access' in observed:
            access = observed['execute_access']
            if type(access) is not bool:
                _gap(gaps, 'execute_access_unknown', 'Map execution access could not be confirmed.',
                     path=path, mount_point=mount)
                out.update(resolved='unknown', path=path)
                return
            if not access:
                out.update(resolved='refused', path=path)
                return
        out.update(resolved='program', path=path,
                   program={'path': path, 'argv': [path, '<key>'], 'user': RUN_AS, 'cwd': mount,
                            'trigger': 'every lookup of a key under the mount point'})

    def resolved(kind: str | None, path: str) -> bool:
        if kind is None:
            _gap(gaps, 'stat_not_observed', 'A map path was not stat-ed in this capture.', path=path,
                 mount_point=mount)
            out['resolved'] = 'unknown'
            return True
        if kind == 'not_found':
            return False
        if kind == 'program':
            program(path)
        else:
            out.update(resolved='file', path=path)
            _text_map(path, texts, gaps, mount)
        return True

    if mtype is not None:
        if mtype.startswith('multi'):
            out['resolved'] = 'unknown'
            _gap(gaps, 'multi_map_not_modelled', 'A multi map combines several sources that are not resolved here.',
                 mount_point=mount)
        elif mtype == 'hosts':
            out['resolved'] = 'hosts'
        elif mtype == 'program':
            if not name.startswith('/'):
                out['resolved'] = 'refused'
                return out
            seen = _stat(stats, name)
            if seen is None:
                resolved(None, name)
            elif seen['kind'] == 'regular' and seen['mode'] & ANY_EXEC:
                program(name)
            else:
                out.update(resolved='refused', path=name)
        elif mtype.startswith('file'):
            path = name if name.startswith('/') else posixpath.join(MAP_DIR, name)
            seen = _stat(stats, path)
            if seen is None:
                resolved(None, path)
            elif seen['kind'] == 'missing':
                out.update(resolved='not_found', path=path)
            else:
                out.update(resolved='file', path=path)
                _text_map(path, texts, gaps, mount)
        else:
            out['resolved'] = 'remote' if mtype in REMOTE_TYPES else 'unknown'
            _gap(gaps, 'remote_source_unobserved', 'The map is read from a source this capture cannot observe.',
                 mount_point=mount, source=mtype)
        return out

    if name.startswith('//'):
        out['resolved'] = 'remote'
        _gap(gaps, 'remote_source_unobserved', 'An LDAP map is read from a directory this capture cannot observe.',
             mount_point=mount, source='ldap')
        return out
    if name.startswith('/'):
        if not resolved(_classify_path(name, stats), name):
            out.update(resolved='not_found', path=name)
        return out
    if fmt == 'amd':
        out['resolved'] = 'unknown'
        _gap(gaps, 'amd_search_path_unobserved', 'An amd-format map name is looked up on a configured '
             'search_path this contract does not read.', mount_point=mount)
        return out
    # A ``files`` hit does not end the nsswitch search: ``lookup_nss_read_map``
    # rewrites a files SUCCESS to TRYAGAIN, and ``lookup_nss_mount`` returns
    # NOTFOUND for keys the local map lacks, so with default actions every
    # later source is still read and consulted. Criteria such as
    # ``[NOTFOUND=return]`` are not captured, so each later non-files source
    # stays a blocking gap while the files result is still reported.
    found = False
    for source in sources:
        if source == 'files':
            if found or '/' in name:
                continue
            path = posixpath.join(MAP_DIR, name)
            found = resolved(_classify_path(path, stats), path)
            continue
        _gap(gaps, 'remote_source_unobserved', 'An nsswitch source is queried that this capture cannot observe.',
             mount_point=mount, source=source)
        if not found:
            out['resolved'] = 'remote'
            return out
    if not found:
        out['resolved'] = 'not_found'
    return out


def evaluate(entries: Iterable[Mapping[str, Any]], stats: Mapping[str, Any] | None = None,
             map_texts: Mapping[str, Any] | None = None,
             nss_sources: Iterable[str] | None = None) -> dict[str, Any]:
    """Resolve tokenized master-map entries to the program maps automount would run.

    ``entries`` holds ``{'mount_point', 'type', 'format', 'map'}`` for each map
    source in master-map order. ``stats`` maps a path to ``{'kind': 'regular' |
    'directory' | 'other' | 'missing', 'mode': int}`` (``stat`` follows symlinks).
    Optional ``execute_access`` on a regular file records an independent X_OK
    result under the automounter's credentials. False vetoes execution. An
    indeterminate value leaves a gap. Omission retains the mode-only model.
    ``map_texts`` maps a text-map path to its captured contents. ``nss_sources``
    is the ``automount:`` nsswitch source list, or ``None`` when nsswitch has no
    ``automount`` entry.
    """
    stats = stats if isinstance(stats, Mapping) else {}
    texts = map_texts if isinstance(map_texts, Mapping) else {}
    gaps: list[dict[str, Any]] = []
    if nss_sources is None:
        sources = DEFAULT_NSS_SOURCES
    else:
        # nss_parse.y adds only the sources it knows; unknown names are ignored.
        sources = tuple(s for s in nss_sources if s in NSS_SOURCES)
    listed = list(entries or ())
    if len(listed) > MAX_ENTRIES:
        _gap(gaps, 'over_limit', 'More master-map entries were captured than are evaluated.')
        listed = listed[:MAX_ENTRIES]
    results = [_resolve_entry(e if isinstance(e, Mapping) else {}, stats, texts, sources, gaps) for e in listed]
    programs = [r['program'] for r in results if r['program']]
    return {
        'contract_version': CONTRACT_VERSION,
        'source_versions': list(SOURCE_VERSIONS),
        'entries': results,
        'programs': programs,
        'gaps': gaps,
        'complete': not any(g['blocking'] for g in gaps),
        'origin': 'not_assessed',
        'not_observed': list(NOT_OBSERVED),
        'authorizes_response': False,
    }


# ---------------------------------------------------------------------------
# Increment 2: reading the master map (``modules/lookup_file.c``
# ``read_one``/``lookup_read_master``, ``modules/lookup_dir.c`` and
# ``daemon/lookup.c`` ``lookup_nss_read_master``/``read_master_map``).
# The entry grammar (``master_tok.l``/``master_parse.y``) is not parsed here:
# each non-include record is returned as the ``"<path> <entry>"`` buffer that
# ``lookup_read_master`` hands to ``master_parse_entry``.
# ---------------------------------------------------------------------------

DEFAULT_MASTER_MAP_NAME = 'auto.master'
KEY_MAX_LEN = 255  # NAME_MAX
MAPENT_MAX_LEN = 16384
MAX_INCLUDE_DEPTH = 16
DIR_EXT = '.autofs'
MAX_RECORDS = 2048
MAX_READS = 256
MASTER_REMOTE_TYPES = ('yp', 'nis', 'nisplus', 'ldap', 'ldaps', 'sss')
# lookup_nss_read_master only tries these nsswitch sources (strncmp prefixes,
# so "nis" also admits "nisplus"); "yp" and "hesiod" are skipped.
MASTER_NSS_PREFIXES = ('files', 'nis', 'nisplus', 'ldap', 'sss')

MASTER_BLOCKING = frozenset({
    'master_file_not_observed', 'master_dir_not_observed', 'remote_source_unobserved', 'master_source_not_modelled',
    'over_limit', 'gaps_truncated',
})

_C_SPACE = frozenset(' \t\n\v\f\r')
_C_BLANK = frozenset(' \t')
(_ST_BEGIN, _ST_COMPARE, _ST_STAR, _ST_BADENT, _ST_ENTSPC, _ST_GETENT) = range(6)
(_GOT_NOTHING, _GOT_STAR, _GOT_REAL, _GOT_PLUS) = range(4)
(_ESC_NONE, _ESC_CHAR, _ESC_VAL, _ESC_ALL) = range(4)


class _KeyOverflow(Exception):
    """read_one wrote past its KEY_MAX_LEN + 1 key buffer; automount's behaviour is undefined."""


class _Stream:
    def __init__(self, text: str) -> None:
        self.text, self.pos = text, 0

    def getc(self) -> str | None:
        if self.pos >= len(self.text):
            self.pos = len(self.text) + 1  # feof
            return None
        ch = self.text[self.pos]
        self.pos += 1
        return ch

    def ungetc(self, ch: str | None) -> None:
        if ch is not None:
            self.pos -= 1

    def eof(self) -> bool:
        return self.pos > len(self.text)


def _read_one(f: _Stream) -> tuple[str, str] | None:
    """Transcription of ``read_one``: the next (key, mapent) record, or None at EOF."""
    key: list[str] = []
    mapent: list[str] | None = None
    state, getting, gotten, escape = _ST_BEGIN, _GOT_NOTHING, _GOT_NOTHING, _ESC_NONE

    def reset() -> None:
        nonlocal key, mapent, getting, gotten, escape
        key, mapent = [], None
        getting = gotten = _GOT_NOTHING
        escape = _ESC_NONE

    while (ch := f.getc()) is not None:
        if escape == _ESC_NONE:
            if ch == '\\':
                nch = f.getc()
                if nch == '\n':
                    continue
                f.ungetc(nch)
                escape = _ESC_CHAR
            if ch == '"':
                escape = _ESC_ALL
        elif escape == _ESC_CHAR:
            escape = _ESC_VAL
        elif escape == _ESC_VAL or (escape == _ESC_ALL and ch == '"'):
            escape = _ESC_NONE

        got_it = nxt = False
        if state == _ST_BEGIN:
            if escape == _ESC_NONE:
                if ch in _C_SPACE:
                    pass
                elif ch == '#':
                    state = _ST_BADENT
                elif ch == '*':
                    state = _ST_STAR
                    key.append(ch)
                else:
                    if ch == '+':
                        gotten = _GOT_PLUS
                    state = _ST_COMPARE
                    key.append(ch)
            elif escape == _ESC_ALL:
                state = _ST_COMPARE
                key.append(ch)
            elif escape == _ESC_CHAR:
                pass
            else:
                state = _ST_BADENT
        elif state == _ST_COMPARE:
            if ch == '\n':
                state = _ST_BEGIN
                if gotten == _GOT_PLUS:
                    got_it = True
                elif escape == _ESC_ALL:
                    nxt = True
                elif escape != _ESC_VAL:
                    got_it = True
            elif ch in _C_SPACE and escape == _ESC_NONE:
                getting = _GOT_REAL
                state = _ST_ENTSPC
                if gotten == _GOT_PLUS:
                    got_it = True
            elif escape == _ESC_CHAR:
                pass
            elif len(key) == KEY_MAX_LEN:
                state = _ST_BADENT
                gotten = _GOT_NOTHING
            else:
                if escape == _ESC_VAL:
                    key.append('\\')
                key.append(ch)
                if len(key) > KEY_MAX_LEN:
                    # An escape at length KEY_MAX_LEN - 1 skips the equality test and overflows.
                    raise _KeyOverflow
        elif state == _ST_STAR:
            if ch == '\n':
                state = _ST_BEGIN
            elif ch in _C_SPACE and gotten < _GOT_STAR and escape == _ESC_NONE:
                getting = _GOT_STAR
                state = _ST_ENTSPC
            elif escape != _ESC_CHAR:
                state = _ST_BADENT
        elif state == _ST_BADENT:
            if ch == '\n':
                nch = f.getc()
                if nch is not None and nch in _C_BLANK:
                    f.ungetc(nch)
                else:
                    f.ungetc(nch)
                    state = _ST_BEGIN
                    if gotten == _GOT_REAL or gotten == getting:
                        got_it = True
                    else:
                        nxt = True
            elif ch not in _C_BLANK:
                gotten = _GOT_NOTHING
        elif state == _ST_ENTSPC:
            if ch == '\n':
                state = _ST_BEGIN
            elif ch not in _C_SPACE or escape != _ESC_NONE:
                if escape != _ESC_NONE:
                    if escape == _ESC_CHAR:
                        continue
                    if ord(ch) <= 32:
                        getting = _GOT_NOTHING
                        state = _ST_BADENT
                        continue
                    mapent = ['\\', ch] if escape == _ESC_VAL else [ch]
                else:
                    mapent = [ch]
                state = _ST_GETENT
                gotten = getting
        elif state == _ST_GETENT:
            if ch == '\n':
                if escape == _ESC_ALL:
                    state = _ST_BEGIN
                    nxt = True
                else:
                    nch = f.getc()
                    if nch is not None and nch in _C_BLANK:
                        f.ungetc(nch)
                        state = _ST_BADENT
                    else:
                        f.ungetc(nch)
                        state = _ST_BEGIN
                        if gotten == _GOT_REAL or gotten == getting:
                            got_it = True
            elif len(mapent or ()) < MAPENT_MAX_LEN:
                if mapent is not None:
                    mapent.append(ch)
                nch = f.getc()
                if nch is None and (gotten == _GOT_REAL or gotten == getting):
                    got_it = True
                else:
                    f.ungetc(nch)
            else:
                state = _ST_BADENT

        if got_it:
            if gotten == _GOT_NOTHING:
                nxt = True
            else:
                return ''.join(key), ''.join(mapent or ())
        if nxt:
            reset()
    return None


def _strverscmp(a: str, b: str) -> int:
    """glibc ``strverscmp`` (used by ``versionsort`` for ``auto.master.d``)."""
    s_n, s_i, s_f, s_z, cmp, ln = 0, 3, 6, 9, 2, 3
    next_state = (s_n, s_i, s_z, s_n, s_i, s_i, s_n, s_f, s_f, s_n, s_f, s_z)
    result_type = (cmp, cmp, cmp, cmp, ln, cmp, cmp, cmp, cmp,
                   cmp, -1, -1, 1, ln, ln, 1, ln, ln,
                   cmp, cmp, cmp, cmp, cmp, cmp, cmp, cmp, cmp,
                   cmp, 1, 1, -1, cmp, cmp, -1, cmp, cmp)
    p1, p2 = a.encode('latin-1') + b'\0', b.encode('latin-1') + b'\0'
    if a == b:
        return 0

    def cls(c: int) -> int:
        return (c == 0x30) + (0x30 <= c <= 0x39)

    i = 0
    c1, c2 = p1[0], p2[0]
    state = s_n + cls(c1)
    while (diff := c1 - c2) == 0:
        if c1 == 0:
            return diff
        state = next_state[state]
        i += 1
        c1, c2 = p1[i], p2[i]
        state += cls(c1)
    state = result_type[state * 3 + cls(c2)]
    if state == cmp:
        return diff
    if state == ln:
        j = i + 1
        while 0x30 <= p1[j] <= 0x39:
            if not 0x30 <= p2[j] <= 0x39:
                return 1
            j += 1
        return -1 if 0x30 <= p2[j] <= 0x39 else diff
    return state


def _versionsort(names: Iterable[str]) -> list[str]:
    import functools
    return sorted(names, key=functools.cmp_to_key(_strverscmp))


class _Master:
    def __init__(self, files: Mapping[str, Any], stats: Mapping[str, Any], dirs: Mapping[str, Any],
                 sources: tuple[str, ...], master_set: bool) -> None:
        self.files, self.stats, self.dirs, self.sources = files, stats, dirs, sources
        self.master_set = master_set
        self.depth = 0
        self.recurse = False
        self.reads = 0
        self.records: list[dict[str, Any]] = []
        self.gaps: list[dict[str, Any]] = []

    def gap(self, code: str, detail: str, **extra: Any) -> None:
        if len(self.gaps) >= MAX_GAPS:
            if not any(g['code'] == 'gaps_truncated' for g in self.gaps):
                self.gaps[-1] = {'code': 'gaps_truncated', 'detail': 'More gaps exist than are listed.',
                                 'blocking': True}
            return
        self.gaps.append({'code': code, 'detail': detail, 'blocking': code in MASTER_BLOCKING, **extra})

    # lookup_file.c lookup_read_master
    def read_file(self, mapname: str) -> str:
        # open_lookup runs do_init (absolute path, access(R_OK)) before lookup_read_master.
        if not mapname.startswith('/'):
            return 'unavail'
        seen = _stat(self.stats, mapname)
        if seen is None:
            self.gap('master_file_not_observed', 'A master map path was not stat-ed in this capture.', path=mapname)
            return 'unknown'
        if seen['kind'] == 'missing':
            return 'unavail'
        if self.recurse:
            return 'tryagain'
        if self.depth > MAX_INCLUDE_DEPTH:
            self.gap('include_depth_exceeded', 'automount stops including master maps past depth 16.', path=mapname)
            return 'unknown'
        if seen['kind'] == 'directory':
            return 'success'  # fopen succeeds and the first read fails with EISDIR
        if seen['kind'] != 'regular':
            self.gap('master_file_not_observed', 'A master map is neither a regular file nor a directory.',
                     path=mapname)
            return 'unknown'
        text = self.files.get(mapname)
        if not isinstance(text, str):
            self.gap('master_file_not_observed', 'A master map file was not captured.', path=mapname)
            return 'unknown'
        if len(text) > MAX_TEXT or '\x00' in text or any(ord(c) > 0xFF for c in text):
            self.gap('over_limit', 'A captured master map is over the size limit or binary.', path=mapname)
            return 'unknown'
        self.reads += 1
        if self.reads > MAX_READS:
            self.gap('over_limit', 'More master map reads were needed than are evaluated.', path=mapname)
            return 'unknown'
        f = _Stream(text)
        while True:
            try:
                rec = _read_one(f)
            except _KeyOverflow:
                self.gap('over_limit', 'A master map key overflows automount\'s key buffer; its behaviour is '
                         'undefined.', path=mapname)
                return 'unknown'
            if rec is None:
                break
            path, ent = rec
            if path.startswith('+'):
                inc = path[1:]
                # check_master_self_include: full path for '/' names, basenames otherwise.
                if inc.startswith('/'):
                    self_inc = inc == mapname
                else:
                    self_inc = posixpath.basename(inc) == posixpath.basename(mapname)
                if self_inc:
                    self.recurse = True
                self.depth += 1
                self.nss_read(inc)
                self.depth -= 1
                self.recurse = False
            else:
                if len(self.records) >= MAX_RECORDS:
                    self.gap('over_limit', 'More master map records were read than are evaluated.')
                    return 'unknown'
                self.records.append({'source': mapname, 'depth': self.depth, 'buffer': f'{path} {ent}'})
            if f.eof():
                break
        return 'success'

    # lookup_dir.c lookup_read_master
    def read_dir(self, mapname: str) -> str:
        if not mapname.startswith('/'):
            return 'unavail'
        seen = _stat(self.stats, mapname)
        if seen is None:
            self.gap('master_dir_not_observed', 'A master map directory was not stat-ed in this capture.',
                     path=mapname)
            return 'unknown'
        if seen['kind'] != 'directory':
            # access(R_OK) fails for a missing path; a non-directory is rejected by do_init.
            return 'unavail'
        if self.depth > MAX_INCLUDE_DEPTH:
            self.gap('include_depth_exceeded', 'automount stops including master maps past depth 16.', path=mapname)
            return 'unavail'
        names = self.dirs.get(mapname)
        if not isinstance(names, (list, tuple)) or not all(isinstance(n, str) for n in names):
            self.gap('master_dir_not_observed', 'A master map directory listing was not captured.', path=mapname)
            return 'unknown'
        accepted = [n for n in names if n and not n.startswith('.') and len(n) >= len(DIR_EXT) + 1
                    and n.endswith(DIR_EXT) and '/' not in n and '\x00' not in n and all(ord(c) <= 0xFF for c in n)]
        for entry in _versionsort(accepted):
            self.depth += 1
            self.nss_read(posixpath.join(mapname, entry))
            self.depth -= 1
        return 'success'

    def do_read(self, name: str, source: str) -> str:
        if source == 'file':
            return self.read_file(name)
        if source == 'dir':
            return self.read_dir(name)
        self.gap('remote_source_unobserved', 'A master map is read from a source this capture cannot observe.',
                 source=source, name=name)
        return 'unknown'

    # daemon/lookup.c lookup_nss_read_master
    def nss_read(self, name: str) -> str:
        if name.startswith('/'):
            return self.do_read(name, 'ldap' if name.startswith('//') else 'file')
        colon = name.find(':')
        if colon >= 0:
            def typed(t: str) -> bool:
                return name.startswith(t) and len(name) > len(t) and name[len(t)] in ',:'
            # Upstream tests "sss" as (!strncmp(name, "sss", 3) || name[3] in ",:"), so any
            # name whose fourth character is ',' or ':' takes this branch.
            if any(typed(t) for t in ('file', 'yp', 'nis', 'nisplus', 'ldap', 'ldaps', 'dir')) or \
                    name.startswith('sss') or (len(name) > 3 and name[3] in ',:'):
                source = name[:colon]
                if source in ('file', 'dir'):
                    return self.do_read(name[colon + 1:], source)
                if source in MASTER_REMOTE_TYPES:
                    return self.do_read(name, source)
                self.gap('master_source_not_modelled', 'A typed master map name selects a lookup module this '
                         'contract does not model.', name=name)
                return 'unknown'
        result = 'success'
        for source in self.sources:
            if not source.startswith(MASTER_NSS_PREFIXES):
                continue
            result = self.read_master_map(name, source)
            if result != 'success' and self.depth == 0 and not self.master_set and '.' in name:
                alt = name.replace('.', '_', 1)
                result = self.read_master_map(alt, source)
            if result in ('tryagain', 'unknown', 'notfound', 'unavail'):
                result = 'success'
                continue
            break
        return result

    def read_master_map(self, name: str, source: str) -> str:
        if source != 'files':
            self.gap('remote_source_unobserved', 'An nsswitch source is queried for a master map that this '
                     'capture cannot observe.', source=source, name=name)
            return 'unknown'
        if '/' in name:
            return 'notfound'
        return self.do_read(posixpath.join(MAP_DIR, name), 'file')


def read_master(master_map_name: str | None = None, files: Mapping[str, Any] | None = None,
                stats: Mapping[str, Any] | None = None, dirs: Mapping[str, Any] | None = None,
                nss_sources: Iterable[str] | None = None) -> dict[str, Any]:
    """Read the master map the way automount does and list every entry it would parse.

    ``master_map_name`` is ``master_map_name`` from autofs.conf, or ``None``
    when it is not set (``auto.master``, with the ``auto_master`` fallback).
    ``files`` maps a path to its captured text, ``stats`` follows the
    ``evaluate`` shape, and ``dirs`` maps a directory to its captured entry
    names. Each record's ``buffer`` is the text ``master_parse_entry`` parses.
    """
    files = files if isinstance(files, Mapping) else {}
    stats = stats if isinstance(stats, Mapping) else {}
    dirs = dirs if isinstance(dirs, Mapping) else {}
    if nss_sources is None:
        sources = DEFAULT_NSS_SOURCES
    else:
        sources = tuple(s for s in nss_sources if isinstance(s, str) and s in NSS_SOURCES)
    master_set = master_map_name is not None
    name = master_map_name if isinstance(master_map_name, str) and master_map_name else DEFAULT_MASTER_MAP_NAME
    m = _Master(files, stats, dirs, sources, master_set)
    m.nss_read(name)
    return {
        'contract_version': CONTRACT_VERSION,
        'source_versions': list(SOURCE_VERSIONS),
        'master_map_name': name,
        'records': m.records,
        'gaps': m.gaps,
        'complete': not any(g['blocking'] for g in m.gaps),
        'origin': 'not_assessed',
        'not_observed': [
            'Whether automount was started with a master map on its command line, which overrides master_map_name.',
            'The entry grammar of each record; records are returned as the buffers master_parse_entry parses.',
        ],
        'authorizes_response': False,
    }


# ---------------------------------------------------------------------------
# Increment 3: the entry grammar (``daemon/master_tok.l``, ``daemon/master_parse.y``
# and the ``master_parse_entry`` bookkeeping in the same file).
#
# The flex scanner has longest-match rules that fire anywhere in a map name
# (``-hosts``, ``--``+blank, ``//``, ``<maptype>:``, ``<attr>=``) and keeps its
# start condition across buffers after an aborted parse. Rather than
# transcribe every quirk, ``parse_entry`` accepts only a narrow subset whose
# tokenization was checked rule by rule against the scanner; anything else is
# ``unmodelled``, and every later record in the same read is unmodelled too,
# because an aborted parse can leave the scanner in a non-initial state.
# ---------------------------------------------------------------------------

MAP_TYPES = ('file', 'program', 'exec', 'sss', 'yp', 'nis', 'nisplus', 'ldap', 'ldaps', 'hesiod', 'userdir')
MAP_FORMATS = ('sun', 'hesiod', 'amd')
_KEYWORDS = frozenset(MAP_TYPES) | {'multi'}

# PATHSTR without escapes or quotes: printable ASCII except blank, '"' and '\'.
_PATH = r'/[!#-\[\]-~]*'
# A map-name character in MAPSTR that no rule other than '.' can start or
# extend: printable ASCII except blank, '"', '\', ':', '=' and ','.
_NAME = r'[!#-+\--9;<>-\[\]-~]+'
_TYPED = r'(?P<type>' + '|'.join(sorted(MAP_TYPES, key=len, reverse=True)) + r')(?:,(?P<fmt>sun|hesiod|amd))?:'
# One OPTSTR word that lexes to exactly one OPTION token or daemon keyword,
# or a timeout option that lexes to OPT_TIMEOUT / OPT_NTIMEOUT then NUMBER.
_TIMEOUT = r'(?:-[tn]|--timeout|--negative-timeout)(?:[ \t]*=[ \t]*|[ \t]*)[0-9]+(?=[ \t,]|\Z)'
_OPT = r'(?:' + _TIMEOUT + r'|-?[A-Za-z_][A-Za-z0-9_-]*(?:=[A-Za-z0-9_.:-]+)?)'
_SEP = r'(?:[ \t]*,[ \t]*|[ \t]+)'
_ENTRY = re.compile(
    r'(?P<path>' + _PATH + r')[ \t]+'
    r'(?:(?P<int>-hosts|-null)|(?:' + _TYPED + r')?(?P<name>' + _NAME + r'))'
    r'(?P<opts>[ \t]+' + _OPT + r'(?:' + _SEP + _OPT + r')*)?'
    r'[ \t]*\Z')
_OPT_WORD = re.compile(_OPT)
_DAEMON_OPT = re.compile(
    r'(?:-?(?:symlink|nobind|nobrowse|shared|slave|private|strictexpire|browse)|-[gvdwr])\Z|' + _TIMEOUT)


def parse_entry(buffer: str) -> dict[str, Any]:
    """Parse one ``"<path> <entry>"`` record buffer as ``master_parse_entry`` would.

    Returns ``{'status': 'entry' | 'unmodelled', 'mount_point', 'type',
    'format', 'map', 'options'}``. ``status == 'entry'`` only for the subset
    this contract models; ``options`` are the mount options passed to the map
    module after the map name (daemon options such as ``--timeout`` are not).
    """
    out: dict[str, Any] = {'status': 'unmodelled', 'mount_point': None, 'type': None, 'format': None,
                           'map': None, 'options': []}
    if not isinstance(buffer, str) or len(buffer) > MAPENT_MAX_LEN + KEY_MAX_LEN + 2:
        return out
    m = _ENTRY.match(buffer)
    if not m:
        return out
    if m.group('int') is None:
        name = m.group('name')
        # Inside a map name the scanner starts other tokens at "-hosts",
        # "-null", "-xfn", "--"+blank and "//"; a name equal to a map-type
        # keyword followed by a blank lexes as MAPTYPE. A leading "-" is left
        # out rather than reasoned about.
        if name.startswith('-') or '//' in name or '--' in name or \
                any(k in name for k in ('-hosts', '-null', '-xfn')) or name in _KEYWORDS:
            return out
    words = _OPT_WORD.findall(m.group('opts') or '')
    # "-D NAME=value" with a blank is one MACROSTR token; not modelled.
    if '-D' in words:
        return out
    path = m.group('path')
    # master_parse_entry strips trailing slashes; "/" alone would become "".
    stripped = path.rstrip('/')
    if not stripped:
        return out
    mtype = m.group('type')
    if mtype == 'exec':
        mtype = 'program'
    if m.group('int') == '-hosts':
        mtype, name = 'hosts', None
    elif m.group('int') == '-null':
        mtype, name = 'null', None
    out.update(status='entry', mount_point=stripped, type=mtype, format=m.group('fmt'), map=name,
               options=[w for w in words if not _DAEMON_OPT.match(w)])
    return out


def entries_from_records(records: Iterable[Mapping[str, Any]],
                         amd_mount_paths: Iterable[str] | None = None) -> dict[str, Any]:
    """Turn ``read_master`` records into the entries automount would mount.

    Applies ``master_parse_entry`` bookkeeping: ``-null`` hides later entries
    for that mount point, a repeated indirect mount point in the same read is
    ignored (``/-`` direct maps accumulate), and an entry with no explicit
    format becomes ``amd`` when autofs.conf has a ``[ <mount point> ]`` amd
    section. ``amd_mount_paths`` is that section list (empty when autofs.conf
    was captured and has none), or ``None`` when it was not captured.
    """
    gaps: list[dict[str, Any]] = []
    amd = None if amd_mount_paths is None else {p.rstrip('/') for p in amd_mount_paths if isinstance(p, str)}
    nulled: set[str] = set()
    seen: set[str] = set()
    parsed: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    poisoned = False
    for rec in records or ():
        buf = rec.get('buffer') if isinstance(rec, Mapping) else None
        p = parse_entry(buf) if not poisoned else dict(parse_entry(''), status='unmodelled')
        if p['status'] != 'entry':
            if not poisoned:
                _gap(gaps, 'entry_grammar_not_modelled', 'A master map entry uses syntax this contract does not '
                     'model; it and every later entry in the read are not resolved.', buffer=(buf or '')[:200])
            poisoned = True
            parsed.append({'buffer': buf, 'status': 'unmodelled'})
            continue
        mount = p['mount_point']
        if p['type'] == 'null':
            nulled.add(mount)
            parsed.append({'buffer': buf, 'status': 'null', 'mount_point': mount})
            continue
        if mount in nulled:
            parsed.append({'buffer': buf, 'status': 'nulled', 'mount_point': mount})
            continue
        if mount in seen and mount != '/-':
            parsed.append({'buffer': buf, 'status': 'duplicate', 'mount_point': mount})
            continue
        seen.add(mount)
        fmt = p['format']
        if fmt is None:
            if amd is None:
                if p['type'] is None and p['map'] and not p['map'].startswith('/'):
                    _gap(gaps, 'amd_sections_not_observed', 'autofs.conf was not captured, so whether this '
                         'relative map is amd format is unknown.', mount_point=mount)
            elif mount in amd:
                fmt = 'amd'
        entry = {'mount_point': mount, 'type': p['type'], 'format': fmt, 'map': p['map'], 'options': p['options']}
        entries.append(entry)
        parsed.append({'buffer': buf, 'status': 'entry', **entry})
    return {'entries': entries, 'parsed': parsed, 'gaps': gaps}


ENTRY_BLOCKING = frozenset({'entry_grammar_not_modelled', 'amd_sections_not_observed'})


def evaluate_master(master_map_name: str | None = None, files: Mapping[str, Any] | None = None,
                    stats: Mapping[str, Any] | None = None, dirs: Mapping[str, Any] | None = None,
                    nss_sources: Iterable[str] | None = None, map_texts: Mapping[str, Any] | None = None,
                    amd_mount_paths: Iterable[str] | None = None) -> dict[str, Any]:
    """Read the master map, parse its entries and resolve the program maps automount runs as root.

    The arguments combine ``read_master``, ``entries_from_records`` and
    ``evaluate``. ``files`` supplies both master maps and text maps unless
    ``map_texts`` is given.
    """
    nss = None if nss_sources is None else list(nss_sources)
    read = read_master(master_map_name, files, stats, dirs, nss)
    built = entries_from_records(read['records'], amd_mount_paths)
    result = evaluate(built['entries'], stats, files if map_texts is None else map_texts, nss)
    for g in built['gaps']:
        g['blocking'] = g['code'] in ENTRY_BLOCKING
    gaps = read['gaps'] + built['gaps'] + result['gaps']
    if len(gaps) > MAX_GAPS:
        gaps = gaps[:MAX_GAPS - 1] + [{'code': 'gaps_truncated', 'detail': 'More gaps exist than are listed.',
                                        'blocking': True}]
    for e, src in zip(result['entries'], built['entries']):
        e['options'] = src['options']
    result.update(master_map_name=read['master_map_name'], records=built['parsed'], gaps=gaps,
                  complete=not any(g['blocking'] for g in gaps))
    result['not_observed'] = [
        ('Whether autofs is installed, enabled and running, and whether automount was started with a master map '
         'on its command line, which overrides master_map_name.'),
        *NOT_OBSERVED[2:],
    ]
    return result


# ---------------------------------------------------------------------------
# Increment 5: which master map automount selects from its configuration.
#
# automount takes ``master_map_name`` from the ``[ autofs ]`` section of
# /etc/autofs.conf (entries before any section header belong to it) and also
# reads the older shell-style service environment file (/etc/default/autofs on
# the Debian family, /etc/sysconfig/autofs on the RPM family), where the same
# setting is spelled ``MASTER_MAP_NAME``. The packaged unit also passes that
# file's ``OPTIONS`` to automount, and a map name given on the command line
# overrides both files. Stock Ubuntu 24.04 (``autofs_5.1.9-1ubuntu4.1``) ships
# ``master_map_name = /etc/auto.master`` in autofs.conf and an environment file
# that sets only ``USE_MISC_DEVICE``.
#
# ``select_master_map`` accepts only plainly written settings. Rules whose
# exact upstream behaviour this contract has not verified are blocking gaps
# rather than guesses: indented, quoted-inside, commented or otherwise unusual
# lines that mention the setting, lines near the 256-byte fgets limit (a split
# line could form a new setting), malformed section headers, conflicting values
# within or between the two files, and a non-empty ``OPTIONS``.
# ---------------------------------------------------------------------------

AUTOFS_CONF = '/etc/autofs.conf'
ENVIRONMENT_FILES = ('/etc/default/autofs', '/etc/sysconfig/autofs')
CONFIG_LINE_MAX = 256  # MAX_LINE_LEN in lib/defaults.c
CONFIG_TEXT_MAX = 65536
SELECTION_BLOCKING = frozenset({
    'autofs_conf_not_observed', 'environment_not_observed', 'config_text_invalid', 'config_line_over_limit',
    'section_not_modelled', 'setting_not_modelled', 'setting_conflict', 'precedence_not_verified',
    'command_line_not_modelled',
})

_SETTING = re.compile(r'master_map_name', re.IGNORECASE)
_OPTIONS = re.compile(r'\bOPTIONS\b')
_EMPTY_OPTIONS = re.compile(r'OPTIONS[ \t]*=[ \t]*(?:""|\'\')?[ \t]*')
_SECTION = re.compile(r'\[[ \t]*([A-Za-z0-9_./-]+)[ \t]*\][ \t]*')
# A plain value: no blanks, quotes, comment marks, escapes or expansions.
_PLAIN = r'[^\s"\'#\\$`]+'
_ASSIGN = re.compile(r'(?P<key>[A-Za-z][A-Za-z0-9_]*)[ \t]*=[ \t]*(?:"(?P<quoted>' + _PLAIN + r')"|(?P<plain>'
                     + _PLAIN + r')|(?P<empty>""|))[ \t]*')


def _sgap(gaps: list[dict[str, Any]], code: str, detail: str, **extra: Any) -> None:
    gaps.append({'code': code, 'detail': detail, 'blocking': code in SELECTION_BLOCKING, **extra})


def _config_text(report: Any, path: str, code: str, gaps: list[dict[str, Any]]) -> str | None:
    """Return the captured text, ``''`` for an absent file, or ``None`` after recording a gap."""
    if isinstance(report, Mapping) and report.get('missing') is True and 'text' not in report:
        return ''
    text = report.get('text') if isinstance(report, Mapping) else None
    if not isinstance(text, str):
        _sgap(gaps, code, f'{path} was not observed, so the master map it may select is unknown.', path=path)
        return None
    if '\x00' in text or len(text) > CONFIG_TEXT_MAX:
        _sgap(gaps, 'config_text_invalid', f'{path} contains NUL bytes or exceeds {CONFIG_TEXT_MAX} characters.',
              path=path)
        return None
    return text


def _scan_config(text: str, path: str, setting: str, gaps: list[dict[str, Any]],
                 options: bool = False) -> list[str]:
    """List the values a plainly written ``setting`` takes in the autofs section of ``text``."""
    values: list[str] = []
    section: str | None = ''  # '' is the implicit leading autofs section; None is unknown.
    for lineno, raw in enumerate(text.split('\n'), 1):
        if len(raw.encode('utf-8', 'surrogatepass')) >= CONFIG_LINE_MAX - 1:  # fgets counts bytes
            _sgap(gaps, 'config_line_over_limit',
                  f'{path} line {lineno} reaches the {CONFIG_LINE_MAX}-byte line limit; automount may split it '
                  'and read its tail as another setting.', path=path, line=lineno)
            continue
        if not raw or raw[0] == '#' or not raw.strip():
            continue
        mentions = bool(_SETTING.search(raw)) or (options and bool(_OPTIONS.search(raw)))
        if raw[0] == '[':
            m = _SECTION.fullmatch(raw)
            section = m.group(1).lower() if m else None
            if not m:
                _sgap(gaps, 'section_not_modelled', f'{path} line {lineno} is not a plain section header.',
                      path=path, line=lineno)
            continue
        if not mentions:
            continue
        if options and _OPTIONS.search(raw):
            if not _EMPTY_OPTIONS.fullmatch(raw):
                _sgap(gaps, 'command_line_not_modelled',
                      f'{path} line {lineno} sets or mentions OPTIONS, which the service passes to automount; a map '
                      'name on the command line overrides the configured master map.', path=path, line=lineno)
            continue
        m = _ASSIGN.fullmatch(raw) if raw[0].isalpha() and '\r' not in raw else None
        key = m.group('key') if m else ''
        if not m or key.lower() != setting.lower():
            _sgap(gaps, 'setting_not_modelled',
                  f'{path} line {lineno} mentions {setting} in a form this contract does not model.',
                  path=path, line=lineno)
            continue
        if section is None:
            _sgap(gaps, 'section_not_modelled',
                  f'{path} line {lineno} sets {setting} under a section header this contract could not read.',
                  path=path, line=lineno)
            continue
        if section not in ('', 'autofs'):
            continue  # [ amd ] and per-mount sections do not set the autofs master map.
        value = m.group('quoted') or m.group('plain')
        if not value:
            _sgap(gaps, 'setting_not_modelled', f'{path} line {lineno} sets {setting} to an empty value.',
                  path=path, line=lineno)
            continue
        values.append(value)
    if len(set(values)) > 1:
        _sgap(gaps, 'setting_conflict', f'{path} sets {setting} more than once with different values.',
              path=path, values=sorted(set(values)))
    return values


def select_master_map(autofs_conf: Mapping[str, Any] | None = None, environment: Mapping[str, Any] | None = None,
                      environment_path: str = ENVIRONMENT_FILES[0]) -> dict[str, Any]:
    """Return the master map name automount selects from autofs.conf and the service environment file.

    Each argument is ``{'text': str}`` for a captured file, ``{'missing': True}``
    for a file that is absent, or ``None`` when it was not observed.
    ``master_map_name`` is ``None`` both when neither file sets it (automount
    then uses ``auto.master``; ``source`` is ``default``) and when the result is
    undetermined (``source`` is ``undetermined`` and a blocking gap explains why).
    """
    gaps: list[dict[str, Any]] = []
    if environment_path not in ENVIRONMENT_FILES:
        environment_path = ENVIRONMENT_FILES[0]
    conf_text = _config_text(autofs_conf, AUTOFS_CONF, 'autofs_conf_not_observed', gaps)
    env_text = _config_text(environment, environment_path, 'environment_not_observed', gaps)
    conf_values = _scan_config(conf_text, AUTOFS_CONF, 'master_map_name', gaps) if conf_text else []
    env_values = (_scan_config(env_text, environment_path, 'MASTER_MAP_NAME', gaps, options=True)
                  if env_text else [])
    candidates = sorted(set(conf_values) | set(env_values))
    if env_values and (not conf_values or set(env_values) != set(conf_values)):
        _sgap(gaps, 'precedence_not_verified',
              f'{environment_path} sets MASTER_MAP_NAME and autofs.conf does not set the same value; which one '
              'automount uses is not modelled.', values=candidates)
    complete = not any(g['blocking'] for g in gaps)
    if not complete:
        name, source = None, 'undetermined'
    elif conf_values:
        name, source = conf_values[-1], 'autofs.conf'
    else:
        name, source = None, 'default'
    return {
        'contract_version': CONTRACT_VERSION,
        'source_versions': list(SOURCE_VERSIONS),
        'master_map_name': name,
        'effective_name': name or (DEFAULT_MASTER_MAP_NAME if complete else None),
        'source': source,
        'candidates': candidates,
        'gaps': gaps,
        'complete': complete,
        'origin': 'not_assessed',
        'not_observed': [
            ('Whether automount was started with a master map on its command line from a unit drop-in or another '
             'service manager; only OPTIONS in the environment file is checked.'),
        ],
        'authorizes_response': False,
    }


def evaluate_configured_master(autofs_conf: Mapping[str, Any] | None = None,
                               environment: Mapping[str, Any] | None = None,
                               environment_path: str = ENVIRONMENT_FILES[0], **kwargs: Any) -> dict[str, Any]:
    """Select the master map from configuration, then run ``evaluate_master`` on it.

    ``kwargs`` are the ``evaluate_master`` arguments other than
    ``master_map_name``. When the selection is undetermined the master map is
    not evaluated, so no entry is listed for a map automount may not read.
    """
    selection = select_master_map(autofs_conf, environment, environment_path)
    kwargs.pop('master_map_name', None)
    evaluation = evaluate_master(selection['master_map_name'], **kwargs) if selection['complete'] else None
    return {
        'selection': selection,
        'evaluation': evaluation,
        'complete': selection['complete'] and bool(evaluation and evaluation['complete']),
        'origin': 'not_assessed',
        'authorizes_response': False,
    }


# ---------------------------------------------------------------------------
# Increment 9: autofs's own reader for the ``automount:`` line of
# /etc/nsswitch.conf (``lib/nss_tok.l``, ``lib/nss_parse.y`` and
# ``lib/nsswitch.c`` in autofs 5.1.9 as shipped in the Ubuntu 24.04
# ``autofs_5.1.9-1ubuntu4.1`` source). autofs does not use glibc's parser, and
# its grammar differs from glibc's in ways that change which sources are read:
#
# - Only a line that starts with ``automount:`` (letters in any case, the colon
#   right after them) is read. Every other line is skipped.
# - On that line a source is a run of ASCII letters, digits and
#   ``@$%^&*()+_":;?,<>./'{}~``` (the lexer class ``()-+`` is the range ``)``
#   to ``+``, so ``-`` is not part of a name). Any other character, including
#   ``#``, ``-``, ``=``, ``!``, ``]`` and non-ASCII bytes, is skipped, so text
#   after a ``#`` is still read as further sources: there are no comments.
# - Only ``files``, ``yp``, ``nis``, ``ldap``, ``nisplus``, ``hesiod`` and
#   ``sss`` (exact, case-sensitive) are added; other names are ignored.
# - ``[STATUS=ACTION ...]`` takes ``SUCCESS``, ``NOTFOUND``, ``UNAVAIL`` or
#   ``TRYAGAIN`` and ``continue`` or ``return`` in any case, optionally
#   prefixed by ``!``. ``merge`` and anything else is a syntax error.
# - The criteria are stored in one global table that is never reset, and each
#   bracketed source copies every entry that has ever been set. Criteria
#   therefore carry into later bracketed sources, and from the end of one parse
#   into the first bracketed source of the next.
# - ``file: sources NL | <empty>``: the line must hold at least one source and
#   end with a newline, and nothing may follow it. A second ``automount:`` line,
#   an ``automount:`` line with no sources followed by a newline, a final
#   ``automount:`` line with sources but no newline, a syntax error in criteria
#   or a missing file make ``nsswitch_parse`` fail, so automount logs "can't to
#   read name service switch config" and every nsswitch lookup is unavailable.
# - A final ``automount:`` line with no sources and no newline parses as an
#   empty list. Without any ``automount:`` line the list is ``files``.
# - Tokens are copied with ``strcpy`` into a 128-byte buffer, so a source of
#   128 bytes or more overflows it; that input is not modelled.
# ---------------------------------------------------------------------------

NSSWITCH_PATH = '/etc/nsswitch.conf'
NSS_TOKEN_BUFFER = 128  # %union { char strval[128]; }
NSS_STATUSES = ('SUCCESS', 'NOTFOUND', 'UNAVAIL', 'TRYAGAIN')
NSS_ACTIONS = ('continue', 'return')
NSS_ACCEPTED = ('files', 'yp', 'nis', 'ldap', 'nisplus', 'hesiod', 'sss')
NSS_MAX_LISTED = 64
_NSS_SOURCE_CHARS = frozenset('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
                              '@$%^&*()+_":;?,<>./\'{}~`')
_NSS_KEYWORDS = tuple(sorted(NSS_STATUSES + tuple(a.upper() for a in NSS_ACTIONS), key=len, reverse=True))
NSSWITCH_BLOCKING = frozenset({
    'nsswitch_not_observed', 'nsswitch_missing', 'nsswitch_text_invalid', 'nsswitch_token_over_limit',
    'nsswitch_parse_failed', 'nsswitch_actions_vary',
})
NSSWITCH_NOT_OBSERVED = (
    ('Whether automount reads this file at all: a map with an explicit type, or a master map named with a type, '
     'does not consult nsswitch.'),
    'What automount does after nsswitch cannot be read, beyond every nsswitch lookup being unavailable.',
    'How each source answers a lookup, and so which [STATUS=ACTION] criteria take effect.',
)


class _NssAbort(Exception):
    def __init__(self, line: int, detail: str) -> None:
        super().__init__(detail)
        self.line = line
        self.detail = detail


def _nss_tokens(text: str, skipped: list[dict[str, Any]]) -> tuple[list[tuple[str, str, int]], int | None]:
    """Run the ``nss_tok.l`` lexer. Returns the tokens (kind, value, line) and the first automount line."""
    tokens: list[tuple[str, str, int]] = []
    state = 'INITIAL'
    found: int | None = None
    line = 1
    bol = True
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if state == 'INITIAL':
            if bol and text[i:i + 9].isascii() and text[i:i + 9].lower() == 'automount' and text[i + 9:i + 10] == ':':
                found = found or line
                state = 'AUTOMOUNT'
                bol = False
                i += 10
                continue
            bol = c == '\n'
            line += c == '\n'
            i += 1
            continue
        if c in ' \t':
            i += 1
            continue
        if c == '\n':
            tokens.append(('NL', '', line))
            state = 'INITIAL'
            bol = True
            line += 1
            i += 1
            continue
        if state == 'AUTOMOUNT':
            if c in _NSS_SOURCE_CHARS:
                j = i
                while j < n and text[j] in _NSS_SOURCE_CHARS:
                    j += 1
                tokens.append(('SOURCE', text[i:j], line))
                i = j
            elif c == '[':
                state = 'ACTIONSTR'
            else:
                # flex's default rule echoes the character and returns nothing.
                if len(skipped) < NSS_MAX_LISTED:
                    skipped.append({'line': line, 'character': c if c.isprintable() else f'U+{ord(c):04X}'})
                i += 1
            continue
        # ACTIONSTR: the keyword rules win over "." by length (flex longest match).
        word = next((k for k in _NSS_KEYWORDS if text[i:i + len(k)].isascii()
                     and text[i:i + len(k)].upper() == k), None)
        if word is not None:
            tokens.append(('STATUS' if word in NSS_STATUSES else 'ACTION', text[i:i + len(word)], line))
            i += len(word)
        elif c in '[]=!':
            tokens.append(({'[': 'LBRACKET', ']': 'RBRACKET', '=': 'EQUAL', '!': 'BANG'}[c], c, line))
            if c == ']':
                state = 'AUTOMOUNT'
            i += 1
        else:
            state = 'AUTOMOUNT'  # BEGIN(AUTOMOUNT); yyless(0)
    return tokens, found


def _nss_parse(tokens: list[tuple[str, str, int]], act: dict[str, dict[str, Any]]
               ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Run the ``nss_parse.y`` grammar; ``act`` is the global criteria table and is updated in place."""
    pos = 0
    end = ('END', '', tokens[-1][2] if tokens else 1)

    def peek(k: int = 0) -> tuple[str, str, int]:
        return tokens[pos + k] if pos + k < len(tokens) else end

    if peek()[0] == 'END':
        return [], []
    added: list[dict[str, Any]] = []
    ignored: list[dict[str, Any]] = []
    while True:
        kind, value, source_line = peek()
        if kind != 'SOURCE':
            raise _NssAbort(source_line, 'A source name was expected.')
        pos += 1
        bracketed = peek()[0] == 'LBRACKET'
        if bracketed:
            pos += 1
            count = 0
            while True:
                kind, _, line = peek()
                if kind == 'RBRACKET' and count:
                    pos += 1
                    break
                negated = kind == 'BANG'
                if negated:
                    pos += 1
                status, equal, action = peek(), peek(1), peek(2)
                if status[0] != 'STATUS' or equal[0] != 'EQUAL' or action[0] != 'ACTION':
                    raise _NssAbort(status[2], 'Criteria must be [STATUS=ACTION ...] with SUCCESS, NOTFOUND, '
                                    'UNAVAIL or TRYAGAIN and continue or return, and a closing bracket.')
                act[status[1].upper()] = {'action': action[1].lower(), 'negated': negated}
                pos += 3
                count += 1
        record: dict[str, Any] = {'source': value, 'line': source_line}
        if value in NSS_ACCEPTED:
            record['actions'] = {s: dict(act[s]) for s in NSS_STATUSES if s in act} if bracketed else {}
            added.append(record)
        else:
            ignored.append(record)
        if peek()[0] == 'SOURCE':
            continue
        kind, _, line = peek()
        if kind == 'NL':
            if peek(1)[0] == 'END':
                return added, ignored
            raise _NssAbort(peek(1)[2], 'A second automount: line makes the whole file unreadable to automount.')
        raise _NssAbort(line, 'The automount: line must end with a newline.' if kind == 'END' else
                        'Criteria must follow a source name.')


def parse_automount_nsswitch(file: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Read /etc/nsswitch.conf the way autofs 5.1.9 does and list the ``automount:`` sources.

    ``file`` is ``{'text': str}`` for the captured file, ``{'missing': True}``
    when it is proven absent, or ``None`` when it was not observed.
    ``nss_sources`` is the list to pass to ``evaluate`` and ``read_master`` when
    the parse succeeds, and ``None`` otherwise.
    """
    gaps: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    out: dict[str, Any] = {'contract_version': CONTRACT_VERSION, 'source_versions': list(SOURCE_VERSIONS),
                           'path': NSSWITCH_PATH, 'state': 'undetermined', 'automount_line': None,
                           'sources': None, 'nss_sources': None, 'ignored': [], 'skipped': skipped,
                           'error': None}

    def finish() -> dict[str, Any]:
        for g in gaps:
            g['blocking'] = g['code'] in NSSWITCH_BLOCKING
        out.update(gaps=gaps[:MAX_GAPS], complete=not any(g['blocking'] for g in gaps), origin='not_assessed',
                   not_observed=list(NSSWITCH_NOT_OBSERVED), authorizes_response=False)
        return out

    if isinstance(file, Mapping) and file.get('missing') is True and 'text' not in file:
        out['state'] = 'failed'
        _gap(gaps, 'nsswitch_missing', 'automount cannot open /etc/nsswitch.conf, so every nsswitch lookup is '
             'unavailable.', path=NSSWITCH_PATH)
        return finish()
    text = file.get('text') if isinstance(file, Mapping) else None
    if not isinstance(text, str):
        _gap(gaps, 'nsswitch_not_observed', 'The automount: sources in /etc/nsswitch.conf were not captured.',
             path=NSSWITCH_PATH)
        return finish()
    if len(text) > MAX_TEXT or '\x00' in text or any(0xD800 <= ord(ch) <= 0xDFFF for ch in text):
        _gap(gaps, 'nsswitch_text_invalid', 'The captured nsswitch.conf is over the size limit or holds NUL bytes '
             'or unpaired surrogates, and is not read.', path=NSSWITCH_PATH)
        return finish()

    tokens, found = _nss_tokens(text, skipped)
    out['automount_line'] = found
    for kind, value, line in tokens:
        if kind == 'SOURCE' and len(value.encode()) >= NSS_TOKEN_BUFFER:
            _gap(gaps, 'nsswitch_token_over_limit', f'A source name of {NSS_TOKEN_BUFFER} bytes or more overflows '
                 'the parser buffer; what automount reads is undefined.', path=NSSWITCH_PATH, line=line)
            return finish()
    for s in skipped:
        _gap(gaps, 'nsswitch_characters_skipped', 'automount skips this character on the automount: line, so any '
             'text after it, including after a #, is still read as sources.', path=NSSWITCH_PATH, line=s['line'])
        if len(gaps) >= 8:
            break

    first: dict[str, dict[str, Any]] = {}
    try:
        added, ignored = _nss_parse(tokens, first)
    except _NssAbort as exc:
        out.update(state='failed', error={'line': exc.line, 'detail': exc.detail})
        _gap(gaps, 'nsswitch_parse_failed', 'automount cannot parse the automount: line ("can\'t to read name '
             'service switch config"), so every nsswitch lookup is unavailable. ' + exc.detail,
             path=NSSWITCH_PATH, line=exc.line)
        return finish()
    # A later parse starts from the table the previous one left behind.
    later, _ = _nss_parse(tokens, dict(first))
    for record, again in zip(added, later):
        record['later_actions'] = again['actions']
        if again['actions'] != record['actions']:
            _gap(gaps, 'nsswitch_actions_vary', 'autofs keeps [STATUS=ACTION] criteria in one table that is never '
                 'reset, so this source\'s criteria differ between the first and later reads of nsswitch.conf.',
                 path=NSSWITCH_PATH, line=record['line'], source=record['source'])
    for record in ignored:
        _gap(gaps, 'nsswitch_source_ignored', 'autofs ignores this nsswitch source name.', path=NSSWITCH_PATH,
             line=record['line'], source=record['source'][:200])
    if found is None:
        added = [{'source': 'files', 'line': None, 'actions': {}, 'later_actions': {}}]
    out.update(state='parsed' if found is not None else 'default', sources=added[:NSS_MAX_LISTED],
               nss_sources=[r['source'] for r in added], ignored=ignored[:NSS_MAX_LISTED])
    return finish()
