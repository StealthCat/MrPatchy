"""Pure syslog-ng service command-line contract (roadmap F slice, #1570).

The commands that ``app/syslog_ng_programs.py`` finds in the syslog-ng
configuration run as syslog-ng's account, from the configuration file
syslog-ng loads. Both come from the daemon's command line. The packaged
systemd unit (Ubuntu 24.04 ``syslog-ng-core 4.3.1-2build5``) starts::

    EnvironmentFile=-/etc/default/syslog-ng
    EnvironmentFile=-/etc/sysconfig/syslog-ng
    ExecStart=/usr/sbin/syslog-ng -F $SYSLOGNG_OPTS

This module turns the captured text of those two option files into that
command line, then reads the syslog-ng 4.3.1 options that change what the
configured commands run as or from: ``--user``/``--group`` (the account),
``--cfgfile`` (which configuration loads), ``--chroot``, ``--module-path``,
``--caps``/``--no-caps``, and the modes that exit without starting anything
(``--syntax-only``, ``--preprocess-into``, ``--config-id``, ``--version``,
``--module-registry`` and the help options). It performs no I/O, never runs
syslog-ng, a shell or a program, and never authorizes a response action.

Rules (systemd 255, Ubuntu 24.04 ``255.4-1ubuntu8``; checked by a test tier
against systemd's own ``load_env_file`` and ``replace_env_argv``):

- The files load in unit order and a later assignment replaces an earlier
  one, within a file and across files. The ``-`` prefix skips a missing file.
- Each file is read with systemd's environment-file grammar: ``#``/``;``
  comment lines (an escaped newline still ends a comment), ``KEY=VALUE``, whitespace around the key and before the value
  dropped, trailing whitespace of an unquoted value dropped, backslash
  escapes and line continuation, single quotes literal, double quotes
  unescaping only ``"``, ``\\``, `````, ``$`` and an escaped newline. Quoted
  and unquoted runs concatenate (``a'b'"c"`` is ``abc``). A line without
  ``=`` is ignored, and a key that is not exactly ``SYSLOGNG_OPTS`` (such as
  ``export SYSLOGNG_OPTS``) does not set it.
- ``$SYSLOGNG_OPTS`` as a whole ``ExecStart`` word expands to the value split
  at whitespace; an unset or empty value adds no word.

syslog-ng parses its arguments with GLib's ``GOption`` using the option table
printed by ``syslog-ng --help-all`` (4.3.1). An unknown option, or an
argument-taking option at the end of the command line, makes syslog-ng exit
with an error, so nothing configured runs (``rejected``). For a repeated
option the last value wins.

Fail-closed rules: an unobserved option file, invalid UTF-8, NUL bytes or
over-limit text, a ``SYSLOGNG_OPTS`` value with quotes, backslashes or
control characters (systemd's quote-aware word splitting is not modelled
here), short-option groups or attached short values with an argument,
values that start with ``-``, ``--flag=value`` for a flag, positional
arguments, the unverified ``--fd-limit``/``--log-level``/``--process-mode``/
``--worker-threads`` values, ``--chroot``, ``--module-path`` and a
non-default or relative ``--cfgfile`` are blocking gaps. A result with any
gap is not ``complete``. Options set by a unit drop-in, ``systemctl edit`` or
another init system are not observed and are always listed as a fixed
limitation. ``origin`` is always ``not_assessed``, ``authorizes_response`` is
always false and no result is a safety verdict.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSIONS = {'syslog-ng': '4.3.1', 'systemd': '255'}
OPTION_FILES = ('/etc/default/syslog-ng', '/etc/sysconfig/syslog-ng')
VARIABLE = 'SYSLOGNG_OPTS'
UNIT_ARGV = ('/usr/sbin/syslog-ng', '-F')
DEFAULT_CONFIG = '/etc/syslog-ng/syslog-ng.conf'
DEFAULT_ACCOUNT = 'root'
MAX_TEXT = 65536
MAX_ARGS = 128
LIMITATIONS = (
    'Options set by a unit drop-in, systemctl edit, an override of ExecStart or another init system are not observed.',
    'Account and group names are not resolved to IDs, and whether the account exists is not checked.',
    'Whether syslog-ng is installed, enabled or running is not evaluated.',
)

# GOption table of syslog-ng 4.3.1 (``syslog-ng --help-all``). Value: (key, takes_argument).
LONG_OPTIONS = {
    'foreground': ('foreground', False), 'process-mode': ('process_mode', True), 'user': ('user', True),
    'group': ('group', True), 'chroot': ('chroot', True), 'caps': ('caps', True), 'no-caps': ('no_caps', False),
    'pidfile': ('pidfile', True), 'enable-core': ('enable_core', False), 'fd-limit': ('fd_limit', True),
    'startup-debug': ('startup_debug', False), 'verbose': ('verbose', False), 'debug': ('debug', False),
    'trace': ('trace', False), 'log-level': ('log_level', True), 'stderr': ('stderr', False),
    'version': ('version', False), 'module-path': ('module_path', True), 'module-registry': ('module_registry', False),
    'no-module-discovery': ('no_module_discovery', False), 'seed': ('seed', False), 'cfgfile': ('cfgfile', True),
    'persist-file': ('persist_file', True), 'preprocess-into': ('preprocess_into', True),
    'syntax-only': ('syntax_only', False), 'config-id': ('config_id', False), 'control': ('control', True),
    'interactive': ('interactive', False), 'worker-threads': ('worker_threads', True),
    'help': ('help', False), 'help-all': ('help', False), 'help-process': ('help', False), 'help-log': ('help', False),
}
SHORT_OPTIONS = {
    'F': 'foreground', 'u': 'user', 'g': 'group', 'C': 'chroot', 'p': 'pidfile', 'r': 'startup-debug',
    'v': 'verbose', 'd': 'debug', 't': 'trace', 'L': 'log-level', 'e': 'stderr', 'V': 'version', 'S': 'seed',
    'f': 'cfgfile', 'R': 'persist-file', 's': 'syntax-only', 'c': 'control', 'i': 'interactive', 'h': 'help', '?': 'help',
}
EXITS = {
    'help': 'prints help and exits', 'version': 'prints its version and exits',
    'module_registry': 'prints module information and exits', 'syntax_only': 'only parses the configuration and exits',
    'preprocess_into': 'writes the preprocessed configuration and exits',
    'config_id': 'prints the configuration ID and exits',
}
UNVERIFIED_VALUES = frozenset({'fd_limit', 'log_level', 'process_mode', 'worker_threads'})
STATUSES = ('starts', 'exits', 'rejected', 'unresolved')

_NEWLINE = '\n\r'
_WHITESPACE = ' \t\n\r'
_DQ_ESCAPABLE = '"\\`$'


class _Gaps:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, kind: str, detail: str, path: str | None = None) -> None:
        gap = {'kind': kind, 'detail': detail}
        if path:
            gap['path'] = path
        if gap not in self.items:
            self.items.append(gap)


def parse_environment_file(text: str) -> list[tuple[str, str]]:
    """Assignments in file order, read with systemd 255's environment-file grammar."""
    out: list[tuple[str, str]] = []
    state = 'pre_key'
    key: list[str] = []
    value: list[str] = []
    key_ws = -1
    value_ws = -1

    def push() -> None:
        k = ''.join(key)
        out.append((k, ''.join(value)))

    for c in text:
        if state == 'pre_key':
            if c in '#;':
                state = 'comment'
            elif c not in _WHITESPACE:
                state, key, key_ws = 'key', [c], -1
        elif state == 'key':
            if c in _NEWLINE:
                state = 'pre_key'
            elif c == '=':
                if key_ws >= 0:
                    del key[key_ws:]
                state, value, value_ws = 'pre_value', [], -1
            else:
                if c in _WHITESPACE:
                    if key_ws < 0:
                        key_ws = len(key)
                else:
                    key_ws = -1
                key.append(c)
        elif state == 'pre_value':
            if c in _NEWLINE:
                state = 'pre_key'
                push()
            elif c == "'":
                state = 'single'
            elif c == '"':
                state = 'double'
            elif c == '\\':
                state = 'value_escape'
            elif c not in _WHITESPACE:
                state, value_ws = 'value', -1
                value.append(c)
        elif state == 'value':
            if c in _NEWLINE:
                state = 'pre_key'
                if value_ws >= 0:
                    del value[value_ws:]
                push()
            elif c == '\\':
                state, value_ws = 'value_escape', -1
            else:
                if c in _WHITESPACE:
                    if value_ws < 0:
                        value_ws = len(value)
                else:
                    value_ws = -1
                value.append(c)
        elif state == 'value_escape':
            state = 'value'
            if c not in _NEWLINE:
                value.append(c)
        elif state == 'single':
            if c == "'":
                state = 'pre_value'
            else:
                value.append(c)
        elif state == 'double':
            if c == '"':
                state = 'pre_value'
            elif c == '\\':
                state = 'double_escape'
            else:
                value.append(c)
        elif state == 'double_escape':
            state = 'double'
            if c in _DQ_ESCAPABLE:
                value.append(c)
            elif c != '\n':  # only an escaped line feed continues; an escaped CR keeps its backslash
                value.append('\\')
                value.append(c)
        elif state == 'comment':
            if c == '\\':
                state = 'comment_escape'
            elif c in _NEWLINE:
                state = 'pre_key'
        elif state == 'comment_escape':
            # Since systemd 254 an escaped newline ends the comment instead of continuing it.
            state = 'pre_key' if c in _NEWLINE else 'comment'
    if state in ('pre_value', 'value', 'value_escape', 'single', 'double', 'double_escape'):
        if state == 'value' and value_ws >= 0:
            del value[value_ws:]
        push()
    return out


def _decode(raw: str | bytes, path: str, gaps: _Gaps) -> str | None:
    if isinstance(raw, bytes):
        if len(raw) > MAX_TEXT:
            gaps.add('over_limit', 'The option file is larger than the contract reads.', path)
            return None
        try:
            raw = raw.decode('utf-8')
        except UnicodeDecodeError:
            gaps.add('invalid_utf8', 'systemd refuses an environment file with invalid UTF-8; how the unit starts is not modelled.', path)
            return None
    if len(raw.encode('utf-8', 'surrogatepass')) > MAX_TEXT:
        gaps.add('over_limit', 'The option file is larger than the contract reads.', path)
        return None
    if '\0' in raw:
        gaps.add('binary', 'The option file holds NUL bytes, which systemd does not read as text.', path)
        return None
    return raw


def effective_options(files: Mapping[str, str | bytes | None], gaps: _Gaps) -> tuple[str | None, str | None]:
    """``SYSLOGNG_OPTS`` after both EnvironmentFile= lines, and the file that set it."""
    value: str | None = None
    source: str | None = None
    for path in OPTION_FILES:
        if path not in files:
            gaps.add('file_not_observed', 'This option file was not observed, so an assignment in it may be missing.', path)
            continue
        raw = files[path]
        if raw is None:
            continue
        text = _decode(raw, path, gaps)
        if text is None:
            continue
        for key, assigned in parse_environment_file(text):
            if key == VARIABLE:
                value, source = assigned, path
    return value, source


def expand_exec_start(value: str | None, gaps: _Gaps) -> list[str] | None:
    """The unit's argv after ``$SYSLOGNG_OPTS`` expansion, or None when it is not modelled."""
    argv = list(UNIT_ARGV)
    if value is None or value == '':
        return argv
    if any(ch in value for ch in '\'"\\') or any(ord(ch) < 32 and ch not in _WHITESPACE or ord(ch) == 127 for ch in value):
        gaps.add('opts_quoting', 'SYSLOGNG_OPTS holds quotes, backslashes or control characters; systemd\'s quote-aware word splitting is not modelled.')
        return None
    # systemd splits only at ASCII space, tab, LF and CR (WHITESPACE); str.split() would also split Unicode spaces.
    words = [w for w in re.split('[ \t\n\r]+', value) if w]
    if len(words) > MAX_ARGS:
        gaps.add('over_limit', 'SYSLOGNG_OPTS holds more words than the contract reads.')
        return None
    return argv + words


def parse_arguments(args: list[str], gaps: _Gaps) -> tuple[str, dict[str, Any]]:
    """Read syslog-ng's own arguments (after argv[0]) with GOption rules; returns (status, options)."""
    seen: dict[str, Any] = {}
    status = 'starts'
    i = 0
    while i < len(args):
        arg = args[i]
        i += 1
        if arg == '--':
            if i < len(args):
                gaps.add('positional_argument', 'Arguments after -- are positional; how syslog-ng treats them is not modelled.')
            break
        if arg.startswith('--'):
            name, eq, attached = arg[2:].partition('=')
            if name not in LONG_OPTIONS:
                return 'rejected', {'reason': f'unknown option --{name}'}
            key, takes = LONG_OPTIONS[name]
            if not takes:
                if eq:
                    gaps.add('option_form', f'--{name} does not take a value; how GOption treats --{name}=... is not modelled.')
                    status = 'unresolved'
                seen[key] = True
                continue
            if eq:
                seen[key] = attached
                continue
        elif arg.startswith('-') and arg != '-':
            letters = arg[1:]
            if letters[0] not in SHORT_OPTIONS:
                return 'rejected', {'reason': f'unknown option -{letters[0]}'}
            if len(letters) > 1:
                if any(ch not in SHORT_OPTIONS for ch in letters):
                    gaps.add('option_form', f'Short-option group {arg} holds a letter that is not an option; how GOption reports it is not modelled.')
                    status = 'unresolved'
                    continue
                if any(LONG_OPTIONS[SHORT_OPTIONS[ch]][1] for ch in letters):
                    gaps.add('option_form', f'Short-option group {arg} includes an option with a value; attached short values are not modelled.')
                    status = 'unresolved'
                    continue
                for ch in letters:
                    seen[LONG_OPTIONS[SHORT_OPTIONS[ch]][0]] = True
                continue
            name = SHORT_OPTIONS[letters]
            key, takes = LONG_OPTIONS[name]
            if not takes:
                seen[key] = True
                continue
        else:
            gaps.add('positional_argument', f'Positional argument {arg!r}; how syslog-ng treats it is not modelled.')
            status = 'unresolved'
            continue
        # An option that takes its value from the next argument.
        if i >= len(args):
            return 'rejected', {'reason': f'missing value for {arg}'}
        nxt = args[i]
        i += 1
        if nxt.startswith('-'):
            gaps.add('option_form', f'The value of {arg} starts with "-"; how GOption reads it is not modelled.')
            status = 'unresolved'
            continue
        seen[key] = nxt
    return status, seen


def evaluate(files: Mapping[str, str | bytes | None]) -> dict[str, Any]:
    """Evaluate the syslog-ng service command line from captured option files.

    ``files`` maps each path in ``OPTION_FILES`` to its captured text (str or
    bytes), or to None when the file is observed to be absent. A path that is
    not a key was not observed.
    """
    gaps = _Gaps()
    opts, source = effective_options(files, gaps)
    return _evaluate(opts, source, gaps)


REDUCED_ERRORS = {
    'over_limit': ('over_limit', 'The option file is larger than the contract reads.'),
    'binary': ('binary', 'The option file holds NUL bytes, which systemd does not read as text.'),
    'not_utf8': ('invalid_utf8', 'systemd refuses an environment file with invalid UTF-8; how the unit starts is not modelled.'),
}


def evaluate_reduced(reports: Mapping[str, Mapping[str, Any] | None]) -> dict[str, Any]:
    """Evaluate the command line from agent-reduced option files (#1570 increment 4).

    Agents read each option file with ``parse_environment_file`` and report
    only its ``SYSLOGNG_OPTS`` values, in file order: ``{'values': [...],
    'error': None}``, or ``{'values': None, 'error': kind}`` when the file was
    refused (``over_limit``, ``binary`` or ``not_utf8``). None means the file
    was observed to be absent; a path that is not a key was not observed. The
    result is the same as ``evaluate`` over the original text.
    """
    gaps = _Gaps()
    value: str | None = None
    source: str | None = None
    for path in OPTION_FILES:
        if path not in reports:
            gaps.add('file_not_observed', 'This option file was not observed, so an assignment in it may be missing.', path)
            continue
        report = reports[path]
        if report is None:
            continue
        if report['error'] is not None:
            gaps.add(*REDUCED_ERRORS[report['error']], path)
            continue
        if report['values']:
            value, source = report['values'][-1], path
    return _evaluate(value, source, gaps)


def _evaluate(opts: str | None, source: str | None, gaps: _Gaps) -> dict[str, Any]:
    argv = expand_exec_start(opts, gaps) if not any(g['kind'] in ('invalid_utf8', 'binary', 'over_limit') for g in gaps.items) else None
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': dict(SOURCE_VERSIONS),
        'opts': opts, 'opts_source': source, 'argv': argv, 'status': 'unresolved',
        'account': {'user': None, 'group': None, 'source': None}, 'cfgfile': None, 'exit_reason': None,
        'reject_reason': None, 'caps': None, 'chroot': None, 'module_path': None,
        'limitations': list(LIMITATIONS), 'origin': 'not_assessed', 'authorizes_response': False,
    }
    if argv is not None:
        status, seen = parse_arguments(argv[1:], gaps)
        if status == 'rejected':
            result['status'] = 'rejected'
            result['reject_reason'] = seen['reason']
        else:
            exit_key = next((k for k in EXITS if k in seen), None)
            if exit_key:
                status = 'exits'
                result['exit_reason'] = EXITS[exit_key]
            result['status'] = status
            result['account'] = {
                'user': seen.get('user', DEFAULT_ACCOUNT), 'group': seen.get('group'),
                'source': 'option' if 'user' in seen else 'package_default',
            }
            cfg = seen.get('cfgfile', DEFAULT_CONFIG)
            result['cfgfile'] = cfg
            if cfg != DEFAULT_CONFIG:
                gaps.add('alternate_config' if cfg.startswith('/') else 'relative_config',
                         f'syslog-ng loads {cfg} instead of {DEFAULT_CONFIG}; that file\'s commands are not evaluated from the hashed default configuration.')
            if seen.get('no_caps'):
                result['caps'] = 'disabled'
            elif 'caps' in seen:
                result['caps'] = seen['caps']
            if 'chroot' in seen:
                result['chroot'] = seen['chroot']
                gaps.add('chroot', 'syslog-ng chroots; which programs the configured commands resolve to inside it is not modelled.')
            if 'module_path' in seen:
                result['module_path'] = seen['module_path']
                gaps.add('module_path', 'syslog-ng loads modules from a non-default path; the code it loads is not evaluated.')
            for key in sorted(UNVERIFIED_VALUES & seen.keys()):
                gaps.add('option_value_unverified', f'Whether syslog-ng accepts the {key.replace("_", "-")} value is not verified.')
    result['gaps'] = gaps.items
    result['complete'] = not gaps.items and result['status'] in ('starts', 'exits', 'rejected')
    if gaps.items and result['status'] == 'starts':
        result['status'] = 'unresolved' if any(g['kind'] in ('file_not_observed', 'opts_quoting', 'option_form', 'positional_argument') for g in gaps.items) else 'starts'
    return result
