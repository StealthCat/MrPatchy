"""Pure autofs service command-line contract (roadmap F slice, #1375 increment 11).

automount(8) takes one optional positional argument, the master map to read,
and it overrides ``master_map_name`` in ``/etc/autofs.conf`` and the service
environment file (``select_master_map`` in ``app/autofs_program_maps.py``).
The packaged unit of Ubuntu 24.04 ``autofs 5.1.9-1ubuntu4.1``
(``/usr/lib/systemd/system/autofs.service``) starts::

    Type=forking
    EnvironmentFile=-/etc/default/autofs
    ExecStart=/usr/sbin/automount $OPTIONS --pid-file /var/run/autofs.pid

so an ``OPTIONS`` value, an ``Environment=`` line, or a drop-in or
``systemctl edit`` override of ``ExecStart=`` can name another master map,
or make automount exit without mounting anything. This module reads the
effective unit resolved by ``app/systemd_units.py`` (every drop-in applied in
systemd's order) and an ``OPTIONS`` value report for each environment file,
expands ``ExecStart=`` as systemd 255 does for the forms it models, and
parses automount's arguments.

automount parses its arguments with glibc ``getopt_long`` and the short
option string ``+hp:t:vmd::D:SfVrO:l:n:P:CFUM:`` (``REQUIRE_ORDER``: parsing
stops at the first non-option). The long option table below was extracted
from the packaged ``/usr/sbin/automount`` (name, ``has_arg`` and value of
every ``struct option``), and a test tier compares this parser with glibc's
own ``getopt_long`` over the same table. ``opterr`` is 0, and an unknown,
ambiguous or argument-mismatched option makes automount print
``Ambiguous or unknown options`` and exit 1 (``rejected``). ``-h`` and ``-V``
exit as soon as they are parsed. ``-m`` (dump maps) and ``-U`` (force exit)
exit after parsing, as the usage text and automount(8) document.

Fail-closed rules, each a blocking gap: an unobserved unit directory,
environment file or ``OPTIONS`` report; ``OPTIONS`` with quotes, backslashes
or control characters (systemd's quote-aware splitting is not modelled);
``ExecStart=`` with quotes, escapes, unexpanded specifiers, other variables,
a prefix other than ``-``, or another program; more than one positional
argument (whether automount ignores the rest is not verified natively);
``-l`` (its log-priority mode is not modelled); ``-D`` macro definitions
(map substitution is not modelled); numeric option values that are not
plain decimal digits; and an account other than root. ``origin`` is always
``not_assessed``, ``authorizes_response`` is always false, and no result is
a safety verdict. The module performs no I/O and runs nothing.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSIONS = {'autofs': '5.1.9-1ubuntu4.1', 'systemd': '255', 'glibc': '2.39'}
UNIT_NAME = 'autofs.service'
PROGRAM = '/usr/sbin/automount'
VARIABLE = 'OPTIONS'
ENVIRONMENT_FILES = ('/etc/default/autofs', '/etc/sysconfig/autofs')
PACKAGED_EXEC_START = '/usr/sbin/automount $OPTIONS --pid-file /var/run/autofs.pid'
PACKAGED_ENVIRONMENT_FILES = ('-/etc/default/autofs',)
MAX_ARGS = 128
STATUSES = ('starts', 'exits', 'rejected', 'unresolved', 'not_started')

SHORT_OPTIONS = '+hp:t:vmd::D:SfVrO:l:n:P:CFUM:'
# (name, has_arg, val) of every ``struct option`` in /usr/sbin/automount (autofs 5.1.9-1ubuntu4.1), in table order.
LONG_OPTIONS = (
    ('help', 0, 'h'), ('pid-file', 1, 'p'), ('timeout', 1, 't'), ('verbose', 0, 'v'), ('debug', 2, 'd'),
    ('define', 1, 'D'), ('systemd-service', 0, 'S'), ('foreground', 0, 'f'),
    ('random-multimount-selection', 0, 'r'), ('negative-timeout', 1, 'n'), ('positive-timeout', 1, 'P'),
    ('dumpmaps', 0, 'm'), ('global-options', 1, 'O'), ('version', 0, 'V'), ('set-log-priority', 1, 'l'),
    ('dont-check-daemon', 0, 'C'), ('force', 0, 'F'), ('force-exit', 0, 'U'), ('master-wait', 1, 'M'),
)
NUMERIC = frozenset('tnPM')
IMMEDIATE_EXITS = {'h': 'prints its usage and exits', 'V': 'prints its version and build configuration and exits'}
LATER_EXITS = {'m': 'dumps its map configuration and exits',
               'U': 'cleans up existing automounts and exits'}
LIMITATIONS = (
    ('Unit settings the systemd unit contract does not resolve (such as UnsetEnvironment=, PassEnvironment=, '
     'ExecStartPre= commands and sandboxing) and another init system are not evaluated.'),
    ('Global mount options (-O), timeouts and logging options do not change which master map automount reads; '
     'their effect on mounts is not evaluated.'),
    'Whether autofs is installed, enabled or running is not evaluated.',
)
# Resolution gaps that may hide a fragment, drop-in or mask for this unit (as for syslog-ng.service).
COVERAGE_GAPS = frozenset({
    'search_path_not_collected', 'unreadable', 'oversized', 'invalid_path', 'invalid_observation',
    'invalid_observations', 'observation_cap', 'unsupported_entry_kind', 'unresolved_link', 'invalid_unit_name',
    'systemd_version_invalid',
})
REDUCED_ERRORS = {
    'over_limit': ('over_limit', 'The environment file is larger than the contract reads.'),
    'binary': ('binary', 'The environment file holds NUL bytes, which systemd does not read as text.'),
    'not_utf8': ('invalid_utf8', 'systemd refuses an environment file with invalid UTF-8; how the unit starts is not modelled.'),
}
ROOT_ACCOUNTS = frozenset({'root', '0'})
_WHITESPACE = ' \t\n\r'
_SHORT = {}
_spec = SHORT_OPTIONS.lstrip('+')
for _i, _ch in enumerate(_spec):
    if _ch != ':':
        _SHORT[_ch] = 2 if _spec[_i + 1:_i + 3] == '::' else 1 if _spec[_i + 1:_i + 2] == ':' else 0
del _i, _ch, _spec


class _Gaps:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, kind: str, detail: str, path: str | None = None) -> None:
        gap = {'kind': kind, 'detail': detail}
        if path:
            gap['path'] = path
        if gap not in self.items:
            self.items.append(gap)


def getopt(args: list[str]) -> dict[str, Any]:
    """glibc ``getopt_long`` over automount's table, in ``REQUIRE_ORDER`` mode with ``opterr`` 0.

    Returns ``{'options': [(val, argument), ...], 'error': None | (index, reason), 'optind': int}``,
    where ``optind`` counts from the first argument after argv[0]. Parsing stops at the first error,
    as automount exits on it, and at ``-h``/``-V``, which exit as soon as automount sees them.
    """
    options: list[tuple[str, str | None]] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == '--':
            i += 1
            break
        if not arg.startswith('-') or arg == '-':
            break
        if arg.startswith('--'):
            name, eq, value = arg[2:].partition('=')
            match = [o for o in LONG_OPTIONS if o[0] == name]
            if not match:
                match = [o for o in LONG_OPTIONS if o[0].startswith(name)]
                if len(match) != 1:
                    return {'options': options, 'optind': i,
                            'error': (i, 'ambiguous option' if match else 'unknown option')}
            _, has_arg, val = match[0]
            argument: str | None = None
            if has_arg == 0 and eq:
                return {'options': options, 'optind': i, 'error': (i, f'--{match[0][0]} takes no argument')}
            if has_arg == 1:
                if eq:
                    argument = value
                elif i + 1 < len(args):
                    i += 1
                    argument = args[i]
                else:
                    return {'options': options, 'optind': i, 'error': (i, f'--{match[0][0]} needs an argument')}
            elif has_arg == 2 and eq:
                argument = value
            options.append((val, argument))
            i += 1
            if val in IMMEDIATE_EXITS:
                return {'options': options, 'optind': i, 'error': None}
            continue
        j = 1
        while j < len(arg):
            ch = arg[j]
            if ch not in _SHORT:
                return {'options': options, 'optind': i, 'error': (i, f'unknown option -{ch}')}
            kind = _SHORT[ch]
            if kind == 0:
                options.append((ch, None))
                j += 1
                if ch in IMMEDIATE_EXITS:
                    return {'options': options, 'optind': i + (j >= len(arg)), 'error': None}
                continue
            rest = arg[j + 1:]
            if kind == 2:
                options.append((ch, rest or None))
            elif rest:
                options.append((ch, rest))
            elif i + 1 < len(args):
                i += 1
                options.append((ch, args[i]))
            else:
                return {'options': options, 'optind': i, 'error': (i, f'-{ch} needs an argument')}
            break
        i += 1
    return {'options': options, 'optind': i, 'error': None}


def parse_arguments(args: list[str], gaps: _Gaps) -> dict[str, Any]:
    """Read automount's own arguments (after argv[0]); returns status, master map and options."""
    parsed = getopt(args)
    seen: dict[str, Any] = {}
    out: dict[str, Any] = {'status': 'starts', 'exit_reason': None, 'reject_reason': None,
                           'master_map': None, 'defines': [], 'global_options': None, 'pid_file': None}
    for val, argument in parsed['options']:
        if val in IMMEDIATE_EXITS:
            out.update(status='exits', exit_reason=f'automount {IMMEDIATE_EXITS[val]}')
            return out
        if val in NUMERIC:
            if argument == '':
                out.update(status='rejected', reject_reason=f'-{val} requires a numeric argument')
                return out
            if not re.fullmatch(r'0|[1-9][0-9]{0,8}', argument or ''):
                if argument and not re.match(r'[ \t\n\v\f\r+\-0-9]', argument):
                    out.update(status='rejected', reject_reason=f'-{val} requires a numeric argument')
                    return out
                gaps.add('option_value_unverified', f'The -{val} value {argument!r} is not plain decimal digits; how automount reads it is not modelled.')
        if val == 'l':
            gaps.add('log_priority_mode', '-l changes the log priority of a running automount; that mode is not modelled.')
        elif val == 'D':
            out['defines'].append(argument)
            gaps.add('macro_definition', '-D defines a global map macro; how it changes map names and entries is not modelled.')
        elif val == 'O' and out['global_options'] is None:
            out['global_options'] = argument
        elif val == 'p':
            out['pid_file'] = argument
        seen[val] = argument
    if parsed['error'] is not None:
        out.update(status='rejected', reject_reason='automount reports "Ambiguous or unknown options": ' + parsed['error'][1])
        return out
    positional = args[parsed['optind']:]
    later = next((v for v in ('m', 'U') if v in seen), None)
    if later:
        out.update(status='exits', exit_reason=f'automount {LATER_EXITS[later]}')
        return out
    if positional:
        out['master_map'] = positional[0]
        if len(positional) > 1:
            gaps.add('extra_arguments', 'More than one argument follows the options; automount reads the first as the master map, and what it does with the rest is not verified.')
    return out


def _service_values(unit: Mapping[str, Any], key: str) -> Any:
    """A [Service] setting after drop-ins, with fixed specifiers expanded when the resolver expanded them."""
    expanded = unit.get('expanded')
    if isinstance(expanded, Mapping) and key in expanded.get('Service', {}):
        return expanded['Service'][key]
    return unit.get('config', {}).get('Service', {}).get(key)


def _split_options(value: str | None, gaps: _Gaps) -> list[str] | None:
    """``$OPTIONS`` as a whole ExecStart= word: the value split at whitespace, or None when not modelled."""
    if value is None or value == '':
        return []
    if any(ch in value for ch in '\'"\\') or any(ord(ch) < 32 and ch not in _WHITESPACE or ord(ch) == 127 for ch in value):
        gaps.add('opts_quoting', 'OPTIONS holds quotes, backslashes or control characters; systemd\'s quote-aware word splitting is not modelled.')
        return None
    return [w for w in re.split('[ \t\n\r]+', value) if w]


def _environment_assignments(entries: list[str], gaps: _Gaps) -> str | None:
    """``OPTIONS`` from ``Environment=`` lines (last wins), or None when unset."""
    value: str | None = None
    for entry in entries:
        if VARIABLE not in entry.replace('"', '').replace("'", ''):
            continue
        if any(ch in entry for ch in '\'"\\%$'):
            gaps.add('environment_quoting', 'An Environment= line naming OPTIONS uses quotes, escapes, specifiers or variables; systemd\'s unquoting is not modelled.')
            return None
        for word in entry.split():
            key, eq, assigned = word.partition('=')
            if eq and key == VARIABLE:
                value = assigned
    return value


def _exec_argv(line: str, opts: str | None, gaps: _Gaps) -> list[str] | None:
    """argv of one ExecStart= line after ``$OPTIONS`` expansion, or None when it is not modelled."""
    if any(ch in line for ch in '\'"\\') or '%' in line:
        gaps.add('exec_quoting', 'ExecStart= uses quotes, escapes or unexpanded specifiers; systemd\'s word splitting is not modelled here.')
        return None
    words = line.split()
    if not words:
        return None
    program = words[0]
    prefix = re.match(r'[-@:+!]*', program).group(0)
    if prefix.replace('-', ''):
        gaps.add('exec_prefix', f'ExecStart= uses the {prefix} prefix, which changes argv[0], variable expansion or privileges; it is not modelled.')
        return None
    program = program[len(prefix):]
    if program != PROGRAM:
        gaps.add('exec_program', f'ExecStart= runs {program} instead of {PROGRAM}; what that program starts is not evaluated.')
        return None
    argv = [program]
    for word in words[1:]:
        if word == '$' + VARIABLE:
            split = _split_options(opts, gaps)
            if split is None:
                return None
            argv.extend(split)
        elif word == '${' + VARIABLE + '}' and opts and not any(ord(ch) < 32 or ord(ch) == 127 for ch in opts):
            argv.append(opts)
        elif '$' in word.replace('$$', ''):
            gaps.add('exec_variable', f'ExecStart= word {word!r} uses a variable form the contract does not model.')
            return None
        else:
            argv.append(word.replace('$$', '$'))
    if len(argv) > MAX_ARGS:
        gaps.add('over_limit', 'ExecStart= holds more words than the contract reads.')
        return None
    return argv


def evaluate_unit(resolution: Mapping[str, Any] | None,
                  reports: Mapping[str, Mapping[str, Any] | None]) -> dict[str, Any]:
    """Evaluate automount's command line from the effective ``autofs.service``.

    ``resolution`` is the result of ``app.systemd_units.resolve`` over the
    captured system unit directories; None means they were not observed.
    ``reports`` maps each path in ``ENVIRONMENT_FILES`` to
    ``{'values': [...], 'error': None}`` (the ``OPTIONS`` values the file
    assigns, in order, read with systemd's environment-file grammar), to
    ``{'values': None, 'error': kind}`` when the file was refused
    (``over_limit``, ``binary`` or ``not_utf8``), or to None when the file is
    observed to be absent. A path that is not a key was not observed.

    The result's ``master_map`` is ``{'name': ..., 'source': ...}``: the
    command-line argument (``source`` ``command_line``), or None with
    ``source`` ``configuration`` when automount falls back to
    ``master_map_name`` (``select_master_map``). It is None when automount
    exits, is rejected or does not start, or when argv is not resolved. With
    any gap the status is ``unresolved`` and ``master_map`` is only the
    reading of the parsed argv, not a complete result.
    """
    gaps = _Gaps()
    unit_info: dict[str, Any] = {'name': UNIT_NAME, 'state': None, 'fragment': None, 'dropins': [],
                                 'exec_start': None, 'environment_files': None, 'packaged_command': None}
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': dict(SOURCE_VERSIONS),
        'opts': None, 'opts_source': None, 'argv': None, 'status': 'unresolved', 'master_map': None,
        'exit_reason': None, 'reject_reason': None, 'not_started_reason': None, 'defines': [],
        'global_options': None, 'pid_file': None, 'unit': unit_info, 'limitations': list(LIMITATIONS),
        'origin': 'not_assessed', 'authorizes_response': False,
    }

    def finish() -> dict[str, Any]:
        result['gaps'] = gaps.items
        if gaps.items and result['status'] == 'starts':
            result['status'] = 'unresolved'
        result['complete'] = not gaps.items and result['status'] in ('starts', 'exits', 'rejected', 'not_started')
        return result

    def not_started(reason: str) -> dict[str, Any]:
        result.update(status='not_started', not_started_reason=reason)
        return finish()

    if not isinstance(resolution, Mapping):
        gaps.add('unit_not_observed', 'The systemd unit directories were not observed, so a drop-in or override may change the command line.')
        return finish()
    coverage = sorted({g.get('code', '') for g in resolution.get('gaps', []) if g.get('code') in COVERAGE_GAPS})
    if coverage:
        gaps.add('unit_coverage', 'The unit directories were not fully observed (' + ', '.join(coverage) + '), so a fragment, drop-in or mask for this unit may be missing.')
    unit = next((u for u in resolution.get('units', []) if u.get('name') == UNIT_NAME), None)
    if unit is None or unit.get('state') == 'not_found':
        gaps.add('unit_not_found', f'No {UNIT_NAME} unit was found; how automount is started is not evaluated.')
        return finish()
    unit_info.update(state=unit.get('state'), fragment=unit.get('fragment'),
                     dropins=[d.get('path') for d in unit.get('dropins', [])])
    if unit.get('incomplete') or unit.get('state') == 'unknown':
        gaps.add('unit_incomplete', 'The unit or one of its drop-ins could not be read completely.', unit.get('fragment'))
    if unit.get('state') == 'masked':
        return not_started(f'{UNIT_NAME} is masked')

    exec_start = list(_service_values(unit, 'ExecStart') or [])
    env_files = list(_service_values(unit, 'EnvironmentFile') or [])
    unit_info.update(exec_start=exec_start, environment_files=env_files,
                     packaged_command=exec_start == [PACKAGED_EXEC_START] and tuple(env_files) == PACKAGED_ENVIRONMENT_FILES)
    if not exec_start:
        return not_started('systemd refuses the unit: it has no ExecStart=')
    if len(exec_start) > 1:
        if (_service_values(unit, 'Type') or 'simple') != 'oneshot':
            return not_started('systemd refuses the unit: more than one ExecStart= outside Type=oneshot')
        gaps.add('multiple_exec_start', 'A Type=oneshot unit runs several ExecStart= commands in turn; only the first is evaluated.')

    value = _environment_assignments(list(unit.get('config', {}).get('Service', {}).get('Environment') or []), gaps)
    source = 'Environment=' if value is not None else None
    for entry in env_files:
        optional = entry.startswith('-')
        path = entry[1:] if optional else entry
        if not path.startswith('/') or any(ch in path for ch in '*?['):
            gaps.add('environment_file_form', 'An EnvironmentFile= entry is relative or a glob; which files systemd reads is not modelled.', path)
            continue
        if path not in ENVIRONMENT_FILES:
            gaps.add('environment_file_not_observed', 'This EnvironmentFile= is not collected, so an OPTIONS assignment in it may be missing.', path)
            continue
        if path not in reports:
            gaps.add('file_not_observed', 'This environment file was not observed, so an OPTIONS assignment in it may be missing.', path)
            continue
        report = reports[path]
        if report is None:
            if not optional:
                return not_started(f'systemd fails the start: EnvironmentFile={path} is missing and has no "-" prefix')
            continue
        if report.get('error') is not None:
            gaps.add(*REDUCED_ERRORS[report['error']], path)
            continue
        if report.get('values'):
            value, source = report['values'][-1], path
    result.update(opts=value, opts_source=source)

    user, group = _service_values(unit, 'User'), _service_values(unit, 'Group')
    if user and user not in ROOT_ACCOUNTS or group and group not in ROOT_ACCOUNTS:
        gaps.add('unit_account', 'The unit runs automount as another account; automount must run as root, and how it fails is not modelled.')
    if str(_service_values(unit, 'DynamicUser') or '').lower() in ('yes', 'true', '1', 'on'):
        gaps.add('dynamic_user', 'DynamicUser= runs automount as an allocated account; it is not modelled.')
    if _service_values(unit, 'RootDirectory'):
        gaps.add('root_directory', 'RootDirectory= changes which files automount reads; it is not modelled.')

    if any(g['kind'] in ('invalid_utf8', 'binary', 'over_limit') for g in gaps.items):
        return finish()
    argv = _exec_argv(exec_start[0], value, gaps)
    result['argv'] = argv
    if argv is None:
        return finish()
    parsed = parse_arguments(argv[1:], gaps)
    result.update({k: parsed[k] for k in ('status', 'exit_reason', 'reject_reason', 'defines', 'global_options', 'pid_file')})
    if parsed['status'] == 'starts':
        name = parsed['master_map']
        result['master_map'] = {'name': name, 'source': 'command_line' if name is not None else 'configuration'}
    return finish()
