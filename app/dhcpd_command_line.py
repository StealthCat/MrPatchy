"""Pure ISC dhcpd command-line contract, increment 4 of #1593 (roadmap F slice).

``app/dhcpd_execute.py`` says which ``execute()`` programs a configuration makes
dhcpd run and, from the dhcpd command line, as which account. This module
supplies that command line for the packaged Debian and Ubuntu units
(``isc-dhcp-server 4.4.3-P1-4ubuntu2``, Ubuntu 24.04, systemd 255, ``/bin/sh``
is dash). It says which configuration file dhcpd reads, which account it drops
to, and whether it reads the configuration at all, from the text of
``/etc/default/isc-dhcp-server``:

- ``isc-dhcp-server.service`` has ``ConditionPathExists=/etc/default/isc-dhcp-server``
  and ``EnvironmentFile=/etc/default/isc-dhcp-server``. Without that file the
  unit is skipped and dhcpd never starts. Its ``ExecStart`` is::

      /bin/sh -ec 'CONFIG_FILE=/etc/dhcp/dhcpd.conf;
        if [ -f /etc/ltsp/dhcpd.conf ]; then CONFIG_FILE=/etc/ltsp/dhcpd.conf; fi; ...
        exec dhcpd -user dhcpd -group dhcpd -f -4 -pf /run/dhcp-server/dhcpd.pid
                   -cf $CONFIG_FILE $INTERFACESv4'

  ``isc-dhcp-server6.service`` is the same with ``-6``, ``dhcpd6.conf``,
  ``/run/dhcp-server6/dhcpd6.pid`` and ``$INTERFACESv6``. systemd leaves the
  braceless ``$INTERFACESv4`` inside the quoted argument to the shell. dash then
  splits the unquoted value on space, tab and newline (dash does not import
  ``IFS`` from the environment) and applies pathname expansion.
- The words of ``INTERFACESv4`` therefore come **after** the unit's own
  arguments, and dhcpd's argument loop (``server/dhcpd.c`` ``main``) lets a
  later ``-user``, ``-group`` or ``-cf`` replace the earlier one. A word such
  as ``-user root`` keeps dhcpd running as root, ``-cf /path`` selects another
  configuration, and ``-t``/``-T`` turn the start into a configuration test
  that still runs global-scope ``execute()`` as root (``postconf_initialization``
  runs before the test exits).
- dhcpd stops before it reads the configuration, so no ``execute()`` runs,
  when any argument is ``--version``, ``--help`` or ``-h`` (a first pass over
  every argument), on an unknown ``-`` option or a missing option value, on
  ``-6`` after the unit's ``-4`` (or ``-4`` after ``-6``), on an interface name
  of 16 or more bytes, and when the ``-user`` or ``-group`` name does not
  exist. ``-4o6`` is unknown in this build (no ``DHCP4o6``). ``-play`` replays
  a trace instead of serving and is not modelled.
- ``-chroot`` takes effect after ``postconf_initialization``: the global-scope
  startup run is unchanged, but per-packet program paths resolve inside the
  chroot. ``PATH`` in the defaults file selects which ``dhcpd``, ``touch``,
  ``chown`` and ``chmod`` the root shell runs, and ``LD_*`` loader variables
  reach the root process and its ``execute()`` children; both are blocking
  gaps. ``EnvironmentFile=`` exports **every** assignment to dhcpd and so to
  every ``execute()`` child (``execvp`` keeps ``environ``). Interpreter and
  loader variables such as ``BASH_ENV``, ``PERL5OPT`` or ``GCONV_PATH`` make
  those root children run code the configuration does not name, so the
  contract fails closed: any variable outside ``INERT_VARIABLES`` is a
  blocking ``environment_variable_set`` gap. ``INERT_VARIABLES`` holds the two
  interface variables, ``OPTIONS`` and the ``DHCPDv*_CONF``/``DHCPDv*_PID``
  names, which only the SysV init script reads (dhcpd itself reads
  ``PATH_DHCPD_*``, not these).

The defaults file is parsed conservatively, as systemd reads plain
``NAME=value`` lines: ``#`` and ``;`` comments, the last assignment wins, a
whole-value single or double quote pair is removed. A backslash, ``$``, a
quote inside the value, a continuation line or any other line makes the file
unparsed (a blocking gap) instead of guessed.

``assess_rpm_command_line`` handles a captured direct ExecStart argument list
ending in ``$DHCPDARGS`` and plain assignments from /etc/sysconfig/dhcpd.
It does not infer an RPM unit from the host distribution.

Not modelled: unit drop-ins and overrides, the SysV script and whether the named
accounts exist. Native runs of dhcpd 4.4.3-P1 under the unit's exact shell
command are quoted in ``tests/test_dhcpd_command_line.py``.

This module performs no I/O, runs nothing and authorizes nothing; ``origin``
is always ``not_assessed``.
"""
from __future__ import annotations

import re
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('isc-dhcp-server 4.4.3-P1-4ubuntu2', 'systemd 255', 'dash 0.5.12')
DEFAULTS_PATH = '/etc/default/isc-dhcp-server'
LTSP_CONFIG = {4: '/etc/ltsp/dhcpd.conf', 6: '/etc/ltsp/dhcpd6.conf'}
DEFAULT_CONFIG = {4: '/etc/dhcp/dhcpd.conf', 6: '/etc/dhcp/dhcpd6.conf'}
UNIT = {4: 'isc-dhcp-server.service', 6: 'isc-dhcp-server6.service'}
VARIABLE = {4: 'INTERFACESv4', 6: 'INTERFACESv6'}
PID_FILE = {4: '/run/dhcp-server/dhcpd.pid', 6: '/run/dhcp-server6/dhcpd6.pid'}
FILE_STATES = ('regular', 'absent', 'unreadable', 'not_regular', 'unknown')
MAX_TEXT = 65536   # bytes of UTF-8 text
MAX_WORDS = 256
IFNAMSIZ = 16
SPLIT = re.compile(r'[ \t\n]+')
GLOB = frozenset('*?[')
_ASSIGN = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=(.*)')
# Options from the second argument loop of server/dhcpd.c main() in this build
# (PARANOIA and TRACING on, DHCP4o6 off).
WITH_VALUE = frozenset({'-p', '-s', '-user', '-group', '-chroot', '-cf', '-lf', '-pf', '-tf', '-play'})
FLAGS = frozenset({'-f', '-d', '-t', '-T', '-q', '-4', '-6', '--no-pid'})
EARLY_EXIT = frozenset({'--version', '--help', '-h'})
BLOCKING = frozenset({
    'rpm_unit_unsupported', 'rpm_config_unknown', 'rpm_account_unknown', 'rpm_arguments_unsupported',
    'defaults_not_observed', 'defaults_state_unknown', 'defaults_unreadable', 'defaults_unparsed',
    'defaults_over_limit', 'ltsp_config_not_observed', 'pathname_expansion', 'too_many_words',
    'path_variable_set', 'loader_variable_set', 'environment_variable_set', 'trace_playback', 'chroot',
})
# Assignments that reach dhcpd's environment but that neither dhcpd nor a
# program it starts interprets. Everything else fails closed.
INERT_VARIABLES = frozenset({
    'INTERFACESv4', 'INTERFACESv6', 'OPTIONS', 'DHCPDv4_CONF', 'DHCPDv6_CONF', 'DHCPDv4_PID', 'DHCPDv6_PID',
})
NOT_MODELLED = (
    'unit drop-ins and overrides', 'RPM-family dhcpd.service and /etc/sysconfig/dhcpd',
    'the SysV init script', 'whether the -user and -group accounts exist',
)


def _gap(gaps: list[dict[str, Any]], code: str, detail: str = '') -> None:
    gaps.append({'code': code, 'detail': detail[:300], 'blocking': code in BLOCKING})


def _value(raw: str) -> str | None:
    """The value of one plain assignment, or ``None`` when it is not safely parseable here."""
    # EnvironmentFile trims space, tab and carriage return. Other whitespace is data.
    value = raw.strip(' \t\r')
    if '\\' in value or '$' in value:
        return None
    if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
        inner = value[1:-1]
        return None if '"' in inner or "'" in inner else inner
    return None if '"' in value or "'" in value else value


def _over_limit(text: str) -> bool:
    return len(text.encode('utf-8', 'surrogatepass')) > MAX_TEXT


def parse_defaults(text: str) -> dict[str, str] | None:
    """Return the defaults file's assignments (last one wins), or ``None`` when it is not parsed."""
    if _over_limit(text) or '\x00' in text or re.search(r'[\ud800-\udfff]', text):
        return None
    values: dict[str, str] = {}
    for line in text.split('\n'):
        stripped = line.strip(' \t\r')
        if not stripped or stripped[0] in '#;':
            continue
        if stripped.endswith('\\'):
            return None
        match = _ASSIGN.fullmatch(stripped)
        if match is None:
            return None
        value = _value(match.group(2))
        if value is None:
            return None
        values[match.group(1)] = value
    return values


def parse_arguments(argv: list[str], family: int) -> dict[str, Any]:
    """Apply both argument loops of dhcpd's ``main`` to a full argv (``argv[0]`` is the program)."""
    out: dict[str, Any] = {'stops_before_config': None, 'stop_detail': '', 'user': None, 'group': None,
                           'config_file': None, 'config_test': False, 'chroot': None, 'trace_playback': False,
                           'interfaces': [], 'family': None}
    args = argv[1:]
    for word in args:
        if word in EARLY_EXIT:
            out.update(stops_before_config='version_or_help', stop_detail=word)
            return out
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if word in WITH_VALUE:
            if index >= len(args):
                out.update(stops_before_config='missing_option_value', stop_detail=word)
                return out
            value = args[index]
            index += 1
            key = {'-user': 'user', '-group': 'group', '-cf': 'config_file', '-chroot': 'chroot'}.get(word)
            if key:
                out[key] = value
            elif word == '-play':
                out['trace_playback'] = True
        elif word in FLAGS:
            if word in ('-t', '-T'):
                out['config_test'] = True
            elif word in ('-4', '-6'):
                wanted = 4 if word == '-4' else 6
                if out['family'] not in (None, wanted):
                    out.update(stops_before_config='both_address_families', stop_detail=word)
                    return out
                out['family'] = wanted
        elif word.startswith('-'):
            out.update(stops_before_config='unknown_option', stop_detail=word)
            return out
        elif len(word.encode('utf-8', 'surrogatepass')) >= IFNAMSIZ:
            out.update(stops_before_config='interface_name_too_long', stop_detail=word)
            return out
        else:
            out['interfaces'].append(word)
    if out['family'] is None:
        out['family'] = family
    return out


def assess_command_line(defaults: dict[str, Any] | None, *, ltsp_config: dict[str, Any] | None = None,
                        family: int = 4) -> dict[str, Any]:
    """Return the command line the packaged unit starts dhcpd with, and what it changes.

    ``defaults`` is the observation of ``/etc/default/isc-dhcp-server``:
    ``{'state': one of FILE_STATES, 'text': str}`` (``text`` for ``regular``),
    or ``None`` when it was not observed. ``ltsp_config`` is the observation of
    ``/etc/ltsp/dhcpd.conf`` (``dhcpd6.conf`` for ``family=6``) as
    ``{'state': ...}``, where ``regular`` means ``[ -f ]`` is true.
    """
    if family not in (4, 6):
        raise ValueError('family must be 4 or 6')
    gaps: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': list(SOURCE_VERSIONS), 'unit': UNIT[family],
        'defaults_path': DEFAULTS_PATH, 'unit_starts': None, 'reads_config': None, 'serves_packets': None,
        'stop_reason': None, 'stop_detail': '', 'argv': None, 'config_path': None, 'process_user': None,
        'config_test': False, 'interfaces': [], 'chroot': None, 'variables': [], 'ignored_variables': [],
        'gaps': gaps, 'complete': False, 'not_modelled': list(NOT_MODELLED), 'origin': 'not_assessed',
        'authorizes_response': False,
    }
    state = defaults.get('state') if isinstance(defaults, dict) else None
    if defaults is None:
        _gap(gaps, 'defaults_not_observed', DEFAULTS_PATH)
        return result
    if state not in FILE_STATES or state == 'unknown':
        _gap(gaps, 'defaults_state_unknown', DEFAULTS_PATH)
        return result
    if state in ('absent', 'not_regular'):
        # ConditionPathExists= is true for any existing path; a non-regular one fails EnvironmentFile=.
        result.update(unit_starts=False, reads_config=False, serves_packets=False,
                      stop_reason='defaults_absent' if state == 'absent' else 'defaults_not_regular',
                      complete=True)
        return result
    if state == 'unreadable':
        _gap(gaps, 'defaults_unreadable', DEFAULTS_PATH)
        return result
    text = defaults.get('text')
    if not isinstance(text, str):
        _gap(gaps, 'defaults_unparsed', 'The defaults text is missing.')
        return result
    if _over_limit(text):
        _gap(gaps, 'defaults_over_limit', DEFAULTS_PATH)
        return result
    values = parse_defaults(text)
    if values is None:
        _gap(gaps, 'defaults_unparsed', 'A line is not a plain NAME=value assignment this contract reads.')
        return result
    result['unit_starts'] = True
    variable = VARIABLE[family]
    result['variables'] = sorted(values)
    result['ignored_variables'] = sorted(n for n in values if n != variable and n in INERT_VARIABLES)
    if 'PATH' in values:
        _gap(gaps, 'path_variable_set', 'PATH selects which dhcpd, touch, chown and chmod the root shell runs.')
    loader = sorted(n for n in values if n.startswith('LD_'))
    if loader:
        _gap(gaps, 'loader_variable_set', ', '.join(loader))
    other = sorted(n for n in values if n not in INERT_VARIABLES and n != 'PATH' and not n.startswith('LD_'))
    if other:
        _gap(gaps, 'environment_variable_set',
             'EnvironmentFile= exports these to dhcpd and its root execute() children: ' + ', '.join(other))
    ltsp_state = ltsp_config.get('state') if isinstance(ltsp_config, dict) else None
    if ltsp_state == 'regular':
        config = LTSP_CONFIG[family]
    elif ltsp_state in ('absent', 'not_regular'):
        config = DEFAULT_CONFIG[family]
    else:
        config = DEFAULT_CONFIG[family]
        _gap(gaps, 'ltsp_config_not_observed', LTSP_CONFIG[family])
    raw = values.get(variable, '')
    words = [w for w in SPLIT.split(raw) if w]
    if any(GLOB & set(w) for w in words):
        _gap(gaps, 'pathname_expansion', variable + ' has a word the shell expands against the file system.')
        return _finish(result)
    if len(words) > MAX_WORDS:
        _gap(gaps, 'too_many_words', variable)
        return _finish(result)
    argv = ['dhcpd', '-user', 'dhcpd', '-group', 'dhcpd', '-f', f'-{family}', '-pf', PID_FILE[family],
            '-cf', config, *words]
    result['argv'] = argv
    parsed = parse_arguments(argv, family)
    if parsed['stops_before_config']:
        result.update(reads_config=False, serves_packets=False, stop_reason=parsed['stops_before_config'],
                      stop_detail=parsed['stop_detail'][:300])
        return _finish(result)
    if parsed['trace_playback']:
        _gap(gaps, 'trace_playback', '-play replays a trace file instead of serving.')
        return _finish(result)
    path = parsed['config_file']
    result['config_path'] = path if path.startswith('/') else '/' + path
    result['process_user'] = {'user': parsed['user'], 'group': parsed['group'], 'source': 'packaged_unit_and_defaults',
                              'runs_only_if_accounts_exist': True}
    result.update(reads_config=True, serves_packets=not parsed['config_test'], config_test=parsed['config_test'],
                  interfaces=parsed['interfaces'][:64], chroot=parsed['chroot'])
    if parsed['chroot'] is not None:
        _gap(gaps, 'chroot', 'Per-packet program paths resolve inside ' + parsed['chroot'] + '.')
    return _finish(result)


def _finish(result: dict[str, Any]) -> dict[str, Any]:
    result['gaps'] = result['gaps'][:64]
    result['complete'] = not any(g['blocking'] for g in result['gaps'])
    return result


def assess_rpm_command_line(unit_argv: list[str], sysconfig: dict[str, Any] | None, *,
                            family: int = 4) -> dict[str, Any]:
    """Interpret an observed, direct RPM service invocation with a final $DHCPDARGS.

    Input is tokenized unit metadata before expansion. No shell, globbing, file reads
    or assumptions about a missing EnvironmentFile. This uses the existing dhcpd
    argument model and does not imply the unit started or owns the selected file.
    """
    if family not in (4, 6):
        raise ValueError('family must be 4 or 6')
    service = 'dhcpd6' if family == 6 else 'dhcpd'
    gaps: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'unit': service + '.service', 'defaults_path': '/etc/sysconfig/' + service,
        'argv': None, 'config_path': None, 'process_user': None, 'reads_config': None, 'config_test': None,
        'stop_reason': None, 'interfaces': [], 'gaps': gaps, 'complete': False,
        'origin': 'not_assessed', 'authorizes_response': False,
    }

    def unknown(code: str) -> dict[str, Any]:
        _gap(gaps, code)
        return result

    if (not isinstance(unit_argv, list) or not 2 <= len(unit_argv) <= MAX_WORDS
            or unit_argv[0] != '/usr/sbin/dhcpd' or unit_argv[-1] != '$DHCPDARGS'
            or any(not isinstance(arg, str) or not arg or len(arg) > 4096
                   or not re.fullmatch(r'[A-Za-z0-9_./:@+-]+', arg) for arg in unit_argv[:-1])
            or sum(map(len, unit_argv)) > MAX_TEXT):
        return unknown('rpm_unit_unsupported')
    if not isinstance(sysconfig, dict):
        return unknown('defaults_not_observed')
    if sysconfig.get('state') != 'regular':
        return unknown('defaults_unreadable' if sysconfig.get('state') == 'unreadable' else 'defaults_state_unknown')
    text = sysconfig.get('text')
    if not isinstance(text, str):
        return unknown('defaults_unparsed')
    if _over_limit(text):
        return unknown('defaults_over_limit')
    values = parse_defaults(text)
    if values is None:
        return unknown('defaults_unparsed')
    if values.keys() - {'DHCPDARGS'}:
        return unknown('environment_variable_set')
    raw = values.get('DHCPDARGS', '')
    if not re.fullmatch(r'[A-Za-z0-9_./:@+ \t-]*', raw):
        return unknown('rpm_arguments_unsupported')
    argv = [*unit_argv[:-1], *raw.split()]
    if len(argv) > MAX_WORDS:
        return unknown('too_many_words')
    # The binary defaults to IPv4 even when invoked by dhcpd6.service.
    parsed = parse_arguments(argv, 4)
    if parsed['stops_before_config'] or parsed['family'] != family:
        return unknown('rpm_arguments_unsupported')
    if parsed['trace_playback']:
        return unknown('trace_playback')
    if parsed['chroot'] is not None:
        return unknown('chroot')
    if not (parsed['config_file'] or '').startswith('/'):
        return unknown('rpm_config_unknown')
    if not parsed['user'] or not parsed['group']:
        return unknown('rpm_account_unknown')
    result.update(argv=argv, config_path=parsed['config_file'], reads_config=True, config_test=parsed['config_test'],
                  process_user={'user': parsed['user'], 'group': parsed['group'], 'source': 'unit_and_sysconfig',
                                'runs_only_if_accounts_exist': True}, interfaces=parsed['interfaces'])
    return _finish(result)
