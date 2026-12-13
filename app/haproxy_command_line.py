"""Pure HAProxy command-line contract, increment 7 of #1555 (roadmap F slice).

``app/haproxy_programs.py`` says which programs, external checks and Lua
files a configuration makes HAProxy run, and Startup Files evaluates
``/etc/haproxy/haproxy.cfg`` (and, on the RPM family, ``/etc/haproxy/conf.d``)
with it. This module says which configuration files the packaged unit
actually starts haproxy with, from the text of the unit environment files
``/etc/default/haproxy`` and ``/etc/sysconfig/haproxy``, so a changed ``-f``
or an option that stops the start is visible instead of silently assumed.

Packaged units (``[Service]`` sections, verbatim apart from unrelated lines):

- Debian/Ubuntu (``haproxy 2.8.30-0ubuntu0.24.04.2``, Ubuntu 24.04)::

      EnvironmentFile=-/etc/default/haproxy
      EnvironmentFile=-/etc/sysconfig/haproxy
      Environment="CONFIG=/etc/haproxy/haproxy.cfg" "PIDFILE=/run/haproxy.pid" "EXTRAOPTS=-S /run/haproxy-master.sock"
      ExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -p $PIDFILE $EXTRAOPTS

- RPM family (CentOS Stream 9 ``haproxy.service``)::

      EnvironmentFile=-/etc/sysconfig/haproxy
      Environment="CONFIG=/etc/haproxy/haproxy.cfg" "PIDFILE=/run/haproxy.pid" "CFGDIR=/etc/haproxy/conf.d"
      ExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -f $CFGDIR -p $PIDFILE $OPTIONS

systemd semantics applied (systemd.exec(5), systemd.service(5), systemd 255):

- Assignments from ``EnvironmentFile=`` override ``Environment=`` whatever
  their order in the unit, and the files are read in the order listed, so on
  Debian a value in ``/etc/sysconfig/haproxy`` wins over ``/etc/default/haproxy``.
  The ``-`` prefix makes a missing file harmless; any other read failure fails
  the start, so an unobserved, unreadable or non-regular file is a blocking gap.
- ``$NAME`` as a separate ``ExecStart`` word becomes the value split at
  whitespace, zero or more words; an unset or empty variable vanishes. So an
  empty ``CONFIG`` makes ``-f`` take the next word (``-p``) as its file.
- Every assignment is exported to haproxy, and haproxy keeps its environment
  for the master and the configuration's ``${VAR}`` expansion. A variable outside
  ``INERT_VARIABLES`` (for example ``LD_PRELOAD`` or ``LUA_INIT``, which make
  the root process run code no configuration names) is a blocking
  ``environment_variable_set`` gap, as in ``app/dhcpd_command_line``.

The environment files are parsed with ``dhcpd_command_line.parse_defaults``:
plain ``NAME=value`` lines, ``#``/``;`` comments, the last assignment wins, a
whole-value quote pair is removed. A backslash, ``$``, an inner quote, a
continuation line or any other line makes the file unparsed (a blocking gap)
instead of guessed. A value holding a control character is refused the same way.

HAProxy argument loop (``src/haproxy.c`` ``init_args``, v2.8.0 source; Ubuntu
ships 2.8.30): arguments are taken in order. ``-f <path>`` appends to the
configuration list (a file or a directory); ``--`` makes every later argument a
configuration path; ``-C <dir>`` changes directory before any file is loaded,
so relative paths resolve against it (the unit's working directory is ``/``);
``-c`` checks the configuration and exits, so program sections and external
checks never start but ``lua-load`` code still runs while parsing; ``-v``/``-vv``
print the version and exit; a word that does not start with ``-``, or an option
missing its value, prints the usage and exits, as does an empty configuration
list (``init``). These exits happen before any
configuration is read. This contract models only the options below exactly
(``FLAGS``, ``WITH_VALUE``) and stops with a blocking ``option_not_modelled``
gap at anything else, because HAProxy matches many options by their first
letters (``-fanything`` is ``-f``) and ``-dM``, ``-dK``, ``-cc`` and ``-sf`` change
what runs.

The result is compared with what Startup Files evaluates: ``haproxy.cfg`` on
Debian, ``haproxy.cfg`` then ``conf.d`` on the RPM family. A different list is a
blocking ``config_files_changed`` gap naming the files. No I/O, no execution,
``authorizes_response`` is always false.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any

from .dhcpd_command_line import parse_defaults

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('haproxy 2.8.30-0ubuntu0.24.04.2 (Ubuntu 24.04 unit)', 'haproxy.service (CentOS Stream 9)',
                   'haproxy v2.8.0 src/haproxy.c init_args', 'systemd 255')
FAMILIES = ('debian', 'rpm')
DEFAULTS_PATH = '/etc/default/haproxy'
SYSCONFIG_PATH = '/etc/sysconfig/haproxy'
HAPROXY_CONF = '/etc/haproxy/haproxy.cfg'
CONF_D = '/etc/haproxy/conf.d'
# Environment files in the order the unit reads them; later files override earlier ones.
ENVIRONMENT_FILES = {'debian': (DEFAULTS_PATH, SYSCONFIG_PATH), 'rpm': (SYSCONFIG_PATH,)}
# Environment= values of the packaged unit, overridden by any EnvironmentFile= assignment.
UNIT_ENVIRONMENT = {
    'debian': {'CONFIG': HAPROXY_CONF, 'PIDFILE': '/run/haproxy.pid', 'EXTRAOPTS': '-S /run/haproxy-master.sock'},
    'rpm': {'CONFIG': HAPROXY_CONF, 'PIDFILE': '/run/haproxy.pid', 'CFGDIR': CONF_D},
}
# ExecStart words; a ('$', NAME) word is replaced by NAME's value split at whitespace.
EXEC_START = {
    'debian': ('/usr/sbin/haproxy', '-Ws', '-f', ('$', 'CONFIG'), '-p', ('$', 'PIDFILE'), ('$', 'EXTRAOPTS')),
    'rpm': ('/usr/sbin/haproxy', '-Ws', '-f', ('$', 'CONFIG'), '-f', ('$', 'CFGDIR'), '-p', ('$', 'PIDFILE'),
            ('$', 'OPTIONS')),
}
# What Startup Files evaluates for each family (app/startup_inventory.haproxy_view).
EVALUATED_CONFIG = {'debian': (HAPROXY_CONF,), 'rpm': (HAPROXY_CONF, CONF_D)}
FILE_STATES = ('regular', 'absent', 'unreadable', 'not_regular', 'unknown')
INERT_VARIABLES = frozenset({'CONFIG', 'PIDFILE', 'EXTRAOPTS', 'OPTIONS', 'CFGDIR'})
MAX_WORDS = 256
WORKING_DIRECTORY = '/'
SPLIT = re.compile(r'[ \t\n\r]+')
_CONTROL = re.compile(r'[\x00-\x08\x0a-\x1f\x7f]')
# Options matched exactly. WITH_VALUE consumes the next word; -C and -f are recorded.
FLAGS = frozenset({'-Ws', '-W', '-D', '-q', '-V', '-c', '-d', '-db', '-dD', '-dW', '-de', '-dp', '-dS', '-dG', '-dR',
                   '-dF', '-dV', '-dr'})
WITH_VALUE = frozenset({'-f', '-C', '-p', '-S', '-x', '-L', '-n', '-N', '-m'})
VERSION = frozenset({'-v', '-vv'})
BLOCKING = frozenset({
    'environment_file_unobserved', 'environment_file_unparsed', 'environment_variable_set', 'word_limit',
    'option_not_modelled', 'stops_before_config', 'config_check_only', 'config_files_changed',
    'working_directory_changed', 'family_unknown',
})
NOT_MODELLED = (
    'unit drop-ins and overrides, and units other than the packaged haproxy.service',
    'the ExecStartPre and ExecReload configuration checks, which load the same files with -c',
    'the SysV init script', '${VAR} references in the configuration to values these files set',
)


def _gap(gaps: list[dict[str, Any]], code: str, detail: str = '') -> None:
    gaps.append({'code': code, 'detail': detail[:300], 'blocking': code in BLOCKING})


def parse_environment_file(text: str) -> dict[str, str] | None:
    """The file's assignments (last one wins), or ``None`` when it is not parsed exactly."""
    values = parse_defaults(text)
    if values is None or any(_CONTROL.search(v) for v in values.values()):
        return None
    return values


def environment(family: str, files: dict[str, dict[str, Any] | None], unit=None) -> tuple[dict[str, str], list[str],
                                                                              list[dict[str, Any]]]:
    """Apply ``Environment=`` and then each ``EnvironmentFile=`` in unit order.

    ``files`` maps each path in ``ENVIRONMENT_FILES[family]`` to ``{'state': ..., 'text': ...}`` or ``None``
    (not observed). Returns the effective variables, the files that set any, and gaps.
    """
    values = dict(unit['environment'] if unit else UNIT_ENVIRONMENT[family])
    gaps: list[dict[str, Any]] = []
    applied: list[str] = []
    for path in (unit['files'] if unit else ENVIRONMENT_FILES[family]):
        observed = files.get(path)
        state = observed.get('state') if isinstance(observed, dict) else None
        if state == 'absent':
            continue
        if state != 'regular' or not isinstance(observed.get('text'), str):
            _gap(gaps, 'environment_file_unobserved',
                 f'{path} was {state or "not observed"}; systemd reads it before starting haproxy.')
            continue
        parsed = parse_environment_file(observed['text'])
        if parsed is None:
            _gap(gaps, 'environment_file_unparsed', f'{path} has a line this contract does not parse exactly.')
            continue
        if parsed:
            applied.append(path)
        for name in sorted(set(parsed) - INERT_VARIABLES):
            _gap(gaps, 'environment_variable_set',
                 f'{path} sets {name}, which is exported to haproxy running as root.')
        values.update(parsed)
    return values, applied, gaps


def expand(family: str, values: dict[str, str]) -> list[str]:
    """The ExecStart argv after systemd's ``$NAME`` word splitting."""
    argv: list[str] = []
    for word in EXEC_START[family]:
        if isinstance(word, tuple):
            argv.extend(w for w in SPLIT.split(values.get(word[1], '')) if w)
        else:
            argv.append(word)
    return argv


def parse_arguments(argv: list[str]) -> dict[str, Any]:
    """Apply HAProxy's ``init_args`` loop to a full argv (``argv[0]`` is the program)."""
    out: dict[str, Any] = {'config_paths': [], 'change_dir': None, 'check_only': False, 'stops_before_config': None,
                           'stop_detail': '', 'not_modelled': None}
    args = argv[1:]
    index = 0
    while index < len(args):
        word = args[index]
        index += 1
        if not word.startswith('-'):
            out.update(stops_before_config='usage', stop_detail=word)
            return out
        if word in VERSION:
            out.update(stops_before_config='version', stop_detail=word)
            return out
        if word == '--':
            out['config_paths'].extend(args[index:])
            return out
        if word in FLAGS:
            if word == '-c':
                out['check_only'] = True
            continue
        if word in WITH_VALUE:
            if index >= len(args):
                out.update(stops_before_config='usage', stop_detail=word)
                return out
            value = args[index]
            index += 1
            if word == '-f':
                out['config_paths'].append(value)
            elif word == '-C':
                out['change_dir'] = value
            continue
        out['not_modelled'] = word
        return out
    if not out['config_paths']:
        # init(): an empty cfg_cfgfiles list prints the usage and exits.
        out.update(stops_before_config='usage', stop_detail='no -f')
    return out


def _resolve(path: str, change_dir: str | None) -> str:
    base = posixpath.join(WORKING_DIRECTORY, change_dir) if change_dir else WORKING_DIRECTORY
    return posixpath.normpath(posixpath.join(base, path)) if not path.startswith('/') else path


def assess(family: str | None, files: dict[str, dict[str, Any] | None], *, unit=None) -> dict[str, Any]:
    """Return the packaged unit's haproxy command line for ``family`` and what it changes."""
    gaps: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'source_versions': list(SOURCE_VERSIONS), 'family': family,
        'argv': [], 'environment_files': [], 'config_paths': [], 'config_files': [], 'change_dir': None,
        'check_only': False, 'stops_before_config': None, 'evaluated_config': [], 'matches_evaluated': False,
        'gaps': gaps, 'not_modelled': list(NOT_MODELLED), 'authorizes_response': False, 'complete': False,
    }
    if family not in FAMILIES:
        _gap(gaps, 'family_unknown', 'The packaged unit differs by distribution family, which is not known.')
        return result
    values, applied, env_gaps = environment(family, files, unit)
    gaps.extend(env_gaps)
    if unit:
        argv = []
        for token in unit['argv']:
            if token.startswith('$'):
                argv.extend(values.get(token[1:], '').split())
            else:
                argv.append(token)
        result['not_modelled'] = list(NOT_MODELLED[1:])
    else:
        argv = expand(family, values)
    result.update(argv=argv[:MAX_WORDS], environment_files=applied,
                  evaluated_config=list(EVALUATED_CONFIG[family]))
    if len(argv) > MAX_WORDS:
        _gap(gaps, 'word_limit', f'The command line has more than {MAX_WORDS} words.')
        return _finish(result)
    parsed = parse_arguments(argv)
    paths = parsed['config_paths']
    result.update(config_paths=paths, change_dir=parsed['change_dir'], check_only=parsed['check_only'],
                  stops_before_config=parsed['stops_before_config'],
                  config_files=[_resolve(p, parsed['change_dir']) for p in paths])
    if parsed['not_modelled'] is not None:
        _gap(gaps, 'option_not_modelled',
             f'haproxy option {parsed["not_modelled"]} is not modelled; the files it loads are not known.')
        return _finish(result)
    if parsed['stops_before_config']:
        _gap(gaps, 'stops_before_config',
             f'haproxy exits at {parsed["stop_detail"]!r} ({parsed["stops_before_config"]}) before reading any '
             'configuration, so nothing it names runs; the service does not start.')
        return _finish(result)
    if parsed['check_only']:
        _gap(gaps, 'config_check_only', '-c only checks the configuration: program sections and external checks '
             'do not start, but lua-load code still runs as root while it is parsed.')
    if parsed['change_dir'] is not None:
        _gap(gaps, 'working_directory_changed',
             f'-C {parsed["change_dir"]} changes the directory relative paths in the configuration resolve against.')
    result['matches_evaluated'] = tuple(result['config_files']) == EVALUATED_CONFIG[family]
    if not result['matches_evaluated']:
        loaded = ', '.join(result['config_files']) or 'no file'
        _gap(gaps, 'config_files_changed',
             f'haproxy loads {loaded}; Startup Files evaluates {", ".join(EVALUATED_CONFIG[family])}.')
    return _finish(result)


def _finish(result: dict[str, Any]) -> dict[str, Any]:
    result['complete'] = not any(g['blocking'] for g in result['gaps'])
    return result
