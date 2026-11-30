"""Pure mcelog trigger contract (roadmap F slice, #1927).

Takes ``/etc/mcelog/mcelog.conf`` text and the arguments ``mcelog`` is started
with, and says which trigger programs mcelog runs when a machine-check error
threshold is crossed, with which argv, from which working directory, as which
account, and where coverage is missing. It never runs anything and never reads a
trigger's contents.

Semantics come from mcelog source (``config.c``, ``trigger.c``, ``memdb.c``,
``page.c``, ``yellow.c``, ``bus.c``, ``unknown.c``, ``mcelog.c``) and its
``mcelog.service`` (``ExecStart=/usr/sbin/mcelog --daemon --foreground``):

* ``parse_config_file`` reads lines with ``getline``; C string functions stop
  at a NUL byte. ``#`` truncates the line anywhere, including inside a value.
  The rest is stripped of C-locale white space. A line starting with ``[`` is a
  header: it needs a ``]`` with only white space after it, and the name between
  them is kept verbatim. Otherwise a line containing ``=`` is an option: name
  and value are both stripped, and an option before any header belongs to a
  ``global`` header. Any other non-blank line, or a malformed header, is a fatal
  parse error and mcelog exits without running anything.
* ``config_string(section, name)`` walks every header with that exact name in
  file order and returns the first matching option, so the first assignment
  wins even across repeated sections. When no ``[section]`` has it, the lookup
  falls back to ``global``.
* ``config_file`` scans the arguments before ``--`` for the first one starting
  with ``--conf``: exactly ``--conf=path`` takes the text after ``=``; any
  other match, ``--config-file=path`` included, takes the next argument (or,
  as the last argument, prints usage and keeps the default file). A missing default file is ignored; a
  missing named file is fatal. ``daemon = <bool>`` in the global section turns
  on daemon mode just like ``--daemon``. The ``getopt_long`` option loop also
  stops at ``--``; what follows is an operand (the log file), never an option.
* ``general_setup`` runs in every mode: ``trigger_setup`` reads
  ``[trigger] directory`` and ``children-max``, then the cache, bus, IOMCA and
  unknown-error triggers are checked. Only daemon mode configures the DIMM and
  socket memory triggers (``prefill_memdb`` -> ``memdb_config``) and the page
  triggers (``page_setup``), then drops to ``run-credentials-user`` and
  ``run-credentials-group`` (global section only; ``*`` keeps root, and an
  unknown name is logged and keeps root). Triggers run as that account.
* ``trigger_check`` tests ``access(directory + "/" + value, R_OK|X_OK)`` when a
  directory is set, else ``access(value)``; a failure is fatal. ``run_trigger``
  forks, ``chdir``s to the directory (skipping the trigger when that fails) and
  calls ``execve(value, argv, env)`` without a ``PATH`` search. An absolute
  trigger is therefore checked at ``directory//value`` but runs ``value``.
* argv is ``[trigger]``, except the page pre/post soft-offline triggers, which
  get ``[trigger, "<page address>"]``. The environment is replaced by a fixed
  set of error variables plus ``PATH``.

It performs no I/O and never authorizes a response action.
"""
from __future__ import annotations

from typing import Any

CONTRACT_VERSION = 1
REFERENCE = {
    'mcelog': 'mcelog config.c, trigger.c, memdb.c, page.c, yellow.c, bus.c, unknown.c, mcelog.c',
    'service': 'mcelog.service ExecStart=/usr/sbin/mcelog --daemon --foreground',
}
CONFIG_PATH = '/etc/mcelog/mcelog.conf'
PACKAGED_ARGUMENTS = ('--daemon', '--foreground')
MAX_CONFIG_BYTES = 1 << 20
MAX_GAPS = 64
_WHITE = b' \t\n\v\f\r'
_TRUE = frozenset({b'yes', b'true', b'1', b'on'})
_FALSE = frozenset({b'no', b'false', b'0', b'off'})
# Options this contract models. Flags do not change which triggers run; the
# valued ones only name log and pid files. Anything else is a gap.
_FLAGS = frozenset({'--daemon', '--foreground', '--syslog', '--no-syslog', '--syslog-error', '--ignorenodev',
                    '--filter', '--no-filter', '--no-imc-log', '--dmi', '--no-dmi'})
_VALUED = frozenset({'--logfile', '--pidfile', '--config-file'})
CONFIG_STATES = ('read', 'absent', 'unreadable')
EVERY_MODE = 'every mode'
DAEMON_ONLY = 'daemon mode'
# (section, option, event, modes, condition)
TRIGGERS = (
    ('dimm', 'ce-error-trigger', 'Corrected memory errors on one DIMM cross ce-error-threshold.',
     DAEMON_ONLY, 'DIMM tracking is enabled (dimm-tracking-enabled, default: platform memory error support).'),
    ('dimm', 'uc-error-trigger', 'Uncorrected memory errors on one DIMM cross uc-error-threshold.',
     DAEMON_ONLY, 'DIMM tracking is enabled (dimm-tracking-enabled, default: platform memory error support).'),
    ('socket', 'mem-ce-error-trigger', 'Corrected memory errors on one socket cross mem-ce-error-threshold.',
     DAEMON_ONLY, 'Socket tracking is enabled (socket-tracking-enabled, default: platform memory error support).'),
    ('socket', 'mem-uc-error-trigger', 'Uncorrected memory errors on one socket cross mem-uc-error-threshold.',
     DAEMON_ONLY, 'Socket tracking is enabled (socket-tracking-enabled, default: platform memory error support).'),
    ('socket', 'bus-uc-threshold-trigger', 'A bus or interconnect error is decoded.', EVERY_MODE,
     'The CPU decoder reports a bus error.'),
    ('socket', 'iomca-threshold-trigger', 'An IO machine-check error is decoded.', EVERY_MODE,
     'The CPU decoder reports an IOMCA error.'),
    ('socket', 'unknown-threshold-trigger', 'A machine-check error mcelog cannot classify is decoded.', EVERY_MODE,
     'The CPU decoder reports an unknown error.'),
    ('cache', 'cache-threshold-trigger', 'A CPU cache reports a threshold (yellow) error.', EVERY_MODE,
     'The CPU decoder reports a cache threshold event.'),
    ('page', 'memory-ce-trigger', 'Corrected errors on one memory page cross memory-ce-threshold.',
     DAEMON_ONLY, 'Page accounting is active.'),
    ('page', 'memory-ce-counter-replacement-trigger',
     'Page error counters are replaced faster than memory-ce-counter-replacement-threshold.',
     DAEMON_ONLY, 'Page accounting is active.'),
    ('page', 'memory-pre-sync-soft-ce-trigger', 'Before mcelog soft-offlines a page over memory-ce-threshold.',
     DAEMON_ONLY, 'memory-ce-action is soft or soft-then-hard and the kernel supports soft offlining.'),
    ('page', 'memory-post-sync-soft-ce-trigger', 'After mcelog soft-offlines a page over memory-ce-threshold.',
     DAEMON_ONLY, 'memory-ce-action is soft or soft-then-hard and the kernel supports soft offlining.'),
)
_PAGE_ADDRESS_TRIGGERS = frozenset({'memory-pre-sync-soft-ce-trigger', 'memory-post-sync-soft-ce-trigger'})
BLOCKING = frozenset({
    'input_malformed', 'arguments_not_observed', 'arguments_unverified', 'config_path_overridden',
    'config_not_observed', 'config_unreadable', 'config_too_large', 'account_not_resolved',
    'relative_trigger_path', 'relative_trigger_directory', 'gaps_truncated',
})
UNOBSERVED = (
    'Trigger contents are not read, so what a trigger does is not assessed.',
    ('Whether mcelog is enabled, /dev/mcelog exists or the CPU is supported is not checked; triggers are '
     'reported as they would run if mcelog starts.'),
    ('File metadata is not read. mcelog exits at startup when a checked trigger path is not readable and '
     'executable by it.'),
    'Thresholds, booleans and numbers are not validated; an unparseable one makes mcelog exit at startup.',
    ('Whether a trigger actually runs depends on hardware errors, tracking support and the children-max limit at '
     'run time.'),
)
NOT_A_VERDICT = 'Configuration only. This is not a safety verdict and origin is not assessed.'
FATAL_REASONS = {
    'header_without_end': 'A header line has no closing "]", so mcelog exits with a parse error.',
    'header_trailing_text': 'A header line has text after "]", so mcelog exits with a parse error.',
    'line_not_field_nor_header': 'A non-blank line is neither a header nor an option, so mcelog exits.',
    'daemon_not_boolean': 'The global daemon option is not a boolean, so mcelog exits.',
    'missing_value': 'A valued option is the last argument, so getopt_long rejects it and mcelog exits.',
    'empty_trigger': 'An empty trigger with no trigger directory fails access(""), so mcelog exits.',
}


def _gap(gaps: list[dict[str, Any]], code: str, path: str | None = None, detail: str = '') -> None:
    if len(gaps) >= MAX_GAPS:
        if gaps[-1]['code'] != 'gaps_truncated':
            gaps[-1] = {'code': 'gaps_truncated', 'detail': f'Only the first {MAX_GAPS - 1} gaps are listed.'}
        return
    gap: dict[str, Any] = {'code': code}
    if path is not None:
        gap['path'] = path
    if detail:
        gap['detail'] = detail
    gaps.append(gap)


def _decode(raw: bytes) -> str:
    return raw.decode('utf-8', 'surrogateescape')


def parse_config(text: str) -> dict[str, Any]:
    """Return mcelog's header list, or the fatal parse error and line that stop it."""
    data = text.encode('utf-8', 'surrogateescape')
    headers: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    lines = data.split(b'\n')
    if lines and lines[-1] == b'':
        lines.pop()
    for number, raw in enumerate(lines, 1):
        line = raw.split(b'\0', 1)[0].split(b'#', 1)[0]
        stripped = line.strip(_WHITE)
        if stripped[:1] == b'[':
            end = stripped.find(b']')
            if end < 0:
                return {'headers': headers, 'fatal': 'header_without_end', 'line': number}
            if stripped[end + 1:].strip(_WHITE):
                return {'headers': headers, 'fatal': 'header_trailing_text', 'line': number}
            current = {'name': stripped[1:end], 'options': []}
            headers.append(current)
        elif b'=' in stripped:
            name, value = stripped.split(b'=', 1)
            if current is None:
                current = {'name': b'global', 'options': []}
                headers.append(current)
            current['options'].append((name.strip(_WHITE), value.strip(_WHITE), number))
        elif stripped:
            return {'headers': headers, 'fatal': 'line_not_field_nor_header', 'line': number}
    return {'headers': headers, 'fatal': None, 'line': None}


def lookup(headers: list[dict[str, Any]], section: str, name: str) -> dict[str, Any] | None:
    """config_string: first match in any [section] in file order, else in global."""
    wanted_section, wanted = section.encode(), name.encode()
    for header in headers:
        if header['name'] == wanted_section:
            for key, value, line in header['options']:
                if key == wanted:
                    return {'value': value, 'line': line, 'section': section}
    if section != 'global':
        return lookup(headers, 'global', name)
    return None


def parse_arguments(arguments: list[str]) -> dict[str, Any]:
    """Return the config path config_file picks, whether --daemon is given and unmodelled arguments."""
    config_path, missing = CONFIG_PATH, False
    for index, arg in enumerate(arguments):
        if arg == '--':
            break
        if arg.startswith('--conf'):
            if arg[6:7] == '=':
                config_path = arg[7:]
                break
            if index + 1 < len(arguments):
                # match_arg takes the next argument even for --config-file=path.
                config_path = arguments[index + 1]
                break
            # The last argument has no next one: usage is printed and the default file is kept.
    daemon, unverified, index = False, [], 0
    while index < len(arguments):
        arg = arguments[index]
        name = arg.split('=', 1)[0]
        if arg == '--':
            # getopt_long stops at the marker: what follows are operands, never options.
            unverified.extend(arguments[index:])
            break
        if arg in _FLAGS:
            daemon = daemon or arg == '--daemon'
        elif name in _VALUED:
            if '=' not in arg:
                if index + 1 >= len(arguments):
                    missing = True  # getopt_long rejects the missing value and mcelog exits.
                index += 1
        else:
            unverified.append(arg)
        index += 1
    return {'config_path': config_path, 'missing_config_argument': missing, 'daemon': daemon,
            'unverified': unverified}


def _paths(value: str, directory: str | None) -> tuple[str, str | None]:
    if directory is None:
        return value, value or None
    checked = f'{directory}/{value}'
    if directory == '' or value == '':
        return checked, None  # chdir("") or execve("") fails, so nothing runs.
    return checked, value if value.startswith('/') else checked


def evaluate(config: Any, arguments: Any) -> dict[str, Any]:
    """Report which triggers mcelog runs.

    ``config`` is ``{'state': 'read'|'absent'|'unreadable', 'text': str}`` for ``/etc/mcelog/mcelog.conf``.
    ``arguments`` is the argument list after the mcelog program name, or None when not observed.
    """
    gaps: list[dict[str, Any]] = []
    result: dict[str, Any] = {
        'contract_version': CONTRACT_VERSION, 'reference': REFERENCE, 'config_path': CONFIG_PATH,
        'starts': None, 'fatal': None, 'daemon_mode': None, 'runs_as': None, 'trigger_directory': None,
        'children_max': None, 'triggers': [], 'complete': False, 'gaps': gaps, 'unobserved': list(UNOBSERVED),
        'not_a_verdict': NOT_A_VERDICT,
    }
    if arguments is None:
        _gap(gaps, 'arguments_not_observed',
             detail='mcelog arguments were not observed; the packaged --daemon --foreground is assumed.')
        arguments = list(PACKAGED_ARGUMENTS)
    elif not isinstance(arguments, list) or not all(isinstance(a, str) for a in arguments):
        _gap(gaps, 'input_malformed', detail='arguments must be a list of strings.')
        return _finish(result)
    parsed_args = parse_arguments(arguments)
    if parsed_args['missing_config_argument']:
        return _fatal(result, 'missing_value', None)
    for arg in parsed_args['unverified']:
        _gap(gaps, 'arguments_unverified', detail=f'mcelog argument {arg!r} is not modelled by this contract.')
    if parsed_args['config_path'] != CONFIG_PATH:
        result['config_path'] = parsed_args['config_path']
        _gap(gaps, 'config_path_overridden', parsed_args['config_path'],
             'The arguments select another config file, so the observed default file is not the effective one.')
        return _finish(result)
    if not isinstance(config, dict) or config.get('state') not in CONFIG_STATES:
        _gap(gaps, 'config_not_observed', CONFIG_PATH)
        return _finish(result)
    if config['state'] == 'unreadable':
        _gap(gaps, 'config_unreadable', CONFIG_PATH)
        return _finish(result)
    if config['state'] == 'absent':
        text = ''  # A missing default file is ignored, so no trigger is configured.
    else:
        text = config.get('text')
        if not isinstance(text, str):
            _gap(gaps, 'input_malformed', CONFIG_PATH, 'Config text must be a string.')
            return _finish(result)
        if len(text.encode('utf-8', 'surrogateescape')) > MAX_CONFIG_BYTES:
            _gap(gaps, 'config_too_large', CONFIG_PATH)
            return _finish(result)
    parsed = parse_config(text)
    if parsed['fatal']:
        return _fatal(result, parsed['fatal'], parsed['line'])
    headers = parsed['headers']
    daemon = parsed_args['daemon']
    daemon_option = lookup(headers, 'global', 'daemon')
    if daemon_option is not None:
        word = daemon_option['value'].lower()
        if word not in _TRUE | _FALSE:
            return _fatal(result, 'daemon_not_boolean', daemon_option['line'])
        daemon = daemon or word in _TRUE
    result['daemon_mode'] = daemon

    directory = lookup(headers, 'trigger', 'directory')
    dir_path = _decode(directory['value']) if directory else None
    if directory:
        result['trigger_directory'] = {'path': dir_path, 'line': directory['line'], 'section': directory['section']}
        if dir_path == '':
            _gap(gaps, 'empty_trigger_directory', detail='chdir("") fails, so no trigger runs.')
        elif not dir_path.startswith('/'):
            _gap(gaps, 'relative_trigger_directory', dir_path, 'Resolved against the working directory at run time.')
    children = lookup(headers, 'trigger', 'children-max')
    if children:
        result['children_max'] = {'value': _decode(children['value']), 'line': children['line']}

    triggers = []
    for section, key, event, modes, condition in TRIGGERS:
        found = lookup(headers, section, key)
        if found is None:
            continue
        value = _decode(found['value'])
        applies = daemon or modes == EVERY_MODE
        if applies and value == '' and dir_path is None:
            return _fatal(result, 'empty_trigger', found['line'])
        checked, executed = _paths(value, dir_path)
        item = {
            'key': key, 'section': section, 'found_in': found['section'], 'line': found['line'], 'value': value,
            'checked_path': checked, 'executed_path': executed, 'event': event, 'condition': condition,
            'modes': modes, 'applies': applies,
            'argv': None if executed is None else
            ([value, '<page address>'] if key in _PAGE_ADDRESS_TRIGGERS else [value]),
        }
        triggers.append(item)
        if not applies:
            continue
        if value == '':
            _gap(gaps, 'empty_trigger', detail=f'{key} is empty; execve("") fails, so it never runs.')
        elif dir_path is not None and value.startswith('/') and dir_path != '':
            _gap(gaps, 'checked_path_differs', value,
                 f'Startup checks {checked} but {key} runs {value}.')
        elif dir_path is None and not value.startswith('/'):
            _gap(gaps, 'relative_trigger_path', value,
                 f'{key} has no trigger directory, so it resolves against the working directory.')
    result['triggers'] = triggers
    result['starts'] = True
    result['runs_as'] = _account(headers, daemon, gaps)
    return _finish(result)


def _account(headers: list[dict[str, Any]], daemon: bool, gaps: list[dict[str, Any]]) -> dict[str, Any]:
    if not daemon:
        return {'user': None, 'group': None, 'source': 'invoking account',
                'detail': 'Outside daemon mode mcelog keeps the account that started it.'}
    user = lookup(headers, 'global', 'run-credentials-user')
    group = lookup(headers, 'global', 'run-credentials-group')
    user_name = _decode(user['value']) if user else None
    group_name = _decode(group['value']) if group else None
    if user_name == '*':
        user_name = None
    if group_name == '*':
        group_name = None
    account = {'user': user_name or 'root', 'group': group_name, 'source': 'run-credentials',
               'user_line': user['line'] if user else None, 'group_line': group['line'] if group else None}
    if group_name is None:
        account['group'] = 'root' if user_name in (None, 'root') else None
    if user_name not in (None, 'root') or group_name not in (None, 'root'):
        _gap(gaps, 'account_not_resolved',
             detail='A named run-credentials account is resolved on the host; an unknown name keeps root.')
    return account


def _fatal(result: dict[str, Any], reason: str, line: int | None) -> dict[str, Any]:
    result['starts'] = False
    result['fatal'] = {'reason': reason, 'line': line, 'detail': FATAL_REASONS[reason]}
    return _finish(result)


def _finish(result: dict[str, Any]) -> dict[str, Any]:
    result['complete'] = not any(g['code'] in BLOCKING for g in result['gaps'])
    if result['starts'] is False:
        result['triggers'], result['runs_as'] = [], None
    return result
