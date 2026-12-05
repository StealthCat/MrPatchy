"""Pure Samba ``smb.conf`` command contract (roadmap F, issue #1580).

Given captured ``smb.conf`` text and captured ``include =`` targets, report which shell
commands ``smbd`` (and, for ``wins hook``, ``nmbd``) is configured to run, for which
share, as which account and on which trigger. Nothing here reads files, runs Samba, a
command or a shell, and nothing here authorizes a response.

Behavior follows Ubuntu 24.04 ``samba 2:4.19.5``: ``lib/util/tini.c`` line handling
and ``source3/param/loadparm.c`` section/parameter handling, checked against
``testparm -s -v`` on native fixtures (see ``tests/test_samba_commands.py``):

* A logical line skips leading whitespace; ``#`` or ``;`` as its first character makes
  it a comment. A backslash (optionally followed by one whitespace run) before the
  newline continues it. Every whitespace run is collapsed to its first character, and
  one leading and one trailing whitespace character is trimmed from names and values.
* ``[name]`` starts a section; text after the first ``]`` is ignored and a missing
  ``]`` makes Samba reject the whole file. A line without ``=`` is ignored; an empty
  parameter name rejects the file.
* Parameter names compare ignoring case and whitespace (``RootPreExec``), but not
  underscores. ``exec`` is a synonym of ``preexec``.
* ``[global]`` (or ``[globals]``) sets global parameters and the defaults for share
  parameters. A share copies the defaults when it is first created; later ``[global]``
  sections do not change it, and a repeated share header (case-insensitive) reopens the
  existing share. A global-only parameter in a share section is ignored.
* ``include =`` is textual: the included file's sections and parameters continue the
  current state, and parameters after the include line apply to the section the
  included file ended in. A missing include file is skipped; more than 100 nested
  includes rejects the file.
* An invalid boolean for a tracked boolean parameter rejects the file.
* ``copy = name`` (#1580 increment 4) copies the current share parameters of a share
  defined earlier, found by case-insensitive (but whitespace-sensitive) name, into the
  current share. Parameters the current share already set itself keep their values; every
  other share parameter, including ones the source only inherited or never set, takes the
  source's value, and a later ``copy`` overwrites an earlier one the same way. Parameters
  set after the ``copy`` line apply normally. ``copy`` naming an unknown or later share,
  ``global``, the implicit ``IPC$``, the share itself, or appearing in ``[global]`` makes
  Samba reject the whole file.
* After loading, smbd adds ``IPC$`` (and ``ADMIN$`` with ``enable asu support``) from
  the *final* ``[global]`` defaults, so inherited ``root preexec``/``preexec`` run on
  every client connection; an explicit ``[IPC$]`` keeps its own snapshot and is forced
  available.
* ``dfree command`` and ``magic script`` (#1580 increment 5) run as the same account as
  ``preexec``, on a free-space query and on the close of a client-written file with the
  configured name; ``dfree command`` keeps the root group, and neither runs on IPC shares.
* ``preexec``/``postexec`` run as the ``force user`` account when one is set (``root``
  or a name resolving to uid 0 in captured ``/etc/passwd`` is root), and as root for
  ``admin users``; an unresolvable ``force user`` is a blocking gap.
* Printing commands (#1580 increment 8, ``PRINT_ACCOUNTS``): ``print command`` runs as that
  same share account; ``lpq command`` as root from samba-bgqd and also as the share account;
  ``lprm``/``lppause``/``lpresume command`` as the account the client authenticated as on
  the SPOOLSS pipe, which ``force user`` and ``admin users`` do not change; and
  ``queuepause``/``queueresume command`` as root.
* ``%`` substitutions (#1580 increment 9, ``MACRO_SOURCES``): every command reports the ``%``
  macros its value contains. For the connect/disconnect commands (``root preexec``,
  ``preexec``, ``postexec``, ``root postexec``) each macro also says what smbd substitutes and
  whether the connecting client chooses that text. ``%U``, ``%m`` and ``%L`` are client-chosen
  names, reduced to lowercase letters, digits, ``.``, ``-``, ``_`` and spaces. smbd then hands
  the command to ``/bin/sh``, so a space splits the client's text into more arguments.
* ``dfree command`` and ``magic script`` (#1580 increment 10, ``BASIC_MACRO_SOURCES``): smbd
  substitutes these with its global substitution, which leaves ``%u``, ``%g``, ``%G``, ``%H``,
  ``%S`` and ``%P`` literal and substitutes the same client-chosen names. Each entry has an
  ``invocation``: ``dfree command`` is executed as one program path without a shell, with the
  directory as its only argument, so a value holding a space never runs (``runs_as_written``
  false, not counted as a root command); ``magic script`` names the client-written file whose
  close runs it. Connect/disconnect commands are ``shell``; printing and global commands are
  ``not_assessed``.
"""
from __future__ import annotations

from collections.abc import Mapping
from typing import Any, NoReturn

SCHEMA = 'samba-commands/1'
DEFAULT_CONFIG_PATH = '/etc/samba/smb.conf'
MAX_TEXT_BYTES = 1024 * 1024
MAX_FILES = 128  # above MAX_INCLUDE_DEPTH, so a recursive include is rejected as Samba does
MAX_TOTAL_BYTES = 8 * 1024 * 1024
MAX_INCLUDE_DEPTH = 100
MAX_COMMANDS = 512

_WS = ' \t\n\v\f\r'

# Share (P_LOCAL) parameters that run commands at connect/disconnect time.
SHARE_COMMANDS: dict[str, tuple[str, str]] = {
    'root preexec': ('root', 'share_connect'),
    'preexec': ('connecting_user', 'share_connect'),
    'root postexec': ('root', 'share_disconnect'),
    'postexec': ('connecting_user', 'share_disconnect'),
}
CLOSE_FLAGS = {'root preexec close': 'root preexec', 'preexec close': 'preexec'}

# Share (P_LOCAL) parameters that run a program on a file-system request (#1580 increment 5).
# Native Ubuntu 24.04 ``smbd 4.19.5`` runs both with every uid set to the account ``preexec``
# runs as (connecting user, ``force user`` account, root for ``admin users``), in the share
# path. ``dfree command`` keeps gid 0 (root group) in every gid slot; ``magic script`` runs
# with the account's own group. Neither runs on the ``IPC$``/``ADMIN$`` IPC shares, which
# have no file system.
FILE_COMMANDS: dict[str, dict[str, Any]] = {
    # Run with the share-relative directory as its argument when a client asks for free space.
    # Native smbd 4.19.5 (#1580 increment 10) executes the whole substituted value as one
    # program path, with no shell and the directory as its only argument (execve of
    # ``["<value>", "."]``): a value with a space never runs (``ENOENT``) and smbd then reports
    # the file system's own free space.
    'dfree command': {'trigger': 'disk_free_query', 'primary_group': 'root', 'client_supplied_program': False,
                      'invocation': 'program_path'},
    # The value names a file; when a client closes a file it wrote with that name, smbd marks it
    # executable, runs it, deletes it and keeps its output (``magic output``). The substituted
    # value is the file name compared with the closed file (native: ``%U.sh`` ran ``zed.sh`` for
    # user ``Zed``).
    'magic script': {'trigger': 'client_file_close', 'primary_group': None, 'client_supplied_program': True,
                     'invocation': 'client_file'},
}

# Global (P_GLOBAL) parameters whose value is a command. ``root`` only where the Samba
# 4.19 parameter documentation states the command runs as root; otherwise the account
# is reported as not assessed rather than guessed.
GLOBAL_COMMANDS: dict[str, tuple[str, str]] = {
    'add user script': ('root', 'user_management'),
    'delete user script': ('not_assessed', 'user_management'),
    'rename user script': ('root', 'user_management'),
    'add machine script': ('not_assessed', 'user_management'),
    'add group script': ('root', 'group_management'),
    'delete group script': ('root', 'group_management'),
    'add user to group script': ('root', 'group_management'),
    'delete user from group script': ('root', 'group_management'),
    'set primary group script': ('not_assessed', 'group_management'),
    'check password script': ('not_assessed', 'password_change'),
    'passwd program': ('root', 'password_change'),
    'username map script': ('not_assessed', 'authentication'),
    'add share command': ('root', 'share_management'),
    'change share command': ('root', 'share_management'),
    'delete share command': ('root', 'share_management'),
    'addprinter command': ('not_assessed', 'printer_management'),
    'deleteprinter command': ('not_assessed', 'printer_management'),
    'addport command': ('not_assessed', 'printer_management'),
    'enumports command': ('not_assessed', 'printer_management'),
    'shutdown script': ('root', 'remote_shutdown'),
    'abort shutdown script': ('root', 'remote_shutdown'),
    'get quota command': ('not_assessed', 'quota'),
    'set quota command': ('not_assessed', 'quota'),
    'panic action': ('not_assessed', 'daemon_panic'),
    'message command': ('guest', 'winpopup_message'),
    'wins hook': ('not_assessed', 'wins_change'),
    'log nt token command': ('not_assessed', 'logon'),
}

# Share (P_LOCAL) printing commands (#1580 increment 6), with the trigger smbd's generic print
# backend runs each on. Only printable shares run them, and only when ``printing`` selects the
# generic backend (every type except ``cups`` and ``iprint``, whose backends talk to the print
# server through its library and ignore these values; ``lpq command`` then only names the queue).
PRINT_COMMANDS: dict[str, str] = {
    'print command': 'print_job_submit',
    'lpq command': 'print_queue_status',
    'lprm command': 'print_job_delete',
    'lppause command': 'print_job_pause',
    'lpresume command': 'print_job_resume',
    'queuepause command': 'print_queue_pause',
    'queueresume command': 'print_queue_resume',
}
# The account each printing command runs as (#1580 increment 8). Native Ubuntu 24.04 smbd 4.19.5
# with ``printing = bsd`` and recording programs showed:
# * ``print command`` runs (from rpcd_spoolss, on the spooled file's close) as the account the
#   client's tree connect to the printer share runs as: the connecting user, the ``force user``
#   account, or uid 0 for ``admin users`` (with the user's own group, as ``preexec``).
# * ``lpq command`` runs as root from samba-bgqd on every background queue update, and also as
#   that share account from rpcd_spoolss after a job is submitted.
# * ``lprm``/``lppause``/``lpresume command`` run from rpcd_spoolss as the account the client
#   authenticated as on the SPOOLSS pipe (SetJob). ``force user`` and ``admin users`` on the share
#   did not change it.
# * ``queuepause``/``queueresume command`` run as root from rpcd_spoolss (SetPrinter control by a
#   print operator).
PRINT_ACCOUNTS: dict[str, str] = {
    'print command': 'share_account',
    'lpq command': 'root_and_share_account',
    'lprm command': 'authenticated_client',
    'lppause command': 'authenticated_client',
    'lpresume command': 'authenticated_client',
    'queuepause command': 'root',
    'queueresume command': 'root',
}
# ``%`` substitutions smbd makes in the connect/disconnect commands (#1580 increment 9), as
# (source, client_chosen). Native Ubuntu 24.04 smbd 4.19.5 ran a ``root preexec``, ``preexec``,
# ``postexec`` and ``root postexec`` holding every ``%`` + letter and recorded each argv:
# * ``%U`` (the user name the client sent), ``%m`` (the client's machine name, from NTLMSSP on
#   port 445 or the NetBIOS calling name on 139) and ``%L`` (the server name the client called in
#   the NetBIOS session request on port 139; smbd's own name on 445) are chosen by the client.
#   smbd lowercases them and replaces every character except letters, digits, ``.``, ``-``, ``_``
#   and space with ``_``: ``a;b|c`` gave ``a_b_c`` and ``q$(id)r`` gave ``q__id_r``. A space is
#   kept, and because the command runs through ``/bin/sh`` it splits the text into separate
#   arguments (``Ev il;x`` gave the two words ``ev`` and ``il_x``), and a leading ``-`` is kept.
# * ``%M`` is the client's reverse-DNS name (whoever controls that PTR record chooses it); how
#   smbd filters it was not observed.
# * ``%a``/``%R`` come from the client's protocol negotiation but only take fixed values
#   (``Vista``, ``SMB3_11``); ``%I``/``%J`` are the client address.
# * The rest come from the server or the account: ``%u``/``%g``/``%G``/``%H`` the Unix account and
#   its group and home, ``%S``/``%P`` the share name and path (``[homes]`` makes ``%S`` an account
#   name), ``%$(NAME)`` an smbd environment variable, and the others server facts.
# Every other ``%`` + character, ``%$(NAME)`` with a space in NAME and an unset variable stay
# literal. ``%%U`` gives ``%`` followed by the user name.
MACRO_SOURCES: dict[str, tuple[str, bool]] = {
    'U': ('client_user_name', True), 'm': ('client_machine_name', True), 'L': ('called_server_name', True),
    'M': ('client_reverse_dns', True),
    'a': ('client_negotiation', False), 'R': ('client_negotiation', False),
    'I': ('client_address', False), 'J': ('client_address', False),
    'u': ('account', False), 'g': ('account', False), 'G': ('account', False), 'H': ('account', False),
    'S': ('share', False), 'P': ('share', False),
    **{c: ('server', False) for c in 'dhijtvwDNTV'},
}
# ``%`` substitutions smbd makes in ``dfree command`` and ``magic script`` (#1580 increment 10).
# smbd substitutes these values with its global substitution (``talloc_sub_basic``), not the
# per-connection one the connect/disconnect commands use. Native Ubuntu 24.04 smbd 4.19.5 logged
# the substituted ``dfree command`` holding every ``%`` + letter, and a ``magic script`` of
# ``%S%u.sh`` ran a file literally named ``%S%u.sh``:
# * ``%u``, ``%g``, ``%G``, ``%H`` (the Unix account), ``%S`` and ``%P`` (the share) stay literal.
# * Every other macro is substituted as in ``MACRO_SOURCES``. ``%U`` (``a;b|Q$(id)`` gave
#   ``a_b_q__id_``), ``%m`` (``mach;x y`` gave ``mach_x y``), ``%L`` and ``%M`` are chosen by the
#   client with the same filter, so in ``dfree command = /srv/smbt/%U`` the user name
#   ``REC.sh`` made smbd execute ``/srv/smbt/rec.sh``.
BASIC_MACRO_SOURCES: dict[str, tuple[str, bool]] = {
    k: v for k, v in MACRO_SOURCES.items() if k not in 'ugGHSP'}
# The characters smbd keeps in a client-chosen name; every other character becomes ``_``.
CLIENT_NAME_FILTER = 'lowercase_letters_digits_dot_dash_underscore_space'
_MACRO_TABLES: dict[str, dict[str, tuple[str, bool]]] = {
    **{name: MACRO_SOURCES for name in SHARE_COMMANDS},
    **{name: BASIC_MACRO_SOURCES for name in FILE_COMMANDS},
}
MAX_MACROS = 32


def macros(parameter: str, value: str) -> list[dict[str, Any]]:
    """The ``%`` macros in a command value, each once, in order of first appearance.

    Like smbd, every ``%`` is examined, so ``%%U`` holds ``%U``. For the connect/disconnect
    commands, ``dfree command`` and ``magic script`` each macro smbd substitutes has its
    ``source`` and ``client_chosen`` (a letter smbd leaves literal is not listed); for other
    commands smbd's substitution was not observed and both are ``not_assessed``/``None``. The list is bounded
    to ``MAX_MACROS`` entries for display; ``all_macros`` returns every macro for classification.
    """
    return all_macros(parameter, value)[:MAX_MACROS]


def all_macros(parameter: str, value: str) -> list[dict[str, Any]]:
    """Every ``%`` macro in a command value (see ``macros``), with no display bound.

    The number of entries is bounded by the length of the value, which the parser limits.
    """
    table = _MACRO_TABLES.get(parameter)
    assessed = table is not None
    found: list[dict[str, Any]] = []
    seen: set[str] = set()
    for i, ch in enumerate(value):
        if ch != '%' or i + 1 >= len(value):
            continue
        nxt = value[i + 1]
        token = None
        source: tuple[str, Any] = ('not_assessed', None)
        if nxt == '$' and value[i + 2:i + 3] == '(':
            end = value.find(')', i + 3)
            name = value[i + 3:end] if end > 0 else ''
            if name and not any(c in _WS for c in name):
                token, source = f'%$({name})', ('server_environment', False)
        elif table is not None and nxt in table:
            token, source = '%' + nxt, table[nxt]
        elif not assessed and nxt.isalpha():
            token = '%' + nxt
        if token is None or token in seen:
            continue
        seen.add(token)
        if not assessed:
            source = ('not_assessed', None)
        entry: dict[str, Any] = {'macro': token, 'source': source[0], 'client_chosen': source[1]}
        if source[1] and token != '%M':
            entry['filter'] = CLIENT_NAME_FILTER
        found.append(entry)
    return found


def client_chosen_text(found: list[dict[str, Any]]) -> bool | None:
    """True when a macro puts client-chosen text in the command, None when that is not assessed."""
    if any(m['client_chosen'] for m in found):
        return True
    return None if any(m['client_chosen'] is None for m in found) else False


_LIBRARY_BACKENDS = ('cups', 'iprint')
# ``init_printer_values``: the command values ``printing = <type>`` in a share section resets that
# share to (Samba 4.19 loadparm.c). In ``[global]`` it changes only the type: native ``testparm``
# keeps the default commands, so shares inherit the type with the cups defaults below.
_BSD = {'lpq command': "lpq -P'%p'", 'lprm command': "lprm -P'%p' %j", 'print command': "lpr -r -P'%p' %s"}
_LPRNG = {**_BSD, 'queuepause command': "lpc stop '%p'", 'queueresume command': "lpc start '%p'",
          'lppause command': "lpc hold '%p' %j", 'lpresume command': "lpc release '%p' %j"}
_SYSV = {'lpq command': 'lpstat -o%p', 'lprm command': 'cancel %p-%j', 'print command': 'lp -c -d%p %s; rm %s',
         'queuepause command': 'disable %p', 'queueresume command': 'enable %p',
         'lppause command': 'lp -i %p-%j -H hold', 'lpresume command': 'lp -i %p-%j -H resume'}
_CUPS = {'lpq command': '%p', 'lprm command': '', 'print command': '', 'lppause command': '', 'lpresume command': '',
         'queuepause command': '', 'queueresume command': ''}
PRINTING_DEFAULTS: dict[str, dict[str, str]] = {
    'sysv': _SYSV, 'aix': _BSD, 'hpux': _SYSV, 'bsd': _BSD,
    'qnx': {'lpq command': 'lpq -P%p', 'lprm command': 'lprm -P%p %j', 'print command': 'lp -r -P%p %s'},
    'plp': _LPRNG, 'lprng': _LPRNG, 'cups': _CUPS, 'iprint': _CUPS, 'nt': _BSD, 'os2': _BSD,
}
# Ubuntu and RPM-family Samba builds are built with CUPS, so the compiled-in type is ``cups``.
DEFAULT_PRINTING = 'cups'

# Command-bearing parameters this increment does not evaluate. Setting one is reported
# as a non-blocking note so the result never implies they were inspected.
_LOCAL_NOT_EVALUATED: tuple[str, ...] = ()
_GLOBAL_NOT_EVALUATED = (
    'dns update command', 'nsupdate command', 'samba kcc command', 'spn update command',
    'gpo update command', 'mit kdc command',
)
NOT_EVALUATED = (*_LOCAL_NOT_EVALUATED, *_GLOBAL_NOT_EVALUATED)

_BOOLEAN_SHARE = ('available', 'root preexec close', 'preexec close', 'enable asu support', 'printable')
# Share parameters that change the account ``preexec``/``postexec`` run as.
_ACCOUNT_PARAMS = ('force user', 'admin users')
# Shares smbd adds after loading (``lp_add_ipc``) from the final ``[global]`` defaults.
_IPC_SHARES = ('IPC$', 'ADMIN$')
_TRUE = ('yes', 'true', 'on', '1')
_FALSE = ('no', 'false', 'off', '0')


def _key(name: str) -> str:
    """Samba's ``strwicmp`` comparison key: case- and whitespace-insensitive."""
    return ''.join(ch for ch in name if ch not in _WS).lower()


_SYNONYMS = {'exec': 'preexec', 'print ok': 'printable'}
_CANONICAL = {_key(n): n for n in (*SHARE_COMMANDS, *CLOSE_FLAGS, *FILE_COMMANDS, *PRINT_COMMANDS, *GLOBAL_COMMANDS,
                                   *NOT_EVALUATED, 'printing', 'printable', 'available', 'include', 'copy', 'config file', 'config backend',
                                   'enable asu support', *_ACCOUNT_PARAMS)}
_CANONICAL.update({_key(k): v for k, v in _SYNONYMS.items()})
_GLOBAL_ONLY = {*GLOBAL_COMMANDS, *_GLOBAL_NOT_EVALUATED, 'config file', 'config backend', 'enable asu support'}
# Share (P_LOCAL) parameters this contract tracks, which ``copy =`` copies between shares.
_LOCAL_TRACKED = (*SHARE_COMMANDS, *CLOSE_FLAGS, *FILE_COMMANDS, *PRINT_COMMANDS, *_LOCAL_NOT_EVALUATED, 'printing',
                  'printable', 'available', *_ACCOUNT_PARAMS)


def _logical_lines(text: str):
    """Yield ``(first_line_number, line)`` exactly as ``tini.c`` ``get_line`` builds it."""
    i, n, lineno = 0, len(text), 1
    while True:
        # next_content: skip whitespace up to and including a newline.
        while i < n and text[i] in _WS and text[i] != '\n':
            i += 1
        if i >= n:
            return
        start_line = lineno
        if text[i] == '\n':
            i += 1
            lineno += 1
            continue
        if text[i] in '#;':
            nl = text.find('\n', i)
            if nl < 0:
                return
            i = nl + 1
            lineno += 1
            continue
        buf: list[str] = []
        while i < n:
            c = text[i]
            i += 1
            if c == '\n':
                lineno += 1
                if buf and buf[-1] == '\\':
                    buf.pop()
                    continue
                if len(buf) > 1 and buf[-2] == '\\' and buf[-1] in _WS:
                    del buf[-2:]
                    continue
                break
            if buf and buf[-1] in _WS and c in _WS:
                continue
            buf.append(c)
        yield start_line, ''.join(buf)


def _trim_one(s: str) -> str:
    if s[:1] and s[0] in _WS:
        s = s[1:]
    if s and s[-1] in _WS:
        s = s[:-1]
    return s


class _Reject(Exception):
    """Raised, without a message, after ``reject`` records why Samba rejects the file."""


# Why Samba rejects a whole file (#1737). ``reject_reason`` is built only from these fixed texts, the
# captured file path, the line number and a canonical parameter name from this contract's own table.
# It never carries an exception's text or the rejected value.
_REJECT_REASONS = {
    'invalid_boolean': '{parameter} is not set to a boolean',
    'include_depth': f'maximum include depth ({MAX_INCLUDE_DEPTH}) exceeded',
    'too_many_shares': 'more than 1024 shares',
    'unterminated_section': 'section header without ]',
    'empty_parameter_name': 'empty parameter name',
    'copy_source_not_found': 'copy = names no share defined before this line',
    'copy_self': 'copy = names the share it is in',
    'copy_in_global': 'copy = in [global] has no share to copy into',
    'invalid_printing': 'printing = is not a print system this Samba build supports',
}


# Agent-reduced files (#1580 increment 3). Agents build logical lines from the hashed bytes with the
# rules above and keep only section headers, the lines this contract tracks and the line Samba rejects
# a file at; commands use best-effort credential redaction. ``error`` is ``nul_byte`` or
# ``invalid_utf8`` for a file the agent did not reduce.
class LogicalLines:
    """Logical lines an agent already built with ``_logical_lines`` (first line number, line)."""

    __slots__ = ('lines', 'error')

    def __init__(self, lines: list[tuple[int, str]], error: str | None = None) -> None:
        self.lines = lines
        self.error = error


TRACKED_NAMES = frozenset(_CANONICAL)


def _reject_reason(code: str, path: str | None, line: int | None, parameter: str | None) -> str:
    text = _REJECT_REASONS[code].format(parameter=parameter)
    return text if path is None else f'{path}:{line}: {text}'


def force_user_parameter(name: str) -> bool:
    """Whether a trimmed parameter name is ``force user`` (agents report the uid of its value, #1580)."""
    return _CANONICAL.get(_key(name)) == 'force user'


def tracked(name: str) -> bool:
    """Whether a trimmed parameter name is one this contract reads (agents drop every other line)."""
    return _key(name) in TRACKED_NAMES


def command_parameter(name: str) -> bool:
    """Whether a trimmed parameter name holds a command (agents redact these values)."""
    canonical = _CANONICAL.get(_key(name))
    return (canonical in SHARE_COMMANDS or canonical in FILE_COMMANDS or canonical in GLOBAL_COMMANDS
            or canonical in PRINT_COMMANDS or canonical in NOT_EVALUATED)


def analyze(config_text: str | None, includes: Mapping[str, str | None] | None = None,
            config_path: str = DEFAULT_CONFIG_PATH, passwd_text: str | None = None,
            force_user_uids: Mapping[tuple[str, str], int] | None = None) -> dict[str, Any]:
    """Report the commands configured by ``config_text``.

    ``includes`` maps absolute include paths to their captured text, or to ``None`` when
    the file was observed to be absent. A path missing from the mapping is unobserved.
    ``passwd_text`` is captured ``/etc/passwd`` text, used only to resolve ``force user``
    accounts other than ``root`` to a uid. ``force_user_uids`` instead maps
    ``(file, value)`` for each ``force user`` directive to the uid observed for that
    exact value in that file; when it is given, ``passwd_text`` is not used and a
    ``force user`` without an observation for its own file and value stays unresolved.
    """
    includes = includes if includes is not None else {}
    gaps: list[dict[str, str]] = []
    notes: list[str] = []

    def gap(code: str, detail: str) -> None:
        if len(gaps) < 64:
            gaps.append({'code': code, 'detail': detail, 'blocking': True})

    # init_globals: the compiled-in print system and its init_printer_values commands.
    defaults: dict[str, tuple[str, str, int]] = {
        name: (value, '', 0) for name, value in PRINTING_DEFAULTS[DEFAULT_PRINTING].items() if value}
    globals_: dict[str, tuple[str, str, int]] = {}
    shares: dict[str, dict[str, Any]] = {}
    state: dict[str, Any] = {'section': None, 'files': 0, 'bytes': 0, 'reject': None}

    def reject(code: str, path: str | None = None, line: int | None = None, parameter: str | None = None) -> NoReturn:
        state['reject'] = (code, path, line, parameter)
        raise _Reject

    def check_text(path: str, text: Any) -> str | None:
        if not isinstance(text, str):
            gap('invalid_input', f'{path}: captured text is not a string')
            return None
        size = len(text.encode('utf-8', 'surrogatepass'))
        state['bytes'] += size
        if size > MAX_TEXT_BYTES or state['bytes'] > MAX_TOTAL_BYTES:
            gap('input_too_large', f'{path}: larger than {MAX_TEXT_BYTES} bytes or {MAX_TOTAL_BYTES} in total')
            return None
        if '\x00' in text:
            gap('nul_byte', f'{path}: contains a NUL byte, which Samba truncates lines at')
            return None
        if any('\ud800' <= ch <= '\udfff' for ch in text):
            gap('invalid_utf8', f'{path}: not valid UTF-8')
            return None
        return text

    def set_param(name: str, value: str, path: str, line: int, depth: int) -> None:
        canonical = _CANONICAL.get(_key(name))
        if canonical is None:
            return  # parameters that run nothing are not tracked
        section = state['section']
        if canonical == 'include':
            include(value, path, line, depth)
            return
        if canonical in ('config file', 'config backend'):
            if section is None:
                if canonical == 'config backend' and value.strip().lower() == 'file':
                    return
                gap('alternate_configuration', f'{path}:{line}: {canonical} = {value} is not evaluated')
            return
        if canonical == 'copy':
            copy(value, path, line)
            return
        if canonical == 'printing':
            kind = value.lower()
            if kind not in PRINTING_DEFAULTS:
                reject('invalid_printing', path, line)
            if section is None:
                defaults['printing'] = (kind, path, line)
                return
            section['params']['printing'] = (kind, path, line)
            section['explicit'].add('printing')
            section['copied'].pop('printing', None)
            # handle_printing -> init_printer_values resets the commands its type lists (the
            # others keep their values) without marking them as set, so a later ``copy`` still
            # replaces them.
            for name, default in PRINTING_DEFAULTS[kind].items():
                section['params'][name] = (default, path, line)
                section['copied'].pop(name, None)
            return
        if canonical in _BOOLEAN_SHARE or canonical in CLOSE_FLAGS:
            low = value.lower()
            if low not in _TRUE and low not in _FALSE:
                reject('invalid_boolean', path, line, canonical)
        if canonical in _GLOBAL_ONLY:
            if section is not None:
                notes.append(f'{path}:{line}: global parameter {canonical} in [{section["name"]}] is ignored by Samba')
                return
            globals_[canonical] = (value, path, line)
            return
        if section is None:
            defaults[canonical] = (value, path, line)
            return
        section['params'][canonical] = (value, path, line)
        section['explicit'].add(canonical)
        section['copied'].pop(canonical, None)

    def copy(value: str, path: str, line: int) -> None:
        # loadparm handle_copy/copy_service: only parameters whose copymap bit is still set
        # (never set in this share) are replaced, including by an empty source value.
        section = state['section']
        if section is None:
            reject('copy_in_global', path, line)
        source = shares.get(value.lower())
        if source is None:
            reject('copy_source_not_found', path, line)
        if source is section:
            reject('copy_self', path, line)
        for name in _LOCAL_TRACKED:
            if name in section['explicit']:
                continue
            if name in source['params']:
                section['params'][name] = source['params'][name]
                section['copied'][name] = source['copied'].get(name, source['name'])
            else:
                section['params'].pop(name, None)
                section['copied'].pop(name, None)

    def include(value: str, path: str, line: int, depth: int) -> None:
        if value.strip().lower() == 'registry':
            gap('registry_configuration', f'{path}:{line}: include = registry is not evaluated')
            return
        if '%' in value:
            gap('substituted_include', f'{path}:{line}: include path {value} uses % substitution')
            return
        if not value.startswith('/'):
            gap('relative_include', f'{path}:{line}: include path {value} is relative to smbd\'s working directory')
            return
        if depth + 1 > MAX_INCLUDE_DEPTH:
            reject('include_depth', path, line)
        if value not in includes:
            gap('unobserved_include', f'{path}:{line}: include {value} was not captured')
            return
        if includes[value] is None:
            notes.append(f'{path}:{line}: include {value} is absent and is skipped by Samba')
            return
        process(value, includes[value], depth + 1)

    def finish_section() -> None:
        # service_ok, run when each section ends: a [printers] section is made printable then, so a
        # share that later copies it is printable too.
        section = state['section']
        if section is not None and _key(section['name']) == 'printers' and not _bool(section['params'].get('printable'), False):
            section['params']['printable'] = ('yes', '', 0)

    def start_section(raw: str) -> None:
        finish_section()
        key = _key(raw)
        if key in ('global', 'globals'):
            state['section'] = None
            return
        existing = shares.get(raw.lower())
        if existing is None:
            if len(shares) >= 1024:
                reject('too_many_shares')
            existing = {'name': raw, 'params': dict(defaults), 'implicit': False, 'explicit': set(), 'copied': {}}
            shares[raw.lower()] = existing
        state['section'] = existing

    def process(path: str, text: Any, depth: int) -> None:
        state['files'] += 1
        if state['files'] > MAX_FILES:
            gap('too_many_files', f'more than {MAX_FILES} configuration files')
            return
        if isinstance(text, LogicalLines):
            if text.error is not None:
                gap(text.error, f'{path}: ' + ('contains a NUL byte, which Samba truncates lines at'
                                               if text.error == 'nul_byte' else 'not valid UTF-8'))
                return
            lines = iter(text.lines)
        else:
            checked = check_text(path, text)
            if checked is None:
                return
            lines = _logical_lines(checked)
        for lineno, line in lines:
            if line.startswith('['):
                end = line.find(']', 1)
                if end < 0:
                    reject('unterminated_section', path, lineno)
                start_section(line[1:end])
                continue
            if '=' not in line:
                continue
            name, value = line.split('=', 1)
            name = _trim_one(name)
            if not name:
                reject('empty_parameter_name', path, lineno)
            set_param(name, _trim_one(value), path, lineno, depth)

    loads = True
    reject_reason = None
    if config_text is None:
        gap('unobserved_config', f'{config_path} was not captured')
    else:
        try:
            process(config_path, config_text, 0)
            finish_section()
        except _Reject:
            loads = False
            reject_reason = _reject_reason(*state['reject'])

    commands: list[dict[str, Any]] = []
    configured_not_evaluated: set[str] = set()
    uids = _passwd_uids(passwd_text)
    if loads:
        # lp_add_ipc: IPC$ (and ADMIN$ with ``enable asu support``) are added after the
        # whole file is read, so they take the final [global] defaults. An explicit
        # section with the same name keeps its own creation-time snapshot. Both are
        # forced available.
        added = ['IPC$'] + (['ADMIN$'] if _bool(globals_.get('enable asu support'), False) else [])
        added_upper = {name.upper() for name in added}
        for name in added:
            share = shares.get(name.lower())
            if share is None:
                shares[name.lower()] = {'name': name, 'params': dict(defaults), 'implicit': True, 'explicit': set(),
                                        'copied': {}}
            else:
                share['params']['available'] = ('yes', '', 0)
        for name, (value, path, line) in sorted(globals_.items()):
            if name in NOT_EVALUATED:
                if value:
                    configured_not_evaluated.add(name)
                continue
            if value and name in GLOBAL_COMMANDS:
                account, trigger = GLOBAL_COMMANDS[name]
                commands.append({'parameter': name, 'share': None, 'template': None, 'command': value,
                                 'account': account, 'trigger': trigger, 'file': path, 'line': line,
                                 'share_available': None, 'refuses_connection_on_failure': None,
                                 'invocation': 'not_assessed', 'runs_as_written': None})
        for share in shares.values():
            params = share['params']
            available = _bool(params.get('available'), True)
            template = share['name'].lower() if share['name'].lower() in ('homes', 'printers') else None
            forced = params.get('force user', ('', '', 0))
            admins = params.get('admin users', ('', '', 0))[0] or None
            user_account = 'connecting_user'
            if forced[0]:
                if force_user_uids is not None:
                    observed = force_user_uids.get((forced[1], forced[0]))
                    user_account = _forced_account(forced[0], None if observed is None else {forced[0]: observed})
                else:
                    user_account = _forced_account(forced[0], uids)
            for name, (account, trigger) in SHARE_COMMANDS.items():
                value, path, line = params.get(name, ('', '', 0))
                if not value:
                    continue
                runs_as_user = account == 'connecting_user'
                if runs_as_user and user_account not in ('connecting_user', 'root', 'forced_user'):
                    gap('unresolved_force_user', f'[{share["name"]}] force user = {forced[0]} ({forced[1]}:{forced[2]}) '
                        f'could not be resolved to a uid, so the account of {name} is not known')
                close_flag = next((f for f, target in CLOSE_FLAGS.items() if target == name), None)
                commands.append({
                    'parameter': name, 'share': share['name'], 'template': template, 'command': value,
                    'implicit_share': share['implicit'],
                    'copied_from': share['copied'].get(name),
                    'account': user_account if runs_as_user else account, 'trigger': trigger,
                    'file': path, 'line': line,
                    'forced_user': forced[0] if runs_as_user and forced[0] else None,
                    'root_for_admin_users': admins if runs_as_user else None,
                    'share_available': available,
                    'refuses_connection_on_failure': _bool(params.get(close_flag), False) if close_flag else False,
                    'primary_group': None, 'client_supplied_program': False,
                    'invocation': 'shell', 'runs_as_written': True,
                })
            if share['name'].upper() in added_upper:
                continue  # IPC shares have no file system: smbd never asks them for free space or file closes
            for name, spec in FILE_COMMANDS.items():
                value, path, line = params.get(name, ('', '', 0))
                if not value:
                    continue
                if user_account not in ('connecting_user', 'root', 'forced_user'):
                    gap('unresolved_force_user', f'[{share["name"]}] force user = {forced[0]} ({forced[1]}:{forced[2]}) '
                        f'could not be resolved to a uid, so the account of {name} is not known')
                commands.append({
                    'parameter': name, 'share': share['name'], 'template': template, 'command': value,
                    'implicit_share': share['implicit'],
                    'copied_from': share['copied'].get(name),
                    'account': user_account, 'trigger': spec['trigger'],
                    'file': path, 'line': line,
                    'forced_user': forced[0] or None,
                    'root_for_admin_users': admins,
                    'share_available': available,
                    'refuses_connection_on_failure': False,
                    'primary_group': spec['primary_group'],
                    'client_supplied_program': spec['client_supplied_program'],
                    'invocation': spec['invocation'],
                    # smbd executes the whole dfree command value as one path, so a space means it never runs.
                    'runs_as_written': not (spec['invocation'] == 'program_path' and any(ch in _WS for ch in value)),
                })
            printing = params.get('printing', (DEFAULT_PRINTING, '', 0))
            if not _bool(params.get('printable'), False):
                continue
            library = printing[0] in _LIBRARY_BACKENDS
            for name, trigger in PRINT_COMMANDS.items():
                value, path, line = params.get(name, ('', '', 0))
                if not value:
                    continue
                if library:
                    if (path, line) != ('', 0):
                        notes.append(f'{path}:{line}: [{share["name"]}] {name} is ignored by the {printing[0]} print backend')
                    continue
                if (path, line) == ('', 0):
                    source = 'built_in_default'
                elif (path, line) == printing[1:] and value == PRINTING_DEFAULTS[printing[0]].get(name):
                    source = 'printing_default'
                else:
                    source = 'configured'
                kind = PRINT_ACCOUNTS[name]
                share_account = kind in ('share_account', 'root_and_share_account')
                if share_account and user_account not in ('connecting_user', 'root', 'forced_user'):
                    gap('unresolved_force_user', f'[{share["name"]}] force user = {forced[0]} ({forced[1]}:{forced[2]}) '
                        f'could not be resolved to a uid, so the account of {name} is not known')
                account = {'share_account': user_account, 'root_and_share_account': 'root'}.get(kind, kind)
                commands.append({
                    'parameter': name, 'share': share['name'], 'template': template, 'command': value,
                    'implicit_share': share['implicit'],
                    'copied_from': share['copied'].get(name),
                    'account': account, 'trigger': trigger,
                    'also_account': user_account if kind == 'root_and_share_account' else None,
                    'file': path or None, 'line': line or None,
                    'forced_user': forced[0] if share_account and forced[0] else None,
                    'root_for_admin_users': admins if share_account else None,
                    'share_available': available,
                    'refuses_connection_on_failure': False,
                    'primary_group': None, 'client_supplied_program': False,
                    'printing': printing[0], 'value_source': source,
                    'invocation': 'not_assessed', 'runs_as_written': None,
                })
    for command in commands:
        # Classify from every macro in the accepted command; only the displayed list is bounded,
        # so where a client-chosen macro appears cannot change the result.
        found = all_macros(command['parameter'], command['command'])
        command['macros'] = found[:MAX_MACROS]
        command['macros_truncated'] = len(found) > MAX_MACROS
        command['client_chosen_text'] = client_chosen_text(found)
    if len(commands) > MAX_COMMANDS:
        gap('too_many_commands', f'more than {MAX_COMMANDS} commands')
        commands = commands[:MAX_COMMANDS]
    for name in sorted(configured_not_evaluated):
        notes.append(f'{name} is configured but not evaluated in this increment')

    return {
        'schema': SCHEMA,
        'config_path': config_path,
        'loads': loads,
        'reject_reason': reject_reason,
        'commands': commands,
        'root_commands': [c for c in commands if (c['account'] == 'root' or c.get('root_for_admin_users'))
                          and c['share_available'] is not False and c['runs_as_written'] is not False],
        'client_text_root_commands': [c for c in commands if c['client_chosen_text']
                                      and (c['account'] == 'root' or c.get('root_for_admin_users'))
                                      and c['share_available'] is not False and c['runs_as_written'] is not False],
        'shares': sorted(s['name'] for s in shares.values()) if loads else [],
        'configured_not_evaluated': sorted(configured_not_evaluated),
        'notes': notes[:64],
        'gaps': gaps,
        'complete': not gaps,
        'origin': 'not_assessed',
        'authorizes_response': False,
    }


def _bool(entry: tuple[str, str, int] | None, default: bool) -> bool:
    if entry is None:
        return default
    return entry[0].lower() in _TRUE


def _passwd_uids(text: str | None) -> dict[str, int] | None:
    if not isinstance(text, str):
        return None
    uids: dict[str, int] = {}
    for line in text.splitlines()[:100000]:
        fields = line.split(':')
        if len(fields) >= 3 and fields[0] and fields[2].isdigit():
            uids.setdefault(fields[0], int(fields[2]))
    return uids


def _forced_account(name: str, uids: dict[str, int] | None) -> str:
    """Account for ``preexec``/``postexec`` under ``force user``.

    ``root`` (or any name resolving to uid 0) is ``root``; another resolved name is
    ``forced_user``. A ``%`` macro, an unknown name or a missing ``/etc/passwd`` is
    ``not_assessed`` and the caller records a blocking gap.
    """
    if '%' in name:
        return 'not_assessed'
    if name == 'root':
        return 'root'
    if uids is None:
        return 'not_assessed'
    uid = uids.get(name, uids.get(name.lower()))
    if uid is None:
        return 'not_assessed'
    return 'root' if uid == 0 else 'forced_user'
