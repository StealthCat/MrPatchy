"""Pure rsnapshot invocation contract (roadmap F slice, #1530 increment 4).

Takes the cron and anacron jobs agents already report and says which of them run rsnapshot, as which
account, on which schedule, with which command and which configuration file.

Semantics come from ``rsnapshot-program.pl`` in rsnapshot 1.4.5 (``find_config_file``,
``parse_cmd_line_opts``) and Perl ``Getopt::Std``:

* Options are parsed by ``getopts('vtxqVDc:')`` while ``$ARGV[0]`` starts with ``-`` and one more
  character. ``--`` ends options. Flags cluster (``-vt``), and ``c`` takes the rest of its word or the
  next word as the configuration file. An unknown flag makes rsnapshot exit 1 before reading a file.
* The first word left is the command. ``help``, ``version``, ``version-only`` and
  ``check-config-version`` exit before the configuration is parsed; ``upgrade-config-file`` rewrites
  it. ``configtest`` parses and exits. ``du``, ``diff`` and ``get-latest-snapshot`` read snapshots and
  run ``cmd_du``/``cmd_rsnapshot_diff`` only. Every other word (``sync`` or a ``retain`` level) is a
  backup run: ``cmd_preexec``, ``backup_script``/``backup_exec``, ``cmd_postexec`` and the configured
  programs run, as the invoking account. ``-t`` only prints the commands, so none of them run.
* Extra words after a command other than ``du``, ``diff`` or ``sync`` make rsnapshot exit 1.
* Without ``-c`` the configuration is ``/etc/rsnapshot.conf`` (Debian builds with ``sysconfdir=/etc``).

Cron runs each command with ``/bin/sh -c`` (or the crontab's ``SHELL``). Only a plain command of
literal words, optional ``VAR=value`` prefixes and simple redirections is understood. Anything else that
mentions rsnapshot (pipes, lists, substitutions, wrappers such as ``nice``) is ``unknown`` with a named
reason, never "does not run rsnapshot". Scripts run by ``run-parts`` or by a job, and systemd timers,
are not read; they are stated gaps.

It performs no I/O, never runs anything and never authorizes a response action.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any

CONTRACT_VERSION = 1
SOURCE_VERSIONS = ('rsnapshot 1.4.5 (rsnapshot-program.pl parse_cmd_line_opts)', 'Perl Getopt::Std getopts')
DEFAULT_CONFIG = '/etc/rsnapshot.conf'
FLAGS = frozenset('vtxqVD')
EXITS_EARLY = frozenset(('help', 'version', 'version-only', 'check-config-version'))
READ_ONLY = {'du': 'runs cmd_du over the snapshots', 'diff': 'runs cmd_rsnapshot_diff over two snapshots',
             'get-latest-snapshot': 'prints the newest snapshot path'}
EXTRA_ARGS = frozenset(('du', 'diff', 'sync'))
POSIX_SHELLS = frozenset(('/bin/sh', '/bin/dash', '/bin/bash', '/usr/bin/sh', '/usr/bin/dash', '/usr/bin/bash'))
MAX_JOBS = 4096
MAX_RESULTS = 128
NOT_OBSERVED = (
    'Scripts that cron runs through run-parts (/etc/cron.daily and similar) or that a job calls are not read, '
    'so rsnapshot started from inside them is not listed.',
    'systemd timers and services that start rsnapshot are not evaluated.',
    'Whether the rsnapshot program exists, and which file a bare rsnapshot resolves to on PATH, is not observed.',
    'Whether a level is a retain or interval name in the configuration is not checked.',
)
NOT_A_VERDICT = 'Scheduling text only. This is not a safety verdict and origin is not assessed.'

_ASSIGNMENT = re.compile(r'[A-Za-z_][A-Za-z0-9_]*=')
_SPECIAL = frozenset(';&|()`$*?[~{}!\n#')


def _words(command: str) -> tuple[list[tuple[str, bool, bool]], str | None]:
    """Split one POSIX sh command of literal words. Returns ``[(word, quoted, needs_target)]`` with redirections
    removed (``needs_target`` marks a bare operator whose target is the next word), or a reason it is not one."""
    words: list[tuple[str, bool, bool]] = []
    i, n = 0, len(command)
    while True:
        while i < n and command[i] in ' \t':
            i += 1
        if i >= n:
            return words, None
        out: list[str] = []
        quoted = False
        redirect: str | None = None
        while i < n and command[i] not in ' \t':
            c = command[i]
            if c == "'":
                end = command.find("'", i + 1)
                if end < 0:
                    return [], 'unterminated_quote'
                out.append(command[i + 1:end])
                quoted, i = True, end + 1
            elif c == '"':
                j = i + 1
                while j < n and command[j] != '"':
                    if command[j] in '$`\\':
                        return [], 'shell_expansion'
                    j += 1
                if j >= n:
                    return [], 'unterminated_quote'
                out.append(command[i + 1:j])
                quoted, i = True, j + 1
            elif c == '\\':
                if i + 1 >= n:
                    return [], 'trailing_backslash'
                out.append(command[i + 1])
                quoted, i = True, i + 2
            elif c in '<>' and not quoted and all(ch.isdigit() for ch in ''.join(out)):
                # A redirection operator (optionally fd-prefixed); _strip_redirections drops it and its target.
                j = i + 2 if command[i:i + 2] in ('>>', '>|', '<>', '>&', '<&') else i + 1
                op = command[i:j]
                out.append(op)
                redirect = ''.join(out)
                i = j
                if op.endswith('&'):
                    j = i
                    while j < n and (command[j].isdigit() or command[j] == '-'):
                        j += 1
                    if j == i or (j < n and command[j] not in ' \t'):
                        return [], 'shell_syntax'
                    out.append(command[i:j])
                    i = j
            elif (c in _SPECIAL and not (c == '#' and out)) or c in '<>':
                return [], 'shell_syntax'
            else:
                out.append(c)
                i += 1
        word = ''.join(out)
        if redirect is None:
            words.append((word, quoted, 'word'))
        else:
            # The operator alone takes the next word as its target; '>&1' and '>file' carry their own.
            bare = word == redirect and not redirect.endswith('&')
            words.append((word, quoted, 'redirect_bare' if bare else 'redirect'))


def _strip_redirections(words: list[tuple[str, bool, str]]) -> tuple[list[tuple[str, bool]], str | None]:
    kept: list[tuple[str, bool]] = []
    k = 0
    while k < len(words):
        word, quoted, kind = words[k]
        if kind == 'redirect_bare':
            if k + 1 >= len(words) or words[k + 1][2] != 'word':
                return [], 'redirection_without_target'
            k += 2
            continue
        if kind == 'redirect':
            k += 1
            continue
        kept.append((word, quoted))
        k += 1
    return kept, None


def parse_argv(argv: list[str]) -> dict[str, Any]:
    """Apply rsnapshot 1.4.5's Getopt::Std option rules to the words after the program."""
    flags: list[str] = []
    config: str | None = None
    k = 0
    while k < len(argv) and len(argv[k]) > 1 and argv[k].startswith('-'):
        word = argv[k]
        k += 1
        if word == '--':
            break
        if word in ('--help', '--version'):
            # Getopt::Std prints its help or version text and carries on (STANDARD_HELP_VERSION is unset).
            flags.append(word)
            continue
        rest = word[1:]
        while rest:
            flag, rest = rest[0], rest[1:]
            if flag == 'c':
                if rest:
                    config, rest = rest, ''
                elif k < len(argv):
                    config = argv[k]
                    k += 1
                else:
                    return {'state': 'exits', 'reason': 'config_option_without_file', 'flags': flags}
            elif flag in FLAGS:
                flags.append(flag)
            else:
                return {'state': 'exits', 'reason': 'unknown_option', 'option': f'-{flag}', 'flags': flags}
    remaining = argv[k:]
    command = remaining[0] if remaining else None
    result: dict[str, Any] = {'flags': flags, 'command': command, 'config': config or DEFAULT_CONFIG,
                              'config_from_option': config is not None, 'arguments': remaining[1:]}
    if command is None or command == '':
        return {**result, 'state': 'exits', 'reason': 'no_command_shows_usage'}
    if len(remaining) > 1 and command not in EXTRA_ARGS:
        return {**result, 'state': 'exits', 'reason': 'extra_arguments'}
    if command in EXITS_EARLY:
        return {**result, 'state': 'exits', 'reason': 'informational_command'}
    if command == 'upgrade-config-file':
        return {**result, 'state': 'rewrites_config', 'reason': 'upgrade_config_file'}
    if command == 'configtest':
        return {**result, 'state': 'parses_config_only'}
    if command in READ_ONLY:
        return {**result, 'state': 'read_only', 'detail': READ_ONLY[command]}
    if 't' in flags:
        return {**result, 'state': 'test_only', 'detail': '-t prints the backup commands without running them'}
    return {**result, 'state': 'backup_run', 'level': command}


def _mentions(command: str) -> bool:
    return 'rsnapshot' in command.casefold()


def assess_command(command: str, *, shell: str | None = None) -> dict[str, Any] | None:
    """Return the rsnapshot invocation one cron command makes, ``unknown`` when it mentions rsnapshot in a
    form not modelled, or None when it does not mention rsnapshot."""
    if not isinstance(command, str) or not _mentions(command):
        return None
    if shell is not None and shell not in POSIX_SHELLS:
        return {'state': 'unknown', 'reason': 'non_posix_shell', 'shell': shell}
    words, reason = _words(command)
    kept: list[tuple[str, bool]] = []
    if reason is None:
        kept, reason = _strip_redirections(words)
    if reason is not None:
        return {'state': 'unknown', 'reason': reason}
    k = 0
    # Only an unquoted NAME=value prefix is an assignment for sh.
    while k < len(kept) and not kept[k][1] and _ASSIGNMENT.match(kept[k][0]):
        k += 1
    argv = [w for w, _ in kept[k:]]
    if not argv:
        return {'state': 'unknown', 'reason': 'assignment_only'}
    program = argv[0]
    if posixpath.basename(program) != 'rsnapshot':
        if any(posixpath.basename(w) == 'rsnapshot' for w in argv[1:]):
            return {'state': 'unknown', 'reason': 'started_through_another_program', 'program': program}
        return {'state': 'unknown', 'reason': 'mentions_rsnapshot', 'program': program}
    result = {'program': program, 'path_lookup': '/' not in program, **parse_argv(argv[1:])}
    if result['state'] == 'exits':
        return result
    config = result['config']
    if not config.startswith('/'):
        result['config_state'] = 'relative_to_job_directory'
    elif config == DEFAULT_CONFIG:
        # Only the exact path names the evaluated file; '..', '.', '//' or symlinked components are resolved
        # by the kernel at run time and are not observed, so they stay unobserved like any other -c file.
        result['config_state'] = 'default_config'
    else:
        result['config_state'] = 'alternate_config_not_collected'
    return result


def assess(jobs: Any) -> dict[str, Any]:
    """Resolve which reported cron/anacron jobs run rsnapshot.

    ``jobs`` lists ``{'mechanism': 'cron'|'anacron', 'path', 'line', 'account', 'command', ...}`` with
    the agent's ``schedule``/``period_days``/``period_name``, ``shell``, ``redacted``,
    ``command_truncated`` and the controller's ``loading`` state for the file.
    """
    gaps: list[dict[str, Any]] = []
    if not isinstance(jobs, list):
        gaps.append({'reason': 'input_malformed', 'blocking': True})
        jobs = []
    if len(jobs) > MAX_JOBS:
        gaps.append({'reason': 'too_many_jobs', 'limit': MAX_JOBS, 'blocking': True})
        jobs = []
    invocations: list[dict[str, Any]] = []
    for job in jobs:
        if not isinstance(job, dict) or not isinstance(job.get('command'), str):
            gaps.append({'reason': 'input_malformed', 'blocking': True})
            continue
        found = assess_command(job['command'], shell=job.get('shell'))
        if found is None:
            continue
        source = {k: job[k] for k in ('mechanism', 'path', 'line') if k in job}
        row: dict[str, Any] = {**found, 'source': source, 'account': job.get('account'),
                               'command_text': job['command'][:512]}
        for key in ('schedule', 'period_days', 'period_name', 'delay_minutes', 'loading'):
            if job.get(key) is not None:
                row[key] = job[key]
        # Only a cron file cron_loading found eligible is known to be loaded. A skipped file never runs; an
        # unknown or unassessed one (user crontabs, anacrontab) stays uncertain.
        row['scheduled'] = {'eligible': 'yes', 'skipped': 'no'}.get(job.get('loading'), 'uncertain') \
            if job.get('mechanism') == 'cron' else 'uncertain'
        if job.get('redacted') or job.get('command_truncated'):
            row['inexact'] = True
            gaps.append({'reason': 'command_redacted_or_truncated', **source, 'blocking': True})
        if found['state'] == 'unknown':
            gaps.append({'reason': found['reason'], **source, 'blocking': True})
        elif found.get('config_state') == 'alternate_config_not_collected':
            gaps.append({'reason': 'alternate_config_not_collected', 'config': found['config'][:300], **source,
                         'blocking': True})
        elif found.get('config_state') == 'relative_to_job_directory':
            gaps.append({'reason': 'relative_config_path', **source, 'blocking': True})
        if len(invocations) < MAX_RESULTS:
            invocations.append(row)
        elif not any(g['reason'] == 'results_truncated' for g in gaps):
            gaps.append({'reason': 'results_truncated', 'limit': MAX_RESULTS, 'blocking': True})
    backups = [i for i in invocations if i['state'] == 'backup_run' and i['scheduled'] == 'yes']
    uncertain = [i for i in invocations if i['state'] == 'backup_run' and i['scheduled'] == 'uncertain']
    return {
        'contract_version': CONTRACT_VERSION,
        'source_versions': list(SOURCE_VERSIONS),
        'invocations': invocations,
        'backup_runs': len(backups),
        'backup_accounts': sorted({str(i['account']) for i in backups if i.get('account') is not None}),
        'uncertain_backup_runs': len(uncertain),
        'uncertain_backup_accounts': sorted({str(i['account']) for i in uncertain if i.get('account') is not None}),
        'not_loaded_backup_runs': sum(i['state'] == 'backup_run' and i['scheduled'] == 'no' for i in invocations),
        'unknown': sum(i['state'] == 'unknown' for i in invocations),
        'complete': False,
        'gaps': gaps,
        'not_observed': list(NOT_OBSERVED),
        'origin': 'not_assessed',
        'not_a_verdict': NOT_A_VERDICT,
        'authorizes_response': False,
    }
