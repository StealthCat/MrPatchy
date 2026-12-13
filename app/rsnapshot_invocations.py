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

Increment 5 adds which level a backup run names, from the ``retain``/``interval`` and ``sync_first`` lines of
the selected configuration (``parse_config_file``, ``validate_config_file``, ``get_interval_data`` and
``handle_interval``):

* Levels are kept in file order. A name must match ``^[\\w\\d]+$`` (ASCII, because rsnapshot reads bytes), must not
  be a reserved word and needs a positive integer count; otherwise the configuration is rejected.
* With no level rsnapshot exits 1. A first level kept once with a second level configured also exits 1.
* ``sync`` exits 1 unless ``sync_first 1``. With it, ``sync`` runs ``cmd_preexec``, the backups and
  ``cmd_postexec``.
* The first (lowest) level runs ``cmd_preexec``, rotates, backs up and runs ``cmd_postexec``, or only rotates
  when ``sync_first 1``. Any other configured level only rotates, so no hook or backup command runs.
* A name that is not configured bails with ``Interval "x" unknown`` before any hook runs. rsnapshot has already
  logged its start, taken the lock file and created ``snapshot_root`` by then.

The level list is only known from a complete configuration with reported includes expanded in place.
Otherwise each run's level is ``not_checked`` with a named reason.

Cron runs each command with ``/bin/sh -c`` (or the crontab's ``SHELL``). Only a plain command of
literal words, optional ``VAR=value`` prefixes and simple redirections is understood. Anything else that
mentions rsnapshot (pipes, lists, substitutions, wrappers such as ``nice``) is ``unknown`` with a named
reason, never "does not run rsnapshot". Scripts run by ``run-parts`` or by a job remain unobserved.
Timer observations are displayed separately by the inventory view.

It performs no I/O, never runs anything and never authorizes a response action.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any

CONTRACT_VERSION = 2
SOURCE_VERSIONS = ('rsnapshot 1.4.5 (rsnapshot-program.pl parse_cmd_line_opts, get_interval_data, handle_interval)', 'Perl Getopt::Std getopts')
DEFAULT_CONFIG = '/etc/rsnapshot.conf'
FLAGS = frozenset('vtxqVD')
EXITS_EARLY = frozenset(('help', 'version', 'version-only', 'check-config-version'))
READ_ONLY = {'du': 'runs cmd_du over the snapshots', 'diff': 'runs cmd_rsnapshot_diff over two snapshots',
             'get-latest-snapshot': 'prints the newest snapshot path'}
EXTRA_ARGS = frozenset(('du', 'diff', 'sync'))
POSIX_SHELLS = frozenset(('/bin/sh', '/bin/dash', '/bin/bash', '/usr/bin/sh', '/usr/bin/dash', '/usr/bin/bash'))
MAX_JOBS = 4096
MAX_RESULTS = 128
MAX_LEVELS_SHOWN = 64
NOT_OBSERVED = (
    'Scripts that cron runs through run-parts (/etc/cron.daily and similar) or that a job calls are not read, '
    'so rsnapshot started from inside them is not listed.',
    'Cron counts exclude timer triggers. Arbitrary timer targets are not evaluated.',
    'Whether the rsnapshot program exists, and which file a bare rsnapshot resolves to on PATH, is not observed.',
    'Levels require an observed configuration. Other validate_config_file exits (no backup point, '
    'no_create_root without snapshot_root) and lock-file contention are not evaluated.',
)
RESERVED_WORDS = frozenset(('archive', 'check-config-version', 'configtest', 'diff', 'delete', 'du',
                            'get-latest-snapshot', 'help', 'history', 'list', 'print-config', 'restore', 'rollback',
                            'sync', 'upgrade-config-file', 'version', 'version-only'))
LEVEL_DIRECTIVES = frozenset(('retain', 'interval'))
_LEVEL_NAME = re.compile(r'[A-Za-z0-9_]+\Z')
_COUNT = re.compile(r'[0-9]+\Z')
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


def config_levels(statements: Any, *, exact: bool = True, accepted: bool = True) -> dict[str, Any]:
    """Read the backup levels and ``sync_first`` from the logical lines of the default configuration.

    ``statements`` are ``{'line', 'directive', 'values'}`` records in file order (``values`` None when an older
    agent withheld them). ``exact`` is False when any line was redacted, cut or the statement list truncated;
    ``accepted`` is False when the rest of the configuration is already rejected by rsnapshot's parser.
    """
    if not isinstance(statements, list):
        return {'state': 'not_checked', 'reason': 'config_not_parsed'}
    if not exact:
        return {'state': 'not_checked', 'reason': 'config_lines_inexact'}
    levels: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    sync_first = False
    for item in statements:
        if not isinstance(item, dict):
            return {'state': 'not_checked', 'reason': 'config_not_parsed'}
        directive, values, line = item.get('directive'), item.get('values'), item.get('line')
        location = {'line': line}
        if item.get('file'):
            location['file'] = item['file']
        if directive == 'include_conf':
            return {'state': 'not_checked', 'reason': 'include_conf_not_collected', 'line': line}
        if directive not in LEVEL_DIRECTIVES and directive != 'sync_first':
            continue
        if values is None:
            return {'state': 'not_checked', 'reason': 'level_lines_not_reported_by_agent'}
        # Perl's split drops trailing empty fields, so an empty last field is undefined.
        fields = list(values)
        while fields and fields[-1] == '':
            fields.pop()
        value = fields[0] if fields else None
        if directive == 'sync_first':
            if value in ('0', '1'):
                sync_first = value == '1'
            else:
                errors.append({**location, 'reason': 'sync_first_not_0_or_1'})
            continue
        count = fields[1] if len(fields) > 1 else None
        if value is None:
            errors.append({**location, 'reason': 'level_blank'})
        elif value in RESERVED_WORDS:
            errors.append({**location, 'reason': 'level_reserved_word', 'name': value[:120]})
        elif not _LEVEL_NAME.match(value):
            errors.append({**location, 'reason': 'level_not_alphanumeric', 'name': value[:120]})
        elif count is None:
            errors.append({**location, 'reason': 'level_count_blank', 'name': value[:120]})
        elif not _COUNT.match(count) or int(count) <= 0:
            errors.append({**location, 'reason': 'level_count_not_positive', 'name': value[:120]})
        else:
            levels.append({'name': value, 'count': int(count), **location})
    if errors:
        return {'state': 'config_rejected', 'reason': 'level_lines_rejected', 'errors': errors[:32]}
    if not accepted:
        return {'state': 'config_rejected', 'reason': 'config_rejected_by_parser'}
    exits = None
    if not levels:
        exits = 'no_levels_configured'
    elif len(levels) > 1 and levels[0]['count'] == 1:
        exits = 'first_level_kept_once_with_higher_level'
    # The run is resolved against every configured name (rsnapshot 1.4.5 scans the whole interval array);
    # only the displayed ``levels`` list is bounded.
    return {'state': 'known', 'levels': levels[:MAX_LEVELS_SHOWN], 'level_names': [item['name'] for item in levels],
            'level_count': len(levels), 'sync_first': sync_first, **({'exits': exits} if exits else {})}


def check_level(found: dict[str, Any], levels: dict[str, Any]) -> dict[str, Any]:
    """What one default-configuration backup run does for its level (rsnapshot 1.4.5 handle_interval)."""
    if levels.get('state') != 'known':
        return {'level_check': levels.get('state', 'not_checked'), 'level_reason': levels.get('reason')}
    if levels.get('exits'):
        return {'state': 'exits', 'reason': levels['exits'], 'level_check': 'exits_before_level'}
    level, sync_first = found['level'], levels['sync_first']
    names = levels.get('level_names')
    if not isinstance(names, list):
        names = [item['name'] for item in levels['levels']]
    if level == 'sync':
        if not sync_first:
            return {'state': 'exits', 'reason': 'sync_first_disabled', 'level_check': 'sync'}
        return {'level_check': 'sync', 'runs': 'hooks_and_backups'}
    if level not in names:
        return {'state': 'exits', 'reason': 'unknown_level', 'level_check': 'unknown_level'}
    if names.index(level) == 0:
        return {'level_check': 'lowest_level', 'runs': 'rotation_only' if sync_first else 'hooks_and_backups'}
    return {'level_check': 'higher_level', 'runs': 'rotation_only', 'level_position': names.index(level) + 1}


def assess(jobs: Any, levels: dict[str, Any] | None = None, *, alternates=None) -> dict[str, Any]:
    """Resolve which reported cron/anacron jobs run rsnapshot.

    ``jobs`` lists ``{'mechanism': 'cron'|'anacron', 'path', 'line', 'account', 'command', ...}`` with
    the agent's ``schedule``/``period_days``/``period_name``, ``shell``, ``redacted``,
    ``command_truncated`` and the controller's ``loading`` state for the file. ``levels`` is
    ``config_levels()`` for the default configuration. Optional alternates are indexed by exact path.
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
        if (found.get('config_state') == 'alternate_config_not_collected'
                and found['config'] in (alternates or {}) and not job.get('redacted')
                and not job.get('command_truncated')):
            found['config_state'] = 'alternate_config_observed'
            if found['state'] == 'backup_run':
                found.update(check_level(found, alternates[found['config']]))
        if levels is not None and found['state'] == 'backup_run' and found.get('config_state') == 'default_config':
            found = {**found, **check_level(found, levels)}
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
        elif found.get('level_check') in ('not_checked', 'config_rejected'):
            gaps.append({'reason': 'level_not_checked', 'detail': found.get('level_reason'), **source, 'blocking': True})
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
        'unknown_level_runs': sum(i.get('reason') == 'unknown_level' for i in invocations),
        'hook_runs': sum(i.get('runs') == 'hooks_and_backups' and i['scheduled'] == 'yes' for i in invocations),
        **({'levels': levels} if levels is not None else {}),
        'complete': False,
        'gaps': gaps,
        'not_observed': list(NOT_OBSERVED),
        'origin': 'not_assessed',
        'not_a_verdict': NOT_A_VERDICT,
        'authorizes_response': False,
    }
