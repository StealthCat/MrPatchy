"""Opt-in comparison with the unmodified rsnapshot script from Ubuntu Noble or Debian Trixie."""
import hashlib
import os
from pathlib import Path
import re
import subprocess

import pytest

from app.rsnapshot_commands import assess_config

SCRIPT_SHA256 = {
    '164d7212db10a65934183441c2be67bdb5f6f449f8e67ac955f9b8a3975599e7',  # Noble 1.4.5-2
    '0e695fe55ed361919e22c5e75e06ebb2b0ced6d5b337962144ad849dc12fd788',  # Trixie 1.5.1-1
}


@pytest.fixture
def native(tmp_path):
    executable = os.environ.get('MRPATCHY_TEST_RSNAPSHOT')
    if not executable:
        pytest.skip('Set MRPATCHY_TEST_RSNAPSHOT to the extracted Noble or Trixie executable')
    binary = Path(executable).resolve(strict=True)
    assert hashlib.sha256(binary.read_bytes()).hexdigest() in SCRIPT_SHA256
    # The native program can invoke a shell. Only use generated, literal paths.
    assert re.fullmatch(r'/[a-zA-Z0-9./_-]+', str(tmp_path))
    rsync = os.environ.get('MRPATCHY_TEST_RSYNC', '/usr/bin/rsync')
    assert re.fullmatch(r'/[a-zA-Z0-9./_-]+', rsync)
    env = {'HOME': str(tmp_path), 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}
    for key in ('PERL5LIB', 'LD_LIBRARY_PATH'):
        if os.environ.get('MRPATCHY_TEST_' + key):
            env[key] = os.environ['MRPATCHY_TEST_' + key]
    return binary, rsync, env


@pytest.mark.parametrize('directive', [
    'config_version\t1.0', 'verbose\t0', 'loglevel\t6', 'sync_first\tyes',
    'rsync_numtries\t-1', 'link_dest\t2', 'rsync_short_args\tbad',
    'retain\tsync\t2', 'retain\tsecond\t0', 'lockfile\trelative',
    'backup_script\t/bin/true\tlocal/',
])
def test_rejected_configuration(tmp_path, native, directive):
    binary, rsync, env = native
    config = tmp_path / 'invalid.conf'
    text = (f'config_version\t1.2\nsnapshot_root\t{tmp_path}/snap/\ncmd_rsync\t{rsync}\n'
            f'retain\talpha\t2\nbackup\t{tmp_path}/src/\tlocal/\n{directive}\n')
    (tmp_path / 'src').mkdir()
    config.write_text(text)
    result = assess_config([dict(path=str(config), state='regular', text=text)], config_path=str(config))
    assert result['rejected_by_parser'] and result['backup_commands_run'] is False
    assert result['config_errors'][0]['line'] == (5 if directive.startswith('backup_script') else 6)
    proc = subprocess.run([str(binary), '-c', str(config), 'configtest'], timeout=15,
                          cwd=tmp_path, env=env, text=True, capture_output=True)
    assert proc.returncode != 0 and directive.split('\t')[0] in proc.stderr, proc.stderr


@pytest.mark.parametrize('fail_pre', [False, True])
@pytest.mark.parametrize('relative', [False, True])
def test_native_snapshot_commands(tmp_path, fail_pre, relative, native):
    binary, rsync, env = native
    src = tmp_path / 'src'
    src.mkdir()
    (src / 'payload').write_text('sample')
    log = tmp_path / 'calls'
    hook = tmp_path / 'hook'
    hook.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> ' + str(log) +
                    '\nif [ "$1" = pre ]; then exit ' + str(int(fail_pre)) + '; fi\nexit 0\n')
    hook.chmod(0o700)
    config = tmp_path / 'test.conf'
    levels = tmp_path / 'levels'
    include = levels.name if relative else str(levels)
    levels.write_text('retain\talpha\t2\n')
    config.write_text(
        f'config_version\t1.2\nsnapshot_root\t{tmp_path}/snap/\ncmd_rsync\t{rsync}\n'
        f'lockfile\t{tmp_path}/test.pid\ninclude_conf\t{include}\n'
        f'cmd_preexec\t{hook} pre one\tdropped\ncmd_postexec\t{hook} post\n'
        f'backup\t{src}/\tlocal/\nbackup_script\t{hook} script\tscr/\n'
        f'backup_exec\t{hook} exec\n')
    records = [dict(path=str(p), state='regular', text=p.read_text()) for p in (config, levels)]
    records[1]['path'] = include
    result = assess_config(records, config_path=str(config))
    assert result['complete'], result
    commands = {item['kind']: item for item in result['commands']}
    assert commands['cmd_preexec']['on_failure'] == 'aborts_rsnapshot'
    order = ['cmd_preexec'] if fail_pre else ['cmd_preexec', 'backup_script', 'backup_exec', 'cmd_postexec']
    expected = [' '.join(commands[k]['argv'][1:]) for k in order]
    proc = subprocess.run([str(binary), '-c', str(config), 'alpha'], timeout=30, cwd=tmp_path,
                          env=env,
                          text=True, capture_output=True)
    assert (proc.returncode != 0) == fail_pre, proc.stderr
    assert log.read_text().splitlines() == expected
    assert bool(list((tmp_path / 'snap').rglob('payload'))) != fail_pre
