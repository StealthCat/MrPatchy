"""Run as an unprivileged user with PostgreSQL 16 bin on PATH and the repo on PYTHONPATH.

Only initdb and postgres -C run. All data and configuration are temporary.
"""
import os
import subprocess
import tempfile
from pathlib import Path

from app import postgresql_commands as pc


def check():
    if not hasattr(os, 'geteuid') or os.geteuid() == 0:
        raise SystemExit('Use an unprivileged Linux account')
    version = subprocess.check_output(['postgres', '--version'], text=True, timeout=10).strip()
    if not version.startswith('postgres (PostgreSQL) 16.'):
        raise SystemExit('Expected PostgreSQL 16')
    with tempfile.TemporaryDirectory() as tmp:
        data = Path(tmp) / 'data'
        subprocess.run(['initdb', '--no-sync', '--locale=C', '--auth-local=peer', '--auth-host=reject', '-D', data], check=True, timeout=60,
                       stdout=subprocess.DEVNULL)
        main = data / 'postgresql.conf'
        auto = data / 'postgresql.auto.conf'
        directory = data / 'conf.d'
        directory.mkdir()
        early = directory / '10-first.conf'
        late = directory / '20-last.conf'
        late.write_text("archive_command = 'from ''last'' file'\n")
        early.write_text("archive_command = 'early'\n")
        for config, override, expected in (
            ("include_dir 'conf.d'\n", '', "from 'last' file"),
            ("include_dir 'conf.d'\narchive_command = 'main'\n", '', 'main'),
            ("include_dir 'conf.d'\n", "archive_command = 'auto'\n", 'auto'),
            ("archive_command = 'unterminated\n", '', None),
        ):
            main.write_text("archive_mode = on\n" + config)
            auto.write_text(override)
            files = {str(p): {'state': 'regular', 'text': p.read_text()} for p in (main, early, late, auto)}
            result = pc.assess(files, config_file=str(main), data_dir=str(data),
                               directories={str(directory): {'state': 'present', 'entries': [
                                   {'name': p.name, 'kind': 'file'} for p in (late, early)]}})
            native = subprocess.run(['postgres', '-D', data, '-C', 'archive_command'], cwd=tmp,
                                    capture_output=True, text=True, timeout=15)
            assert result['authorizes_response'] is False
            if expected is None:
                assert native.returncode != 0 and result['has_errors']
                assert 'syntax error' in native.stderr, native.stderr
            else:
                assert native.returncode == 0, native.stderr
                assert not result['has_errors'] and not result['gaps'], result['gaps']
                assert result['settings']['archive_command']['value'] == native.stdout.rstrip('\n') == expected
    print(version, 'passed four configuration comparisons')


if __name__ == '__main__':
    check()
