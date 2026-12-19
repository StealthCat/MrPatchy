"""Run as an unprivileged user with PostgreSQL binaries on PATH and the repo on PYTHONPATH.

The default major is 16. Pass --major to verify another tested version explicitly.
Only initdb and postgres -C run. All data and configuration are temporary.
"""
import argparse
import os
import subprocess
import tempfile
from pathlib import Path

from app import postgresql_commands as pc


def check(major=16):
    if not hasattr(os, 'geteuid') or os.geteuid() == 0:
        raise SystemExit('Use an unprivileged Linux account')
    # The negative cases below check the native English syntax diagnostic.
    os.environ['LC_ALL'] = 'C'
    version = subprocess.check_output(['postgres', '--version'], text=True, timeout=10).strip()
    if not version.startswith(f'postgres (PostgreSQL) {major}.'):
        raise SystemExit(f'Expected PostgreSQL {major}, found {version}')
    init_version = subprocess.check_output(['initdb', '--version'], text=True, timeout=10).strip()
    if not init_version.startswith(f'initdb (PostgreSQL) {major}.'):
        raise SystemExit(f'Expected initdb {major}, found {init_version}')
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
        hidden = directory / '.last.conf'
        backup = directory / '99.conf.bak'
        for ignored in (hidden, backup):
            ignored.write_text("archive_command = 'invalid if read\n")
        cases = (
            ("include_dir 'conf.d'\n", '', "from 'last' file"),
            ("include_dir 'conf.d'\narchive_command = 'main'\n", '', 'main'),
            ("include_dir 'conf.d'\n", "archive_command = 'auto'\n", 'auto'),
            ("archive_command = 'unterminated\n", '', None),
            ("include_if_exists 'missing.conf'\narchive_command = 'fallback'\n", '', 'fallback'),
            ("include 'conf.d/10-first.conf'\n", '', 'early'),
            ("ARCHIVE_COMMAND 'first'\narchive_command 'last # value' # comment\n", '', 'last # value'),
            ("archive_command = 'main'\n", "archive_command = 'unterminated\n", None),
        )
        for config, override, expected in cases:
            main.write_text("archive_mode = on\n" + config)
            auto.write_text(override)
            files = {str(p): {'state': 'regular', 'text': p.read_text()} for p in (main, early, late, auto, hidden, backup)}
            files[str(data / 'missing.conf')] = {'state': 'absent'}
            result = pc.assess(files, config_file=str(main), data_dir=str(data),
                               directories={str(directory): {'state': 'present', 'entries': [
                                   {'name': p.name, 'kind': 'file'} for p in (late, early, hidden, backup)]}})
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
    print(version, 'passed', len(cases), 'configuration comparisons')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--major', type=int, default=16, choices=(13, 14, 16, 17, 18))
    check(parser.parse_args().major)
