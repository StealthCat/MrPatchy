"""Normalized Ubuntu 26.04 autofs 5.1.9-1.2ubuntu4 dump results. No native execution in CI."""
import pytest

from app import autofs_program_maps as maps


PROGRAM = '/etc/auto.prog'
MASTER = '/etc/auto.master'
DIRECTORY = '/etc/auto.master.d'
FILES = {
    MASTER: '/explicit program:/etc/auto.prog\n/untyped /etc/auto.prog\n/forced file:/etc/auto.prog\n'
            '/relative auto.data\n/data /etc/auto.data\n+dir:/etc/auto.master.d\n',
    DIRECTORY + '/site.autofs': '/projects program:/etc/auto.prog\n',
    '/etc/auto.data': 'x -fstype=bind :/empty\n',
    PROGRAM: '',
}


def compare(mode, **extra):
    stats = {key: {'kind': 'regular', 'mode': 0o644} for key in FILES}
    stats[DIRECTORY] = {'kind': 'directory', 'mode': 0o755}
    stats[PROGRAM] = {'kind': 'regular', 'mode': mode, **extra}
    return maps.evaluate_master(MASTER, files=FILES, stats=stats, dirs={DIRECTORY: ['site.autofs']},
                                nss_sources=['files'], amd_mount_paths=[])


@pytest.mark.parametrize('override, mode, explicit, inferred', [
    (False, 0o744, 'program', 'program'), (True, 0o744, 'program', 'program'),
    (False, 0o654, 'refused', 'file'), (True, 0o654, 'program', 'file'),
    (False, 0o645, 'refused', 'file'), (True, 0o645, 'program', 'file'),
    (False, 0o644, 'refused', 'file'), (True, 0o644, 'refused', 'file'),
])
def test_dump_with_and_without_dac_override(override, mode, explicit, inferred):
    # Synthetic files belong to uid 0. Without override, the owner's bits apply.
    result = compare(mode, execute_access=bool(mode & (0o111 if override else 0o100)))
    assert [(e['mount_point'], e['resolved']) for e in result['entries']] == [
        ('/explicit', explicit), ('/untyped', inferred), ('/forced', 'file'), ('/relative', 'file'),
        ('/data', 'file'), ('/projects', explicit)]
    assert result['complete'] and not result['authorizes_response']


@pytest.mark.parametrize('value', [None, 'yes', 1, 0, []])
def test_uncertain_access_never_confirms_execution(value):
    result = compare(0o744, execute_access=value)
    assert not result['complete'] and not result['programs']
    assert 'execute_access_unknown' in {g['code'] for g in result['gaps']}


def test_explicit_access_cannot_override_missing_execute_bits_or_file_type():
    assert not compare(0o644, execute_access=True)['programs']
    assert not compare(0o744, execute_access=False)['programs']
    assert len(compare(0o744)['programs']) == 3
