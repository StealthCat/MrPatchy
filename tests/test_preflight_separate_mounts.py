"""Separate /boot, /boot/efi and /var capacity in agent telemetry and patch preflight (#2089, #342 slice)."""
import json
from types import SimpleNamespace

import pytest

from app import agent_fleet_health as fleet
from app import patch_preflight as preflight
from app import resource_attention_notifications as attention
from target import agent

NOW = 1_800_000_000.0
ROOT_DEV = 1


def statvfs_for(values):
    """statvfs stub: per-path (blocks, bavail, files, favail) with 1 KiB blocks."""
    def statvfs(path):
        value = values[path]
        if isinstance(value, BaseException):
            raise value
        blocks, bavail, files, favail = value
        return SimpleNamespace(f_frsize=1024, f_bsize=1024, f_blocks=blocks, f_bfree=bavail, f_bavail=bavail,
                               f_files=files, f_ffree=favail, f_favail=favail)
    return statvfs


def stat_for(devices):
    """os.lstat stub: path -> device number, 'link' for a symlink on the root device, or an exception."""
    def stat(path):
        value = devices.get(path, FileNotFoundError(path))
        if isinstance(value, BaseException):
            raise value
        if value == 'link':
            return SimpleNamespace(st_dev=ROOT_DEV, st_ino=10 + len(path), st_mode=0o120777)
        return SimpleNamespace(st_dev=value, st_ino=10 + len(path), st_mode=0o040755)
    return stat


def by_path(record):
    return {entry['path']: entry for entry in record['paths']}


def test_agent_reports_only_separate_mount_points_with_capacity():
    stat = stat_for({'/': ROOT_DEV, '/boot': 2, '/boot/efi': 3, '/var': ROOT_DEV})
    statvfs = statvfs_for({'/boot': (1000, 50, 100, 90), '/boot/efi': (500, 400, 0, 0)})
    record = agent.separate_mounts_health(statvfs, stat, collected=12.5)
    assert record['version'] == 1 and record['collected'] == 12.5 and record['source'] == 'statvfs'
    paths = by_path(record)
    assert [entry['path'] for entry in record['paths']] == ['/boot', '/boot/efi', '/var']
    assert paths['/boot']['mount'] == 'separate' and paths['/boot']['applicability'] == 'supported'
    assert paths['/boot']['bytes'] == {'state': 'collected', 'unit': 'bytes', 'total': 1024000, 'available': 51200,
                                       'used': 1024000 - 51200}
    # vfat: no inode accounting is "unsupported", not a failure.
    assert paths['/boot/efi']['mount'] == 'separate' and paths['/boot/efi']['applicability'] == 'partial'
    assert paths['/boot/efi']['gaps'] == [{'signal': 'inodes', 'reason': 'unsupported'}]
    assert paths['/var'] == {'path': '/var', 'mount': 'not-separate'}


def test_agent_same_device_and_same_inode_as_parent_is_not_separate():
    """Review of 3f55256: a path resolving to its parent's device and inode must not duplicate the root signal."""
    def stat(path):
        return SimpleNamespace(st_dev=ROOT_DEV, st_ino=2, st_mode=0o040755)
    def statvfs(path):
        raise AssertionError('statvfs must not run for ' + path)
    record = agent.separate_mounts_health(statvfs, stat, collected=1)
    assert [entry['mount'] for entry in record['paths']] == ['not-separate'] * 3


def test_agent_symlinked_path_is_not_a_mount_point():
    def statvfs(path):
        raise AssertionError('statvfs must not run for ' + path)
    stat = stat_for({'/': ROOT_DEV, '/boot': 'link', '/var': 'link'})
    paths = by_path(agent.separate_mounts_health(statvfs, stat, collected=1))
    assert paths['/boot'] == {'path': '/boot', 'mount': 'not-separate'}
    assert paths['/var'] == {'path': '/var', 'mount': 'not-separate'}


def test_agent_real_symlink_to_parent_is_not_separate(tmp_path, monkeypatch):
    """Real lstat: a symlink pointing at its parent directory is not measured."""
    (tmp_path / 'boot').symlink_to(tmp_path)
    (tmp_path / 'var').mkdir()
    monkeypatch.setattr(agent, 'SEPARATE_MOUNTS', ((str(tmp_path / 'boot'), str(tmp_path)), (str(tmp_path / 'var'), str(tmp_path))))
    record = agent.separate_mounts_health(collected=1)
    assert [entry['mount'] for entry in record['paths']] == ['not-separate', 'not-separate']


def test_agent_absent_paths_are_not_separate_and_never_read_capacity():
    def statvfs(path):
        raise AssertionError('statvfs must not run for ' + path)
    record = agent.separate_mounts_health(statvfs, stat_for({'/': ROOT_DEV}), collected=1)
    assert record['paths'] == [{'path': p, 'mount': 'not-separate'} for p in ('/boot', '/boot/efi', '/var')]


def test_agent_unreadable_mount_point_is_unknown_with_reason():
    stat = stat_for({'/': ROOT_DEV, '/boot': PermissionError('/boot'), '/var': OSError('io')})
    paths = by_path(agent.separate_mounts_health(statvfs_for({}), stat, collected=1))
    assert paths['/boot'] == {'path': '/boot', 'mount': 'unknown', 'gaps': [{'signal': 'mount-point', 'reason': 'permission-denied'}]}
    assert paths['/var']['gaps'] == [{'signal': 'mount-point', 'reason': 'unavailable-or-malformed'}]
    # /boot/efi itself is absent, so it is not separate even though /boot cannot be read.
    assert paths['/boot/efi']['mount'] == 'not-separate'


def test_agent_unreadable_parent_is_unknown():
    stat = stat_for({'/': ROOT_DEV, '/boot': PermissionError('/boot'), '/boot/efi': 4})
    paths = by_path(agent.separate_mounts_health(statvfs_for({}), stat, collected=1))
    assert paths['/boot/efi'] == {'path': '/boot/efi', 'mount': 'unknown', 'gaps': [{'signal': 'mount-point', 'reason': 'permission-denied'}]}


def test_agent_separate_mount_with_failed_statvfs_keeps_capacity_unknown():
    stat = stat_for({'/': ROOT_DEV, '/var': 5})
    paths = by_path(agent.separate_mounts_health(statvfs_for({'/var': PermissionError('/var')}), stat, collected=1))
    assert paths['/var']['mount'] == 'separate' and paths['/var']['applicability'] == 'unknown'
    assert paths['/var']['bytes'] == {'state': 'unknown', 'unit': 'bytes'}
    assert paths['/var']['gaps'] == [{'signal': 'filesystem-capacity', 'reason': 'permission-denied'}]


def test_agent_malformed_stat_result_is_unknown():
    def stat(path):
        return SimpleNamespace(st_dev='x', st_ino=1, st_mode=0o040755)
    paths = by_path(agent.separate_mounts_health(statvfs_for({}), stat, collected=1))
    assert all(entry['mount'] == 'unknown' for entry in paths.values())


def test_agent_reads_the_real_host_without_error():
    record = agent.separate_mounts_health(collected=1)
    assert [entry['path'] for entry in record['paths']] == ['/boot', '/boot/efi', '/var']
    validated = fleet.separate_mounts({'mount_capacity': record})
    assert validated is not None and set(validated) == {'/boot', '/boot/efi', '/var'}


def test_telemetry_snapshot_includes_mount_capacity_with_the_same_collection_time():
    snapshot = agent.telemetry_snapshot(5, {}, {}, [], [], lambda: 20, statvfs_for({'/': (10, 5, 10, 5)}),
                                        mounts=lambda statvfs, collected: {'version': 1, 'collected': collected, 'paths': []})
    assert snapshot['mount_capacity'] == {'version': 1, 'collected': 20, 'paths': []}
    assert snapshot['device_health']['scope'] == {'kind': 'filesystem', 'path': '/'}


def capacity(total, available, unit='bytes'):
    return {'state': 'collected', 'unit': unit, 'total': total, 'available': available, 'used': total - available}


def telemetry(paths, **extra):
    record = {'collected': NOW - 30,
              'device_health': {'version': 1, 'bytes': capacity(1000, 500), 'inodes': capacity(100, 60, 'inodes')},
              'resource_pressure': {'version': 1, 'memory_capacity': capacity(1000, 600)},
              'clock_sync': {'version': 1, 'state': 'synchronized', 'unit': 'microseconds', 'kernel_unsync': False,
                             'max_error': 1000, 'estimated_error': 10, 'offset': 5}}
    if paths is not None:
        record['mount_capacity'] = {'version': 1, 'collected': NOW - 30, 'paths': paths}
    record.update(extra)
    return record


def separate(path, disk=(1000, 500), inodes=(100, 50), gaps=None):
    inode_record = {'state': 'unknown', 'unit': 'inodes'} if inodes is None else capacity(*inodes, 'inodes')
    return {'path': path, 'mount': 'separate', 'bytes': capacity(*disk), 'inodes': inode_record, 'gaps': gaps or []}


NOT_SEPARATE = [{'path': p, 'mount': 'not-separate'} for p in ('/boot', '/boot/efi', '/var')]


def codes(result):
    return [w['code'] for w in result['warnings']]


def test_no_separate_mounts_is_clear_and_gap_names_the_coverage():
    result = preflight.assess(telemetry(NOT_SEPARATE), NOW)
    assert result['state'] == 'clear' and result['warnings'] == []
    assert preflight.MOUNTS_ABSENT_GAP not in result['gaps']
    assert any('/boot/efi' in gap and 'Other file systems are not checked' in gap for gap in result['gaps'])


@pytest.mark.parametrize('entry,expected,percent', [
    (separate('/boot', disk=(1000, 100)), ['boot-space-low'], 10.0),
    (separate('/boot', disk=(1000, 101)), [], None),
    (separate('/boot', inodes=(100, 2)), ['boot-inodes-low'], 2.0),
    (separate('/boot/efi', disk=(1000, 30), inodes=None, gaps=[{'signal': 'inodes', 'reason': 'unsupported'}]), ['efi-space-low'], 3.0),
    (separate('/var', disk=(1000, 0)), ['var-space-low'], 0.0),
    (separate('/var', inodes=(100, 10)), ['var-inodes-low'], 10.0),
])
def test_low_separate_mount_warns_with_fixed_text(entry, expected, percent):
    paths = [entry if e['path'] == entry['path'] else e for e in NOT_SEPARATE]
    result = preflight.assess(telemetry(paths), NOW)
    assert codes(result) == expected
    assert result['state'] == ('attention' if expected else 'clear')
    if expected:
        warning = result['warnings'][0]
        assert warning['available_percent'] == percent
        assert (warning['title'], warning['guidance']) == preflight._MOUNT_WARNINGS[expected[0]]


def test_mount_warnings_follow_root_warnings_and_keep_root_order():
    record = telemetry([separate('/boot', disk=(1000, 1)), NOT_SEPARATE[1], separate('/var', disk=(1000, 1))],
                       device_health={'version': 1, 'bytes': capacity(1000, 1), 'inodes': capacity(100, 60, 'inodes')})
    assert codes(preflight.assess(record, NOW)) == ['disk-space-low', 'boot-space-low', 'var-space-low']


def test_older_agent_without_record_keeps_state_and_says_mounts_are_unchecked():
    result = preflight.assess(telemetry(None), NOW)
    assert result['state'] == 'clear' and result['gaps'][0] == preflight.MOUNTS_ABSENT_GAP


def test_unknown_mount_or_capacity_makes_the_record_partial_but_keeps_warnings():
    paths = [{'path': '/boot', 'mount': 'unknown', 'gaps': [{'signal': 'mount-point', 'reason': 'permission-denied'}]},
             NOT_SEPARATE[1], separate('/var', disk=(1000, 5), inodes=None)]
    result = preflight.assess(telemetry(paths), NOW)
    assert result['state'] == 'partial' and codes(result) == ['var-space-low']
    assert result['gaps'][0] == 'Not reported or not interpretable: /boot mount point, /var inodes.'


@pytest.mark.parametrize('paths', [
    [{'path': '/etc', 'mount': 'separate'}],
    [NOT_SEPARATE[0], NOT_SEPARATE[0]],
    'not-a-list',
    NOT_SEPARATE + [{'path': '/boot', 'mount': 'not-separate'}],
])
def test_malformed_record_is_ignored_as_unreported(paths):
    assert fleet.separate_mounts(telemetry(paths)) is None
    result = preflight.assess(telemetry(paths), NOW)
    assert result['gaps'][0] == preflight.MOUNTS_ABSENT_GAP and result['state'] == 'clear'


def test_inconsistent_capacity_is_unknown_and_endpoint_text_never_reaches_the_dialog():
    bad = separate('/var')
    bad['bytes'] = {'state': 'collected', 'unit': 'bytes', 'total': 10, 'available': 20, 'used': 0}
    bad['note'] = '<script>alert(1)</script>'
    result = preflight.assess(telemetry([NOT_SEPARATE[0], NOT_SEPARATE[1], bad]), NOW)
    assert result['state'] == 'partial' and '/var space' in result['gaps'][0]
    assert '<script>' not in json.dumps(result)


def test_missing_path_in_record_is_unknown():
    mounts = fleet.separate_mounts(telemetry(NOT_SEPARATE[:2]))
    assert mounts['/var'] == {'mount': 'unknown'}


def test_stale_telemetry_ignores_mount_warnings():
    record = telemetry([separate('/boot', disk=(1000, 1)), *NOT_SEPARATE[1:]], collected=NOW - 10_000)
    result = preflight.assess(record, NOW)
    assert result['state'] == 'unknown' and result['warnings'] == []


def test_resource_attention_and_fleet_summary_are_unchanged_by_low_separate_mounts():
    record = telemetry([separate('/boot', disk=(1000, 1)), *NOT_SEPARATE[1:]])
    summary = fleet.resources(record, 'fresh')
    assert summary['attention'] == []
    assert attention.TRIGGER_AVAILABLE_PERCENT == fleet.LOW_AVAILABLE_PERCENT
