"""Tests for the pure kernel-error summary contract (#2346, part of #342).

Sample messages follow the wording of the Linux kernel's printk calls
(mm/oom_kill.c, kernel/watchdog.c, kernel/hung_task.c, block/blk-core.c,
fs/ext4/super.c, fs/xfs/xfs_fsops.c, arch/x86/kernel/cpu/mce) as journald
records them with ``journalctl --dmesg --output=json``.
"""
from __future__ import annotations

import json

import pytest

from app import kernel_error_summary as kes

NOW = 1_800_000_000.0
BOOT_A = 'a' * 32
BOOT_B = 'b' * 32


def entry(message, priority='3', offset=-60.0, boot=BOOT_A, **extra):
    obj = {'MESSAGE': message, 'PRIORITY': priority,
           '__REALTIME_TIMESTAMP': str(int((NOW + offset) * 1_000_000))}
    if boot is not None:
        obj['_BOOT_ID'] = boot
    obj.update(extra)
    return json.dumps(obj)


def collection(*lines, **overrides):
    base = {'source': 'journal', 'collected_at': NOW, 'window_seconds': 86400,
            'error': None, 'truncated': False, 'output': '\n'.join(lines) + ('\n' if lines else '')}
    base.update(overrides)
    return base


def run(*lines, now=NOW, **overrides):
    return kes.summarise(collection(*lines, **overrides), now=now)


def names(result):
    return [c['category'] for c in result['categories']]


def gap_codes(result):
    return [g['code'] for g in result['gaps']]


@pytest.mark.parametrize('message,category', [
    ('mce: [Hardware Error]: CPU 2: Machine Check: 0 Bank 5: be00000000800400', 'hardware'),
    ('Machine check events logged', 'hardware'),
    ('EDAC MC0: 1 CE memory read error on CPU_SrcID#0_Ha#0_Chan#1_DIMM#0', 'hardware'),
    ('pcieport 0000:00:1c.0: AER: Uncorrected (Non-Fatal) error received: 0000:01:00.0', 'hardware'),
    ('EXT4-fs error (device sda1): ext4_find_entry:1455: inode #2: comm ls: reading directory lblock 0', 'filesystem'),
    ('EXT4-fs (sda1): Remounting filesystem read-only', 'filesystem'),
    ('XFS (dm-0): Corruption detected. Unmount and run xfs_repair', 'filesystem'),
    ('XFS (dm-0): metadata I/O error in "xfs_trans_read_buf_map" at daddr 0x2 len 1 error 5', 'filesystem'),
    ('BTRFS error (device sdb1): bdev /dev/sdb1 errs: wr 0, rd 1, flush 0, corrupt 0, gen 0', 'filesystem'),
    ('blk_update_request: I/O error, dev sda, sector 123456 op 0x0:(READ) flags 0x0 phys_seg 1 prio class 0', 'storage_io'),
    ('Buffer I/O error on dev sda1, logical block 0, async page read', 'storage_io'),
    ('nvme nvme0: I/O 12 QID 3 timeout, aborting', 'storage_io'),
    ('nvme0n1: I/O 12 QID 3 timeout, aborting', 'storage_io'),
    ('ata1.00: exception Emask 0x0 SAct 0x0 SErr 0x0 action 0x0', 'storage_io'),
    ('sd 0:0:0:0: [sda] tag#7 FAILED Result: hostbyte=DID_OK driverbyte=DRIVER_OK', 'storage_io'),
    ('Kernel panic - not syncing: Fatal exception', 'kernel_fault'),
    ('kernel BUG at mm/slub.c:4211!', 'kernel_fault'),
    ('BUG: unable to handle page fault for address: ffff8880deadbeef', 'kernel_fault'),
    ('general protection fault, probably for non-canonical address 0xdead000000000100: 0000 [#1] SMP', 'kernel_fault'),
    ('WARNING: CPU: 3 PID: 812 at net/core/dev.c:1234 dev_watchdog+0x1/0x2', 'kernel_fault'),
    ('watchdog: BUG: soft lockup - CPU#1 stuck for 22s! [kworker/1:2:345]', 'lockup'),
    ('NMI watchdog: Watchdog detected hard LOCKUP on cpu 4', 'lockup'),
    ('INFO: task jbd2/sda1-8:312 blocked for more than 120 seconds.', 'lockup'),
    ('rcu: INFO: rcu_sched self-detected stall on CPU', 'lockup'),
    ('rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:', 'lockup'),
    ('Out of memory: Killed process 4321 (java) total-vm:8123456kB, anon-rss:4000000kB', 'out_of_memory'),
    ('python3 invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), order=0', 'out_of_memory'),
    ('oom-kill:constraint=CONSTRAINT_NONE,nodemask=(null),cpuset=/,mems_allowed=0,task=java,pid=4321,uid=1000', 'out_of_memory'),
    ('Memory cgroup out of memory: Killed process 77 (node)', 'out_of_memory'),
])
def test_each_category_is_recognised(message, category):
    assert kes.classify(message) == category
    result = run(entry(message, priority='6'))
    assert result['status'] == 'attention' and result['complete']
    assert names(result) == [category]
    assert result['categories'][0]['count'] == 1


def test_watchdog_soft_lockup_is_a_lockup_not_a_fault():
    # The BUG: fault pattern is anchored, so "watchdog: BUG: soft lockup" is a lockup.
    assert kes.classify('watchdog: BUG: soft lockup - CPU#1 stuck for 22s! [x:1]') == 'lockup'
    assert kes.classify('BUG: kernel NULL pointer dereference, address: 0000000000000008') == 'kernel_fault'


def test_precedence_counts_overlapping_message_once_in_first_category():
    # A filesystem error that mentions I/O counts as filesystem, not storage.
    msg = 'XFS (sdb1): metadata I/O error in "xfs_buf_ioend" at daddr 0x0 len 8 error 5'
    result = run(entry(msg))
    assert names(result) == ['filesystem']
    assert result['totals']['counted'] == 1
    # A hardware error naming a disk is hardware.
    assert kes.classify('[Hardware Error]: I/O error on sda') == 'hardware'


def test_clean_complete_collection_is_clear():
    result = run(entry('e1000e: eth0 NIC Link is Up 1000 Mbps Full Duplex', priority='6'))
    assert result['status'] == 'clear' and result['complete']
    assert result['categories'] == [] and result['gaps'] == []
    assert result['totals']['ignored_below_err'] == 1
    assert result['authorization'] is False and result['remediation'] is None


def test_empty_output_is_clear_when_complete():
    result = run()
    assert result['status'] == 'clear' and result['totals']['lines_read'] == 0


def test_unrecognised_err_counts_as_other_but_lower_priority_is_ignored():
    result = run(entry('i915 0000:00:02.0: [drm] *ERROR* CPU pipe A FIFO underrun', priority='3'),
                 entry('usb 1-1: device descriptor read/64, error -71', priority='4'))
    assert names(result) == ['other_error']
    other = result['categories'][0]
    assert other['severity'] == 'low' and other['count'] == 1
    assert result['totals']['ignored_below_err'] == 1


def test_categories_report_order_times_boots_and_bounded_samples():
    lines = [entry(f'Out of memory: Killed process {pid} (job)', offset=-100 + pid, boot=BOOT_A if pid < 3 else BOOT_B)
             for pid in range(5)]
    lines.append(entry('Buffer I/O error on dev sda1, logical block 0'))
    lines.append(entry('Machine check events logged'))
    result = run(*lines)
    assert names(result) == ['hardware', 'storage_io', 'out_of_memory']
    oom = result['categories'][2]
    assert oom['count'] == 5 and oom['boot_count'] == 2
    assert oom['first_seen'] == kes._iso(NOW - 100) and oom['last_seen'] == kes._iso(NOW - 96)
    assert len(oom['samples']) == kes.MAX_SAMPLES
    assert oom['severity'] == 'medium' and oom['guidance']


def test_samples_strip_control_characters_and_are_bounded():
    message = 'Out of memory: Killed process 1 (\x1b[31mred\x07)\n' + 'x' * 500
    result = run(entry(message))
    sample = result['categories'][0]['samples'][0]
    assert '\x1b' not in sample and '\x07' not in sample and '\n' not in sample
    assert len(sample) == kes.MAX_SAMPLE_CHARS and sample.endswith('…')


def test_duplicate_samples_are_not_repeated():
    result = run(*[entry('Buffer I/O error on dev sda1, logical block 0')] * 4)
    category = result['categories'][0]
    assert category['count'] == 4 and category['samples'] == ['Buffer I/O error on dev sda1, logical block 0']


def test_byte_array_message_is_decoded():
    raw = list('EXT4-fs error (device sda1): bad \xff'.encode('latin-1'))
    result = run(entry(raw))
    assert names(result) == ['filesystem']
    assert '�' in result['categories'][0]['samples'][0]


def test_entry_without_boot_id_counts_with_zero_boots():
    result = run(entry('Machine check events logged', boot=None))
    assert result['categories'][0]['boot_count'] == 0


@pytest.mark.parametrize('line', [
    'not json',
    '[]',
    json.dumps({'PRIORITY': '3', '__REALTIME_TIMESTAMP': '1'}),
    json.dumps({'MESSAGE': 'x', 'PRIORITY': 3, '__REALTIME_TIMESTAMP': '1'}),
    json.dumps({'MESSAGE': 'x', 'PRIORITY': '8', '__REALTIME_TIMESTAMP': '1'}),
    json.dumps({'MESSAGE': 'x', 'PRIORITY': '3', '__REALTIME_TIMESTAMP': 'soon'}),
    json.dumps({'MESSAGE': 'x', 'PRIORITY': '3', '__REALTIME_TIMESTAMP': '1', '_BOOT_ID': 'nothex'}),
    json.dumps({'MESSAGE': [300], 'PRIORITY': '3', '__REALTIME_TIMESTAMP': '1'}),
    json.dumps({'MESSAGE': [True], 'PRIORITY': '3', '__REALTIME_TIMESTAMP': '1'}),
])
def test_malformed_lines_are_a_gap(line):
    result = run(line)
    assert result['status'] == 'unknown' and not result['complete']
    assert gap_codes(result) == ['malformed_entries']
    assert result['totals']['malformed'] == 1


def test_findings_with_a_gap_stay_attention_and_incomplete():
    result = run('garbage', entry('Machine check events logged'))
    assert result['status'] == 'attention' and not result['complete']
    assert gap_codes(result) == ['malformed_entries']


def test_overlong_line_is_malformed():
    result = run(entry('Machine check events logged ' + 'x' * kes.MAX_LINE_BYTES))
    assert result['totals']['malformed'] == 1 and result['categories'] == []


@pytest.mark.parametrize('error', ['tool_missing', 'permission_denied', 'timeout', 'unsupported'])
def test_collector_errors_are_unknown_and_ignore_output(error):
    result = run(entry('Machine check events logged'), error=error)
    assert result['status'] == 'unknown' and gap_codes(result) == [error]
    assert result['categories'] == [] and result['totals']['lines_read'] == 0


def test_unknown_collector_error_is_invalid():
    assert gap_codes(run(error='boom')) == ['invalid_collection']


def test_unsupported_source_is_unknown():
    result = run(entry('Machine check events logged'), source='dmesg')
    assert result['status'] == 'unknown' and gap_codes(result) == ['unsupported_source']


@pytest.mark.parametrize('value', [None, '', 'yesterday', '2027-01-15T08:00:00', True, -5])
def test_missing_or_invalid_collection_time(value):
    result = run(collected_at=value)
    assert result['status'] == 'unknown' and gap_codes(result) == ['missing_collection_time']
    assert result['collected_at'] is None


def test_iso_collection_time_with_offset_is_accepted():
    iso = '2027-01-15T08:00:00+00:00'
    epoch = kes._epoch(iso)
    result = kes.summarise(collection(collected_at=iso), now=epoch)
    assert result['status'] == 'clear' and result['collected_at'] == kes._iso(epoch)


def test_future_collection_is_unknown():
    result = run(entry('Machine check events logged'), collected_at=NOW + kes.FUTURE_TOLERANCE_SECONDS + 1)
    assert result['status'] == 'unknown' and gap_codes(result) == ['future_collection']
    # Within tolerance is accepted.
    assert run(collected_at=NOW + kes.FUTURE_TOLERANCE_SECONDS)['status'] == 'clear'


def test_stale_collection_keeps_findings_but_is_incomplete():
    old = run(collected_at=NOW - kes.DEFAULT_MAX_AGE_SECONDS - 1)
    assert old['status'] == 'unknown' and gap_codes(old) == ['stale']
    with_finding = kes.summarise(collection(entry('Machine check events logged', offset=-kes.DEFAULT_MAX_AGE_SECONDS - 60),
                                            collected_at=NOW - kes.DEFAULT_MAX_AGE_SECONDS - 1),
                                 now=NOW)
    assert with_finding['status'] == 'attention' and gap_codes(with_finding) == ['stale']
    assert kes.summarise(collection(collected_at=NOW - 7200), now=NOW, max_age_seconds=3600)['status'] == 'unknown'


@pytest.mark.parametrize('window', [None, 59, kes.MAX_WINDOW_SECONDS + 1, True, 3600.0, '3600'])
def test_invalid_window(window):
    result = run(window_seconds=window)
    assert result['status'] == 'unknown' and gap_codes(result) == ['invalid_window']


def test_window_edges():
    result = run(entry('Machine check events logged', offset=-3600),
                 entry('Buffer I/O error on dev sda1', offset=-3600.000001),
                 entry('Out of memory: Killed process 1 (x)', offset=0),
                 window_seconds=3600)
    assert names(result) == ['hardware', 'out_of_memory']
    assert result['totals']['outside_window'] == 1
    assert result['window_start'] == kes._iso(NOW - 3600)
    assert result['complete']


def test_entries_after_collection_within_tolerance_are_outside_window():
    result = run(entry('Machine check events logged', offset=10))
    assert result['categories'] == [] and result['totals']['outside_window'] == 1
    assert result['status'] == 'clear'


def test_future_entries_are_a_gap():
    result = run(entry('Machine check events logged', offset=kes.FUTURE_TOLERANCE_SECONDS + 1))
    assert result['status'] == 'unknown' and gap_codes(result) == ['future_entries']
    assert result['totals']['future'] == 1


def test_truncated_collection_is_incomplete():
    assert gap_codes(run(truncated=True)) == ['truncated']
    assert run(truncated=True)['status'] == 'unknown'
    assert gap_codes(run(truncated='yes')) == ['invalid_collection']


def test_non_string_output_is_invalid():
    assert gap_codes(run(output=['line'])) == ['invalid_collection']


def test_non_mapping_collection_is_invalid():
    result = kes.summarise('text', now=NOW)
    assert result['status'] == 'unknown' and gap_codes(result) == ['invalid_collection']
    assert result['authorization'] is False


def test_too_many_lines_reads_only_the_bound():
    lines = [entry('Buffer I/O error on dev sda1')] * (kes.MAX_LINES + 5)
    result = run(*lines)
    assert gap_codes(result) == ['output_too_large']
    assert result['totals']['lines_read'] == kes.MAX_LINES
    assert result['categories'][0]['count'] == kes.MAX_LINES
    assert result['status'] == 'attention' and not result['complete']


def test_oversized_output_is_cut_at_a_line_boundary():
    line = entry('e1000e: link up ' + 'y' * 1000, priority='6')
    count = kes.MAX_OUTPUT_BYTES // (len(line) + 1) + 10
    result = run(*([line] * count))
    assert 'output_too_large' in gap_codes(result)
    assert result['totals']['malformed'] == 0
    assert result['totals']['lines_read'] < count


def test_multiple_gaps_are_reported_in_fixed_order():
    result = run('bad', entry('x', offset=kes.FUTURE_TOLERANCE_SECONDS + 5), truncated=True)
    assert gap_codes(result) == ['truncated', 'malformed_entries', 'future_entries']
    assert all(g['reason'] for g in result['gaps'])


def test_result_is_deterministic_and_does_not_mutate_input():
    data = collection(entry('Machine check events logged'), entry('Out of memory: Killed process 1 (x)'))
    snapshot = json.dumps(data, sort_keys=True)
    first = kes.summarise(data, now=NOW)
    second = kes.summarise(data, now=NOW)
    assert first == second
    assert json.dumps(data, sort_keys=True) == snapshot
    json.dumps(first)  # serialisable


def test_contract_metadata():
    result = run()
    assert result['contract_version'] == kes.CONTRACT_VERSION == 1
    assert result['source'] == 'journal'
    assert result['collection_command'].startswith('journalctl --dmesg --output=json')
    assert set(kes.GAP_REASONS) >= set(kes.COLLECTOR_ERRORS)
