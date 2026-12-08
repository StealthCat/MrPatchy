"""Advisory patch preflight warnings from retained endpoint-agent telemetry (#342).

Pure and read-only. The warnings reuse the validated resource summary and
thresholds of ``agent_fleet_health.resources`` and are shown while an operator
reviews an on-demand patch installation. They never block, change or authorize
a patch, approval, recovery policy or response action, and nothing here uses AI.
Only fresh telemetry can produce warnings; anything else is reported as unknown,
never as an all-clear.
"""
from . import agent_fleet_health as fleet

GAPS = [
    'Warnings come from the agent\'s own last telemetry: root file system, memory, the kernel clock flag and, when each is a separate mount point, /boot, /boot/efi and /var. Other file systems are not checked.',
    'These warnings are advisory. They do not block or change the installation; the target and repositories are still revalidated at execution.',
]
UNKNOWN_GAP = {
    'missing': 'No telemetry collection time is retained for this server, so disk, memory and clock health before patching is unknown.',
    'stale': f'The last telemetry is older than {fleet.TELEMETRY_STALE_SECONDS} seconds, so current disk, memory and clock health before patching is unknown.',
    'invalid': 'The retained telemetry reports a future collection time, so disk, memory and clock health before patching is unknown.',
}
MOUNTS_ABSENT_GAP = 'This server\'s agent has not reported separate /boot, /boot/efi or /var capacity; older agents do not send it. Those file systems are not checked.'
ABSENT_GAP = 'This server\'s agent has not reported disk, memory or clock health; older agents do not send it. Health before patching is unknown.'
# Fixed, server-authored text only. Endpoint-supplied strings never reach the dialog.
_WARNINGS = {
    'disk-space-low': ('Root file system space is low',
                       'Package downloads and unpacking can fail on a nearly full root file system and leave packages half-configured. Free space or clean the package cache before installing.'),
    'disk-inodes-low': ('Root file system inodes are low',
                        'Packages that add many small files can fail when inodes run out. Remove unneeded files before installing.'),
    'memory-low': ('Available memory is low',
                   'Package scripts and service restarts may be killed under memory pressure. Consider installing when the server is less busy.'),
    'clock-unsynchronized': ('System clock is not synchronized',
                             'Repository metadata and signature checks depend on the clock and can be rejected when it is wrong. Check the server\'s time synchronization before installing.'),
}
# Separate-mount warnings (#2089). Codes are '<name>-space-low' and '<name>-inodes-low'.
_MOUNT_NAMES = {'/boot': 'boot', '/boot/efi': 'efi', '/var': 'var'}
_MOUNT_WARNINGS = {
    'boot-space-low': ('The /boot file system space is low',
                       'New kernels and initramfs images are written to /boot, and installation can fail or leave the server unable to boot the new kernel when it is full. Remove old kernels with the package manager before installing.'),
    'boot-inodes-low': ('The /boot file system inodes are low',
                        'New kernel and initramfs files cannot be created when /boot runs out of inodes. Remove old kernels with the package manager before installing.'),
    'efi-space-low': ('The /boot/efi file system space is low',
                      'Boot loader and shim updates are written to the EFI system partition and can fail when it is full. Check for stale boot entries before installing.'),
    'efi-inodes-low': ('The /boot/efi file system inodes are low',
                       'Boot loader updates cannot create files when the EFI system partition runs out of entries. Check for stale boot entries before installing.'),
    'var-space-low': ('The /var file system space is low',
                      'Package downloads, caches and the package database live under /var, and installation can fail part-way when it is full. Free space or clean the package cache before installing.'),
    'var-inodes-low': ('The /var file system inodes are low',
                       'Package caches, logs and the package database cannot grow when /var runs out of inodes. Remove unneeded files under /var before installing.'),
}


def _mount_warnings(telemetry):
    """Return (warnings, unknown labels, absent) for separate /boot, /boot/efi and /var."""
    mounts = fleet.separate_mounts(telemetry)
    if mounts is None:
        return [], [], True
    warnings, unknown = [], []
    for path, entry in mounts.items():
        if entry['mount'] == 'not-separate':
            continue
        if entry['mount'] == 'unknown':
            unknown.append(path + ' mount point')
            continue
        name = _MOUNT_NAMES[path]
        for key, kind, label in (('disk', 'space', 'space'), ('inodes', 'inodes', 'inodes')):
            value = entry[key]
            if key == 'inodes' and not entry['inodes_applicable']:
                continue
            if value is None:
                unknown.append(f'{path} {label}')
            elif value['available_percent'] <= fleet.LOW_AVAILABLE_PERCENT:
                code = f'{name}-{kind}-low'
                title, guidance = _MOUNT_WARNINGS[code]
                warnings.append({'code': code, 'title': title, 'guidance': guidance,
                                 'available_percent': value['available_percent']})
    return warnings, unknown, False


def _collected(telemetry, now):
    collected = fleet._timestamp(telemetry.get('collected') if isinstance(telemetry, dict) else None)
    if collected is None:
        return 'missing', None
    if collected > now + fleet.CLOCK_SKEW_SECONDS:
        return 'invalid', None
    return ('stale' if now - collected > fleet.TELEMETRY_STALE_SECONDS else 'fresh'), collected


def assess(telemetry, now):
    """Return the advisory preflight for one server's retained telemetry. Pure and redacted."""
    freshness, collected = _collected(telemetry, now)
    base = {'threshold_percent': fleet.LOW_AVAILABLE_PERCENT, 'collected': collected, 'warnings': [], 'gaps': list(GAPS)}
    if freshness != 'fresh':
        return {**base, 'state': 'unknown', 'gaps': [UNKNOWN_GAP[freshness], *GAPS]}
    summary = fleet.resources(telemetry, 'fresh')
    if summary['state'] != 'present':
        return {**base, 'state': 'unknown', 'gaps': [ABSENT_GAP, *GAPS]}
    unknown = [label for key, label in (('disk', 'root file system space'), ('inodes', 'root file system inodes'),
                                        ('memory', 'available memory'), ('clock', 'clock synchronization'))
               if summary[key] is None]
    warnings = []
    for code in summary['attention']:
        title, guidance = _WARNINGS[code]
        key = {'disk-space-low': 'disk', 'disk-inodes-low': 'inodes', 'memory-low': 'memory'}.get(code)
        warnings.append({'code': code, 'title': title, 'guidance': guidance,
                         'available_percent': summary[key]['available_percent'] if key else None})
    mount_warnings, mount_unknown, mounts_absent = _mount_warnings(telemetry)
    warnings.extend(mount_warnings)
    unknown.extend(mount_unknown)
    gaps = list(GAPS)
    if mounts_absent:
        gaps.insert(0, MOUNTS_ABSENT_GAP)
    if unknown:
        gaps.insert(0, 'Not reported or not interpretable: ' + ', '.join(unknown) + '.')
    # An unreadable signal makes the record partial even when other signals warn:
    # the known warnings are kept, and the gap names what could not be read.
    return {**base, 'state': 'partial' if unknown else ('attention' if warnings else 'clear'),
            'warnings': warnings, 'gaps': gaps}
