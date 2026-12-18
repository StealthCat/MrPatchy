"""Conservative, read-only OS support lifecycle evaluation."""
from datetime import datetime, timezone
import hashlib
import json
import math
from target import release as release_rules


CATALOG_REVIEWED = '2026-12-17'
UBUNTU_SOURCE = {'name': 'Ubuntu release cycle', 'url': 'https://ubuntu.com/about/release-cycle', 'reviewed': CATALOG_REVIEWED}
DEBIAN_SOURCE = {'name': 'Debian releases', 'url': 'https://www.debian.org/releases/', 'reviewed': CATALOG_REVIEWED}
DEBIAN_LTS_SOURCE = 'https://wiki.debian.org/LTS'

EDITIONS = ('default', 'server')
ALMA_SOURCE = {'name': 'AlmaLinux release notes', 'url': 'https://wiki.almalinux.org/release-notes/', 'reviewed': CATALOG_REVIEWED}
VENDORS = {'ubuntu': ('Ubuntu', UBUNTU_SOURCE), 'debian': ('Debian', DEBIAN_SOURCE),
           'almalinux': ('AlmaLinux', ALMA_SOURCE)}

# Ubuntu publishes lifecycle end months; those are normalized to the inclusive
# last day of that month. Debian publishes exact end dates. Extended Ubuntu
# coverage requires a separately observed entitlement, which this inventory
# does not currently collect.
CATALOG = {
    ('almalinux', '8.10'): {
        'label': 'AlmaLinux 8.10', 'standard': '2029-05-31', 'extended': None,
        'architectures': frozenset({'x86_64', 'aarch64', 'ppc64le', 's390x'}),
        'channel': 'security maintenance',
    },
    ('debian', '11'): {
        'label': 'Debian 11 (bullseye)', 'standard': '2024-08-14', 'extended': '2026-08-31',
        'lts_architectures': frozenset({'i386', 'amd64', 'armhf', 'arm64'}),
    },
    ('ubuntu', '20.04'): {'label': 'Ubuntu 20.04 LTS', 'standard': '2025-05-31', 'extended': '2030-05-31'},
    ('ubuntu', '22.04'): {'label': 'Ubuntu 22.04 LTS', 'standard': '2027-05-31', 'extended': '2032-05-31'},
    ('ubuntu', '24.04'): {'label': 'Ubuntu 24.04 LTS', 'standard': '2029-05-31', 'extended': '2034-05-31'},
    # The security announcement gives an exact EOL day for Questing.
    ('ubuntu', '25.10'): {'label': 'Ubuntu 25.10', 'standard': '2026-07-09', 'extended': None},
    ('ubuntu', '26.04'): {'label': 'Ubuntu 26.04 LTS', 'standard': '2031-05-31', 'extended': '2036-05-31'},
    ('ubuntu', '26.10'): {'label': 'Ubuntu 26.10', 'standard': '2027-07-31', 'extended': None},
    ('debian', '12'): {
        'label': 'Debian 12 (bookworm)', 'standard': '2026-07-11', 'extended': '2028-06-30',
        'lts_architectures': frozenset({'i386', 'amd64', 'armhf', 'arm64', 'ppc64el'}),
    },
    ('debian', '13'): {
        'label': 'Debian 13 (trixie)', 'standard': '2028-08-09', 'extended': '2030-06-30',
        'lts_architectures': None,
    },
}


# Append-only review history (#2502). Every change to CATALOG must append a new
# revision with its review date, sources and the new entry fingerprint; a test
# fails while the current catalog does not match the latest revision. Earlier
# revisions are never edited, so their recorded fingerprint stays verifiable
# against the repository history.
CATALOG_HISTORY = (
    {
        'revision': 1, 'reviewed': '2026-11-04',
        'sources': (UBUNTU_SOURCE['url'], DEBIAN_SOURCE['url'], DEBIAN_LTS_SOURCE),
        'fingerprint': 'dd01a07bbd341a67099981f03c9110504ac86da7863cfcd5e8c96ce9b2c51007',
        'summary': ('Initial reviewed catalog: Ubuntu 20.04, 22.04, 24.04, 26.04 and 26.10; '
                    'Debian 12 and 13 with Debian LTS architecture coverage.'),
    },
    {
        'revision': 2, 'reviewed': '2026-12-12',
        'sources': (UBUNTU_SOURCE['url'], DEBIAN_SOURCE['url'], ALMA_SOURCE['url'],
                    'https://www.debian.org/releases/bullseye/index.html',
                    'https://www.debian.org/News/2026/20260831'),
        'fingerprint': '6abed03ba026089a608d4c5fe128b9fbfbe370af154a3d058b2d5d0074236d4a',
        'summary': ('Reviewed default and server editions. Confirmed Ubuntu and Debian boundaries and Debian LTS architectures. '
                    'Added Debian 11 and AlmaLinux 8.10 security maintenance for listed architectures.'),
    },
    {
        'revision': 3, 'reviewed': '2026-12-17',
        'sources': ('https://lists.ubuntu.com/archives/ubuntu-security-announce/2026-July/010877.html',),
        'fingerprint': 'e86561f988944a653402a47a28f1fa2552c5c557716a524ea86143272c3ce86b',
        'summary': 'Added Ubuntu 25.10 with its announced end of support on 9 July 2026.',
    },
)
CATALOG_REVISION = CATALOG_HISTORY[-1]['revision']


def catalog_fingerprint(catalog=None):
    """Canonical SHA-256 of the catalog entries; key order and set order do not matter."""
    rows = []
    for (distro, release), record in sorted((catalog if catalog is not None else CATALOG).items()):
        architectures = record.get('lts_architectures')
        rows.append([distro, release, record['label'], record['standard'], record['extended'],
                     sorted(architectures) if architectures is not None else None,
                     record.get('channel'), sorted(record.get('architectures', ()))])
    encoded = json.dumps(['os-lifecycle-catalog-v2', EDITIONS, rows], separators=(',', ':')).encode()
    return hashlib.sha256(encoded).hexdigest()


def catalog_report():
    """Read-only current catalog and its review history; reads no inventory."""
    entries = []
    for (distro, release), record in sorted(CATALOG.items()):
        architectures = record.get('lts_architectures')
        vendor, source = VENDORS[distro]
        entries.append({
            'vendor': vendor, 'distribution': distro, 'release': release,
            'editions': list(EDITIONS), 'channel': record.get('channel', 'standard'),
            'architectures': sorted(record.get('architectures', ())),
            'label': record['label'], 'standard_until': record['standard'], 'extended_until': record['extended'],
            'extended_coverage': ('ubuntu_pro_entitlement' if distro == 'ubuntu' and record['extended']
                                  else 'debian_lts' if record['extended'] else None),
            'lts_architectures': sorted(architectures) if architectures is not None else None,
            'source': dict(source),
        })
    return {
        'revision': CATALOG_REVISION, 'reviewed': CATALOG_REVIEWED, 'fingerprint': catalog_fingerprint(),
        'entries': entries,
        'history': [{**item, 'sources': list(item['sources'])} for item in reversed(CATALOG_HISTORY)],
        'note': ('Reviewed vendor lifecycle data shipped with this Mr Patchy release. It is not fetched live; '
                 'releases outside this catalog are reported as unknown.'),
    }


def _unknown(coverage, message, *, observed=None, vendor=None, release=None, source=None, gaps=()):
    return {
        'state': 'unknown', 'coverage': coverage, 'vendor': vendor, 'release': release,
        'label': None, 'standard_until': None, 'extended_until': None, 'source': source,
        'coverage_gaps': list(gaps), 'message': message, 'observed_at': observed,
        'catalog_reviewed': CATALOG_REVIEWED, 'catalog_revision': CATALOG_REVISION,
    }


def _parse_os_release(value):
    if not isinstance(value, str) or len(value) > 65536:
        return {}
    result = {}
    for line in value.splitlines():
        if '=' not in line or line.lstrip().startswith('#'):
            continue
        key, raw = line.split('=', 1)
        key = key.strip()
        if key not in ('ID', 'VERSION_ID', 'VARIANT_ID'):
            continue
        if key in result:return {}
        item = raw.strip()
        if len(item) >= 2 and item[0] == item[-1] and item[0] in ('"', "'"):
            item = item[1:-1]
        if len(item)>80:return {}
        result[key] = item
    return result


def _timestamp(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:result=float(value)
    except (ValueError,OverflowError):return None
    return result if math.isfinite(result) and 0<=result<=253402300799 else None


def evaluate(inventory, now, max_age_seconds):
    """Return a bounded lifecycle assessment from a stored inventory snapshot."""
    if not isinstance(inventory, dict):
        return _unknown('missing_inventory', 'No stored operating-system inventory is available.')
    observed, current = _timestamp(inventory.get('collected')), _timestamp(now)
    max_age_seconds=_timestamp(max_age_seconds)
    if observed is None or current is None or max_age_seconds is None or max_age_seconds <= 0:
        return _unknown('missing_inventory', 'The inventory collection time is missing or invalid.', observed=observed)
    if observed > current + 300:
        return _unknown('stale_inventory', 'The inventory collection time is in the future; lifecycle coverage cannot be verified.', observed=observed)
    if current - observed > max_age_seconds:
        return _unknown('stale_inventory', 'The operating-system inventory is stale; refresh it before relying on lifecycle status.', observed=observed)

    values = _parse_os_release(inventory.get('os'))
    distro, release = values.get('ID', ''), values.get('VERSION_ID', '')
    if distro not in VENDORS:
        return _unknown(
            'unsupported_distribution',
            'No verified lifecycle mapping exists for this exact distribution. Derivatives require separate review.',
            observed=observed, vendor=distro or None, release=release or None,
        )
    try:
        derivative = distro in ('ubuntu', 'debian') and release_rules.is_raspberry_pi(inventory, distro)
    except (TypeError,AttributeError):
        return _unknown('invalid_inventory','Distribution provenance cannot be verified from malformed package/source inventory.',observed=observed)
    if derivative:
        return {**_unknown('unsupported_distribution',
                           'Raspberry Pi vendor inventory does not establish Debian/Ubuntu lifecycle coverage.',
                           observed=observed), 'raspberry_pi_inventory': True}
    vendor, source = VENDORS[distro]
    if (distro, release) not in CATALOG:
        return _unknown('unknown_release', 'This exact release is not in the reviewed lifecycle catalog.', observed=observed, vendor=vendor, release=release or None, source=source)

    # These records describe the default distribution, not separate appliance editions.
    if values.get('VARIANT_ID', 'default') not in EDITIONS:
        return _unknown('unsupported_edition', 'This edition has no separately reviewed lifecycle mapping.',
                        observed=observed, vendor=vendor, release=release, source=source)
    record = CATALOG[(distro, release)]
    if 'architectures' in record:
        arch = inventory.get('architecture')
        if not isinstance(arch, str) or arch not in record['architectures']:
            return _unknown('unsupported_architecture', 'The reported architecture has no reviewed security maintenance mapping.',
                            observed=observed, vendor=vendor, release=release, source=source)
    today = datetime.fromtimestamp(current, timezone.utc).date()
    standard_end = datetime.fromisoformat(record['standard']).date()
    extended_end = datetime.fromisoformat(record['extended']).date() if record['extended'] else None
    common = {
        'vendor': vendor, 'release': release, 'label': record['label'],
        'standard_until': record['standard'], 'extended_until': record['extended'],
        'source': source, 'observed_at': observed, 'catalog_reviewed': CATALOG_REVIEWED,
        'catalog_revision': CATALOG_REVISION,
    }
    if today <= standard_end and record.get('channel') == 'security maintenance':
        return {'state': 'maintenance', 'coverage': 'security_maintenance', **common, 'coverage_gaps': [],
                'message': 'Security maintenance only. Active development support has ended.'}
    if today <= standard_end:
        return {'state': 'standard', 'coverage': 'vendor_standard', **common, 'coverage_gaps': [], 'message': 'The vendor reports this release in standard support.'}
    if extended_end and today <= extended_end:
        if distro == 'ubuntu':
            gap = 'Ubuntu Pro entitlement is not observed by this inventory.'
            return {'state': 'extended', 'coverage': 'subscription_required', **common, 'coverage_gaps': [gap], 'message': 'Standard support has ended. Extended coverage may require an active Ubuntu Pro entitlement.'}
        architectures = record['lts_architectures']
        architecture = inventory.get('architecture')
        if not isinstance(architecture, str) or architectures is None or architecture not in architectures:
            return {
                'state': 'unknown', 'coverage': 'architecture_unverified', **common,
                'coverage_gaps': ['Debian LTS architecture coverage is unverified for this host.', 'Architecture source: '+('https://www.debian.org/releases/bullseye/index.html' if release == '11' else DEBIAN_LTS_SOURCE)],
                'message': 'Standard support has ended, but this host is not verified as eligible for Debian LTS.',
            }
        return {'state': 'extended', 'coverage': 'debian_lts', **common, 'coverage_gaps': [], 'message': 'The release and reported architecture are within Debian LTS coverage.'}
    return {
        'state': 'ended', 'coverage': 'vendor_ended', **common,
        'coverage_gaps': ['No reviewed vendor support phase remains in this catalog.'],
        'message': 'The reviewed vendor support lifecycle has ended for this release.',
    }
