"""Pure fwupd-published firmware advisory exposure contract (#2314, part of #401).

fwupd lists the advisories each firmware release fixes in the release's
``Issues`` array (CVE IDs or vendor advisory IDs). This module joins those
references to the devices reported by one passive collection and says, per
device and per reference, whether the installed firmware already contains the
fixing release, whether a fix is offered, or whether the answer is unknown.

It never infers that a device is unaffected: a device with no published
advisories is ``no_published_advisories``, not clean. Only releases whose
metadata fwupd verified (``trusted-metadata``) count as provider-published,
optionally limited to administrator-trusted remote IDs. It performs no I/O,
collection, persistence or firmware action and never authorizes a change.
"""
from __future__ import annotations

import re
import time
from typing import Any

from . import firmware_inventory
from .firmware_policy import parse_version

CONTRACT_VERSION = 1
MAX_ISSUES = 64
MAX_REJECTED = 32
DISCLAIMER = (
    'Advisory references come only from fwupd release metadata the provider verified. '
    'No published advisory does not mean the device is unaffected, and a fixed reference '
    'covers only the listed advisory, not the whole device.'
)
REFERENCE_STATES = (
    'fixed_installed', 'exposed_fix_available', 'exposed_fix_blocked',
    'exposed_fix_not_offered', 'unknown',
)
COVERAGE = (
    'published', 'no_published_advisories', 'no_release_metadata',
    'no_provider_coverage', 'unknown',
)
TRUSTED_FLAG = 'trusted-metadata'
# fwupd version formats that are not ordered dotted numbers.
UNORDERED_FORMATS = frozenset({'plain', 'hex', 'base64', 'unknown'})
_UNKNOWN_DEVICE_STATUSES = frozenset({'collection_failed', 'stale_unknown', 'disconnected', 'pending_activation'})
_CVE = re.compile(r'^CVE-\d{4}-\d{4,7}$')
_VENDOR = re.compile(r'^[A-Z][A-Z0-9]{1,15}-[A-Za-z0-9][A-Za-z0-9._:-]{0,47}$')
_BLOCKED = frozenset({'blocked-version', 'blocked-approval', 'trusted-report-missing'})
ALTERNATE_FLAG = 'is-alternate-branch'
# Sentinel for a Branch member that is present but not a usable string.
_MALFORMED = object()


def _branch(raw: dict[str, Any]) -> Any:
    """Return a stripped branch name, None for the default branch, or _MALFORMED."""
    if 'Branch' not in raw or raw['Branch'] is None:
        return None
    value = raw['Branch']
    if isinstance(value, str) and value.strip():
        return value.strip()
    return _MALFORMED


def reference_kind(value: Any) -> str | None:
    """Return ``'cve'``, ``'vendor'`` or None for a malformed reference."""
    if not isinstance(value, str) or value != value.strip():
        return None
    if _CVE.match(value):
        return 'cve'
    if value.upper().startswith('CVE-'):
        return None
    if _VENDOR.match(value):
        return 'vendor'
    return None


def _flags(raw: dict[str, Any]) -> set[str]:
    out = set()
    for key in ('TrustFlags', 'Flags'):
        value = raw.get(key)
        if isinstance(value, str):
            value = [value]
        if isinstance(value, list):
            out.update(v.strip().lower() for v in value if isinstance(v, str))
    return out


def _remote(raw: dict[str, Any]) -> str | None:
    for key in ('RemoteId', 'Remote'):
        value = raw.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


class _Listing:
    """Release rows per device, plus the rows that could not be read.

    ``incomplete`` holds device IDs with a malformed or truncated ``Releases``
    member; ``unattributed`` is true when a malformed or truncated device row
    means some release evidence cannot be assigned to any device. ``branches``
    holds each identified device row's active firmware branch (None = default).
    """

    def __init__(self) -> None:
        self.releases: dict[str, list[dict[str, Any]]] = {}
        self.branches: dict[str, Any] = {}
        self.incomplete: set[str] = set()
        self.unattributed = False

    def gap(self, device_id: Any) -> bool:
        return self.unattributed or device_id in self.incomplete


def _raw_releases(payload: Any) -> _Listing | None:
    """Read DeviceId -> raw release dicts; None when the payload is malformed."""
    if not isinstance(payload, dict) or not isinstance(payload.get('Devices'), list):
        return None
    out = _Listing()
    rows = payload['Devices']
    if len(rows) > firmware_inventory.MAX_DEVICES:
        out.unattributed = True
    for raw in rows[:firmware_inventory.MAX_DEVICES]:
        if not isinstance(raw, dict):
            out.unattributed = True
            continue
        device_id = raw.get('DeviceId')
        # An unidentifiable row may carry releases for any device, whether or
        # not it has a Releases member, so it is a gap for the whole listing.
        if not isinstance(device_id, str) or not device_id.strip():
            out.unattributed = True
            continue
        device_id = device_id.strip()
        branch = _branch(raw)
        if out.branches.get(device_id, branch) != branch:
            branch = _MALFORMED
        out.branches[device_id] = branch
        if 'Releases' not in raw:
            continue
        releases = raw['Releases']
        if releases is None:
            # An explicit null is malformed provider output, not an omission.
            out.incomplete.add(device_id)
            continue
        if not isinstance(releases, list):
            return None
        kept = [r for r in releases[:firmware_inventory.MAX_RELEASES] if isinstance(r, dict)]
        if len(kept) != len(releases):
            out.incomplete.add(device_id)
        out.releases.setdefault(device_id, []).extend(kept)
    return out


def _version(device: dict[str, Any], value: Any) -> tuple[int, ...] | None:
    fmt = device.get('version_format')
    if isinstance(fmt, str) and fmt.lower() in UNORDERED_FORMATS:
        return None
    return parse_version(value)


def _collect(device: dict[str, Any], releases: list[dict[str, Any]], offered: bool,
             trusted_remotes: frozenset[str] | None, refs: dict[str, dict[str, Any]],
             counts: dict[str, Any], active_branch: Any = None) -> None:
    for raw in releases:
        issues = raw.get('Issues')
        if issues is None:
            continue
        counts['metadata'] = True
        if not isinstance(issues, list):
            counts['rejected'] += 1
            continue
        flags = _flags(raw)
        remote = _remote(raw)
        trusted = TRUSTED_FLAG in flags and (
            trusted_remotes is None or (remote is not None and remote in trusted_remotes))
        version = raw.get('Version') if isinstance(raw.get('Version'), str) else None
        # A release fixes the active firmware only on the same branch (#2323):
        # fwupd flags releases on another branch as alternates, and dotted
        # versions are not comparable across branches.
        release_branch = _branch(raw)
        same_branch = (ALTERNATE_FLAG not in flags and active_branch is not _MALFORMED
                       and release_branch is not _MALFORMED and release_branch == active_branch)
        for issue in issues[:MAX_ISSUES]:
            kind = reference_kind(issue)
            if kind is None:
                counts['rejected'] += 1
                continue
            if not trusted:
                counts['unverified'].add(issue)
                continue
            entry = refs.setdefault(issue, {'id': issue, 'kind': kind, 'fixes': []})
            entry['fixes'].append({
                'version': version, 'parsed': _version(device, version) if version else None,
                'remote': remote, 'offered': offered, 'same_branch': same_branch,
                'blocked': bool(flags & _BLOCKED), 'urgency': raw.get('Urgency')
                if isinstance(raw.get('Urgency'), str) else None,
            })
        if len(issues) > MAX_ISSUES:
            counts['rejected'] += len(issues) - MAX_ISSUES


def _reference_state(device: dict[str, Any], entry: dict[str, Any], known: bool,
                     malformed: bool = False) -> dict[str, Any]:
    installed = _version(device, device.get('version')) if known else None
    fixes = [f for f in entry['fixes'] if f['same_branch']]
    comparable = [f for f in fixes if f['parsed'] is not None]
    out = {'id': entry['id'], 'kind': entry['kind'], 'state': 'unknown', 'fixed_in': None,
           'remote': None, 'urgency': None, 'reason': None}
    if not known:
        out['reason'] = 'device evidence is failed, stale or disconnected'
        return out
    if malformed:
        out['reason'] = 'some release rows for this device are malformed or truncated'
        return out
    if not fixes:
        out['reason'] = 'fix is published only for a different or unknown firmware branch'
        return out
    if installed is None:
        out['reason'] = 'installed version is missing or not an ordered version'
        return out
    if not comparable:
        out['reason'] = 'fixing release version is not an ordered version'
        return out
    if len(comparable) != len(fixes):
        out['reason'] = 'some fixing releases have unordered versions'
        return out
    lowest = min(comparable, key=lambda f: f['parsed'])
    out.update(fixed_in=lowest['version'], remote=lowest['remote'], urgency=lowest['urgency'])
    if installed >= lowest['parsed']:
        out['state'] = 'fixed_installed'
        return out
    upgrades = [f for f in comparable if f['offered'] and f['parsed'] > installed]
    if upgrades and (device.get('problems') or 'locked' in device.get('flags', [])):
        out['state'] = 'exposed_fix_blocked'
    elif any(not f['blocked'] for f in upgrades):
        out['state'] = 'exposed_fix_available'
    elif upgrades:
        out['state'] = 'exposed_fix_blocked'
    else:
        out['state'] = 'exposed_fix_not_offered'
    return out


def evaluate(result: Any, *, now: float | None = None,
             max_age: int = firmware_inventory.DEFAULT_MAX_AGE,
             trusted_remotes: Any = None) -> dict[str, Any]:
    """Evaluate advisory exposure for one passive fwupd collection result.

    ``result`` has the shape accepted by ``firmware_inventory.classify_collection``.
    ``trusted_remotes``, when given, is an iterable of remote IDs whose verified
    metadata is accepted; any other value (or a malformed iterable) trusts none.
    """
    now = time.time() if now is None else now
    remotes: frozenset[str] | None
    if trusted_remotes is None:
        remotes = None
    elif isinstance(trusted_remotes, (list, tuple, set, frozenset)) and all(
            isinstance(r, str) and r.strip() == r and r for r in trusted_remotes):
        remotes = frozenset(trusted_remotes)
    else:
        remotes = frozenset()
    inventory = firmware_inventory.classify_collection(result, now=now, max_age=max_age)
    base = {'contract_version': CONTRACT_VERSION, 'collection_status': inventory['status'],
            'reason': inventory.get('reason'), 'devices': [], 'summary': {},
            'complete': False, 'disclaimer': DISCLAIMER, 'authorization': False}
    if not inventory['devices']:
        base['summary'] = _summary([])
        return base
    catalog = _raw_releases(result.get('devices'))
    updates = result.get('updates')
    offered = _raw_releases(updates) if updates is not None else None
    updates_known = updates is not None and offered is not None
    seen: dict[str, int] = {}
    for dev in inventory['devices']:
        if dev.get('device_id'):
            seen[dev['device_id']] = seen.get(dev['device_id'], 0) + 1
    devices = []
    for dev in inventory['devices']:
        devices.append(_device(dev, catalog, offered if updates_known else None,
                               remotes, duplicate=seen.get(dev.get('device_id'), 0) > 1))
    base['devices'] = devices
    base['summary'] = _summary(devices)
    base['complete'] = bool(devices) and updates_known and catalog is not None and all(
        d['coverage'] != 'unknown' and not d['partial'] for d in devices)
    return base


def _device(dev: dict[str, Any], catalog: _Listing | None, offered: _Listing | None,
            remotes: frozenset[str] | None, *, duplicate: bool) -> dict[str, Any]:
    device_id = dev.get('device_id')
    record = {'device_id': device_id, 'name': dev.get('name'), 'version': dev.get('version'),
              'status': dev['status'], 'coverage': 'unknown', 'partial': False,
              'references': [], 'unverified_references': [], 'rejected_references': 0,
              'reasons': []}
    if duplicate:
        record['reasons'].append('duplicate_device_id')
        return record
    # Retain references from incomplete evidence solely as unknown findings.
    malformed = bool(catalog and catalog.gap(device_id) or offered and offered.gap(device_id))
    if (dev['status'] in _UNKNOWN_DEVICE_STATUSES and not malformed) or not device_id or catalog is None:
        record['reasons'].append('device_evidence_unknown')
        return record
    if dev['status'] == 'no_vendor_support':
        record['coverage'] = 'no_provider_coverage'
        return record
    refs: dict[str, dict[str, Any]] = {}
    counts: dict[str, Any] = {'metadata': False, 'rejected': 0, 'unverified': set()}
    branch = catalog.branches.get(device_id)
    _collect(dev, catalog.releases.get(device_id, []), False, remotes, refs, counts, branch)
    if offered is None:
        record['reasons'].append('update_listing_unknown')
    else:
        _collect(dev, offered.releases.get(device_id, []), True, remotes, refs, counts, branch)
    has_releases = bool(catalog.releases.get(device_id)) or bool(
        offered and offered.releases.get(device_id))
    # A malformed or truncated row could hide a release, its fix or its advisory.
    if malformed:
        record['reasons'].append('malformed_release_rows')
    record['rejected_references'] = min(counts['rejected'], MAX_REJECTED)
    record['unverified_references'] = sorted(counts['unverified'] - set(refs))
    record['references'] = sorted((_reference_state(dev, e, offered is not None, malformed)
                                   for e in refs.values()), key=lambda r: r['id'])
    if offered is None:
        record['coverage'] = 'unknown'
    elif refs:
        record['coverage'] = 'published'
    elif has_releases:
        record['coverage'] = 'no_published_advisories'
    else:
        record['coverage'] = 'no_release_metadata'
    if counts['rejected']:
        record['reasons'].append('rejected_references')
    if record['unverified_references']:
        record['reasons'].append('unverified_references')
    if any(not f['same_branch'] for e in refs.values() for f in e['fixes']):
        record['reasons'].append('other_branch_references')
    record['partial'] = bool(counts['rejected'] or record['unverified_references'] or malformed)
    if record['partial'] and record['coverage'] == 'no_published_advisories':
        record['coverage'] = 'unknown'
    return record


def _summary(devices: list[dict[str, Any]]) -> dict[str, Any]:
    states = {s: 0 for s in REFERENCE_STATES}
    coverage = {c: 0 for c in COVERAGE}
    exposed: set[str] = set()
    for dev in devices:
        coverage[dev['coverage']] += 1
        for ref in dev['references']:
            states[ref['state']] += 1
            if ref['state'].startswith('exposed_'):
                exposed.add(ref['id'])
    return {'devices': len(devices), 'coverage': coverage, 'reference_states': states,
            'exposed_references': sorted(exposed)}
