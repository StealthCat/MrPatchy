"""Pure, read-only firmware provider contract (first slice of #397).

Normalizes machine-readable ``fwupdmgr --json`` output into typed device and
release records, classifies firmware state without ever treating missing tools,
empty output or unsupported hardware as healthy, and declares which provider
operations exist. It performs no collection, installation, catalog refresh,
persistence or I/O and never authorizes a firmware change.
"""
from __future__ import annotations

import time
from typing import Any

CONTRACT_VERSION = 1
MAX_DEVICES = 512
MAX_RELEASES = 64
MAX_GUIDS = 32
MAX_FLAGS = 64
MAX_TEXT = 256
DEFAULT_MAX_AGE = 7 * 24 * 3600

STATUSES = (
    'verified_current', 'update_available', 'missing_tool', 'no_vendor_support',
    'no_matching_release', 'blocked_requirements', 'disconnected',
    'collection_failed', 'stale_unknown', 'pending_activation',
)
HEALTHY_STATUSES = frozenset({'verified_current'})

# Operations every provider may implement; support is advertised explicitly and
# execution-class operations are delivered by later slices.
OPERATIONS = (
    'enumerate', 'discover', 'plan', 'stage', 'execute', 'status', 'verify',
    'history', 'recovery', 'settings', 'security', 'trust',
)
PROVIDERS = {
    'fwupd': {
        'enumerate': True, 'discover': True, 'history': True, 'status': True,
        'plan': False, 'stage': False, 'execute': False, 'verify': False,
        'recovery': False, 'settings': False, 'security': False, 'trust': False,
    },
}
SENSITIVE_DEVICE_FIELDS = ('serial',)
# fwupd ``FwupdUpdateState`` (fwupd-enums.h): ``UpdateState`` is serialized as
# the enum's integer value; the string names are accepted too.
UPDATE_STATES = ('unknown', 'pending', 'success', 'failed', 'needs-reboot',
                 'failed-transient')
_BLOCKED_RELEASE_FLAGS = frozenset({
    'blocked-version', 'blocked-approval', 'trusted-report-missing',
})


def provider_capabilities(provider: str) -> dict[str, bool]:
    """Return a full operation map; unknown providers support nothing."""
    declared = PROVIDERS.get(provider, {})
    return {op: bool(declared.get(op, False)) for op in OPERATIONS}


def _text(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:MAX_TEXT] if value else None


def _strings(value: Any, limit: int) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    out = []
    for item in value:
        item = _text(item)
        if item and item not in out:
            out.append(item)
        if len(out) >= limit:
            break
    return out


def _flags(value: Any) -> list[str]:
    return sorted({f.lower() for f in _strings(value, MAX_FLAGS)})


def update_state(value: Any) -> str | None:
    """Return the fwupd update-state name, or None when absent or unknown."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and 0 <= value < len(UPDATE_STATES):
        return UPDATE_STATES[value]
    if isinstance(value, str) and value.strip().lower() in UPDATE_STATES:
        return value.strip().lower()
    return None


def offer_blockers(device, release, source, artifact) -> list[str]:
    """Check the selected catalog release against the device's fresh update list."""
    offers = device.get('available_releases')
    if not isinstance(offers, list) or not offers:
        return ['inventory_offers_missing']
    matches = []
    for offer in offers:
        if not isinstance(offer, dict) or not all(
                isinstance(offer.get(k), str) and offer[k].strip() for k in ('release_id', 'remote', 'version')):
            return ['inventory_offer_malformed']
        if offer['release_id'] == release.get('id') and offer['remote'] == source.get('id'):
            matches.append(offer)
    if not matches:
        return ['inventory_release_not_offered']
    if len(matches) != 1:
        return ['inventory_offer_ambiguous']
    offer = matches[0]
    if any(offer.get(k) != release.get(k) for k in ('version', 'branch', 'protocol')):
        return ['inventory_offer_mismatch']
    flags, checksums = offer.get('flags'), offer.get('checksums')
    if not all(isinstance(items, list) and all(isinstance(x, str) for x in items)
               for items in (flags, checksums)):
        return ['inventory_offer_malformed']
    if type(offer.get('requires_reboot')) is not bool:
        return ['inventory_offer_malformed']
    flags = {flag.strip().lower() for flag in flags}
    if _BLOCKED_RELEASE_FLAGS.intersection(flags):
        return ['inventory_offer_blocked']
    if (offer['requires_reboot'] or 'needs-reboot' in flags) and release.get('requires_reboot') is not True:
        return ['inventory_offer_reboot_required']
    digest = artifact.get('sha256')
    # Older providers also list SHA-1. Only a unique SHA-256 can bind the payload.
    digests = {value.lower() for value in checksums if len(value) == 64}
    if not isinstance(digest, str) or digests != {digest.lower()}:
        return ['inventory_offer_checksum_mismatch']
    return []


def normalize_release(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    version = _text(raw.get('Version'))
    if not version:
        return None
    from target.bridge import firmware_release_details
    details = firmware_release_details(raw)
    return {
        'battery_threshold': details.get('BatteryThreshold'),
        'size_bytes': details.get('Size'),
        'issues': details.get('Issues', []),
        'notes': details.get('Description'),
        'update_message': details.get('UpdateMessage'),
        'detach_caption': details.get('DetachCaption'),
        'version': version,
        'summary': _text(raw.get('Summary')),
        'release_id': _text(raw.get('ReleaseId')),
        'protocol': _text(raw.get('Protocol')),
        'remote': _text(raw.get('RemoteId')) or _text(raw.get('Remote')),
        'branch': _text(raw.get('Branch')),
        'checksums': _strings(raw.get('Checksum'), 8),
        'uri': _text(raw.get('Uri')),
        'urgency': _text(raw.get('Urgency')),
        'flags': _flags(raw.get('TrustFlags')) + _flags(raw.get('Flags')),
        'requires_reboot': 'needs-reboot' in _flags(raw.get('Flags')),
        'install_duration': raw.get('InstallDuration') if isinstance(raw.get('InstallDuration'), int) else None,
    }


def normalize_device(raw: Any, *, include_private: bool = False) -> dict[str, Any] | None:
    """Normalize one fwupd device; unknown fields are ignored, not trusted."""
    if not isinstance(raw, dict):
        return None
    device_id = _text(raw.get('DeviceId'))
    guids = _strings(raw.get('Guid'), MAX_GUIDS)
    if not device_id and not guids:
        return None
    flags = _flags(raw.get('Flags'))
    raw_releases = raw.get('Releases')
    # A present but non-list Releases value is malformed provider output; the
    # device is kept but flagged so classification stays non-healthy.
    malformed = raw_releases is not None and not isinstance(raw_releases, list)
    releases = [] if malformed else [
        r for r in (normalize_release(x) for x in (raw_releases or [])[:MAX_RELEASES]) if r]
    if 'Releases' in raw and (not isinstance(raw_releases, list) or len(releases) != len(raw_releases)):
        malformed = True
    device = {
        'device_id': device_id,
        'guids': guids,
        'name': _text(raw.get('Name')),
        'vendor': _text(raw.get('Vendor')),
        'plugin': _text(raw.get('Plugin')),
        'problems': _strings(raw.get('Problems'), 32),
        'protocols': _strings(raw.get('Protocol'), 16),
        'version': _text(raw.get('Version')),
        'version_format': _text(raw.get('VersionFormat')),
        'version_lowest': _text(raw.get('VersionLowest')),
        'parent_id': _text(raw.get('ParentDeviceId')),
        'flags': flags,
        'requirements': [flag for flag in flags if flag in (
            'require-ac', 'needs-bootloader', 'install-all-releases', 'backup-before-install',
            'only-version-upgrade', 'only-explicit-updates', 'wait-for-replug',
            'needs-shutdown', 'needs-reboot', 'needs-activation', 'another-write-required')],
        'updatable': 'updatable' in flags,
        'unreachable': 'unreachable' in flags,
        'update_state': update_state(raw.get('UpdateState')),
        'releases': releases,
        'malformed': malformed,
    }
    if include_private:
        for field in SENSITIVE_DEVICE_FIELDS:
            device[field] = _text(raw.get(field.capitalize()))
    return device


def _device_list(payload: Any, *, include_private: bool = False) -> list[dict[str, Any]] | None:
    """Return devices from a fwupd JSON payload or None when malformed."""
    if not isinstance(payload, dict) or not isinstance(payload.get('Devices'), list):
        return None
    devices = [d for d in (normalize_device(x, include_private=include_private)
               for x in payload['Devices'][:MAX_DEVICES]) if d]
    if len(devices) != len(payload['Devices']):
        for device in devices:
            device['malformed'] = True
        return devices or None
    from target.bridge import firmware_listing_in_bounds
    seen = {}
    for device, raw in zip(devices, payload['Devices']):
        key = device['device_id']
        if not key or raw.get('DeviceId') != key or key in seen or not firmware_listing_in_bounds([raw]):
            device['malformed'] = True
            if key in seen:
                seen[key]['malformed'] = True
        seen[key] = device
    return devices


def identity_conflicts(current, candidate) -> bool:
    """Compare common fields after matching by device ID."""
    return (any(candidate[k] and current[k] and candidate[k] != current[k]
                for k in ('plugin', 'version', 'parent_id', 'vendor', 'version_format'))
            or any(candidate[k] and current[k] and set(candidate[k]).isdisjoint(current[k])
                   for k in ('guids', 'protocols')))


def classify_collection(result: Any, *, now: float | None = None,
                        max_age: int = DEFAULT_MAX_AGE) -> dict[str, Any]:
    """Classify one passive collection result for a host.

    ``result`` keys: ``tool_present`` (bool), ``exit_code`` (int status of the
    device enumeration; anything other than ``0``, including a missing value,
    is a failed collection even when JSON was also supplied), ``devices`` and
    ``updates`` (parsed JSON payloads or None), ``observed_at`` (epoch seconds),
    ``catalog_refreshed_at`` (epoch seconds, optional) and ``error``.
    Returns ``{'status', 'devices': [...], 'reason'}`` where each device carries
    its own ``status``. An empty or unparseable result is never healthy.
    """
    now = time.time() if now is None else now
    if not isinstance(result, dict):
        return {'status': 'collection_failed', 'devices': [], 'reason': 'invalid result'}
    if result.get('tool_present') is False:
        return {'status': 'missing_tool', 'devices': [], 'reason': 'fwupdmgr is not installed'}
    exit_code = result.get('exit_code')
    if isinstance(exit_code, bool) or exit_code != 0:
        reason = (_text(result.get('error'))
                  or ('collection exit status missing' if exit_code is None
                      else 'collection exited unsuccessfully'))
        return {'status': 'collection_failed', 'devices': [], 'reason': reason}
    devices = _device_list(result.get('devices'))
    if devices is None:
        return {'status': 'collection_failed', 'devices': [],
                'reason': _text(result.get('error')) or 'device list missing or malformed'}
    if not devices:
        return {'status': 'no_vendor_support', 'devices': [],
                'reason': 'no firmware-capable devices reported'}
    observed = result.get('observed_at')
    fresh = type(observed) in (int, float) and 0 <= now - observed <= max_age
    updates = result.get('updates')
    updates_known = updates is not None
    update_ids = {}
    unmatched = False
    if updates_known:
        listed = _device_list(updates)
        if listed is None:
            updates_known = False
        else:
            indexed = {d['device_id']: d for d in devices}
            for dev in listed:
                current = indexed.get(dev['device_id'])
                if not current and dev['device_id']:
                    # Unmatched rows cannot establish that an unlisted device is current.
                    unmatched = True
                    continue
                if not current or dev['malformed'] or identity_conflicts(current, dev):
                    updates_known = False
                    break
                update_ids[dev['device_id']] = dev['releases']
    refreshed = result.get('catalog_refreshed_at')
    catalog_fresh = type(refreshed) in (int, float) and 0 <= now - refreshed <= max_age
    out = []
    for dev in devices:
        candidates = update_ids.get(dev['device_id'], []) if updates_known else []
        status = classify_device(dev, candidates, fresh=fresh,
                                 updates_known=updates_known and (not unmatched or bool(candidates)),
                                 catalog_fresh=catalog_fresh)
        out.append({**dev, 'status': status, 'available_releases': candidates
                    if status in ('update_available', 'blocked_requirements') else []})
    statuses = {d['status'] for d in out}
    for status in ('collection_failed', 'blocked_requirements', 'pending_activation', 'update_available',
                   'stale_unknown', 'disconnected', 'no_matching_release',
                   'no_vendor_support'):
        if status in statuses:
            overall = status
            break
    else:
        overall = 'verified_current'
    return {'status': overall, 'devices': out, 'reason': None}


def classify_device(device: dict[str, Any], update_releases: list[dict[str, Any]] | None,
                    *, fresh: bool, updates_known: bool, catalog_fresh: bool) -> str:
    """Classify a single device. ``update_releases`` are applicable upgrades from
    the update listing only; historical releases never imply an update."""
    if device.get('malformed'):
        return 'collection_failed'
    if device.get('unreachable'):
        return 'disconnected'
    if not fresh:
        return 'stale_unknown'
    # fwupd hides updatability during activation. A needs-reboot capability
    # flag alone describes future updates, not a currently staged change.
    if device.get('update_state') in ('pending', 'needs-reboot') or 'needs-activation' in device.get('flags', ()):
        return 'pending_activation'
    # A device-level restriction can itself suppress every offer.
    if device.get('problems') or 'locked' in device.get('flags', ()):
        return 'blocked_requirements'
    if not device.get('updatable'):
        if 'updatable-hidden' in device.get('flags', ()):
            return 'stale_unknown'
        return 'no_vendor_support'
    if not updates_known:
        return 'stale_unknown'
    if update_releases:
        if any(set(r['flags']) & _BLOCKED_RELEASE_FLAGS for r in update_releases):
            return 'blocked_requirements'
        return 'update_available'
    # No applicable upgrade: only current when a fresh catalog lists the
    # installed version itself. Otherwise the catalog may simply lack the device.
    if catalog_fresh and any(r['version'] == device.get('version')
                             for r in device.get('releases', [])):
        return 'verified_current'
    return 'no_matching_release'


def reconcile_disconnected(previous_ids: set[str], devices: list[dict[str, Any]]) -> set[str]:
    """Device ids seen before but absent now. Identity (and any approval) is
    never transferred to a different device that appears under a new id."""
    current = {d['device_id'] for d in devices if d.get('device_id')}
    return set(previous_ids) - current
