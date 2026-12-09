"""Pure replica preflight for secret-key rotation (#2515, part of #346).

``docs/SECRET_CUSTODY.md`` section 5.1 requires every replica to read ``mp1:`` envelopes before a key
rotation starts: "the rotation command refuses to start while any live replica is older". This module
makes that decision from facts the controller and worker registries already derive. It reads no clock,
database, key or file, starts nothing and authorizes no rotation. Callers decide what to do with the
verdict.

It fails closed. A rotation that rewrites ciphertext while one replica cannot parse the new format
would leave that replica unable to decrypt SSH keys, profiles and secrets, so absence of evidence is
never treated as compatibility:

* malformed input, an empty inventory or a truncated registration scan refuses outright;
* every live replica (``reporting``, ``draining``, ``drained``, ``version_mismatch``) must advertise
  the required readable format, and one that advertises nothing blocks;
* a replica whose liveness is unknown (``stale``, ``unknown``, ``missing``) blocks, as does an expected
  identity with no registration;
* a gracefully ``stopped`` replica does not block, but one lacking the format is reported as an
  advisory: restarted on old code, it could not read rewritten envelopes.

Blockers and advisories carry only the replica kind, a validated id and a fixed reason code. Versions,
hostnames, key ids and free text never leave this module.
"""
import re

KINDS = ('controller', 'worker')
LIVE_STATES = ('reporting', 'draining', 'drained', 'version_mismatch')
UNKNOWN_STATES = ('stale', 'unknown', 'missing')
STATES = LIVE_STATES + UNKNOWN_STATES + ('stopped',)
FORMATS = ('fernet', 'mp1')
DEFAULT_FORMAT = 'mp1'
# Registry ids are at most 48 characters of this alphabet (worker_registry/controller_registry).
ID_PATTERN = re.compile(r'[A-Za-z0-9_.:-]{1,48}')
MAX_REPLICAS = 1000
MAX_LISTED = 50
# The headline reason names the most fundamental gap first: an unregistered or silent replica
# must be found before its format support can even be judged.
BLOCKER_ORDER = ('expected_missing', 'liveness_unknown', 'lacks_format')

REASONS = {
    'invalid_input': 'The replica inventory is malformed, so compatibility cannot be established.',
    'no_replicas': 'No controller or worker registration was supplied.',
    'inventory_incomplete': 'The registration scan was truncated, so some replicas may be unlisted.',
    'duplicate_replica': 'The same replica appears more than once.',
    'expected_missing': 'An expected replica has no registration, so its version is unknown.',
    'liveness_unknown': 'A replica\'s heartbeat is stale or unrecognized; it may still be running old code.',
    'lacks_format': 'A live replica does not report that it can read the required envelope format.',
    'stopped_lacks_format': 'A stopped replica does not report the required format; do not restart it '
                            'on old code after rotation.',
}


def _formats_ok(value):
    return value is None or (isinstance(value, (list, tuple)) and len(value) <= len(FORMATS) * 4
                             and all(isinstance(item, str) for item in value))


def _replica_ok(item):
    return (isinstance(item, dict) and item.get('kind') in KINDS and isinstance(item.get('id'), str)
            and ID_PATTERN.fullmatch(item['id']) is not None and item.get('state') in STATES
            and _formats_ok(item.get('secret_formats')))


def _expected_ok(expected):
    if not isinstance(expected, dict) or set(expected) - set(KINDS):
        return False
    for ids in expected.values():
        if not isinstance(ids, (list, tuple)) or len(ids) > MAX_REPLICAS:
            return False
        if not all(isinstance(i, str) and ID_PATTERN.fullmatch(i) for i in ids):
            return False
    return True


def _refuse(reason):
    return {'ok': False, 'reason': reason, 'required_format': None, 'blockers': [], 'advisories': [],
            'more_blockers': 0, 'more_advisories': 0}


def _bounded(entries):
    ordered = sorted(entries, key=lambda e: (e['kind'], e['id'], e['reason']))
    return ordered[:MAX_LISTED], max(0, len(ordered) - MAX_LISTED)


def preflight(replicas, expected=None, *, truncated=False, required_format=DEFAULT_FORMAT):
    """May a key rotation start? Returns ``{'ok', 'reason', 'required_format', 'blockers', 'advisories', ...}``.

    ``replicas`` is a list of ``{'kind', 'id', 'state', 'secret_formats'}`` facts, with ``state`` as the
    registry's derived state. ``expected`` maps ``'controller'``/``'worker'`` to configured identities.
    ``truncated`` is true when the registration scan hit its limit.
    """
    if required_format not in FORMATS or not isinstance(truncated, bool):
        return _refuse('invalid_input')
    if expected is None:
        expected = {}
    if (not isinstance(replicas, (list, tuple)) or len(replicas) > MAX_REPLICAS
            or not all(_replica_ok(item) for item in replicas) or not _expected_ok(expected)):
        return _refuse('invalid_input')
    if truncated:
        return _refuse('inventory_incomplete')
    if not replicas:
        return _refuse('no_replicas')
    keys = [(item['kind'], item['id']) for item in replicas]
    if len(set(keys)) != len(keys):
        return _refuse('duplicate_replica')

    blockers, advisories = [], []
    for item in replicas:
        formats = item.get('secret_formats') or ()
        entry = {'kind': item['kind'], 'id': item['id']}
        if item['state'] in UNKNOWN_STATES:
            blockers.append({**entry, 'reason': 'liveness_unknown'})
        elif item['state'] in LIVE_STATES:
            if required_format not in formats:
                blockers.append({**entry, 'reason': 'lacks_format'})
        elif required_format not in formats:
            advisories.append({**entry, 'reason': 'stopped_lacks_format'})
    registered = set(keys)
    for kind in KINDS:
        for identity in dict.fromkeys(expected.get(kind, ())):
            if (kind, identity) not in registered:
                blockers.append({'kind': kind, 'id': identity, 'reason': 'expected_missing'})

    listed_blockers, more_blockers = _bounded(blockers)
    listed_advisories, more_advisories = _bounded(advisories)
    found = {entry['reason'] for entry in blockers}
    reason = next((code for code in BLOCKER_ORDER if code in found), '')
    return {'ok': not blockers, 'reason': reason,
            'required_format': required_format, 'blockers': listed_blockers,
            'advisories': listed_advisories, 'more_blockers': more_blockers,
            'more_advisories': more_advisories}
