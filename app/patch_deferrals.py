"""Pure scoped, expiring package patch deferral contract (slice of #340, issue #2332).

A deferral postpones one package update, on selected servers or fleet-wide,
for a bounded time with an owner and a reason. It can only remove a package
from eligibility: it never makes a package eligible, never overrides a freeze,
hold, window or approval, and never authorizes dispatch. When a deferral
expires, the package re-enters normal scheduling and review.

Read-only helpers: no database, network, route, UI, scheduling or
response-authorization effects. The store adapts these rules for the scheduler
and worker when enforcement is enabled.
"""
from __future__ import annotations

import hashlib
import json
import re

MAX_DAYS = 90
MAX_SECONDS = MAX_DAYS * 86400
MAX_SCOPE = 500
WARNING_SECONDS = 3 * 86400
REVIEWED_PRIORITIES = frozenset({'critical'})
ACTIONS = ('created', 'extended', 'revoked', 'reviewed')
PACKAGE_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9+._:@-]{0,239}$')
VERSION = re.compile(r'^[A-Za-z0-9.+~:_-]{1,240}$')
FIELDS = ('package', 'version', 'server_ids', 'owner', 'reason', 'created_at', 'expires_at')
# Latest instant datetime can represent (9999-12-31T23:59:59Z).
MAX_TIMESTAMP = 253402300799


def _time(value):
    """True for a usable POSIX time. Never raises.

    Integers are bounded before any float conversion, so ``10**400`` cannot
    overflow; NaN and infinities fail the range check.
    """
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return 0 <= value <= MAX_TIMESTAMP
    return isinstance(value, float) and 0.0 <= value <= MAX_TIMESTAMP


def _text(value, limit):
    return isinstance(value, str) and bool(value.strip()) and len(value) <= limit


def _number(value):
    """A usable time as a float, so a stored ``5.0`` read back as ``5`` keeps its digest."""
    return float(value) if _time(value) else value


def _canonical(deferral: dict) -> str:
    body = {key: deferral.get(key) for key in FIELDS}
    body['created_at'], body['expires_at'] = _number(body['created_at']), _number(body['expires_at'])
    review = deferral.get('review')
    body['review'] = {**review, 'at': _number(review.get('at'))} if isinstance(review, dict) else review
    body['revoked'] = bool(deferral.get('revoked'))
    return json.dumps(body, sort_keys=True, separators=(',', ':'))


def digest(deferral: dict) -> str:
    """SHA-256 of the deferral's canonical scope, package, version, owner, reason, times and review."""
    return hashlib.sha256(_canonical(deferral).encode()).hexdigest()


def _check(package, version, server_ids, owner, reason, created_at, expires_at):
    if not isinstance(package, str) or not PACKAGE_NAME.match(package):
        return 'A deferral requires a valid package name'
    if version is not None and (not isinstance(version, str) or not VERSION.match(version)):
        return 'A pinned version must be a valid package version string'
    if not isinstance(server_ids, list) or len(server_ids) > MAX_SCOPE:
        return f'A deferral can list at most {MAX_SCOPE} servers'
    if any(not isinstance(item, str) or not item or len(item) > 36 for item in server_ids):
        return 'Server IDs must be non-empty strings'
    if not _text(owner, 120):
        return 'A deferral requires an owner'
    if not _text(reason, 200):
        return 'A deferral requires a reason of at most 200 characters'
    if not _time(created_at):
        return 'A deferral requires a creation time'
    if expires_at is None:
        return 'A deferral must expire'
    if not _time(expires_at):
        return 'A deferral expiry must be a time'
    if expires_at <= created_at:
        return 'A deferral must expire after it is created'
    if expires_at - created_at > MAX_SECONDS:
        return f'A deferral can last at most {MAX_DAYS} days'
    return None


def create_deferral(package, version, server_ids, owner, reason, created_at, expires_at) -> dict:
    """Return ``{'ok': True, 'deferral': ...}`` or ``{'ok': False, 'reason': ...}``; never raises on bad input."""
    problem = _check(package, version, server_ids, owner, reason, created_at, expires_at)
    if problem:
        return {'ok': False, 'reason': problem}
    deferral = {'package': package, 'version': version, 'server_ids': sorted(set(server_ids)),
                'owner': owner.strip(), 'reason': reason.strip(), 'created_at': float(created_at),
                'expires_at': float(expires_at), 'review': None, 'revoked': False}
    deferral['digest'] = digest(deferral)
    return {'ok': True, 'deferral': deferral}


def valid(deferral) -> bool:
    """True only for a well-formed deferral whose digest still matches its content."""
    if not isinstance(deferral, dict) or not isinstance(deferral.get('digest'), str):
        return False
    if _check(*(deferral.get(key) for key in FIELDS)):
        return False
    review = deferral.get('review')
    if review is not None and not (isinstance(review, dict) and _text(review.get('actor'), 120) and _time(review.get('at'))):
        return False
    return deferral['digest'] == digest(deferral)


def _state(deferral, now):
    if not valid(deferral):
        return 'invalid'
    if deferral.get('revoked'):
        return 'revoked'
    if now >= deferral['expires_at']:
        return 'expired'
    if now < deferral['created_at']:
        return 'pending'
    return 'active'


def state(deferral, now) -> str:
    """``active``, ``pending``, ``expired``, ``revoked`` or ``invalid`` at ``now``."""
    return _state(deferral, now)


def _in_scope(deferral, host_id):
    return not deferral['server_ids'] or host_id in deferral['server_ids']


def _reviewed(deferral):
    review = deferral.get('review')
    return bool(review) and review['actor'].strip().casefold() != deferral['owner'].casefold()


def apply(packages: list, deferrals: list, host_id: str, now: float) -> dict:
    """Split one host's update candidates into eligible and deferred, read-only.

    ``packages`` are mappings with ``name``, ``candidate`` and ``priority``.
    A package is deferred only by an active, valid, in-scope deferral naming it
    whose pinned version (when set) equals the current candidate. A critical
    package additionally needs a review by someone other than the owner.
    """
    if not _time(now):
        # A NaN time makes every expiry comparison false and would keep an expired
        # deferral active. Without a usable time, no deferral applies.
        return {'host_id': host_id, 'eligible': list(packages or []), 'deferred': [],
                'findings': [{'index': None, 'package': None, 'state': 'invalid_now',
                              'reason': 'The evaluation time is not usable; no deferral applies'}],
                'expiring_soon': [], 'unused': [], 'requires_review': True, 'authorizes_dispatch': False}
    states = [(index, item, _state(item, now)) for index, item in enumerate(deferrals or [])]
    eligible, deferred, used, findings = [], [], set(), []
    for package in packages or []:
        name, candidate = package.get('name'), package.get('candidate')
        match = None
        for index, item, state in states:
            if state == 'invalid' or item['package'] != name or not _in_scope(item, host_id):
                continue
            if item['version'] is not None and item['version'] != candidate:
                if state == 'active':
                    findings.append({'index': index, 'package': name, 'state': 'superseded',
                                     'reason': 'A newer candidate than the deferred version is available'})
                continue
            if state != 'active':
                findings.append({'index': index, 'package': name, 'state': state,
                                 'reason': 'Deferral is '+state+'; the update follows normal scheduling and review'})
                continue
            if package.get('priority') in REVIEWED_PRIORITIES and not _reviewed(item):
                findings.append({'index': index, 'package': name, 'state': 'requires_review',
                                 'reason': 'Deferring a critical update needs a review by someone other than its owner'})
                continue
            match = (index, item)
            break
        if match is None:
            eligible.append(package)
        else:
            used.add(match[0])
            deferred.append({'package': package, 'deferral': match[0], 'until': match[1]['expires_at'],
                             'owner': match[1]['owner'], 'reason': match[1]['reason']})
    for index, item, state in states:
        if state == 'invalid':
            findings.append({'index': index, 'package': item.get('package') if isinstance(item, dict) else None,
                             'state': 'invalid', 'reason': 'Deferral is malformed or its digest does not match; it never applies'})
    expiring = [index for index, item, state in states
                if state == 'active' and index in used and item['expires_at'] - now <= WARNING_SECONDS]
    unused = [index for index, item, state in states
              if state == 'active' and _in_scope(item, host_id) and index not in used]
    return {'host_id': host_id, 'eligible': eligible, 'deferred': deferred, 'findings': findings,
            'expiring_soon': expiring, 'unused': unused,
            'requires_review': any(f['state'] in ('requires_review', 'invalid') for f in findings) or bool(expiring),
            'authorizes_dispatch': False}


def revise(deferral: dict, action: str, actor: str, at: float, expires_at=None) -> dict:
    """Apply one reviewed change and return ``{'ok', 'deferral', 'history'}`` or a refusal.

    ``extended`` sets a new expiry no more than 90 days after ``at``; ``revoked``
    ends the deferral; ``reviewed`` records a second-person review. The history
    record carries before/after digests so the review trail can be verified.
    """
    if action not in ACTIONS or action == 'created':
        return {'ok': False, 'reason': 'Unknown deferral revision'}
    if not valid(deferral):
        return {'ok': False, 'reason': 'Deferral is malformed or its digest does not match'}
    if not _text(actor, 120) or not _time(at):
        return {'ok': False, 'reason': 'A revision requires an actor and a time'}
    if deferral.get('revoked'):
        return {'ok': False, 'reason': 'A revoked deferral cannot be changed'}
    after = {key: value for key, value in deferral.items() if key != 'digest'}
    if action == 'extended':
        if not _time(expires_at) or expires_at <= at or expires_at <= deferral['expires_at']:
            return {'ok': False, 'reason': 'An extension must move the expiry later'}
        if expires_at - at > MAX_SECONDS:
            return {'ok': False, 'reason': f'A deferral can last at most {MAX_DAYS} days from its revision'}
        after['created_at'], after['expires_at'], after['review'] = float(at), float(expires_at), None
    elif action == 'revoked':
        after['revoked'] = True
    else:
        if actor.strip().casefold() == deferral['owner'].casefold():
            return {'ok': False, 'reason': 'A deferral must be reviewed by someone other than its owner'}
        if at >= deferral['expires_at']:
            return {'ok': False, 'reason': 'An expired deferral cannot be reviewed'}
        after['review'] = {'actor': actor.strip(), 'at': float(at)}
    after['digest'] = digest(after)
    history = {'action': action, 'actor': actor.strip(), 'at': float(at),
               'before': deferral['digest'], 'after': after['digest']}
    return {'ok': True, 'deferral': after, 'history': history}


def created_history(deferral: dict) -> dict:
    """History record for a newly created deferral."""
    return {'action': 'created', 'actor': deferral['owner'], 'at': deferral['created_at'],
            'before': None, 'after': deferral['digest']}
