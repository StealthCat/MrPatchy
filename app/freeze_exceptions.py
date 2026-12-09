"""Reviewed, expiring emergency exceptions to change freezes (pure contract).

A change freeze (``app.freezes``) blocks every patch, repair and release-upgrade
dispatch it covers. An emergency exception lets named operations reach named
servers through one specific freeze for a short, bounded time, after a second
administrator has reviewed it.

The contract is deliberately narrow:

* An exception is bound to the SHA-256 digest of the exact freeze row it
  overrides. Editing that freeze changes its digest, so the exception lapses
  and the freeze blocks again.
* It always lists explicit servers the freeze covers. It is never fleet-wide.
* It expires at most ``MAX_DURATION`` seconds after the request and never after
  the freeze ends.
* Approval needs the ``admin`` role and a reviewer other than the requester.
  Review and revocation take the digest the caller last read, so two concurrent
  edits cannot silently overwrite each other.
* Every record keeps an append-only history with before/after state digests, and
  a record digest covers the whole record. A record that does not verify is
  ``invalid`` and never applies.
* ``evaluate`` only decides whether the freeze gate is lifted at dispatch time.
  It never authorizes dispatch: maintenance windows, holds, lifecycle state and
  approvals still decide. A malformed freeze policy stays blocked.

Nothing here reads or writes the database, and nothing calls it yet.
"""
import copy
import hashlib
import json
import math
import re
import unicodedata

from .freezes import applies

VERSION = 1
OPERATIONS = ('patch', 'repair', 'release_upgrade')
STATES = ('pending', 'approved', 'rejected', 'revoked')
MAX_DURATION = 24*3600
MAX_SERVERS = 100
MAX_TEXT = 500
MAX_ACTOR = 80
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
_STATE_FIELDS = ('version', 'id', 'freeze_digest', 'server_ids', 'operations', 'requested_by', 'reason',
                 'requested_at', 'expires_at', 'state', 'decided_by', 'decided_at', 'decision_note')


class ExceptionRefused(ValueError):
    """A request, review or revocation that the contract refuses."""


class StaleRecord(ExceptionRefused):
    """The record changed since the caller read it (expected digest mismatch)."""


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def _sha(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


def _number(value):
    if type(value) not in (int, float): return False
    try: return math.isfinite(value)
    except OverflowError: return False  # Huge integers cannot be used as clock values.


def _text(value, limit, what):
    if not isinstance(value, str): raise ExceptionRefused(what+' must be text')
    value = value.strip()
    if not value or len(value) > limit: raise ExceptionRefused(f'{what} must be 1 to {limit} characters')
    if any(unicodedata.category(ch) in ('Cc', 'Cf') for ch in value): raise ExceptionRefused(what+' must not contain control characters')
    return value


def _same_actor(a, b):
    return a.strip().casefold() == b.strip().casefold()


def _admin(roles):
    if not isinstance(roles, (list, tuple, set, frozenset)): raise ExceptionRefused('Reviewer roles must be a collection of role names')
    if 'admin' not in roles: raise ExceptionRefused('Only an administrator may review or revoke an emergency exception')


def freeze_digest(row):
    """SHA-256 of a stored freeze row's canonical JSON; any edit to the freeze changes it."""
    if not isinstance(row, dict) or not _number(row.get('start')) or not _number(row.get('end')) or row['end'] <= row['start']:
        raise ExceptionRefused('Freeze must be a stored freeze row with a valid start and end')
    try: return _sha(row)
    except (TypeError, ValueError): raise ExceptionRefused('Freeze row is not canonical JSON') from None


def state_digest(record):
    return _sha({key: record.get(key) for key in _STATE_FIELDS})


def record_digest(record):
    return _sha({'state': {key: record.get(key) for key in _STATE_FIELDS}, 'history': record.get('history')})


def _seal(record):
    record['digest'] = record_digest(record)
    return record


def verify(record):
    """True only for a well-formed record whose history chain and digest both verify."""
    try: return _verify(record)
    except (TypeError, ValueError, KeyError, AttributeError): return False


def _verify(record):
    if not isinstance(record, dict) or set(record) != set(_STATE_FIELDS) | {'history', 'digest'}: return False
    if record['version'] != VERSION or record['state'] not in STATES: return False
    if not isinstance(record['id'], str) or not _ID.fullmatch(record['id']): return False
    if not isinstance(record['freeze_digest'], str) or not re.fullmatch(r'[0-9a-f]{64}', record['freeze_digest']): return False
    ids, ops = record['server_ids'], record['operations']
    if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_SERVERS or ids != sorted(set(ids)): return False
    if any(not isinstance(i, str) or not 1 <= len(i) <= 36 for i in ids): return False
    if not isinstance(ops, list) or not ops or ops != sorted(set(ops)) or any(op not in OPERATIONS for op in ops): return False
    if not _number(record['requested_at']) or not _number(record['expires_at']): return False
    if not 0 < record['expires_at']-record['requested_at'] <= MAX_DURATION: return False
    _text(record['requested_by'], MAX_ACTOR, 'Requester'); _text(record['reason'], MAX_TEXT, 'Reason')
    history = record['history']
    if not isinstance(history, list) or not history: return False
    actions = [entry.get('action') if isinstance(entry, dict) else None for entry in history]
    if actions not in (['requested'], ['requested', 'approved'], ['requested', 'rejected'], ['requested', 'revoked'], ['requested', 'approved', 'revoked']):
        return False
    # Replay the history from the request and require every recorded state digest to match.
    replay = {key: record[key] for key in _STATE_FIELDS}
    replay.update(state='pending', decided_by=None, decided_at=None, decision_note=None)
    previous, last_at = '', record['requested_at']
    for entry in history:
        if set(entry) != {'action', 'actor', 'at', 'note', 'before', 'after'} or entry['before'] != previous: return False
        if not _number(entry['at']) or entry['at'] < last_at: return False
        _text(entry['actor'], MAX_ACTOR, 'Actor'); _text(entry['note'], MAX_TEXT, 'Note')
        if entry['action'] == 'requested':
            if (entry['actor'], entry['at'], entry['note']) != (record['requested_by'], record['requested_at'], record['reason']): return False
        elif entry['action'] in ('approved', 'rejected'):
            if _same_actor(entry['actor'], record['requested_by']) or entry['at'] >= record['expires_at']: return False
            replay.update(state=entry['action'], decided_by=entry['actor'], decided_at=entry['at'], decision_note=entry['note'])
        else: replay['state'] = 'revoked'
        if entry['after'] != state_digest(replay): return False
        previous, last_at = entry['after'], entry['at']
    if replay != {key: record[key] for key in _STATE_FIELDS}: return False
    return record['digest'] == record_digest(record)


def request_exception(exception_id, freeze, server_ids, operations, requested_by, reason, now, expires_at):
    """Build a pending exception for named servers and operations through one freeze."""
    if not isinstance(exception_id, str) or not _ID.fullmatch(exception_id): raise ExceptionRefused('Exception ID must be 1 to 64 letters, digits, dots, dashes or underscores')
    digest = freeze_digest(freeze)
    if not _number(now) or not _number(expires_at): raise ExceptionRefused('Request and expiry times must be finite numbers')
    if now >= freeze['end']: raise ExceptionRefused('The freeze has already ended')
    if not isinstance(server_ids, list) or not server_ids: raise ExceptionRefused('An emergency exception must name at least one server')
    if len(server_ids) > MAX_SERVERS: raise ExceptionRefused(f'An emergency exception can name at most {MAX_SERVERS} servers')
    if any(not isinstance(i, str) or not 1 <= len(i) <= 36 for i in server_ids): raise ExceptionRefused('Server IDs must be non-empty strings')
    ids = sorted(set(server_ids))
    outside = [i for i in ids if not applies(freeze, i)]
    if outside: raise ExceptionRefused('The freeze does not cover server '+outside[0])
    if not isinstance(operations, list) or not operations or any(op not in OPERATIONS for op in operations):
        raise ExceptionRefused('Operations must be a non-empty list of '+', '.join(OPERATIONS))
    requested_by, reason = _text(requested_by, MAX_ACTOR, 'Requester'), _text(reason, MAX_TEXT, 'Reason')
    if expires_at <= now: raise ExceptionRefused('An emergency exception must expire after it is requested')
    if expires_at-now > MAX_DURATION: raise ExceptionRefused('An emergency exception can last at most 24 hours')
    if expires_at > freeze['end']: raise ExceptionRefused('An emergency exception cannot outlast its freeze')
    record = {'version': VERSION, 'id': exception_id, 'freeze_digest': digest, 'server_ids': ids, 'operations': sorted(set(operations)),
              'requested_by': requested_by, 'reason': reason, 'requested_at': now, 'expires_at': expires_at,
              'state': 'pending', 'decided_by': None, 'decided_at': None, 'decision_note': None}
    record['history'] = [{'action': 'requested', 'actor': requested_by, 'at': now, 'note': reason, 'before': '', 'after': state_digest(record)}]
    return _seal(record)


def _checked(record, expected_digest, now):
    if not verify(record): raise ExceptionRefused('Exception record is invalid')
    if not isinstance(expected_digest, str) or expected_digest != record['digest']: raise StaleRecord('Exception record changed since it was read')
    if not _number(now) or now < record['history'][-1]['at']: raise ExceptionRefused('Time must not precede the record history')
    return copy.deepcopy(record)


def _append(record, action, actor, note, now):
    before = record['history'][-1]['after']
    record['history'].append({'action': action, 'actor': actor, 'at': now, 'note': note, 'before': before, 'after': state_digest(record)})
    return _seal(record)


def review_exception(record, expected_digest, reviewer, reviewer_roles, decision, note, now):
    """Approve or reject a pending exception (two-person rule, admin only, before expiry)."""
    record = _checked(record, expected_digest, now)
    _admin(reviewer_roles)
    reviewer, note = _text(reviewer, MAX_ACTOR, 'Reviewer'), _text(note, MAX_TEXT, 'Review note')
    if decision not in ('approve', 'reject'): raise ExceptionRefused('Decision must be approve or reject')
    if record['state'] != 'pending': raise ExceptionRefused('Only a pending exception can be reviewed')
    if now >= record['expires_at']: raise ExceptionRefused('The exception expired before review')
    if _same_actor(reviewer, record['requested_by']): raise ExceptionRefused('The requester cannot review their own exception')
    record.update(state='approved' if decision == 'approve' else 'rejected', decided_by=reviewer, decided_at=now, decision_note=note)
    return _append(record, record['state'], reviewer, note, now)


def revoke_exception(record, expected_digest, actor, actor_roles, note, now):
    """End a pending or approved exception early (admin only)."""
    record = _checked(record, expected_digest, now)
    _admin(actor_roles)
    actor, note = _text(actor, MAX_ACTOR, 'Actor'), _text(note, MAX_TEXT, 'Revocation note')
    if record['state'] not in ('pending', 'approved'): raise ExceptionRefused('Only a pending or approved exception can be revoked')
    record['state'] = 'revoked'
    return _append(record, 'revoked', actor, note, now)


def status(record, now):
    """invalid, pending, approved, rejected, revoked or expired (pending/approved past expiry)."""
    if not _number(now) or not verify(record): return 'invalid'
    if record['state'] in ('pending', 'approved') and now >= record['expires_at']: return 'expired'
    return record['state']


def evaluate(freezes_in_force, exceptions, host_id, operation, now):
    """Dispatch-time freeze gate for one server and operation, after applying exceptions.

    ``freezes_in_force`` is ``freezes.in_force()``'s result: a list of rows, or
    ``None`` for a malformed policy, which stays blocked. The gate is ``clear``
    (no covering freeze), ``excepted`` (every covering freeze lifted) or
    ``blocked``. The result never authorizes dispatch.
    """
    if not isinstance(host_id, str) or not host_id: raise ValueError('host_id must be a server ID')
    if operation not in OPERATIONS: raise ValueError('operation must be one of '+', '.join(OPERATIONS))
    if not _number(now): raise ValueError('now must be a finite number')
    result = {'version': VERSION, 'host_id': host_id, 'operation': operation, 'gate': 'blocked', 'malformed_policy': False,
              'blocking': [], 'excepted': [], 'ignored': [], 'freeze_returns_at': None, 'authorizes_dispatch': False}
    records = exceptions if isinstance(exceptions, list) else []
    if not isinstance(exceptions, list):
        result['ignored'].append({'exception_id': None, 'reason': 'malformed_exception_list'})
    if freezes_in_force is None or not isinstance(freezes_in_force, list):
        result['malformed_policy'] = True
        result['ignored'] += [{'exception_id': _rid(r), 'reason': 'malformed_policy'} for r in records]
        return result
    covering = []
    for row in freezes_in_force:
        try: covering.append((row, freeze_digest(row)) if applies(row, host_id) else None)
        except (ExceptionRefused, TypeError, KeyError):
            result['malformed_policy'] = True
            result['ignored'] += [{'exception_id': _rid(r), 'reason': 'malformed_policy'} for r in records]
            return result
    covering = [item for item in covering if item]
    digests = {digest for _, digest in covering}
    usable = {}
    for record in records:
        reason = _unusable(record, digests, host_id, operation, now)
        if reason: result['ignored'].append({'exception_id': _rid(record), 'reason': reason})
        else: usable.setdefault(record['freeze_digest'], []).append(record)
    used = set()
    for row, digest in covering:
        options = sorted(usable.get(digest, []), key=lambda r: (-r['expires_at'], r['id']))
        summary = {'freeze_digest': digest, 'start': row['start'], 'end': row['end'], 'reason': row.get('reason')}
        if options:
            chosen = options[0]; used.add(id(chosen))
            result['excepted'].append({**summary, 'exception_id': chosen['id'], 'expires_at': chosen['expires_at'], 'approved_by': chosen['decided_by']})
        else: result['blocking'].append(summary)
    for options in usable.values():
        result['ignored'] += [{'exception_id': r['id'], 'reason': 'superseded'} for r in options if id(r) not in used]
    result['ignored'].sort(key=lambda item: (str(item['exception_id']), item['reason']))
    if not covering: result['gate'] = 'clear'
    elif not result['blocking']:
        result['gate'] = 'excepted'
        result['freeze_returns_at'] = min(item['expires_at'] for item in result['excepted'])
    return result


def _rid(record):
    value = record.get('id') if isinstance(record, dict) else None
    return value if isinstance(value, str) else None


def _unusable(record, digests, host_id, operation, now):
    state = status(record, now)
    if state != 'approved': return state
    if now < record['decided_at']: return 'not_yet_effective'
    if record['freeze_digest'] not in digests: return 'freeze_changed_or_not_covering'
    if host_id not in record['server_ids']: return 'server_out_of_scope'
    if operation not in record['operations']: return 'operation_out_of_scope'
    return None
