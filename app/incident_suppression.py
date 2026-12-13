"""Scoped, expiring suppression of one incident detection (pure contract).

A suppression tells the notification and attention layers to stop resurfacing
one specific, already reviewed detection on a named set of servers for a short,
bounded time. It is the #343 "scoped exception" record. It is deliberately
narrow:

* It is bound to one detection fingerprint computed from the stored incident
  finding: path, SHA-256, size, owner, mode, the sorted scanner rule IDs, the
  scanner engine and engine version, the signature database version and the
  signed rule-bundle digest. A changed file, owner, mode, rule set, engine or
  signature/rule version is new evidence: ``evaluate`` reports ``resurfaced``
  and the suppression does not apply.
* Device and inode numbers, raw scanner text and scan timing are excluded. They
  change on a restore, a reboot or a rescan without the detected content
  changing, and the fields above already bind what was detected.
* The target scope is an explicit, bounded list of server IDs. It is never
  fleet-wide and has no wildcard.
* Every suppression names an owner and a reason and expires at most
  ``MAX_DURATION`` seconds after it is created. Only an administrator may create
  or revoke one. Revocation takes the digest the caller last read, so a stale
  edit cannot silently overwrite a newer one.
* Records keep an append-only history with before/after state digests, and a
  record digest covers the whole record. A record that does not verify never
  suppresses.
* ``evaluate`` only describes attention handling. It never changes the finding
  or its evidence, never changes incident state, and never authorizes a plan,
  execution or response action (``authorizes_execution`` is always False).

The attention projection and record store call this contract without changing the finding.
"""
import copy
import hashlib
import json
import math
import re
import unicodedata

VERSION = 1
STATES = ('active', 'revoked')
OUTCOMES = ('suppressed', 'resurfaced', 'expired', 'not_started', 'revoked', 'out_of_scope', 'invalid')
MAX_DURATION = 30*86400
MAX_SERVERS = 100
MAX_RULES = 64
MAX_TEXT = 500
MAX_ACTOR = 80
MAX_PATH = 4096
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
_HEX64 = re.compile(r'[0-9a-f]{64}')
_FINGERPRINT_FIELDS = ('path', 'sha256', 'size', 'uid', 'mode', 'rule_ids', 'engine', 'engine_version',
                       'database_version', 'rules_sha256')
_STATE_FIELDS = ('version', 'id', 'fingerprint', 'fingerprint_digest', 'server_ids', 'owner', 'reason',
                 'created_by', 'created_at', 'expires_at', 'state', 'revoked_by', 'revoked_at', 'revoke_note')


class SuppressionRefused(ValueError):
    """A creation or revocation that the contract refuses."""


class StaleRecord(SuppressionRefused):
    """The record changed since the caller read it (expected digest mismatch)."""


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def _sha(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


def _number(value):
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _text(value, limit, what):
    if not isinstance(value, str): raise SuppressionRefused(what+' must be text')
    value = value.strip()
    if not value or len(value) > limit: raise SuppressionRefused(f'{what} must be 1 to {limit} characters')
    if any(unicodedata.category(ch) in ('Cc', 'Cf') for ch in value): raise SuppressionRefused(what+' must not contain control characters')
    return value


def _admin(roles, what):
    if not isinstance(roles, (list, tuple, set, frozenset)): raise SuppressionRefused('Actor roles must be a collection of role names')
    if 'admin' not in roles: raise SuppressionRefused('Only an administrator may '+what+' an incident suppression')


def _optional_int(value, what):
    if value is None: return None
    if type(value) is not int or value < 0: raise SuppressionRefused(what+' must be a non-negative integer')
    return value


def _optional_label(value, what):
    if value is None: return None
    if not isinstance(value, str) or len(value) > 128: raise SuppressionRefused(what+' must be text of at most 128 characters')
    return value


def fingerprint(finding):
    """The canonical detection fingerprint of a stored incident finding.

    Missing optional fields become None, so a field that appears or disappears
    later is a change. Raises SuppressionRefused for a finding that cannot be
    bound exactly (no path or no valid SHA-256).
    """
    if not isinstance(finding, dict): raise SuppressionRefused('Finding must be an incident evidence object')
    path, digest = finding.get('path'), finding.get('sha256')
    if not isinstance(path, str) or not 1 <= len(path) <= MAX_PATH: raise SuppressionRefused('Finding path is missing or too long')
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest): raise SuppressionRefused('Finding SHA-256 is missing or invalid')
    rules = finding.get('rule_ids')
    if rules is not None:
        if not isinstance(rules, list) or len(rules) > MAX_RULES or any(not isinstance(r, str) or not 1 <= len(r) <= 256 for r in rules):
            raise SuppressionRefused('Finding rule IDs must be a bounded list of text')
        rules = sorted(set(rules))
    context = finding.get('scan_context')
    if context is None: context = {}
    if not isinstance(context, dict): raise SuppressionRefused('Finding scan context must be an object')
    signatures = context.get('signatures') if isinstance(context.get('signatures'), dict) else {}
    bundle = context.get('rule_bundle') if isinstance(context.get('rule_bundle'), dict) else {}
    rules_sha256 = bundle.get('rules_sha256')
    if rules_sha256 is not None and (not isinstance(rules_sha256, str) or not _HEX64.fullmatch(rules_sha256)):
        raise SuppressionRefused('Finding rule-bundle digest is invalid')
    return {
        'path': path, 'sha256': digest,
        'size': _optional_int(finding.get('size'), 'Finding size'),
        'uid': _optional_int(finding.get('uid'), 'Finding owner'),
        'mode': _optional_int(finding.get('mode'), 'Finding mode'),
        'rule_ids': rules,
        'engine': _optional_label(context.get('engine'), 'Scanner engine'),
        'engine_version': _optional_label(context.get('engine_version'), 'Scanner engine version'),
        'database_version': _optional_label(signatures.get('database_version'), 'Signature database version'),
        'rules_sha256': rules_sha256,
    }


def fingerprint_digest(finding):
    return _sha(fingerprint(finding))


def state_digest(record):
    return _sha({key: record.get(key) for key in _STATE_FIELDS})


def record_digest(record):
    return _sha({'state': {key: record.get(key) for key in _STATE_FIELDS}, 'history': record.get('history')})


def _seal(record):
    record['digest'] = record_digest(record)
    return record


def _server_ids(value):
    if not isinstance(value, (list, tuple)) or not value: raise SuppressionRefused('Choose at least one server')
    ids = []
    for item in value:
        if not isinstance(item, str) or not 1 <= len(item) <= 36 or item.strip() != item or item in ('*', 'all'):
            raise SuppressionRefused('Server IDs must be explicit server identifiers')
        ids.append(item)
    ids = sorted(set(ids))
    if len(ids) > MAX_SERVERS: raise SuppressionRefused(f'A suppression may cover at most {MAX_SERVERS} servers')
    return ids


def verify(record):
    """True only for a well-formed record whose history chain and digest both verify."""
    try: return _verify(record)
    except (TypeError, ValueError, KeyError, AttributeError): return False


def _verify(record):
    if not isinstance(record, dict) or set(record) != set(_STATE_FIELDS) | {'history', 'digest'}: return False
    if record['version'] != VERSION or record['state'] not in STATES: return False
    if not isinstance(record['id'], str) or not _ID.fullmatch(record['id']): return False
    print_ = record['fingerprint']
    if not isinstance(print_, dict) or set(print_) != set(_FINGERPRINT_FIELDS): return False
    if fingerprint({'path': print_['path'], 'sha256': print_['sha256'], 'size': print_['size'], 'uid': print_['uid'],
                    'mode': print_['mode'], 'rule_ids': print_['rule_ids'],
                    'scan_context': {'engine': print_['engine'], 'engine_version': print_['engine_version'],
                                     'signatures': {'database_version': print_['database_version']},
                                     'rule_bundle': {'rules_sha256': print_['rules_sha256']}}}) != print_: return False
    if record['fingerprint_digest'] != _sha(print_): return False
    if _server_ids(record['server_ids']) != record['server_ids']: return False
    if not _number(record['created_at']) or not _number(record['expires_at']): return False
    if not 0 < record['expires_at']-record['created_at'] <= MAX_DURATION: return False
    _text(record['owner'], MAX_ACTOR, 'Owner'); _text(record['reason'], MAX_TEXT, 'Reason'); _text(record['created_by'], MAX_ACTOR, 'Creator')
    history = record['history']
    if not isinstance(history, list) or not history: return False
    actions = [entry.get('action') if isinstance(entry, dict) else None for entry in history]
    if actions not in (['created'], ['created', 'revoked']): return False
    replay = {key: record[key] for key in _STATE_FIELDS}
    replay.update(state='active', revoked_by=None, revoked_at=None, revoke_note=None)
    previous, last_at = '', record['created_at']
    for entry in history:
        if set(entry) != {'action', 'actor', 'at', 'note', 'before', 'after'} or entry['before'] != previous: return False
        if not _number(entry['at']) or entry['at'] < last_at: return False
        _text(entry['actor'], MAX_ACTOR, 'Actor'); _text(entry['note'], MAX_TEXT, 'Note')
        if entry['action'] == 'created':
            if (entry['actor'], entry['at'], entry['note']) != (record['created_by'], record['created_at'], record['reason']): return False
        else: replay.update(state='revoked', revoked_by=entry['actor'], revoked_at=entry['at'], revoke_note=entry['note'])
        if entry['after'] != state_digest(replay): return False
        previous, last_at = entry['after'], entry['at']
    if replay != {key: record[key] for key in _STATE_FIELDS}: return False
    return record['digest'] == record_digest(record)


def create(suppression_id, host_id, finding, server_ids, owner, reason, actor, actor_roles, now, expires_at):
    """Create an active suppression for one detection on an explicit server scope.

    ``host_id`` is the server of the incident being reviewed; it must be inside
    the scope. Raises SuppressionRefused for anything outside the contract.
    """
    _admin(actor_roles, 'create')
    if not isinstance(suppression_id, str) or not _ID.fullmatch(suppression_id): raise SuppressionRefused('Suppression ID is invalid')
    if not _number(now) or not _number(expires_at): raise SuppressionRefused('Times must be finite numbers')
    if expires_at <= now: raise SuppressionRefused('Expiry must be in the future')
    if expires_at-now > MAX_DURATION: raise SuppressionRefused('A suppression may last at most 30 days')
    ids = _server_ids(server_ids)
    if host_id not in ids: raise SuppressionRefused("The incident's server must be inside the suppression scope")
    print_ = fingerprint(finding)
    actor = _text(actor, MAX_ACTOR, 'Creator')
    record = {'version': VERSION, 'id': suppression_id, 'fingerprint': print_, 'fingerprint_digest': _sha(print_),
              'server_ids': ids, 'owner': _text(owner, MAX_ACTOR, 'Owner'), 'reason': _text(reason, MAX_TEXT, 'Reason'),
              'created_by': actor, 'created_at': now, 'expires_at': expires_at, 'state': 'active',
              'revoked_by': None, 'revoked_at': None, 'revoke_note': None}
    record['history'] = [{'action': 'created', 'actor': actor, 'at': now, 'note': record['reason'],
                          'before': '', 'after': state_digest(record)}]
    return _seal(record)


def revoke(record, expected_digest, actor, actor_roles, note, now):
    """Return a revoked copy. Refuses a stale, invalid or already revoked record."""
    _admin(actor_roles, 'revoke')
    if not verify(record): raise SuppressionRefused('Suppression record does not verify')
    if record['digest'] != expected_digest: raise StaleRecord('The suppression changed since it was read; reload it and try again')
    if record['state'] != 'active': raise SuppressionRefused('Only an active suppression can be revoked')
    if not _number(now) or now < record['history'][-1]['at']: raise SuppressionRefused('Revocation time must not precede the last change')
    actor, note = _text(actor, MAX_ACTOR, 'Actor'), _text(note, MAX_TEXT, 'Note')
    updated = copy.deepcopy(record)
    before = state_digest(updated)
    updated.update(state='revoked', revoked_by=actor, revoked_at=now, revoke_note=note)
    updated['history'].append({'action': 'revoked', 'actor': actor, 'at': now, 'note': note,
                               'before': before, 'after': state_digest(updated)})
    return _seal(updated)


def _result(outcome, reason, record_id=None):
    return {'outcome': outcome, 'suppressed': outcome == 'suppressed', 'suppression_id': record_id,
            'authorizes_execution': False, 'reason': reason}


def evaluate(record, host_id, finding, now):
    """Decide whether one current detection stays suppressed for attention purposes.

    Does not modify ``finding`` or ``record``. Never authorizes execution.
    """
    if not verify(record): return _result('invalid', 'The suppression record does not verify, so the detection is shown.')
    rid = record['id']
    if record['state'] == 'revoked': return _result('revoked', 'The suppression was revoked.', rid)
    if not _number(now): return _result('invalid', 'The evaluation time is not a finite number, so the detection is shown.', rid)
    if now < record['created_at']: return _result('not_started', 'The suppression was created after this evaluation time.', rid)
    if now >= record['expires_at']: return _result('expired', 'The suppression expired; the detection needs review again.', rid)
    if not isinstance(host_id, str) or host_id not in record['server_ids']:
        return _result('out_of_scope', 'This server is outside the suppression scope.', rid)
    try: current = fingerprint(finding)
    except SuppressionRefused: return _result('resurfaced', 'The current detection cannot be bound exactly, so it is shown as new evidence.', rid)
    if current != record['fingerprint']:
        changed = [key for key in _FINGERPRINT_FIELDS if current[key] != record['fingerprint'][key]]
        return _result('resurfaced', 'The detection changed ('+', '.join(changed)+'), so it is shown as new evidence.', rid)
    return _result('suppressed', 'An active suppression covers this exact detection until it expires.', rid)
