"""Reviewed, scoped, expiring exceptions to posture rule failures (pure contract).

An exception records that an owner accepts one failing posture rule on named
servers for a bounded time, after a second person has reviewed it. It never
makes a failure compliant:

* ``apply`` annotates an ``app.posture`` report. Every rule keeps its original
  ``state`` and the report keeps its ``state`` and ``counts``. The exception
  only adds a ``disposition`` and a separate ``open_failures`` count.
* It applies only to a ``fail`` result. ``unknown``, ``not_applicable`` and
  ``pass`` results are never excepted, so missing, stale or failed evidence
  is never hidden.
* It is bound to the ruleset, rule id, rule version and the exact measured
  value it accepted. A changed rule version or measured value needs
  reassessment, and the failure stays open.
* It lists explicit servers and is never fleet-wide.
* It expires at most ``MAX_DURATION`` seconds after it was created. An expired
  exception resurfaces the failure.
* It needs a reviewer other than the owner. A record that does not validate is
  ``invalid`` and never applies.

The posture_review service owns storage and applies this contract to current findings.
"""
import copy
import re
import unicodedata

from .posture import STATES, valid_collected_at

VERSION = 1
MAX_DURATION = 180*86400
MAX_SERVERS = 100
MAX_TEXT = 500
MAX_ACTOR = 80
MAX_MEASURED = 200
FUTURE_SKEW = 300
DISPOSITIONS = ('excepted', 'reassess', 'expired', 'invalid', 'not_yet_valid')
_ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}')
_FIELDS = frozenset(('version', 'id', 'ruleset', 'rule', 'rule_version', 'measured', 'server_ids', 'owner',
                     'reason', 'reviewer', 'created_at', 'reviewed_at', 'expires_at'))


class InvalidException(ValueError):
    """A posture exception record the contract refuses."""


def _time(value, what):
    if type(value) is bool or not valid_collected_at(value): raise InvalidException(what+' must be a valid time')
    return value


def _text(value, limit, what):
    if not isinstance(value, str): raise InvalidException(what+' must be text')
    value = value.strip()
    if not value or len(value) > limit: raise InvalidException(f'{what} must be 1 to {limit} characters')
    if any(unicodedata.category(ch) in ('Cc', 'Cf') for ch in value):
        raise InvalidException(what+' must not contain control characters')
    return value


def _ident(value, what):
    if not isinstance(value, str) or not _ID.fullmatch(value): raise InvalidException(what+' must be a simple identifier')
    return value


def validate(record, now):
    """Return a normalized copy of a well-formed, reviewed exception or raise InvalidException.

    Validity of form only: expiry and the match against a report are decided by ``status``."""
    if type(now) is bool or not valid_collected_at(now): raise InvalidException('Current time is not valid')
    if not isinstance(record, dict): raise InvalidException('Exception must be an object')
    if set(record) != _FIELDS: raise InvalidException('Exception has missing or unsupported fields')
    if type(record['version']) is not int or record['version'] != VERSION: raise InvalidException('Unsupported exception version')
    rule_version = record['rule_version']
    if type(rule_version) is not int or not 0 < rule_version < 1_000_000: raise InvalidException('Rule version must be a positive integer')
    measured = record['measured']
    if not isinstance(measured, str) or not measured or len(measured) > MAX_MEASURED:
        raise InvalidException('Accepted measured value must be 1 to %d characters' % MAX_MEASURED)
    servers = record['server_ids']
    if not isinstance(servers, list) or not servers or len(servers) > MAX_SERVERS:
        raise InvalidException('Exception must list 1 to %d servers' % MAX_SERVERS)
    servers = [_ident(server, 'Server ID') for server in servers]
    if len(set(servers)) != len(servers): raise InvalidException('Server IDs must not repeat')
    owner = _text(record['owner'], MAX_ACTOR, 'Owner')
    reviewer = _text(record['reviewer'], MAX_ACTOR, 'Reviewer')
    if owner.casefold() == reviewer.casefold(): raise InvalidException('Reviewer must be someone other than the owner')
    created = _time(record['created_at'], 'Creation time')
    reviewed = _time(record['reviewed_at'], 'Review time')
    expires = _time(record['expires_at'], 'Expiry time')
    if created > now+FUTURE_SKEW: raise InvalidException('Creation time is in the future')
    if not created <= reviewed < expires: raise InvalidException('Review must fall between creation and expiry')
    if expires-created > MAX_DURATION: raise InvalidException('Exception lasts longer than the maximum duration')
    return {'version': VERSION, 'id': _ident(record['id'], 'Exception ID'), 'ruleset': _ident(record['ruleset'], 'Ruleset'),
            'rule': _ident(record['rule'], 'Rule ID'), 'rule_version': rule_version, 'measured': measured,
            'server_ids': sorted(servers), 'owner': owner, 'reason': _text(record['reason'], MAX_TEXT, 'Reason'),
            'reviewer': reviewer, 'created_at': created, 'reviewed_at': reviewed, 'expires_at': expires}


def status(exception, result, now):
    """Disposition of one validated exception against one failing rule result."""
    if now < exception['reviewed_at']: return 'not_yet_valid'
    if now >= exception['expires_at']: return 'expired'
    if result.get('rule_version') != exception['rule_version'] or result.get('measured') != exception['measured']:
        return 'reassess'
    return 'excepted'


def _summary(exception, disposition, reason):
    return {'id': exception['id'], 'disposition': disposition, 'reason': reason, 'owner': exception['owner'],
            'reviewer': exception['reviewer'], 'expires_at': exception['expires_at']}


_REASONS = {
    'excepted': 'Failure accepted by a reviewed exception; it is still a failure',
    'reassess': 'Rule version or measured value changed since the exception was reviewed; reassess it',
    'expired': 'Exception expired; the failure is open again',
    'not_yet_valid': 'Exception is not yet in effect',
}
_PRIORITY = {'excepted': 0, 'reassess': 1, 'not_yet_valid': 2, 'expired': 3}


def apply(report, server_id, exceptions, now):
    """Return a copy of a posture report with exception dispositions; never changes a rule state.

    Each result gains ``disposition``: ``open`` or ``excepted`` for a failure, ``none``
    otherwise, plus ``exception`` describing the best matching record (if any). The report
    gains ``open_failures``, ``exception_counts`` and ``invalid_exceptions``."""
    out = copy.deepcopy(report) if isinstance(report, dict) else {}
    results = out.get('results') if isinstance(out.get('results'), list) else []
    ruleset = out.get('ruleset')
    valid, invalid = [], 0
    if not isinstance(exceptions, (list, tuple)): exceptions = []
    usable_now = type(now) is not bool and valid_collected_at(now)
    for record in exceptions if usable_now else ():
        try: valid.append(validate(record, now))
        except InvalidException: invalid += 1
    counts = dict.fromkeys(DISPOSITIONS, 0)
    counts['invalid'] = invalid
    open_failures = 0
    in_scope = [e for e in valid if e['ruleset'] == ruleset and isinstance(server_id, str) and server_id in e['server_ids']]
    for result in results:
        if not isinstance(result, dict): continue
        result['disposition'] = 'none'
        result['exception'] = None
        if result.get('state') not in STATES: result['disposition'] = 'open'; open_failures += 1; continue
        if result.get('state') != 'fail': continue
        matches = [(status(e, result, now), e) for e in in_scope if e['rule'] == result.get('rule')]
        if matches:
            disposition, best = min(matches, key=lambda m: (_PRIORITY[m[0]], -m[1]['expires_at'], m[1]['id']))
            counts[disposition] += 1
            result['exception'] = _summary(best, disposition, _REASONS[disposition])
            if disposition == 'excepted': result['disposition'] = 'excepted'; continue
        result['disposition'] = 'open'
        open_failures += 1
    out['open_failures'] = open_failures
    out['exception_counts'] = counts
    out['invalid_exceptions'] = invalid
    return out
