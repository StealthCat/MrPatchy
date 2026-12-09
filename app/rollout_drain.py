"""Drain/rejoin operation receipts for rollout rings (pure, no I/O) (#2495, part of #339).

A rollout may drain a host from its service before patching and rejoin it afterwards,
but only through an explicitly reviewed adapter and only against a durable receipt.
This module decides, from the stored receipt alone, whether a reviewed adapter may be
called, must wait, needs reconciliation or must stop. It never calls an adapter,
touches a host or writes the database: callers persist the receipt returned by
``begin`` *before* calling the adapter, then persist the receipt from ``apply_result``.

Guarantees:

- an unknown, unreviewed or version-mismatched adapter is refused;
- a pending, drained or uncertain receipt never yields a second drain call, so a
  restart or retry cannot double-drain a host;
- a timeout or missing result becomes an ``*_uncertain`` phase that needs
  reconciliation from observed state; it never counts as success;
- every phase except ``rejoined`` holds availability capacity, so capacity is never
  released on an unknown outcome.
"""
import math
import re

VERSION = 1
MAX_REVIEWED_ADAPTERS = 50
MAX_ADAPTER_VERSION = 1_000_000
REQUEST_TIMEOUT_SECONDS = 900
MAX_REQUEST_TIMEOUT_SECONDS = 86400

PHASES = (
    'drain_requested', 'drained', 'drain_uncertain', 'drain_failed',
    'rejoin_requested', 'rejoined', 'rejoin_uncertain', 'rejoin_failed',
)
OUTCOMES = ('ok', 'failed', 'timeout')
OBSERVATIONS = ('drained', 'in_service', 'unknown')
RECEIPT_KEYS = frozenset({'version', 'host', 'adapter', 'adapter_version', 'operation_id', 'phase', 'updated_at'})

_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
_OPERATION = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$')

# Which step each in-flight phase belongs to, and its result phases.
_REQUESTED = {'drain_requested': 'drain', 'rejoin_requested': 'rejoin'}
_RESULT = {
    'drain': {'ok': 'drained', 'failed': 'drain_failed', 'timeout': 'drain_uncertain'},
    'rejoin': {'ok': 'rejoined', 'failed': 'rejoin_failed', 'timeout': 'rejoin_uncertain'},
}
# Phases a new step may start from. A drain starts only from no receipt or a fully
# rejoined cycle. A rejoin restores service after a drain, a confirmed drain failure
# (possibly partial) or a confirmed rejoin failure.
_STARTS = {
    'drain': (None, 'rejoined'),
    'rejoin': ('drained', 'drain_failed', 'rejoin_failed'),
}


class DrainError(ValueError):
    """The adapter list, receipt or request is invalid; no adapter may be called."""


def _finite(value):
    if type(value) not in (int, float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _time(value, label):
    if not _finite(value) or value < 0:
        raise DrainError(f'{label} must be a finite, non-negative epoch')
    return value


def _name(value, label):
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise DrainError(f'{label} must be 1-64 letters, digits, dot, dash or underscore')
    return value


def _version(value, label):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_ADAPTER_VERSION:
        raise DrainError(f'{label} must be an integer from 1 to {MAX_ADAPTER_VERSION}')
    return value


def _operation(value):
    if not isinstance(value, str) or not _OPERATION.fullmatch(value):
        raise DrainError('operation_id must be 8-128 letters, digits, dot, colon, dash or underscore')
    return value


def _timeout(value):
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_REQUEST_TIMEOUT_SECONDS:
        raise DrainError(f'request_timeout must be an integer from 1 to {MAX_REQUEST_TIMEOUT_SECONDS}')
    return value


def validate_reviewed(reviewed):
    """Return the reviewed adapter allow-list {name: reviewed version} or raise."""
    if not isinstance(reviewed, dict) or len(reviewed) > MAX_REVIEWED_ADAPTERS:
        raise DrainError(f'reviewed adapters must be a mapping of at most {MAX_REVIEWED_ADAPTERS} entries')
    return {_name(name, 'adapter'): _version(version, f'reviewed version of {name}')
            for name, version in reviewed.items()}


def validate_receipt(receipt):
    """Return a normalized receipt, None for no receipt, or raise DrainError."""
    if receipt is None:
        return None
    if not isinstance(receipt, dict) or set(receipt) != RECEIPT_KEYS:
        raise DrainError('receipt must be an object with exactly ' + ', '.join(sorted(RECEIPT_KEYS)))
    if type(receipt['version']) is not int or receipt['version'] != VERSION:
        raise DrainError(f'receipt version must be {VERSION}')
    if receipt['phase'] not in PHASES:
        raise DrainError('receipt phase is not recognized')
    return {
        'version': VERSION,
        'host': _name(receipt['host'], 'host'),
        'adapter': _name(receipt['adapter'], 'adapter'),
        'adapter_version': _version(receipt['adapter_version'], 'adapter_version'),
        'operation_id': _operation(receipt['operation_id']),
        'phase': receipt['phase'],
        'updated_at': _time(receipt['updated_at'], 'updated_at'),
    }


def holds_capacity(receipt):
    """True when the host must count as unavailable: every phase except rejoined."""
    normal = validate_receipt(receipt)
    return normal is not None and normal['phase'] != 'rejoined'


def _result(action, reason):
    return {'action': action, 'reason': reason}


def decide(step, receipt, host, adapter, reviewed, now, request_timeout=REQUEST_TIMEOUT_SECONDS):
    """Decide whether ``step`` ('drain' or 'rejoin') may call ``adapter`` for ``host``.

    Returns {'action', 'reason'} where action is one of:
    ``call`` (persist ``begin`` first, then call the adapter), ``skip`` (already in the
    requested state, or nothing to rejoin), ``wait`` (a request is in flight),
    ``reconcile`` (the outcome is uncertain or the request is overdue; observe the
    host first), ``halt`` (a confirmed failure needs an operator) or ``refuse``
    (unreviewed adapter, or a receipt for another host or adapter).
    """
    if step not in _RESULT:
        raise DrainError("step must be 'drain' or 'rejoin'")
    host, adapter = _name(host, 'host'), _name(adapter, 'adapter')
    allowed = validate_reviewed(reviewed)
    now = _time(now, 'now')
    timeout = _timeout(request_timeout)
    normal = validate_receipt(receipt)
    if adapter not in allowed:
        return _result('refuse', f'adapter {adapter} is not explicitly reviewed')
    if normal is not None:
        if normal['host'] != host:
            return _result('refuse', f"receipt belongs to host {normal['host']}")
        same = normal['adapter'] == adapter and normal['adapter_version'] == allowed[adapter]
        if not same and normal['phase'] != 'rejoined':
            return _result('refuse', f"host {host} has an open {normal['adapter']} v{normal['adapter_version']} receipt")
        if normal['updated_at'] > now:
            return _result('reconcile', 'receipt time is in the future; observe the host before acting')
    phase = None if normal is None else normal['phase']
    if phase in _REQUESTED:
        if now - normal['updated_at'] > timeout:
            return _result('reconcile', f'{phase} has no recorded result after {timeout}s; observe the host')
        return _result('wait', f'{phase} is in flight')
    if phase in ('drain_uncertain', 'rejoin_uncertain'):
        return _result('reconcile', f'{phase}: observe the host before any further call')
    if phase in _STARTS[step]:
        return _result('call', f'{step} may call reviewed adapter {adapter} v{allowed[adapter]}')
    if step == 'drain' and phase == 'drained':
        return _result('skip', f'host {host} is already drained; do not drain again')
    if step == 'rejoin' and phase in (None, 'rejoined'):
        return _result('skip', f'host {host} has nothing to rejoin')
    return _result('halt', f'{phase}: an operator must review before another {step}')


def begin(step, receipt, host, adapter, reviewed, operation_id, now, request_timeout=REQUEST_TIMEOUT_SECONDS):
    """Return the ``*_requested`` receipt to persist before calling the adapter.

    Raises DrainError unless ``decide`` returns ``call`` and the operation id is new.
    """
    verdict = decide(step, receipt, host, adapter, reviewed, now, request_timeout)
    if verdict['action'] != 'call':
        raise DrainError(f"{step} cannot start: {verdict['reason']}")
    operation_id = _operation(operation_id)
    if receipt is not None and receipt['operation_id'] == operation_id:
        raise DrainError('operation_id must be new for each adapter call')
    return {'version': VERSION, 'host': host, 'adapter': adapter,
            'adapter_version': validate_reviewed(reviewed)[adapter],
            'operation_id': operation_id, 'phase': f'{step}_requested', 'updated_at': now}


def apply_result(receipt, operation_id, outcome, now):
    """Return the receipt after an adapter result for the in-flight request.

    ``outcome`` is 'ok', 'failed', 'timeout' or None (no result); None and anything
    unrecognized are treated as 'timeout', so the phase becomes uncertain. A result for
    another operation id, or for a receipt that is not in flight, raises DrainError.
    """
    normal = validate_receipt(receipt)
    if normal is None or normal['phase'] not in _REQUESTED:
        raise DrainError('no request is in flight for this receipt')
    if _operation(operation_id) != normal['operation_id']:
        raise DrainError('result is for a different operation')
    now = _time(now, 'now')
    if now < normal['updated_at']:
        raise DrainError('result time is before the request')
    step = _REQUESTED[normal['phase']]
    phase = _RESULT[step][outcome if outcome in OUTCOMES else 'timeout']
    return {**normal, 'phase': phase, 'updated_at': now}


def reconcile(receipt, observed, now, request_timeout=REQUEST_TIMEOUT_SECONDS):
    """Resolve an uncertain or overdue receipt from an observation of the host.

    ``observed`` is 'drained', 'in_service' or 'unknown'. An unknown observation keeps
    the receipt uncertain. A drain that did not take effect becomes ``drain_failed``
    and a rejoin that did not take effect becomes ``rejoin_failed``; both still hold
    capacity. A receipt that is not uncertain or overdue raises DrainError.
    """
    normal = validate_receipt(receipt)
    now = _time(now, 'now')
    if observed not in OBSERVATIONS:
        raise DrainError("observed must be 'drained', 'in_service' or 'unknown'")
    if normal is None:
        raise DrainError('there is no receipt to reconcile')
    phase = normal['phase']
    overdue = phase in _REQUESTED and now - normal['updated_at'] > _timeout(request_timeout)
    future = normal['updated_at'] > now
    if phase not in ('drain_uncertain', 'rejoin_uncertain') and not overdue and not future:
        raise DrainError(f'{phase} does not need reconciliation')
    step = _REQUESTED.get(phase) or phase.split('_')[0]
    if observed == 'unknown':
        new = f'{step}_uncertain'
    elif step == 'drain':
        new = 'drained' if observed == 'drained' else 'drain_failed'
    else:
        new = 'rejoined' if observed == 'in_service' else 'rejoin_failed'
    return {**normal, 'phase': new, 'updated_at': now}
