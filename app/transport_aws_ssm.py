"""Pure AWS Systems Manager Run Command status reconciliation contract (#1955, part of #360).

No AWS SDK, credentials, network calls, storage, routes or runtime wiring live here.
The caller supplies an already-fetched ``GetCommandInvocation``-shaped mapping (or
``None`` when SSM reports no invocation yet) and the agent receipt, if any. This
module only decides what that evidence means:

* ``accepted``          SSM has the command, or it may still appear (grace period).
* ``running``           SSM reports it in flight, including while cancelling.
* ``provider_complete`` SSM says Success but no verified agent receipt exists yet.
* ``agent_complete``    A receipt verified by ``transport_envelope`` proves execution.
* ``cancelled``         SSM confirmed cancellation and no receipt shows execution.
* ``recovery_required`` The outcome is uncertain and needs operator recovery.

Provider status never proves that the Mr Patchy agent executed anything; only a
receipt echoing the request binding does. The request's ``resource_id`` binds the
AWS account, region and EC2/managed instance ID, and the envelope binds the
enrollment generation, so a receipt from another account, region, instance or
re-enrolled host is rejected. No outcome from this module permits a replay or a
switch to SSH: a resubmission or transport change needs a separate, explicit
recovery decision outside this contract.
"""
import re
from dataclasses import dataclass

from app import transport_envelope

ACCEPTED = 'accepted'
RUNNING = 'running'
PROVIDER_COMPLETE = 'provider_complete'
AGENT_COMPLETE = 'agent_complete'
CANCELLED = 'cancelled'
RECOVERY_REQUIRED = 'recovery_required'
OUTCOMES = (ACCEPTED, RUNNING, PROVIDER_COMPLETE, AGENT_COMPLETE, CANCELLED, RECOVERY_REQUIRED)

# Every documented GetCommandInvocation Status value, mapped without a receipt.
STATUS_OUTCOMES = {
    'Pending': ACCEPTED,
    'InProgress': RUNNING,
    'Delayed': RUNNING,
    'Cancelling': RUNNING,
    'Success': PROVIDER_COMPLETE,
    'Cancelled': CANCELLED,
    'TimedOut': RECOVERY_REQUIRED,
    'Failed': RECOVERY_REQUIRED,
}
TERMINAL = frozenset({AGENT_COMPLETE, CANCELLED, RECOVERY_REQUIRED})

DEFAULT_GRACE_SECONDS = 120
MAX_GRACE_SECONDS = 900

_ACCOUNT = re.compile(r'^[0-9]{12}$')
_REGION = re.compile(r'^[a-z]{2}(?:-gov|-iso[a-z]?)?-[a-z]+-[0-9]{1,2}$')
_INSTANCE = re.compile(r'^(?:i-[0-9a-f]{8}|i-[0-9a-f]{17}|mi-[0-9a-f]{17})$')


@dataclass(frozen=True)
class Target:
    """The enrolled SSM target a request was built for."""
    account_id: str
    region: str
    instance_id: str
    generation: int

    def __post_init__(self):
        resource_id(self.account_id, self.region, self.instance_id)
        if not isinstance(self.generation, int) or isinstance(self.generation, bool) or self.generation < 1:
            raise ValueError('generation must be a positive integer')

    @property
    def resource_id(self):
        return resource_id(self.account_id, self.region, self.instance_id)


@dataclass(frozen=True)
class Reconciliation:
    outcome: str
    reason: str
    terminal: bool
    # Fixed False: this contract never authorizes a resubmission or a transport switch.
    replay_allowed: bool = False
    transport_switch_allowed: bool = False


def resource_id(account_id, region, instance_id):
    """Canonical provider resource identity for transport_envelope.build_request."""
    if not isinstance(account_id, str) or not _ACCOUNT.match(account_id):
        raise ValueError('account_id must be a 12-digit AWS account ID')
    if not isinstance(region, str) or not _REGION.match(region):
        raise ValueError('region is not a valid AWS region name')
    if not isinstance(instance_id, str) or not _INSTANCE.match(instance_id):
        raise ValueError('instance_id is not a valid EC2 or managed instance ID')
    return f'aws-ssm:{account_id}:{region}:{instance_id}'


def verify_receipt(request, receipt, target):
    """Return (True, '') only for a receipt bound to this request and this exact SSM target.

    Reasons are fixed strings; receipt content is never echoed.
    """
    if request.get('resource_id') != target.resource_id or request.get('generation') != target.generation:
        return False, 'target_mismatch'
    return transport_envelope.verify_receipt(request, receipt)


def _grace(grace_seconds):
    if not isinstance(grace_seconds, int) or isinstance(grace_seconds, bool) or not 0 <= grace_seconds <= MAX_GRACE_SECONDS:
        raise ValueError('grace_seconds is outside the allowed range')
    return grace_seconds


def _result(outcome, reason):
    return Reconciliation(outcome=outcome, reason=reason, terminal=outcome in TERMINAL)


def reconcile(request, invocation, receipt, target, *, submitted_at, now, grace_seconds=DEFAULT_GRACE_SECONDS):
    """Map an SSM invocation and optional agent receipt to a transport outcome.

    ``invocation`` is ``None`` when SSM returned InvocationDoesNotExist, otherwise a
    mapping with at least ``Status`` and ``InstanceId``. Times are epoch seconds.
    """
    grace = _grace(grace_seconds)
    if request.get('resource_id') != target.resource_id or request.get('generation') != target.generation:
        return _result(RECOVERY_REQUIRED, 'target_mismatch')

    if receipt is not None:
        ok, reason = verify_receipt(request, receipt, target)
        if not ok:
            return _result(RECOVERY_REQUIRED, f'receipt_{reason}')

    if invocation is None:
        if receipt is not None:
            return _result(AGENT_COMPLETE, 'receipt_verified')
        elapsed = int(now) - int(submitted_at)
        if elapsed <= grace:
            return _result(ACCEPTED, 'invocation_not_visible_yet')
        return _result(RECOVERY_REQUIRED, 'invocation_missing')

    if not isinstance(invocation, dict) or invocation.get('InstanceId') != target.instance_id:
        return _result(RECOVERY_REQUIRED, 'invocation_target_mismatch')
    status = invocation.get('Status')
    outcome = STATUS_OUTCOMES.get(status) if isinstance(status, str) else None
    if outcome is None:
        return _result(RECOVERY_REQUIRED, 'unknown_status')
    if receipt is not None:
        return _result(AGENT_COMPLETE, 'receipt_verified')
    if outcome == PROVIDER_COMPLETE:
        return _result(PROVIDER_COMPLETE, 'awaiting_receipt')
    return _result(outcome, f'status_{status.lower()}')
