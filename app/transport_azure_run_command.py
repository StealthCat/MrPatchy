"""Pure Azure Managed Run Command status reconciliation contract (#1957, part of #362).

No Azure SDK, credentials, network calls, storage, routes or runtime wiring live here.
The caller supplies an already-fetched ``virtualMachines/runCommands`` resource read
with ``$expand=instanceView`` (or ``None`` when Azure answered 404 for it) and the
agent receipt, if any. This module only decides what that evidence means:

* ``accepted``          Azure has the run command, or it may still appear (grace period).
* ``running``           The instance view reports the script in flight.
* ``provider_complete`` Azure says the script succeeded, but no verified agent receipt exists yet.
* ``agent_complete``    A receipt verified by ``transport_envelope`` proves execution.
* ``cancelled``         Azure confirmed the execution was cancelled and no receipt shows execution.
* ``recovery_required`` The outcome is uncertain and needs operator recovery.

Three layers are kept apart. ``provisioningState`` only says whether the Azure
resource write was accepted; ``instanceView.executionState`` says what the guest
extension reports about the script; only a receipt that echoes the request binding
proves that the Mr Patchy agent executed the action. Provisioning success alone is
never execution, and execution success alone is never agent completion.

The request's ``resource_id`` binds the tenant, the subscription, the full VM
resource ID and the VM's immutable ``vmId``, and the envelope binds the enrollment
generation, so a receipt from another tenant, subscription, VM, re-created VM or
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
TERMINAL = frozenset({AGENT_COMPLETE, CANCELLED, RECOVERY_REQUIRED})

# Every documented instanceView.executionState value, mapped without a receipt.
EXECUTION_OUTCOMES = {
    'Pending': ACCEPTED,
    'Running': RUNNING,
    'Succeeded': PROVIDER_COMPLETE,
    'Failed': RECOVERY_REQUIRED,
    'TimedOut': RECOVERY_REQUIRED,
    'Canceled': CANCELLED,
    'Unknown': RECOVERY_REQUIRED,
}

# provisioningState values. In-flight writes may not have an execution state yet;
# terminal ones must, or the outcome is lost.
PROVISIONING_IN_FLIGHT = frozenset({'Creating', 'Updating'})
PROVISIONING_SETTLED = frozenset({'Succeeded', 'Failed', 'Canceled'})
PROVISIONING_DELETING = 'Deleting'
PROVISIONING_STATES = PROVISIONING_IN_FLIGHT | PROVISIONING_SETTLED | {PROVISIONING_DELETING}

DEFAULT_GRACE_SECONDS = 120
MAX_GRACE_SECONDS = 900

_GUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
# /subscriptions/{guid}/resourceGroups/{rg}/providers/Microsoft.Compute/virtualMachines/{name}
_VM_RESOURCE = re.compile(
    r'^/subscriptions/(?P<subscription>[0-9a-f-]{36})/resourcegroups/(?P<group>[-\w._()]{1,90})'
    r'/providers/microsoft\.compute/virtualmachines/(?P<name>[-\w.]{1,64})$')
_RUN_COMMAND_NAME = re.compile(r'^[-\w.]{1,80}$')


def _guid(value, name):
    if not isinstance(value, str) or not _GUID.match(value.lower()):
        raise ValueError(f'{name} must be a GUID')
    return value.lower()


def vm_resource_id(subscription_id, vm_resource):
    """Canonical (lower-case) full VM resource ID inside ``subscription_id``.

    Azure resource IDs compare case-insensitively, so the canonical form is lower case.
    """
    subscription = _guid(subscription_id, 'subscription_id')
    if not isinstance(vm_resource, str):
        raise ValueError('vm_resource_id is not a full virtual machine resource ID')
    canonical = vm_resource.lower()
    match = _VM_RESOURCE.match(canonical)
    if not match:
        raise ValueError('vm_resource_id is not a full virtual machine resource ID')
    if match.group('subscription') != subscription:
        raise ValueError('vm_resource_id belongs to a different subscription')
    return canonical


@dataclass(frozen=True)
class Target:
    """The enrolled Azure VM a request was built for."""
    tenant_id: str
    subscription_id: str
    vm_resource_id: str
    vm_id: str
    generation: int

    def __post_init__(self):
        resource_id(self.tenant_id, self.subscription_id, self.vm_resource_id, self.vm_id)
        if not isinstance(self.generation, int) or isinstance(self.generation, bool) or self.generation < 1:
            raise ValueError('generation must be a positive integer')

    @property
    def resource_id(self):
        return resource_id(self.tenant_id, self.subscription_id, self.vm_resource_id, self.vm_id)

    @property
    def canonical_vm_resource_id(self):
        return vm_resource_id(self.subscription_id, self.vm_resource_id)


@dataclass(frozen=True)
class Reconciliation:
    outcome: str
    reason: str
    terminal: bool
    # Fixed False: this contract never authorizes a resubmission or a transport switch.
    replay_allowed: bool = False
    transport_switch_allowed: bool = False


def resource_id(tenant_id, subscription_id, vm_resource, vm_id):
    """Canonical provider resource identity for transport_envelope.build_request.

    ``vm_id`` is the VM's immutable ``properties.vmId``; a VM deleted and re-created
    under the same name gets a new one, so it cannot inherit the old VM's trust.
    """
    tenant = _guid(tenant_id, 'tenant_id')
    vm = vm_resource_id(subscription_id, vm_resource)
    identity = _guid(vm_id, 'vm_id')
    return f'azure-run-command:{tenant}:{vm}:{identity}'


def verify_receipt(request, receipt, target):
    """Return (True, '') only for a receipt bound to this request and this exact Azure VM.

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


def _parent_matches(run_command, target, run_command_name):
    resource = run_command.get('id')
    if not isinstance(resource, str):
        return False
    prefix = target.canonical_vm_resource_id + '/runcommands/'
    name = resource.lower()
    if not name.startswith(prefix):
        return False
    name = name[len(prefix):]
    if not _RUN_COMMAND_NAME.match(name):
        return False
    return run_command_name is None or name == run_command_name.lower()


def reconcile(request, run_command, receipt, target, *, submitted_at, now, run_command_name=None,
              grace_seconds=DEFAULT_GRACE_SECONDS):
    """Map a managed run-command resource and optional agent receipt to a transport outcome.

    ``run_command`` is ``None`` when Azure returned 404 for the resource, otherwise the
    resource mapping (``id`` and ``properties`` with ``provisioningState`` and, when read
    with ``$expand=instanceView``, ``instanceView.executionState``). ``run_command_name``
    optionally pins the exact child resource the job created. Times are epoch seconds.
    """
    grace = _grace(grace_seconds)
    if run_command_name is not None and (not isinstance(run_command_name, str)
                                         or not _RUN_COMMAND_NAME.match(run_command_name)):
        raise ValueError('run_command_name is not a valid run command name')
    if request.get('resource_id') != target.resource_id or request.get('generation') != target.generation:
        return _result(RECOVERY_REQUIRED, 'target_mismatch')

    if receipt is not None:
        ok, reason = verify_receipt(request, receipt, target)
        if not ok:
            return _result(RECOVERY_REQUIRED, f'receipt_{reason}')

    if run_command is None:
        if receipt is not None:
            return _result(AGENT_COMPLETE, 'receipt_verified')
        if int(now) - int(submitted_at) <= grace:
            return _result(ACCEPTED, 'run_command_not_visible_yet')
        return _result(RECOVERY_REQUIRED, 'run_command_missing')

    if not isinstance(run_command, dict) or not _parent_matches(run_command, target, run_command_name):
        return _result(RECOVERY_REQUIRED, 'run_command_target_mismatch')
    properties = run_command.get('properties')
    if not isinstance(properties, dict):
        return _result(RECOVERY_REQUIRED, 'properties_missing')
    provisioning = properties.get('provisioningState')
    if not isinstance(provisioning, str) or provisioning not in PROVISIONING_STATES:
        return _result(RECOVERY_REQUIRED, 'unknown_provisioning_state')

    instance_view = properties.get('instanceView')
    execution = instance_view.get('executionState') if isinstance(instance_view, dict) else None
    if execution is not None and (not isinstance(execution, str) or execution not in EXECUTION_OUTCOMES):
        return _result(RECOVERY_REQUIRED, 'unknown_execution_state')

    # A verified receipt is the only proof of execution and outranks every provider state.
    if receipt is not None:
        return _result(AGENT_COMPLETE, 'receipt_verified')

    if provisioning == PROVISIONING_DELETING:
        return _result(RECOVERY_REQUIRED, 'run_command_deleting')
    if execution is None:
        if provisioning in PROVISIONING_IN_FLIGHT:
            return _result(ACCEPTED, f'provisioning_{provisioning.lower()}')
        # Settled provisioning without an execution state: the outcome is lost.
        return _result(RECOVERY_REQUIRED, f'execution_state_missing_{provisioning.lower()}')

    outcome = EXECUTION_OUTCOMES[execution]
    if outcome == ACCEPTED and provisioning in ('Failed', 'Canceled'):
        # The write settled unsuccessfully before the script started: it may never run.
        return _result(RECOVERY_REQUIRED, f'provisioning_{provisioning.lower()}')
    if outcome == PROVIDER_COMPLETE:
        if provisioning != 'Succeeded':
            return _result(RECOVERY_REQUIRED, f'provisioning_{provisioning.lower()}')
        exit_code = instance_view.get('exitCode')
        if exit_code is not None and (not isinstance(exit_code, int) or isinstance(exit_code, bool) or exit_code != 0):
            return _result(RECOVERY_REQUIRED, 'nonzero_exit_code')
        return _result(PROVIDER_COMPLETE, 'awaiting_receipt')
    return _result(outcome, f'execution_{execution.lower()}')
