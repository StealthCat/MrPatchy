"""Pure Azure Managed Run Command cleanup and retention contract (#2565, part of #362).

No Azure SDK, credentials, network calls, storage, routes or runtime wiring live here.
The caller supplies one enrolled Azure VM ``Target``, the already-fetched list of
``virtualMachines/runCommands`` resources on that VM, Mr Patchy's own journal entries
for that VM, and the current time. This module only decides which run commands may be
deleted and why every other one is kept:

* Only run commands that Mr Patchy's journal recorded for this exact VM are candidates.
  A foreign run command, one under another VM, resource group or subscription, and a
  malformed resource are never deleted.
* A candidate is deleted only after its journaled outcome is ``agent_complete`` or
  ``cancelled``, its outcome evidence is durably stored, Azure no longer reports it in
  flight, and it has been terminal for the full retention period.
* ``recovery_required`` is always kept until an operator resolves it: the run command
  can be the only provider-side evidence of what happened.
* A journal entry missing from a complete listing is ``already_absent``. Nothing is
  deleted or resubmitted for it. From an incomplete listing it is only ``not_listed``.

A plan never authorizes a resubmission or a transport switch. Reasons are fixed
strings; provider content is never echoed.
"""
from dataclasses import dataclass

from app import transport_azure_run_command as azure

DELETE = 'delete'
RETAIN = 'retain'
IGNORE = 'ignore'

DELETABLE_OUTCOMES = frozenset({azure.AGENT_COMPLETE, azure.CANCELLED})
DEFAULT_RETENTION_SECONDS = 86400
MAX_RETENTION_SECONDS = 30 * 86400
DEFAULT_MAX_DELETES = 10
MAX_DELETES = 25
# Azure still reports the script as not finished: deleting would interrupt or hide it.
_EXECUTION_IN_FLIGHT = frozenset({'Pending', 'Running'})


@dataclass(frozen=True)
class JournalEntry:
    """What Mr Patchy recorded for one run command it created on the target VM.

    ``terminal_at`` is the epoch second the outcome became terminal; it is required
    for terminal outcomes and must be ``None`` otherwise.
    """
    name: str
    outcome: str
    evidence_stored: bool
    terminal_at: int | None = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not azure._RUN_COMMAND_NAME.match(self.name):
            raise ValueError('journal name is not a valid run command name')
        if self.outcome not in azure.OUTCOMES:
            raise ValueError('journal outcome is not a run-command transport outcome')
        if not isinstance(self.evidence_stored, bool):
            raise ValueError('evidence_stored must be a boolean')
        if self.outcome in azure.TERMINAL:
            if not _int(self.terminal_at) or self.terminal_at < 0:
                raise ValueError('terminal_at is required for a terminal outcome')
        elif self.terminal_at is not None:
            raise ValueError('terminal_at is only valid for a terminal outcome')


@dataclass(frozen=True)
class Decision:
    # Lower-case run command name, or None when the resource has no usable ID.
    name: str | None
    action: str
    reason: str


@dataclass(frozen=True)
class CleanupPlan:
    deletes: tuple
    decisions: tuple
    already_absent: tuple
    not_listed: tuple
    # Fixed False: cleanup never authorizes a resubmission or a transport switch.
    replay_allowed: bool = False
    transport_switch_allowed: bool = False


def _int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _journal(entries):
    journal = {}
    for entry in entries:
        if not isinstance(entry, JournalEntry):
            raise ValueError('journal entries must be JournalEntry values')
        name = entry.name.lower()
        if name in journal:
            raise ValueError('journal names must be unique for one VM')
        journal[name] = entry
    return journal


def _child_name(resource, target):
    """(name, reason): the lower-case child name under the target VM, or None and why not."""
    if not isinstance(resource, dict) or not isinstance(resource.get('id'), str):
        return None, 'malformed'
    resource_id = resource['id'].lower()
    prefix = target.canonical_vm_resource_id + '/runcommands/'
    if not resource_id.startswith(prefix):
        return None, 'wrong_parent'
    name = resource_id[len(prefix):]
    if not azure._RUN_COMMAND_NAME.match(name):
        return None, 'malformed'
    return name, ''


def _keep_reason(resource, entry, now, retention):
    properties = resource.get('properties')
    if not isinstance(properties, dict):
        return 'properties_missing'
    provisioning = properties.get('provisioningState')
    if provisioning == azure.PROVISIONING_DELETING:
        return 'deleting'
    if provisioning in azure.PROVISIONING_IN_FLIGHT:
        return 'provisioning_in_flight'
    if provisioning not in azure.PROVISIONING_SETTLED:
        return 'unknown_provisioning_state'
    view = properties.get('instanceView')
    if isinstance(view, dict) and view.get('executionState') in _EXECUTION_IN_FLIGHT:
        return 'provider_execution_in_flight'
    if entry.outcome == azure.RECOVERY_REQUIRED:
        return 'recovery_required'
    if entry.outcome not in DELETABLE_OUTCOMES:
        return 'not_terminal'
    if not entry.evidence_stored:
        return 'evidence_not_stored'
    if entry.terminal_at > now:
        return 'terminal_time_in_future'
    if now - entry.terminal_at < retention:
        return 'within_retention'
    return ''


def plan(target, run_commands, journal, *, now, listing_complete, retention_seconds=DEFAULT_RETENTION_SECONDS,
         max_deletes=DEFAULT_MAX_DELETES):
    """Decide which listed run commands on ``target`` may be deleted.

    ``run_commands`` is the provider listing for the VM (resource mappings with ``id``
    and ``properties``). ``journal`` is an iterable of ``JournalEntry`` values for this
    VM. ``listing_complete`` is True only when every page of the listing was read.
    Times are epoch seconds. Returns a ``CleanupPlan`` with one ``Decision`` per listed
    resource, in listing order.
    """
    if not isinstance(target, azure.Target):
        raise ValueError('target must be a transport_azure_run_command.Target')
    if not _int(now) or now < 0:
        raise ValueError('now must be a non-negative integer')
    if not isinstance(listing_complete, bool):
        raise ValueError('listing_complete must be a boolean')
    if not _int(retention_seconds) or not 0 <= retention_seconds <= MAX_RETENTION_SECONDS:
        raise ValueError('retention_seconds is outside the allowed range')
    if not _int(max_deletes) or not 0 <= max_deletes <= MAX_DELETES:
        raise ValueError('max_deletes is outside the allowed range')
    if not isinstance(run_commands, (list, tuple)):
        raise ValueError('run_commands must be a list of run command resources')
    entries = _journal(journal)

    names = [_child_name(resource, target) for resource in run_commands]
    counts = {}
    for name, _ in names:
        if name is not None:
            counts[name] = counts.get(name, 0) + 1

    decisions, deletes = [], []
    for resource, (name, reason) in zip(run_commands, names):
        if name is None:
            decisions.append(Decision(None, IGNORE, reason))
            continue
        entry = entries.get(name)
        if entry is None:
            decisions.append(Decision(name, IGNORE, 'foreign'))
            continue
        if counts[name] > 1:
            decisions.append(Decision(name, RETAIN, 'duplicate_listing'))
            continue
        reason = _keep_reason(resource, entry, now, retention_seconds)
        if reason:
            decisions.append(Decision(name, RETAIN, reason))
        elif len(deletes) >= max_deletes:
            decisions.append(Decision(name, RETAIN, 'batch_limit'))
        else:
            deletes.append(name)
            decisions.append(Decision(name, DELETE, 'retention_elapsed'))

    missing = tuple(sorted(name for name in entries if name not in counts))
    return CleanupPlan(deletes=tuple(deletes), decisions=tuple(decisions),
                       already_absent=missing if listing_complete else (),
                       not_listed=() if listing_complete else missing)
