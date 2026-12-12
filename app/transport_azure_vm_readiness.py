"""Pure Azure VM Agent readiness contract (#2539, part of #362).

No Azure SDK, credentials, network calls, storage, routes or runtime wiring live here.
The caller supplies an already-fetched ``virtualMachines/{vm}`` read with
``$expand=instanceView`` for one enrolled #1957 ``Target``, and separately whatever
Mr Patchy agent evidence it holds. This module reports two layers that never stand in
for each other:

* ``guest_agent``     Can Azure deliver a Managed Run Command to this VM at all?
                      ``ready``, ``not_ready`` or ``unknown``.
* ``mrpatchy_agent``  Is the existing Mr Patchy agent installed, healthy, intact and
                      fresh for the target's enrollment generation?
                      ``verified``, ``stale``, ``unhealthy`` or ``unverified``.

A Ready Azure VM Agent proves only that the provider's delivery channel is up. It is
never evidence that Mr Patchy is installed or healthy, and Mr Patchy evidence never
makes the Azure layer ready. ``route_ready`` needs both. Nothing here authorizes a
dispatch, a replay or a switch to SSH; those flags are fixed ``False``.

Reasons are fixed strings. Provider and agent text is never echoed.
"""
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app import transport_azure_run_command as az

READY = 'ready'
NOT_READY = 'not_ready'
UNKNOWN = 'unknown'
GUEST_STATES = (READY, NOT_READY, UNKNOWN)

VERIFIED = 'verified'
STALE = 'stale'
UNHEALTHY = 'unhealthy'
UNVERIFIED = 'unverified'
MRPATCHY_STATES = (VERIFIED, STALE, UNHEALTHY, UNVERIFIED)

DEFAULT_GUEST_MAX_AGE_SECONDS = 900
MAX_GUEST_MAX_AGE_SECONDS = 3600
DEFAULT_AGENT_MAX_AGE_SECONDS = 3600
MAX_AGENT_MAX_AGE_SECONDS = 86400
# Tolerated forward clock skew for provider and agent timestamps.
CLOCK_SKEW_SECONDS = 300

_READY_CODE = 'provisioningstate/succeeded'
_RUNNING_CODE = 'powerstate/running'
_VERSION = re.compile(r'[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}')
_TIME = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|[+-][0-9]{2}:[0-9]{2})')


@dataclass(frozen=True)
class Readiness:
    guest_agent: str
    guest_reason: str
    mrpatchy_agent: str
    mrpatchy_reason: str
    # Fixed False: readiness never authorizes a dispatch, resubmission or transport switch.
    dispatch_allowed: bool = field(default=False, init=False)
    replay_allowed: bool = field(default=False, init=False)
    transport_switch_allowed: bool = field(default=False, init=False)

    @property
    def run_command_usable(self):
        """Azure can deliver a run command. Says nothing about Mr Patchy."""
        return self.guest_agent == READY

    @property
    def route_ready(self):
        """Both layers hold: Azure can deliver and the Mr Patchy agent is verified."""
        return self.guest_agent == READY and self.mrpatchy_agent == VERIFIED


def _whole(value, name):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f'{name} must be an integer')
    return value


def _window(value, name, upper):
    if _whole(value, name) < 1 or value > upper:
        raise ValueError(f'{name} is outside the allowed range')
    return value


def _version(value, name):
    if not isinstance(value, str) or not _VERSION.fullmatch(value):
        raise ValueError(f'{name} is not a dotted numeric version')
    return tuple(int(part) for part in value.split('.'))


def _meets(version, minimum):
    width = max(len(version), len(minimum))
    return version + (0,) * (width - len(version)) >= minimum + (0,) * (width - len(minimum))


def _epoch(value):
    """Epoch seconds for an ISO 8601 timestamp with an explicit offset, or None."""
    if not isinstance(value, str) or not _TIME.fullmatch(value):
        return None
    text = value[:-1] + '+00:00' if value.endswith('Z') else value
    head, _, rest = text.partition('.')
    if rest:
        # fromisoformat accepts at most microseconds; Azure may send 7 fractional digits.
        digits = re.match(r'[0-9]+', rest).group(0)
        text = f'{head}.{digits[:6].ljust(6, "0")}{rest[len(digits):]}'
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return int(parsed.astimezone(timezone.utc).timestamp())


def _codes(statuses):
    """Lower-cased status codes, or None when the list is malformed."""
    if not isinstance(statuses, list):
        return None
    codes = []
    for status in statuses:
        if not isinstance(status, dict) or not isinstance(status.get('code'), str):
            return None
        codes.append(status['code'].lower())
    return codes


def _vm_matches(vm, target):
    if not isinstance(vm, dict) or not isinstance(vm.get('id'), str):
        return False
    if vm['id'].lower() != target.canonical_vm_resource_id:
        return False
    properties = vm.get('properties')
    if not isinstance(properties, dict) or not isinstance(properties.get('vmId'), str):
        return False
    return properties['vmId'].lower() == target.vm_id.lower()


def _guest(vm, now, minimum, max_age):
    properties = vm['properties']
    storage = properties.get('storageProfile')
    os_disk = storage.get('osDisk') if isinstance(storage, dict) else None
    os_type = os_disk.get('osType') if isinstance(os_disk, dict) else None
    if not isinstance(os_type, str):
        return UNKNOWN, 'os_type_missing'
    if os_type.lower() != 'linux':
        return NOT_READY, 'os_type_unsupported'

    view = properties.get('instanceView')
    if not isinstance(view, dict):
        return UNKNOWN, 'instance_view_missing'
    vm_codes = _codes(view.get('statuses'))
    if vm_codes is None:
        return UNKNOWN, 'vm_statuses_malformed'
    power = [code for code in vm_codes if code.startswith('powerstate/')]
    if len(power) != 1:
        return UNKNOWN, 'power_state_missing' if not power else 'power_state_ambiguous'
    if power[0] != _RUNNING_CODE:
        return NOT_READY, 'vm_not_running'

    agent = view.get('vmAgent')
    if not isinstance(agent, dict):
        return UNKNOWN, 'vm_agent_missing'
    statuses = agent.get('statuses')
    agent_codes = _codes(statuses)
    if agent_codes is None or not agent_codes:
        return UNKNOWN, 'vm_agent_status_missing'
    provisioning = [index for index, code in enumerate(agent_codes) if code.startswith('provisioningstate/')]
    if len(provisioning) != 1:
        return UNKNOWN, 'vm_agent_status_ambiguous' if provisioning else 'vm_agent_status_missing'
    status = statuses[provisioning[0]]
    if agent_codes[provisioning[0]] != _READY_CODE:
        return NOT_READY, 'vm_agent_not_ready'
    reported = _epoch(status.get('time'))
    if reported is None:
        return UNKNOWN, 'vm_agent_time_missing'
    if reported > now + CLOCK_SKEW_SECONDS:
        return UNKNOWN, 'vm_agent_time_in_future'
    if now - reported > max_age:
        return UNKNOWN, 'vm_agent_status_stale'

    version = agent.get('vmAgentVersion')
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        return UNKNOWN, 'vm_agent_version_unknown'
    if not _meets(_version(version, 'vmAgentVersion'), minimum):
        return NOT_READY, 'vm_agent_version_too_old'
    return READY, 'vm_agent_ready'


def _mrpatchy(evidence, target, now, max_age):
    if evidence is None:
        return UNVERIFIED, 'agent_evidence_missing'
    if not isinstance(evidence, dict):
        return UNVERIFIED, 'agent_evidence_malformed'
    generation = evidence.get('generation')
    if not isinstance(generation, int) or isinstance(generation, bool) or generation != target.generation:
        return UNVERIFIED, 'agent_generation_mismatch'
    if evidence.get('resource_id') != target.resource_id:
        return UNVERIFIED, 'agent_target_mismatch'
    if evidence.get('receipt_verified') is not True:
        return UNVERIFIED, 'agent_receipt_unverified'
    verified_at = evidence.get('verified_at')
    if not isinstance(verified_at, int) or isinstance(verified_at, bool):
        return UNVERIFIED, 'agent_verified_at_missing'
    if verified_at > now + CLOCK_SKEW_SECONDS:
        return UNVERIFIED, 'agent_verified_at_in_future'
    if evidence.get('service_healthy') is not True:
        return UNHEALTHY, 'agent_service_unhealthy'
    if evidence.get('integrity_intact') is not True:
        return UNHEALTHY, 'agent_integrity_unverified'
    if now - verified_at > max_age:
        return STALE, 'agent_evidence_stale'
    return VERIFIED, 'agent_verified'


def assess(vm, agent_evidence, target, *, now, min_agent_version,
           guest_max_age_seconds=DEFAULT_GUEST_MAX_AGE_SECONDS,
           agent_max_age_seconds=DEFAULT_AGENT_MAX_AGE_SECONDS):
    """Report Azure VM Agent readiness and Mr Patchy agent verification as separate layers.

    ``vm`` is the ``virtualMachines/{vm}`` resource read with ``$expand=instanceView``.
    ``agent_evidence`` is ``None`` or a mapping the caller derived from a receipt already
    verified by ``transport_envelope``: ``resource_id``, ``generation``,
    ``receipt_verified``, ``verified_at`` (epoch seconds), ``service_healthy`` and
    ``integrity_intact``. ``min_agent_version`` is the minimum Azure VM Agent version the
    validated support matrix requires for Managed Run Command. ``now`` is epoch seconds.
    """
    if not isinstance(target, az.Target):
        raise TypeError('target must be a transport_azure_run_command.Target')
    now = _whole(now, 'now')
    minimum = _version(min_agent_version, 'min_agent_version')
    guest_max_age = _window(guest_max_age_seconds, 'guest_max_age_seconds', MAX_GUEST_MAX_AGE_SECONDS)
    agent_max_age = _window(agent_max_age_seconds, 'agent_max_age_seconds', MAX_AGENT_MAX_AGE_SECONDS)

    if not _vm_matches(vm, target):
        # Evidence about some other VM says nothing about either layer on this one.
        return Readiness(UNKNOWN, 'target_mismatch', UNVERIFIED, 'target_mismatch')
    guest, guest_reason = _guest(vm, now, minimum, guest_max_age)
    mrpatchy, mrpatchy_reason = _mrpatchy(agent_evidence, target, now, agent_max_age)
    return Readiness(guest, guest_reason, mrpatchy, mrpatchy_reason)
