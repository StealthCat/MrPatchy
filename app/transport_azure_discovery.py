"""Pure Azure VM discovery and explicit-import contract (#2546, part of #362).

No Azure SDK, credentials, network calls, storage, routes or runtime wiring live here.
The caller supplies an already-fetched ``Microsoft.Compute/virtualMachines`` list for
one named connection and the VMs already enrolled through that connection. This
module only decides what that evidence means for import:

* ``new``       In scope, eligible and not enrolled. Only these can be imported.
* ``enrolled``  The same full resource ID is enrolled under the same immutable ``vmId``.
* ``replaced``  The resource ID is enrolled under a different ``vmId``: the VM was
                deleted and re-created under the same name. It never inherits the
                old enrollment and is never an import candidate.
* ``conflict``  The ``vmId`` is enrolled under a different resource ID. It needs an
                explicit re-enrollment decision outside this contract.

Out-of-scope VMs are only counted, and rejected entries carry their listing index and
a fixed reason; neither echoes listing content. Enrolled VMs absent from the listing
are ``missing`` only when the caller asserts the listing is complete for the scope and
no entry was unparseable, otherwise ``unknown``; an enrolled VM listed outside the
scope filters is ``out_of_scope``. ``import_plan`` accepts only explicitly selected ``new``
candidates and refuses the whole plan for any other selection. Nothing is imported
implicitly.
"""
import re
from dataclasses import dataclass

from app.transport_azure_run_command import resource_id, vm_resource_id

NEW = 'new'
ENROLLED = 'enrolled'
REPLACED = 'replaced'
CONFLICT = 'conflict'
STATUSES = (NEW, ENROLLED, REPLACED, CONFLICT)

MISSING = 'missing'
UNKNOWN = 'unknown'
NOW_OUT_OF_SCOPE = 'out_of_scope'

# Fixed rejection reasons; none of them carries listing content.
MALFORMED = 'malformed'
INVALID_VM_ID = 'invalid_vm_id'
NOT_LINUX = 'not_linux'
NOT_PROVISIONED = 'not_provisioned'
DUPLICATE_RESOURCE_ID = 'duplicate_resource_id'
DUPLICATE_VM_ID = 'duplicate_vm_id'
REJECTION_REASONS = (MALFORMED, INVALID_VM_ID, NOT_LINUX, NOT_PROVISIONED,
                     DUPLICATE_RESOURCE_ID, DUPLICATE_VM_ID)

# Fixed out-of-scope reasons, counted only.
OTHER_SUBSCRIPTION = 'other_subscription'
OTHER_RESOURCE_GROUP = 'other_resource_group'
OTHER_REGION = 'other_region'
TAG_MISMATCH = 'tag_mismatch'
OUT_OF_SCOPE_REASONS = (OTHER_SUBSCRIPTION, OTHER_RESOURCE_GROUP, OTHER_REGION, TAG_MISMATCH)

MAX_VMS = 10000
MAX_FILTER_ITEMS = 64
MAX_TAG_NAME = 512
MAX_TAG_VALUE = 256

_GUID = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
_NAME = re.compile(r'^[a-z0-9][-a-z0-9_.]{0,79}$')
_GROUP = re.compile(r'^[-\w._()]{1,90}$')
_REGION = re.compile(r'^[a-z0-9]{2,40}$')
_ANY_VM = re.compile(
    r'^/subscriptions/(?P<subscription>[0-9a-f-]{36})/resourcegroups/(?P<group>[-\w._()]{1,90})'
    r'/providers/microsoft\.compute/virtualmachines/(?P<name>[-\w.]{1,64})$')


def _guid(value, name):
    if not isinstance(value, str) or not _GUID.match(value.lower()):
        raise ValueError(f'{name} must be a GUID')
    return value.lower()


def _names(values, pattern, name):
    if values is None:
        return None
    if isinstance(values, (str, bytes)) or not isinstance(values, (list, tuple, set, frozenset)):
        raise ValueError(f'{name} must be a list of names')
    if not values or len(values) > MAX_FILTER_ITEMS:
        raise ValueError(f'{name} must list between 1 and {MAX_FILTER_ITEMS} names')
    canonical = set()
    for value in values:
        if not isinstance(value, str) or not pattern.match(value.lower()) or value.endswith('.'):
            raise ValueError(f'{name} contains an invalid name')
        canonical.add(value.lower())
    return frozenset(canonical)


def _tags(tags):
    if tags is None:
        return None
    if not isinstance(tags, dict) or not tags or len(tags) > MAX_FILTER_ITEMS:
        raise ValueError(f'tags must map between 1 and {MAX_FILTER_ITEMS} names to values')
    canonical = {}
    for key, value in tags.items():
        if (not isinstance(key, str) or not key.strip() or len(key) > MAX_TAG_NAME
                or not isinstance(value, str) or len(value) > MAX_TAG_VALUE):
            raise ValueError('tags contains an invalid name or value')
        if key.lower() in canonical:
            raise ValueError('tags names must be unique ignoring case')
        canonical[key.lower()] = value
    return tuple(sorted(canonical.items()))


@dataclass(frozen=True)
class Scope:
    """One named Azure connection's discovery scope.

    Resource groups and regions compare case-insensitively. Azure tag names are
    case-insensitive and tag values are compared exactly. Every tag must match.
    """
    name: str
    tenant_id: str
    subscription_id: str
    resource_groups: frozenset = None
    regions: frozenset = None
    tags: tuple = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not _NAME.match(self.name):
            raise ValueError('name must be a short lower-case connection name')
        object.__setattr__(self, 'tenant_id', _guid(self.tenant_id, 'tenant_id'))
        object.__setattr__(self, 'subscription_id', _guid(self.subscription_id, 'subscription_id'))
        object.__setattr__(self, 'resource_groups', _names(self.resource_groups, _GROUP, 'resource_groups'))
        object.__setattr__(self, 'regions', _names(self.regions, _REGION, 'regions'))
        tags = self.tags
        if isinstance(tags, tuple):
            if not all(isinstance(item, tuple) and len(item) == 2 for item in tags):
                raise ValueError('tags must map names to values')
            tags = dict(tags)
        object.__setattr__(self, 'tags', _tags(tags))

    def covers_group(self, group):
        return self.resource_groups is None or group in self.resource_groups


@dataclass(frozen=True)
class Candidate:
    index: int
    status: str
    vm_resource_id: str
    vm_id: str
    name: str
    region: str
    resource_id: str

    @property
    def importable(self):
        return self.status == NEW


@dataclass(frozen=True)
class Rejected:
    index: int
    reason: str


@dataclass(frozen=True)
class Absent:
    vm_resource_id: str
    status: str


@dataclass(frozen=True)
class Discovery:
    scope: Scope
    candidates: tuple
    rejected: tuple
    absent: tuple
    out_of_scope: tuple  # sorted (reason, count) pairs
    complete: bool

    def by_id(self):
        return {candidate.vm_resource_id: candidate for candidate in self.candidates}


def _enrolled(scope, enrolled):
    if not isinstance(enrolled, dict):
        raise ValueError('enrolled must map VM resource IDs to vmIds')
    by_resource, by_vm = {}, {}
    for vm_resource, vm_id in enrolled.items():
        canonical = vm_resource_id(scope.subscription_id, vm_resource)
        identity = _guid(vm_id, 'enrolled vm_id')
        if canonical in by_resource or identity in by_vm:
            raise ValueError('enrolled contains a duplicate resource ID or vmId')
        by_resource[canonical] = identity
        by_vm[identity] = canonical
    return by_resource, by_vm


def _parse(item):
    """Return (canonical_id, subscription, group, name, vm_id, region, tags, os, state) or a reason."""
    if not isinstance(item, dict):
        return MALFORMED
    raw_id, properties = item.get('id'), item.get('properties')
    if not isinstance(raw_id, str) or not isinstance(properties, dict):
        return MALFORMED
    match = _ANY_VM.match(raw_id.lower())
    if not match:
        return MALFORMED
    location, tags = item.get('location'), item.get('tags', {})
    if tags is None:
        tags = {}
    if (not isinstance(location, str) or not _REGION.match(location.lower()) or not isinstance(tags, dict)
            or not all(isinstance(key, str) and isinstance(value, str) for key, value in tags.items())):
        return MALFORMED
    folded = {}
    for key, value in tags.items():
        if key.lower() in folded:
            return MALFORMED
        folded[key.lower()] = value
    storage = properties.get('storageProfile')
    os_disk = storage.get('osDisk') if isinstance(storage, dict) else None
    os_type = os_disk.get('osType') if isinstance(os_disk, dict) else None
    return (match.group(0), match.group('subscription'), match.group('group'), match.group('name'),
            properties.get('vmId'), location.lower(), folded, os_type, properties.get('provisioningState'))


def _scope_reason(scope, subscription, group, region, tags):
    if subscription != scope.subscription_id:
        return OTHER_SUBSCRIPTION
    if not scope.covers_group(group):
        return OTHER_RESOURCE_GROUP
    if scope.regions is not None and region not in scope.regions:
        return OTHER_REGION
    if scope.tags is not None and any(tags.get(key) != value for key, value in scope.tags):
        return TAG_MISMATCH
    return None


def discover(scope, vms, enrolled, *, complete=False):
    """Classify an already-fetched VM listing for ``scope``.

    ``enrolled`` maps full VM resource IDs enrolled through this connection to their
    recorded immutable ``vmId``. ``complete`` asserts that ``vms`` lists every VM in the
    scope's subscription (or its resource groups); without it an absent enrolled VM is
    ``unknown`` rather than ``missing``.
    """
    if not isinstance(scope, Scope):
        raise ValueError('scope must be a Scope')
    if not isinstance(complete, bool):
        raise ValueError('complete must be a boolean')
    if not isinstance(vms, (list, tuple)) or len(vms) > MAX_VMS:
        raise ValueError(f'vms must be a list of at most {MAX_VMS} entries')
    enrolled_by_resource, enrolled_by_vm = _enrolled(scope, enrolled)

    rejected, out_of_scope, parsed = {}, {}, []
    listed, left_scope = set(), set()
    for index, item in enumerate(vms):
        result = _parse(item)
        if isinstance(result, str):
            rejected[index] = result
            continue
        canonical, subscription, group, name, vm_id, region, tags, os_type, state = result
        listed.add(canonical)
        reason = _scope_reason(scope, subscription, group, region, tags)
        if reason:
            out_of_scope[reason] = out_of_scope.get(reason, 0) + 1
            left_scope.add(canonical)
            continue
        try:
            vm_id = _guid(vm_id, 'vm_id')
        except ValueError:
            rejected[index] = INVALID_VM_ID
            continue
        parsed.append((index, canonical, group, name, vm_id, region, os_type, state))

    # Duplicates are ambiguous evidence: reject every copy, never pick one.
    seen_resource, seen_vm = {}, {}
    for index, canonical, _group, _name, vm_id, *_ in parsed:
        seen_resource.setdefault(canonical, []).append(index)
        seen_vm.setdefault(vm_id, []).append(index)
    for indexes in seen_resource.values():
        if len(indexes) > 1:
            rejected.update({index: DUPLICATE_RESOURCE_ID for index in indexes})
    for indexes in seen_vm.values():
        if len(indexes) > 1:
            for index in indexes:
                rejected.setdefault(index, DUPLICATE_VM_ID)

    candidates = []
    for index, canonical, _group, name, vm_id, region, os_type, state in parsed:
        if index in rejected:
            continue
        if enrolled_by_resource.get(canonical) not in (None, vm_id):
            status = REPLACED
        elif enrolled_by_vm.get(vm_id) not in (None, canonical):
            status = CONFLICT
        elif enrolled_by_resource.get(canonical) == vm_id:
            status = ENROLLED
        elif os_type != 'Linux':
            rejected[index] = NOT_LINUX
            continue
        elif state != 'Succeeded':
            rejected[index] = NOT_PROVISIONED
            continue
        else:
            status = NEW
        candidates.append(Candidate(
            index=index, status=status, vm_resource_id=canonical, vm_id=vm_id, name=name, region=region,
            resource_id=resource_id(scope.tenant_id, scope.subscription_id, canonical, vm_id)))

    # An unparseable entry could be any enrolled VM, so it voids a completeness claim.
    provable = complete and MALFORMED not in rejected.values()
    absent = []
    for canonical in sorted(enrolled_by_resource):
        group = _ANY_VM.match(canonical).group('group')
        if canonical in left_scope and canonical not in {c.vm_resource_id for c in candidates}:
            absent.append(Absent(vm_resource_id=canonical, status=NOW_OUT_OF_SCOPE))
        elif canonical not in listed and scope.covers_group(group):
            absent.append(Absent(vm_resource_id=canonical, status=MISSING if provable else UNKNOWN))

    return Discovery(
        scope=scope,
        candidates=tuple(candidates),
        rejected=tuple(Rejected(index=index, reason=reason) for index, reason in sorted(rejected.items())),
        absent=tuple(absent),
        out_of_scope=tuple(sorted(out_of_scope.items())),
        complete=complete,
    )


def import_plan(discovery, selected):
    """Return the explicitly selected ``new`` candidates, in listing order.

    Any selection that is not a listed ``new`` candidate refuses the whole plan with
    a fixed reason. An empty or duplicated selection is refused too.
    """
    if not isinstance(discovery, Discovery):
        raise ValueError('discovery must be a Discovery')
    if isinstance(selected, (str, bytes)) or not isinstance(selected, (list, tuple, set, frozenset)):
        raise ValueError('selected must be a list of VM resource IDs')
    if not selected or len(selected) > MAX_VMS:
        raise ValueError('selected must name at least one VM')
    candidates = discovery.by_id()
    chosen = set()
    for value in selected:
        if not isinstance(value, str):
            raise ValueError('selected contains an invalid VM resource ID')
        canonical = value.lower()
        if canonical in chosen:
            raise ValueError('selected contains a duplicate VM')
        candidate = candidates.get(canonical)
        if candidate is None or not candidate.importable:
            raise ValueError('selected contains a VM that is not an import candidate')
        chosen.add(canonical)
    return tuple(candidate for candidate in discovery.candidates if candidate.vm_resource_id in chosen)
