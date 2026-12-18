"""Pure planning catalog for the target bridge; deliberately not a dispatch gate.

Support means an adapter exists for this action, never permission to execute it.
Authorization, identity, lifecycle, locks and runtime checks remain separate.
Mutation includes durable agent journals/staging/spool initialization, not just
package or service changes. Common bridge locks and incidental filesystem access
times are excluded. A False flag is not a promise of confidentiality or no I/O.
Payload classes describe typical request/response shape: small control/status,
medium bounded structured evidence, large inventory/content/binary transfer.
They are planning hints, NOT byte limits, validation or transport guarantees.
"""
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

VERSION = 1
TRANSPORTS = ('ssh', 'aws_ssm', 'gcp', 'azure_run_command')
CATEGORIES = frozenset({'inventory', 'patch', 'repair', 'release', 'reboot', 'evidence', 'response', 'agent maintenance'})
PAYLOAD_CLASSES = frozenset({'small', 'medium', 'large'})

# Each entry explicitly selects this immutable support record. Nothing infers
# permission from an action prefix, category, mutation flag or another action.
SSH_ONLY = MappingProxyType({'ssh': True, 'aws_ssm': False, 'gcp': False, 'azure_run_command': False})


@dataclass(frozen=True)
class Capability:
    category: str
    mutates_host: bool
    payload_class: str
    transports: Mapping[str, bool]


CAPABILITIES = MappingProxyType({
    'account-posture': Capability('inventory', False, 'medium', SSH_ONLY),
    'ack': Capability('agent maintenance', True, 'small', SSH_ONLY),
    'agent-status': Capability('agent maintenance', False, 'medium', SSH_ONLY),
    'app-probe': Capability('evidence', False, 'small', SSH_ONLY),
    'audit-posture': Capability('inventory', False, 'small', SSH_ONLY),
    'authorized-keys': Capability('agent maintenance', True, 'small', SSH_ONLY),
    'backups': Capability('repair', False, 'large', SSH_ONLY),
    'cert-read': Capability('inventory', False, 'medium', SSH_ONLY),
    'complete-recovery': Capability('reboot', True, 'medium', SSH_ONLY),
    'container-workloads': Capability('inventory', False, 'large', SSH_ONLY),
    'deploy': Capability('agent maintenance', True, 'large', SSH_ONLY),
    # pending_events opens spool_db, which may initialize/migrate durable state.
    'events': Capability('agent maintenance', True, 'large', SSH_ONLY),
    'evidence': Capability('evidence', False, 'large', SSH_ONLY),
    'evidence-export': Capability('evidence', False, 'large', SSH_ONLY),
    'evidence-prepare': Capability('evidence', False, 'medium', SSH_ONLY),
    'evidence-preserve': Capability('evidence', True, 'medium', SSH_ONLY),
    'evidence-status': Capability('evidence', False, 'medium', SSH_ONLY),
    'firmware-security': Capability('inventory', False, 'large', SSH_ONLY),
    'firmware-bios': Capability('inventory', False, 'large', SSH_ONLY),
    'firmware-inventory-passive': Capability('inventory', False, 'large', SSH_ONLY),
    'firmware-inventory': Capability('inventory', False, 'large', SSH_ONLY),
    'health': Capability('inventory', False, 'medium', SSH_ONLY),
    'inventory': Capability('inventory', False, 'large', SSH_ONLY),
    'jar-dependencies': Capability('inventory', False, 'large', SSH_ONLY),
    'key': Capability('repair', True, 'large', SSH_ONLY),
    'mac-posture': Capability('inventory', False, 'small', SSH_ONLY),
    'npm-dependencies': Capability('inventory', False, 'large', SSH_ONLY),
    'observability': Capability('agent maintenance', True, 'small', SSH_ONLY),
    'operation-status': Capability('agent maintenance', False, 'small', SSH_ONLY),
    'package-owners': Capability('evidence', False, 'medium', SSH_ONLY),
    'patch': Capability('patch', True, 'medium', SSH_ONLY),
    'patch-inspect': Capability('patch', False, 'large', SSH_ONLY),
    'patch-restored': Capability('patch', False, 'large', SSH_ONLY),
    'process-prepare': Capability('response', False, 'medium', SSH_ONLY),
    'process-resume': Capability('response', True, 'medium', SSH_ONLY),
    'process-status': Capability('response', False, 'medium', SSH_ONLY),
    'process-suspend': Capability('response', True, 'medium', SSH_ONLY),
    'protected-patch': Capability('patch', True, 'large', SSH_ONLY),
    'python-dependencies': Capability('inventory', False, 'large', SSH_ONLY),
    'quarantine-apply': Capability('response', True, 'medium', SSH_ONLY),
    'quarantine-audit': Capability('response', False, 'medium', SSH_ONLY),
    'quarantine-prepare': Capability('response', False, 'medium', SSH_ONLY),
    'quarantine-processes': Capability('response', False, 'medium', SSH_ONLY),
    'quarantine-restore': Capability('response', True, 'medium', SSH_ONLY),
    'quarantine-status': Capability('response', False, 'medium', SSH_ONLY),
    'recovery-status': Capability('reboot', False, 'small', SSH_ONLY),
    'release-configs': Capability('release', False, 'large', SSH_ONLY),
    'release-continue': Capability('release', True, 'medium', SSH_ONLY),
    'release-inspect': Capability('release', False, 'large', SSH_ONLY),
    'release-restored': Capability('release', False, 'large', SSH_ONLY),
    'release-rollback': Capability('release', True, 'medium', SSH_ONLY),
    'release-start': Capability('release', True, 'large', SSH_ONLY),
    'release-status': Capability('release', False, 'medium', SSH_ONLY),
    # Verification records a completed post-reboot journal, even without patching.
    'release-verify': Capability('release', True, 'medium', SSH_ONLY),
    'repair': Capability('repair', True, 'small', SSH_ONLY),
    'repair-publish': Capability('repair', True, 'large', SSH_ONLY),
    'repair-publish-status': Capability('repair', False, 'medium', SSH_ONLY),
    'repair-readiness': Capability('repair', False, 'medium', SSH_ONLY),
    'repair-stage-begin': Capability('repair', True, 'medium', SSH_ONLY),
    'repair-stage-chunk': Capability('repair', True, 'large', SSH_ONLY),
    'repair-stage-finish': Capability('repair', True, 'medium', SSH_ONLY),
    'repair-stage-status': Capability('repair', False, 'medium', SSH_ONLY),
    'repository': Capability('repair', True, 'large', SSH_ONLY),
    'response-service-health': Capability('response', False, 'medium', SSH_ONLY),
    'rollback-patch': Capability('reboot', True, 'medium', SSH_ONLY),
    'rpi-eeprom-status': Capability('inventory', False, 'small', SSH_ONLY),
    'security-inspect': Capability('evidence', False, 'large', SSH_ONLY),
    'security-inspect-custom': Capability('evidence', False, 'large', SSH_ONLY),
    'security-scan': Capability('evidence', False, 'large', SSH_ONLY),
    'snapshot': Capability('inventory', True, 'large', SSH_ONLY),
    'spool-config': Capability('agent maintenance', True, 'small', SSH_ONLY),
    'spool-config-status': Capability('agent maintenance', False, 'small', SSH_ONLY),
    'ssh-posture': Capability('inventory', False, 'small', SSH_ONLY),
    'sudo-posture': Capability('inventory', False, 'small', SSH_ONLY),
    'upgrade-offer': Capability('release', False, 'small', SSH_ONLY),
    'vendor-inspect': Capability('evidence', False, 'large', SSH_ONLY),
    'verify': Capability('agent maintenance', False, 'medium', SSH_ONLY),
    'yara-scan': Capability('evidence', False, 'large', SSH_ONLY),
})


def is_supported(transport, action):
    """Return (supported, fixed reason); unknown/malformed inputs fail closed.

    This is descriptive metadata only. Never substitute it for authorization.
    """
    if not isinstance(transport, str) or transport not in TRANSPORTS:
        return False, 'unknown_transport'
    if not isinstance(action, str) or action not in CAPABILITIES:
        return False, 'unknown_action'
    support = CAPABILITIES[action].transports
    if transport not in support:
        return False, 'missing_transport_entry'
    if support[transport] is not True:
        return False, 'adapter_not_implemented'
    return True, 'supported'
