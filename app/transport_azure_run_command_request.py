"""Pure Azure Managed Run Command request-body contract (#2533, part of #362).

No Azure SDK, credentials, network calls, storage, routes or runtime wiring live here.
Given an already-built ``transport_envelope`` request for one enrolled Azure VM, this
module decides the only ``virtualMachines/runCommands`` PUT body Mr Patchy may send:

* The script is the fixed, reviewed ``WRAPPER`` below, pinned by ``WRAPPER_SHA256``.
  Callers cannot supply a script, ``scriptUri``, ``commandId``, run-as account, blob
  URIs or extra parameters, so no caller- or AI-provided shell reaches the VM.
* The wrapper's only input is one protected parameter holding base64 canonical JSON
  ``{"action": "transport-envelope", "envelope": <request>, "payload": <payload>}``,
  piped to the existing bridge. The bridge does not handle that action yet, so it
  refuses the input as unsupported: dispatch fails closed until bridge-side envelope
  verification exists.
* ``asyncExecution`` is on and ``treatFailureAsDeploymentFailure`` is off, so
  ``provisioningState`` stays the resource-write layer that
  ``transport_azure_run_command.reconcile`` expects, and the script timeout never
  outlives the envelope.
* The child resource name is derived from the request binding, so the job's status
  can be pinned with ``reconcile(run_command_name=...)``.

Building a body never authorizes submission, a resubmission or a transport switch.
"""
import base64
import hashlib
import hmac
import json
import re
from dataclasses import dataclass

from app import transport_azure_run_command as azure
from app import transport_envelope

BRIDGE_ACTION = 'transport-envelope'
PARAMETER = 'MRPATCHY_BRIDGE_INPUT'
# Reviewed wrapper. Managed Run Command exposes parameters to Linux scripts as
# environment variables. The script runs as root (no runAsUser), as the bridge does
# under its sudo rule, and only ever starts the installed bridge with -I.
WRAPPER = (
    '#!/bin/sh\n'
    'set -eu\n'
    'umask 077\n'
    '[ -n "${MRPATCHY_BRIDGE_INPUT:-}" ] || exit 64\n'
    'printf \'%s\' "$MRPATCHY_BRIDGE_INPUT" | /usr/bin/base64 -d'
    ' | /usr/bin/python3 -I /usr/local/lib/mrpatchy/bridge.py\n'
)
WRAPPER_SHA256 = '90da754d244ff9a1ffbd410a172f0056e2486d811d9c3002654875c0f2e9ad03'

# Inline bound for the encoded bridge input. Larger payloads belong to the Blob
# transfer-object contract, not to a run-command parameter.
MAX_INLINE_BYTES = 16384
MIN_TIMEOUT_SECONDS = 60
NAME_PREFIX = 'mrpatchy-'

_REGION = re.compile(r'^[a-z][a-z0-9]{2,39}$')
_HEX64 = re.compile(r'^[0-9a-f]{64}$')
_ENVELOPE_FIELDS = frozenset(('version', 'binding') + transport_envelope.BINDING_FIELDS)


@dataclass(frozen=True)
class RunCommandRequest:
    name: str
    resource_id: str
    body: dict
    # Fixed False: building a body never authorizes a resubmission or a transport switch.
    replay_allowed: bool = False
    transport_switch_allowed: bool = False


def _int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _check_request(request, target):
    if not isinstance(request, dict) or request.get('version') != transport_envelope.VERSION:
        raise ValueError('request is not a supported transport envelope')
    # Exactly the envelope fields: extra keys would ride into the bridge input unbound.
    if set(request) != _ENVELOPE_FIELDS:
        raise ValueError('request is not a supported transport envelope')
    binding = request.get('binding')
    if not isinstance(binding, str) or not _HEX64.fullmatch(binding):
        raise ValueError('request binding is malformed')
    try:
        expected = transport_envelope.digest({field: request[field] for field in transport_envelope.BINDING_FIELDS})
    except ValueError:
        raise ValueError('request binding is malformed') from None
    if not hmac.compare_digest(binding, expected):
        raise ValueError('request binding does not match its fields')
    if request['resource_id'] != target.resource_id or request['generation'] != target.generation:
        raise ValueError('request is not bound to this Azure VM')
    if not _int(request['expires_at']):
        raise ValueError('request expiry is malformed')
    digest = request['payload_digest']
    if not isinstance(digest, str) or not _HEX64.fullmatch(digest):
        raise ValueError('request payload digest is malformed')


def run_command_name(request):
    """Deterministic child resource name for one request (valid for ``reconcile``)."""
    binding = request.get('binding') if isinstance(request, dict) else None
    if not isinstance(binding, str) or not _HEX64.fullmatch(binding):
        raise ValueError('request binding is malformed')
    return NAME_PREFIX + binding[:40]


def build(target, request, payload, *, location, now, timeout_seconds=None):
    """Return the ``RunCommandRequest`` for one bound, unexpired envelope.

    ``target`` is a ``transport_azure_run_command.Target``. ``payload`` must hash to the
    request's ``payload_digest``. ``now`` is epoch seconds. ``timeout_seconds`` defaults
    to the request's remaining lifetime and may not exceed it.
    """
    if not isinstance(target, azure.Target):
        raise TypeError('target must be an Azure run-command target')
    _check_request(request, target)
    if not isinstance(location, str) or not _REGION.fullmatch(location):
        raise ValueError('location is not an Azure region name')
    if not _int(now):
        raise ValueError('now must be epoch seconds')
    remaining = request['expires_at'] - now
    if remaining < MIN_TIMEOUT_SECONDS:
        raise ValueError('request expires too soon to dispatch')
    if remaining > transport_envelope.MAX_LIFETIME:
        # build_request never issues a longer lifetime; a longer one is not a real envelope.
        raise ValueError('request lifetime exceeds the envelope maximum')
    if timeout_seconds is None:
        timeout_seconds = remaining
    if not _int(timeout_seconds) or not MIN_TIMEOUT_SECONDS <= timeout_seconds <= remaining:
        raise ValueError('timeout_seconds is outside the allowed range')
    if not hmac.compare_digest(transport_envelope.digest(payload), request['payload_digest']):
        raise ValueError('payload does not match the request digest')

    bridge_input = json.dumps({'action': BRIDGE_ACTION, 'envelope': request, 'payload': payload},
                              sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)
    encoded = base64.b64encode(bridge_input.encode()).decode('ascii')
    if len(encoded) > MAX_INLINE_BYTES:
        raise ValueError('bridge input exceeds the inline run-command bound')

    name = run_command_name(request)
    body = {
        'location': location,
        'properties': {
            'source': {'script': WRAPPER},
            'parameters': [],
            'protectedParameters': [{'name': PARAMETER, 'value': encoded}],
            'asyncExecution': True,
            'treatFailureAsDeploymentFailure': False,
            'timeoutInSeconds': timeout_seconds,
        },
    }
    return RunCommandRequest(name=name, resource_id=f'{target.canonical_vm_resource_id}/runcommands/{name}', body=body)


def wrapper_digest():
    return hashlib.sha256(WRAPPER.encode()).hexdigest()
