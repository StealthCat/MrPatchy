# Google Cloud native transport: feasibility design (#1956)

Status: **design only**. Part of #361, which depends on the shared transport contract in #359.
This document contains no code, credentials or provider calls, and it does not enable any
billable service. The current Google Cloud route (direct SSH or IAP-tunnelled SSH, see
[GCP.md](GCP.md)) is unchanged. Neither that route nor the planned GCP integration node
counts as native transport.

## Goal and fixed constraints

The goal is to deliver one bounded, typed Mr Patchy bridge request to the existing endpoint
agent on a Compute Engine VM, and to return its receipt, without:

- inbound SSH, or IAP TCP forwarding to any port;
- a direct connection from the controller to the endpoint;
- replacing the agent, collector, spool or restricted bridge with Google patch management.

Every request uses the `app/transport_envelope.py` binding: host ID, provider resource ID,
enrollment generation, agent version, action, payload digest, job ID, expiry and nonce. For
Google Cloud the provider resource ID is `projects/<project>/zones/<zone>/instances/<numeric
instance id>`. The numeric ID changes when a VM is re-created, so a replacement VM with the same
name never matches an old binding. Enrollment generation adds the agent's own identity on top.

## Candidates compared

Facts below come from Google documentation, listed in [Sources](#sources). Values marked
*unverified* could not be confirmed against the current English page from this environment.
Check them before implementation.

### 1. VM Manager OS policies (OS Config `ExecResource`)

- **How it runs:** an OS policy assignment is rolled out to matching VMs. Each create, update
  or delete of an assignment starts a new rollout, limited by a per-zone disruption budget and
  a wait time [1][2]. The OS Config agent runs each `ExecResource` in two stages. The
  `validate` script exits 100 when the resource is already in the desired state and 101 when it
  is not. Any other code is an error. `enforce` runs only after 101, and it succeeds only with
  exit code 100 [3].
- **Semantics:** this is desired-state reconciliation, not a command RPC. The agent keeps
  re-checking compliance and re-runs `enforce` whenever `validate` reports drift. The
  re-check interval is *unverified* here. There is no per-job result channel beyond
  compliance state, and no bound on when a given VM will act.
- **Fit:** not suitable for job delivery. A mutation placed in `enforce` can run again on
  every drift, every assignment update and every new VM that matches the filter. That is the
  replay this design must exclude.
- **Acceptable use:** installing and keeping running a pinned Mr Patchy transport worker
  package. `validate` checks the package version and service state, and `enforce` installs or
  restarts it. Repeating that is harmless and carries no job content.

### 2. Custom instance metadata (controller to VM)

- **Limits:** keys up to 128 bytes, values up to 256 KB, and 512 KB for all custom entries
  combined [4]. Updates can carry a fingerprint for optimistic locking; a stale fingerprint is
  rejected [4].
- **Authority:** writing requires `compute.instances.setMetadata`. That same permission can
  set `startup-script` and `ssh-keys`, which amounts to root on the VM. Granting it to the
  controller would give the transport more authority than the restricted bridge it serves.
- **Exposure:** any process on the VM can read the metadata server, so per-target
  confidentiality depends on the guest only.
- **Fit:** rejected for delivery because of the permission and size limits. Not used as a
  doorbell either, since a doorbell needs the same permission.

### 3. Guest attributes (VM to controller)

- **Semantics:** disabled by default and enabled with `enable-guest-attributes=TRUE` in
  instance or project metadata. Enabling them needs `compute.instances.setMetadata` [5]. Only
  processes inside the VM can write them. They cannot be set or deleted from outside [5].
- **Limits:** a localized page lists a per-VM write rate and says Compute Engine may discard
  attributes that are written too fast. These figures are *unverified* against the English page.
  Values are small and readable by anyone with instance read access.
- **Fit:** rejected for receipts, inventory and evidence. Any process in the guest can forge
  them, writes can be dropped, and they have no acknowledgement. At most they could expose a
  coarse "transport worker alive" flag. This design does not need one.

### 4. Pub/Sub (both directions, pull only)

- **Delivery:** at-least-once by default. A message can arrive again even after it was
  acknowledged [6][7]. The acknowledgement deadline can be at most 600 seconds [7].
  Exactly-once delivery exists only for pull subscriptions, only within one region, and does
  not make side effects exactly-once [6].
- **Limits:** up to 10 MB of message data and 100 attributes per message, and a 10 MB pull
  response [8]. Subscription retention defaults to 7 days, with a 10-minute minimum, and
  messages can be discarded after retention whether acknowledged or not [8].
- **Authority:** IAM is set per topic and per subscription, so one VM's identity can be
  limited to pulling its own subscription and publishing to the receipt topic.
- **Fit:** suitable for both directions, provided duplicates are handled by the agent and
  the controller, not by Pub/Sub.

### 5. Cloud Storage (large payloads only)

- **Semantics:** generation preconditions make writes conditional. `ifGenerationMatch=0`
  creates an object only when none exists, and a mismatch fails with 412 [9].
- **Fit:** useful for evidence or spool batches that exceed a Pub/Sub message. It is not a
  delivery channel, because it has no notification or acknowledgement of its own.

## Recommendation

**Pub/Sub pull in both directions, with OS policies used only to install the transport
worker.** Cloud Storage is deferred until a measured payload exceeds the Pub/Sub bound.

1. **Install:** an OS policy assignment installs a pinned, signed Mr Patchy transport-worker
   package and keeps it running. It carries no job data.
2. **Request:** the controller publishes one envelope per job to a per-instance request
   topic, or to a shared topic with a per-instance subscription filter. The message carries the
   envelope, the typed payload (bounded well below 10 MB) and an expiry no later than the
   envelope's `expires_at`.
3. **Pull:** the transport worker makes outbound HTTPS pull requests to the Pub/Sub API. It
   uses the VM's attached service account, which may only pull its own subscription. It
   passes the request to the existing local bridge. There is no inbound connection or SSH.
4. **Receipt:** the agent's receipt, which echoes the binding, is published to a receipt
   topic. The controller pulls that topic and accepts a receipt only through
   `verify_receipt`. Provider acceptance never implies execution.
5. **Ack order:** the worker writes its local job journal entry first, then runs the job and
   publishes the receipt, and only then acknowledges the request message. A crash before the
   acknowledgement causes redelivery, and the journal turns that into a receipt replay rather
   than a second execution.

## Why redelivery and re-enforcement cannot replay a job

- **OS policy re-enforcement** only re-installs or restarts the worker. No job content flows
  through OS policies, so repeated `enforce` runs cannot repeat a mutation.
- **Pub/Sub redelivery** is expected [6][7]. Before executing anything, the agent checks
  four things:
  - The binding matches this VM: project, zone, numeric instance ID and the current
    enrollment generation. A message for a re-created VM or an older enrollment is rejected.
  - `expires_at` has not passed. Expired messages are acknowledged and dropped, never
    executed.
  - The `(resource_id, nonce)` pair has not been seen before (`check_replay`). The set must
    be a durable on-disk journal that survives worker restarts and reboots, not memory.
  - The job ID is not already in the journal. A duplicate of a completed job only republishes
    the stored receipt.
- **Lost acknowledgement or uncertain outcome:** if the controller never receives a receipt
  for a mutation, the job stays `recovery_required` under `classify_submission`. It is never
  republished, and it never falls back to SSH or another transport.
- **Exactly-once delivery** is not relied on. It is regional and does not cover side effects [6].

### Authentication prerequisite

The envelope `binding` is an unkeyed SHA-256 digest. It detects tampering only when an
authenticated party supplies the expected value. Pub/Sub IAM proves which service account
published a message, not which enrolled agent produced a receipt. Before an adapter is built,
#359 must define job-bound request and receipt authentication with keys held by the controller
and the enrolled agent. Without that, a process on the VM that can use the attached service
account could forge receipts.

## Minimum IAM, APIs, egress and billing

| Party | Grant | Scope |
| --- | --- | --- |
| Controller runtime | `roles/pubsub.publisher` | request topic(s) only |
| Controller runtime | `roles/pubsub.subscriber` | receipt subscription only |
| Controller runtime | `roles/osconfig.osPolicyAssignmentAdmin` (or a custom role) | the project, only if Mr Patchy manages the worker-install assignment; otherwise an administrator creates it |
| Controller runtime | `compute.instances.get` / `compute.instances.list` | target projects, for numeric instance ID and zone |
| Endpoint service account | `roles/pubsub.subscriber` | that VM's own request subscription |
| Endpoint service account | `roles/pubsub.publisher` | receipt topic only |

The role names follow Google's predefined roles. Confirm each one against the current IAM
reference before granting it. The design needs neither `compute.instances.setMetadata` nor
Owner, Editor, OS Admin Login or IAP roles.

- **Per-target isolation:** VMs that share one service account can pull each other's
  subscriptions. Use one service account per VM, or accept that peers can read each other's
  request content. The binding checks still stop a peer from executing another VM's job.
- **APIs:** Pub/Sub API, OS Config API and Compute Engine API. The OS Config agent must be
  enabled on the VM (instance metadata `enable-osconfig=TRUE`).
- **Endpoint egress:** outbound HTTPS to `pubsub.googleapis.com` and `osconfig.googleapis.com`,
  or through Private Google Access. No inbound rule is needed.
- **Billable services the owner must approve:** Pub/Sub (throughput and retained-message
  storage) and VM Manager. Check VM Manager's current per-VM pricing before enabling it. Cloud
  Storage is billable too, but only if it is adopted later. Nothing is enabled by this
  document.

## Unvalidated without a real project

- OS policy re-check interval, rollout timing and worker install latency.
- End-to-end request-to-receipt latency, and whether ordering keys or filters behave as
  expected at fleet scale.
- Guest attribute rate limits (only relevant if they are ever used).
- Per-VM service account provisioning cost and quota at fleet scale.
- Behaviour across stop/start, live migration, preemption, managed instance group replacement
  and multi-project or cross-region deployments.
- Pub/Sub and VM Manager cost for a representative fleet.
- Every guest OS and architecture the OS Config agent supports.

## Sources

1. Create an OS policy assignment — https://docs.cloud.google.com/compute/vm-manager/docs/os-policies/create-os-policy-assignment
2. `OSPolicyAssignment.Rollout` reference — https://docs.cloud.google.com/python/docs/reference/osconfig/latest/google.cloud.osconfig_v1.types.OSPolicyAssignment.Rollout
3. `OSPolicy.Resource.ExecResource` reference and OS policy guide — https://cloud.google.com/python/docs/reference/osconfig/1.9.0/google.cloud.osconfig_v1.types.OSPolicy.Resource.ExecResource and https://docs.cloud.google.com/compute/vm-manager/docs/os-policies/working-with-os-policies
4. Set and remove custom metadata — https://docs.cloud.google.com/compute/docs/metadata/setting-custom-metadata
5. Setting and querying guest attributes — https://docs.cloud.google.com/compute/docs/metadata/manage-guest-attributes
6. Pub/Sub exactly-once delivery — https://docs.cloud.google.com/pubsub/docs/exactly-once-delivery
7. Pub/Sub subscription properties — https://docs.cloud.google.com/pubsub/docs/subscription-properties
8. Pub/Sub quotas and limits — https://docs.cloud.google.com/pubsub/quotas
9. Cloud Storage request preconditions — https://docs.cloud.google.com/storage/docs/request-preconditions

These pages were consulted through search results on 2026-12-03. Direct page fetches from the
authoring environment were blocked by its network policy.
