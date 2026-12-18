# Startup effects inventory

This is the reviewed bootstrap inventory for #1970, part of #449. The machine-readable
[manifest](startup_effects.json) records code locations, effect kinds, current roles,
SQLite/MySQL applicability and concurrent-replica risks. Scope annotations apply to
all nested effect entries; an effect may narrow its backend or add a note. Line
numbers are navigation hints; the guard compares syntax, not line positions.

The inventory changes no startup behavior and grants no migration or response
authority. It does not establish safe multi-controller operation. The pure
`app/migration_compat.py` contract remains unwired.

## Current startup paths

| Entry/path | Current effects | Replica behavior today |
| --- | --- | --- |
| `deploy/entrypoint.sh`, Dockerfile | Both roles create/chown DATA; controller also prepares TLS and defaults to uvicorn. Worker skips TLS and starts its supplied command. | Directory operations repeat; shared ownership and TLS publication have no election. |
| `app/db.py` import / SQLite connect hook | Create DATA; select database profile; SQLite may create its database file, configures WAL and connection-local foreign keys. | First connections can contend; this is not migration fencing. |
| `app/database_config.py:runtime_guard` | Read active encrypted profile and hold a shared maintenance file lock. | Shared runtime holders coexist. Offline exclusive maintenance needs the same lock filesystem; cross-host local volumes do not supply it. |
| `app/main.py` import | Derive session-cookie signing material through the lazy `secret.key` helper. | Exclusive `xb` creation prevents overwriting a key but concurrent first use can fail or see an incomplete file; no bootstrap election/retry. |
| `app/db.py:init` | Register mappings, create missing tables, add legacy columns, create indexes and call asset/scoring/OS-history helpers. MySQL widens legacy FLOAT fields to DOUBLE. | Both controller and standalone worker execute this. Reflection and DDL share a connection, but check-then-create/alter remains unfenced across replicas. |
| `app/host_assets.py:migrate` | Add asset JSON/revision columns and normalize null asset rows. | Repeated updates are possible; simultaneous missing-column checks can race. |
| `app/update_scores.py:create_scoring_candidate_index` | SQLite may drop/recreate the candidate partial index; MySQL creates its candidate index if absent. | A concurrent initializer can see an index gap or duplicate-create error. |
| `app/os_upgrade.py:backfill` | Insert missing per-host OS-history settings in batches. | Two initializers can observe the same missing key and race its insertion. |
| `app/ai_control_migration.py:migrate_implicit_legacy` | Under `settings-config` lock, publish non-expanding legacy AI-control migration, audit and notification event/revision/arrival rows, or a refusal notification. | Caller lock and transaction serialize on a correctly configured shared lock backend. No provider call. |
| `app/worker_preflight.py:publish` | Controller writes or updates encrypted controller version/protocol/schema receipt; never repairs a key mismatch. | Initial same-key inserts and later updates can race across controllers. The receipt is not a schema lock. |
| `app/main.py:lifespan` | Seed first administrator password setting and admin user when absent. | Existence checks are not atomic replica claims; primary-key conflicts can stop startup. Password salt is generated before persistence. |
| `app/controller_registry.py:Presence.start` | Claim controller identity, publish heartbeat/audit and prune bounded stale registration history. | Identity lock rejects duplicate IDs, not concurrent controllers with different IDs. Prune can overlap; registrations grant no serving authority. |
| `app/worker.py` standalone entry | Optional read-only controller-state admission **before** `init`, then legacy migration and worker registration. | Admission can refuse missing/mismatched key/schema state. A successful preflight still does not remove the subsequent DDL or fence it. |
| `app/worker_registry.py` | Create persistent identity-slot file via temporary file plus atomic hard link; claim identity lock; publish initial registration and audit. | Winning slot content is retained; distinct slots support replicas. Unusable/exhausted persistent slots fall back to boot-only identities. |
| `app/coordination.py:Lock.acquire` | SQLite lock directory/file plus flock, or MySQL connection-scoped GET_LOCK. | Protects named callers only. SQLite requires shared files; MySQL connection loss loses the lock. Not every startup write is covered. |
| `app/worker_health.py:touch` | Create/touch liveness file on scheduler heartbeat. | Shared touches are repeatable but cannot attest individual readiness. |
| `app/tls.py:bootstrap` | Read saved profiles, copy private material into a unique generation, write profiles/pending Caddyfile, replace current Caddyfile and fsync. Preparation failure removes its own generation. | Unique folders do not serialize publication. Bootstrap neither contacts a CA nor reloads live Caddy nor prunes prior generations. |

### Controller restarts

The container gives Uvicorn five seconds to drain active requests before
cancelling remaining ones, including open notification streams. Lifespan
cleanup then records the controller as stopped. For a direct Uvicorn launch,
include `--timeout-graceful-shutdown 5` to use the same drain limit. This
limit applies to all requests. Check operation status before retrying any
interrupted change.

After a crash, the previous registration can appear fresh for 120 seconds.
A new coordinator waits one freshness window before publishing an overlap
warning. The status view still reports observed overlap immediately and an
existing notification can resolve during this window.

## Database boundaries

`Base.metadata.create_all` covers registered tables, not just a literal SQL string.
The manifest therefore also records declarative table and Index syntax throughout
`app/`, in addition to startup call sites. The explicit create/alter/drop inventory
also includes `app/database_migrate.py` as an **offline operation**, so it cannot be
mistaken for a runtime bootstrap caller.

The MySQL FLOAT-to-DOUBLE rewrite is classified `destructive_ddl` because it is
non-additive schema modification requiring migration review; it is not a claim
that the current code drops table data. SQLite candidate-index replacement really
does drop an index before recreating it.

MySQL CREATE/ALTER/DROP statements can cause implicit commits; wrapping initialization
in `engine.begin()` does not make the full sequence rollback together. See the
[MySQL 8.4 implicit-commit reference](https://dev.mysql.com/doc/refman/8.4/en/implicit-commit.html).
The SQLite path has different transaction/locking behavior and connection-local
foreign-key configuration. This inventory does not validate crash recovery for either.

## Drift review and test

Run from the repository root:

```sh
python -m pytest --noconftest -p no:cacheprovider tests/test_startup_effects.py -q
```

The test imports no application modules, opens no database and executes no startup
or shell commands. It compares normalized AST fingerprints for the reviewed root
and helper scopes, exact candidate mutation-call multisets, application DDL sites,
ORM/Index metadata, and shell/Docker startup commands. Full AST fingerprints of startup support modules
cover existing helper changes and newly introduced helper definitions. The worker
setup prefix is checked with the recurring while-loop body excluded. Function decorators/defaults
and class bodies remain in module fingerprints. Comments, docstrings, line shifts
and the coordinator's APP_VERSION update do not force a rebaseline. Python 3.15's
new false `is_lazy` import field is normalized to the older eager-import shape;
true lazy imports remain distinct because they change import-time behavior. Dumps
use explicit full fields (`show_empty=True`) so Python 3.15 does not omit default
load contexts compared with 3.14. The manifest names this fingerprint format.

Negative fixtures add an unknown lifespan call, a new import-time startup hook,
a new DDL module, a new mapped table and a shell write; remove a known DDL call;
and retain a stale manifest call. They must fail the inventory comparison.

When a guard fails, inspect the changed code and follow any newly called helpers
before updating its reviewed fingerprint and effect list. Record role/backend,
secret/config/data effects, failure/partial-publication behavior and concurrency
assumptions. A removed site must be removed from the inventory too. Do not blindly
refresh hashes. Metadata-only changes also need review because they affect
`create_all` and controller receipt requirements.

This is a conservative static review tripwire, not a Python call-graph proof or SQL
parser. Method-name candidates can be read-only (for example SELECT, directory
fsync descriptors or string `replace`) or in-memory route registration; annotations
identify these. Dynamic import targets, computed SQL outside recorded scopes and
new indirection require human call-path review. Tests cannot prove shared-volume
semantics, native multi-node startup, safe recovery or absence of all possible effects.

## Changes since the initial inventory

The worker module now delegates standalone startup to `app/worker.py:main`.
Both scopes are guarded. The standalone path still checks admission before
initializing the database, migrating legacy controls and starting registration.
A worker can read either a legacy key receipt or a supported local envelope.
Readiness checks the receipt without issuing a new one.

Schema registration now includes workload, Python, JAR and npm inventories,
mandatory access control posture, original scan records, incident suppression,
request idempotency and firmware operation records. These tables share the
existing startup DDL race. Prepare the controller schema before starting strict
workers. A successful admission check does not serialize concurrent DDL.

### Startup review for #3271

The database now registers `host_firmware` for the latest device list and
`firmware_observation` for its bounded history. The latter adds indexes on
host and observation ID, and on attempt time. Existing metadata creation can
create these tables on both backends. It does not repair a missing index on
an existing table. The worker prunes observations in its recurring loop.

Both controller and worker migration paths now cover saved legacy AI modes
as well as settings that omitted the mode. Configuration reads use the
conservative shared rate before migration commits. Migration still runs under
the settings lock and records a notification when the conversion is refused.

Controller import registers firmware, certificate, resource history, AI and
notification routes. Handler registration performs no remote collection.
Notification dismissal is a request action. The updated OS transition data,
AI scoring dispatch logic, package validation helper and recurring worker
polls add no startup write calls. The audit found no new raw DDL statements
or changes to entrypoint commands.

The inventory includes placement and eligibility helpers used by controller
registration. Two new HTTP DELETE decorators register routes at import time.
Database mutations in their request handlers remain outside startup.

## Excluded runtime and external operations

Periodic scheduler jobs, AI requests, endpoint actions, explicit database-profile
writes/migration copy, runtime TLS apply/reload/prune and shutdown are separate
operations. Startup registration and the health marker are included, while recurring
job bodies are not installation bootstrap. Caddy itself can provision internal CA
or ACME state in its separate process; those upstream internals are outside this
application inventory. Compose configuration selects those services but is not
an implementation of their key-generation behavior.

#449 remains incomplete: migration ownership, phase persistence, safe replica
coexistence and native crash/recovery acceptance require later deliverables.
