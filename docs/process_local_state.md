# Process-local state inventory

Part of #452 (active/active controllers). Delivered by #1973.

Every module-level lock, mutated cache, counter, throttle and `global`-rebound
value in `app/` is listed below. Each copy lives in one Python process. With two
or more controllers (or a controller plus workers) each process holds its own
copy, so this table records what that means for correctness. It describes the
code as it is; nothing here changes runtime behaviour.

`tests/test_process_local_state_inventory.py` parses `app/**/*.py` and fails when:

- a module-level `threading` lock, semaphore, condition or event is not listed;
- a module-level dict, set or list (literal or constructor) that its own module
  mutates (item assignment or deletion, a mutating method, or attribute
  assignment) is not listed;
- a name a function rebinds with `global` is not listed;
- a listed symbol no longer exists in that form;
- a row has an unknown classification or an empty reason.

Constant tables that are never mutated are not state and are not listed.

## Classifications

- `safe_per_process`: a per-process copy is correct. It bounds local resources,
  records this process's own identity or result, is rebuilt deterministically at
  import, or is a hint whose authority is already shared (database rows, claims,
  election or `coordination.Lock`).
- `needs_shared_state`: correct per process but wasteful or inconsistent across
  controllers, such as duplicated probes or backoff that each controller relearns.
- `correctness_risk`: a security or correctness guarantee silently weakens when
  more than one controller serves traffic.

## Highest-risk entries

1. Login throttle (`app/main.py`: `login_attempts`, `login_lock`,
   `login_throttle_logged`, `login_account_failures`, `login_account_next_sweep`).
   Each controller counts failures separately, so an attacker spread across N
   controllers gets N times the password-guessing budget, and cross-address
   guessing detection sees only one controller's share.
2. HTTPS profile writes (`app/tls.py`: `_lock`). It serialises the
   read-modify-write and activation of TLS profiles only within one process. Two
   controllers saving at the same time can lose an update or activate a mixed
   state.

The `needs_shared_state` entries lose no guarantee but repeat work per
controller: package-ownership lookups and their failure backoff
(`app/repository_verification.py`) and SSO failure log dedup (`app/sso.py`).

## Inventory

| File | Symbol | Kind | Classification | Protects | Reason |
| --- | --- | --- | --- | --- | --- |
| `app/ai_claims.py` | `_free_hit_cursor` | global | safe_per_process | Rotating scan position for exact known-good hits while the provider gate is closed | Fairness hint only; each pass still re-applies the shared claim, pause and retry filters in the database |
| `app/ai_claims.py` | `_free_hit_candidates` | global | safe_per_process | Candidate count seen when the free-hit cursor was recorded | Detects new publications for this process's rotation; claims stay atomic in the database |
| `app/ai_claims.py` | `_free_hit_sweep` | global | safe_per_process | Catch-up sweep position after a new known-good publication | Same as the cursor: ordering hint, bounded per pass, no authority |
| `app/autofs_service.py` | `_SHORT` | dict | safe_per_process | Short option argument types | Built deterministically at import and only read during parsing |
| `app/firmware_evidence.py` | `_daily_slot` | lock | safe_per_process | One daily snapshot at a time per worker process | Host lock, lifecycle guard and persisted due time protect each host. Aggregate concurrency scales with workers |
| `app/price_refresh.py` | `_task` | global | safe_per_process | Local price refresh thread | Suppresses duplicate threads in the elected scheduler. The shared catalog lock and stored due time govern refresh |
| `app/ai_transport.py` | `_condition` | lock | safe_per_process | Pooled HTTP client lifecycle and in-flight count | Guards this process's own client object; provider admission is shared in the database |
| `app/ai_transport.py` | `_client` | global | safe_per_process | Pooled provider HTTP client | A connection pool is per process by nature; total connections scale with the number of processes |
| `app/ai_transport.py` | `_active` | global | safe_per_process | In-flight request count for graceful client close | Counts only this process's requests, which is what close must wait for |
| `app/ai_transport.py` | `_closing` | global | safe_per_process | Client shutdown flag | Shutdown is per process |
| `app/controller_registry.py` | `_local` | global | safe_per_process | This process's registered controller identity | Identity of the local process; the registry itself is shared in the database |
| `app/database_config.py` | `_TEST_SLOTS` | lock | safe_per_process | Concurrent database connection tests (2) | Bounds this controller's outbound test connections; results are described as controller-local |
| `app/main.py` | `ROLE_DEPENDENCIES` | dict | safe_per_process | Role required by each route dependency | Filled deterministically at import; identical in every process |
| `app/main.py` | `TRIAGE_QUEUE_VERDICTS` | dict | safe_per_process | Verdicts per triage queue filter | The `open` key is derived once at import; identical in every process |
| `app/main.py` | `login_attempts` | dict | correctness_risk | Failed-login buckets per address and username | Each controller counts separately, so N controllers allow N times the guessing budget |
| `app/main.py` | `login_lock` | lock | correctness_risk | Login throttle state | Serialises only this process's throttle check; another controller is not excluded |
| `app/main.py` | `login_throttle_logged` | dict | correctness_risk | One audit record per throttled bucket | Each controller audits its own throttle, and none sees the combined rate |
| `app/main.py` | `login_account_failures` | dict | correctness_risk | Failures per account by address for spread-guessing detection | Guessing spread across controllers can stay below the per-controller threshold |
| `app/main.py` | `login_account_next_sweep` | global | correctness_risk | Next sweep of expired account-failure entries | Part of the per-controller login throttle above |
| `app/plan_notifications.py` | `_cursors` | dict | safe_per_process | Leader-local keyset cursors for bounded notification scans | Runs on the elected leader only; a restart or leader change starts a new rotation by design |
| `app/readiness.py` | `_lock` | lock | safe_per_process | Readiness probe handoff | Each process coordinates only its own callers |
| `app/readiness.py` | `_inflight` | global | safe_per_process | Active probe future | Concurrent checks in this controller share a local result |
| `app/readiness.py` | `_schema_verified_at` | global | safe_per_process | Last successful schema check | A short local cache limits repeated probes for this controller |
| `app/repository_verification.py` | `_owner_cache` | dict | needs_shared_state | Package-ownership hints per server and path (TTL) | Each controller repeats the same SSH ownership lookups; the values are untrusted hints |
| `app/repository_verification.py` | `_owner_failures` | dict | needs_shared_state | Ownership lookup failure backoff per server | Each controller relearns the 30-minute backoff, so a failing server is probed once per controller |
| `app/repository_verification.py` | `_owner_lock` | lock | safe_per_process | Owner cache and failure map | Guards only the process-local maps above |
| `app/repository_verification.py` | `_running` | lock | safe_per_process | One background verification sweep at a time | The producer runs on the elected leader only; election is shared |
| `app/security.py` | `_KEY_CACHE` | dict | safe_per_process | Parsed Fernet key for `secret.key` | Revalidated on every use against the file's path, inode, mtime and size |
| `app/security.py` | `_KDF_SLOTS` | lock | safe_per_process | Concurrent scrypt hashes (`KDF_CONCURRENCY`) | Bounds this process's memory and CPU |
| `app/sso.py` | `failure_logged` | dict | needs_shared_state | Five-minute dedup of SSO failure log lines | Each controller logs the same failure once; no security decision uses it |
| `app/sso.py` | `failure_lock` | lock | safe_per_process | SSO failure dedup map | Guards only the process-local map above |
| `app/tls.py` | `_lock` | lock | correctness_risk | HTTPS profile read-modify-write and certificate activation | Two controllers saving at once can lose an update or activate a mixed state |
| `app/update_scores.py` | `_MEMO` | dict | safe_per_process | Per-server version index for update scoring | Keyed by a fingerprint of the scoring inputs and rebuilt when they change |
| `app/worker.py` | `stop` | lock | safe_per_process | Process shutdown signal | Shutdown is per process |
| `app/worker.py` | `host_locks` | dict | safe_per_process | One `coordination.Lock` object per server | The objects wrap a shared database lock (MySQL `GET_LOCK`); the map only reuses them |
| `app/worker.py` | `locks_guard` | lock | safe_per_process | Creation of `host_locks` entries | Guards only the process-local map |
| `app/worker_preflight.py` | `RESULT` | global | safe_per_process | This worker's controller-state preflight result | Describes the local process's own startup check |
| `app/worker_preflight.py` | `STRUCTURE_RESULT` | global | safe_per_process | This worker's schema-structure preflight result | Describes the local process's own startup check |
