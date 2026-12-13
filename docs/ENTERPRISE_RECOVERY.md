# SSO, worker scaling, target recovery and off-host backup

These features supersede the corresponding unfinished items in OPERATIONS_EXPANSION.md. They are implemented but need configuration and platform acceptance in your environment. No IdP, SMTP recipient, target reboot, rollback, or off-host provider is contacted automatically during installation or development tests.

## SSO

Set OIDC_ISSUER (HTTPS exact issuer), OIDC_CLIENT_ID, OIDC_CLIENT_SECRET and an HTTPS PUBLIC_URL. Register PUBLIC_URL/auth/sso/callback at the provider. The authorization-code flow uses PKCE, state, nonce and Authlib ID-token signature/issuer/audience/expiry validation. Discovery endpoints must use HTTPS. Callback state is consumed once in the database.

Create a local account/role, then use **Account → Operations → SSO, SMTP & target policies** to bind the provider's immutable subject. Email/domain matching never grants access. The provider governs SSO MFA policy; configure conditional access/MFA there. Local authenticator MFA remains available for password login. The local admin account remains a recovery path. The IdP client secret is a deployment secret, not a browser setting.

## SSH-key rotation

The server action rotate-key, available in advanced controls, adds a replacement Ed25519 key alongside the old key, tests login with the replacement, atomically promotes it centrally, removes the old target key, and verifies login again. Both entries retain the forced command and restricted SSH options. A private rotation journal allows an interrupted operation to resume.

A failure before replacement-key authentication leaves the old central key intact. If the host cannot be reached, use its freshly downloaded installer via a trusted console. Back up the complete ssh directory, including pending keys and rotation journals. Rotation updates the expected authorized_keys integrity hash.

## SMTP

Advanced controls configure SMTP host/port, TLS or STARTTLS, credentials, sender, recipients and optional private CA. Plaintext SMTP is not supported. STARTTLS succeeds before credentials are transmitted; server certificates are verified. Configuration is encrypted at rest. SMTP and webhook are alternative delivery channels in this release.

The durable alert outbox retains retry state. Stable Message-ID/event IDs permit receiver deduplication; delivery is at least once, not exactly once. Acknowledged/resolved alerts stop retrying. Configuration alone does not send a test email.

## Automatic reboot and rollback

Per-host recovery policies default off. Patch and rollout confirmations display and capture the effective policy. A policy change before execution requires reapproval. Maintenance windows gate job start; recovery may extend past the window.

- Before patching with rollback enabled, central SQL stores a versioned original-state receipt before any target mutation. The target rechecks it before a trusted adapter probes and creates a snapshot. Unsupported old helpers fail closed; finish/verify installation first.
- The target writes a durable transaction journal, including reboot intent before submission. An interrupted attempt is never silently replayed or considered complete merely because package installation ended.
- A failed patch or post-patch health check invokes rollback automatically.
- A successful patch schedules reboot only if policy permits it and /var/run/reboot-required exists.
- Central completion retries transient SSH/service health failures for up to ten minutes and requires a changed boot ID. Persistent post-reboot health failure invokes one approved rollback when the target is reachable and has actually rebooted. A rollback reboot has its own verification window. Successful rollback still fails the patch stage and blocks rollout advancement.
- Original evidence is retained in the SQL job payload, independent of display-output truncation and the target journal. Both immediate and post-reboot rollback require the original package/OS/repository/key fingerprint, configuration manifest, clean dpkg audit, healthy collector and previously running services. A no-op adapter cannot pass after package/configuration changes. Uncertain recovery becomes recovery_required and quarantines the host.
- If rollback requires reboot while reboot policy is disabled, the job reports that a manual reboot is required.

The ordinary-patch configuration manifest covers `/etc` (including untracked files, directory permissions and symlink targets), dpkg conffile paths and managed helpers. It records hashes and metadata, not plaintext. Capture is limited to 10,000 entries, 3 MB serialized evidence and a 30-second hashing/traversal budget; oversized or unsupported file types block automatic rollback preparation. Symlinked directories are not traversed. It does not attest application data, external volumes, ACLs/xattrs or live memory. Site-specific snapshots/validation must cover those. Legitimate configuration changes during recovery can require manual reconciliation.

Install a validated root-owned executable at /etc/mrpatchy/rollback. It must not be group/world writable or a symlink. The fixed JSON contract is:
- probe JOB_ID → {"ready":true}
- snapshot JOB_ID → {"snapshot":"safe-identifier"}
- rollback SNAPSHOT_ID → {"reboot_required":true}

### Install and verify the Snapper adapter

Download [`deploy/adapters/snapper-rollback`](../deploy/adapters/snapper-rollback) from the Mr Patchy source and copy it to the **managed Linux server**. Install it separately on each server that needs automatic rollback. Agent installation and updates leave the site-managed adapter installation to the server administrator.

The bundled adapter requires Python 3 at `/usr/bin/python3`, Snapper with a working `root` configuration, and a bootable Btrfs root snapshot layout. On the managed server, check the filesystem and Snapper configuration.

```sh
findmnt -n -o FSTYPE /
sudo snapper --config root get-config
```

The first command should print `btrfs`. The second should succeed and show a `SUBVOLUME` setting for the root configuration. Verify snapshot scope and boot after rollback on a disposable system with the same storage and bootloader layout before relying on automatic rollback.

From the directory containing the downloaded file on the managed server, install and probe it.

```sh
sudo install -o root -g root -m 0755 ./snapper-rollback /etc/mrpatchy/rollback
sudo /etc/mrpatchy/rollback probe manual-check
```

The probe should report `"ready": true`. It checks the filesystem and Snapper configuration. The rollback drill verifies boot and recovery. If the probe fails, check that Python and Snapper are installed on the managed server and revisit the filesystem and Snapper configuration above.

In Mr Patchy, open **Account → Operations → SSO, SMTP & target policies**, select the managed server, enable automatic rollback and save. If the policy still reports a file problem, confirm `/etc/mrpatchy/rollback` is the actual root-owned executable, with mode `0755`. For automatic reboot alone on a systemd server, leave rollback unchecked.

### Other recovery backends

ZFS, LVM and VM-backed deployments can use a site-maintained adapter that implements the same fixed JSON contract against their snapshot backend. An ext4 root needs a working recovery backend such as an underlying volume or VM snapshot. Leave automatic rollback off until the site's adapter and restore procedure have been tested. Snapshot scope determines which data is reverted, and application data or external volumes may require separate recovery procedures.

## Distributed workers

Compose now separates the web app from workers:
```bash
docker compose up -d --build --scale worker=3
```
Workers atomically claim durable SQL jobs and use per-host cross-process locks. One elected coordinator polls targets, schedules repository checks, dispatches AI and handles notifications; other workers execute jobs. MySQL named locks coordinate separate hosts; SQLite uses filesystem locks and supports workers sharing the same local app volume, not unrelated disks/NFS.

All replicas must share the database, app encryption key and SSH identity storage. For workers on separate hosts, use MySQL and consistent shared/replicated secret storage; do not independently generate identities. Keep one web process unless separately validating deployment/migration coordination.

Orphaned running and recovery_required jobs block subsequent queued work and configuration mutations for that host; polling continues. Dispatch reserves the cross-process host lock before consuming a local job slot, including resumed release observations. Failed submissions release their reservations; locks held by other replicas cannot starve unrelated queued work. Review the target and pending reboot timers through a trusted console, then use Activity → Review interrupted operation or POST /api/operations/jobs/JOB/reconcile with {"verified_target_state":true}. This requires the central host lock to be free and the target mutation lock to be idle, and marks the job interrupted without resubmitting it. External side effects such as mail cannot be guaranteed exactly-once.

## eBPF and provenance

Script and executable-mapped library hashes are collected through procfs without exporting command-line arguments or file contents. Coverage is bounded to 128 files per process and 128 MB per file. Deleted or inaccessible mapped files are retained as unverified entries. map_files reads are preferred; a pathname fallback must match the mapped device/inode. The eBPF identity_verified flag survives central normalization and AI triage. Common interpreter option layouts are parsed conservatively, including Python `-I`/`-u` and `--`. Inline code, modules, preloads and unknown option layouts produce unverified evidence without argument values. Executables use the same descriptor/size/change checks as libraries; file and sweep elapsed budgets prevent ordinary oversized files from monopolizing collection. A blocked kernel filesystem read cannot be interrupted by a cooperative elapsed check.

Central polling drains up to 32 eight-record batches with a ten-second catch-up budget and separate lightweight event reads. Every batch commits before acknowledgement; lost acknowledgements replay idempotently. Remaining backlog stays durable. The target exposes its 48 MB capacity, queued bytes and cumulative oversize/capacity batch and observation losses; recovered cumulative loss remains telemetry, while only a counter increase creates a current integrity finding.

Advanced controls opt into bpftrace sched_process_exec events. Install bpftrace and compatible kernel tracing/BPF facilities on the target first. Missing tools, denied attachment, diagnostics and buffer errors are surfaced. Exited processes are retained as unverified exec observations when hashing is no longer possible. This is event-assisted monitoring, not guaranteed lossless kernel telemetry or hardware attestation.

Enabling BPF explicitly relaxes the collector's service sandbox to permit kernel tracing. The installed systemd override is included in the integrity baseline. Disabling BPF removes it and restores the base unit restrictions. Namespace identity and script/library provenance participate in behavior identity; existing approvals do not silently transfer.

## Complete encrypted off-host recovery

scripts/recovery.py uses restic for encrypted, content-verified off-host storage. It supports SFTP, S3, HTTPS REST and other listed restic remote backends. Install restic and, for MySQL, MariaDB client tools. The script also imports `sqlalchemy` at start-up, and `cryptography` whenever an active database profile exists, so run it from a Python environment that has the application requirements (for example `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt`, then use `.venv/bin/python scripts/recovery.py ...`); a stock `/usr/bin/python3` fails with `ModuleNotFoundError: No module named 'sqlalchemy'`. Provision repository credentials through standard restic environment/password-file mechanisms; initialize the repository with restic init first.

Stop **all** web and worker replicas before taking a coordinated backup. Backups contain:
- SQLite snapshot or consistent MySQL dump, including routines/events/triggers;
- encryption key and entire SSH identity/rotation directory (an explicit empty directory for a deployment with no servers yet; a private key must be present for every server that is not deleted, or backup and activation stop);
- TLS configuration, Caddy certificate/private-CA data and Caddy configuration.

Format-2 bundles also retain `DATA_DIR/evidence-archive`, `vendor-packages`,
`yara-rules` (including operator-managed trusted keyrings and replacement bytes),
and `gcloud` (the standard GCP credential/configuration location). The manifest
records each present tree's exact filenames, byte lengths and SHA-256 digests;
missing directories are explicitly recorded and reported, rather than claimed as
covered. Present vendor/YARA trees without a nonempty `trustedkeys.gpg`
produce a specific missing-trust warning; recovering their files does not claim
they can be authenticated. Records marked verified in the evidence archive table require both
content and receipt files before a backup can succeed. Restore and activation
revalidate tree coverage; activation does so before writing destination state.
Files/directories in these private trees restore as 0600/0700 and app service
ownership. Symlinks, hardlinks and special files are refused, never dereferenced.
Keep all replicas stopped and staging private throughout recovery.

Format-1 backups remain readable, with an explicit warning that evidence, trust
and GCP filesystem coverage is absent/unverified. Recover those dependencies
separately before relying on retained investigation/response records. Older
recovery scripts cannot read format 2: use the updated script to restore it.
Restoration does not approve an action, refresh an expired signature, modify
custody receipts or attest a target-side file; normal archive/signature checks
still apply after restart.

| Filesystem state | Recovery treatment |
|---|---|
| Active database; secret.key; ssh identities and rotation journals | Snapshot/dump and original key/SSH state retained; enrolled keys required |
| Evidence archive bytes, receipts and partial acquisition files | Retained exactly; verify restored archives through the existing status workflow |
| Vendor and YARA bundles, keyrings, staged replacement bytes | Retained exactly; normal signatures/expiry checks still apply |
| DATA_DIR/gcloud configuration, credentials and local CLI state | Retained privately; external credential/config paths need separate recovery |
| TLS directory; Caddy data/config | Retained, including uploaded keys, ACME configuration and local CA |
| database-active.json / database-target.json | Retained in staging for reference; not automatically activated at old paths/URLs |
| apt/ and rpm/ metadata/workspaces; locks; temporary requests | Reconstructible caches/runtime state, excluded; rebuild metadata and regenerate unexecuted plans |
| Compose/.env, external MySQL CA/client files, external GCP/IdP/restic credentials | Explicit external dependency; recover/remount through infrastructure procedures |
| Target-side evidence/quarantine, agent spools, external DB server/storage | Separate target/infrastructure recovery; controller backup does not cover them |

For remote MySQL connections set MYSQL_SSL_CA; verification is mandatory. Store the restic password separately from the repository and test recovery credentials.

Compose stores state in named volumes: `<project>_app-data`, `<project>_tls-config`, `<project>_caddy-data` and `<project>_caddy-config` (`<project>` is the Compose project name, by default the deployment directory name). Locate each host path with `docker volume inspect <project>_app-data --format '{{ .Mountpoint }}'`; they live under `/var/lib/docker/volumes/<name>/_data`, which is readable only by root, so run the script with `sudo` (using the venv interpreter). The `/volumes/...` paths below are placeholders for those mountpoints.

```bash
export RESTIC_REPOSITORY='sftp:backup-host:/srv/backups/mrpatchy'
export RESTIC_PASSWORD_FILE='/secure/restic-password'
# For MySQL also set DATABASE_URL and, for non-local DB hosts, MYSQL_SSL_CA.
python scripts/recovery.py backup --app-stopped \
  --data /volumes/app-data --tls /volumes/tls-config \
  --caddy-data /volumes/caddy-data --caddy-config /volumes/caddy-config
python scripts/recovery.py check
python scripts/recovery.py snapshots
python scripts/recovery.py restore --snapshot latest --destination /empty/recovery-staging
python scripts/recovery.py activate --app-stopped --bundle /empty/recovery-staging/bundle \
  --data /empty/app-data --tls /empty/tls-config \
  --caddy-data /empty/caddy-data --caddy-config /empty/caddy-config
```

Backup refuses to run while any app or worker replica still holds the shared lock on `<data>/database-maintenance.lock`, so `--app-stopped` is verified rather than trusted. After each backup it runs a plain `restic check` (repository structure and index); `python scripts/recovery.py check` performs the full `restic check --read-data`, which downloads every pack. Schedule that full check periodically (for example weekly or monthly) and apply a retention policy yourself with `restic forget --keep-daily 7 --keep-weekly 4 --keep-monthly 12 --prune`; the script never deletes snapshots.

### Scheduled verification receipts

`check` and `restore` can write a version-2 drill receipt that **Settings → Backup & recovery** readiness accepts unchanged through `POST /api/recovery/receipts`. The script only writes a local file. It never stops services, activates a restore or contacts the controller; uploading the receipt stays a separate administrator action.

1. Record the **backup** receipt as an administrator. Use the full 64-character `id` from `restic snapshots --json latest` (same `RESTIC_*` environment) as the archive SHA-256 (restic content-addresses snapshots by SHA-256). List the components the backup must cover in the declared scope, using the names a restore receipt verifies: `database`, `secret-key`, `ssh`, `tls`, `caddy-data`, `caddy-config`, `evidence-archive`, `vendor-packages`, `yara-rules`, `gcloud`. Note the receipt ID that the readiness page or API returns.
2. Pass the same chain identities to each drill, with the parent receipt ID. `--archive-sha256` selects the snapshot, so `--snapshot` is omitted. `--key-verified-at` takes epoch seconds or an ISO 8601 time with a timezone, and `--adapter` is always `restic` (any other value is refused, because the script only runs restic). Record the backup receipt with adapter `restic` too.

```bash
BINDING="--environment isolated-dr --backup-id nightly-2026-12-01 \
  --archive-sha256 <64-hex snapshot ID> --database-id <database ID> --trust-id <trust ID> \
  --key-fingerprint <64-hex key fingerprint> --key-verified-at 2026-12-01T09:00:00Z"
python scripts/recovery.py check --receipt /secure/receipts/check-$(date +%F).json \
  --parent-id <backup receipt ID> $BINDING
python scripts/recovery.py restore --destination /empty/recovery-staging \
  --receipt /secure/receipts/restore-$(date +%F).json --parent-id <check receipt ID> $BINDING
```

- The `check` receipt is an `archive_verification` stage. It succeeds only when the bound snapshot exists and the full `restic check --read-data` passes; it verifies `repository-read-data`.
- The `restore` receipt is an `isolated_restore` stage. Restore goes only into the empty staging destination. It runs the same read-only bundle validation that activation runs before writing: manifest and durable-state hashes, SQLite integrity, verified evidence archives, SSH keys for enrolled servers, and the TLS and Caddy trees. It lists each verified component. Durable state absent at backup, a legacy format-1 bundle and an unloaded MySQL dump are recorded as gaps, so the stage remains incomplete even when the command succeeds. Keep every reported gap in the receipt. A check or restore with missing components cannot establish readiness.
- A failed drill writes a **failed** receipt with a short reason (an exit status or the script's own message, never command output) and exits with status 1. Invalid chain identities are refused before any restic work, and no receipt is written.
- Receipts are created with mode 0600 and never replace an existing file. They hold only the chain identities above, timestamps, component names and gaps: no key material, passwords, repository credentials or database URLs.

### Keeping drill evidence current

For a daily backup cycle, reserve a daily verification window on a separate,
authorized drill host. A weekly run leaves periods without current evidence.
Use a scheduler to remind the operator or start an explicitly approved check.
Allow time for the full repository read. Avoid overlapping runs and use a
fresh receipt filename and an empty, isolated staging directory per attempt.

1. Confirm the backup ID and key verification time. Upload the backup receipt
   as an administrator. The backup and the archive check each expire after
   48 hours from completion.
2. Run the archive check and upload its receipt, including any failure. Use
   the new check ID for the isolated restore. A newer backup or check breaks
   the previous parent chain even when the old drill is recent.
3. After approval, restore into staging and upload the result. Keep production
   services and destinations separate. Check the application in isolation
   and record the result against the restore ID. Record boot evidence separately
   when available. Remove staging data under the site's retention procedure.
4. Review **Settings → Backup & recovery**. Restore, application, optional
   boot and key verification evidence each have a 35-day limit. Readiness
   expires at the earliest required deadline. The API returns that instant
   as epoch seconds in `expires_at`, or null while blocked. Reload to check
   for new receipts. A failed attempt or a gap wins a tie with a successful
   receipt. Record a later complete attempt after resolving the problem.

The script never starts an application or records its recovery. A MySQL dump
still needs a separate isolated import and verification. A successful file
restore alone leaves that drill incomplete.

Backup opens an existing SQLite source read-only and checks integrity plus core application tables. Restore repeats those checks; activation validates bundle files/directories before destination mutation. Restore verifies restic content and SQLite integrity; activation refuses nonempty volume destinations and nonempty MySQL databases. When run as root it sets app/TLS ownership to UID 10001 (override with --uid). To recreate the deployment, create fresh named volumes (`docker volume create <project>_app-data`, and likewise for the TLS and Caddy volumes) or reuse empty ones, point `--data`, `--tls`, `--caddy-data` and `--caddy-config` at their mountpoints for `activate`, restore `.env`/`compose.yaml`, then run `docker compose up -d` with the same project name. Verify login, host-key pinning, TLS and a disposable target before resuming patching. DNS, firewall, Compose/.env secrets, restic credentials and MySQL server provisioning must be recovered through your infrastructure procedures.

## Validation boundaries

Automated tests cover protocol/policy behavior, key rotation over real SSH, cross-process locking, SQL compatibility, UI smoke checks and an encrypted restic backup/restore drill. The restic drill uses a local repository transport fixture; real off-host connectivity depends on your configured provider.

Actual IdP federation, SMTP delivery, BPF kernel attachment, hardware reboot and bootable filesystem rollback require acceptance tests in your environment. Unit mocks and container service stubs are not reported as proof of those conditions.

References:
- https://docs.authlib.org/en/latest/oauth2/client/web/
- https://bpftrace.org/tutorial-one-liners
