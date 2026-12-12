# Patch readiness and restore checks

Administrators can open **Patch schedules → Patch readiness**. Refresh the
panel to recheck current state. A page contains 50 active servers. No preview,
score or notification changes approval, starts SSH work or retries a patch.

- The displayed blockers cover ordinary recurring work. An urgent rule may
  bypass the server window, but freezes and recovery holds still apply.
  Queued advisory plans waiting for a retry time or AI access no longer delay
  patches. Running work and interrupted operations still block them.
- Before saving, review overlapping regular windows for the next 62 days,
  shared servers, recurring maintenance gaps, change freezes and current work.
  The preview cannot predict future queue contents or future urgent batches.
- Missed start windows generate an administrator bell item per server and run.
  Open Patch schedules to review the result and Activity for job output.
- The timing estimate is the median of up to 20 completed patches on this
  server since instrumentation began. It includes preflight and recovery time.
  An overrun warning compares it with time left in the current regular server
  window. The scheduler continues to enforce start deadlines only.
- Fleet samples retain 30 UTC days, updated hourly while the leader is running.
  The fixed counts use critical updates older than 24 hours and high updates
  older than seven days, including held updates. Unknown ages are separate.
  Compliant server counts follow configured priority deadlines and freshness.
  Stale inventory cannot establish compliance.
- Queue age includes deferred work. Throughput counts completion audit entries
  over the last hour. Database latency is one local SELECT round trip and
  scheduler time is sampled every five minutes after a successful tick.
- Expand the recovery score to see the four equally weighted observations.
  Adapter confirmation comes from the existing policy save check. A successful
  protected rollback-enabled transaction establishes historical snapshot
  creation. Only verified original state counts for a rollback. Observations
  expire after 30 days. A score cannot establish that a snapshot still exists.
  Controller drill evidence is reported separately.

## Weekly isolated restore check

Install only on an isolated verification machine with enough temporary space
for the decrypted bundle and a second database copy. Use a dedicated
unprivileged account named mrpatchy-drill, a checkout at /opt/mrpatchy, its
.venv with the runtime requirements, and restic. For MySQL install matching
MySQL server and client binaries on the drill machine. The script starts a
disposable socket-only instance with scheduled events disabled and no client
defaults. It never connects to the deployment database or activates the bundle.

Set BACKUP_HOST to the exact producing hostname in restic. Supply
RESTIC_REPOSITORY and RESTIC_PASSWORD_FILE plus the required off-host backend
credentials through a root-owned mode 0600 /etc/mrpatchy/verify.env. The
password file must be readable by the service account outside /home and /tmp.
Use a dedicated repository credential. Do not supply live database credentials.
From the checkout, install and test the units with administrator privileges.

```sh
install -m 0644 deploy/systemd/mrpatchy-verify.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl start mrpatchy-verify.service
journalctl -u mrpatchy-verify.service -n 20
systemctl enable --now mrpatchy-verify.timer
```

The timer runs on Sundays at 04:00 UTC with up to 30 minutes of jitter. The
newest matching mrpatchy-tagged snapshot must be no older than 48 hours.
Missing or stale snapshots, invalid bundles and failed database loads exit
nonzero. Review any reported gaps for optional state. Connect failed units to
your monitoring. Temporary files are removed after the drill. This check does
not submit operator attestations or replace an application recovery exercise.
