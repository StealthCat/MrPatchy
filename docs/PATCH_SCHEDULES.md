# Patch schedules

## Change freezes and annual holidays

Use **Change freezes** for an absolute interval and **Annual holiday calendar** for recurring local dates. Add entries to the appropriate list, review the affected servers, then save that list. The two lists use separate revisions. Reload after a concurrent edit. Each freeze includes its start and excludes its end. Holidays begin at the first instant of the local date in the chosen IANA timezone and end at the first instant after the last day. A repeated midnight starts at its first occurrence. A missing midnight moves to the first available time that day. February 29 cannot be an annual start.

Select individual servers or use a tag, site, environment or owner group to populate a fixed selection of up to 500 servers. Group choices use the metadata loaded with the page. Review the names before saving. Retagging and new enrollment do not automatically change that selection. Removing the last server ends the scoped entry. To cover the fleet including future enrollments, leave the UI selection empty. For the holiday API omit `server_ids` for fleet scope. An explicit empty holiday list of server IDs is rejected.

## Emergency exceptions

Under **Change freezes → Emergency exceptions**, select one active freeze, one managed server, and one operation. Give a reason and duration in minutes. The deadline starts at request time and is capped at the earlier of 24 hours and the freeze end. A different administrator must approve with a review note. Refresh reviews to see changes by another administrator. Administrators can revoke pending or approved requests. Changing the freeze list or holiday calendar invalidates all exceptions.

Approval removes only the named freeze for all matching work, including queued, scheduled and urgent jobs. Overlapping freezes require separate approvals. Maintenance windows and other approvals still apply. The worker checks before claiming work and again before submitting the first change. Revocation cannot recall submitted work or interrupt recovery. Audit history retains requests, decisions, revocations, calendar invalidations and job references after ended reviews leave the panel.

## Check eligibility

On a saved schedule, choose **Check eligibility** and select a server. The preview follows management status, response holds, change freezes including holidays, and the server maintenance window in that order. Urgent bypass applies only to the last rule. Times use your browser timezone. Recurrences use the schedule timezone and server maintenance windows use UTC. A host timezone is unnecessary.

The regular opening is the first instant in the next 62 days when a recurring start window and the server rules overlap, including a window already in progress. For paused schedules it assumes activation. A response hold or disabled server has no predictable clearing time. Each trigger also shows its server rules right now, independent of the recurrence. Matching updates reflect the current inventory, priority, urgent delay, package holds and enforced deferrals. The preview cannot guarantee that a job will start or issue an approval. Repository freshness, actual queued work, prior runs, telemetry and recovery checks still govern execution.

## Package deferrals

Under **Patch schedules → Package deferrals**, administrators can record a reason, package name, optional exact candidate version, servers and expiry. Leaving the server selection empty covers the fleet. Existing installations start in recording mode. Review saved records before choosing **Enable enforcement**. Both enabling and disabling require confirmation and a current revision, and record the administrator in the audit log.

When enabled, regular and urgent selections omit active matches. Critical updates require another administrator to review the deferral first. Extending an expiry clears that review. A revoked, expired, invalid or superseded record has no effect. At the expiry instant normal rules resume, including holds, approvals, incident restrictions, freezes and windows.

Manual requests and queued patches are checked as whole selections. If a deferral applies at worker validation after the inventory refresh, review the rejected selection and submit again. Disabling enforcement preserves saved records. No setting recalls work already dispatched. The rule covers explicit patch selections only. Package managers may still change dependencies, and repair and release upgrades are separate operations. Use a native package hold when a version must remain installed throughout those operations.

## Configure a schedule

Administrators use the dedicated **Patch schedules** menu. New schedules are paused by default. Choose a name, all configured servers or selected servers, daily/weekly/monthly recurrence, IANA timezone, local start time, start-window length (15–1,440 minutes), and regular patch priorities. All-server scope explicitly includes future enrollments. Selected-server scope stays fixed.

Approve future unattended installations before enabling, then review the scope, timing, priority overrides and recovery permissions. Saving a change increments the policy revision, cancels queued work for the previous revision, and starts future recurring occurrences. Running package operations may finish. Pause stops both recurring and urgency rules; delete retains run history. Stale editors cannot overwrite newer policy revisions. At most 100 schedules may be configured.

The common approved reboot/rollback choices must match each target's existing recovery policy. The editor shows mismatches and execution blocks them. Use separate schedules for servers with different policies, or deliberately change target policies under **Account → Operations → SSO, SMTP & target policies**. Selecting rollback does not create snapshot support; the existing tested recovery adapter is still required. Newly enrolled hosts have to satisfy the same checks.

## Server settings conflicts

The warning above the calendar identifies enabled schedules and affected
servers. Compare automatic reboot and snapshot rollback permissions with
the values approved on the schedule. The calendar also warns when no regular
start window in the next 62 days overlaps the server's maintenance windows.
Select a server to open Maintenance, or review and edit the schedule.

The worker checks these settings independently and keeps one active in-app
warning per affected schedule for administrators. An unchanged conflict
does not repeat. Fixing the conflict or pausing the schedule clears the
warning. Disabled and deleted servers are excluded. Temporary holds and
previous run outcomes are tracked separately. Every dispatch still passes
through the existing eligibility checks.

## Calendar and time semantics

The month calendar shows future recurring start windows and recorded regular/urgent runs. Select a day or **Day · hourly** to inspect hourly windows; each hour includes overlapping events. The browser timezone is displayed above the calendar, while schedule labels preserve the configured timezone. Windows indicate when installation may start, not predicted patch duration. Jobs can finish afterward. Actual queue availability, target health and server maintenance windows may delay or prevent a run.

Recurrences follow the schedule's IANA wall clock. Nonexistent spring-forward times are skipped; repeated fall-back times run once, at the first occurrence. A monthly day absent from a month (for example, February 31) is skipped. Hourly display preserves repeated and missing local hours. Docker includes tzdata for timezone rules.

The first recurring start must be after the last policy save. A worker restart can resume an occurrence only while its start window is still open; there is no backlog of missed occurrences to execute later. Expired queued installations are cancelled and recorded as skipped. Existing per-server maintenance windows remain defined in UTC and further restrict regular schedules.

## High and critical out-of-cycle rules

Each priority has independent enablement, a delay in minutes from the update's first central discovery (0–43,200), and an explicit permission to bypass server maintenance windows. Neither is enabled by default. Out-of-cycle rules are independent of regular priorities: a normal-only regular schedule can still handle critical fixes immediately. They apply only to matching eligible packages, although APT may need dependency changes under the existing no-removal policy.

The scheduler evaluates every 30 seconds, but it cannot discover updates faster than repository checks. The default repository check interval is 60 minutes. A zero-minute urgent delay means the next scheduler opportunity after discovery and safety checks, not immediate awareness of an upstream publication. Superseding versions retain the first-discovery deadline while an update remains outstanding.

An urgency run gets the same start-window length as the regular schedule, measured from when that urgent run is created. Without the explicit bypass, it waits for the server's maintenance window and is skipped if none opens in time. Urgent events appear on the calendar only once updates have triggered a run; they are not predicted future vulnerabilities.

Each unchanged eligible urgent package/version/discovery-time batch is attempted once per approved schedule revision. Failed, cancelled or blocked urgent batches are not requeued. A batch whose start window expired before a patch job was queued is attempted again only once the server is online with fresh telemetry, has no integrity findings, change freeze, closed maintenance window, operation or response hold, and has no other queued or running work. Investigate Activity, then patch manually or review and save the schedule to authorize a new attempt. A changed eligible batch can create a new run. Regular patching has a new opportunity at its next recurrence.

## Execution and safety

The scheduling leader creates durable runs under a cross-process database/filesystem coordination lock. Stable run identities and atomic run/job writes prevent duplicate occurrences across worker restarts or competing workers. Existing worker host locks serialize installations; overlapping schedules wait for already queued target work. This is regular package maintenance, not a staged canary rollout and not a distribution release upgrade.

A run requires an enrolled, online target with telemetry within 120 seconds, no integrity findings, a pinned SSH fingerprint and inventory. Running/recovery-required target operations and existing queued mutations defer it. It requests a fresh central signed repository resolution before selecting candidate versions; a failed refresh never authorizes installation. Packages that are held, not fully installed or without an update are excluded. More than 500 selected updates block the run for reviewed manual batches.

Immediately before execution, authorization, the start deadline, health and applicable windows are checked again. The executor collects inventory, revalidates exact candidate versions and scheduled priority eligibility, enforces unchanged recovery behavior and checks post-patch service health. Repository and target signature/identity controls are unchanged. Package maintainer scripts may restart services even when automatic reboot is off.

Interrupted package transactions are never automatically replayed. Existing recovery quarantine and Activity reconciliation apply. Recent scheduled failures, blocks and expired windows create a host alert, delivered only through already enabled notification settings. Run history includes waiting reasons and results; full job output and manual cancellation/reconciliation are in **Activity**. The main view shows the latest 100 runs; calendar queries are limited to 62 days and 10,000 recorded runs per response. Runs are retained in the database for audit/deduplication.

## API and validation

Administrator authorization is required for all `/api/schedules` endpoints; writes require CSRF. `GET /api/schedules` returns policies, current host recovery policies and recent runs. `POST /api/schedules` creates, `PUT /api/schedules/{id}` updates with the current revision, and `DELETE /api/schedules/{id}` requires that revision. Enabling requires `approved: true`. `GET /api/schedules/calendar?start=EPOCH&end=EPOCH` returns calendar events without issuing jobs. These settings and run tables are created during normal database initialization and included in database backups.

Tests cover timezones and DST, monthly/weekly recurrence, all/selected scope, deduplication across workers, expired windows, disabled/revised policies, held/broken packages, offline/stale/integrity/quarantined targets, recovery-policy mismatches, urgency delays and overrides, refresh failures, exact-version execution and post-patch health. Browser tests exercise creation, approval, persistence, pause/delete and desktop/mobile month/hour views. Live production patch outcomes still depend on the target packages, repository reachability and recovery adapters.

![Hourly patch windows](screenshots/patch-hourly.jpg)

![Schedule and out-of-cycle policy editor](screenshots/patch-schedule-editor.jpg)
