# Mr Patchy

[Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md). Source changes do not imply a published Docker image.

**Patch management, release upgrades and security monitoring for your Linux fleet.**

Mr Patchy is a self-hosted, Dockerized control center for Ubuntu, Debian, Raspberry Pi OS, Fedora and modern DNF/Yum-based RPM systems. Manage packages and repositories over SSH, plan AI-assisted release upgrades with one go/no-go approval, monitor system integrity and process behavior, and coordinate patching, alerts and recovery across your fleet.

![Fleet overview with illustrative documentation data](docs/screenshots/overview.jpg)

Meet **Mr Patchy**, the slightly wild raccoon in patched overalls keeping you company throughout the workspace. The glass interface brings consistent controls, readable status cards, responsive navigation, and guided enrollment to every part of fleet care. [UI design and component guide](docs/UI_DESIGN.md).

[Sign-in preview](docs/screenshots/login.jpg) · [Mobile workspace](docs/screenshots/mobile.jpg) · [Settings](docs/screenshots/settings.jpg) · [AI settings](docs/screenshots/ai-settings.jpg)

## License

**Free for personal, noncommercial use and for nonprofits and local governments
running their own systems. Commercial use and other organizational use require a
separate paid license before deployment.**

See [LICENSE](LICENSE) for the full Mr Patchy Personal and Commercial License v1.1
and [COMMERCIAL.md](COMMERCIAL.md) for examples and commercial-license requests.
Pricing and scope are agreed in writing with Robert Cronin through the
[official project](https://github.com/StealthCat/MrPatchy/issues).

This is source-available software with commercial-use restrictions. Third-party
licenses and earlier valid license grants remain unchanged. New contributions
follow [CONTRIBUTING.md](CONTRIBUTING.md).

## Features

| Area | Capabilities |
|---|---|
| Workspace | Dedicated server pages with tabbed overview, packages, patching timeline, investigations, AI activity, history, repositories and maintenance; glass panels, mascot-guided onboarding, modular UI components, responsive desktop/mobile layouts, keyboard focus and reduced-motion support |
| [Asset groups](docs/ASSET_GROUPS.md) | Administrators can review and save static and rule groups and inspect inherited policies and conflicts. Existing role grants and queued jobs stay unchanged. |
| Server asset details | Overview shows validated tags, site, owner, environment and criticality to existing roles; administrators edit active-server metadata in an audited, conflict-aware dialog with keyboard-focus restoration; descriptive only |
| SSH configuration posture | System & collector shows six read-only global SSH daemon checks with measured and expected values, freshness and guidance; scans the standard sshd config and includes for checked Match overrides, failing on unsafe overrides and withholding passing rules when coverage is incomplete; Match criteria and alternate sshd config paths are not evaluated; refresh does not change target settings |
| Enrollment | Three-step endpoint → offline preparation → SSH completion; downloadable per-server Bash installer; expiring curl links; independent installation verification |
| Package management | Installed/held/broken inventory, select-all reviewed batches, explained AI importance scores, expected start times, per-package change history, exact-version updates, APT dependency simulation, RPM target-side resolution, repair and priority policies |
| Package patch deferrals | Administrators manage scoped, expiring deferrals on Patch schedules. Enforcement is opt-in. Critical updates require independent review to defer. Dependencies can still change. See [Patch schedules](docs/PATCH_SCHEDULES.md) (#340). |
| Repositories | Central native APT/DNF verification; `.list`, Deb822 `.sources` and RPM `.repo`; signing keys, scoped credentials, private CAs, proxies, pinning and mirror mappings |
| Distribution upgrades | Report-only Debian availability and read-only Ubuntu release-offer checks with a fleet-overview summary, server-list filter, server-page notice with a planning action and admin-only alerts; reviewed Ubuntu and Debian release plans that carry pending updates and a pending reboot as reviewed steps, AI configuration diffs, one go/no-go approval, detached execution and verified recovery |
| Endpoint transport capabilities | Read-only metadata maps all dispatched bridge actions to categories, conservative host-mutation flags, descriptive payload classes and explicit SSH/AWS SSM/GCP/Azure support; SSH is the only implemented transport, and the catalog does not authorize dispatch |
| Firmware inventory | Administrators can compare a fresh saved device with version policies or [check a fleet page](docs/checkpoints/400.md#saved-policy-checks-by-page). [Search history](docs/checkpoints/400.md#search-retained-observations) by device or version. On the live firmware page, expand **Host security** to read fwupd security attributes. This optional check requires an updated target helper and makes no repairs. [BIOS and UEFI settings](docs/checkpoints/401.md#inspect-bios-and-uefi-settings) are available on demand where supported. The [advisory view](docs/checkpoints/401.md#assess-firmware-advisories) compares verified release references with the active firmware branch. Administrators can [approve a baseline](docs/checkpoints/401.md#approve-and-compare-host-security) after review. Reads alone save no baseline. [Time-limited exceptions](docs/checkpoints/401.md#review-a-failed-measurement) require another administrator’s approval and leave failed readings visible. |
| Firmware policy | Administrators manage audited, revision-checked fleet, device-class and per-server policy layers and preview inheritance/conflicts through the admin API. Explicit unattended settings are stored but do not schedule, dispatch or authorize firmware operations. Campaigns, UI, alerts and compliance integration remain in #400 |
| Saved rollout ring definitions | Administrators manage reusable definitions in Settings or through the operations API. Viewers and operators have read access through the API. |
| Safe patch operations | Maintenance windows, staged/canary rollouts, reviewed loopback application probes that gate rollout stages, reviewed reboot/rollback policies, post-reboot health retries, durable recovery states and interrupted-host quarantine |
| Patch preflight | Read-only agent telemetry warns about low space and inodes on separate `/boot`, `/boot/efi` and `/var` file systems alongside existing root, memory and clock warnings; older agents show these mounts as not checked. Warnings are advisory and do not authorize or block installation. |
| Monitoring | 30-second process/connection sampling, five-minute integrity sweeps, network namespaces, script and mapped-library provenance, optional eBPF exec capture; read-only spool health with oldest queued observation age at agent report, fleet maximum age and freshness coverage, cumulative loss and capacity pressure; Fleet Overview labels warning/critical pressure counts with the effective thresholds (70%/90% by default), omitting percentages when the pair is unavailable or invalid |
| Investigations | Optional two-stage OpenAI triage, persistent redacted run logs, worker health/backoff diagnostics, live lease expiry with recovery and billing caveats, bounded manual retry, fixed read-only evidence checks, explicit known-good approvals and a saved-settings connection test; administrator page-spanning **Select all matching** for eligible completed investigations in the current fleet/server and All/Cached filter, adding up to 50 revision-bound items to the existing all-or-nothing fresh AI triage selection; excess matches are disclosed, and selection is read-only until submitted; selections drop when a returning row's verdict or revision changes, approval withdrawal and per-item audit; cached known-good verdicts receive a display-only mark and administrator source links (other roles see only the mark); administrators can retry up to 200 fleet investigations blocked by non-transient AI configuration failures in one audited batch, with normal scheduler admission controlling execution and no provider request at queue time |
| Fleet analysis | **Available patches** view of every pending package update across the fleet, opened from navigation or the Overview **Updates available** card, with server-side paging, search and server, priority, status and disabled-server filters; saved server queries (Servers → Saved queries) for OS, package, state, enabled and overdue updates, with paginated host/package evidence, query versions and freshness indicators (up to 100 hosts and 20 matching packages per host); read-only Patch compliance summary (Servers → Patch compliance) classifies enabled servers as compliant, overdue or unknown, shows the denominator and freshness window, and links fresh-evidence overdue-age buckets (0–7, 8–30, over 30 days) to matching server/package results; stale overdue servers remain unknown and are not included in age buckets; download a per-server compliance CSV (viewer and above, evaluated at download, capped at 10,000 servers with a truncation notice, and blank overdue counts for unknown servers) or download the same displayed aggregate snapshot as CSV with evaluation, freshness and deadline metadata; CSV text is escaped and formula-like values are neutralized; The viewer-only read API `GET /api/python-dependency-coverage` reports fleet-wide complete, partial, stale, unavailable and uncollected evidence from stored host reports; missing evidence stays unknown and no probe or write occurs. No fleet UI yet; host and package exports remain out of scope; the viewer-only read API `GET /api/python-packages?name=<name>[&version=<version>]` searches stored host reports for package matches. Missing or unverified evidence remains unknown, and stale evidence is labelled; no probe or write occurs. API-only; collection evidence is not enriched with advisory matching or a max-age coverage rule |
| Identity | Local administrator password-reset script, dedicated Users page, named administrator/operator/viewer accounts, self-service passwords, administrator-assisted MFA recovery, TOTP MFA, session revocation, OIDC SSO with manageable explicit issuer/subject bindings, verified SSH-key rotation |
| Service credentials | Named tokens have bounded expiry, hashed secrets and audited viewer reads. Administrators can restrict server visibility and grant repository refresh on selected servers. No patch, approval or browser-cookie authority. |
| Notifications | Persistent authenticated-shell bell with permission-filtered unread severity and an eight-item recent panel; deep-linkable retained-history center with bounded pagination and unread, dismissed, severity, source and server filters; resolved history is pruned after configured history retention while active events are kept; durable signed-in arrival cursor for newly committed visible revisions; exact-revision per-user read/dismiss state; monitoring and recovery-required alerts with acknowledgements/retries; admin-only, attention-only telemetry-loss notices after a configurable threshold (default 15 minutes, Settings → Patch policy) of scheduler-leader observation, resolving on recovery, disable or deletion (a paused leader can briefly over-report on resume); fixed-text admin-only resource-attention notices when fresh enrolled-agent telemetry reports free disk space, inodes or memory at or below a configurable available percentage (default 10%, whole percent 1–50, Settings → Patch policy, audited) or an unsynchronized kernel clock (capacity notices clear only 5 points above that threshold, 15% by default; stale or unknown telemetry does not clear active notices; advisory only, no response authorization); verified-TLS SMTP or HTTPS webhook delivery |
| Deployment and recovery | SQLite or MySQL, coordinated worker replicas, Caddy HTTPS, certificate upload/custom ACME, encrypted restic backup and staged restore |

[Quick start](#quick-start) · [Enrollment](#enroll-a-server-in-three-steps) · [Release upgrades](#distribution-release-upgrades) · [Recovery](#workers-databases-and-backups) · [Documentation](#documentation)

## Server workspaces

Verified Python inventories retain changes from the previous verified collection.
Fleet PyPI exposure reports use stored scans. Missing scans leave coverage unknown.
Administrators can attach ticket and recovery links to an incident case.
Links are references only. Adding a link does not perform a recovery action.

Under **Servers**, saved queries can filter on owner, site, environment and criticality. Administrators can filter by [asset group and recorded SHA-256](docs/ASSET_GROUPS.md#saved-fleet-queries) and export a current page of evidence as JSON.
In **Fleet firmware**, administrators can [review version and reboot rules](docs/checkpoints/400.md#firmware-policy-editor) or [check policy and download the current page](docs/checkpoints/400.md#saved-policy-checks-by-page) as JSON. Each page covers up to 20 active servers and lists coverage gaps.
In **Overview → OS support**, group the migration queue by release, owner, site or criticality.
A supported Fedora upgrade path alone does not confirm an upgrade offer.
On each server, **OS lifecycle** shows the reported upgrade destination and whether Ubuntu has confirmed an offer. Administrators can review the plan before making changes. For Raspberry Pi OS, follow the links to the OS report and image upgrade guide.
Patch warnings link to the affected server's patching timeline and packages. Administrators can open **Agent health** directly from a verification warning.
When an active server needs a reboot, administrators can review [device health](docs/checkpoints/342.md#pending-reboot-review) in **Pending reboot**. Check any warnings and missing readings before scheduling a restart.
Open a server’s **System** section to see stored Python dependency evidence and coverage gaps.

Overview summary cards reflow to the available content width. Decorative imagery stays clear of text and actions, and multi-line link buttons retain a complete border on narrow screens.

The 30-second Fleet Overview and Servers background refresh keeps the current view visible while it fetches, preserves scroll position and keyboard focus, and reuses the existing DOM when the rendered result is unchanged. An open details panel defers that background refresh; manual refresh, navigation and Retry still show their normal loading state.

The Server Overview shows its navigation immediately and loads summary, spool health and file assessments independently. Each panel has a 30-second read timeout and its own retry; a quiet refresh keeps completed panels visible and ignores older responses. The File status routes support keyboard entry while data is loading, and frontend assets are revalidated as a matched release.

Under **Servers → a server → System**, the page lists Docker and Podman containers collected read-only during inventory refresh, showing running or stopped state, image digest versus movable tag, runtime access and coverage gaps. A failed or older collection leaves the latest verified report intact and displays the collection outcome separately. Viewers can read the same stored report at `GET /api/hosts/{host_id}/workloads`; fleet coverage is available at `GET /api/workload-coverage` and summarizes stored evidence for every readable, enabled server, keeping missing or incomplete reports unknown. Both routes make no remote call. Overview › Monitoring also displays stored container-workload and Python dependency coverage for readable enabled servers, with incomplete servers shown as unknown rather than counted as empty. Root Docker and Podman stores are covered, while rootless per-user stores, image contents and agent-pushed inventory refreshes are outside this slice.

Host Python environments under `/usr/lib`, `/usr/lib64` and `/usr/local/lib` are inventoried read-only after each successful inventory refresh. Authenticated viewers can read the stored report through `GET /api/hosts/{host_id}/python-dependencies` without another target call. Coverage excludes virtualenvs, user-site and container environments; package versions are metadata, not verified file contents, and inventory collection itself does not perform advisory matching.

Administrators can view the stored OSV PyPI advisory scan on **Servers → a server → Patching** and request a fresh scan after explicit confirmation. Loading reads saved results only; a confirmed scan sends PyPI package names and versions to OSV.dev without contacting the server or changing packages. Stale or incomplete results are never presented as complete, and no match does not prove safety. Coverage excludes virtualenvs, user-site packages and containers; fleet views, npm/JAR matching and scheduled scans remain outside this slice.

Each server Overview shows validated tags, site, owner, environment and criticality to existing roles. Administrators can edit active-server details in an audited dialog; concurrent changes return a conflict while keeping unsaved input, and a successful save returns keyboard focus to the replacement edit button. Legacy records start empty, and disabled or deleted servers are read-only. These descriptive fields do not change groups, permissions, policies, schedules or operational actions.

**Settings → AI & models** includes a persistent, audited administrator control to pause new AI provider work across the workspace, including model discovery and connection tests. Requests already admitted may finish. Pausing preserves saved models, keys, budgets, queues and per-server settings; administrators can still edit configuration offline. Investigations → Shared AI start gates identifies this pause separately from saved AI-disabled settings and links back here; no scheduled end is implied.

Administrators can stage and activate feature-specific model overrides in AI settings. Activation is audited and checks the saved revision. Queued plans revalidate their selected route before sending a request.

**Unpriced models can exceed the daily spending cap.** When an administrator explicitly activates an override without a published rate, matching requests can proceed while the pricing catalog is healthy and the cap has room. Mr Patchy cannot reserve or report those costs. Choose a priced model if you need spending limits to cover every request.

Select **Available patches** in the navigation, or the **Updates available** card on **Overview**, to list every available package update across active servers without opening servers one at a time. The list pages on the server, with no per-server cap, and can be searched by package and filtered by server, priority and status. Each row shows the server (linked to its Packages tab), package and architecture, installed and candidate versions, priority, policy deadline, status (available, queued, held or not installable) and repository-check freshness. The unfiltered total matches the Overview count. Switch the scope to list retained candidates on disabled servers separately; deleted servers never appear. The view is read-only: installation is still reviewed and approved per server.

Security scan forms use cards, related evidence and pager actions have consistent spacing, and the File integrity startup-browser action appears below its baseline heading.

Under **Servers → a server → Security → Scheduled scanning**, administrators can inspect a read-only **Automatic AI plans** status for that server: the current policy state, open incidents awaiting an automatic attempt, queued/running plan status, latest automatic attempt, and applicable pacing. Shared AI start gates pace all plans. This view and fleet **Security** also show recorded shared holds and the latest eligibility time, reset-only recheck, or absence of a scheduled release. Failed or mode-mismatched timing reads remain unavailable while preserving the rest of the plan status. This timing is a page-load or refresh snapshot, not a promise that work will start: worker capacity, server readiness, plan-specific checks and call-specific budget quotes still apply. The server view reads at most 500 eligible incidents (and marks a larger backlog as truncated); it does not enqueue or approve plans, which remain manual-only. Fleet **Security** lists every server opted into automatic AI response proposals, with readiness, pending detections and pacing, from the administrator-only, read-only `GET /api/security/auto-plan-status`.

Startup → Files also lists individual Debian-family `at` jobs from hashed `/var/spool/cron/atjobs` files, showing the queue, scheduled time, owner and bounded, redacted commands, and `/etc/anacrontab` jobs with period, delay, identifier, scheduling settings and bounded, redacted commands. Older agents show “not reported.” Only valid `START_HOURS_RANGE` and `RANDOM_DELAY` values are stored; other environment assignments are counted, not stored. Comparisons remain metadata-only. The view does not evaluate whether atd or anacron runs, inspect referenced or run-parts scripts, read `/var/spool/anacron` timestamps or cover the RHEL-family `/var/spool/at` spool.

Startup → Files → Coverage also reports the running systemd PID 1 manager’s normalized release beside the installed `systemctl` release. It uses one bounded, read-only `systemctl show --property=Version --value` query after confirming `/run/systemd/system`; only the release number or a fixed `not booted`, `unavailable` or `unrecognized` status is retained, and a mismatch is called out until the manager re-executes or the host reboots. Older agents report that the value was not reported. This is version inventory only: it does not evaluate unit behavior or authorize actions.



Open **Servers → a server name** (or **Open server**) to see everything recorded for that server in one place. Separate tabs cover its overview, packages, patching timeline, investigations, AI activity with estimated costs, history, repositories and maintenance. Switch servers while keeping the same tab, or bookmark a server tab directly. Sensitive tabs and actions retain the existing role permissions.

Administrators can **Disable server** or **Delete server** from **Servers → Open server → Settings → Server management**, the server list, or the **Manage** dialog. These controls require an administrator account. If they are missing, update/rebuild the controller and verify that its administrator controls are present. Disable suspends polling, scheduled work and host AI requests, cancels queued operations and revokes enrollment links. Enable resumes future management; cancelled jobs do not restart. Delete requires the exact server name and a reason, removes local SSH/repository credentials and removes the entry from the managed fleet. **Servers → Deleted servers** retains read-only inventory, patching, AI, security and audit history. Running work and unresolved response/recovery holds must be reconciled before deletion. These controls leave the remote agent, account and services running; uninstall them separately through a trusted console if required. See [server lifecycle safeguards](docs/SECURITY_IMPLEMENTATION.md#server-management-lifecycle).

![Individual server overview with illustrative data](docs/screenshots/server-overview.jpg)

[Server tabs and permissions](docs/SERVER_WORKSPACES.md) · [Patching timeline preview](docs/screenshots/server-patching.jpg)

Interactive SSH checks and configuration requests return HTTP 409 promptly when lifecycle communication is busy; retry after the active operation finishes. Background jobs keep their operation-duration exclusion. Lock refusal stops before target contact, and failures after a remote mutation starts retain their existing recovery safeguards.

Sign-in verifies a password hash for unknown and disabled accounts as well as active accounts. Password hashing runs outside the global login lock; current identity/password and MFA are checked before session creation. The bounded throttle table evicts its oldest buckets instead of locking out all users when full. Address limits count attempts from the exact same address, so separate IPv6 addresses sharing a text prefix do not use up each other's limit.

Fleet **Investigations** shows 50 behaviors per page with Previous/Next controls. Each fleet or server view remembers its page across Refresh and navigation within the signed-in session; signing out clears that page state. On the fleet and per-server Investigations pages, use **Show → Cached known good** to list verdicts reused from the fleet known-good cache. Administrators can use **Select all matching** to add eligible rows from every page of the current fleet or server view and filter, up to the existing 50-item submission limit; excess matches are disclosed and rows that changed since the page loaded are left unselected.

Security → **Triage queue** lists unresolved pending and failed findings, plus medium-, high- and unknown-risk findings, across accessible servers. Filter by status before paging; each escaped link opens the exact finding on its server. The queue returns read-only summaries under existing viewer and host permissions, while Investigation history remains available. Page numbers can shift as the live queue changes.

## Quick start

Requirements: Linux with Docker Engine and Compose v2, SSH access to targets, and HTTP(S) access to their repositories. Configure Caddy's published interface/ports with `BIND_IP`, `HTTP_PORT` and `HTTPS_PORT`; keep the app and Caddy administration ports private. Compose trusts forwarded client addresses only from Caddy's dedicated control-network IP. If `172.30.254.0/24` overlaps your network, change `CONTROL_SUBNET`, `CADDY_CONTROL_IP` and `APP_CONTROL_IP` in `.env` before starting.

Production Python and Caddy base image references retain readable tags plus immutable
multi-platform index digests. Update tag/digest pairs together. The deployed Caddy
proxy is built from `deploy/Dockerfile.caddy`, which adds fixed OpenSSL packages from
Alpine's signed repositories to the pinned base, so fresh builds need access to those
mirrors. Regenerate existing controller layouts from `tools/configure_compose.py` to
pick up the proxy build. Review the refresh procedure in
[the security checkpoint](docs/SECURITY_IMPLEMENTATION.md). Production Python
packages install from `requirements.lock` with pip `--require-hashes`; regenerate
and review the lock and hashes when updating dependencies. APT and GCP CLI packages
and source-build inputs remain outside these locks.

The production Compose services drop all Linux capabilities and add back only
`CHOWN`, `SETUID` and `SETGID` for the app/worker entrypoints, or
`NET_BIND_SERVICE` and `DAC_READ_SEARCH` for Caddy. Custom Compose overrides that
rely on Docker's default capability set must explicitly add the capabilities they
need.

Those production `app`, `worker` and `caddy` services also cap the number of
processes at 1024 to bound fork exhaustion while leaving room for the configured
thread pools and subprocess work. Custom deployments that legitimately need more
than 1024 simultaneous processes per container must raise `pids_limit` explicitly;
this process limit does not make the container root filesystem read-only.

The same services cap memory by default at 2 GiB for `app`, 4 GiB for `worker`
and 512 MiB for `caddy`. Override those limits with
`MRPATCHY_APP_MEM_LIMIT`, `MRPATCHY_WORKER_MEM_LIMIT` and
`MRPATCHY_CADDY_MEM_LIMIT` when larger fleets or concurrent scan and AI workloads
need more headroom. Reaching a limit can OOM-kill the container process; the
production restart policy then starts it again, so size and monitor these limits
for the deployment rather than treating them as a readiness guarantee.

Under CPU contention, Compose gives `app` and `caddy` a higher relative CPU weight (`cpu_shares` 1024) than `worker` (`512`). These weights do not reserve cores. Optional hard ceilings are available through `MRPATCHY_APP_CPUS`, `MRPATCHY_WORKER_CPUS` and `MRPATCHY_CADDY_CPUS`; the default `0` leaves each service unlimited. Set a ceiling in CPU cores, and keep it within the host's available CPU count.

Production Compose also runs `app`, `worker` and `caddy` with read-only root
filesystems. The app can write only to its `/data` and `/tls` named volumes and
private `/tmp` tmpfs, the worker to `/data` and `/tmp`, and Caddy to `/data`,
`/config` and `/tmp`. Custom overrides or extensions that need another writable
path must mount an explicit volume or tmpfs there; do not disable the read-only
root merely to provide transient or application state.

The controller exposes unauthenticated `GET /healthz` for process liveness and a separate `GET /readyz` for load-balancer readiness. `GET /readyz` returns ready only after a read-only database round trip and verification that this release's mapped tables and columns exist; otherwise it returns HTTP 503 with a fixed reason (`database_unavailable`, `database_timeout` or `schema_incompatible`). It does not migrate, retry, write or audit. Callers wait at most two seconds, and one daemon probe is shared while in flight so stalled database I/O cannot delay controller shutdown. Successful schema checks are reused for up to 60 seconds, while the database round trip still runs on each probe. This is a readiness signal only: the existing Compose healthcheck is unchanged, and it does not check durable artifacts, wire Caddy health checks or establish controller fencing/roles.

The Compose `worker` service publishes a Docker health status from a liveness file
on its private `/tmp` tmpfs. The worker refreshes that file only after a successful
registry heartbeat; a missing timestamp, one more than 60 seconds old, or one
implausibly in the future fails the health command. The check reports a stalled or
disconnected worker but does not grant new response authority, prove application
readiness, or make Docker Compose restart an unhealthy container automatically.

```bash
git clone https://github.com/StealthCat/MrPatchy.git
cd MrPatchy
cp .env.example .env
# Edit ADMIN_PASSWORD, DOMAIN and PUBLIC_URL before starting.
docker compose up -d --build
```

Open `https://YOUR_DOMAIN`. Sign in as **admin** using your initial `ADMIN_PASSWORD` (at least 12 characters). The database stores the password hash; changing `.env` afterward does not reset the account.

The initial certificate uses Caddy's local CA. Trust its public root certificate on your administrator device before signing in:

```bash
docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./mrpatchy-local-ca.crt
```

In **Settings → HTTPS & certificates → Configure HTTPS**, configure independent **Internal** and **External / public** profiles. Each supports an uploaded certificate/key, Let's Encrypt or a custom ACME directory (with optional CA bundle, account email and EAB), or Caddy's built-in CA. Profiles use different hostnames on the same HTTPS listener. Existing generated single-site configurations migrate to the Internal profile with their certificate material preserved.

For example, bind only your server's LAN address using alternate host ports:

```dotenv
BIND_IP=192.168.1.20
HTTP_PORT=8080
HTTPS_PORT=8443
DOMAIN=patchy.home.example.com
PUBLIC_URL=https://patchy.home.example.com:8443
```

Run `docker compose up -d --build` after changing bindings. Optional `HTTP_BIND_IP` and `HTTPS_BIND_IP` override the shared address; HTTPS TCP and HTTP/3 UDP use the same address/port. HTTP redirects follow `HTTPS_PORT`, including after a container recreation. A profile's browser-facing port override handles routers that expose a different external port.

For dual CAs, use a private ACME server for `patchy.home.example.com` and Let's Encrypt for `patchy.example.com`. Both DNS names reach the same listener; TLS selects the appropriate certificate by hostname. **Internal is a certificate profile, not an access-control boundary**—use network controls if one name must be LAN-only. Public ACME HTTP-01/TLS-ALPN-01 validation still requires external TCP 80/443 forwarded to Caddy, even when Docker publishes 8080/8443. Wildcard issuance/DNS-01 is not included. Keep `PUBLIC_URL` aligned with the default enrollment/SSO address; curl enrollment can also use either enabled HTTPS profile. See [Docker bindings and dual TLS](docs/DOCKER_TLS.md) for setup, migration and recovery.


### Custom app and worker layouts

Use the menu-driven configurator to generate standalone Compose YAML for apps +
workers, apps only or workers only, with 1–16 containers per selected role:

```bash
python -m pip install -r requirements-configure.txt
python tools/configure_compose.py
docker compose --env-file .env -f compose.custom.yaml config --quiet
docker compose --env-file .env -f compose.custom.yaml up --build -d --wait
```

The menu configures build/GCP/image options, project and shared storage, database
requirements, ports/network, worker concurrency and IDs, and memory. Preview before
saving; replacing an existing output requires confirmation and keeps a `.bak`.
Use the generated file by itself, not as an overlay on `compose.yaml`. Its default
`mrpatchy-custom` project has separate volumes from an existing installation.

Worker-only layouts require an existing controller data volume on the same Docker
host, matching source version and database selection. App-only layouts need
separate workers for background jobs. Multiple apps share local state and a DNS
endpoint with ordered initial startup; this does not provide production HA,
guaranteed load balancing or coordinated rolling upgrades. See
[Compose configuration](docs/COMPOSE_CONFIGURATION.md) for prerequisites, limits
and non-interactive command examples.

## Reset an administrator password locally

From your deployment directory, with the updated app container running:

```bash
./reset-admin-password.sh
# Another existing administrator:
./reset-admin-password.sh --username alice
# Explicit account recovery when required:
./reset-admin-password.sh --username alice --reset-mfa --enable
```

The script prompts twice without echoing the password (12–1024 characters), updates the existing administrator and revokes their sessions. MFA and disabled status are preserved unless their flags are selected. It never creates/promotes an account or changes SSO bindings. Access to Docker/the database is required; there is no public password-reset endpoint.

For a script stored elsewhere, set `MRPATCHY_PROJECT_DIR` to the deployment directory. `COMPOSE_FILE` and `COMPOSE_PROJECT_NAME` can select your deployment. Automation can pipe a secret from its secret manager into `./reset-admin-password.sh --password-stdin`; do not put passwords in command arguments, shell history or environment variables. A direct installation can run `python -m app.admin_reset` with its existing `DATA_DIR`/`DATABASE_URL`. If login was rate-limited, wait five minutes or restart the app after resetting.

## Enroll a server in three steps

Targets need systemd, Python 3.8 or newer at `/usr/bin/python3`, OpenSSH server, sudo and OpenSSL installed already. Debian-family targets need dpkg; RPM targets need `python3-dnf` and `python3-rpm` (including Fedora with DNF5). SELinux-enabled targets need `policycoreutils-python-utils`. Enrollment and deployment refuse older interpreters before replacing managed helpers; install a supported Python version first. See [RPM setup and support boundaries](docs/RPM_SUPPORT.md). Offline preparation does not download missing prerequisites.

1. **Endpoint:** select **Add server** and enter a name, IP/hostname and SSH port. During preparation, **Copy Text** copies the currently displayed command. Treat enrollment links as secrets.
2. **Prepare:** download the personalized Bash script, transfer it to the target and run `sudo bash mrpatchy-enroll.sh`. It creates `/opt/drpatch`, the `drpatch` account, its public SSH key, the root-owned bridge and restricted sudo permissions. The script performs no downloads, APT queries or callbacks. Click **I ran the script · Proceed to step 3**. Curl and ordinary-download delivery use the same bootstrap; curl links expire after one hour. In curl mode, select **Fetch from HTTPS endpoint**: the default `PUBLIC_URL`, **Internal HTTPS**, or **External HTTPS**. Enabled profiles use their configured hostname and browser-facing port. Choose an address reachable from the target; for a private CA, use curl’s `--cacert /path/to/ca.pem` with a trusted bundle for the site certificate.
3. **Connect and verify:** verify the printed ED25519 SHA256 host fingerprint through a trusted console, enter it, and click **Finish and verify installation**. Mr Patchy installs its collector/service over SSH and verifies file hashes, ownership, modes and service state.

Public curl links remain reusable for one hour for download retries. Public
downloads share ten attempts per sixty seconds per client address across
controllers; clients behind the same NAT share that allowance. HTTP 429 carries
`Retry-After` when over quota, and admission-lock contention returns HTTP 503 with
a one-second retry. Wait for that delay before retrying. Trusted ASGI proxy
configuration still determines the client address; raw forwarding headers are not
used by this route. Valid first/retry installer preparations are audited without
bearer tokens; preparation does not prove completed delivery or execution.

**Servers → Manage → Download Bash installer** is available for enabled servers. A fresh download contains the server's current SSH identity; download again after key rotation. Re-running an old saved script can reinstall its old public key.

![Offline enrollment wizard](docs/screenshots/enrollment.jpg)

![Curl enrollment with selectable HTTPS endpoint](docs/screenshots/enrollment-curl.jpg)

## Workspace settings

The web UI reports readable HTTP-status errors when a proxy or server returns an empty or non-JSON error body. Empty successful responses are accepted; stale-session responses are still discarded.

Settings opens a grouped index: **Patching & fleet**, **AI & security**, **Platform** and **Alerts & access**, plus links to users and roles, your account and per-server settings. Each section has its own page and saves independently without overwriting other sections. A grouped section navigation stays visible on every section page, as a scrolling row on narrow screens, together with a breadcrumb and the section's title. **AI & models** is split into **Connection & model**, **Usage limits**, **Spend reports** and **Where AI is used** (`#settings/ai`, `#settings/ai/limits`, `#settings/ai/spend` and `#settings/ai/usage`). On the index, **Find a setting** filters the sections as you type. Every typed term must match a section name, description or keyword, such as API key, repository checks, certificate, MySQL or retention. Direct links such as `#settings/ai` survive refresh and browser back/forward navigation. Press Enter to open the first search result. The section filter also finds AI tasks such as daily cap and CSV. When a settings read fails, retry that section or navigate to another. Patch policy keeps thresholds visible and groups the longer explanations under **How these notices work**.

## Review and install updates

Package discovery runs native APT or DNF **centrally**, using isolated target inventories, architectures, source definitions, keys and preferences. The collector reads local package databases without target repository queries for discovery. An offline target can still have repository metadata checked against its last saved inventory.

In **Packages**, select a server, review candidates and choose updates. **Select all eligible updates** selects the current filtered view, up to 500 packages per reviewed batch; held, broken and already queued packages are excluded. Clear selection is available beside it. Confirmation displays the effective reboot and snapshot-rollback policy. That policy is recorded with the job; if it changes before execution, the job fails for reapproval rather than silently adopting different behavior. Staged rollouts require the same policy review for every server.

Explicit installation refreshes target metadata and requests the recorded exact versions. APT preview uses the repository configuration saved for the persisted server identity, including when a case-insensitive database lookup resolves differently cased request text. Package removal and forced changes to holds are prohibited; APT retains existing configuration files with `--force-confold`; RPM follows native config-file flags and may create `.rpmnew`/`.rpmsave` files. RPM preview shows candidates; dependency resolution runs on the target before installation. Maintainer scripts may restart services. **Automatic reboot is available only under an explicitly reviewed, enabled policy.**

![Patch approval showing reboot and rollback policy](docs/screenshots/patch-review.jpg)

| Priority | Default deadline |
|---|---:|
| Critical | 24 hours |
| High | 72 hours |
| Normal | 168 hours |
| Low | 720 hours |

Deadlines start at first discovery of an outstanding update and do not reset when a newer candidate supersedes it. Once the package is current, a future update starts a new deadline. Security-origin updates with a newer candidate default to high; others default to normal. Resetting a package to **auto** uses the same rule; a package without a newer candidate stays normal. These are scheduling heuristics, **not CVSS severity ratings**. Deadlines highlight overdue work; they do not automatically approve upgrades. Unattended installation requires an explicitly enabled patch schedule.

**Account → Operations** provides UTC maintenance windows, ordered canary rollouts and advisory matching. Windows gate job start; a long installation/recovery can extend past the window. Advisory matching is opt-in and maps Ubuntu/Debian source packages to OSV. Administrators can review durable per-server exposure history from the advisory API; open exposures appear first and the open count covers the full history even when the 500-item response is truncated. History starts with the next scan (there is no backfill), and scan intervals are telemetry gaps. Uncertain or unscanned packages do not resolve exposures; a version marked fixed does not verify service restart or reboot. Each match shows whether the installed source version is affected, fixed, not affected or uncertain under that release’s vendor ranges, plus the OSV publication date when valid (not the vendor fix date or exposure start). Detail lookups are sequential and bounded to 200 advisories or 60 seconds per scan; unresolved lookups stay uncertain, and a long scan can defer queued work or make a configuration change return 409. Derivative coverage is explicitly limited.

Administrators can run an OSV PyPI advisory scan over a server's stored host Python dependency evidence with `POST /api/operations/{host_id}/python-advisories` and read the stored result with `GET /api/operations/{host_id}/python-advisories`. Only package names and versions are sent to OSV.dev; the managed server is not contacted. Results are marked stale when newer verified evidence is recorded, and incomplete evidence or failed lookups remain unknown rather than unaffected. This is API-only and covers reported host environments only; virtualenvs, user site-packages and containers are not included, and scans are administrator-initiated rather than scheduled.

Administrators can create, edit and delete definitions under **Settings → Alerts & sign-in → Saved rollout rings** or through the operations API. If another administrator changed a definition, reload it before saving or deleting. Viewers and operators can list and read definitions through the API. Administrator create, replace and delete operations are CSRF-protected, audited and revision-checked. Select **Preview** beside a saved definition or use `GET /api/operations/rollout-ring-definitions/{id}/preview` to inspect current targets, exclusions, availability limits and the plan digest. Administrators can set **Site** and **Rollout service** in a server's **Asset details**. Each active server has one case-sensitive service name for planning. Missing membership leaves the corresponding limit unverified. Previewing a definition never queues, approves or runs jobs.

**Patch schedules** lists [settings conflicts](docs/PATCH_SCHEDULES.md#server-settings-conflicts) above the calendar. Select a server to review its maintenance settings. Administrators also receive in-app warnings without opening the calendar.

Administrators can manage annual holidays on **Patch schedules** or through GET and PUT /api/operations/freezes/holidays. Upgrade every controller and worker before using scoped holidays. Older releases can ignore the calendar or block all dispatch. Choose the fleet, individual servers or a fixed snapshot of an asset group. Each entry follows its own timezone. A second administrator can approve a short exception for one active freeze, server and operation. Use **Check eligibility** to inspect schedule rules. See [Patch schedules](docs/PATCH_SCHEDULES.md) for the full workflow.

Clients retrying a host refresh, deployment, repair or key rotation can send the same `Idempotency-Key` for up to 24 hours. Use a different key for each new operation. A successful replay returns the original job ID and `Idempotency-Replayed: true`. Retries still require the right role, an active server, a pinned fingerprint and queue capacity.

Administrators can configure change freezes in **Patch schedules → Change freezes** or through `GET /api/operations/freezes` and `PUT /api/operations/freezes`. Supply start and end timestamps with explicit UTC offsets and a reason for each interval. Include the current `revision` from GET as `expected_revision` when saving. Leave the server selection empty for the existing fleet-wide behavior, or choose servers to scope a freeze; deleted servers drop out, and a scope with no remaining servers ends without widening. Active freezes block patch, repair and release-upgrade dispatch only for servers in scope, including urgent jobs with a maintenance-window bypass, and queued jobs are checked again before dispatch. The freeze card lists each interval’s scope, while the server Maintenance tab reports whether that server is frozen and until when. The aggregate API’s `blocked` and `clear_at` describe fleet-wide freezes; use `scoped_active` or `GET /api/operations/{host_id}/freeze` for scoped status. Upgrade every controller and worker before saving a scoped freeze: older releases treat the new scope field as malformed and fail closed, blocking dispatch. Existing schedules still apply their approved start deadlines.

After a reviewed staged rollout is queued, its dialog closes and a confirmation reports the queued server count. Approval is disabled while submission is in flight. Each server job records a `queue patch` audit entry alongside the rollout batch audit. Submission remains one transaction: a server queue at the 50-operation limit rejects the whole rollout without partially queueing it.

## Update importance, expected installation and package history

Current and historical AI scores use five colors. Hover over the score to see the rating name. The same name is available to screen readers. Scheduling priority is separate.

Enable **AI update importance scores** in Settings alongside AI investigations. Pending updates receive an advisory **0–100** score with an expandable explanation, limitations, model and assessment time. Assessments bind to the exact installed/candidate versions and policy evidence; a changed candidate needs a new assessment. The default separate allowance is 20 batches/hour, with up to five updates per call. Scores use package metadata and repository classification, carry **low confidence**, and do not claim verified CVE/changelog evidence or change your patch schedule/priority.

Update-score eligibility is read in bounded ordered chunks, and candidate discovery loads only the server ID and saved inventory needed for scoring rather than unrelated telemetry or baseline fields. The scheduling pass fetches only the retained score fields needed to match identities and check eligibility. Full assessment explanations and limitations remain available in score details. Run linkage and outcome persistence also load each existing five-item scoring batch together instead of rereading each score row individually. Exact evidence matching, durable deferrals, oldest-first batches, separate persistence phases and existing AI admission/spend limits still apply. Settings → AI → Usage limits also shows a read-only, point-in-time scoring queue summary—scored, running, eligible, deferred, waiting for retry, blocked and paused updates—plus the oldest unscored wait and next timed eligibility. The admin-only `GET /api/update-scores/status` backs the view; it makes no provider call, and shared gates, pause and the daily cap still determine when work starts.

**Expected installation** shows the earliest estimated start from an approved schedule or queued job, including maintenance windows and urgent exceptions. It is separate from the policy deadline. Unscheduled updates say **Not scheduled**. File, process, replacement-publication and service-monitoring holds explain the review needed before a start can be estimated; dates remain unknown until a separately authorized release. Recovery, offline targets and unknown dependency completion also explain why a date cannot be given. All times displayed in the table use your browser's timezone.

![Explained AI importance and expected installation](docs/screenshots/update-importance.jpg)

**Package history** records observed installations, version changes, removals and package-state changes, with before/after versions, observation/recording times and a job/actor link when known. It preserves RPM install-only version sets and dependency changes. Existing retained inventory snapshots are backfilled on the next inventory collection; the initial snapshot is a baseline, not proof of an installation time. Outside changes can only be dated to when Mr Patchy observes them. See [AI diagnostics, update scoring and package history](docs/AI_AND_PACKAGE_HISTORY.md) for limits and retention.

![Package change ledger](docs/screenshots/package-history.jpg)

## Scheduled and out-of-cycle patching

The dashboard and server page flag the latest failed, blocked or missed patch attempt and show its recorded reason. A later completed attempt or a scheduled check that finds no updates clears the notice.

Administrators can open **Patch schedules → Patch readiness** to review server blockers, historical installation times, recovery evidence, queue and scheduler performance, and daily compliance trends. Schedule review shows conflicts over the next 62 days. Missed start windows appear in administrator notifications. Paused or deferred queued AI plans no longer delay scheduled patches. Active work and recovery holds still apply. See [patch readiness and restore checks](docs/PATCH_READINESS.md) for scoring and sampling details.

Open **Patch schedules** in the main menu to configure daily, weekly or monthly patching for all configured servers (including future enrollments) or a selected group. Set an IANA timezone, start time, allowed start-window length and regular priorities. The month calendar and hourly day view show upcoming windows and recorded urgent runs; times in the calendar use your browser’s timezone. Administrators can also manage stored package patch deferrals in **Patch schedules → Package deferrals**, with expiry and review history; these records do not change dispatch.

The calendar initially opens in hourly day view on screens 700px wide or narrower; wider screens start in month view. You can select either view, and resizing preserves that session's selection. Month columns read Sat, Mon–Fri, Sun: each row is still one Monday–Sunday week, so Saturday sits at the left of its own week, and day links announce their weekday. Month weekday headers stay visible while scrolling; the month grid can still scroll horizontally on narrow screens.

Calendar entries with blocked, failed, skipped or interrupted runs show their recorded reasons. **View server results** lists each server's outcome, with a link to the exact patch or repository-check operation, and says explicitly when a historical reason was not recorded. Fleet-wide results need an administrator; other roles see results for servers they can read.

Each schedule can independently enable **high** and **critical** out-of-cycle updates after a configurable delay from first discovery. These rules respect server maintenance windows unless you explicitly authorize a bypass for that priority. Urgent work skipped before any patch job was queued can be reconsidered once the host and allowed window are ready. Failed batches and attempts that already queued a patch are not automatically replayed. Detection follows the central repository check interval. Priority labels are Mr Patchy policy labels, not automatic CVSS classifications.

Review and explicitly approve unattended installation before enabling a schedule. Jobs refresh signed repository metadata, select exact candidate versions and preserve package holds, host-key verification, recovery quarantine and per-host serialization. Unhealthy/offline targets wait within the allowed start window. Expired start windows are recorded as skipped in history and included in scheduled-patching alerts; pausing, editing or deleting cancels queued work while already running patches may finish. The selected reboot/rollback behavior must match each target’s saved recovery policy.

![Monthly patch calendar](docs/screenshots/patch-calendar.jpg)

See [scheduling behavior, daylight saving, safety checks and failure handling](docs/PATCH_SCHEDULES.md). Distribution release upgrades still use their separate reviewed GO workflow.

## Reboot, rollback and interrupted operations

Queued dispatch reuses matching response-hold and ordinary maintenance-window results only within one worker iteration, and skips work for servers already busy in that iteration. Admission and execution share the same action-specific response-hold rules. The executor independently rechecks current holds and eligibility before claiming work; dispatch caching does not authorize an operation or bypass a response pause.

API clients receive HTTP 409 for disabled/deleted-server or busy-state conflicts, and HTTP 429 when the server queue reaches its existing 50-operation limit. Handle these separately from HTTP 400 invalid input; rejected requests do not authorize or enqueue additional work.

Configure each host under **Account → Operations → SSO, SMTP & target policies**. Reboot and rollback default off, and the controls load the saved policy when you select a server. The form links to the [rollback adapter setup guide](docs/ENTERPRISE_RECOVERY.md#automatic-reboot-and-rollback) and keeps target-reported metadata failures visible when the bridge supports them; older bridges show general guidance.

- Rollback requires a validated root-owned `/etc/mrpatchy/rollback` adapter and a bootable snapshot layout. A Snapper/Btrfs adapter is included; arbitrary ext4 systems do not gain snapshot rollback automatically.
- The target journals reboot intent **before** submitting a reboot. Completion requires a changed boot ID and healthy services.
- Transient SSH/health failures are retried for up to ten minutes. Persistent post-reboot health failure requests one approved snapshot rollback; a rollback reboot is verified separately.
- Before a rollback-enabled patch, the central database durably records the original inventory fingerprint, configuration hashes/ownership/modes and running services. Rollback must restore that evidence, clean dpkg state and service health; a healthy boot alone is insufficient. Missing or changed evidence requires reconciliation.
- A verified rollback leaves the patch job failed and blocks later rollout stages. Uncertain recovery becomes `recovery_required`.
- An ordinary patch without reboot/rollback, package repair, repository change or signing-key change whose outcome is unknown becomes `recovery_required`: a lost, truncated or invalid completion reply after the mutation request was sent, a bridge exit without its own failure receipt, or a post-mutation inventory read that fails. The operation is never replayed automatically, and available receipts are retained in the existing bounded operation output. Failures before the request starts (stale selection, changed policy, unreachable SSH) and structured failures the target reports itself stay `failed` and release the host; a structured failure is not proof that no partial changes occurred.
- Orphaned `running` and `recovery_required` jobs block further queued work and configuration mutations for that host. Monitoring continues. Busy workers skip the host instead of tying up another worker slot.
- After inspecting package/service state, repository configuration and signing-key trust where applicable, snapshots and pending reboot timers through a trusted console, use **Activity → Review interrupted operation**. Reconciliation also requires idle central and target mutation locks. It releases the queue without replaying the interrupted job.

A host that never returns over SSH cannot be automatically repaired from the central service. Keep an out-of-band recovery path. See [recovery contracts and procedures](docs/ENTERPRISE_RECOVERY.md).

After enrollment completion or server deletion, navigation loads the destination once and shows its success message after that view finishes loading. Failed or superseded navigation drops pending success feedback. Activity uses the loaded account identity for its controls; the server still authorizes each request.

## Distribution release upgrades

Fresh inventory for an online, enabled Debian 11 or 12 server shows a distribution-upgrade badge beside its name and a notice on its Overview page when the next supported Debian release is available. Administrators also receive one in-app alert per server; it updates when the target changes and resolves when availability ends, the snapshot becomes stale, or the server is disabled, deleted or re-enrolling. A transient offline state holds an existing alert only while its stored snapshot remains fresh. Detection is report-only: it makes no SSH or provider calls and starts no upgrade. Stale, offline, disabled, unsupported or malformed inventory does not produce an availability badge.

Fleet overview shows a **Distribution upgrades** card that lists the servers with an available upgrade and their route, and counts Ubuntu paths whose offer is not verified. Both link to the server list, which has a matching **Distribution upgrade** filter. On the server page, the header says **Upgrade available** and the Overview notice gives the route, the inventory and offer times and, for administrators, a **Plan distribution upgrade** button. An Ubuntu path whose offer is unchecked, unverifiable or not offered is explained on the Overview and never reported as available.

The server selector shows the available target beside the server name. Fleet search, alerts, asset groups, schedules and rollout previews use the same saved status. A documented Fedora, RHEL or AlmaLinux route appears under **Distribution upgrade path** on the server overview. It has no availability badge or offer alert. See [tested paths and release checks](docs/checkpoints/305.md).

During each scheduled or on-demand repository refresh, a supported Ubuntu path also runs Ubuntu's check-only `do-release-upgrade -c` on the target after inventory is saved. The bounded probe uses a 60-second timeout and 64 KiB output limit; it never starts an upgrade or changes package state. A fresh result reports `available` with the offered version or `not_offered`; failed or unrecognized results report `unknown`. Offers older than seven days are unknown and never assert availability. The existing server badge, Overview notice and administrator alert surface an available offer. Targets need the updated bridge from the normal agent update; until then the result is unknown, and a repository refresh can take up to 60 seconds longer. This status does not authorize a release plan or GO.

Use **Plan distribution upgrade** on the server Overview or under **Servers → Manage** to prepare a saved release plan. Mr Patchy resolves package changes centrally, compares package-owned configuration with authenticated new vendor defaults, and uses the configured OpenAI API to propose the required edits. Review the diffs, package changes and recovery prerequisites, then choose **GO** or **No-go**.

A pending reboot, or pending updates on Ubuntu, do not block planning. The plan lists them under **Before the upgrade**: the exact package versions to install, then a reboot. They run after the recovery snapshot and before the transition, and the upgrade continues only after the server returns on a new boot with healthy services. Any deviation from the reviewed list uses the rollback. Pending updates that would remove packages, or more than 500 updates, block the plan; apply those through patching first. See [release upgrades](docs/RELEASE_UPGRADES.md#pending-updates-and-a-pending-reboot).

The plan accounts for every installed package and every running service. Its **Coverage** section counts what is upgraded, unchanged, removed or no longer provided by the new release, and names each service's package. For a removed or unprovided package that was installed on purpose or runs a service, the plan adds a replacement from the new release, such as `php8.4-fpm` for `php8.2-fpm`. Replacements come from package metadata, the versioned package name or the configured AI model. Each one must be offered by the new release's signed package index and must resolve without removing unrelated packages. Local changes to a replaced package's configuration are carried into the replacement's file as a reviewed diff. A running service whose package is removed with no replacement, or a local configuration change that cannot be carried over, blocks the plan. Application data, such as database clusters, is not migrated between versions, and software from disabled third-party repositories gets no replacement. For packages that need a replacement, their names, versions and service unit names may be sent to the AI provider. Update the agent before planning: with an older target runner the plan shows counts only.

While a plan stays in the same planning, approved or running state, background polling updates status and output in place, preserving expanded transaction/configuration details, scroll position and dialog messages. State changes rebuild the review and reapply expanded details; **Refresh progress** explicitly reloads it.

Cancelling a queued planning or upgrade job also cancels its linked plan. Prepare a fresh plan before another GO; cancellation does not preserve approval.

One GO authorizes the steps listed before the upgrade, the named release transition, the listed replacement packages, displayed configuration edits, service interruption, reboots and one snapshot rollback to the system as it was before the first step. The detached target runner survives SSH disconnects; workers resume observation after a central restart without replaying installation or resetting recovery deadlines. The approved plan binds configuration, inventory and executable recovery/validation hooks. A rollback is successful only when the original inventory, repository trust, configuration and services have been verified. Uncertain recovery quarantines the host and creates an alert.

**Experimental RPM and image migrations** require an updated runner and a tested recovery adapter. Administrators can plan [selected Fedora, RHEL and AlmaLinux transitions or a site-managed image migration](docs/RELEASE_UPGRADES.md#native-rpm-and-image-migrations). RPM planning works with AI disabled. The vendor tool chooses package and configuration changes during execution. Live reboot and rollback validation remains open in [#3308](https://github.com/StealthCat/MrPatchy/issues/3308). Use disposable machines for evaluation.

Supported APT paths are Ubuntu **20.04 → 22.04 → 24.04 → 26.04 LTS**, **25.10 → 26.04 LTS** and **26.04 LTS → 26.10** (only when offered on the configured release channel) and Debian **11 → 12 → 13**, one hop at a time on amd64/arm64 systemd hosts. Ubuntu uses its official release upgrader; its package list is labeled an estimate. Raspberry Pi OS major versions are flagged as requiring a new-image migration.

Fleet overview → **OS support** lists migration deadlines, candidate paths and prerequisites for enabled servers. Expand **Coverage dates and catalog history** for the reviewed vendor sources and scope. Debian 11–13 and selected Ubuntu releases have exact mappings. AlmaLinux 8.10 reports security maintenance for reviewed architectures. Other releases, editions and stale inventory can require more evidence. An unverified Ubuntu Pro entitlement never extends the planning deadline. Always review conditional coverage and confirm the actual upgrade offer before planning. The read-only report never starts an upgrade. See [catalog evidence](docs/checkpoints/341.md), `GET /api/os-lifecycle/catalog` and `GET /api/os-lifecycle/migration-queue`.

![Release upgrade review and configuration diff](docs/screenshots/release-upgrade.jpg)

A tested release-capable snapshot adapter is mandatory. Generic root-only Snapper snapshots do not automatically qualify. AI review sends configuration text to your API provider and covers package-owned conffiles; custom applications, data migrations and external volumes require site-specific validation/recovery. Blockers disable GO. See [release upgrades, privacy, adapter contracts and limits](docs/RELEASE_UPGRADES.md) before enabling this workflow.

## Repository management

Use **Repositories** to inspect, add, edit or disable sources, upload signing keys and restore reviewed source backups. **Repository access** configures scoped HTTPS credentials, private CA bundles, proxies, default release and exact-URI mirror mappings. Secrets are encrypted in the database and staged in a private central APT auth file.

Uploaded signing-key filenames are limited to 255 characters; longer names return HTTP 422 before any host work is queued. Existing filename character and `.gpg`/`.asc` suffix rules still apply.

HTTP(S) repositories are supported directly. Local/media sources require an administrator-provisioned HTTP(S) mirror containing the same signed metadata. Arbitrary target `apt.conf` hooks and executable authentication/transport helpers are never imported. Deb822 field names must use canonical spelling without spaces or tabs before the colon; ambiguous or duplicate fields are rejected before native APT. Repository health shows actionable text only from Mr Patchy's controlled APT/RPM validators; unexpected parser or library errors use a fixed diagnostic rather than exposing exception text. Unsupported configurations remain visible and fail closed; “all repositories” is not an unconditional transport-compatibility claim.

**Servers → Manage → Repair broken package state** explicitly performs dependency repair and dpkg configuration. It can install dependencies and run maintainer scripts; inspect failed results before retrying.

## Monitoring, provenance and AI

Default cadences are **60 minutes** for configurable repository checks, **30 seconds** for process/socket sampling, and **five minutes** for integrity sweeps. Slow targets or large fleets can delay them; stale telemetry and overdue sweeps are reported.

The collector hashes Mr Patchy's managed files and readable running executables. Script operands, including supported interpreter options such as Python `-I`/`-u`, and executable-mapped libraries contribute to behavior identity. Inline code, modules, preloads and unrecognized option layouts retain explicit unverified entries without exporting argument values. Libraries are read through `/proc/PID/map_files` where permitted, or through a pathname only when its device/inode still matches. Deleted/inaccessible/replaced mappings remain explicit unverified evidence. Script hashes describe files, not the interpreter's live memory. Limits are 128 provenance files per process and 128 MiB per file. Descriptor-based hashing checks inode changes and uses a two-second per-file and ten-second per-sweep elapsed budget. Oversized, inaccessible or changed executables remain visible as unverified; these cooperative budgets cannot interrupt a kernel-stalled filesystem read.

Optional bpftrace exec capture retains short-lived observations. Unverifiable identities stay marked unverified through central processing. Enabling eBPF relaxes the collector sandbox for kernel tracing; kernel support and acceptance testing are required. It is not guaranteed lossless capture or hardware attestation.

Process triage checks retained, controller-authenticated Debian and RPM artifact manifests against the recorded executable SHA-256 first. It then checks the exact known-good cache and uses AI for unresolved behavior. Before any AI investigation, every file a process runs is also checked against the server's own signed APT or DNF/YUM repositories, vendor inspections and Mr Patchy's own helper files. The controller downloads and authenticates the exact package itself and uses the target's read-only `package-owners` answer only as a hint. A fully verified process with no remote network activity is resolved as low without AI. An interpreter resolves only when it runs an attested, verified script file, and a verification made stale by new evidence is discarded. Repository matches need the updated target helper. `GET /api/investigation-status/trusted-verification` (admin) reports how many pending behaviors were verified this way and why the rest were not. A hash mismatch against the newest authenticated artifact bypasses cache reuse. A matching hash verifies the recorded bytes against the artifact; it cannot establish that the process behaved safely. Administrators can read fleet-wide known-good cache counts from `GET /api/ai/known-good/summary`: active and revoked published entries, retained cache-reuse assessments and the reuse linked to revoked entries. The counts describe retained records only. They do not measure misses, provider savings or current context validity.

Fleet and server **Overview** integrity counts link to the stored findings they summarize, and each server has an **Integrity findings** tab. It shows current collector findings with contact, telemetry and hash-sweep timestamps, plus retained history within the reader's existing permissions. Resolved alerts and inspection history stay administrator-only, and reading the tab sends no target or provider request.

Administrators can open **File status** from fleet or server navigation and the corresponding Overview. Filter recorded managed, startup, vendor-inspected and process files by path or status. The views show hashes, evidence sources, assessment history, baseline comparison, freshness and coverage gaps. They use stored evidence and make no target or AI-provider requests. Coverage depends on recorded observations and retained artifacts, and baseline approval stays manual. The pure systemd unit contract now expands fixed unit-name and manager specifiers in captured command, account and path values; host-, boot-, environment- and release-dependent values remain explicit coverage gaps. It is not wired into server collection or the UI yet, and `$VAR` substitution remains unsupported ([roadmap F](https://github.com/StealthCat/MrPatchy/issues/702)). Development groundwork also includes a pure parser for captured, bounded `authorized_keys` text that reports key fingerprints, forced commands, restrictions and uncertain or rejected lines. It is not connected to server collection, provenance, AI or UI; it reads no target files and executes or authorizes nothing ([roadmap F](https://github.com/StealthCat/MrPatchy/issues/895)).

Startup Files reviews [Exim command sites](docs/checkpoints/1887.md) in Debian and RPM configurations. Look up static executable paths, configured accounts, router references, source lines and local package evidence. Command arguments and expansion bodies are withheld. Process overrides and missing observations limit what can be inferred about live mail delivery.

[PAM namespace review](docs/checkpoints/1564.md) connects initialization scripts to local and vendor session stacks. Check service includes, fallback and module flags when assessing which scripts a login may invoke.

For [HAProxy](docs/checkpoints/1555.md), review the service command, account and drop-ins beside program, health-check and Lua entries. The view flags alternate files, check-only mode and unavailable manager settings.

Startup Files evaluates strongSwan updown hooks using observed daemon identity, configured address matches and local package evidence. Missing evidence leaves assumptions and coverage gaps visible. Manual advisory reviews use hook types and daemon flags. See [IPsec collection limits](docs/checkpoints/1624.md).

Startup Files shows cloud-init script eligibility in name order under the default per-boot, per-instance and per-once directories. Updated agents report local package comparisons for captured regular scripts, fixed marker state and skipped entries. Explicit advisory requests can include script frequency and order without file contents. Execution depends on the enabled final modules. See [collection limits](docs/checkpoints/1271.md).

Startup inventory hashes files under `/etc/fail2ban`. Updated agents can also send reduced settings and action templates to the controller. Earlier baselines report this directory as newly in scope.

Startup Files shows system Mercurial hooks, extensions and shell aliases from supported configurations. See [Mercurial coverage](docs/checkpoints/1932.md) for scope and limitations.

For [TuneD profiles](docs/checkpoints/1237.md), search Startup Files for TuneD or a script path. The review lists script order, arguments, conditions and package evidence. Automatic selection stays uncertain when a rule depends on unobserved host state. No profile scripts are executed.

Startup Files also covers ifplugd link-change actions (`/etc/ifplugd`, `/etc/default/ifplugd`) as hashed metadata. The API now evaluates a bounded, reduced `/etc/default/ifplugd` for agents that report it, showing relevant init/udev assignments and contract gaps. The agent never sources the file and withholds comments and unrelated values. Newer agents report a bounded, read-only `/sys/class/net` listing and the daemon executable check, so the API resolves boot and hotplug interface selection; older agents and withheld observations retain a blocking gap. Startup Files now displays this evaluation, including resolved boot and hotplug daemon choices, skips and coverage gaps; optional interface and daemon evidence is collection-time data, not a live boot or hotplug-event check. The API also evaluates the default `/etc/ifplugd/ifplugd.action` and its `action.d` programs from stored metadata, including `run-parts` order for link up and down. Expand a boot or hotplug entry to review the selected program, effective interface, extra argument and failure handling. Only the stock program uses the displayed action.d order. Symlinks and missing records remain unverified. Updated agents report Debian package status, visible daemon activity and the udev helper digest. Local dpkg ownership and conffile comparisons cannot certify safety. Explicit startup AI plan requests include package origin labels for reviewed ifplugd, fail2ban, TCP wrappers, GDM, collectd and Exim files. See [package review limits](docs/checkpoints/1263.md). See [collection limits](docs/checkpoints/1377.md).

Startup Files also captures GDM display-manager scripts and configuration (`/etc/gdm3`, `/etc/gdm`) as metadata and SHA-256 only. Earlier baselines list the new roots as in scope, and the files are not parsed or executed; which script GDM selects for each display is not evaluated yet (#1405).

Startup Files resolves lighttpd `server.username` and `server.groupname` for piped loggers and FastCGI/SCGI `bin-path` backends from bounded agent-side NSS lookups of literal assignments, and shows the effective UID/GID and lighttpd's unknown-user or unknown-group rejections. Older agents, incomplete lookups and accounts built from variables or `+` keep blocking gaps. Lookup results include IDs only; `include_shell` output remains uncaptured, and package provenance and AI classification remain open in #1603.

Startup Files also evaluates the autofs master map selected by the reduced `/etc/autofs.conf` and the Debian- or RPM-family service environment file. It shows the selected map and each source file's observation state, and lists `/etc/auto.master` entries only when that file is effective. Older agents, unknown host families with an unobserved counterpart file, and unsupported map sources remain undetermined with blocking gaps; native `automount -m`, includes, `auto.master.d` and broader map sources remain future work (#1375). On Debian-family hosts, Startup Files also shows dpkg package-provenance evidence for `/etc/auto.master`, `/etc/autofs.conf` and `/etc/default/autofs`, including the selection file and files or map entries needing human review. Stock ucf templates are marked as package templates, not verified defaults. Older agents report provenance as not reported; RPM-family provenance remains open. This evidence comes from the host's own package database and is not a safety verdict.

Startup Files shows enabled fail2ban jails, loaded files, filter counts, server settings, root command templates, address-family variants and synthetic ticket examples. To inspect a single observed alternate server directory, include that exact directory in the saved custom inspection scope. Process arguments never add paths to the inspection. Local package evidence cannot certify safety. Redaction is best effort. Commands may contain private text. A suspected credential blocks the affected definition. Manual advisory requests send action categories and coverage without template text. Unresolved tags, Python actions and missing evidence require local review. See [collection limits](docs/checkpoints/1263.md).

Startup Files also evaluates the bounded, reduced `/etc/syslog-ng` configuration tree beginning at `syslog-ng.conf`, including collected files. It lists `program()`, `hook-commands()` and `confgen exec()` commands with their source line, log-path status and the account derived from the modeled service command line. Directory-derived includes are evaluated only when collection of the tree is complete, never through symlinks; missing include targets are reported as coverage gaps. Refused, unreported, symlinked and out-of-tree files remain blocking gaps, and older agents report `not_reported`. The pure contract resolves the built-in `` `scl-root` `` to `/usr/share/syslog-ng/include/scl`, but that SCL tree is not collected, so stock `scl.conf` contents remain unevaluated. Unit drop-ins/overrides, package provenance and live status remain unobserved. This is not a safety verdict or response authorization (#1570).

For dpkg hosts, the Startup Files API also exposes provenance for LVM cascade files (`lvm.conf`, `lvmlocal.conf` and captured `lvm_<tag>.conf`) from bounded package-database queries, including the file and class behind each LVM program setting. Older agents and RPM hosts report this as not reported. The data describes origin only: it uses the target's unauthenticated package database, is not a safety verdict, and is not yet rendered by the UI (#1599).


Before a manual startup-baseline approval, the baseline review resolves retained authenticated artifact hashes first and then applies the strict known-good eligibility rules. Startup metadata without the complete verified process context remains an explicit cache miss, and a hash mismatch bypasses reuse. The browser submits a digest of the displayed provenance review and requires a refresh if that evidence changes. Existing API clients may omit this additive digest and keep the inventory-bound approval contract. An explicitly requested startup advisory plan receives bounded assessments for the current and approved inventories; omitted entries remain bound through a digest, and changed provenance invalidates the generated plan. These checks never turn authentic bytes into safe behavior, approve a baseline, invoke AI while merely viewing the review, or authorize a response action.

In **Activity → Workers**, check **AI start** to see whether a worker can accept new AI work. The usage limits preview estimates the daily budget remaining under the proposed settings. A queued call can wait when its estimated reservation exceeds the remaining budget, even if it fits within the full daily cap. The reservation estimate can differ from the provider’s final charge.

Open **Settings → AI & models** and use **Save API key** first; no valid model is required to save a key. Click **Refresh available models** and choose a model, or select **Enter a model ID manually** if discovery is unavailable. **Save model** only persists your choice; **Save and test selected model** saves it first and then tests that exact model. Turning AI work on and setting admission, rate and spend limits are on **Usage limits** and are saved separately with **Save usage limits**. **Where AI is used** shows each host AI feature's live model. Administrators can also prepare per-feature model overrides there with **Save staged models**. Staged overrides are revision-checked and audited, but they affect live calls only after explicit activation. Use **Apply live routes** to activate saved selections for `startup_plan`, `incident_plan` and `release_configuration`. Other features continue using the selected default model. If someone else changes the routes, use **Reload routes** and review the effective models before applying again. Rebuild a queued release plan if a change to its review model blocks it. Before saving, Settings → AI previews changes to admission and spend ceilings and asks for explicit confirmation when a change would expand either; audit entries record those expansions. The server enforces this for both AI settings save endpoints: unconfirmed expansions, including turning AI on, return HTTP 409 without saving. API clients must call `POST /api/settings/ai/preview` and resend the save with its `expansion_confirmation` as `confirm_ai_expansion`. Non-expanding saves need no confirmation. A provider error never rolls back the save. Results identify the tested model and retain the request ID when supplied; user-visible provider failures are limited to bounded diagnostics explicitly created by Mr Patchy, while unexpected exception text is replaced with a fixed message. The list comes from your key’s accessible models; it does not certify Responses API/structured-output compatibility. A saved model missing from the list is marked unavailable without silently selecting a replacement. Each investigation uses at most two calls and only fixed, read-only follow-up checks. The default cap is 20 investigations/hour. No model-generated shell command runs, and no AI verdict automatically approves behavior. Process-investigation evidence can include paths, hashes, UIDs and network endpoints; arguments, environment variables, process memory and file contents are not sent by that workflow. Release configuration planning separately sends eligible configuration text, as disclosed before planning. `store: false` does not override organization-level API retention policies. API billing is separate from ChatGPT subscriptions.

When a non-transient provider failure blocks update-importance scores, or a scoring batch's conservative reservation exceeds the whole daily spend cap, **Settings → AI → Usage limits** shows the current blocked count and a **Retry blocked scores** action. The whole-cap case is blocked instead of being deferred forever; a headroom-only refusal still waits for the reset. Its preview also reports over-cap blocked investigations and scoring batches, estimates how many fit the proposed controls, and treats rounded quote boundaries conservatively. Saving alone does not unblock them. After raising the cap, use **Retry blocked scores** to re-queue the blocked batch (raising the cap alone does not change its saved configuration signature); changing the model or key re-admits it under the new signature. The admin-only retry re-queues only current-configuration scores for current installed/candidate package pairs on active, unpaused servers; it sends no provider request and the normal scheduler still applies AI settings, pause, lifecycle, rate and daily-cap limits. The action is fleet-wide and does not cover blocked advisory-plan work.

In **AI usage**, choose a model or **Inherit default** for each use case. Save staged models, then apply live routes to activate overrides. The switches in **Live AI models** save immediately without changing model selections. The Enabled column reflects workspace restrictions too. Turning off follow-up triage keeps the first assessment and skips additional evidence collection.

Open **AI run logs** to inspect request stages, safe provider errors, model, request IDs and attempt times. The worker-status panel distinguishes a workspace AI pause from saved disablement, explains missing heartbeat, active work, hourly limits and retry backoff, and directs administrators to Settings → AI & models to resume the pause. **Investigations → Retry** makes a failed/pending behavior eligible again without bypassing the hourly quota. Unhandled background failures are recorded instead of silently disappearing. See [the troubleshooting workflow](docs/AI_AND_PACKAGE_HISTORY.md#diagnose-stalled-triage).

Each action now shows **estimated API cost in USD**, including follow-up calls. Inspect it for token usage, cached input, reasoning and the saved rates per call. Failed responses can still incur charges; missing usage/pricing and historical entries show **Unavailable**, while incomplete totals show **Partial**. See [cost coverage and limitations](docs/AI_AND_PACKAGE_HISTORY.md#cost-per-ai-action).

![AI diagnostics and worker status](docs/screenshots/ai-run-logs.jpg)

The target's durable spool partitions normal and eBPF observations into serialized batches using a per-server ceiling of 256 KiB by default. Administrators can set a strict 16 KiB–1 MiB ceiling through the typed spool operation; the root-owned target configuration is written atomically, applied only after collector restart and reported in spool telemetry. Failed restarts restore the prior configuration, while an uncertain SSH result is accepted only after a serialized read-only check confirms the requested value and an active collector. Existing targets keep the default until configured and need the established **Finish and verify installation** workflow to receive the updated bridge and collector. The spool acknowledges batches only after central commit, retains up to the configured capacity (48 MB by default), and exposes queued bytes and reasoned cumulative oversize/capacity loss counters. Administrators can configure per-server capacity (8–1000 MB) and an optional filesystem free-space reserve (off by default) alongside the batch ceiling; settings are admin-only, CSRF-protected and audited, and take effect after collector restart. The Agent health form starts from the last confirmed values and reports effective settings in spool health; failed restart or readback preserves the prior configuration. Before appending, the agent [selects batches for eviction](docs/checkpoints/107.md#retention-under-pressure) only for projected growth not covered by reusable SQLite free pages, so a sustained external disk deficit rotates the queue instead of repeatedly draining it; unmeasurable free space is counted without dropping data. Defaults preserve the version 1 spool configuration and remain compatible with older bridges. Non-default capacity or reserve needs an upgraded agent and bridge because an older bridge ignores those keys and its mismatched readback is rejected and audited. SQLite does not shrink the spool file, and the growth estimate excludes partially filled pages and WAL overhead. The agent reports only newly observed loss as an active integrity finding. The existing per-host spool-health API also reports the agent's last acknowledged batch time and cumulative acknowledged-batch count in the current spool. Older agents, stale reports and spools with no receipt are distinguished; the time uses the agent clock and resets if the spool database is replaced. Authenticated users with access to a server can read its stored spool summary at `/api/hosts/{id}/spool-health`: the response reports freshness, queue pressure and cumulative loss without making a remote call or exposing observation payloads, paths or unknown telemetry keys. The same stored summary appears as a read-only **Agent event spool** card on the server Overview, with explicit stale/unavailable states, cumulative loss by reason and warning/critical links to Agent health. Fleet Overview adds an exhaustive read-only rollup with a bounded ten-server urgent list, while servers without counters remain unavailable rather than healthy. Administrators also get one in-app notification episode per server when its spool reaches the configured critical-pressure threshold (90% by default; administrators can set fleet-wide warning and critical thresholds in Settings → Patch policy) or reports newly lost batches; it resolves after a fresh reading below the configured warning threshold (70% by default) with no new loss, when the server is disabled, or when the server is deleted. If critical pressure or new loss persists after re-enabling, the same episode reopens as unread. It authorizes no remediation. Deleted-server records remain administrator-only, and metrics the agent does not collect—such as oldest-observation age, rates, retries and delivery latency—remain explicitly unavailable. Each poll drains up to 32 eight-record batches within a ten-second catch-up budget, fetching events without repeating the full inventory. Outstanding batches stay queued for the next poll. Each events response returns up to eight whole spool batches and targets a 2 MiB serialized JSON budget. The first retained batch is still returned whole even when a legacy batch exceeds that budget, so that response may exceed 2 MiB rather than block delivery. The agent reports actual JSON response bytes and the budget (excluding the CLI newline); older controllers ignore these optional fields. Inventory/observation history defaults to 30-day retention. Known-good behavior approvals are tied to exact recorded identities, including provenance and verification uncertainty. Within a poll, the first event batch reuses its committed ingestion result before acknowledgement. A lost acknowledgement can still replay a batch; deduplication preserves the stored observations.


Scheduled malware-scan coverage notices now include enabled legacy policies that have never had a recorded scan attempt. Because their enablement time is unknown, the overdue window starts at the first observation after upgrade and includes the configured interval plus a one-hour grace period; the policy itself is not rewritten. No scan is started by the notice.

## Reviewed file replacement

**Malware response policy.** Administrators can record and audit one fleet-wide malware automatic-response policy in Settings → Malware response. It is checked against the existing eligibility contract and saved with a revision check. Enforce remains unavailable until a containment executor exists; invalid stored policy is treated as Disabled. The setting has no runtime effect: it does not trigger detection, provider requests, quarantine, process termination or response authorization. A per-server restrict-only override is available from the server Security tab or admin API: it can cap that server at Monitor only or Disabled and add path/hash exclusions, but never expands the fleet policy or authorizes response actions. It is recorded and audited only; no containment executor enforces it. Group overrides and enforcement remain open work.

**Security coverage** provides an administrator-only fleet overview of independent ClamAV/YARA receipts, scan freshness, signature age, failed attempts and open scanner incidents. Search by server name and open the relevant server Security tab. Results describe stored, bounded coverage; they do not certify a clean host. Administrators can also release failed automatic-plan attempts across all enabled servers from this page. Releasing enqueues nothing and sends no provider request; the ordinary AI pause, response holds and shared start gates still apply. Startup-change plans are not covered. Fixed-text notifications also flag enabled schedules whose first scan never starts, and queued or running scans that exceed the configured interval plus one-hour grace. Existing enabled policies without an `enabled_since` marker remain silent until saved again. Signed-in users can also search the Security coverage page's stored Python dependency inventory by package name and optional exact version. Results distinguish unknown or stale evidence from not-present results, and the lookup does not run scans. Administrators also get an **Open CVE exposure across the fleet** card from stored advisory-scan rows; it is read-only and makes no scans or external lookups. Missing or stale rows are not a clean-host, exploitation or installed-fix verdict. The 200-advisory and 50-row display caps do not yet cap database work per advisory; see #913.

For manual ClamAV and YARA scans and recurring or execution-triggered scan policies, enter canonical absolute directories such as `/usr/local/bin`. The controller rejects paths with redundant slashes, dot segments, control characters, or excluded filesystem roots such as `/proc` and `/sys` before queuing a scan or saving a policy. Execution-triggered policies also disallow `/` and overlapping directories. The target still checks that each directory can be scanned.

ClamAV scans group already-open file descriptors into local engine processes of at most 32 files / 128 MiB. Each batch has a 120-second timeout inside the four-minute overall scan budget; ambiguous output or engine failure falls back to the existing 30-second single-file path. This batching does not enable or connect to a ClamAV daemon, and descriptor, path and metadata identity checks remain in force.

**Servers → server → Security → Execution-triggered scans** optionally queues bounded
ClamAV directory scans when new, fresh, verified eBPF executable identities appear in
the event spool. The policy is off by default and includes scan directories, debounce,
cooldown and hourly limits. Trigger history records coalescing, skips, failures and
capacity drops. This complements recurring scans: it does not scan every execution,
attest that the original executable bytes were examined, or detect files that are
never executed. Existing automatic AI incident-plan policy applies to resulting
detections. See [execution scan behavior and limits](docs/SECURITY_IMPLEMENTATION.md#execution-triggered-scoped-scanning).

Under **Servers → server → Security**, administrators can preserve evidence, review
quarantine, authenticate an offline vendor replacement, separately approve private
staging, and then use **Review replacement publication** with `PUBLISH` to make that
exact staged inode live without overwriting an existing destination. The original
stays quarantined. Publication creates a separate server pause; verify the result
and review service impact before using `KEEP REPLACEMENT`. Process pauses remain
independent. Existing opt-in retained-response monitoring verifies both the live
replacement and original evidence. See [scope, approvals, recovery and limits](docs/SECURITY_IMPLEMENTATION.md#separately-approved-live-replacement-publication).

A helper-verified `not_started` process response restores the matching approval’s prior state and process hold after an interrupted attempt. The receipt and audit history remain available. Uncertain or invalid verification retains the hold; independent file holds remain active, and another suspension requires a fresh typed approval. See [process suspension and recovery](docs/SECURITY_IMPLEMENTATION.md#separately-approved-process-suspension-and-recovery).

**Check service health** reads explicitly selected systemd services without changing
them. Capture a baseline, compare a later check, and review **Service health history**
before deciding whether to release a response pause. Checks never restart services or
release pauses. See [service observation scope](docs/SECURITY_IMPLEMENTATION.md#response-service-health-observations).

**Configure service watch** enables recurring checks for the exact services from a
fresh healthy manual observation. Failed, unavailable and overdue checks raise alerts;
an optional **pause on problem** adds a separate service pause. Disabling monitoring
keeps that pause until **Review service pause** records a separate decision. File,
publication and process pauses remain independent. See [automatic service watches](docs/SECURITY_IMPLEMENTATION.md#automatic-service-watches).

Use **Export response record** on a reviewed file response to download its stored
investigation, custody, approvals, process actions, replacement receipts and monitoring
history as JSON. Download the checksum and retain both independently in protected
storage. File bytes, target journal files and credential configuration require their
separate backup workflows. Verify an export offline with Python 3 and no dependencies:

```bash
python3 tools/verify_response_record.py response.json --sha256 <independently-retained-sha256>
```

Hashes detect changes against a trusted digest; they do not authenticate the controller,
prove historical completeness or verify current target state. Oversized histories are
refused as a whole. See [response-record scope and limits](docs/SECURITY_IMPLEMENTATION.md#portable-response-records).

## Accounts, SSO, notifications and keys

**Users** gives administrators a dedicated place to create, disable and edit named accounts, assign roles and reset passwords. An administrator can also reset another user's lost authenticator after confirming the administrator's own password and, when enrolled, one-time code; the reset clears that user's MFA enrollment and revokes their sessions. Each user chooses their own password through **Account → Change password**, entering the current password and confirming the new one. **Account** also manages the signed-in user's authenticator MFA and session revocation. Administrators manage infrastructure and trust; operators can preview/queue patches and refresh repositories; viewers inspect monitoring. The fleet Investigations queue summary remains visible to non-admins, while AI budget, spend, provider errors, admission and capacity diagnostics (including the full `/api/investigation-status` response) are administrator-only.

See the [service API contract](docs/SERVICE_API.md) for the routes and fields available to service tokens.

Administrators can list, issue and revoke named **API service tokens** from **Settings → API service tokens** or through `POST` and `GET /api/settings/service-tokens` and `DELETE /api/settings/service-tokens/{id}`. The page clears the one-time secret from its DOM when dismissed or when leaving the section. Issuance requires a name and an expiry from one second through 90 days, and returns the Bearer token once. The controller stores only a hash of its secret. Use `Authorization: Bearer <token>` for `GET /api/hosts`, `GET /api/hosts/{host_id}/packages` and `GET /api/hosts/{host_id}/spool-health`. Tokens default to viewer reads. Administrators can select 1–100 enabled servers and explicitly allow `POST /api/hosts/{host_id}/actions/refresh` on those servers with an `Idempotency-Key`. Uses and administrative changes are audited. A token cannot patch, approve changes or inherit browser session privileges. See the service API contract for rotation, revocation and replay behavior.

Account and Sign out remain available in the header on mobile. Navigation and action controls reflect the signed-in role; the API independently enforces permissions. Password verification and MFA setup/confirmation share a limit of ten attempts per account in five minutes. A failed verification leaves the current session intact; successful password/MFA changes and session revocation require signing in again.

For OIDC, set `OIDC_ISSUER`, `OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET`, register `PUBLIC_URL/auth/sso/callback`, then bind the provider's immutable subject to an existing local account. Preserve the exact issuer, including any trailing slash. Administrators can list bindings by bounded subject digest and remove a stale binding through the operations API. Reassigning an existing subject requires confirming its current local username; if the binding changes or is removed before the write, the request fails with HTTP 409. The bundled UI does not yet expose binding list/removal controls. SSO uses code/PKCE, nonce/state, validated ID tokens and one-time callback state. Configure MFA at your identity provider for SSO logins.

SMTP requires verified TLS or STARTTLS, with optional private CA support. SMTP and HTTPS webhooks are alternative delivery channels. Alerts use a durable retrying outbox and acknowledgements; delivery is at least once. Administrators also get a fixed-content in-app warning when enabled SMTP or webhook delivery has an open alert with three or more recorded failures; it resolves when that failure condition clears and does not alter delivery retries. Administrators also receive a fixed-text, admin-only in-app notice when verified Debian or Ubuntu inventory shows standard vendor support has ended, Ubuntu Pro entitlement is not observed, or Debian LTS eligibility is unverified. Administrators can also configure a low-severity advance warning in Settings → Patch policy (default 90 days; 0 disables it) before standard support or verified Debian LTS coverage ends; stale or missing inventory never opens that warning. Stale inventory holds the notice state; it resolves when support returns or the host or release leaves scope. Administrators also receive one fixed-text, admin-only in-app notice when the latest scheduled ClamAV scan attempt fails, its receipt is missing or coverage is incomplete, or the scan becomes overdue beyond its configured interval plus a one-hour grace period. The notice resolves when a scan result is recorded, findings are handled by the malware-detection producer, scheduling is disabled or the server leaves scope. Queued/running attempts and enabled policies that never start their first scan remain suppressed, so a stuck attempt or never-started schedule can still leave a coverage gap without this notice; the notification does not start or retry scans. Administrators also get an in-app notification while a server's AI integration is paused. Resuming or deleting the server resolves it, and pausing again reopens it. The notice is advisory: it carries fixed text only and changes no AI or response state. The authenticated shell shows a persistent notification bell and a preview of up to eight recent permission-filtered events that fit the window, with unread severity, escaped reasons, same-origin review links and exact-revision read/dismiss controls. **Mark shown read** applies only to the displayed rows. **Dismiss all** dismisses every current notification visible to your account, including older entries outside the preview. Select **Include dismissed** in the notification center to restore individual entries. The bell links to a deep-linkable notification center with bounded pagination and authoritative unread, dismissed, severity, source and server filters; entries show the current revision's lifecycle. Resolved notification history older than the configured history-retention period is pruned hourly in bounded batches, while active histories are retained; a recurring event returns as a new unread revision. and defensively revalidate same-origin subject links. An authenticated same-origin Server-Sent Events stream carries only a bounded durable digest cursor, then the bell, panel and open notification center refresh through the permission-filtered APIs without replacing filters, changing unrelated forms or stealing focus. The stream revalidates session expiry, revocation, enablement, generation and role, allows 32 connections per controller by default (configurable from 1 to 256), and retains 15-second heartbeats, automatic cursor catch-up and the 30-second polling/visibility fallback. Read/dismiss remains per-user UI state: it cannot acknowledge an operational alert, change an incident, approve AI work or authorize remediation. **Open** on an AI-triage notification opens the exact finding, including for older notifications and findings beyond the first page, or shows **Finding unavailable** when it is gone or not visible. New or escalated unread high and critical notifications also appear as short, non-modal toasts on any page or dialog. At most three appear at once, with a summary toast for overflow. Notifications present at sign-in or reload never toast, and hiding a toast leaves the notification unread. Disconnects during response startup or event delivery now release the bounded notification-stream slot. Production Caddy flushing/timeout measurement, slow-client and connection-exhaustion drills, pruned-cursor gap handling, toasts for lower-severity notifications, multi-controller failover and complete two-browser SQLite/MySQL acceptance remain planned. SSH rotation proves a replacement key works before removing the old target key and records a resumable journal.

**Account → Operations** loads the selected server's saved maintenance windows. Notification forms load saved metadata without returning credentials. Leave a secret blank to retain it, or select its explicit clear checkbox to remove it. If the saved delivery settings can no longer be decrypted, Account → Operations remains available with a warning. Replace the configuration by saving it again; saved secrets cannot be recovered and must be re-entered. Changing the webhook URL or SMTP host, port, encryption mode or username requires providing or explicitly clearing the secret. Saving the other delivery channel replaces the current channel. **Activity** lets administrators cancel queued operations before execution; a linked release plan is also cancelled and needs replanning. Queued file/process responses and related security work can be cancelled while response holds remain, with linked unstarted records reconciled locally. Cancellation does not undo target work or release prior, unrelated or uncertain holds; running and recovery-required jobs still require the existing review workflow.

## Workers, databases and backups

Compose separates the web app, worker and Caddy services. Keep one web process. Scale workers on the same host with:

```bash
docker compose up -d --build --scale worker=3
```

For a controller with separately scaled workers on the same Docker host, use the fixed `compose.controller.yaml` (app and Caddy) and `compose.worker.yaml` (workers on the controller's existing data volume) files. See *Fixed controller and worker files* in [Compose configuration](docs/COMPOSE_CONFIGURATION.md).

For the worker project, copy `.env.worker.example` to `.env.worker`, review it, and pass it with `--env-file` when starting `compose.worker.yaml`. The template contains only worker-role settings and is ignored by Git and Docker builds; it also prevents a controller `.env` in the same checkout from supplying variables to the worker project. It does not provision remote-host secrets or shared state; controller-only GCP installation is available as described below, while join-worker installer mode remains open.

For a controller-only project, copy `.env.controller.example` to `.env`, review it, and set the administrator password, domain and public URL before starting `compose.controller.yaml`.

On Google Cloud, `./install-gcp.sh --mode controller` configures this controller-only setup and checks gcloud access inside the running app. The default `--mode complete` keeps the bundled worker. Start workers separately with `compose.worker.yaml` and `compose.worker.gcp.yaml`, or join them from the same checkout with `./install-gcp.sh --mode worker [--workers N]` (1–16 replicas, default 1). Join-worker mode reuses the controller's recorded project, zone, identity, data volume and database, creates a private `.env.worker` when needed, and starts only a separate worker Compose project. Use `./gcp-compose.sh --workers` for later worker operations; it refuses if `.env.worker` names the controller project. Recorded mode switches are refused before files are written. If an existing Compose deployment has no recorded mode, inspect its running services first: an already-running worker may be left as an orphan. Remote-machine workers are not provisioned by this mode and remain unsupported. It contains controller and Caddy settings without worker pools, IDs, drain settings or the worker data-volume name; `MRPATCHY_EXPECTED_WORKER_IDS` stays empty for role-file replicas. `.env.example` remains the template for the complete installation.

For GCP deployments using the split role files, pair `compose.controller.yaml` with `compose.controller.gcp.yaml` and `compose.worker.yaml` with `compose.worker.gcp.yaml`. Do not layer `compose.gcp.yaml` onto a role file because it adds a partial service for the other role. Build and upgrade both roles from the same checkout because they share the `mrpatchy:gcp` image tag. For Workload Identity Federation, `./install-gcp.sh --credential-dir` also writes `compose.controller.gcp-auth.json` and `compose.worker.gcp-auth.json`; add the matching file after the role's GCP overlay instead of `compose.gcp-auth.json`. See [Compose configuration](docs/COMPOSE_CONFIGURATION.md#google-cloud-iap-runtime-with-the-role-files).

Workers claim durable SQL jobs and coordinate with per-host locks; one elected coordinator polls and schedules. SQLite workers must share the same local app volume. Separate worker hosts require MySQL plus consistent shared identity/encryption storage; unrelated disks or SQLite over NFS are unsupported.

Fleet and per-server Activity history keeps stable newest-first ordering. On MySQL, paginated history uses the existing ordered job-history indexes so small pages do not sort the retained jobs table; SQLite keeps its existing query and index selection.

Configure MySQL host, port, database, credentials and verified TLS in **Settings → Database**. Saving stages the destination without changing the running database. **Test connection** checks the entered MySQL values, including unsaved edits, from the serving controller: it verifies TLS and the host name when enabled, authenticates and runs only `SELECT 1` within a five-second overall deadline, and reports a sanitized category such as timeout, connectivity, TLS, authentication, access or missing database. It never stages settings, switches databases or creates objects, and a success does not prove migration privileges, schema compatibility or HA readiness. The displayed offline workflow stops app/workers, checks the source and empty destination, copies all application tables, verifies row counts/content fingerprints and activates the destination only after success. SQLite ↔ MySQL is supported; the source is preserved. The offline CLI reports progress and sanitized stage/cause diagnostics on stderr, keeps results as JSON on stdout, and accepts `--verbose` for bounded technical context. See [database migration and recovery](docs/DATABASE_MIGRATION.md).

For a new deployment without existing data, you can still configure MySQL 8+ through `.env` and recreate **both app and workers**:

```dotenv
DATABASE_URL=mysql+pymysql://mrpatchy:URL_ENCODED_PASSWORD@db-host:3306/mrpatchy?charset=utf8mb4
```

Switching the URL does not migrate existing data. After an offline migration, the encrypted active profile overrides `DATABASE_URL` for both app and workers. Configure verified database TLS for remote deployments.

Use [the encrypted restic workflow](docs/ENTERPRISE_RECOVERY.md#complete-encrypted-off-host-recovery) to back up the database, encryption key, complete SSH rotation directory, retained controller evidence, vendor/YARA bundles and trust keyrings, local GCP credential state and TLS/Caddy volumes. Format-2 bundles record per-file coverage and reject changed or unsafe state before activation; legacy bundles explicitly warn that evidence/trust recovery is unverified. Stop **all app and worker replicas** first. SQLite sources must exist, pass integrity checks and contain the application tables; a missing path cannot create an empty successful backup. Restore verifies content into staging before activation into empty destinations. Protect `.env`, IdP/database secrets and restic credentials separately through your infrastructure recovery procedures. For scheduled readiness evidence, the [verification procedure](docs/ENTERPRISE_RECOVERY.md#scheduled-verification-receipts) shows how `check --receipt` and staged `restore --receipt` write local version-2 receipts; uploads remain a separate administrator action, and receipts never activate a restore.

For opt-in weekly backup checks, follow [the isolated verification guide](docs/PATCH_READINESS.md#weekly-isolated-restore-check). The timer verifies a recent host-specific restic backup in temporary storage without activating it. It is disabled until installed and enabled on the verification machine.

The older `scripts/backup.py` is a limited SQLite export; use `scripts/recovery.py` for full deployment recovery. Test restores before relying on them.

Administrators can record recovery drill receipts with `POST /api/recovery/receipts` and read derived readiness with `GET /api/recovery/readiness`. Submit version-2 receipts in backup → archive verification → isolated restore → application recovery order (boot recovery is optional). Keep each returned receipt ID for the next stage's `parent_id`. Every stage must repeat the same backup ID, archive SHA-256, environment, adapter, database and trust identities and key fingerprint, and record when the key was last verified. Readiness needs a current, successful, matched chain, restore evidence covering the declared backup scope, and key custody recorded as `external`. Receipts are operator attestations: recording one never runs a backup or restore, and readiness is not proof that a deployment is recoverable.

## Upgrade

1. Back up the database and all persistent volumes with app/workers stopped.
2. Pull `main` and review `.env`. Drain workers first (**Activity → Workers → Drain worker**) or wait for running jobs to finish, then run `docker compose up -d --build`. Compose lets active worker jobs drain for up to `MRPATCHY_WORKER_STOP_GRACE_PERIOD` (default `8100s`, or 2h15m); `docker compose stop -t <seconds> worker` overrides that wait for an explicit stop.
3. Use **Servers → Manage → Finish / verify installation** to upgrade each managed bridge/collector. Legacy bootstrap targets may require a fresh installer run through a trusted console first.
4. Regenerate unexecuted release plans after updating helpers; old plans cannot authorize changed runner, bridge or recovery/validation code. Do not update helpers while a release upgrade is running.
5. Review queued jobs: jobs created before recovery-policy capture cannot inherit an enabled reboot/rollback policy; resubmit them after reviewing the policy.
6. Reconcile interrupted/recovery-required jobs before resuming those hosts. Review new provenance identities rather than automatically transferring old approvals.

On an existing Google Cloud install, re-run `install-gcp.sh` once so `.env` records the GCP compose files, project and zone; until then, use `./gcp-compose.sh` for upgrades, migrations and TLS changes so the gcloud runtime and IAP connectivity remain active.

Schema initialization is idempotent. MySQL upgrades need ALTER privileges for existing timestamp/package-state migrations.

## Validation and development

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt -r requirements-lint.txt
ruff check --no-cache --select F app target scripts tools
ruff check --no-cache --select F821 tests
python -m pytest -q
npm ci
npx playwright install chromium
npm run test:ui
```

CI runs on Node 24-based GitHub Actions (`actions/checkout`, `setup-python` and `setup-node` v7) on runners pinned to `ubuntu-24.04`, and uses Node.js 26 LTS for browser checks. Adopting Ubuntu 26.04 is a deliberate change validated by a full CI run, not an `ubuntu-latest` rollover. A fast `static` job checks development metadata, pinned Ruff Pyflakes rules for undefined names/redefinitions/unused imports (undefined names only in tests), Python byte-compilation, every tracked shell and JavaScript file, and both Compose configurations. It also runs `pip-audit` against the hash-locked Python runtime requirements and rejects vulnerabilities without an active owner/reason/expiry exception; this needs the PyPI advisory service and does not cover npm tooling, base-image packages or live GitHub alert state. The separate `integration-version` merge gate stays red until the coordinator prepares a newer application version and a PR-linked changelog entry; see the [development coordination workflow](docs/DEVELOPMENT_COORDINATOR.md). The MySQL suite is split by test file across four jobs, each limited to 45 minutes and reporting its 25 slowest tests; The SQLite suite runs serially in the `tests` job, limited to 60 minutes inside a 75-minute job so the Docker and TLS smoke checks that follow are not cancelled; reproduce one locally with `MRPATCHY_TEST_SHARD=1/4 python -m pytest -q`. Pull request runs are superseded by newer pushes to the same pull request. Every push to `main` is verified in full. It covers SQLite/MySQL, signed repository fixtures, real SSH enrollment/rotation on Ubuntu, Debian, Fedora and AlmaLinux, signed/unsigned RPM installation checks, Docker HTTPS startup, desktop/mobile browser flows and an encrypted SQLite restic restore drill. Regression coverage includes orphan quarantine, policy approval, lost SSH replies, worker restart/recovery deadlines, original-system rollback verification, pinned Debian upgrade stages, dependency markings, stale browser responses, secret filtering, missing-database refusal, exact OIDC issuers and provenance uncertainty.

Repository, trust and schedule dialog submissions are one-shot while pending. Opening another dialog keeps it intact; an earlier result is shown globally for the same signed-in session and is suppressed after sign-out. Closing a dialog does not cancel the submitted operation.

Late manual-response-plan approvals and patch confirmations also leave newer dialogs intact. Patch success or failure is reported globally for the same session when its original dialog has been replaced; stale-session feedback is suppressed. Manual-plan approval remains a record of review and executes no target response action.

Browser regressions also exercise all three roles, 320px/390px layouts, account access, persisted maintenance and SMTP settings, queued cancellation, inline dialog errors, duplicate patch clicks, and delayed responses after navigation, dialog dismissal or sign-out.

Real distribution release upgrades, Raspberry Pi/systemd hardware, live IdP/SMTP/custom-ACME services, kernel eBPF attachment, bootable filesystem rollback and off-host provider connectivity require acceptance tests in your environment. The existing MySQL CI suite does not constitute a MySQL dump/import disaster-recovery drill.

Generate documentation screenshots with `SCREENSHOT_DIR=/tmp/mrpatchy-shots npm run test:ui`. Screenshots use illustrative fixtures and documentation-only addresses, not live infrastructure.

## Documentation

- [Google Cloud VM connections and IAP setup](docs/GCP.md)

- [Server workspaces, tabs and permissions](docs/SERVER_WORKSPACES.md)
- [Fedora, RPM and DNF/Yum support](docs/RPM_SUPPORT.md)
- [Operations and troubleshooting](docs/OPERATIONS.md)
- [AI diagnostics, update scores, expected installation and package history](docs/AI_AND_PACKAGE_HISTORY.md)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Enterprise configuration and recovery](docs/ENTERPRISE_RECOVERY.md)
- [Secret custody inventory and key-rotation design](docs/SECRET_CUSTODY.md) (design only; not implemented)
- [Database settings and offline SQLite/MySQL migration](docs/DATABASE_MIGRATION.md)
- [Distribution release upgrades](docs/RELEASE_UPGRADES.md)
- [Current capability and delivery-status matrix](docs/CAPABILITY_MATRIX.md)
- [Post-review fixes](docs/REVIEW_FIXES.md)
- [Latest code and interactive browser review](docs/FULL_REVIEW_2026-10-25.md)
- [Historical reviews](docs/COMPLETION_REVIEW.md) and [expansion checkpoint](docs/OPERATIONS_EXPANSION.md)

Central administrators and holders of target SSH keys can deploy root code. Protect the management network, accounts, database and secret volumes accordingly. A compromised target root/kernel can forge telemetry; hashes are not remote attestation.

### Google Cloud runtime and agent maintenance

Use [`install-gcp.sh`](install-gcp.sh) to build a controller runtime containing
Google Cloud CLI for both app and worker. See [GCP setup](docs/GCP.md) for attached
service-account/federation prerequisites and IAP enrollment. Each server's
**Agent health** tab exposes version/drift checks and opt-in automatic helper
maintenance; [Agent maintenance](docs/AGENT_MAINTENANCE.md) documents verification,
retry limits and cases requiring trusted-console recovery. Manual agent upgrades
require a review confirmation, and the check and upgrade controls stay disabled
while either request is pending in the current Agent health view.

Administrators can manage the automatic agent-upgrade and repair defaults through
`GET/PUT /api/settings/agent-maintenance`. Both defaults remain off until explicitly
enabled. A server inherits each global value unless its agent policy stores an
explicit `true` or `false` override; sending `null` or omitting that field from the
per-server update restores inheritance. Agent-health responses identify the global
values and whether each effective value is inherited or overridden. Global saves
use the supplied expected values and return HTTP 409 when another save wins or the
coordination lock cannot be obtained, rather than replacing a newer policy.
**Settings → Agent maintenance** edits the fleet defaults, and each server's
**Agent health** tab offers Use global default / On / Off for each option with
inherited and override indicators.

Scanner incidents now offer **Related evidence** to pivot across stored scanner,
process, startup/custom-file and package-integrity records on that server. Exact
hash matches, path-only matches and changed bytes are labeled separately. Searches
are bounded and paginated; matches do not establish causation or authorize response.
See [the implementation checkpoint](docs/SECURITY_IMPLEMENTATION.md#cross-source-incident-evidence-pivots).

Administrators can assign a scanner incident to an enabled administrator and append investigator notes from **Server → Security → Owner & notes** or through the API: `GET /api/hosts/{host_id}/security/incidents/{incident_id}/case`, `PUT …/owner` and `POST …/notes`. Assignment needs the current ownership revision and a 10–4000 character reason. Both actions are audited and appear on the incident timeline. They never change incident state, evidence or plans, or authorize a response, and they return HTTP 409 while the server has an active operation. There is no UI for them yet.

The **Incident case** dialog also lets administrators set a finding's severity and optional response deadline. The server computes overdue status, excludes resolved and false-positive findings, and records revision-checked changes in the audit log and timeline. Deadlines use whole Unix seconds and display in browser-local time. These fields do not change incident state, evidence or response authorization.

Expand **Suppression records** in the same dialog to review an exact detection, create a time-limited record for this server or revoke a record with a reason. The controller rejects changed evidence on creation and stale records on revocation. Matching exceptions pause scanner notifications and reduce attention counts. Cases and overdue reminders stay visible. Changed evidence, expiry and revocation restore attention.

Use **Recovery progress and related detections** to link recorded scans by SHA-256 and document a patch and subsequent verification. These manual records leave the incident state unchanged. See [incident case records](docs/checkpoints/343.md).

Each server workspace includes an administrator **AI integration** pause/resume control.
Pausing blocks new provider calls for that server, including queued security proposals,
triage follow-ups and shared update scoring. Other servers and non-AI operations
continue; historical results remain visible. In-flight requests must finish before a
state change can save (409 means retry; state unchanged). Resume respects global AI
settings and quotas. Administrators can also set that server's process-investigation
occupancy from one to four slots; legacy policies retain the two-slot default, and
lowering the value does not cancel live work. Reasons and policy changes are audited.

**Server → Security → Export scanner record** downloads bounded scanner receipts,
incidents, reviews and advisory plans without requiring quarantine. It also works in
retained server history. The record excludes raw scanner output, file payloads,
startup/package inspections and file-response custody. Protect the sensitive JSON and
retain its checksum independently; verify it offline with
`python tools/verify_response_record.py FILE.json --sha256 TRUSTED_DIGEST`.
Exports refuse oversized histories (1,000 rows/section, 16 MiB); this does not enable
automatic retention, deletion or external immutable storage. See the
[scanner-record scope](docs/SECURITY_IMPLEMENTATION.md#portable-per-server-scanner-records).


Manual scanner AI response plans offer an opt-in **Include related execution and
integrity evidence** review. This shares bounded historical identity matches and
coverage gaps, retains an inspectable evidence snapshot and rejects changed evidence
at generation/approval. Automatic plans remain scanner-only; no AI plan executes a
response. See the [implementation checkpoint](docs/SECURITY_IMPLEMENTATION.md).

For rsnapshot, Startup Files checks scheduled levels against their selected configuration. A refreshed agent can collect up to 16 included files across alternate root jobs below /etc. Missing observations leave the level unchecked. See [rsnapshot evidence and limits](docs/checkpoints/1530.md).

Use **File integrity → Browse startup files** to search bounded stored startup metadata, review baseline-change labels and inspect mechanism/collection gaps. For Debian-family request-key files, newer agents report optional package-provenance evidence in the Startup Files API (custom, modified, package-owned but not verified, or unknown), and the Startup Files card displays its class, basis, verification strength and collection gaps. RPM and older agents may report it as not collected or not reported. This origin evidence comes from the target's unauthenticated package database; it is not a safety verdict and does not authorize a response. RPM evidence, authenticated vendor artifacts and AI classification remain tracked in #1632. Newer agents also reduce `/etc/default/ifplugd` and the API assesses its init and udev arguments; Startup Files now displays the reduced `/etc/default/ifplugd` evaluation, including boot and hotplug starts, skips and coverage gaps, with collection-time interface and daemon evidence when available. Older agents and withheld observations retain a blocking gap, and the action details use stored metadata only. Updated agents also list individual cron jobs parsed from `/etc/crontab`, `/etc/cron.d` and user crontabs: line, schedule, account and a bounded command, plus the SHELL and PATH the crontab assigns above each job (or that the cron default applies; cron daemon defaults, `/etc/environment` and PAM environment are not evaluated). Credential redaction of the command is best-effort and pattern-based, and standard input after an unescaped `%` is not stored. Comparisons, incidents and AI evidence stay metadata-only. Run-parts scripts, anacron and at queues, referenced scripts and origin remain unassessed. Startup Files shows TCP wrappers commands, first-match reachability, local package evidence and visible libwrap mappings. Explicit startup advisory requests include command types and reachability without sending command text or process names. See [TCP wrappers limits](docs/checkpoints/1390.md). Existing baselines list newly covered TCP wrappers tables and rsnapshot configuration as newly in scope. Updated agents also report the lstat kind and execute bit of literal DKMS hook paths from each captured `/usr/src/<module>-<version>/dkms.conf`; Startup Files marks known hooks as running or skipped without following symlinks, reading hook contents or running them. Hook values from `/etc/dkms` overrides, module registration and kernel mapping remain unobserved; the mapping assumes the default source tree and DKMS's source link/build copy semantics.

A separate pure D-Bus activation contract evaluates captured `.service` directory entries and reports bus-name winners and start paths without reading files, starting services or authorizing actions. Evidence gaps remain unresolved; the contract is not connected to endpoint collection or inventory.

After **Finish and verify installation**, Mr Patchy follows the deployment job and opens that server’s Overview only after backend verification succeeds. This tab retains the success notice and restores pending progress after reload. Failures stay on the verification step with Activity and explicit retry controls. An unconfirmed submission is checked against server job history rather than replayed; ambiguous results require Activity review. Closing the dialog does not cancel work. **Stop tracking** clears only this tab’s progress, not the server or job. Progress is scoped to the signed-in account in browser session storage; a different browser/tab can use Manage → Finish / verify installation and existing active deployment jobs.

Server workspaces use primary **Overview / Packages / Security / Settings** tabs (subject to role and server state), plus **More sections** grouped into updates/history, investigations/evidence and administration. Existing deep links still work. Package search and Updates only filters are remembered per server and separately for the fleet view while signed in, including when refreshing or returning with Back/Forward. Signing out or reloading clears these in-memory filters; patch selections are never restored. See [UI design and migration inventory](docs/UI_DESIGN.md#screen-migration-inventory).

The Servers directory has local name/address/architecture search, enabled/disabled filters and 24-server pages. Administrators also see an **AI paused** badge on paused servers and can filter by the stored per-server pause setting; this does not indicate global AI readiness. Filters/page position survive navigation and in-app refresh while signed in, then clear on full reload/sign-out. Each server’s Overview has **Summary**, **System & collector**, and **Patching status** pages with deep links (`#servers/ID/overview/system`, `#servers/ID/overview/patching`); switching servers keeps the selected Overview page. Server controls and backend verification/approval rules are unchanged.

On **System & collector**, SSH configuration shows six read-only checks against expected settings, with measured values, evidence freshness and guidance. Inventory refresh updates that evidence; collection uses global sshd defaults and leaves target configuration unchanged. `Match` blocks and alternate configuration files are not evaluated, and missing, failed, malformed or stale evidence is shown as unknown.


### Worker registrations and cooperative drain (v0.9.0)

**MySQL upgrade from before v1.232.0** — [Drain and stop all scheduling processes](docs/checkpoints/1969.md) before preparing the schema and restarting matching versions. Scheduler job commits now require a current ownership epoch on the writable primary.

Administrators can open **Activity → Workers** (`#activity/workers`) for registered
scheduler runtime self-reports: identity/boot ID, source version, configured runtime
type, heartbeat, uptime, coordinator flag and actual executor capacity/active work
at the report time. Periodic reports are written every 15 seconds, with immediate control/state transitions, and become stale
after 120 seconds. Future heartbeats beyond a five-second tolerance are unknown;
version mismatch is shown separately. Registration reports do not verify containers,
secrets, targets or completed jobs. Separately, the administrator Workers page and the
existing deployment-health view report each durable-file consumer's category and the
current backend's shared-storage capability assessment. The local filesystem's unmet
requirements are informational for single-controller deployments. This bounded,
declaration-based report exposes no paths or secret values, does not inspect files, and
does not verify a shared backend or native HA. Older workers do not register; an empty
list does not mean no worker is running.

The existing complete Compose deployment sets `MRPATCHY_RUNTIME_ROLE=worker`, so
its worker entrypoint prepares `/data` and skips `/tls` and `app.tls`; app/Caddy
bootstrap is unchanged. It also reports `MRPATCHY_DEPLOYMENT_TYPE=docker`. Other
worker processes report `process` unless explicitly configured. Metadata reads the
single `APP_VERSION` authority without importing the web application.

Optionally set `MRPATCHY_WORKER_ID=patchy-worker-01` for one worker instance. Every
simultaneous instance needs a unique, case-sensitive ID. A named cross-process lock rejects a
collision; detected loss or uncertainty exits before the next scheduling work.
Without an ID, each runtime generates an identity once and keeps it in `DATA_DIR/worker-identities/`, so restarts and upgrades reuse the same registration; replicas sharing a data volume get distinct identities. Explicit stable IDs reuse
the current registration across restarts and get a new boot ID; registration/stop
events remain in audit. Generated/stale registrations are retained with no automatic
cleanup yet. Leave the ID unset for Compose replicas unless each instance can be
configured uniquely. Graceful shutdown records stopped after pools finish; abrupt
loss is inferred only from stale heartbeat, never successful remediation.

Rebuild/restart the controller and workers to enable reporting. No schema migration
or target-helper update is needed: records use the existing settings/audit tables,
which are already included in offline database migration. Existing job claims,
per-host/recovery locks, coordinator election and operational approval boundaries
are preserved. Defaults remain 2 jobs/8 polls/4 AI tasks. Supported separate-host workers,
shared secrets/artifacts/state preflight, expected-node
inventory, controller/endpoint/GCP health and full deployment acceptance remain
planned; this view does not complete remote-worker deployment or the unified dashboard.


Administrators can **Drain worker** or **Resume admission** beside its identity in
Activity → Workers. Review the exact boot and enter a reason. Requests persist in
the database and audit trail, target that boot only, and reject stale revisions,
stale/stopped workers and source-version mismatches. A restart creates a new boot
that does **not** inherit the old drain request, even with a stable worker ID.

The UI separates the requested revision from the worker's observed revision.
The worker checks control state before each admission tick (normally every second),
then releases coordinator leadership and stops scheduling/claiming new jobs, polls,
AI tasks, notifications and cleanup work. A tick already in progress can finish.
Assigned work, including queued executor polls and a whole assigned AI cycle,
continues under its existing locks/policies. **Draining** means assigned work is
finishing; **drained** means this boot reports no assigned work and admission is
paused. Neither means the process exited or that maintenance/recovery is safe.
Refresh to verify the current boot, observed revision and fresh state. If all workers
are drained, background collection/schedules/scanning/AI/notifications wait; the
controller can still accept operations into the database queue. Resume respects
all existing global AI, server AI pause, lifecycle and response controls.

Unreadable/invalid control state blocks the current admission tick. Heartbeats
then expire if reporting cannot resume; no operation is marked successful as a
result. Requests, worker acknowledgement, drained transitions and stops are audited.
Use existing operation/recovery views for failures; drain never clears a hold or
replays an interrupted mutation. Abrupt process loss retains existing recovery
semantics. This is a local/shared-state foundation, not remote maintenance acceptance.

Set startup-only `MRPATCHY_JOB_CONCURRENCY` (1–8, default 2),
`MRPATCHY_POLL_CONCURRENCY` (1–32, default 8) and `MRPATCHY_AI_CONCURRENCY`
(1–8, default 4; set 1 for serial operation) in `.env`, then recreate the worker.
Set `MRPATCHY_EVENT_POLL_SECONDS` (1–30, default 30) to request event-only
pulls between 30-second host snapshots. Recreate the worker after changing it.
At 30, only unfinished drains request an extra pull. These become eligible one
second after completion. Idle pulls require spare polling capacity. A busy
server or slow transport can increase the effective interval. Extra pulls use
SSH and can increase CPU and network usage. See [event delivery](docs/checkpoints/106.md).

Set `MRPATCHY_AI_HTTP_CONNECTIONS` (1–64, default 16) and recreate both the app
and workers to size each process's reusable AI provider HTTP pool. Activity →
Workers reports this transport ceiling separately from AI task capacity. Direct
worker/embedded processes use the same variables. Invalid values refuse startup.
The executor limits size the real worker pools; the HTTP setting does not raise
task concurrency, override provider limits or guarantee throughput. Poll/notification
work shares the poll pool; process investigations and update scoring share AI slots.
To reserve one coordinator AI thread for update scoring, set `MRPATCHY_AI_RESERVE_SCORING_SLOT=1`
(default 0) with `MRPATCHY_AI_CONCURRENCY` of at least 2, then recreate the workers. Idle scoring
capacity stays reserved while that worker is coordinator; a value of 1 with fewer than two AI threads
refuses startup.

For opt-in overlap of update-scoring batches on different servers, set
`MRPATCHY_AI_SCORING_CONCURRENCY` (1–8, default 1) no higher than
`MRPATCHY_AI_CONCURRENCY`, then recreate the workers. It shares the configured AI
executor and provider controls; it adds no threads or capacity. The scheduler
retains the scoring fleet fence until its assigned batch group drains, and a host
is not scored by two active batches.

Independent servers can undergo process triage concurrently. Each server has an
administrator-configurable process-investigation occupancy of one to four AI slots,
defaulting to two for legacy or absent policy. Each subject remains exclusive under
its durable renewable claim; additional same-server investigations wait when the
configured bound is reached. Lowering the bound preserves live leases and blocks new
admission until occupancy falls below it. Policy pause/resume
and server lifecycle changes reject live claims, and delayed admission rechecks the
current lifecycle before starting. Existing hourly/rate/spend admission and
ownership/evidence checks still apply before calls and acceptance. Newly admitted process-triage work favors the eligible server with fewer live claims, then the durable least-recently admitted server turn, before choosing the oldest eligible observation. Same-server slots remain available when no less-occupied eligible server is waiting. The coordinator
schedules update scoring, alternating purposes even with one AI slot. Claims expire
after 120 seconds without renewal; interrupted attempts retain the existing recovery
delay and finite retry limits. A lease cannot cancel an already sent request or
guarantee exactly-once billing. The full model, evidence and conditional
SSH/follow-up flow remain unchanged. Broader cross-purpose fairness,
provider-specific quotas, native complete-context collection and complete
multi-controller failover acceptance remain unfinished.
v1.30.0 adds exact-context contradiction invalidation and linked review for the
complete exact candidates described below.

The Investigations/AI activity views report active claims, queued work and fresh
reported AI capacity. Workers report actual active task counts and configured
capacity, including draining capacity; these reports are not a readiness guarantee.
Higher concurrency increases database/target/provider load and can consume shared
admission or daily spending capacity sooner. No provider invoice guarantee is implied.
Set AI concurrency to 1 to preserve serial resource use.

### Shared smooth-rate admission (v1.31.0)

Every existing billable Responses API call now crosses one durable fleet-wide
admission boundary. **Shared smooth rate throttle** spaces independent logical AI
work starts evenly and never accumulates a burst. Required second-stage calls stay
inside their admitted work item while rechecking pause/lifecycle policy. The next
eligible time is retained across controller/worker
restarts and shown in AI worker status. Competing SQLite/MySQL workers serialize the
reservation before any provider request or usage receipt is created. A refused start
does not call the provider or consume a triage retry attempt.

**Settings → AI & models → Usage limits** shows the rate and budget inputs
for the selected mode. Changing modes preserves saved inactive values. Fresh
installations use a shared rate. On upgrade, configurations with no saved mode
or a saved legacy mode move to the lowest of the old investigation limit, the
scoring limit when scoring is enabled, and ten starts per hour. All purposes
share this rate. Startup records the change once. The old per-purpose fields
remain readable for compatibility and have no effect on migrated installations.
The API rejects attempts to select the retired mode. Existing shared rates,
daily caps, combined limits and unthrottled settings are unchanged.

**Unthrottled by Mr Patchy** removes this application pacing only. Finite AI worker
concurrency, provider limits, global/per-server pause, lifecycle checks, roles and
data-sharing controls still apply. Invalid local model/key configuration is rejected
before a reservation.

### Daily spend admission (v1.32.0)

Settings offers **Daily spend cap** and **Rate throttle + daily spend cap** alongside
rate-only and unthrottled modes. Capped modes atomically reserve a conservative USD
ceiling before every current provider call, using bounded request bytes, maximum
output tokens, requested tier and a versioned exact-model public price catalog.
Unknown models, tiers, tool fees, output bounds or long-context pricing fail closed;
they are never admitted as free. Rate-plus-cap work reserves budget before consuming
a smooth-rate start.

Changes to the admission mode, shared rate, daily cap, reset timezone
and update-scoring opt-in are revision-checked. A save made from a stale Settings
view is refused with a conflict, and the entered values stay in the form, instead of
overwriting another administrator's change. Partial `PUT /api/settings/ai` requests
keep omitted stored values rather than resetting them to defaults.

Valid provider usage reconciles the ceiling to a retained estimate. Transmitted calls
without reliable pricing or usage—including timeouts and interrupted workers—keep the
full ceiling counted. Unsent failures release their reservation, including a confirmed
local connection-pool timeout before a provider request is sent. The separate ledger
is not deleted with diagnostic AI history and exposes settled, reserved, uncertain,
remaining and next-reset values in Settings and AI worker status; each response derives
its budget and rate details from one saved-configuration read. The administrator
sets the USD/day amount and explicit IANA reset timezone; mode, cap and timezone
changes are audited. Changing the reset timezone retains unreleased spend while
its original admission window is still open, alongside spend in the current local
day; it does not silently restore that budget. Estimates use published token prices
and may differ from the provider invoice.

In capped modes, AI Settings also shows how many counted transmitted calls await
reconciliation and the oldest retained reservation time among them. This includes
calls from still-counted prior windows. The time is the reservation time, because the
ledger keeps no separate transmission timestamp. The same notice splits the unreconciled
amount into sent calls still awaiting reconciled usage and calls with a recorded uncertain
outcome; both count toward the cap. When retained uncertain charges reduce the headroom
under an enabled daily cap, administrators receive one in-app notice that opens AI Settings;
the existing exhaustion notice takes over if the cap fills. Queued process investigations whose own reservation exceeds the remaining headroom but still fits the whole cap also receive an admin-only `daily-cap-deferred` in-app notice when capped-mode, usable-key, pricing and minimum-headroom checks pass. It checks up to 50 oldest eligible investigations, reports the largest deferred quote and budget/reset context, and is read-only; other paid paths remain outside this slice.

A confirmed local HTTP connection-pool timeout receives a short local retry delay
without creating or changing the fleet-wide provider backoff. Provider and ambiguous
network timeouts still apply the shared cooldown and conservative spend accounting.

While an active shared cooldown is in effect, an administrator can review its sanitized reason, consecutive-failure count, recorded time and next eligibility in **Settings → AI**. Clearing requires confirming `CLEAR BACKOFF` and entering an audit reason; a stale or expired review is rejected instead of erasing a newer cooldown. The action sends no provider or target request and does not bypass local retries, rate/budget limits, pause, lifecycle or concurrency controls.

The shared OpenAI Responses API client validates outgoing JSON against a
2,000,000-byte UTF-8 limit before spend and rate admission. Invalid or oversized
requests receive a redacted local error without contacting the provider.

Pooled OpenAI Responses API replies are limited to 2,000,000 decoded bytes and
accept gzip or uncompressed bodies. Oversized or invalid replies produce a
redacted diagnostic without accepting partial output or retrying automatically.
A sent request with unavailable usage keeps its conservative spend reservation.

Administrators can inspect retained estimates for the trailing 7, 30 or 90 days in
AI Settings. History is grouped by the reset time and IANA timezone persisted with
each ledger entry, so later timezone changes do not rewrite prior windows. Settled
calls use their retained usage estimate; reserved, transmitted, uncertain and other
unreleased calls retain their conservative ceiling, while released unsent attempts
are excluded. The report contains bounded aggregate windows only, never provider,
model, credential, prompt, evidence or response details. At most four reset/timezone
groups per requested day are returned, with an explicit truncation notice if heavier
configuration churn exceeds that bound. These local public-price estimates are not
provider invoices. Administrators can filter them by the exact IANA timezone recorded with each ledger window. Filtering occurs before grouping and the window limit; clearing restores the all-timezone report without changing current or unsaved budget settings. Administrators can also download these same bounded totals as CSV using the applied period and timezone filter; formula-leading retained text is neutralized, and truncated exports are identified. The file remains a local public-price estimate, not a provider invoice.

The controller checks public token rates automatically in the final seven days of
catalog validity. In **Settings → AI & models → Usage limits**, administrators can use
**Check now** or turn off both scheduled and manual network checks. Only OpenAI's
[pricing page](https://developers.openai.com/api/docs/pricing) and, when its price
is missing, the [GPT-5 mini page](https://developers.openai.com/api/docs/models/gpt-5-mini)
are requested. No API key or fleet information is sent.

A successful check starts a 30-day window. Changes above twice or below half the
active price require **Review and confirm prices**. Administrators can still verify
rates manually for 1 to 30 days, including when network checks are off. New calls
use the newest verified catalog. In-flight requests keep their original prices.
A failed check leaves the expiry unchanged. Daily and combined caps block admission
when the catalog expires or cannot be read. During the final seven days, administrators receive a durable medium-severity
operational and in-app warning; it escalates and reopens delivery at expiry, then
directs administrators to re-confirm prices in Settings, and
resolves after a verified refresh or confirmation, or when applicable cap enforcement is disabled.
Rate-only, unthrottled and globally disabled AI modes retain their existing
controls and do not receive this spend-guard alert.

Daily accounting returns at most five exact-money status totals without loading
ledger entries as application objects. SQLite preserves the existing nine-place
Numeric read precision; MySQL sums native DECIMAL values. Eligible ledger scanning
remains O(N) under the shared admission lock; broader concurrency work remains open.

Exact durable defer/resume for every manual/plan path, automated or signed catalog
updates, invoice reconciliation and full SQLite/MySQL failover/reset acceptance
remain required before the shared controls program is complete.

### Shared provider backoff (v1.33.0)

Every current billable provider path checks one durable fleet-wide transient-failure
floor before budget and rate admission. A valid provider `Retry-After` is retained
up to 24 hours; longer delays are capped and reported for administrator review.
Transient 408/429/5xx responses, connection failures and timeouts without a
valid floor use bounded exponential backoff with full jitter from 30 seconds up to 30
minutes. The sanitized state is shared across controllers and workers, survives
restart and is cleared by the next completed/non-transient provider response that
started after the latest recorded failure. An older parallel success cannot erase a
newer floor.

No automatic HTTP replay occurs: each transmitted attempt still has one receipt and,
in capped mode, one reservation. Calls blocked by the shared floor create neither a
receipt nor a rate/budget reservation. Process investigations remain durably queued
at the shared eligibility time without consuming another attempt, and manual retry
cannot bypass it. Settings and AI worker status show consecutive transient failures
and the next eligible time.

An administrator can review and clear the shared floor with the audited
`POST /api/ai/provider-backoff/clear` API. Clearing it also releases investigations
waiting only on that provider deadline, including waits created after a claim.
Longer local retry delays, attempt limits and other admission controls remain in
force. An expired provider deadline is immediately eligible; local exponential
backoff is kept separate and does not itself block a manual retry as a provider wait.

Already concurrent in-flight calls cannot be recalled after another call discovers a
provider floor. Exact durable queue/resume for every manual plan and connection-test
request and full multi-controller failover acceptance remain unfinished.

### Durable update-scoring deferral (v1.34.0)

An update-scoring batch refused by the shared rate, spend or provider-backoff boundary
now remains durably deferred at its exact next eligibility rather than becoming a
generic error subject to an unrelated one-hour retry delay. The Packages assessment
and AI worker status explain that retained state and show its next eligible time. No
provider request, rate start or budget reservation is created by a pre-send refusal;
a transmitted transient failure keeps the existing receipt and spend outcome while
retaining the shared provider floor for later scoring work.

Before a resumed result is accepted, scoring rechecks current package evidence and
server policy. Changed evidence supersedes the old deferred identity, removed updates
drop out of the queue count, and pause/lifecycle/global controls continue to apply.
At v1.34.0, manual incident/release/startup plans and connection tests still rejected
safely rather than becoming durable resumable jobs. The next milestone narrows that
remaining gap for the two single-call advisory plan paths.

### Durable advisory-plan deferral (v1.35.0, corrected v1.35.3)

Incident-response and startup-change AI plan jobs now remain queued when a shared
rate, daily-spend or provider-backoff boundary refuses their single provider call.
Timed waits retain the exact shared eligibility; administrator-controlled global or
per-server pause waits retain the job without inventing a retry time. Activity and AI
worker status show the retained plan and its next start or resume requirement.

The v1.35.3 API projects only a sanitized `ai_deferred` Boolean, never the internal
job payload, so both Activity list and detail views can render that state through the
production contract. A plan eligible now takes status precedence over another plan's
future wait, with separate eligible/deferred counts. Untimed administrator pauses also
reclassify any already-started diagnostic run as deferred instead of a false error.

Every resume revalidates the current host lifecycle, AI pause and incident evidence,
then follows the normal admission, budget and provider boundaries. A pre-send refusal
creates no call receipt or charge. A transmitted transient failure is not replayed
inside the HTTP request: its existing receipt and spend outcome remain, and the job
becomes eligible for a later scheduler attempt at the shared provider floor.

Release configuration review planning also retains controlled rate, spend, provider-
backoff and administrator-pause waits. Each accepted stage is sealed before the next
provider call; an exact match resumes only unfinished stages, while changed host,
inventory, configuration, model, policy, vendor or package-news evidence discards
reuse and reviews the current plan again. A call interrupted before an accepted
structured result is not replayed automatically. Connection tests remain interactive
rather than durable jobs, and complete provider-invoice and multi-controller failover
acceptance remain unfinished.

### Interrupted advisory-plan recovery (v1.35.4)

After a controller or worker restart, the elected scheduler now checks each running
incident/startup advisory job under that server's distributed worker lock. A job whose
lock is still owned remains untouched. An orphan becomes recovery-required and its
matching diagnostic run becomes interrupted; Mr Patchy never automatically replays
the possibly billable provider request.

Activity explains the retained review. An administrator must inspect the AI run,
per-call usage receipt and durable spend reservation before releasing the server
queue. Call and budget rows are not rewritten by restart recovery, and advisory-only
reconciliation does not contact or mutate the managed server.

For v1.22.0, drain/stop all old workers first, rebuild/start the controller to
create `ai_triage_claims`, then start matching workers. Mixed old/new active workers
are unsupported: older orphan reconciliation does not recognize live claims.
The startup model registry also includes claims in verified offline database
migration and schema preflight. No target-agent upgrade is needed for concurrency.
Remote shared state, broader health and cross-host maintenance acceptance remain
planned. No Git tags or Docker-image publication are implied.


Worker control requests carry the exact case-sensitive identity in the validated
JSON body of `POST /api/operations/workers/control`, alongside boot, revision,
action and reason. This preserves valid identities such as `.` and `..` without
URL path normalization. There is no released path-based worker-control API.

New related-evidence scanner plans use evidence scope v2, retaining the exact
captured time boundary as controller-generated hexadecimal text. MySQL JSON may
round the numeric timestamp in the displayed snapshot; approval reconstructs the
original exact boundary and still requires the full evidence digest to match.
Changed/deleted evidence, foreign references, malformed boundaries and tampered
exact boundaries remain rejected. Scanner-only and legacy v1 history stays readable;
v1 plans whose numeric boundary already lost precision may require regeneration.
Old evidence/digests are never rewritten to make approval succeed.


### AI run pages (v0.10.0)

AI activity opens saved runs in deep-linked Summary, Cost and Timeline pages, in
both fleet and server workspaces. Server detail requests verify direct, shared or
legacy scoring membership; unrelated runs return 404 in that context. List purpose
and pagination are remembered separately for fleet and each server during navigation
and refresh, clearing on reload/sign-out. Back/Forward and direct detail reloads
work without sending AI requests. Cost estimates/partial/unavailable states retain
their saved usage/rate limitations; shared batch cost covers the whole run. A run is
marked as a shared batch when its retained server membership, or legacy update-scoring
links, cover more than one server.
Historical AI views remain available under existing administrator and lifecycle
controls. No retry, approval or target action occurs when browsing.


### Stored startup review pages (v0.11.0)

Server More sections → Startup files opens dedicated Files and Coverage pages
(`#servers/ID/startup/files` or `/coverage`). Browse startup files from File
integrity opens the same workspace. Search/page position and receipt revision are
remembered per server during navigation/refresh, clearing on reload/sign-out.
Back/Forward and direct links work; switching servers retains the selected review
page with separate search context. A changed receipt/baseline requires **Refresh
latest inventory**, which resets paging and the revision guard for review.

Administrators can read retained startup receipts for disabled/deleted servers.
The view performs no scan, baseline approval, AI request or remediation. It lists
only bounded metadata already stored by existing inspections, with explicit scope,
missing roots, skipped entries, gaps and unassessed origin. Comprehensive job/unit
discovery, effective configuration, vendor-default provenance and AI classification
remain unfinished. The review pages require no schema change. For expanded capture, update controller
readers before enabling agents: compatible peers explicitly negotiate up to 1,024
entries, while legacy or unnegotiated requests remain at 256. Entry, time and byte
exhaustion is explicitly incomplete; retained entries are capped at 1,000,000 bytes,
and an oversized 2,000,000-byte receipt may withhold persistence inventory rather
than reject the entire inspection.


### Expected worker inventory

On the controller, optionally set `MRPATCHY_EXPECTED_WORKER_IDS=worker-east,worker-west`
to list up to 100 unique case-sensitive worker identities in Activity → Workers.
Set each worker's `MRPATCHY_WORKER_ID` to the corresponding stable identity. Each
replica needs a unique ID; do not assign one shared ID to scaled replicas. Docker
Compose passes the same value, and `MRPATCHY_EXPECTED_CONTROLLER_IDS`, to workers,
whose coordinator tick raises the expected-worker and expected-controller
notifications. In split deployments, set the same values for every worker stack.
Recreate the controller and worker containers after changing them. Keep this deployment configuration
in your normal protected installation/backup configuration. Removing an expectation
does not remove registration history, drain a worker or stop a process.

The expected inventory is independent of registration pagination. Missing means no
matching registration, not a verified stopped process. Stale clocks, stopped reports,
version mismatches and drain states remain explicit. Invalid configuration shows an
error instead of silently treating the deployment as complete. When the variable is
unset, the page infers expected workers from up to 500 retained registrations,
counting each identity once. A stale, stopped or unknown worker therefore stays
expected and flagged, and with no registrations the page shows zero expected. The page
labels which source it used. Administrators can remove an obsolete stale, stopped or
heartbeat-less registration after confirmation. Removal is audited and refused while a
process still holds that worker identity. It keeps a pending drain unless the worker
reported a graceful stop, and it neither edits configuration nor stops a process.
Expected-worker notifications still come only from an explicit
`MRPATCHY_EXPECTED_WORKER_IDS`.
This remains worker-only self-report inventory, with readiness not assessed.
Controller web instances are listed separately. When `MRPATCHY_EXPECTED_CONTROLLER_IDS`
is set, each listed controller that is missing, stale, stopped, has an invalid or
unrecognized report, or runs a different version raises one administrator-only
in-app notification, which resolves
when it reports again. An invalid setting raises its own notification. These notifications grant no readiness, failover or response authority. Deployment health also reports display-only controller eligibility from fresh heartbeat, matching version, membership protocol and schema evidence. Older controllers without protocol/schema evidence appear invalid until updated and restarted. Roles, leadership, failure domains and host-level redundancy remain unassessed; this display never promotes, demotes, fences or routes controllers. Activity → Workers also warns administrators when multiple fresh controller registrations share one database; the warning neither blocks nor stops those controllers. Activity →
Workers → Endpoint agents now shows root filesystem space and inodes, available
memory, CPU/memory pressure, and the kernel's clock-discipline state and maximum
error from retained telemetry. The clock indicator uses read-only adjtimex() data;
it does not identify the time source or compare the server clock with the controller.
Unavailable readings and telemetry from older agents show unknown. A not-synchronized
result is advisory only and never changes health, alerts, repairs or authorization.
Missing or invalid resource values likewise remain unknown. Endpoint-agent readiness,
low-resource notifications, history/hysteresis, certificate expiry, GCP-node inventory
and remote deployment acceptance remain planned. Target agents need the normal upgrade
to report clock observations; rebuild the controller and keep worker versions matched.


### Worker controller/key startup gate (v0.13.0)

Complete Compose enables `MRPATCHY_REQUIRE_CONTROLLER_STATE=1` for workers. Before
initializing tables or admitting jobs, workers must read the controller's versioned
database receipt and decrypt its canary with the existing private `/data/secret.key`.
The controller publishes this receipt during startup and refuses to overwrite a
receipt it cannot decrypt. Start/rebuild the controller before upgrading workers.
The key must be a regular, non-symlinked 44-byte Fernet key, mode 0600 (or stricter),
owned by the runtime user. Restore the correct protected key; never delete a receipt
or generate a replacement key to make a mismatch pass. Preserve normal backups.

Non-Compose processes retain legacy behavior unless the gate is explicitly enabled
with that variable. Workers displays verified-at-startup, not enabled or not reported;
none means general readiness. Failures terminate startup with a safe diagnostic.
This checks a receipt/key/version at startup only, not ongoing state freshness, schema
compatibility, SSH keys, artifact/evidence mounts, correct selection among cloned
databases using the same key, or target access. It is not a supported remote-worker
provisioning solution. Full shared-state preflight and remote deployment acceptance
remain planned. This source update requires no endpoint-agent or schema migration.


### Required schema structure and receipt protocol (v0.14.0)

Strict worker admission also requires receipt protocol 1 and a matching source
requirements digest, then checks every mapped table, required column and primary
key using read-only database inspection before worker init. Extra tables/columns
are allowed for additive compatibility. Missing tables/columns, views replacing
tables, wrong primary keys or inspection permission failures refuse admission;
workers do not create or repair them to pass. Workers shows this startup result
separately from the key check and general readiness.

Start the upgraded controller first. It upgrades valid legacy v0.13 receipts with
protocol/requirements metadata while retaining the encrypted canary; unknown or
partially malformed protocol metadata refuses publication. Restore missing state
or run the normal controller upgrade rather than dropping validation records.
This is not full schema compatibility: column types/lengths, nullability, defaults,
indexes, foreign/check constraints, data validity, ongoing drift and cross-host
migration fencing remain unassessed. Shared-state provisioning and real remote
deployment acceptance remain planned; no endpoint-agent/schema migration is added.


### Fleet Overview pages (v0.15.0)

Overview has deep-linked Summary (`#overview`), Server attention
(`#overview/attention`) and Monitoring (`#overview/monitoring`) pages. Server
attention searches stored names/addresses and groups expired, unknown, disabled or
recent contact in twelve-card pages. Filter/page context survives navigation and
refresh, clearing on reload/sign-out. A shrinking snapshot clamps the page.
Select a Summary count to open the matching group from its first page with
the previous search cleared. Both Server attention and Servers accept a pasted
address with a port, including bracketed IPv6. In Servers, use **Sort by** to
order the filtered inventory by name or contact time. Missing times appear last.

Recent contact means a timestamp within two minutes, reported online state and no
stored integrity findings or target error. Missing/future timestamps remain
unknown; disabled management is shown separately. This UI interpretation does not
change the legacy dashboard API's online metric. Counts and server snapshots are
read separately and may differ during concurrent changes. No view performs a
target probe, provider call, patch or trust decision. Review operation outcomes
and individual collector timestamps before acting. These pages do not complete
the planned deployment-health dashboard, expanded protection or full UI rework.
Rebuild the controller and keep workers matched; no agent/schema upgrade is needed.


### Historical snapshot pages (v0.16.0)

Server History has Package changes, Inventory revisions and Process observations
pages. Administrators can open retained inventory/process records by deep link
(`history/inventory/{record}` or `history/observations/{record}`), return to their
scoped list page and reload a detail directly. Switching servers preserves the
history type and drops the previous server's record ID. Pagination is held in
account-session memory and clears on reload/sign-out. Existing inspection-dialog
links now navigate to these pages. Missing/deleted snapshots offer list/retry links.
These are retained observations, not current state or malware verdicts; offset
pages can shift during collection/retention. No target/provider calls are added.


### Activity review pages (v0.17.0)

Activity separates Operations, administrator Audit trail and Workers. Operations
and audit lists use fifty-record pages and remember position per fleet/server or
audit context until reload/sign-out. Audit entries (`#activity/audit/{id}`) and
operations (`#activity/jobs/{id}`) have read-only detail links and error recovery.
Server operation links use `#servers/{host}/patching/jobs/{id}` and send an expected
host ID; mismatched records return 404. Cancellation/recovery remain on lists under
existing administrator confirmations; viewing details does not replay work.
Audit API reads accept offset/limit (default/max 200), with timestamp/ID ordering
and administrator-only `/api/audit/entries/{id}` reads. Existing unscoped job reads
and payload exclusion remain. Offset pages can shift during collection/retention.


### AI transport and performance baseline (v1.18.0)

Billable Responses API calls reuse a bounded, process-local HTTP pool. Each call
still passes existing server/global policy gates and has its own attempted-call
receipt; credentials are request-local, cookies are discarded and redirects and
automatic retries are disabled. Pool/connect waits are bounded to 5/10 seconds;
existing read/write budgets remain. Worker drain closes idle connections and
shutdown waits for in-flight sends before closing the pool.

Administrator AI activity → Run → Timeline includes monotonic stage timings for
provider admission/request, receipts and usage. Serial process triage also records
queue age, admission, requested SSH evidence and evidence/result persistence.
Timings overlap and must not be summed. Queue age includes pause/backoff and time
before eligibility. Small diagnostic batches flush at run completion (or 32 events);
crashes/database failures can leave gaps. Run timing excludes creation/admission
and the final timing flush. Existing run-history retention applies to these metrics.

Administrators can query `GET /api/ai/triage/timings` for a bounded aggregate of
retained process-triage timing events. The endpoint samples at most 100 recently
completed or failed triage runs and 2,048 timing events, returning per-stage sample
and error counts plus nearest-rank p50/p95 milliseconds. It reports missing-run
coverage, discarded malformed events and truncation without returning event text,
run or host identities, credentials or evidence. Missing samples produce null
percentiles, stages can overlap, and retained/pruned events are diagnostic history
rather than matched production performance measurements.

Administrators can load the same summary from Fleet AI logs in a dedicated AI
stage timings panel. Its Activity selector switches between Process triage and
Update importance; the API also accepts `purpose=update_scoring` for scoring runs.
The retained `host_activity_wait` stage measures acquisition of the host activity guard, including refused acquisition as an error; provider work, result persistence and guard release are outside that measurement.
The panel distinguishes measured zero from missing percentiles, shows sample/error
counts and coverage or truncation warnings, and can retry without interrupting the
individual-run list. Changing activity clears prior results, and late responses for
the previous selection are ignored. It remains administrator-only; per-server logs
and other roles are unchanged.

`python tools/benchmark_ai.py --runs 20` runs the serial pipeline against disposable
loopback provider/SSH fixtures and SQLite; it never uses deployment state or a paid
provider. The fixture runner publishes a comparison report only when every completed run retains one successful result-persistence timing and each required follow-up retains its successful evidence-persistence timing; missing or invalid timing evidence is rejected. See [baseline results](docs/benchmarks/ai-transport-v1180.json) and the
[implementation checkpoint](docs/SECURITY_IMPLEMENTATION.md). Fixture connection
reuse is validated. Benchmark comparisons also verify that independently rounded
run counts, elapsed time and throughput can describe the same execution before
reporting deltas; inconsistent baseline or candidate reports are rejected while
valid three-decimal rounding is accepted. Comparisons additionally require matching
versioned SHA-256 fingerprints of the observed synthetic provider and SSH workload,
plus matching seeded fixture queue ages; only the verified fingerprint and bounded
queue-age controls are retained in comparison output, never raw requests. Reports
created before workload fingerprinting must be regenerated. The benchmark producer's
optional `--queue-age-seconds` control accepts 0 through 86,400, defaults to the
historical two-second seed, applies to every synthetic observation and keeps
`queue_age_seconds` synchronized with `initial_fixture_queue_age_seconds` in the
report; invalid values are rejected before fixture startup. This control is fixture
only: it does not reproduce scheduler contention, pause, budget/rate deferral,
provider backoff or production load, and it is not a production speed or
parallel-throughput promise. Comparisons also require matching synthetic
persistence-delay controls: reported `persistence_delay_ms` values must be integers
from 0 through 1,000, while older reports without the field use the documented
zero-delay default. The normalized value and whether it came from the report or the
legacy default are retained in comparison output; mismatched delays are rejected
before any performance delta is emitted. The benchmark producer's optional
`--persistence-delay-ms` control accepts 0 through 1,000 and defaults to zero. It
adds the selected synthetic delay around both receipt creation and usage
reconciliation while retaining their separate timing stages, and reports the
configured delay plus completed and approved subject counts so serial and parallel
fixtures can prove result equivalence. This fixture does not emulate database lock
contention, network latency, failover or production/TLS/database performance.
Threaded claims/leases and classified retries are implemented. Strict exact fleet
reuse is available only for fully complete candidates; administrators can invalidate
an entry fleet-wide and a retained final non-low provider result for the identical
model, policy and verified context invalidates it automatically. Linked history is
flagged for review. Native completeness remains planned. Shared rate, daily-cap,
combined and unthrottled modes are available; complete durable deferral, pricing
lifecycle and end-to-end failover acceptance remain unfinished. Existing model,
evidence, follow-ups, approval and AI pause behavior remain in force.


### Pooled SQLite initialization (v1.18.1)

Startup reflection and existing schema upgrades now use one connection, refreshing
SQLite catalog state first. This prevents stale pooled connections from repeating
an already-completed column addition. Single-controller/migration-owner startup
remains required; this does not enable concurrent or cross-host migrations.


### Process-investigation retry scheduling (v1.19.0)

Transient timeouts, network failures, explicit rate-limit responses and common
server errors now queue a durable retry with exponential jitter and provider
`Retry-After` eligibility. The worker does not sleep in a slot. Automatic attempts
are bounded to five per subject/configuration. Billing, authentication, request
configuration and unclassified failures require correction or an explicit Retry.
Saving a changed model/key permits another attempt; enable toggles do not reset
limits. Provider delay floors also apply to manual Retry. Pending work, retained
usage receipts and uncertain charges survive; no assessment or approval is inferred
from a failure. AI pause/resume and lifecycle checks still apply to every call.

The worker checks shared rate, provider backoff and daily budget eligibility before
claiming a process investigation. In capped modes it also checks that candidate's
bounded request reservation; unavailable prices or insufficient budget leave the
item queued without creating a run or consuming an attempt. Deferred rate waits
reserve staggered wake slots after the durable queue tail. Provider-only waits keep
their exact deadline, including immediate eligibility after it expires. Every actual
provider call still passes the final atomic admission checks.

Investigations and AI logs show eligible, review-blocked and paused counts; each
pending/error item explains its retry state and eligibility. Eligibility is not a
promised start time: existing hourly limits, shared admission and available worker
slots still apply.
Legacy attempts and lost-worker attempts retain their one-hour recovery interval.
This is process-triage scheduling only, not shared provider-wide rate admission,
daily spend controls or faster-triage program completion. Other AI purposes retain
their existing retry/allowance behavior. Rebuild controller first to create the new
retry table, then restart matched workers; no endpoint-agent upgrade is needed.


### Retained assessments and Re-triage (v1.20.0)

Investigations now have administrator **Assessment history** list/detail pages,
including server-scoped deep links, pagination, Back and reload. New completed
process assessments retain their evidence snapshot, actual supplied inputs for
each stage, requested model, policy digest and original run ID independently of
normal AI diagnostic pruning. Existing results are not retrospectively assigned
a model or original timestamp: when preserved for refresh they are labelled
legacy with unverified original input/model provenance. Retained AI results are
advisory and never confer administrator approval or a clean-host guarantee.

Administrators can **Re-triage** a completed observation with a reason. A revision
check rejects stale results or approval changes. Approved behavior requires an
explicit confirmation withdrawing that approval; fresh AI output does not restore
it. The previous result is retained, and the refresh request survives a failed
attempt. Existing Retry handles failed/pending work. Re-triage does not send AI
requests from the web handler or bypass pause, saved model, data-sharing, lifecycle,
provider delay or hourly controls. If a later manual approval holds queued work,
revoke that approval to resume it. Inactive/deleted servers offer read-only history.

Only a fully complete canonical match can use the fleet registry. Current native
receipts still declare evidence gaps and therefore contact the provider under existing
policy. Complete synthetic acceptance covers publication, zero-call lookup, explicit
Re-triage bypass, administrator invalidation and final exact-context contradiction
invalidation; native complete evidence and shared rate/spend modes remain planned.
New assessment, refresh and registry tables require controller-first startup, then
matched workers.
No target-helper upgrade is required. Retained evidence is sensitive; history has no
automatic deletion or immutable external storage yet.

### Canonical known-good readiness (v1.24.0)

Assessment detail now evaluates a versioned, host-independent exact-match contract.
It produces a candidate fingerprint only for a completed low-risk AI result with the
recorded model/policy and explicit verified manifests for artifact bytes, authenticated
provenance, configuration, effective behavior, required follow-up evidence and coverage.
Host/PID/start/time and ephemeral-source-port observations remain in local evidence but
are excluded from the key. If an observation-only field appears inside canonical
evidence, or any required identity/manifest is missing or incomplete, evaluation fails
closed and explains the cache miss.

Existing receipts do not yet produce the complete manifest and therefore remain
host-specific. The detail page never publishes or looks up a cache entry, grants an
approval, suppresses deterministic protection, or avoids a provider call. Durable
publication, concurrent cross-server lookup/hits, revocation/contradiction review and
zero-call SQLite/MySQL acceptance remain the next known-good milestones. This update
adds no database schema or target-helper change.

### Authenticated artifact provenance (v1.25.0)

Completed offline vendor inspections now retain the controller-authenticated package
manifest alongside its signature proof and exact target verification. When a later
AI follow-up is bound to the exact recorded process, Mr Patchy can reuse a same-server
inspection only if that executable path and SHA-256 match a fully verified signed
package regular file. This removes only the authenticated-package coverage gap and
records versioned artifact/provenance components for the future exact-match key.

The package proof is revalidated before storage and again before binding. A changed
artifact hash, incomplete target verification, malformed receipt or target-local
package ownership is a hard miss. Authentication time, inspection ID and server/process
identity remain local observations and are excluded from both the canonical components
and AI provider input. Configuration, effective behavior, required follow-up and
complete coverage are still explicit misses, so this milestone creates no fingerprint,
cache publication/hit, approval, detector suppression or provider-call bypass. It adds
no database schema or target-helper change.

### Exact follow-up evidence manifests (v1.26.0)

An authenticated vendor match now also completes the canonical follow-up receipt
component when the target returns the full supported v2 context. Mr Patchy binds the
sorted requested checks, credentials/capabilities, executable and mapped/script file
hashes and metadata, maps/cgroup digests, optional check results, declared gaps and
the exact collection policy into versioned requirements and evidence digests.

Only process-instance and namespace-inode identifiers are excluded from these digests;
they remain retained observations. Identical verified receipts therefore stay stable
across servers even when PID, boot, proc and namespace instances differ, while any
credential, artifact, context hash, optional result, check set or coverage change is
a miss. Partial, malformed, oversized or internally inconsistent receipts keep every
gap and produce no binding.

This milestone does not claim that application configuration or effective behavior
has been fully collected. Those components and complete coverage remain ineligible,
so there is still no cache publication/lookup, provider-call bypass, implicit approval
or deterministic-protection suppression. It adds no schema or target-helper change.

### Durable safe-candidate publication (v1.27.0)

Completed low-risk AI assessments that satisfy the entire canonical exact-match
contract now publish a durable safe candidate. One atomic fingerprint-keyed entry
retains its model, assessment-policy binding, canonical components and original
assessment provenance; separate assessment-keyed rows retain each server's isolated
observation. Concurrent identical publications deduplicate without discarding either
observation, and a previously inactive entry is never silently reactivated.

Current runtime evidence still declares configuration, effective-behavior and coverage
gaps, so it remains ineligible and publishes nothing. Publication is storage only:
there is no lookup, provider-call bypass, approval, response authorization or detector
suppression. The new candidate/observation tables require current controller startup
before an offline database migration or matched workers use this schema.

### Exact safe-result reuse (v1.28.0)

Before a process investigation sends evidence to the provider, the worker now checks
the active durable registry for the exact complete canonical context, requested model
and one- or two-stage policy digest. A hit is revalidated against the original retained
AI assessment and its isolated observation. It then retains a new per-server
**Exact-match reuse** assessment and observation with the original explanation and
provenance, while the run records zero API calls.

Administrator **Re-triage** explicitly bypasses this lookup and follows the normal
provider path. Changed, incomplete, revoked, orphaned or mismatched context remains a
miss. Reuse grants no approval, authorizes no response and suppresses no deterministic
scanner or later threat evidence. Current runtime collection still declares
configuration, effective-behavior and coverage gaps, so ordinary production evidence
does not yet publish or hit this cache; complete synthetic acceptance proves the
boundary without weakening those gaps.

Lookup currently runs after the existing process-triage claim, AI enablement/pause,
key/model and configured shared admission gates. Complete native evidence
collection, administrator-origin classifications, broader budget concurrency and
SQLite/MySQL runtime acceptance remain planned. No target-helper or endpoint-agent
update is introduced after v1.27.0.

### Fleet candidate invalidation (v1.29.0)

From any published or reused Assessment detail, an administrator can revoke the exact
candidate across the fleet with a reviewed reason and explicit confirmation. The
mutation uses the shared AI-state lock, checks the fingerprint version, records the
actor/time/reason and linked count, and immediately prevents later reuse. CSRF and
administrator-role enforcement remain server-side.

Source and reused assessments are never rewritten. Every linked detail instead shows
**review required**, the escaped revocation reason and retained original provenance;
Re-triage remains the explicit way to request fresh provider work. Revocation does not
approve remediation, suppress scanners or infer that a host is clean.

### Automatic contradiction invalidation (v1.30.0)

After an explicit Re-triage or other fresh provider investigation, a retained final
medium/high/unknown result automatically invalidates an active candidate only when
its verified canonical context, model and policy digest match exactly. Partial results
that still request evidence, provider failures and changed or incomplete context do
nothing. The invalidation is retained and audited with the contradictory assessment
identity; every already-linked source/reuse assessment shows review-required state and
a deep link to the new advisory result.

The contradictory result does not rewrite the earlier assessments, grant or withdraw
a host approval, authorize containment, suppress deterministic protection or create
an arbitrary response action. Current native evidence remains ineligible, so this is
a strict complete-contract boundary validated with synthetic acceptance. No schema,
target-helper or endpoint-agent update is introduced.


### Identity-bound follow-up context (v1.21.0)

After a reviewed helper/collector upgrade, existing AI follow-up checks also retain
a bounded context sample: boot/PID/start identity, credentials/capabilities, namespaces,
executable bytes/metadata and script/mapped-file hashes/metadata. The helper pins one
proc directory, compares facts around collection, and rechecks artifacts after optional
package/service queries. Changed, exited, inaccessible or over-budget candidates do not
produce a verified mixed result. Raw arguments, environment, maps and cgroup text are
not added to AI evidence; existing allowlisted package/service outputs remain.

Starting in v1.23.0, new periodic and execution observations retain the process's
boot ID, PID namespace, PID/start ticks and pinned proc-directory identity. Follow-up
collection opens that exact PID and requires every field to match before and after
optional evidence commands. It never substitutes another process merely because its
path, bytes and account match. Pending observations can adopt a newer verified process
identity without changing their existing behavior-deduplication key; completed history
keeps the identity it actually assessed. Older observations without this identity keep
the conservative **one current matching executable** scope and an explicit gap. The
local selector is retained in the assessment snapshot but removed from provider input.

Matching before/after samples are not an atomic snapshot or memory attestation. Even
an exact recorded-process match remains ineligible for fleet cache reuse: authenticated
package provenance, relevant configuration, startup/behavior and other required context
remain unfinished. Existing model, evidence limits, optional second-stage checks and
response authorization remain. Oversized combined evidence is refused under the existing
limit, never silently cut.

Rebuild controller/workers and use the existing reviewed Agent upgrade workflow on
each target to install both new helper and collector. Older helpers and observations
remain readable but cannot bind follow-up to the recorded process. No new schema,
automatic target upgrade, Docker-image publication or cache-hit claim is made.
Assessment history retains the context actually supplied to each AI stage.

### Dependency update maintenance

Dependabot is configured for weekly pip, npm, GitHub Actions and Docker update
PRs. Docker coverage includes the root, `deploy/` and `tests/fixtures/` Dockerfiles.
These proposed updates still need review and CI; configuration alone does not
verify live update generation or provide code scanning. Image digests, Python
package hashes, Actions commit pinning and further Compose sandboxing remain
tracked in [#201](https://github.com/StealthCat/MrPatchy/issues/201).
