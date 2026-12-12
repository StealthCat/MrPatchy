# Build a custom Mr Patchy Compose deployment

From a Mr Patchy source checkout, install the host-side YAML dependency and open
the menu (Python 3.10 or newer):

```sh
python -m pip install -r requirements-configure.txt
python tools/configure_compose.py
```

Choose **Container layout** for apps + workers, apps only, or workers only. Each
selected role can have 1–16 containers. Other menu entries configure the image,
project/storage/database, network/ports, worker concurrency, worker IDs and memory.
**Preview YAML** shows the result. **Save YAML** previews it again and asks before
writing. Quit, Ctrl+C or end-of-input cancels without saving.

The default is a separate `mrpatchy-custom` project with one app, one worker and
Caddy, saved as `compose.custom.yaml`. The generator reads the maintained
`compose.yaml` and optional `compose.gcp.yaml` templates, retaining health checks,
privilege restrictions, read-only roots, persistent mounts and worker drain time.
It does not start containers, create a database, copy secrets, modify `.env`, or
change a running installation. It creates a new configuration; it does not import
arbitrary hand-edited Compose files.

## Fixed controller and worker files

Without the generator, the repository also provides two fixed role files next to
the complete single-machine `compose.yaml`:

| File | Services | Use |
|---|---|---|
| `compose.yaml` | app, worker, Caddy | Complete single-machine installation (unchanged) |
| `compose.controller.yaml` | app, Caddy | Controller with workers deployed separately |
| `compose.worker.yaml` | worker | Workers only, scaled on the controller's Docker host |

`compose.controller.yaml` extends the `app` and `caddy` services from `compose.yaml`.
It therefore keeps the same environment, health checks, capability limits, read-only
roots, memory/PID limits, CPU weights and ceilings, networks and volume names. `compose.worker.yaml` repeats
the `compose.yaml` worker definition without the dependency on a local app, and a
test keeps the two in sync. It has no Caddy, TLS mount, published port, admin
password or fixed container name. `MRPATCHY_WORKER_ID` is always empty in this file,
so replicas never share one configured ID. Each replica instead claims a distinct
generated identity that persists in `worker-identities/` on the shared data volume,
so restarts, container recreation and `git pull` upgrades reconnect under the same
registrations rather than adding new ones (see "Worker identity persistence" below).

```sh
# Controller (project "mrpatchy", data volume "mrpatchy_app-data").
cp .env.controller.example .env  # review settings; set password/domain/URL before first start
docker compose -p mrpatchy -f compose.controller.yaml up -d --build --wait

# Three workers on the same Docker host, as a separate project.
cp .env.worker.example .env.worker   # then review it; keep it private (it is git- and docker-ignored)
docker compose -p mrpatchy-workers --env-file .env.worker -f compose.worker.yaml up -d --build --scale worker=3
```

`.env.worker.example` lists exactly the variables the worker role files read:
the required controller data volume, `DATABASE_URL`, the per-replica pool limits,
the drain window, the memory limit, the optional CPU ceiling, the expected controller inventory and the GCP
project/zone for the GCP worker overlay. Its values equal the worker file defaults.
It deliberately has no administrator password, domain, ports, OIDC, control-network
or fixed worker-ID settings, which belong to the controller's `.env` (`.env.example`).
Passing `--env-file .env.worker` keeps a controller `.env` in the same checkout from
leaking those settings into the worker project. Exporting
`MRPATCHY_CONTROLLER_DATA_VOLUME` inline, as earlier releases documented, still works.
`tests/test_compose_roles.py` fails if a worker file gains a variable the example
does not document.

### CPU weight and optional CPU ceilings

Every production service sets a relative CPU weight: `cpu_shares` is 1024 for
`app` and `caddy` and 512 for each `worker`. The weight only matters when the
host's CPUs are saturated; then scan, patch and AI fan-out in the workers cannot
starve the web UI, API or TLS proxy. An idle host gives any container all of its
CPU.

A hard ceiling is opt-in. `MRPATCHY_APP_CPUS`, `MRPATCHY_WORKER_CPUS` and
`MRPATCHY_CADDY_CPUS` default to `0`, which leaves the service unlimited. Set a
number of cores, such as `1.5`, to cap a service. Docker refuses to start a
container whose ceiling exceeds the host's CPU count, which is why no fixed
default is shipped. The worker ceiling applies to each replica.

### Controller environment file

Copy `.env.controller.example` to the controller's `.env` and set the
administrator password, domain and public URL before the first start. The
template lists the variables the app and Caddy services read, including web/TLS
bind and port settings, database, OIDC, control-network addresses, the app's AI
HTTP connection ceiling, memory limits, optional CPU ceilings, expected inventory and the GCP project
and zone for `compose.controller.gcp.yaml`. Rendering it gives the same
configuration as `.env.example`.

It omits worker pool limits, worker ID, drain window, worker memory and CPU limits and
controller data-volume name. It leaves `MRPATCHY_EXPECTED_WORKER_IDS` empty,
because role-file worker replicas do not take fixed IDs. `.env.example` remains
the template for the complete installation. Tests check its variables and values,
ensure no worker-only keys or credentials appear, and compare rendered
configuration. This is a template only. `install-gcp.sh --mode controller` (below)
sets up a GCP controller-only installation; remote-machine provisioning and a
join-worker installer mode remain open.

The worker file requires `MRPATCHY_CONTROLLER_DATA_VOLUME`. Compose refuses to render
without it and marks the volume external, so it never creates an empty replacement.
Start the controller first and build both projects from the same checkout. Workers
keep `MRPATCHY_REQUIRE_CONTROLLER_STATE=1`, so a worker that can't verify the
controller receipt, schema contract and matching encryption key admits no work.
The controller disables its embedded scheduler. Background jobs therefore wait
until at least one worker is running. Leave `MRPATCHY_EXPECTED_WORKER_IDS` empty
with these files: `compose.worker.yaml` never assigns a fixed worker ID, so any IDs
listed there (for example from an earlier single-machine `.env`) are reported as
missing workers.

To move an existing `compose.yaml` installation to the role files, keep the project
name so the controller reuses the `mrpatchy_app-data` volume, and remove the bundled
worker in the same step. Compose only warns about the old `worker` container; without
`--remove-orphans` it keeps running beside the new worker replicas, with any fixed
`MRPATCHY_WORKER_ID` from `.env`:

```sh
docker compose -p mrpatchy -f compose.controller.yaml up -d --build --wait --remove-orphans
```

To scale, rerun the worker command with a new `--scale` value. Before planned
maintenance, drain workers in the UI and verify their state; `docker compose stop`
also drains active jobs within the worker's long stop grace period.

### Google Cloud IAP runtime with the role files

Don't layer `compose.gcp.yaml` on a role file. It defines both `app` and `worker`,
so on `compose.controller.yaml` it adds a partial worker service (and on
`compose.worker.yaml` a partial app service) without the role's command, hardening,
volumes or networks. Use the role-specific overlays instead. Each carries exactly the
matching `compose.gcp.yaml` service block (the `mrpatchy:gcp` image built from
`deploy/Dockerfile.gcp`, `CLOUDSDK_CONFIG=/data/gcloud` and the required
`GCP_PROJECT`/`GCP_ZONE`), and a test keeps them in sync:

| Role file | GCP overlay |
|---|---|
| `compose.controller.yaml` | `compose.controller.gcp.yaml` (app only) |
| `compose.worker.yaml` | `compose.worker.gcp.yaml` (worker only) |

```sh
# Prerequisite: the GCP image derives from the base image (install-gcp.sh builds it too).
docker build -t mrpatchy:base .

# Controller with the gcloud runtime.
docker compose --env-file .env -p mrpatchy \
  -f compose.controller.yaml -f compose.controller.gcp.yaml up -d --build --wait --remove-orphans

# Three GCP-enabled workers on the same Docker host.
MRPATCHY_CONTROLLER_DATA_VOLUME=mrpatchy_app-data docker compose --env-file .env -p mrpatchy-workers \
  -f compose.worker.yaml -f compose.worker.gcp.yaml up -d --build --scale worker=3
```

Rendering fails closed when `GCP_PROJECT` or `GCP_ZONE` is unset. Explicit `-f`
options take precedence over the `COMPOSE_FILE` line that `install-gcp.sh` writes to
`.env`, so keep using these explicit commands, not `./gcp-compose.sh` or plain
`docker compose`, once you move to the role files; otherwise a later command would
start the complete installation again. The workers reuse the controller's gcloud
configuration in `/data/gcloud` on the shared data volume, so an attached GCE
service account works without separate worker sign-in.

For Workload Identity Federation, don't layer `compose.gcp-auth.json` onto a role
file: it names both services and adds a partial service for the other role.
`./install-gcp.sh --credential-dir DIRECTORY` also writes
`compose.controller.gcp-auth.json` (app only) and `compose.worker.gcp-auth.json`
(worker only). Each carries the same validated read-only `/gcp` bind mount, has mode
0600, and is ignored by Git and Docker builds. Add the matching file last:

```sh
docker compose --env-file .env -p mrpatchy -f compose.controller.yaml \
  -f compose.controller.gcp.yaml -f compose.controller.gcp-auth.json up -d --build --wait --remove-orphans
MRPATCHY_CONTROLLER_DATA_VOLUME=mrpatchy_app-data docker compose --env-file .env -p mrpatchy-workers \
  -f compose.worker.yaml -f compose.worker.gcp.yaml -f compose.worker.gcp-auth.json up -d --build --scale worker=3
```

In the default complete mode the installer signs in and checks access through the
complete installation (`./gcp-compose.sh`), which stores the gcloud configuration in
`/data/gcloud` for both roles. The role overlays only mount the referenced credential files, so every
role keeps reading them on the same host. Re-run the installer with
`--credential-dir` to regenerate all three files.

### Controller-only installer mode

`./install-gcp.sh --mode controller` sets up only the app and Caddy, using
`compose.controller.yaml` and `compose.controller.gcp.yaml` (plus
`compose.controller.gcp-auth.json` with `--credential-dir`). The default is
`--mode complete`, which is unchanged.

- **Recorded mode:** the installer writes `MRPATCHY_GCP_MODE=controller` to
  `.env.gcp` and the controller files to `COMPOSE_FILE` in `.env`. `./gcp-compose.sh`
  and plain `docker compose` then both select the controller files, so a later
  command cannot start the complete installation again.
- **Builds and checks:** it builds only `app`, never creates a worker service, and
  runs no one-off `app` container (it would take the running app's fixed control
  address). It starts the controller, then signs in (WIF only) and checks the gcloud
  version, an access token (discarded) and instance-read access inside the running
  `app` as the service user. A failed check exits non-zero with the controller left
  running for diagnosis.
- **No mode switching:** an installation recorded in the other mode is refused
  before any file is written. Installations from releases before `--mode` count as
  complete. A `.env` prepared from `.env.controller.example` without `COMPOSE_FILE`
  is accepted; an unrecognized `COMPOSE_FILE` is refused in controller mode. To move
  an existing complete installation, follow the migration steps above instead.

No worker runs in this mode, and background jobs wait until you start workers. Start
them on the same Docker host with the worker commands above. The controller's data
volume is `<project>_app-data`, where the project is the checkout directory name
unless `.env` sets `COMPOSE_PROJECT_NAME`; `docker volume ls` lists it.

### Join-worker installer mode

`./install-gcp.sh --mode worker [--workers N]` starts `N` worker replicas (1–16, default
1) on the same Docker host and joins them to the controller installed in the same
checkout with `--mode controller`. Pass the same `--project`, `--zone` and
`--instance` that you used for the controller.

- **Joins only a recorded controller:** the installer refuses a fresh checkout, a
  complete or legacy installation (it already runs its bundled worker), a different
  project or zone, `--public-url` and `--credential-dir`. The worker reuses the
  controller's identity: with WIF it adds `compose.worker.gcp-auth.json`, and the
  sign-in stored in `/data/gcloud` on the shared volume. To change the identity,
  re-run `--mode controller --credential-dir`. `.env`, `.env.gcp` and the controller
  project are never changed, stopped or recreated.
- **Shared state from the rendered controller:** it renders the controller with
  `./gcp-compose.sh config`, reads its `app-data` volume name and effective
  `DATABASE_URL`, and requires the volume to exist. Start the controller first.
- **`.env.worker`:** when absent, it is created from `.env.worker.example` with
  `COMPOSE_PROJECT_NAME=<controller project>-workers`, the controller volume and the
  controller's `DATABASE_URL` (single-quoted, so `$` stays literal). It is mode 0600
  and git- and docker-ignored. An existing `.env.worker` is kept. The run is refused
  if the file has no `COMPOSE_PROJECT_NAME`, reuses the controller project name, or
  renders a different volume or `DATABASE_URL` than the controller. A newly written
  file that fails this check is removed.
- **Builds, checks and starts only workers:** it builds `worker`. It then runs the
  gcloud version, access-token (discarded) and instance-read checks in one-off worker
  containers, which take a dynamic management address rather than the app's control
  IP. Finally it runs `up -d --wait --scale worker=N` in the worker project.
  Re-running with another `--workers` value rescales the same project.

Use `./gcp-compose.sh --workers …` for later worker operations, for example
`./gcp-compose.sh --workers ps` or `./gcp-compose.sh --workers up -d --scale worker=4`.
Plain `./gcp-compose.sh` keeps operating the controller. Every `--workers` call first
renders the controller configuration and refuses (exit 2, before any worker Compose
command) when `.env.worker` names the controller's effective Compose project or the
controller cannot be rendered, so a later edit to `.env.worker` cannot point worker
lifecycle commands at the controller project. Drain workers in the UI
before planned maintenance, as above. This mode does not provision workers on
another machine.

### Unsupported in this increment

- Workers on another machine: a Docker volume name doesn't share the encryption key, SSH identities, artifacts or locking state across hosts.
- Network-mounted SQLite.

Use `compose.yaml` (optionally with `compose.gcp.yaml` through `./gcp-compose.sh`) for those installations.

## Use the generated YAML

Prepare `.env` from `.env.example`, following the normal installation instructions.
Set `ADMIN_PASSWORD` for deployments with apps. Set `DOMAIN` and `PUBLIC_URL` for
your real address. Secrets remain `${...}` references in generated YAML; values
from the current shell or `.env` are never read into the saved file.

```sh
docker compose --env-file .env -f compose.custom.yaml config --quiet
docker compose --env-file .env -f compose.custom.yaml up --build -d --wait
```

Use **only the generated file** with `-f`, not an overlay on `compose.yaml`; merging
the default file would reintroduce unwanted services. Continue using the same
project name and generated file for subsequent commands. A new project name
creates separate project volumes unless an existing data volume was selected.
Use a free control subnet and host ports when running multiple projects on one host.

Build paths are relative to the output file, even when saved outside the checkout.
Controller layouts build the pinned Caddy proxy from the checkout, including when
the app and worker use `--runtime image`. A build downloads security updates
for the proxy from its signed Alpine package repositories.
Regenerate after moving either the output or source directory (cross-drive Windows
paths are absolute). Keep custom YAML and its backups out of source control if you
add private settings manually. Regenerate after template/security updates; existing
output files are snapshots. Existing output is never silently replaced: the menu
requires `REPLACE`, and a `.bak` is kept. If that backup already exists, choose a
new output name or manage the backup yourself. The two maintained templates cannot
be overwritten by this tool.

## Apps, workers and shared state

All generated app and worker containers mount the same `app-data` volume. SQLite
is suitable for this shared-local-volume layout. Selecting MySQL makes
`DATABASE_URL` required; supply the existing MySQL URL in `.env`. This option does
not provision MySQL or migrate data. An existing saved database profile in `/data`
continues to follow Mr Patchy's normal database-selection rules; this generator
does not replace it.

Apps always have their embedded scheduler disabled. An app-only deployment
therefore needs separately running workers using the same data and database for
background processing. Worker-only output has no app, Caddy, TLS mount, published
ports or dependency on a missing app. It requires the **existing controller data
volume name on the same Docker host** (for example `mrpatchy-custom_app-data`).
Compose marks it external and refuses to create an empty replacement. Start the
controller first and use the same Mr Patchy version and database selection. Existing
worker preflight still verifies the controller receipt, schema contract and private
encryption key. Supplying only a MySQL URL is not sufficient: workers also need
the matching key, SSH material, artifacts and local locking state.

An external Docker volume name does not share data across machines. Remote-host
workers, network-mounted SQLite and a full HA cluster are outside this generator's
validated deployment scope; see the outstanding cluster roadmap (#446–#454).

Worker IDs default to unique persistent generated identities even if `.env` contains
a single `MRPATCHY_WORKER_ID`, preventing accidentally duplicated IDs. An optional prefix
assigns `<prefix>-1`, `<prefix>-2`, etc., and configures the generated apps' and workers' expected
worker inventory. Prefixes must be unique across every stack using the same state.
When workers are in a separate stack, set the same `MRPATCHY_EXPECTED_WORKER_IDS` and
`MRPATCHY_EXPECTED_CONTROLLER_IDS` for the controller and for every worker stack. The
controller shows them on the Workers page, but the attention notifications are raised by
the coordinator tick, which runs in a worker because the app sets `DISABLE_SCHEDULER`. Drain workers
through the existing UI and verify their state before planned maintenance.

## Declared host identity

Set `MRPATCHY_HOST_ID` (1–64 letters, numbers, dot, underscore, colon or hyphen) on a
controller or worker to record which host it runs on. Use the same value for every
process on one machine and a different value on each machine. The value is stored in
the process registration and shown under **Activity → Workers → Deployment health →
Host placement**, where components that share a value are reported as co-located.

The identity is *declared*, never verified: Mr Patchy does not read hostnames, IP
addresses, the Docker socket or host commands to check it, and declared placement is
never counted as proof of independent failure domains. Components without the
variable are shown as an unknown host; stale or stopped registrations are shown as
stale. A malformed value stops the process at startup.

## Worker identity persistence

A worker or embedded scheduler without `MRPATCHY_WORKER_ID` generates its identity
once and stores it in a numbered slot under `DATA_DIR/worker-identities/<role>/`
(`/data` in Compose). On each start the process takes the lowest slot whose identity
is not held by another running process, using the same cross-process identity lock
that rejects duplicate IDs. As a result:

- Restarting, recreating or upgrading (`git pull` then `up --build`) a worker keeps its
  ID and reuses its existing registration with a new boot ID.
- Replicas sharing one data volume take distinct slots, so `--scale worker=3` keeps
  the same three IDs across recreation. Which replica container holds which ID may
  change; the set of identities stays stable.
- Workers and the embedded scheduler use separate slot pools.
- An explicit `MRPATCHY_WORKER_ID` always takes precedence and is not written to a slot.

Scaling down leaves the higher slots unused; their registrations remain as stale
history. When a process ends without releasing its lock (for example a MySQL lock
held until the server notices a lost connection), a replacement starts under the
next free slot until the old lock clears. If the data volume is not writable or every
slot is held, the process logs a warning and uses a boot-only identity. An unreadable
or invalid slot file is logged and skipped, not overwritten. Deleting
`worker-identities/` makes the next starts generate new identities.

## Multiple apps: topology, not an HA guarantee

Additional services are named `app-2`, `app-3`, etc. Initial Compose startup waits
for each preceding app's health check before starting the next, avoiding concurrent
initial schema/key/TLS bootstrap. Workers and Caddy wait for the last app. Apps have
dynamic addresses and share the `app` DNS alias used by the existing Caddy
`app:8000` upstream. Only Caddy publishes ports; its fixed control address remains
the sole trusted forwarding hop.

The shared DNS alias does **not** provide guaranteed even load balancing, backend
readiness filtering or failover. Compose startup dependencies do not serialize
automatic container restarts, implement migration fencing or coordinate concurrent
TLS changes. Use one controller owner for upgrades and TLS administration; stop
other app instances during those operations and bring them back in order. Shared
local storage, a single Caddy and unverified active/active behavior mean this is
not production HA or independent failure domains. Additional containers do not
complete the active/active, redundant-ingress or shared-storage roadmap.

## Build options and repeatable generation

`build` uses the normal Dockerfile; `gcp` applies the existing GCP build and
environment additions to every selected app/worker (set `GCP_PROJECT` and
`GCP_ZONE`, and prepare existing GCP credentials). `image` uses your supplied
compatible Mr Patchy image/tag or digest, with no build section. No image is
published by this tool. Keep apps and workers on the same source version.

The flags support repeatable generation without menu input:

```sh
# Two apps and four workers, with non-default ingress ports.
python tools/configure_compose.py --non-interactive --apps 2 --workers 4 --http-port 8080 --https-port 8443 --output compose.custom.yaml

# Controller-only stack; workers must be deployed separately.
python tools/configure_compose.py --non-interactive --apps 1 --workers 0 --output compose.controllers.yaml

# Worker-only stack on the controller's Docker host.
python tools/configure_compose.py --non-interactive --apps 0 --workers 3 --project mrpatchy-workers --external-data-volume mrpatchy-custom_app-data --output compose.workers.yaml

# Inspect an image-based deployment without writing a file.
python tools/configure_compose.py --print --runtime image --image registry.example/mrpatchy:tested --apps 1 --workers 2
```

`--help` lists all settings. `--overwrite` explicitly enables backup/replacement
in non-interactive mode. Generated port, subnet, concurrency and memory selections
take precedence over the corresponding legacy `.env` defaults; remaining template
environment references (including credentials, OIDC and drain timing) are retained.

## Validation

```sh
python -m pip install -r requirements-configure.txt pytest
python -m pytest --noconftest tests/test_compose_configurator.py -q
```

The tests cover layouts, state requirements, preserved service restrictions,
ordered startup, network/port consistency, GCP/image builds, input handling and
safe file replacement. With Docker Compose installed, nine tests additionally run
`config --format json` on mixed, app-only and worker-only layouts across all three
build options. These validation commands do not start containers or prove HA.
