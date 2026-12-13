# Exposure timing

Administrators can open **Servers → Patch compliance → View time to fix**. Choose a window of 1–365 days and refresh. Select a category to inspect the corresponding server, advisory, package, affected and resolved versions, observation times and the latest host reboot signal.

Each row represents one recorded server, advisory and package combination. The report covers currently enabled, undeleted servers. It counts rows first classified as affected from the start of the window inclusive to the evaluation instant exclusive. Invalid rows are shown separately and excluded from the denominator. An empty window supplies no fix rate.

Only an explicit fixed or unaffected version classification on a never-reopened row contributes to the median and 90th percentile. These durations are bounded by scan frequency. An advisory disappearing from a scan does not prove a fix. The latest resolution of a reopened exposure cannot recover its earlier open intervals. Open rows whose last observation is over seven days old are stale. Missing observations never establish compliance.

The reboot signal describes the whole server at inventory check time. Stale inventory produces an unknown signal. A missing reboot flag cannot demonstrate which libraries running services use. Effective verification remains unavailable. No patch, reboot or external scan is started.

## Paging and export

The administrator endpoint `GET /api/cve-exposure/timing` defaults to 30 days. Use `days`, `bucket`, `offset` and `limit` to select up to 100 rows per request. The UI shows 25 per page. The server refuses windows containing more than 50,000 rows to avoid publishing a partial denominator.

The first response supplies an `as_of` instant and a `revision` of the classification inputs. Supply both when paging within an hour. A changed cohort or classification history requires a refresh. Version 2 also binds advisory identity, ecosystem, package and the affected and resolved versions to the revision. A change during page assembly rejects the result. Inventory signals are checked anew. **Export summary and this page** rechecks administrator access, includes the definition version, full cohort counts, page selection and evaluation times, and downloads JSON.

## Checking installed source versions

Choose **Check installed source** on an explicitly resolved row. The server reads
one selected inventory, subject to the existing contact and collection freshness
window and a 16 MiB inventory length limit. It uses the scanner's Debian or Ubuntu
source mapping. A binary rebuild can have a different version from its source.
Every observed installed binary for that source must agree on one version.
Missing, mixed, incomplete, stale, incompatible or pre-resolution data cannot
establish a match. A changed source version is a comparison result only. It
does not classify the new version as vulnerable.

The optional inspect_id must select a resolved row on the requested page.
The selected row in the JSON download includes installed_source with a state
and, when available, the source version and binary count. Rechecking or
exporting evaluates current inventory again. The response excludes raw status
and repository data. Matching versions and a clear reboot flag cannot
demonstrate that a running process loaded the updated code.

## Observed boot changes

For a matching installed source, the selected row and JSON export may also
show a boot change interval. The Debian agent sends a digest of the Linux
boot ID. The controller keeps one small record per server, separate from
inventory history. Neither the boot digest nor the machine ID is exported.

Both observations must follow version resolution, fall within seven days
of the check and have collection times within five minutes of receipt.
The host fingerprint, lifecycle revision, machine ID, OS release and full
dpkg status must match. Missing or older agent evidence breaks the chain.
A change between samples is an observation from the agent. It cannot prove
the exact reboot time, service activation, container state or running kernel
version. Another reboot may already be pending. Effective-fix metrics are
unchanged.
