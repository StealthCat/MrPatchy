# Exposure timing

Administrators can open **Servers → Patch compliance → View time to fix**. Choose a window of 1–365 days and refresh. Select a category to inspect the corresponding server, advisory, package, affected and resolved versions, observation times and the latest host reboot signal.

Each row represents one recorded server, advisory and package combination. The report covers currently enabled, undeleted servers. It counts rows first classified as affected from the start of the window inclusive to the evaluation instant exclusive. Invalid rows are shown separately and excluded from the denominator. An empty window supplies no fix rate.

Only an explicit fixed or unaffected version classification on a never-reopened row contributes to the median and 90th percentile. These durations are bounded by scan frequency. An advisory disappearing from a scan does not prove a fix. The latest resolution of a reopened exposure cannot recover its earlier open intervals. Open rows whose last observation is over seven days old are stale. Missing observations never establish compliance.

The reboot signal describes the whole server at inventory check time. Stale inventory produces an unknown signal. A missing reboot flag cannot demonstrate which libraries running services use. Effective verification remains unavailable. No patch, reboot or external scan is started.

## Paging and export

The administrator endpoint `GET /api/cve-exposure/timing` defaults to 30 days. Use `days`, `bucket`, `offset` and `limit` to select up to 100 rows per request. The UI shows 25 per page. The server refuses windows containing more than 50,000 rows to avoid publishing a partial denominator.

The first response supplies an `as_of` instant and a `revision` of the classification inputs. Supply both when paging within an hour. A changed cohort or classification history requires a refresh. Inventory signals are checked anew. **Export summary and this page** rechecks administrator access, includes the definition version, full cohort counts, page selection and evaluation times, and downloads JSON.
