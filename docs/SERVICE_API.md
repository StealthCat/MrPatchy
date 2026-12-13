# Service API contract

This page describes what an external integration can rely on when it calls Mr Patchy with a
service token. It covers **contract version 1**. Administrators issue and revoke tokens under
Settings or through `/api/settings/service-tokens` (see `docs/checkpoints/1944.md`).

`tests/test_service_api_contract.py` reads this page. It fails when the route list below differs
from the routes a service token may call, or when a route stops returning a field marked
**always** with the documented JSON type. Update this page and the test together.

## Compatibility rules

- Within version 1, Mr Patchy may add routes, response fields and enum values. Callers must
  ignore fields they do not recognize.
- Removing a documented field, changing its JSON type, renaming a route or narrowing what a route
  returns requires a new contract version. Version 1 then stays documented until it is retired in
  a release note.
- Arrays have no guaranteed length. Text fields such as `reason`, `message` and `explanation`
  are written for people and can change wording at any time. Match on status fields instead.
- Timestamps are Unix seconds (UTC) as JSON numbers.
- Responses carry `Cache-Control: no-store`. Do not cache them in shared intermediaries.

## Authentication

Send exactly one header: `Authorization: Bearer mpst_<id>.<secret>`. The token is shown once,
when it is issued. A service token never combines with a browser session cookie, and a request
with a Bearer header is judged only by its token.

A token has viewer visibility. By default it sees enabled and disabled servers except deleted records.
Administrators can supply host_ids on issuance to restrict a token to 1–100 distinct enabled
server IDs. The returned scope lists the selection. Disabled or deleted servers drop out of
the list and their individual routes return 403. Re-enabling a selected server restores its
visibility. Rotation copies the exact selection. Issue a new token to change it. Missing or
inconsistent scope records deny access and rotation. Treat token IDs as opaque strings.
Only tokens issued with the optional refresh grant can queue a repository refresh.
Service tokens cannot install packages, approve changes or edit configuration.
Every accepted call records the public token ID and the route template in the audit log.

## Errors

Every error body is a JSON object with a string `detail`.

| Status | When | `detail` |
| --- | --- | --- |
| 401 | The token is malformed, unknown, expired or revoked, or more than one `Authorization` header was sent. | `Invalid service token` |
| 403 | The method or path is outside the routes below. | `Service token cannot access that route` |
| 403 | `GET /api/hosts?deleted=true` | `Administrator access required` |
| 403 | A server is outside the token selection or unavailable for that selection. | `Server outside service token scope` |
| 403 | The server record has been deleted. | `Deleted server records require administrator access` |
| 404 | No server has that ID. | `Server not found` |
| 422 | A query parameter has the wrong type. | Validation message |

## Routes

<!-- contract-routes: the test compares this list with service_tokens.READ_ROUTES -->

### GET /api/hosts

Lists servers that are not deleted, ordered by name. Query parameter: `deleted` (boolean, default
`false`; `true` is refused for service tokens). Returns a JSON array. Each item has:

| Field | Type | Presence | Meaning |
| --- | --- | --- | --- |
| `id` | string | always | Stable server ID. Use it in the per-server routes. |
| `name` | string | always | Display name. |
| `address` | string | always | Host name or IP address used for SSH. |
| `port` | number | always | SSH port. |
| `fingerprint` | string | always | Pinned SSH host key fingerprint. |
| `state` | string | always | Enrollment and health state, such as `enrolling`, `online` or `attention`. |
| `enabled` | boolean | always | `false` when an administrator has disabled the server. |
| `deleted_at` | number | always | `0` for servers this route returns. |
| `error` | string | always | Last connection or collection error, or empty. |
| `repo_error` | string | always | Last repository refresh error, or empty. |
| `last_seen` | number | always | Last successful contact, or `0` when never seen. |
| `last_repo` | number | always | Last repository refresh, or `0`. |
| `architecture` | string or null | always | Reported CPU architecture, or empty when not yet collected. |
| `os` | string or null | always | Reported operating system, or empty when not yet collected. |
| `package_manager` | string or null | always | `apt` or an RPM-family manager. |
| `asset` | object | always | Administrator asset details: `owner`, `site`, `environment`, `criticality` (strings) and `tags` (array of strings). |
| `os_upgrade` | object | always | Distribution upgrade summary with a string `status`, such as `unknown`. |
| `integrity` | array | always | Retained file-integrity summary entries. |

### GET /api/hosts/{host_id}/packages

Lists installed packages for one server, ordered by name. Query parameters: `q` (substring match on
the package name, first 200 characters) and `updates` (boolean; `true` returns only packages with
an available update). Returns a JSON array. Each item has:

| Field | Type | Presence | Meaning |
| --- | --- | --- | --- |
| `id` | string | always | Package record ID. |
| `host_id` | string | always | The server ID from the path. |
| `name` | string | always | Package name. |
| `installed` | string | always | Installed version. |
| `installed_versions` | array | always | Every installed version string, for multi-version RPM packages. |
| `candidate` | string | always | Available update version, or empty when up to date. |
| `priority` | string | always | Patch priority used for the deadline. |
| `priority_manual` | boolean | always | `true` when an administrator set the priority. |
| `available_since` | number | always | When the candidate was first seen, or `0`. |
| `due` | number or null | always | Patch deadline for an available update, or `null`. |
| `held` | boolean | always | `true` when the package manager holds the package. |
| `dpkg_state` | string | always | Package manager state text. |
| `installation` | object or null | always | Planned installation for an available update, or `null`. Has a string `state`. |
| `assessment` | object or null | always | AI update assessment with a string `state`, or `null`. |
| `installed_assessment` | object or null | always | Retained assessment of the installed version, or `null`. |

### GET /api/hosts/{host_id}/spool-health

Reports the endpoint agent's local event spool for one server. Returns a JSON object:

| Field | Type | Presence | Meaning |
| --- | --- | --- | --- |
| `host_id` | string | always | The server ID from the path. |
| `lifecycle` | string | always | `enabled` or `disabled`. |
| `status` | string | always | `fresh`, `stale` or `unavailable`. |
| `pressure` | string | always | `ok`, `warning`, `critical` or `unavailable`. |
| `collected` | number or null | always | When the counters were collected, or `null`. |
| `oldest_age_status` | string | always | Whether the oldest backlog age is available. |
| `oldest_age_seconds` | number or null | always | Age of the oldest queued observation, or `null`. |
| `unavailable_metrics` | array | always | Names of metrics this report cannot provide. |
| `delivery` | object | always | Acknowledged delivery receipt with a string `status`. |
| `reason` | string | when `status` is `unavailable` | Why counters are unavailable. |
| `queue` | object | when counters were collected | Pending batches, bytes, capacity and utilization. |
| `loss` | object | when counters were collected | Dropped batches and lost observations. |
| `thresholds` | object | when counters were collected | Warning and critical utilization percentages. |

## Restricting tokens by asset group

An administrator may include group_id with host_ids. Every selected server
must initially be an enabled member of that saved static or rule group.
The token retains its explicit selection across rotation. On every read,
submission, replay and refresh dispatch the controller checks current
membership against those IDs. Newly added group members outside the selection
never gain access. Removing a group or losing all eligible members denies
access and rotation. Reinstating membership under the same group ID can
restore access to an originally selected server. Revoke the token to end
access permanently. A missing or altered scope record never grants access.

## Optional repository refresh grant

Set allow_refresh to true and supply host_ids when issuing a token. The returned
scope adds POST to methods and lists the permitted path in post_routes. Existing
tokens keep their read permissions. Rotation preserves the grant and selection.

Submit POST /api/hosts/{host_id}/actions/refresh with no query parameters and
an empty body or empty JSON object. Send a single Idempotency-Key header with
8–128 ASCII letters, digits, periods, underscores, colons or hyphens. A 200
response contains job_id. The job checks inventory and repository metadata.
It cannot patch or reboot. Lifecycle, trust, quarantine and queue limits apply.

Retry with the same token, server and key for up to 24 hours. A replay returns
the original job ID and Idempotency-Replayed set to true. Reusing that key for
a different server returns 422. A successor token has its own key namespace.
Revocation, expiration and loss of scope prevent queued work from starting.
An already running refresh can finish. Pending refreshes are cancelled if
server identity, lifecycle, asset revision or saved group policy changes.
Earlier requests without a binding also cancel. Review the selection and
use a new key to resubmit. A 200 response confirms submission only.

## Out of scope for version 1

- Patches, approvals, configuration changes and automatic access to new group members.
- A response header that names the contract version.
