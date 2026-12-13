# Asset groups

Open **Servers → Asset groups** as an administrator. Choose **New group** and give it a stable, lowercase ID. A static group contains the selected active servers. A rule group matches all or any of its conditions against the asset details on each server. The editor supports exact matches, tag membership, minimum criticality and lists of alternatives. Change asset details on the server Overview.

Select a parent to inherit its policy values. A policy is a JSON object with up to 32 keys and text, boolean or integer values. For example, `{"window":"sunday","contact":"payments"}` records a maintenance preference. Group definitions and policy values appear in audit history. Keep credentials and other secrets out of them.

Choose **Preview changes**, inspect the membership totals and select a server to inspect the source of each effective policy value. A child overrides its parent. Across independent groups, the highest priority wins. A tie with different values leaves the key unset and lists the conflicting groups. Parent chains are limited to eight levels. Remove or reassign children before deleting their parent.

**Save reviewed changes** records the administrator, definition changes, membership delta counts and new revision. The server checks the current revision and recomputes the preview using every active member, including members outside the displayed sample. If a server or group changes, review again. If another administrator saved first, reopen the group manager to load the latest definitions. Editing a static group in the UI retains only selected active servers. Disabled and deleted servers are excluded from current membership. Rule groups recompute when read.

## Scope and limits

Groups grant no access on their own. Administrators can require continued membership when issuing a server-scoped service token. A server leaving that group loses visibility and any pending refresh from that token is cancelled at dispatch. Joining a group cannot extend a token beyond the servers selected at issuance. Existing global roles and execution rules continue to apply. There is no database migration. An installation without stored groups starts with an empty list.

The administrator API reads the current list with `GET /api/asset-groups`. Send the replacement list as `groups`, the current `expected_revision` and an optional `host_id` to `POST /api/asset-groups/review`. Submit the same body plus the returned `review` digest to `PUT /api/asset-groups`. An empty list removes all definitions. The list is limited to 50 groups and 24,000 bytes of canonical JSON. A static group accepts at most 500 IDs. A rule group accepts at most 20 conditions. Member samples show the first 200 per group by server ID. A malformed saved configuration blocks replacement.


## Saved fleet queries

In **Servers → Saved queries**, administrators can filter by the ID of a saved group and an exact 64-digit hexadecimal SHA-256. These filters combine with each other and the existing criteria by logical AND. Queries containing either filter are visible and runnable only to administrators. The group is resolved at execution time against active servers. Removing the group prevents execution until the query is edited. The group revision appears in the result.

The checksum searches historical incident indicators and file trust observations. A matching server may have multiple records for one path. Each result includes the total record count and up to 20 newest matches, ordered by time, source kind and record ID. The incident timestamp is the last update. The query neither scans the fleet nor confirms the file still exists.

**Export current page as JSON** checks access again and reruns the selected page. A changed query or group revision requires a new run. Exports contain the evaluation timestamp, filter definition, version, offset, counts and bounded evidence. Inventory and membership can change between page requests. Each download describes its own evaluation.


## Queued service refresh

At submission the controller records a digest binding one service token to
one server, its connection and lifecycle, the server asset revision, saved
group revision and effective policy including unresolved conflicts. A new
group save invalidates pending service refreshes even if their selected
servers remain members. The worker checks this binding and current access
after claiming the job. Missing or unverifiable bindings, including queued
requests from an earlier controller, cancel the job before remote work.

Activity and the audit trail explain the cancellation. Review the current
selection and submit with a new idempotency key. Reusing a key can return
the cancelled receipt. This check grants no new permissions, interprets no
free-form policy value as authorization and does not stop running work.
