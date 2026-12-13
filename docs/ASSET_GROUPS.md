# Asset groups

Open **Servers → Asset groups** as an administrator. Choose **New group** and give it a stable, lowercase ID. A static group contains the selected active servers. A rule group matches all or any of its conditions against the asset details on each server. The editor supports exact matches, tag membership, minimum criticality and lists of alternatives. Change asset details on the server Overview.

Select a parent to inherit its policy values. A policy is a JSON object with up to 32 keys and text, boolean or integer values. For example, `{"window":"sunday","contact":"payments"}` records a maintenance preference. Group definitions and policy values appear in audit history. Keep credentials and other secrets out of them.

Choose **Preview changes**, inspect the membership totals and select a server to inspect the source of each effective policy value. A child overrides its parent. Across independent groups, the highest priority wins. A tie with different values leaves the key unset and lists the conflicting groups. Parent chains are limited to eight levels. Remove or reassign children before deleting their parent.

**Save reviewed changes** records the administrator, definition changes, membership delta counts and new revision. The server checks the current revision and recomputes the preview using every active member, including members outside the displayed sample. If a server or group changes, review again. If another administrator saved first, reopen the group manager to load the latest definitions. Editing a static group in the UI retains only selected active servers. Disabled and deleted servers are excluded from current membership. Rule groups recompute when read.

## Scope and limits

These groups describe the fleet. They grant no access and do not change the targets or approvals of queued operations. Existing global roles and execution rules continue to apply. There is no database migration. An installation without stored groups starts with an empty list.

The administrator API reads the current list with `GET /api/asset-groups`. Send the replacement list as `groups`, the current `expected_revision` and an optional `host_id` to `POST /api/asset-groups/review`. Submit the same body plus the returned `review` digest to `PUT /api/asset-groups`. An empty list removes all definitions. The list is limited to 50 groups and 24,000 bytes of canonical JSON. A static group accepts at most 500 IDs. A rule group accepts at most 20 conditions. Member samples show the first 200 per group by server ID. A malformed saved configuration blocks replacement.
