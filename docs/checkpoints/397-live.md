# Live server firmware inventory

An administrator can open **Server actions → Firmware inventory** on an active server. The controller requests two bounded fwupd listings over SSH only when the dialog opens. The time is when the controller received the results. Catalog age requires a current helper and usable provider timestamps. A missing offer cannot establish that a device is current. Check the tool, service, connection and user permissions if collection fails. Reopen the dialog to collect again.

Install the updated bridge through the existing reviewed agent update process to include release IDs, protocols and activation state. Older bridges omit those fields. A reboot capability alone does not mean an update is pending. If activation is pending, follow the provider's instructions and verify the running version after activation.

## December 16 hardware checks

* Ubuntu 26.04 x86-64 UEFI, fwupd 2.1.6. The unprivileged bridge collector and controller matched one cached high-urgency LVFS offer among 21 devices. Separately, an operator-authorized native update of the UEFI signature database (release 116503) left version 2011 visible with update state 4 and hidden updatability. After a reboot the same device reported 2023, no pending state, and history state 2. The collector returned 22 devices and zero offers. Secure Boot remained disabled. This did not test a system BIOS flash, Secure Boot enforcement, rollback or MrPatchy-managed execution.
* Ubuntu 26.04 x86-64 LXC with fwupdmgr present returned a failed listing. No update query ran and no healthy status was inferred.
* Ubuntu 22.04.5 x86-64 LXC without fwupdmgr returned missing tool for both listings.
* Tests replay the 1.9 fixtures and exercise malformed and conflicting listings. Hardware support beyond the observed setup remains unverified.

## Fleet snapshots

Open **Servers → Firmware** to page through saved summaries for active servers. The list and **View saved** work without SSH. Select **Collect** on one row to request a fresh device and cached-offer listing over SSH and save the result. This is a separate explicit action from the live server view. Both views require an administrator. Neither refreshes catalogs, installs firmware, reboots hosts or authorizes operations.

The additive `host_firmware` table holds one latest snapshot per host plus the latest attempt. A failed device listing retains prior data with a stale warning. An incomplete offer listing is marked stale. So are future observations and those older than seven days. A device ID missing from the previous successful device list is counted only when it disappears from the next listing. The comparison grants no approval to replacement devices. A changed address, port, SSH fingerprint or lifecycle revision hides old evidence. Normalized evidence above 2 MB is refused.

Admin routes include GET `/api/firmware/inventory?offset=0&limit=20` (limit 1–100) and GET or POST `/api/hosts/{host_id}/firmware/snapshot`. POST records the attempt outcome even on transport failure. Check `outcome`, `stale` and `collected` before interpreting saved results. Collection is manual unless an administrator enables daily checks. Saved attempts are subject to the history limits below. See [the bridge contract](1959.md).

## Daily collection

In **Servers → Firmware**, select **Enable daily collection** on an active
server. It starts off. Enabling it authorizes read-only SSH collection on
this enrollment. It does not refresh the catalog or authorize updates.
Choose **Disable daily collection** to stop future checks. Changes and
attempt results are audited. Changing the connection or enrollment
identity invalidates the saved opt-in.

Install the updated bridge before enabling the schedule. Automatic checks use
the separate `firmware-inventory-passive` action. If the helper cannot confirm
an active fwupd service it skips both fwupd listings. A missing tool has a
separate outcome. There is no fallback to the interactive inventory action
on an older bridge. The service state is a point-in-time observation and
can change during a check.

The worker checks eligibility after a successful full poll has drained
pending events. It requires an online server, a managed baseline, no
integrity findings, no quarantine and the host lock. Each worker allows
one daily collection at a time without queuing requests. A busy server
waits for a later poll. A recorded manual or automatic attempt, including
a failure, defers automatic collection for 24 hours. Manual collection
remains available. An unavailable provider never marks the server offline.

Administrators can PUT `enabled` (boolean) and the matching `scope` value
from the fleet inventory to `/api/hosts/{host_id}/firmware/daily`.

## Observation history

In **Servers → Firmware**, open **History** beside a server. The newest
attempt appears first. Select **View observation** to inspect that attempt's
device inventory and cached offers. A failed device listing has no device
list of its own. An incomplete update check can still have device evidence.
The freshness warning uses the original observation time and outcome.
Viewing history does not contact the server.

Each manual or scheduled collection stores one attempt in the additive
`firmware_observation` table. Retention is at most ten attempts per server
and the configured history duration, enforced by hourly cleanup. The latest
snapshot remains available separately even when history expires. Previous
snapshots are not backfilled. Replacement enrollment or a changed connection
identity hides prior observations immediately and removes them on the next
recorded attempt. This history conveys no approval for operations.

Administrators can list summaries with GET
`/api/hosts/{host_id}/firmware/history`. Supply `observation_id` on the same
route for one detailed observation. Requests for another server's evidence
or an expired record return 404. Disabled or deleted servers cannot be queried.

## Operation checks at collection

Expand **Operation checks at collection** in a live or saved inventory to
see whether the device and cached update listings ran successfully.
Opening this section makes no request. An empty listing never establishes
that firmware is current. A saved result describes the time shown beside
the inventory. Check the latest attempt and stale warning separately.

The provider's `capabilities` field describes its interface. The controller
derives `operation_checks.version` 1 and `operation_checks.operations` from
the two bounded replies. Enumeration and discovery report the observed
outcomes. An empty valid list is `empty`. Incomplete device identities
and inconsistent listings cannot establish applicable offers. History
and status remain `not_probed`. Unsupported operations include staging
and execution. These observations grant no permission to act. Old saved
snapshots have no operation checks until the next successful collection.
## Platform and service checks

The updated bridge reads the distribution ID and version, kernel
architecture, virtualization category and fwupd service state before the
first listing. The service can activate on demand. An inactive unit at
that point does not establish failure. Missing helpers or unclear answers
leave the observation unknown. No virtualization detected does not prove
the machine is physical. Device plugins are the distinct plugin names in
the listing. They do not establish the full set of installed plugins.

The bridge queries systemd-detect-virt for the container and, if needed,
the VM. Each call has two seconds. The systemctl show query for fwupd.service
has ten seconds. The controller limits the whole SSH call to 100 seconds.
A structured fwupd error overrides any accompanying device list. Only
the failure category leaves the target. Older bridges and snapshots remain
readable without context. Update the helper and collect again to see it.

On December 17 the native checks identified all four x86-64 LXC guests.
Debian 13, AlmaLinux 9.9 and Ubuntu 22.04 reported no unit or tool.
Ubuntu 26.04 with fwupd 2.1.6 reported an inactive service before the
call. The listing returned a structured daemon connection error. The
bridge reported daemon unavailable and skipped the update listing.
These results do not establish hardware support in those distributions.
## Runtime and plugin details

On a successful device listing, the updated helper reads the client
build and runtime library versions with `fwupdmgr --version --json`.
It reads the daemon's own version with a system bus property query
that disables service activation. It requests the plugin list with
`fwupdmgr get-plugins --json`. Each optional call has a three-second
deadline and a 128 KiB response limit. Client versions never stand in
for a missing daemon version. Older helpers and providers can leave
these observations unavailable without invalidating device evidence.

Under **Operation checks at collection**, open **Reported plugins**.
Type a plugin name or flag to filter locally. The list includes disabled,
test-only and hardware-inapplicable entries when reported. Up to 512
unique names and 32 flags per plugin are accepted. An invalid entry
withholds the list. A plugin entry cannot authorize any action.

The three metadata calls ran without elevated privileges on physical
x86-64 Ubuntu 26.04 with fwupd 2.1.6 active. Build, library and daemon
versions matched and all 145 plugin records passed validation. This
observation describes one platform. Broader device acceptance remains open.

## Release evidence and hardware coverage

Release details show provider issue IDs and link syntactically valid CVE
references to NVD. These are provider references, not independent findings.
For LVFS offers marked trusted-metadata by the provider, the helper can
include bounded plain-text notes and device instructions. It withholds
unrecognized markup and links. Device problems block applicable offers.
Flags distinguish activation, reboot and power-off needs. Missing devices
appear on the saved observation. Their IDs convey no approval.

| Platform | Provider | Evidence |
| --- | --- | --- |
| Ubuntu 26.04 x86-64, physical UEFI | fwupd 2.1.6 | Passive listing read 22 devices and 145 plugins. The active service retained its process, activation time and enablement state. See the UEFI signature database check above. |
| Ubuntu 26.04 x86-64, LXC | fwupd 2.1.6 | Inactive daemon. Scheduled check skipped both listings. |
| Debian 13, AlmaLinux 9.9 and Ubuntu 22.04, x86-64 LXC | Tool absent | Missing tool. No listing attempted. |
| Recorded fwupd 1.9 fixtures | Simulated | Applicable release, historical release separation, malformed input and identity conflict tests. |

No catalog freshness or complete dependency graph is assumed. A listing
can omit prerequisite versions, vendor-specific approval constraints or
the staged version of a pending activation. Consult the vendor before
installing. The controller does not derive a fix or installed version
from an offer, and never authorizes an installation through this view.

## Staged version and prerequisites

When a listing reports a pending update or reboot state, the updated
helper makes one additional read-only `get-history --json` call. It uses
the same three-second timeout and 128 KiB limit as the version queries.
The helper and controller both require a unique device ID in each list,
identical GUID sets, plugin, current version and pending state, and exactly
one historical release. Only the matching fields and version cross the
bridge. The history entry's host details, boot arguments, logs and release
metadata stay local. A mismatch leaves the staged version unconfirmed.

An available release is never used to guess the staged version. The
firmware view keeps the installed version until a new observation confirms
a change. Battery thresholds from 1 to 100 percent and positive release
sizes are shown where reported. A battery threshold is a provider
prerequisite and does not establish the current charge level.

The matching tests use recorded field shapes with simulated pending and
conflicting entries. Physical validation covered the earlier UEFI
transition and the history response shape, without staging another update.
The listings do not provide a general cross-device prerequisite graph.

## Device relationships and cache evidence

Open **Device details** to see the observed parent and related components.
The controller checks for missing parents, duplicates and cycles before
resolving the parent. A conflicting parent in the update listing prevents
a match. The bridge replaces composite identifiers with group numbers
valid only in this observation. These relationships do not convey an
installation order. Explicit provider flags identify requirements such
as external power, bootloader mode, backup or every intermediate release.
Missing prerequisites stay unverified. Locked devices and reported
problems are distinguished from absent vendor support.

Open **Catalog age at collection** for the source type and cache status.
One three-second, 128 KiB `get-remotes --json` read supplies IDs, kinds,
enablement and timestamps for up to 128 sources. The helper excludes
paths, locations and credentials. Duplicate sources, missing data and
future timestamps cannot establish freshness. The seven-day age check
uses controller receipt time. A recent file does not prove a successful
verified refresh. The controller therefore reserves verified-current
status for separately verified fresh catalog evidence with the installed
version present. Trust and controlled refresh belong to #398.

The physical Ubuntu check preserved fourteen reported parent links and
fourteen component group memberships across 22 devices, with no raw group
IDs or serials in the projected listing. The source query returned four
entries. Fixtures cover parent conflicts, duplicate identities, missing
ancestors, cycles and stale timestamps.

## Listing limits

A refreshed helper checks identity fields and bounded lists before reducing the provider output. The controller repeats the check on received listings. A shortened device ID could otherwise match a different device, and a flag beyond the limit could hide a restriction. A rejected device listing fails collection. A rejected update listing supplies no candidate releases. Refresh older helpers because the controller cannot reconstruct fields already truncated by an older sender.

The Ubuntu firmware and transport suites passed 797 cases, including 20 new cases for both listings. A passive hardware check accepted the 22-device listing and empty cached update listing. Neither result proves catalog freshness.

## Offline dependency review

The [signed catalog comparison](398.md#compare-a-signed-release-with-a-device) displays explicit cross-device firmware GUID and version requirements for a matching release. It does not infer dependencies from parent links or evaluate version ordering. The live inventory still needs independently verified source freshness and dependency information tied to each observation.

## Comparing saved device lists

The fleet and history summaries show counts of new IDs, changed identity details and version changes. Open **Changes since** in a saved observation for the comparison with the preceding saved device list in the same enrollment. Failed scans with no usable inventory do not replace the baseline. A new ID stays separate from a missing ID even when GUIDs overlap.

For an unchanged device ID, differences in GUIDs, plugin, vendor, parent or protocols prompt identity review. A version difference with incomplete identifiers or incompatible formats is uncertain. A before-and-after display reports observed values only. It does not establish physical continuity, upgrade direction, authorization or installation success. Observation age and catalog freshness are separate. The saved size limit includes missing IDs and comparison details.

Ubuntu passed 834 firmware and transport tests. The Chrome history fixture checked summary counts, navigation and escaped version text.

## 2026-12-17 · Ambiguous inventory and offers

The shared classifier rejects duplicate device identities, incomplete lists and releases lost during normalization. It checks the same field limits and identity conflicts as live collection. A duplicate in the update listing cannot replace a blocked release with an allowed one. An unmatched row prevents a claim that an unlisted device is current. The live collector still rejects the entire inconsistent update listing.

Both copies of a duplicate device count as unknown in compliance, including when the caller supplies preclassified rows. The advisory report can retain individual references from malformed rows as unknown findings. An unambiguous advisory for one device survives an unrelated identified device's malformed release. None of these results grants permission to update firmware.

## Comparing version formats and offer identity

A change in the reported format prompts version review even when the version strings match. A version difference with absent or unknown formats stays uncertain. This comparison applies to new observations and does not rewrite previous history.

When both inventory and update listings supply a vendor or version format, the values must agree. If both give protocols, they must share at least one. Missing optional fields do not prove a match. The target also rejects vendor values beyond its text limit before shortening a name can hide a mismatch. Refresh the target helper to apply that limit at collection.
