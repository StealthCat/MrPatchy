# Live server firmware inventory

An administrator can open **Server actions → Firmware inventory** on an active server. The controller requests two bounded fwupd listings over SSH only when the dialog opens. The time is when the controller received the results. Catalog age is unknown. A missing offer cannot establish that a device is current. Check the tool, service, connection and user permissions if collection fails. Reopen the dialog to collect again.

Install the updated bridge through the existing reviewed agent update process to include release IDs, protocols and activation state. Older bridges omit those fields. A reboot capability alone does not mean an update is pending. If activation is pending, follow the provider's instructions and verify the running version after activation.

## December 16 hardware checks

* Ubuntu 26.04 x86-64 UEFI, fwupd 2.1.6. The unprivileged bridge collector and controller matched one cached high-urgency LVFS offer among 21 devices. Separately, an operator-authorized native update of the UEFI signature database (release 116503) left version 2011 visible with update state 4 and hidden updatability. After a reboot the same device reported 2023, no pending state, and history state 2. The collector returned 22 devices and zero offers. Secure Boot remained disabled. This did not test a system BIOS flash, Secure Boot enforcement, rollback or MrPatchy-managed execution.
* Ubuntu 26.04 x86-64 LXC with fwupdmgr present returned a failed listing. No update query ran and no healthy status was inferred.
* Ubuntu 22.04.5 x86-64 LXC without fwupdmgr returned missing tool for both listings.
* Tests replay the 1.9 fixtures and exercise malformed and conflicting listings. Hardware support beyond the observed setup remains unverified.

The view does not store snapshots, refresh catalogs, install firmware, reboot hosts or authorize operations. See [the bridge contract](1959.md).
