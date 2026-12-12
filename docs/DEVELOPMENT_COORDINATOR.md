# Parallel development and integration

Independent workers implement and test changes; one designated coordinator
integrates, versions and merges them. This policy follows the user's 2026-10-31
instruction and replaces version allocation and self-merging by every worker.
Keep the existing development schedules. The maintainer authorizes at most four
active implementation streams across the repository. Ready handoffs, parked
streams and read-only review use no slot.

## Implementation capacity

Use issue #1032 to record each stream’s issue, owner/session, PR, exact head,
state, last substantive progress, blocker and next checkpoint. Treat an owner’s
explicit freeze at an exact head, with remaining work and a resume trigger, as a
park that releases capacity. A ready exact-head handoff also releases capacity.
A green draft still needs its owner’s handoff.

After an owner misses a checkpoint, send one status request asking for a handoff,
explicit transfer or freeze. The designated coordinator may release stale
capacity if the request goes unanswered through two subsequent scheduled
checkpoints and repository evidence shows no substantive commit, validation
progress, owner checkpoint or in-progress check since the request. A directly
observed paused or finished session with no newer branch or validation evidence
also supports a stale designation. Keep the slot if the owner is still active
or reports unpushed edits. Record the signals, exact head, request and checkpoint
timestamps, and decision in #1032. Silence, elapsed time, an unchanged head or
green checks alone do not release a slot.

A capacity-only release preserves the issue owner, PR, branch and history. A
returning owner posts current state and the next checkpoint before the coordinator
reconciles capacity and work resumes. Workers need an explicit transfer to take over
another worker's PR.

## Coordinator-only stale PR recovery

The maintainer authorized the designated coordinator to recover demonstrably
stale PRs on 2026-12-03. This is a separate decision from releasing a slot.
At the owner's next missed checkpoint, the coordinator asks once for current
state and either an exact-head ready handoff, an explicit transfer, or a park
with edits frozen. Recovery without transfer requires an unanswered request
through two subsequent scheduled **owner** checkpoints. Verify that there has
been no substantive branch commit, validation progress, owner checkpoint, or
required check still in progress since the request. Confirm directly that the
owner session is inactive and does not have unpushed edits.

Retain the owner and request clarification if any of those facts cannot be
established, the session is active, or scope, behavior or dependencies remain
ambiguous. Record the request and checkpoint timestamps, inactivity evidence,
exact PR head, slot decision and any takeover in #1032 and on the issue or PR.
A capacity-only release and another worker's comment grant no editing authority.

For an authorized recovery, freeze concurrent edits, preserve owner credit and
commit history, and continue from the recorded head. Use an expected-head branch
update and preserve history without force-pushing. Limit changes to the stuck
issue's accepted scope. Add regression evidence and run every required check.
Record replacement readiness for the exact recovered head before integration.

## Worker handoff

Use an isolated issue-owned branch and a focused PR targeting main. Keep
APP_VERSION, README.md and CHANGELOG.md unchanged, and put change notes, compatibility
impacts, issue links and exact-commit validation in the PR body. There is no shared
Unreleased section for workers to edit and no current-version field in README.
All README/changelog notes and updates belong to the coordinator; workers include
proposed documentation text in their PR description. Workers do not merge, enable
auto-merge or close implementation issues/PRs.

Link issues by their own scope: `Fixes #N` when the PR delivers every acceptance
criterion of issue #N, `Refs #N` with a "Remaining for #N" list otherwise (see
AGENTS.md, Issue selection and closure). Labelled bugs, including P3, and
stalled-issue slices come before new increments of an active roadmap series.

Run relevant checks and:

```bash
python tools/check_version.py --base-ref <current-main-commit> --allow-unversioned
```

When code checks pass, mark the PR ready for review and record:

```text
Ready for coordinator: <exact PR head SHA>
Delivered acceptance criteria: ...
Validation and check links: ...
Dependencies, compatibility impacts and remaining limits: ...
The designated coordinator may append integration/version/conflict-resolution
commits to this branch, preserving the implementation and existing history.
Worker edits are paused until integration completes or readiness is withdrawn.
```

The CI `static` job permits unchanged development metadata and requires workers
to leave README.md and CHANGELOG.md unchanged. The separate
`integration-version` job intentionally fails until coordinator preparation.
This expected version-gate failure is distinct from a failed code/test check;
every applicable check must pass before the coordinator merges.

## Coordinator ownership and integration

Designate one coordinator, not one coordinator per worker. Never overlap coordinator
sessions. For each merge group, create or reuse exactly one dedicated GitHub
coordination issue, link it from the integration PR, and record session identity,
UTC checkpoints, member PRs, exact head/base, validation, dependencies, handoffs
and next action there. A group is either one PR or one integration batch; do not
create a separate coordination issue for each member of a batch. Keep #1032 as
the repository-wide worker-stream roster/index only, not as an integration log.
Keep the group issue open while its integration PR is open. Once that PR closes,
verify and record the merge outcome, version, checks and issue closures, then close
the group issue. If the integration PR closes unmerged, record why and leave
unfinished implementation issues open. Comments and AGENTS.md are advisory
coordination, not atomic locks or changes to GitHub permissions. Requiring
`integration-version` and other applicable CI checks in repository protection
would enforce the check requirement at GitHub; this workflow does not itself
configure repository protection.

Accept a worker's ready handoff and prepare one integration at a time: a single PR, or a batch of up to 8 independent ready PRs as described in AGENTS.md (Batched integration). Review actual scope
and dependencies, merge current main into the branch without rewriting commits,
and resolve only understood conflicts. A conflict confined to
`docs/SECURITY_IMPLEMENTATION.md` (legacy appended checkpoints) is resolved by keeping
every section, existing text first; new checkpoints live in `docs/checkpoints/<issue>.md`. Return substantive or ambiguous fixes to
the worker. Handle every README/changelog update from the PR notes, validating
features/installation/usage against the delivered code without adding a current
version to README. Set a version newer than current main, retaining major 1, and prepend
one numbered changelog entry with the exact PR link, for example:

```markdown
## 1.MINOR.PATCH — YYYY-MM-DD

1. [PR #N](https://github.com/StealthCat/MrPatchy/pull/N): describe delivered behavior.
2. Describe any compatibility impact and material limits.
```

Preserve all existing main changelog entries verbatim. Give the integration
commit, final PR title and merge/squash subject the `[vX.Y.Z]` prefix; worker
commits do not need it. Add a matching version label where supported. Skip tags.
The application still derives runtime metadata from APP_VERSION; a source version
does not imply that a Docker image was published.

Run all applicable checks on the exact integrated head, including:

```bash
python tools/check_version.py --base-ref <current-main-commit> --pr-number <PR-number>
```

Immediately before merging, confirm current main is included, the head and ready
handoff are unchanged, and all applicable final-head checks/reviews are satisfied.
Use an expected-head SHA for the merge. If main advances or the head changes,
reconcile the integration/version and rerun affected checks. Copy each member's `Fixes #N` into the integration PR body so GitHub closes those issues
on merge. After merging,
verify the actual main commit, version, changelog and closure of fully resolved
issues, closing any that did not close automatically with a comment citing the PR and version. Record the result before selecting the next PR. Leave incomplete issues
open. Never close blocked work merely to empty the queue.

## Existing PRs and transition

Do not abandon existing PRs or rewrite their versioned commits. Ask their owners
for the same ready handoff. During authorized integration, replace unmerged
candidate version/changelog metadata with one entry/version based on current
main, preserving all merged history and substantive work. Old candidate prefixes
are not version reservations. A handoff does not grant permission for unrelated
changes or runtime response actions.

Development automation prompts must follow the worker role and retain their
roadmap, issue-first priorities, budget, completion gate and schedule. A
coordinator prompt is a separate role; choosing its schedule is independent of
updating those worker prompts. Already running sessions may still have older
instructions and must reconcile this policy at their next checkpoint.

## Copyable coordinator prompt

Act as the sole integration coordinator for https://github.com/StealthCat/MrPatchy.
Read current main, AGENTS.md, CONTRIBUTING.md, docs/DEVELOPMENT_COORDINATOR.md and
docs/SECURITY_IMPLEMENTATION.md. Follow the coordinator role rather than the
implementation-worker role.

Refresh all open issues/PRs, worker ownership, comments, reviews, dependencies and
CI results. Reconcile the #1032 worker roster, then identify the one open merge-group
coordination issue for the active integration. If none exists, create one before
integration and link it from the PR; do not create a second issue for that group.
Record session identity and UTC checkpoints in the group issue. If another
coordinator or integration is active, obtain an explicit handoff before proceeding;
never run two integrations concurrently.

Reconcile the four-stream implementation roster in #1032. Follow the Implementation
capacity section of docs/DEVELOPMENT_COORDINATOR.md for explicit parks, ready
handoffs and stale slot releases. Preserve the worker's ownership after a
capacity-only release. Only the designated coordinator may recover a stuck PR
under the separate Coordinator-only stale PR recovery procedure, with its direct
evidence and owner-checkpoint requirements. Apply the 14-day stall clock using
substantive implementation evidence, as defined in AGENTS.md.

Process ready PRs one at a time, prioritizing reproducible defects and dependency
order. Require an exact-head ready handoff before integrating a worker branch.
Recover unfinished work only with explicit transfer or under the stale PR recovery
procedure.
Review actual changes and acceptance criteria. Integrate current main without
rewriting history or discarding other work; return substantive missing work or
ambiguous conflicts to the owner.

Handle all README.md and CHANGELOG.md notes and updates from the PR description,
checking documentation against the delivered implementation. Assign the final next
major-1 version in APP_VERSION and prepend one numbered, PR-linked changelog entry
preserving existing history. Keep version tracking out of README. Version the integration commit, final PR title and merge subject; add
the matching label when possible and skip Git tags.

For a PR that changes a capability listed in `docs/CAPABILITY_MATRIX.md`, require
proposed row text in the PR body. During integration, reconcile that row against
merged behavior and the changelog; pure contracts without runtime callers stay
**Partial (unwired)**, not **Delivered**. Update the matrix's status line to the
integration version and leave remaining acceptance explicit.

Run the strict version checker with the current main commit and PR number, and
require all applicable checks on the exact final head, including
integration-version. Recheck main, head, readiness and reviews immediately before
merging, using an expected-head SHA. Reintegrate and rerun affected checks if
anything changes. Never merge failed, pending, unversioned or incomplete work.

Copy each member's `Fixes #N` into the integration PR body. After merging, verify
main/version/changelog and closure of fully resolved issues. At each checkpoint, and
at least daily, audit open issues referenced by merged PRs and close those whose own
acceptance is fully delivered, with evidence.
Keep partially delivered issues open and document blockers. Close an unmerged PR
only when demonstrably duplicate or superseded, with evidence and links. Report
merged PRs/versions, validation and issue status, or a concise checkpoint when
blocked. Do not invent feature work or empty version bumps to fill the run.

## Avoid overlapping claims

Before opening a new issue or taking a slot, compare the affected screen or API,
trigger and expected outcome against existing issues, drafts and ready handoffs.
Include that short description in the roster entry. Recheck after posting the
claim, including claims against other issue numbers. If two workers target the
same behavior, keep the earlier compatible claim and explicitly split or park
the other before editing. For duplicate ready PRs compare both diffs and tests,
record the chosen implementation on both threads, preserve branch history and
verify the union of the acceptance criteria before closing the underlying issues.
Track active slots on the writable successor roster #2682 while #1032 is full.
