# TuneD profile recommender contract (#1237, `recommend.d` slice)

Roadmap F slice. `tuned_profiles.evaluate` reports automatic mode as the blocking
`recommended_profile_not_modeled` gap, because in that mode the daemon ignores
`/etc/tuned/active_profile` and loads whatever its recommender picks. The new
pure `app/tuned_recommend.py` models that recommender from TuneD 2.21.0
`tuned/utils/profile_recommender.py` (Ubuntu 24.04 `tuned_2.21.0.orig.tar.gz`).

- **Order:** `recommend_command = 0` hard-codes `balanced`. Otherwise
  `/etc/tuned/recommend.conf` comes first, then `recommend.d` entries from
  `/usr/lib/tuned` and `/etc/tuned`, merged by name (`/etc` wins) and taken in
  sorted name order. Non-regular entries and files `configparser` cannot parse
  are skipped. The first section whose options all match wins; its name loses
  a trailing `,<suffix>`. No match gives `balanced`.
- **Conditions:** `virt`, `system`, absolute-path, `chassis_type` and
  `syspurpose_role` options are decided from captured host facts with TuneD's
  regex flags. Every option of a section is evaluated, and unknown options are
  ignored. An empty value means `^$`.
- **Programs run as root:** `virt-what` for each evaluated `virt=` option, and
  `dmidecode -s chassis-type` (conditional, only when the DMI sysfs read fails).
- **No guessing:** `process*` conditions are `condition_host_dependent` and an
  uncaptured fact is `condition_unobserved`. Both are blocking, and the result
  lists every profile the recommender could pick, in order. A regex that fails
  to compile makes TuneD's recommender raise; that is `recommender_error`, or
  `recommender_error_conditional` when reaching it depends on the host.
- **Boundaries:** pure, no I/O, no runtime, schema, API, auth, scheduling or
  response-authorization change. `authorizes_response` is always false.
- **Remaining at that checkpoint** — feed the recommendation into `tuned_profiles`
  automatic mode, agent collection of the recommender inputs, catalog and
  provenance, UI and AI wiring.

This file is named `1237-recommend.md` so it does not collide with the
checkpoint that the open #2103 differential slice may add as `1237.md`.

The [Startup Files integration](1237.md) now covers this handoff. Host-dependent rules retain explicit gaps.
