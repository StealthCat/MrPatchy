# Show update-scoring work in worker registrations

Part of #2209 and roadmap A. Activity → Workers reports unfinished scoring
batches and the worker's configured scoring limit from its last heartbeat,
including batches still assigned while that worker drains. The count is part
of the existing AI task total. Worker reports without usable scoring fields
show that the detail was not reported. This is a per-worker configured bound,
with new scoring assignments still owned by the coordinator.

The JSON registration remains backward compatible. Scheduling, AI provider
requests, budget admission and the administrator access gate are unchanged.
The held-provider scheduler fixture exercises two scoring assignments during
drain and preserves the fleet fence. The route fixture covers valid, legacy
and malformed reports. The Chrome worker workflow covered the new labels at
320, 768 and 1440 pixels, including horizontal table scrolling, drain, and
role restrictions. Local SQLite tests use Windows compatibility shims for
POSIX-only imports and startup checks. Native hosted checks remain required.

Representative live-fleet throughput and the broader triage program remain
open under #2209 and roadmap A.
