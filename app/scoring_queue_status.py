"""Read-only update-importance scoring queue summary for administrators (#917).

Process triage reports its queue in ``/api/investigation-status``. This module
gives update scoring the same kind of summary: how many current pending updates
are scored, running, eligible now, deferred by shared admission, waiting out the
one-hour retry after an error, or blocked under the saved model/key (the #815
predicate), plus the next finite eligibility and the oldest unscored wait. ``budget_deferred``
(#2772) says how many of the deferred updates wait for daily-cap headroom: their
batch's conservative reservation exceeded the remaining cap (#2733).

Each current candidate ``Package`` on an active, unpaused server is classified
once against the score row with its exact scheduler identity
(``update_scores.identity``: versions plus held flag, priority, package state
and OS context), using the same skip rules as ``update_scores.run_one``. Rows
left from an earlier scoring context therefore never mask a pending rescore.

The pass reads packages in the scheduler's bounded keyset order but keeps its
version indexes local to the request. It computes each identity once and never
mutates the scheduler's shared memo or any score row. Only the scoring status
endpoint computes this summary.

The summary returns fixed counts and timestamps only, never package names,
evidence, explanations, provider text or key material. It sends no provider
request and changes no schema, admission, reservation, retry or authorization.
"""
import time

from sqlalchemy import and_, func, select

from . import ai_policy, ai_retry, host_lifecycle, update_scores
from .ai_runs import AIRun
from .db import Package, Setting
from .package_history import version_index
from .update_scores import UpdateScore

RETRY_SECONDS = 3600
CHUNK = 200
CLASSES = ('eligible', 'retry_wait', 'deferred', 'blocked', 'running', 'complete')
LIMITATIONS = (
    ('Counts cover current pending updates on active, unpaused servers. Shared AI start gates (rate throttle, '
     'daily cap, provider backoff, legacy hourly allowance) and per-server pause still decide when a batch '
     'starts, so "eligible now" is not a promise that scoring starts immediately.'),
    ('"Waiting for daily-cap headroom" counts deferred updates whose batch reservation was larger than the '
     'remaining daily cap when admitted. A cap with nothing left, rate throttling and provider backoff keep the '
     'general deferred wording.'),
    ('The summary is a point-in-time read. A scoring pass or inventory refresh that runs at the same time can '
     'change the counts immediately afterwards.'),
)


def _signature(session, cfg):
    if not cfg.get('ai_model'):
        return None
    model = update_scores.scoring_model(session, cfg)
    key = session.get(Setting, 'openai_key')
    return ai_retry.configuration_signature(model, key.value) if key is not None else None


def _scheduler_state(cfg, *, configured):
    if cfg.get('ai_integration_paused'):
        return 'ai_paused'
    if not cfg.get('ai_enabled'):
        return 'ai_disabled'
    if not cfg.get('ai_updates_enabled'):
        return 'scoring_disabled'
    if not configured:
        return 'not_configured'
    return 'enabled'


def classify(row, signature, now, *, linked_run_state=None):
    """Return (class, wait_until) for the exact current row, mirroring ``run_one``'s skip order."""
    if row is None:
        return 'eligible', None
    if row.state == 'complete':
        return 'complete', None
    if row.state == 'deferred' and row.next_at > now:
        return 'deferred', row.next_at
    if row.state == 'blocked' and signature is not None and row.configuration == signature:
        return 'blocked', None
    if row.state == 'running' and linked_run_state == 'running':
        return 'running', None
    if row.state not in ('deferred', 'blocked') and row.attempted > now - RETRY_SECONDS:
        if row.state == 'running' and linked_run_state != 'interrupted':
            return 'running', None
        return 'retry_wait', row.attempted + RETRY_SECONDS
    return 'eligible', None


def _current_candidates(session, *, host_id=None):
    """Yield (package, exact identity) like ``update_scores.scoring_candidates``, without shared memo writes."""
    hosts = {}
    cursor = None
    while True:
        packages = update_scores.scoring_package_page(session, cursor, CHUNK, host_id=host_id)
        if not packages:
            return
        cursor = (packages[-1].available_since, packages[-1].id)
        missing = list(dict.fromkeys(p.host_id for p in packages if p.host_id not in hosts))
        if missing:
            for inventory_host_id, inventory in update_scores.scoring_inventory_rows(session, missing):
                index = version_index(inventory)
                context = update_scores._inventory_scoring_context(inventory)
                hosts[inventory_host_id] = update_scores._ScoringHost(inventory_host_id, context, index)
        for package in packages:
            host = hosts.get(package.host_id)
            if host is not None:
                yield package, update_scores.identity(host, package)


def status(session, cfg, now=None, *, host_id=None):
    """Return the scoring queue summary in the caller's session. Read-only."""
    now = time.time() if now is None else now
    signature = _signature(session, cfg)
    counts = dict.fromkeys(CLASSES, 0)
    oldest_waiting = None
    next_eligible_at = None
    budget_deferred = 0
    # A new attempt can still reference a previous run while the worker links its new run.
    state = (
        select(UpdateScore.id, UpdateScore.state, UpdateScore.attempted, UpdateScore.next_at,
               UpdateScore.configuration, AIRun.state.label('linked_run_state'),
               UpdateScore.explanation.startswith(update_scores.HEADROOM_EXPLANATION_PREFIX, autoescape=True)
               .label('headroom'))
        .outerjoin(AIRun, and_(AIRun.id == UpdateScore.run_id, AIRun.purpose == 'update_scoring',
                              AIRun.state.in_(('running', 'interrupted')), AIRun.started >= UpdateScore.attempted,
                              UpdateScore.state == 'running'))
    )
    batch = []

    def flush():
        nonlocal oldest_waiting, next_eligible_at, budget_deferred
        rows = {row.id: row for row in
                session.execute(state.where(UpdateScore.id.in_([key for _, key in batch])))}
        for package, key in batch:
            row = rows.get(key)
            name, wait = classify(row, signature, now, linked_run_state=row.linked_run_state if row is not None else None)
            counts[name] += 1
            if name == 'deferred' and row.headroom:
                budget_deferred += 1
            if name != 'complete' and (oldest_waiting is None or package.available_since < oldest_waiting):
                oldest_waiting = package.available_since
            if wait is not None and (next_eligible_at is None or wait < next_eligible_at):
                next_eligible_at = float(wait)
        batch.clear()

    for package, key in _current_candidates(session, host_id=host_id):
        batch.append((package, key))
        if len(batch) >= CHUNK:
            flush()
    if batch:
        flush()
    paused_query = select(func.count()).select_from(Package).where(
        Package.candidate != '', Package.host_id.in_(host_lifecycle.active_ids()),
        Package.host_id.in_(ai_policy.paused_ids()))
    if host_id is not None:
        paused_query = paused_query.where(Package.host_id == host_id)
    paused = session.scalar(paused_query) or 0
    total = sum(counts.values())
    return {
        'scheduler': _scheduler_state(cfg, configured=signature is not None),
        'current_updates': total,
        'counts': counts,
        'budget_deferred': budget_deferred,
        'unscored': total - counts['complete'],
        'paused_server_updates': paused,
        'next_eligible_at': next_eligible_at,
        'oldest_waiting_since': oldest_waiting,
        'limitations': list(LIMITATIONS),
    }
