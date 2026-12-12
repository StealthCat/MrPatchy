"""Per-worker AI start eligibility for Activity → Workers (#2781, roadmap A).

Derived only from the worker registration that ``GET /api/operations/workers``
already reads. It describes whether that worker's scheduler would submit another
AI task at its last heartbeat. It never promises a start: fleet-wide gates (rate,
daily cap, provider backoff, pause, lifecycle) still decide whether a provider
call starts, and they are shown separately on the Shared AI start gates card.

Read-only: no queries, writes, locks, audit or provider calls.
"""

CURRENT_STATES = ('reporting', 'draining', 'drained')
MAX_CAPACITY = 8  # MRPATCHY_AI_CONCURRENCY upper bound in worker_registry.capacities()

REASONS = {
    'unknown_report': 'The registration is not current (stale, stopped, unknown or a different version), so this '
                      "worker's AI start eligibility is unknown.",
    'unknown_capacity': 'The worker did not report a valid AI task count and capacity, so its AI start eligibility '
                        'is unknown.',
    'draining': 'Draining: this worker submits no new AI tasks. Running tasks finish; other workers may still start '
                'AI work.',
    'control_invalid': 'The stored drain/resume control for this worker is invalid, so its scheduler refuses each '
                       'tick and starts no AI work until an administrator records a valid control.',
    'drain_requested': 'Drain requested but not yet observed: the worker stops submitting AI tasks at its next '
                       'heartbeat.',
    'full': 'All AI task slots were in use at the last heartbeat. The worker submits another task when one finishes.',
    'open': 'AI task slots were free at the last heartbeat. Fleet-wide start gates still decide whether a provider '
            'call starts.',
}


def _count(value, low, high):
    return value if type(value) is int and low <= value <= high else None


def describe(item):
    """Return ``{'state', 'reason', 'free_slots'}`` for one projected worker registration item."""
    state = item.get('state')
    if state not in CURRENT_STATES:
        return {'state': 'unknown', 'reason': REASONS['unknown_report'], 'free_slots': None}
    if state in ('draining', 'drained'):
        return {'state': 'draining', 'reason': REASONS['draining'], 'free_slots': 0}
    control = item.get('control') if isinstance(item.get('control'), dict) else {}
    if control.get('action') == 'invalid':
        return {'state': 'blocked', 'reason': REASONS['control_invalid'], 'free_slots': 0}
    if control.get('action') == 'drain':
        return {'state': 'drain_requested', 'reason': REASONS['drain_requested'], 'free_slots': None}
    # page() projects numbers through report_number(); accept only whole, in-range counts.
    capacity, active = item.get('ai_capacity'), item.get('active_ai_tasks')
    capacity = int(capacity) if isinstance(capacity, float) and capacity.is_integer() else capacity
    active = int(active) if isinstance(active, float) and active.is_integer() else active
    capacity = _count(capacity, 1, MAX_CAPACITY)
    active = _count(active, 0, MAX_CAPACITY) if capacity is not None else None
    if capacity is None or active is None or active > capacity:
        return {'state': 'unknown', 'reason': REASONS['unknown_capacity'], 'free_slots': None}
    if active == capacity:
        return {'state': 'full', 'reason': REASONS['full'], 'free_slots': 0}
    return {'state': 'open', 'reason': REASONS['open'], 'free_slots': capacity - active}


def annotate(result):
    """Add ``ai_start`` to every item of a ``worker_registry.page()`` result, in place, and return it."""
    for item in result.get('items', []):
        item['ai_start'] = describe(item)
    return result
