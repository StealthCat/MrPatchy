"""Deterministic whole-file assignment for the native CI test suite."""

# Approximate extra MySQL call time in seconds, based on repeat appearances in
# hosted --durations output (#1583). Bootstrap cost is weighted separately.
MYSQL_SLOW_CALL_SECONDS = {
    'tests/test_ai_benchmark_mysql.py': 115,
    'tests/test_ai_benchmark_control_mode.py': 80,
    'tests/test_ai_claims_cap_contention_acceptance.py': 45,
    'tests/test_login_audit.py': 40,
    'tests/test_fleet_updates.py': 25,
    'tests/test_review_remediation.py': 20,
    'tests/test_ai_budget_lease_acceptance.py': 15,
}


def partition_items(items, index, total, *, mysql):
    """Return selected and deselected items in their original collection order."""
    weights = {}
    for item in items:
        name = item.nodeid.split('::', 1)[0]
        # Units are roughly tenths of a second. The client fixture recreates
        # the database and application for each test that uses it.
        setup_cost = 18 if mysql and 'client' in item.fixturenames else 0
        admin_cost = 3 if mysql and 'admin' in item.fixturenames else 0
        if name not in weights:
            weights[name] = 10 * MYSQL_SLOW_CALL_SECONDS.get(name, 0) if mysql else 0
        weights[name] += 1 + setup_cost + admin_cost
    loads = [0] * total
    owner = {}
    for name in sorted(weights, key=lambda name: (-weights[name], name)):
        shard = min(range(total), key=lambda n: (loads[n], n))
        owner[name] = shard
        loads[shard] += weights[name]
    selected = []
    deselected = []
    for item in items:
        assigned = owner[item.nodeid.split('::', 1)[0]]
        (selected if assigned == index - 1 else deselected).append(item)
    return selected, deselected
