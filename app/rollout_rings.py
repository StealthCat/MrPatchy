"""Rollout rings, soak gates and availability budgets (pure, no I/O).

First slice of the ring model: validation of a reusable ring definition, the exact
effective target plan, and a deterministic admission decision. Nothing here starts
work, touches the database or a host, drains or rejoins a service. Callers supply
the observed state; the decision is advisory and never overrides approvals or holds.
"""
import hashlib
import json
import re
import math

VERSION = 1
MAX_RINGS = 20
MAX_HOSTS_PER_RING = 1000
MAX_LIMITS = 200
MAX_PARALLEL = 100
MAX_SOAK_SECONDS = 7 * 86400
MAX_FAILURES = 1000
# A soak health observation older than this cannot advance a ring (#2492).
HEALTH_MAX_AGE_SECONDS = 900
MAX_HEALTH_MAX_AGE_SECONDS = 86400
HEALTH_STATES = ('healthy', 'unhealthy', 'unknown')
MAX_INVENTORY_HOSTS=MAX_RINGS*MAX_HOSTS_PER_RING
SCOPES = ('service', 'site')
_NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')


class RingError(ValueError):
    """The definition or state is invalid; nothing may start."""


def _int(value, label, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise RingError(f'{label} must be an integer from {low} to {high}')
    return value


def _name(value, label):
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise RingError(f'{label} must be 1-64 letters, digits, dot, dash or underscore')
    return value


def validate(definition):
    """Return a normalized definition or raise RingError (strict, bounded)."""
    if (not isinstance(definition, dict) or type(definition.get('version')) is not int
            or definition['version'] != VERSION or set(definition)-{'version','rings','limits'}):
        raise RingError(f'definition must be an object with version {VERSION}')
    rings = definition.get('rings')
    if not isinstance(rings, list) or not 1 <= len(rings) <= MAX_RINGS:
        raise RingError(f'rings must be a list of 1 to {MAX_RINGS} entries')
    seen_rings, seen_hosts, out = set(), set(), []
    for index, ring in enumerate(rings):
        if not isinstance(ring, dict) or set(ring)-{'name','canary','hosts','max_parallel','soak_seconds','max_failures'}:
            raise RingError('each ring must be an object')
        name = _name(ring.get('name'), 'ring name')
        if name in seen_rings:
            raise RingError(f'duplicate ring name {name}')
        seen_rings.add(name)
        canary = ring.get('canary', False)
        if not isinstance(canary, bool) or (canary and index):
            raise RingError('only the first ring may be marked canary')
        hosts = ring.get('hosts')
        if not isinstance(hosts, list) or not 1 <= len(hosts) <= MAX_HOSTS_PER_RING:
            raise RingError(f'ring {name} needs 1 to {MAX_HOSTS_PER_RING} hosts')
        ordered = []
        for host in hosts:
            _name(host, 'host')
            if host in seen_hosts:
                raise RingError(f'host {host} appears more than once')
            seen_hosts.add(host)
            ordered.append(host)
        out.append({
            'name': name, 'canary': canary, 'hosts': ordered,
            'max_parallel': _int(ring.get('max_parallel', 1), 'max_parallel', 1, MAX_PARALLEL),
            'soak_seconds': _int(ring.get('soak_seconds', 0), 'soak_seconds', 0, MAX_SOAK_SECONDS),
            'max_failures': _int(ring.get('max_failures', 0), 'max_failures', 0, MAX_FAILURES),
        })
    limits = definition.get('limits', [])
    if not isinstance(limits, list) or len(limits) > MAX_LIMITS:
        raise RingError(f'limits must be a list of at most {MAX_LIMITS} entries')
    seen_limits, norm = set(), []
    for limit in limits:
        if not isinstance(limit, dict) or set(limit)-{'scope','name','max_unavailable'} or limit.get('scope') not in SCOPES:
            raise RingError('each limit needs scope service or site')
        key = (limit['scope'], _name(limit.get('name'), 'limit name'))
        if key in seen_limits:
            raise RingError(f'duplicate limit {key[0]}:{key[1]}')
        seen_limits.add(key)
        norm.append({'scope': key[0], 'name': key[1],
                     'max_unavailable': _int(limit.get('max_unavailable'), 'max_unavailable', 0, MAX_HOSTS_PER_RING)})
    return {'version': VERSION, 'rings': out, 'limits': norm}


def plan(definition, inventory):
    """Exact effective plan for approval. inventory maps host -> {'service':..,'site':..}.

    Unknown hosts are rejected rather than skipped, so the approved set is explicit.
    """
    normal = validate(definition)
    if not isinstance(inventory, dict) or len(inventory)>MAX_INVENTORY_HOSTS:
        raise RingError('inventory must be an object')
    missing = sorted(h for r in normal['rings'] for h in r['hosts'] if h not in inventory)
    if missing:
        raise RingError('hosts not in inventory: ' + ', '.join(missing[:20]))
    availability={};limited={limit['scope'] for limit in normal['limits']}
    for host,info in inventory.items():
        _name(host,'inventory host')
        if not isinstance(info,dict):raise RingError('inventory membership must be an object')
        membership={}
        for scope in SCOPES:
            value=info.get(scope)
            if value is None and scope in limited:raise RingError('Missing '+scope+' membership for '+host)
            if value is not None:_name(value,scope+' membership')
            membership[scope]=value
        availability[host]=membership
    members={host:availability[host] for ring in normal['rings'] for host in ring['hosts']}
    body = {'definition': normal, 'members': members,'availability_members':availability}
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return {**body, 'digest': digest}


def _hosts(state, key):
    value = state.get(key, [])
    if not isinstance(value, (list, set, tuple)) or len(value)>MAX_INVENTORY_HOSTS or not all(isinstance(h, str) for h in value):
        raise RingError(f'{key} must be a list of host names')
    return set(value)


def _finite(value):
    """True for an int or float that is finite; an int beyond float range is not (#2423)."""
    if type(value) not in (int,float):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _observation(value):
    """Return (state, observed_at) for one host's health entry, or None when malformed."""
    if not isinstance(value, dict) or set(value) - {'state', 'observed_at'}:
        return None
    state, observed = value.get('state'), value.get('observed_at')
    if state not in HEALTH_STATES or not _finite(observed) or observed < 0:
        return None
    return state, observed


def _soak_health(ring, hosts, health, finished, now, max_age):
    """Apply the soak health gate (#2492) to the hosts a finished ring completed.

    Returns ('halt', reasons) when any host reported unhealthy after the ring
    finished, ('wait', reasons) when the soak or fresh post-soak health is still
    missing, or ('advance', []) when every host is healthy after the full soak.
    """
    soak_end = finished + ring['soak_seconds']
    unhealthy, missing = [], []
    for host in hosts:
        if host not in health:
            missing.append(f'{host}: no health observation')
            continue
        entry = _observation(health[host])
        if entry is None:
            missing.append(f'{host}: health observation is malformed')
            continue
        status, observed = entry
        if observed > now:
            missing.append(f'{host}: health observation is in the future')
        elif observed < finished:
            missing.append(f'{host}: health was observed before the ring finished')
        elif status == 'unhealthy':
            unhealthy.append(f'{host}: unhealthy after the ring finished')
        elif observed < soak_end:
            missing.append(f'{host}: health was observed before the soak ended')
        elif now - observed > max_age:
            missing.append(f'{host}: health observation is older than {max_age}s')
        elif status != 'healthy':
            missing.append(f'{host}: health is unknown')
    if unhealthy:
        return 'halt', unhealthy
    if now < soak_end:
        return 'wait', []
    return ('wait', missing) if missing else ('advance', [])


def admit(effective, state, now, health_max_age=HEALTH_MAX_AGE_SECONDS):
    """Decide the next step. Returns {'action','ring','hosts','reason','blocked'}.

    state: ring (index), done, failed, in_flight, uncertain, unavailable (hosts down
    for any reason, including other rollouts), ring_finished_at (epoch or None) and
    health ({host: {'state': 'healthy'|'unhealthy'|'unknown', 'observed_at': epoch}}).
    Failed, uncertain, in-flight and externally unavailable hosts all consume
    availability budget; capacity is never released on an unknown outcome.

    A finished ring advances only when every host it completed reports healthy at or
    after the end of the full soak, within ``health_max_age`` seconds and not in the
    future. An unhealthy report after the ring finished halts the rollout, even mid-soak.
    Missing, unknown, malformed, early, stale or future evidence waits (#2492).
    """
    if not isinstance(state,dict) or not _finite(now):
        raise RingError('state and finite current time are required')
    max_age = _int(health_max_age, 'health_max_age', 1, MAX_HEALTH_MAX_AGE_SECONDS)
    health = state.get('health', {})
    if not isinstance(health, dict) or len(health) > MAX_INVENTORY_HOSTS:
        raise RingError('health must be a mapping of host name to observation')
    rings = effective['definition']['rings']
    ring_index = _int(state.get('ring', 0), 'ring', 0, len(rings))
    done, failed = _hosts(state, 'done'), _hosts(state, 'failed')
    flight, uncertain = _hosts(state, 'in_flight'), _hosts(state, 'uncertain')
    unavailable = _hosts(state, 'unavailable')
    down = unavailable | flight | uncertain | failed
    availability=effective.get('availability_members')
    if not isinstance(availability,dict) or (done|down)-set(availability):
        raise RingError('Current bounded availability inventory is required for every observed host')

    def result(action, hosts=(), reason='', blocked=()):
        return {'action': action, 'ring': ring_index, 'hosts': list(hosts), 'reason': reason, 'blocked': list(blocked)}

    # A restored cursor cannot supersede an explicit failure or pending
    # outcome. Work outside this plan still consumes only availability.
    targets = set(effective['members'])
    if done & failed & targets:
        return result('halt', reason='conflicting success and failure outcomes')
    for previous in rings[:ring_index]:
        failures = len(failed.intersection(previous['hosts']))
        if failures > previous['max_failures'] or failures == len(previous['hosts']):
            return result('halt', reason=f"prior ring {previous['name']} failed its rollout gate")
    current_hosts = set(rings[ring_index]['hosts']) if ring_index < len(rings) else set()
    unresolved = ((flight | uncertain) & targets) - current_hosts
    if unresolved:
        return result('wait', reason='in-flight or uncertain work in another ring must be resolved',
                      blocked=sorted(unresolved))
    # Historical success cannot resolve an explicit current outage.
    outages = sorted(done & unavailable & targets)

    def wait_for_recovery():
        return result('wait', reason='successful rollout targets are currently unavailable', blocked=outages)

    if ring_index == len(rings):
        if outages:
            return wait_for_recovery()
        return result('complete', reason='all rings finished')
    ring = rings[ring_index]
    in_ring = current_hosts
    if len(in_ring & failed) > ring['max_failures']:
        return result('halt', reason=f"ring {ring['name']} exceeded {ring['max_failures']} allowed failures")
    pending = [h for h in ring['hosts'] if h not in done | failed | flight | uncertain]
    active = in_ring & (flight | uncertain)
    if not pending and not active:
        if not in_ring & done:
            return result('halt', reason=f"ring {ring['name']} has no successful target to verify")
        finished = state.get('ring_finished_at')
        if finished is None:
            return result('wait', reason='ring finished; record ring_finished_at to begin soak')
        if not _finite(finished) or finished<0 or finished > now:
            raise RingError('ring_finished_at must be an epoch not after now')
        verdict, reasons = _soak_health(ring, [h for h in ring['hosts'] if h in done], health, finished, now, max_age)
        if verdict == 'halt':
            return result('halt', reason=f"ring {ring['name']} reported unhealthy hosts after it finished", blocked=reasons)
        if outages:
            return wait_for_recovery()
        remaining = finished + ring['soak_seconds'] - now
        if remaining > 0:
            return result('wait', reason=f'soaking; {int(remaining)}s remaining')
        if verdict == 'wait':
            return result('wait', reason=f"soak complete for ring {ring['name']}; fresh post-soak application health is required", blocked=reasons)
        return result('advance', reason=f"soak and application health passed for ring {ring['name']}")
    if uncertain & in_ring:
        return result('wait', reason='uncertain outcome must be resolved before more work starts')
    if outages:
        return wait_for_recovery()
    slots = ring['max_parallel'] - len(active)
    limits = {(l['scope'], l['name']): l['max_unavailable'] for l in effective['definition']['limits']}
    members = effective['members']
    groups = {}
    for host, info in availability.items():
        for scope in SCOPES:
            if info[scope] is not None:
                groups.setdefault((scope, info[scope]), set()).add(host)
    taken, blocked, start = set(), [], []
    for host in pending:
        if len(start) >= slots:
            break
        reason = None
        for scope in SCOPES:
            key = (scope, members[host][scope])
            if key in limits:
                used = len((down | taken) & groups[key])
                already = host in down or host in taken
                if used + (0 if already else 1) > limits[key]:
                    reason = f'{host}: {scope} {key[1]} would exceed {limits[key]} unavailable'
                    break
        if reason:
            blocked.append(reason)
        else:
            start.append(host)
            taken.add(host)
    if start:
        return result('start', start, 'within parallelism and availability limits', blocked)
    if slots <= 0:
        return result('wait', reason='ring parallelism is full')
    return result('wait', reason='availability limits block every pending host', blocked=blocked)
