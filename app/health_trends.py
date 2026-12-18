"""Bounded controller history of agent resource observations. No remediation authority."""
import hashlib
import time
from datetime import UTC, datetime

from . import agent_fleet_health as fleet
from . import device_health_alert_state as alerts
from . import resource_history as history
from .db import Setting

BUCKETS = 24
SIGNALS = (*history.SIGNALS, 'clock_synchronized')
PRESSURE = ('cpu_pressure_avg60', 'memory_pressure_avg60')
PRESSURE_LIMIT = 50
POLICY = {'attention_raise_after': 3, 'clear_after': 3, 'max_gap_seconds': fleet.TELEMETRY_STALE_SECONDS,
          'max_age_seconds': fleet.TELEMETRY_STALE_SECONDS, 'future_skew_seconds': fleet.CLOCK_SKEW_SECONDS}
SOURCES = {
    'device_health': ('statvfs', {'kind': 'filesystem', 'path': '/'}),
    'resource_pressure': ('procfs', {'kind': 'host'}),
    'clock_sync': ('adjtimex', {'kind': 'host'}),
}


def _key(host):
    return 'health-trend:' + host.id


def _binding(host):
    return hashlib.sha256(repr((host.fingerprint, host.address, host.port, host.lifecycle_revision)).encode()).hexdigest()


def _load(session, host):
    row = session.get(Setting, _key(host))
    if row and isinstance(row.value, dict) and row.value.get('binding') == _binding(host):
        return row.value
    return {}


def _reading(telemetry, now):
    state, collected = fleet.telemetry_state(telemetry, now)
    records = {}
    for key, (source, scope) in SOURCES.items():
        item = telemetry.get(key) if isinstance(telemetry, dict) else None
        if (isinstance(item, dict) and type(item.get('version')) is int and item['version'] == 1
                and item.get('source') == source and item.get('scope') == scope
                and item.get('applicability') in ('supported', 'partial')
                and type(item.get('collected')) in (int, float) and item['collected'] == collected):
            records[key] = item
    summary = fleet.resources(records, state)
    values = history._values(summary)
    values['clock_synchronized'] = summary['clock']['synchronized'] if summary['clock'] else None
    return state, collected, summary, values


def _status(name, value):
    if value is None:
        return 'unknown'
    if name == 'clock_synchronized':
        attention = not value
    elif name in PRESSURE:
        attention = value >= PRESSURE_LIMIT
    else:
        attention = value <= fleet.LOW_AVAILABLE_PERCENT
    return 'attention' if attention else 'clear'


def _state(data, name):
    states = data.get('states')
    try:
        return alerts.validate_state(states.get(name)) if isinstance(states, dict) else None
    except ValueError:
        return None


def observe(session, host, telemetry, now):
    has_signal = any(k in telemetry for k in SOURCES)
    if not has_signal and (not isinstance(host.telemetry, dict) or not any(k in host.telemetry for k in SOURCES)):
        return
    state, collected, summary, values = _reading(telemetry, now)
    if state != 'fresh':
        return
    previous = _load(session, host)
    if not has_signal and not previous:
        return
    # A partial or unsupported report still interrupts a clearing streak.
    result = history.append(previous.get('history'), {**summary, 'state': 'present'}, collected,
                            now=now, max_buckets=BUCKETS)
    if result['outcome'] != history.APPENDED:
        return
    when = datetime.fromtimestamp(collected, UTC)
    current = datetime.fromtimestamp(now, UTC)
    states = {}
    for name, value in values.items():
        observation = {'collected_at': when, 'status': _status(name, value)}
        prior = _state(previous, name) if not result['reset'] else None
        states[name] = alerts.evaluate(prior, observation, current, POLICY)['state']
    session.merge(Setting(key=_key(host), value={'binding': _binding(host), 'history': result['history'],
                                                'states': states}))


def reboot_review(session, host, now):
    """Expose only current, enrollment-bound readings for a pending reboot."""
    data = report(session, host, now)
    return {
        'collected': data['last_collected'] if data['current'] else None,
        'signals': {row['name']: {'value': row['value'], 'status': row['status']}
                    for row in data['signals']},
        'low_percent': data['low_percent'],
        'pressure_percent': data['pressure_percent'],
        'authorization': False,
    }


def report(session, host, now=None):
    now = time.time() if now is None else now
    data = _load(session, host)
    summary = history.summarize(data.get('history', history.empty()), now=now, max_buckets=BUCKETS)
    freshness, collected, _, values = _reading(host.telemetry, now)
    current = freshness == 'fresh' and summary['last_collected'] == collected
    rows = []
    for name in SIGNALS:
        value = values[name] if current else None
        prior = _state(data, name)
        rows.append({'name': name, 'value': value, 'status': _status(name, value),
                     'level': prior['level'] if prior else 'unknown',
                     'since': prior['level_since'] if prior else None,
                     'summary': summary['signals'].get(name)})
    return {'signals': rows, 'last_collected': summary['last_collected'], 'current': current,
            'buckets': summary['buckets'], 'max_buckets': BUCKETS, 'samples': summary['samples'],
            'low_percent': fleet.LOW_AVAILABLE_PERCENT, 'pressure_percent': PRESSURE_LIMIT,
            'policy': POLICY, 'authorization': False, 'remediation': None}
