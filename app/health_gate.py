"""Optional administrator policy for package jobs, including protected patches."""
import time

from . import health_trends, patch_preflight
from .db import Setting, audit


def policy(session, host):
    row = session.get(Setting, 'health-gate:' + host.id, populate_existing=True)
    if row is None:
        return {'enabled': False, 'revision': 0}
    value = row.value
    if (not isinstance(value, dict) or type(value.get('enabled')) is not bool
            or type(value.get('revision')) is not int or value['revision'] < 1):
        raise ValueError('Invalid patch health policy. Ask an administrator to inspect the setting.')
    return {'enabled': value['enabled'], 'revision': value['revision']}


def save(session, host, body, actor):
    current = policy(session, host)
    if current['revision'] != body.expected_revision:
        raise ValueError('Patch health policy changed. Reload Maintenance and review it again.')
    revision = current['revision'] + 1
    session.merge(Setting(key='health-gate:' + host.id, value={'enabled': body.enabled, 'revision': revision}))
    audit(session, 'patch-health-policy', f'{actor} {host.id} v{revision} enabled={body.enabled} {body.reason.strip()}')
    session.commit()


def blockers(telemetry, now):
    state, _, summary, _ = health_trends._reading(telemetry, now)
    if state != 'fresh':
        return ['Refresh agent telemetry before patching. Current sample is ' + state + '.']
    missing = [label for key, label in [('disk', 'root space'), ('inodes', 'root inodes'),
                                        ('memory', 'memory'), ('clock', 'clock sync')] if summary[key] is None]
    reasons = ['Refresh agent evidence for ' + ', '.join(missing) + '.'] if missing else []
    for code in summary['attention']:
        title, guidance = patch_preflight._WARNINGS[code]
        reasons.append(title + '. ' + guidance)
    return reasons


def review(session, host):
    now = time.time()
    result = patch_preflight.assess(host.telemetry, now)
    gate = policy(session, host)
    gate['reasons'] = blockers(host.telemetry, now)
    if gate['enabled']:
        result['gaps'].remove(patch_preflight.GAPS[-1])
        result['gaps'].append('Separate mount warnings remain advisory. The worker checks the patch policy again before installation.')
    return {**result, 'gate': gate}


def enforce(session, host):
    if policy(session, host)['enabled']:
        reasons = blockers(host.telemetry, time.time())
        if reasons:
            raise ValueError('Patch health policy blocked installation. ' + ' '.join(reasons))
