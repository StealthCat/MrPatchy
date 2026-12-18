"""Administrator review of live fwupd evidence. No target mutation."""
import hashlib
import json
import time
import uuid

from fastapi import HTTPException

from . import firmware_evidence, firmware_hsi_baseline as baseline, host_lifecycle
from .db import Host, Session, Setting, audit

WINDOW = 300
HISTORY_LIMIT = 10
CHANGE_LIMIT = 20


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def _review(report, scope, revision, at):
    observed = report.get('observed_at')
    if (report['status'] != 'reported' or report['truncated'] or not report['attributes']
            or not observed or not 0 <= time.time() - observed <= WINDOW):
        return None
    attributes = sorted(({k: v for k, v in a.items() if k not in ('created_at', 'collected_at')}
                         for a in report['attributes']), key=lambda a: a['appstream_id'])
    return _digest([scope, revision, at, report['hsi'], report['fwupd_version'], attributes])


def _summary(diff, report, revision, actor, reason, now, action):
    changes = [c for c in diff['changes'] if c['kind'] != 'unchanged' or c['result_changed']]
    # Keep the highest priority changes visible even if there are many new attributes.
    changes.sort(key=lambda c: (not c['requires_review'], c['kind'] != 'regressed', c['appstream_id']))
    return {'id': uuid.uuid4().hex, 'at': now, 'observed_at': int(report['observed_at']),
            'action': action, 'actor': actor, 'reason': reason, 'revision': revision,
            'status': diff['status'], 'requires_review': diff['requires_review'],
            'counts': diff['counts'], 'hsi': diff['hsi'], 'fwupd_version': report['fwupd_version'],
            'fwupd_version_changed': diff['fwupd_version_changed'], 'total_changes': len(changes),
            'changes': [{'id': c['appstream_id'], 'kind': c['kind'] if c['kind'] != 'unchanged' else 'result_changed',
                         'before': (c['before'] or {}).get('status'), 'after': (c['after'] or {}).get('status')}
                        for c in changes[:CHANGE_LIMIT]]}


def review(host_id, scope, report, approval=None, actor=None, *, record_only=False):
    saving = approval is not None
    with Session() as session:
        host = session.get(Host, host_id, with_for_update=saving)
        if not host or not host_lifecycle.active(host) or firmware_evidence.scope(host) != scope:
            raise HTTPException(409, 'Server identity changed. Read security attributes again.')
        key = 'firmware-hsi:' + host_id
        row = session.get(Setting, key, with_for_update=saving)
        stored = row.value if row and row.value.get('scope') == scope else {}
        current = stored.get('baseline')
        comparison = baseline.compare(current, report)
        now = int(time.time())
        at = approval.reviewed_at if saving else now
        history = stored.get('history', [])
        revision = stored.get('revision')
        token = _review(report, scope, (revision, history[0]['id'] if history else None), at)
        if comparison['status'] in ('invalid_baseline', 'not_comparable'):
            token = None
        if saving:
            if not 0 <= now - at <= WINDOW or not token or token != approval.review:
                raise HTTPException(409, 'The review expired or evidence changed. Read security attributes again.')
            reason = approval.reason.strip()
            if not reason or not reason.isprintable():
                raise HTTPException(422, 'Give a single-line reason for this baseline.')
            if record_only and not current:
                raise HTTPException(409, 'Approve a baseline before recording comparisons.')
            if current:
                summary = _summary(comparison, report, revision, actor, reason, now,
                                   'comparison' if record_only else 'replacement')
                history = [summary, *history[:HISTORY_LIMIT - 1]]
                if record_only:
                    row.value = {**stored, 'history': history}
                    audit(session, 'firmware.hsi_baseline.compare', json.dumps({
                        'host_id': host_id, 'scope': scope, 'revision': revision, 'actor': actor,
                        'reason': reason, 'comparison_id': summary['id'], 'digest': current['digest'],
                        'counts': comparison['counts'], 'status': comparison['status']}, sort_keys=True))
                    session.commit()
                    return {'recorded': True, 'authorizes_change': False}
            # Keep exact integer timestamps across JSON storage engines.
            evidence = dict(report, observed_at=int(report['observed_at']))
            result = baseline.reset_baseline(current, evidence, approved_by=actor,
                                             reason=reason, approved_at=now)
            if not result['accepted']:
                raise HTTPException(409, 'Cannot baseline an incomplete security report.')
            revision = uuid.uuid4().hex
            session.merge(Setting(key=key, value={'scope': scope, 'revision': revision,
                                                  'baseline': result['baseline'], 'history': history}))
            entry = result['audit']
            audit(session, entry['action'], json.dumps({**entry, 'host_id': host_id, 'scope': scope,
                  'revision': revision, 'previous_revision': stored.get('revision')}, sort_keys=True))
            session.commit()
            return {'saved': True, 'authorizes_change': False}
        summary = None
        if current and comparison['status'] != 'invalid_baseline':
            summary = {k: current[k] for k in ('approved_by', 'approved_at', 'reason', 'hsi')}
        return {**report, 'comparison': comparison, 'baseline': summary, 'review': token, 'reviewed_at': at,
                'history': [{**entry, 'current_baseline': entry['revision'] == revision} for entry in history]}
