"""Administrator review of live fwupd evidence. No target mutation."""
import hashlib
import json
import time
import uuid

from fastapi import HTTPException

from . import firmware_evidence, firmware_hsi_baseline as baseline, host_lifecycle
from .db import Host, Session, Setting, audit

WINDOW = 300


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


def review(host_id, scope, report, approval=None, actor=None):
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
        token = _review(report, scope, stored.get('revision'), at)
        if comparison['status'] in ('invalid_baseline', 'not_comparable'):
            token = None
        if saving:
            if not 0 <= now - at <= WINDOW or not token or token != approval.review:
                raise HTTPException(409, 'The review expired or evidence changed. Read security attributes again.')
            reason = approval.reason.strip()
            if not reason or not reason.isprintable():
                raise HTTPException(422, 'Give a single-line reason for this baseline.')
            # Keep exact integer timestamps across JSON storage engines.
            evidence = dict(report, observed_at=int(report['observed_at']))
            result = baseline.reset_baseline(current, evidence, approved_by=actor,
                                             reason=reason, approved_at=now)
            if not result['accepted']:
                raise HTTPException(409, 'Cannot baseline an incomplete security report.')
            revision = uuid.uuid4().hex
            session.merge(Setting(key=key, value={'scope': scope, 'revision': revision,
                                                  'baseline': result['baseline']}))
            entry = result['audit']
            audit(session, entry['action'], json.dumps({**entry, 'host_id': host_id, 'scope': scope,
                  'revision': revision, 'previous_revision': stored.get('revision')}, sort_keys=True))
            session.commit()
            return {'saved': True, 'authorizes_change': False}
        summary = None
        if current and comparison['status'] != 'invalid_baseline':
            summary = {k: current[k] for k in ('approved_by', 'approved_at', 'reason', 'hsi')}
        return {**report, 'comparison': comparison, 'baseline': summary, 'review': token, 'reviewed_at': at}
