"""One reviewed exception per server/rule. Never alter underlying compliance results."""
import hashlib
import json
import time
import uuid

from fastapi import HTTPException
from pydantic import BaseModel, Field
from typing import Literal

from . import posture_evidence, posture_exceptions
from .db import Setting, audit


class Decision(BaseModel):
    model_config = {'extra': 'forbid', 'strict': True}
    action: Literal['request', 'approve', 'remove']
    revision: str = Field(pattern='^[0-9a-f]{64}$')
    rule: str = Field(min_length=1, max_length=64)
    reason: str = Field(default='', max_length=500)
    hours: int | None = Field(default=None, ge=1, le=24*180)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def review(session, host_id, actor, decision=None):
    now = time.time()
    key = 'posture-review:' + host_id
    stored = session.get(Setting, key)
    entries = stored.value if stored is not None else {}
    if not isinstance(entries, dict) or len(entries)>100:
        raise HTTPException(409, 'Invalid stored review data. No exceptions applied.')
    entries = dict(entries)
    for name, item in entries.items():
        try:
            rec = item['record']
            evidence = item['evidence']
            if (rec['rule'] != name or rec['server_ids'] != [host_id] or
                    any(rec[k] != evidence[k] for k in ('rule','ruleset','measured','rule_version'))):
                raise ValueError
            if rec['reviewer'] is not None:
                posture_exceptions.validate(rec, now)
            elif (rec['reviewed_at'] is not None or not isinstance(rec['owner'], str)
                  or not isinstance(rec['reason'], str) or not isinstance(rec['expires_at'], (float,int))):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            raise HTTPException(409, 'Invalid stored review data. No exceptions applied.') from None
    reports = [posture_evidence.report(session, host_id), posture_evidence.report_mac(session, host_id),
               *posture_evidence.report_checks(session, host_id)['checks']]
    failing = {}
    for report in reports:
        for row in report['results']:
            if row['state'] != 'fail' or row['measured'] is None:
                continue
            failing[row['rule']] = dict(ruleset=report['ruleset'], rule=row['rule'],
                                        rule_version=row['rule_version'], measured=str(row['measured']),
                                        collected_at=report['evidence_collected_at'], expected=row['expected'])
    revision = digest([entries, failing])
    rows = []
    for rule in sorted(set(entries) | set(failing)):
        failure = failing.get(rule)
        item = entries.get(rule)
        state = 'open'
        if item:
            record = item['record']
            if now >= record['expires_at']:
                state = 'expired'
            elif failure != item['evidence']:
                state = 'reassess'
            elif record['reviewer'] is None:
                state = 'pending'
            else:
                applied = posture_exceptions.apply(
                    {'ruleset': failure['ruleset'], 'results': [{**failure, 'state':'fail'}]},
                    host_id, [record], now)
                state = 'accepted' if applied['open_failures'] == 0 else 'reassess'
        rows.append({'rule': rule, 'failure': failure, 'state': state,
                     'record': item['record'] if item else None,
                     'can_review': state == 'pending' and actor.casefold() != item['record']['owner'].casefold()})
    if decision is None:
        return {'revision': revision, 'rows': rows, 'open_failures': sum(
            1 for row in rows if row['failure'] and row['state'] != 'accepted')}
    row = next((r for r in rows if r['rule'] == decision.rule), None)
    if decision.revision != revision or not row:
        raise HTTPException(409, 'Findings or requests changed. Reload the review.')
    rule = decision.rule
    before = entries.get(rule)
    if decision.action == 'request':
        if not row['failure'] or row['state'] in ('pending', 'accepted'):
            raise HTTPException(409, 'This finding cannot be requested now.')
        if decision.hours is None:
            raise HTTPException(400, 'Choose a duration.')
        failure = row['failure']
        record = {k: failure[k] for k in ('rule', 'ruleset', 'rule_version', 'measured')}
        record.update(version=1, id=str(uuid.uuid4()), server_ids=[host_id], owner=actor,
                      reason=decision.reason.strip(), reviewer=None, created_at=now,
                      reviewed_at=None, expires_at=now+decision.hours*3600)
        try:
            posture_exceptions._text(record['reason'], posture_exceptions.MAX_TEXT, 'Reason')
            posture_exceptions._text(record['measured'], posture_exceptions.MAX_MEASURED, 'Measurement')
        except ValueError as error:
            raise HTTPException(400, str(error)) from None
        entries[rule] = {'evidence': failure, 'record': record}
    elif decision.action == 'approve':
        if row['state'] != 'pending':
            raise HTTPException(409, 'This request has expired or needs reassessment.')
        if not row['can_review']:
            raise HTTPException(403, 'A different administrator must review this request.')
        try:
            record = posture_exceptions.validate(dict(before['record'], reviewer=actor, reviewed_at=now), now)
        except ValueError as error:
            raise HTTPException(400, str(error)) from None
        entries[rule] = {**before, 'record': record}
    else:
        if not before:
            raise HTTPException(409, 'No request exists for this rule.')
        del entries[rule]
    if stored is None:
        session.add(Setting(key=key, value=entries))
    else:
        stored.value = entries
    audit(session, 'posture exception '+decision.action, json.dumps({
        'actor': actor, 'host_id': host_id, 'rule': rule, 'before': before, 'after': entries.get(rule)
    }, sort_keys=True))
    session.commit()
    return {'saved': True}
