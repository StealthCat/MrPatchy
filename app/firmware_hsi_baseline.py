"""Pure approved-baseline drift contract for fwupd host security attributes.

#2310, part of #401. Builds on the ``firmware_hsi.classify_collection`` report
from #1963.

An administrator explicitly approves a fresh, complete host-security report as
a baseline (``create_baseline``). Later reports are compared with it
(``compare``) without ever learning a changed state as trusted: a comparison is
read-only and returns no new baseline. Replacing a baseline is a separate,
explicit ``reset_baseline`` that keeps the replaced digest and the drift seen at
reset time as before/after evidence and returns an audit payload for the
caller to record.

Each baseline carries a SHA-256 digest of its canonical content. A baseline
that is malformed, from another contract version or whose content no longer
matches its digest is ``invalid_baseline``: the comparison fails closed.

This module performs no collection, persistence, routing, scheduling, AI call,
security fix, undo or BIOS change, and never authorizes one. Like an HSI score,
an unchanged comparison is not proof that a host is clean or attested.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app import firmware_hsi

CONTRACT_VERSION = 2
MAX_TEXT = 512

DISCLAIMER = (
    'A baseline comparison reports changes in the platform protections fwupd '
    'reports. An unchanged result is not proof that a host is clean, '
    'uncompromised or attested.'
)

COMPARISON_STATUSES = (
    'unchanged', 'drifted', 'incomplete', 'not_comparable', 'no_baseline',
    'invalid_baseline',
)
CHANGE_KINDS = (
    'unchanged', 'regressed', 'improved', 'coverage_lost', 'added', 'changed',
)

# Statuses that are a decisive measurement. Anything else is a coverage gap
# and is never treated as a pass.
DECISIVE = frozenset({'passed', 'failed'})
COVERAGE_GAPS = frozenset({'unknown', 'unsupported', 'stale'})

_BOUND_FIELDS = ('status', 'result', 'hsi_level', 'plugin', 'rule_version', 'result_success')
_HSI_LEVEL_RE = re.compile(r'^HSI:([0-5])')


def _text(value: Any, limit: int = MAX_TEXT) -> str | None:
    if not isinstance(value, str):
        return None
    value = value.strip()
    return value[:limit] if value else None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


def hsi_level(hsi: Any) -> int | None:
    """Numeric level of a host security ID such as ``HSI:2!``; None if invalid."""
    match = _HSI_LEVEL_RE.match(hsi) if isinstance(hsi, str) else None
    return int(match.group(1)) if match else None


def _digest(content: dict[str, Any]) -> str:
    canonical = json.dumps(content, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def _refusal(reason: str) -> dict[str, Any]:
    return {'accepted': False, 'reason': reason, 'baseline': None,
            'authorizes_change': False}


def _usable_report(report: Any) -> str | None:
    """Reason a report cannot be baselined or fully compared, or None."""
    if not isinstance(report, dict):
        return 'host security report is missing or malformed'
    if report.get('contract_version') != firmware_hsi.CONTRACT_VERSION:
        return 'host security report uses an unsupported contract version'
    status = report.get('status')
    if status != 'reported':
        detail = _text(report.get('reason'))
        label = status if isinstance(status, str) else 'unknown'
        return f'host security collection is {label}' + (f': {detail}' if detail else '')
    if not isinstance(report.get('attributes'), list) or not report['attributes']:
        return 'host security report has no attributes'
    return None


def _attribute_map(attributes: list[Any]) -> dict[str, dict[str, Any]] | None:
    out: dict[str, dict[str, Any]] = {}
    for attr in attributes:
        if not isinstance(attr, dict):
            return None
        appstream_id = _text(attr.get('appstream_id'))
        status = attr.get('status')
        if not appstream_id or appstream_id in out or status not in firmware_hsi.ATTRIBUTE_STATUSES:
            return None
        out[appstream_id] = {field: attr.get(field) for field in _BOUND_FIELDS}
    return out


def _approval(actor: Any, reason: Any, at: Any) -> tuple[dict[str, Any] | None, str | None]:
    actor, reason, at = _text(actor, 128), _text(reason), _number(at)
    if not actor:
        return None, 'an approving administrator is required'
    if not reason:
        return None, 'an approval reason is required'
    if at is None:
        return None, 'an approval time is required'
    return {'approved_by': actor, 'reason': reason, 'approved_at': at}, None


def create_baseline(report: Any, *, approved_by: Any, reason: Any,
                    approved_at: Any) -> dict[str, Any]:
    """Explicitly approve a fresh, complete host security report as a baseline.

    Returns ``{'accepted', 'reason', 'baseline', 'authorizes_change'}``. Only a
    ``reported`` (fresh) and untruncated collection with a named actor, reason
    and time is accepted; everything else is refused with a reason.
    """
    problem = _usable_report(report)
    if problem:
        return _refusal(problem)
    if report.get('truncated'):
        return _refusal('host security report was truncated')
    attributes = _attribute_map(report['attributes'])
    if attributes is None:
        return _refusal('host security report has a malformed attribute')
    approval, problem = _approval(approved_by, reason, approved_at)
    if problem:
        return _refusal(problem)
    content = {
        'contract_version': CONTRACT_VERSION,
        'hsi_contract_version': firmware_hsi.CONTRACT_VERSION,
        'hsi': report.get('hsi'),
        'fwupd_version': report.get('fwupd_version'),
        'observed_at': report.get('observed_at'),
        'attributes': attributes,
    }
    baseline = {**content, **approval, 'digest': _digest(content)}
    return {'accepted': True, 'reason': None, 'baseline': baseline,
            'authorizes_change': False}


def verify_baseline(baseline: Any) -> str | None:
    """Reason a stored baseline cannot be trusted, or None when it verifies."""
    if not isinstance(baseline, dict):
        return 'baseline is missing or malformed'
    if baseline.get('contract_version') != CONTRACT_VERSION:
        return 'baseline uses an unsupported contract version'
    if baseline.get('hsi_contract_version') != firmware_hsi.CONTRACT_VERSION:
        return 'baseline was built from an unsupported host security contract'
    attributes = baseline.get('attributes')
    if not isinstance(attributes, dict) or not attributes:
        return 'baseline has no attributes'
    for appstream_id, record in attributes.items():
        if (not isinstance(record, dict) or set(record) != set(_BOUND_FIELDS)
                or record.get('status') not in firmware_hsi.ATTRIBUTE_STATUSES
                or not _text(appstream_id)):
            return 'baseline has a malformed attribute'
    if not all(_text(baseline.get(k)) for k in ('approved_by', 'reason')):
        return 'baseline has no recorded approval'
    content = {key: baseline.get(key) for key in (
        'contract_version', 'hsi_contract_version', 'hsi', 'fwupd_version',
        'observed_at', 'attributes')}
    if baseline.get('digest') != _digest(content):
        return 'baseline content does not match its digest'
    return None


def classify_change(before: dict[str, Any] | None, after: dict[str, Any] | None) -> str:
    """Change kind for one attribute between the baseline and a current report."""
    if before is None:
        return 'added'
    if after is None:
        # A disappeared obsoleted attribute was never scored.
        return 'unchanged' if before['status'] == 'not_applicable' else 'coverage_lost'
    was, now = before['status'], after['status']
    if was == now:
        return 'unchanged'
    if now == 'failed':
        return 'regressed'
    if now == 'passed':
        return 'improved'
    if now in COVERAGE_GAPS and was in DECISIVE:
        return 'coverage_lost'
    return 'changed'


def _needs_review(kind: str, before: dict[str, Any] | None,
                  after: dict[str, Any] | None) -> bool:
    if kind in ('regressed', 'coverage_lost'):
        return True
    if kind == 'changed':
        # A decisive measurement that is no longer scored needs a look.
        return (before or {}).get('status') in DECISIVE
    return kind == 'added' and (after or {}).get('status') != 'passed'


def _hsi_change(before: Any, after: Any) -> dict[str, Any]:
    was, now = hsi_level(before), hsi_level(after)
    if was is None or now is None:
        direction = 'unknown'
    else:
        direction = 'lower' if now < was else 'higher' if now > was else 'same'
    return {'before': before, 'after': after, 'level_before': was,
            'level_after': now, 'direction': direction}


def _result(status: str, reason: str | None, **extra: Any) -> dict[str, Any]:
    base = {
        'contract_version': CONTRACT_VERSION, 'status': status, 'reason': reason,
        'baseline_digest': None, 'changes': [], 'counts': {k: 0 for k in CHANGE_KINDS},
        'hsi': None, 'fwupd_version_changed': None,
        'requires_review': status in ('invalid_baseline', 'not_comparable'),
        'authorizes_change': False, 'disclaimer': DISCLAIMER,
    }
    base.update(extra)
    return base


def compare(baseline: Any, report: Any) -> dict[str, Any]:
    """Compare a host security report with an approved baseline (read-only).

    Never returns or adopts a new baseline. Statuses: ``unchanged``,
    ``drifted``, ``incomplete`` (truncated report: removals are not claimed),
    ``not_comparable`` (collection not fresh and reported), ``no_baseline`` and
    ``invalid_baseline``.
    """
    if baseline is None:
        return _result('no_baseline', 'no approved host security baseline')
    problem = verify_baseline(baseline)
    if problem:
        return _result('invalid_baseline', problem)
    digest = baseline['digest']
    problem = _usable_report(report)
    if problem:
        return _result('not_comparable', problem, baseline_digest=digest)
    current = _attribute_map(report['attributes'])
    if current is None:
        return _result('not_comparable', 'host security report has a malformed attribute',
                       baseline_digest=digest)
    truncated = bool(report.get('truncated'))
    approved = baseline['attributes']
    changes = []
    for appstream_id in sorted(set(approved) | set(current)):
        before, after = approved.get(appstream_id), current.get(appstream_id)
        if after is None and truncated:
            continue  # a cut-off report cannot show that an attribute was removed
        kind = classify_change(before, after)
        rule_changed = bool(before and after and any(before.get(k) != after.get(k)
                            for k in ('plugin', 'hsi_level', 'rule_version', 'result_success')))
        if rule_changed and kind == 'unchanged':
            kind = 'changed'
        changes.append({
            'appstream_id': appstream_id, 'kind': kind, 'before': before, 'after': after,
            'result_changed': bool(before and after and before['result'] != after['result']),
            'rule_changed': rule_changed, 'requires_review': rule_changed or _needs_review(kind, before, after),
        })
    counts = {k: 0 for k in CHANGE_KINDS}
    for change in changes:
        counts[change['kind']] += 1
    hsi = _hsi_change(baseline.get('hsi'), report.get('hsi'))
    requires_review = (any(c['requires_review'] for c in changes)
                       or hsi['direction'] == 'lower' or truncated
                       or (hsi['level_before'] is not None and hsi['level_after'] is None))
    drifted = any(c['kind'] != 'unchanged' or c['result_changed'] for c in changes)
    if truncated:
        status, reason = 'incomplete', 'host security report was truncated'
    elif drifted or hsi['before'] != hsi['after'] or baseline.get('fwupd_version') != report.get('fwupd_version'):
        status, reason = 'drifted', None
    else:
        status, reason = 'unchanged', None
    return _result(
        status, reason, baseline_digest=digest, changes=changes, counts=counts, hsi=hsi,
        fwupd_version_changed=baseline.get('fwupd_version') != report.get('fwupd_version'),
        requires_review=requires_review,
    )


def reset_baseline(previous: Any, report: Any, *, approved_by: Any, reason: Any,
                   approved_at: Any) -> dict[str, Any]:
    """Explicitly replace a baseline, keeping before/after evidence for audit.

    Returns the ``create_baseline`` result plus ``replaces`` (the previous
    digest, or None when there was none or it no longer verified),
    ``drift_at_reset`` (the comparison of the previous baseline with this
    report) and ``audit`` (a payload for the caller to record). Nothing is
    persisted here and the reset authorizes no change on the host.
    """
    created = create_baseline(report, approved_by=approved_by, reason=reason,
                              approved_at=approved_at)
    if not created['accepted']:
        return {**created, 'replaces': None, 'drift_at_reset': None, 'audit': None}
    drift = compare(previous, report) if previous is not None else None
    replaces = previous['digest'] if drift and drift['status'] != 'invalid_baseline' else None
    new = created['baseline']
    audit = {
        'action': 'firmware.hsi_baseline.reset' if previous is not None
        else 'firmware.hsi_baseline.create',
        'actor': new['approved_by'], 'reason': new['reason'], 'at': new['approved_at'],
        'digest': new['digest'], 'replaces': replaces,
        'previous_status': drift['status'] if drift else None,
        'previous_counts': drift['counts'] if drift else None,
    }
    return {**created, 'replaces': replaces, 'drift_at_reset': drift, 'audit': audit}
