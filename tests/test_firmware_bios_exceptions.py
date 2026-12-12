"""Scoped, expiring BIOS setting drift exceptions (#2331, part of #401)."""
from app import firmware_bios_exceptions as fx
from app import firmware_bios_settings as fbs

NOW = 1_800_000_000.0
DAY = 86400


def _settings(current='Disabled'):
    return [
        {'id': 'SecureBoot', 'type': 'enumeration', 'current': current, 'allowed': ['Enabled', 'Disabled']},
        {'id': 'WakeOnLan', 'type': 'boolean', 'current': True},
        {'id': 'AdminPassword', 'type': 'string', 'current': 'hunter2'},
        {'id': 'BootOrder', 'type': 'string', 'current': 'disk,net'},
    ]


BASELINE = {'SecureBoot': 'Enabled', 'WakeOnLan': True, 'AdminPassword': 'other', 'Missing': 'x'}


def _request(**over):
    raw = {'host_id': 'h1', 'setting_id': 'SecureBoot', 'accepted_value': 'Disabled',
           'actor': 'admin', 'reason': 'Linux shim rollout pending (CHG-42)',
           'created_at': NOW, 'expires_at': NOW + 30 * DAY}
    raw.update(over)
    return raw


def _setting(sid, settings=None):
    return next(s for s in (settings or _settings()) if s['id'] == sid)


def _make(**over):
    raw = _request(**over)
    result = fx.create_exception(raw, _setting(raw['setting_id']))
    assert result['ok'], result
    return result['exception']


def _evaluate(exceptions, settings=None, host='h1', now=NOW + DAY):
    settings = settings or _settings()
    return fx.apply(fbs.drift(settings, BASELINE), settings, exceptions, host, now)


def _row(result, sid):
    return next(r for r in result['rows'] if r['id'] == sid)


def test_create_binds_scope_value_expiry_and_digest():
    result = fx.create_exception(_request(), _setting('SecureBoot'))
    assert result['ok'] and result['authorizes_change'] is False
    exc = result['exception']
    assert exc['host_id'] == 'h1' and exc['setting_id'] == 'SecureBoot'
    assert exc['accepted_value'] == 'Disabled' and exc['expires_at'] == NOW + 30 * DAY
    assert len(exc['digest']) == 64
    assert result['audit']['action'] == 'bios_drift_exception_created'
    assert result['audit']['digest'] == exc['digest'] and result['audit']['actor'] == 'admin'


def test_create_refuses_unbounded_malformed_and_unobserved_requests():
    cases = {
        'missing_expiry': _request(expires_at=None),
        'expiry_not_after_creation': _request(expires_at=NOW),
        'expiry_too_far': _request(expires_at=NOW + fx.MAX_TTL_SECONDS + 1),
        'missing_actor': _request(actor='  '),
        'missing_reason': _request(reason=''),
        'missing_host': _request(host_id=None),
        'malformed_created_at': _request(created_at=float('nan')),
        'value_not_observed': _request(accepted_value='Enabled'),
        'malformed_value': _request(accepted_value=['Disabled']),
    }
    for reason, raw in cases.items():
        result = fx.create_exception(raw, _setting('SecureBoot'))
        assert result == {'ok': False, 'reason': reason}, reason
    assert fx.create_exception(_request(setting_id='BootOrder'), _setting('SecureBoot'))['reason'] == 'setting_mismatch'
    assert fx.create_exception(_request(), None)['reason'] == 'setting_not_observed'
    assert fx.create_exception('x', _setting('SecureBoot'))['reason'] == 'malformed_request'
    # Exactly the maximum TTL is allowed.
    assert fx.create_exception(_request(expires_at=NOW + fx.MAX_TTL_SECONDS), _setting('SecureBoot'))['ok']


def test_create_refuses_sensitive_settings_and_never_echoes_the_value():
    result = fx.create_exception(_request(setting_id='AdminPassword', accepted_value='hunter2'),
                                 _setting('AdminPassword'))
    assert result == {'ok': False, 'reason': 'sensitive_setting_not_exceptable'}
    flagged = {'id': 'Asset', 'type': 'string', 'current': 'x', 'sensitive': True}
    assert fx.create_exception(_request(setting_id='Asset', accepted_value='x'), flagged)['reason'] == \
        'sensitive_setting_not_exceptable'


def test_create_is_type_strict():
    result = fx.create_exception(_request(setting_id='WakeOnLan', accepted_value=1), _setting('WakeOnLan'))
    assert result['reason'] == 'value_not_observed'


def test_active_exception_marks_exact_drift_excepted():
    exc = _make()
    result = _evaluate([exc])
    row = _row(result, 'SecureBoot')
    assert row['state'] == 'excepted'
    assert row['exception_digest'] == exc['digest'] and row['exception_expires_at'] == exc['expires_at']
    assert 'exception_expiring' not in row
    assert result['authorizes_change'] is False
    # Other drift and missing evidence still require review.
    assert _row(result, 'AdminPassword')['state'] == 'drifted'
    assert _row(result, 'Missing')['state'] == 'unknown'
    assert result['requires_review'] is True
    assert result['counts'] == {'excepted': 1, 'ok': 1, 'drifted': 1, 'unknown': 1}


def test_fully_excepted_host_needs_no_review():
    settings = _settings()
    baseline = {'SecureBoot': 'Enabled', 'WakeOnLan': True}
    rows = fbs.drift(settings, baseline)
    result = fx.apply(rows, settings, [_make()], 'h1', NOW + DAY)
    assert [r['state'] for r in result['rows']] == ['excepted', 'ok']
    assert result['requires_review'] is False and result['authorizes_change'] is False


def test_changed_value_expired_and_other_host_stay_drifted():
    exc = _make()
    changed = _settings(current='Setup')
    row = _row(_evaluate([exc], settings=changed), 'SecureBoot')
    assert row['state'] == 'drifted' and row['exception_reasons'] == ['exception_value_mismatch']

    expired = _evaluate([exc], now=exc['expires_at'])
    row = _row(expired, 'SecureBoot')
    assert row['state'] == 'drifted' and row['exception_reasons'] == ['exception_expired']
    assert expired['requires_review'] is True

    early = _row(_evaluate([exc], now=NOW - 1), 'SecureBoot')
    assert early['state'] == 'drifted' and early['exception_reasons'] == ['exception_not_yet_valid']

    other = _evaluate([exc], host='h2')
    assert _row(other, 'SecureBoot')['state'] == 'drifted'
    assert 'exception_reasons' not in _row(other, 'SecureBoot')
    assert other['unused_exceptions'] == []


def test_exception_never_hides_unknown_or_changes_ok_rows():
    settings = [s for s in _settings() if s['id'] != 'SecureBoot']
    result = _evaluate([_make()], settings=settings)
    assert _row(result, 'SecureBoot') == {'id': 'SecureBoot', 'state': 'unknown'}
    assert result['unused_exceptions'] == [_make()['digest']]
    assert result['requires_review'] is True

    fixed = _settings(current='Enabled')
    result = _evaluate([_make()], settings=fixed)
    assert _row(result, 'SecureBoot') == {'id': 'SecureBoot', 'state': 'ok'}


def test_tampered_or_foreign_exceptions_never_apply():
    exc = _make()
    tampered = dict(exc, accepted_value='Setup')
    longer = dict(exc, expires_at=exc['expires_at'] + DAY)
    rehosted = dict(exc, host_id='h2')
    old = dict(exc, contract_version=0)
    for record, reason in ((tampered, 'digest_mismatch'), (longer, 'digest_mismatch'),
                           (old, 'contract_version_mismatch'), ('junk', 'malformed')):
        result = _evaluate([record])
        assert _row(result, 'SecureBoot')['state'] == 'drifted'
        assert result['invalid_exceptions'][0]['reason'] == reason
        assert result['requires_review'] is True
    assert _row(_evaluate([rehosted], host='h2'), 'SecureBoot')['state'] == 'drifted'


def test_expiring_exception_is_flagged_for_review():
    exc = _make(expires_at=NOW + 10 * DAY)
    settings = _settings()
    rows = fbs.drift(settings, {'SecureBoot': 'Enabled'})
    result = fx.apply(rows, settings, [exc], 'h1', NOW + 4 * DAY)
    row = result['rows'][0]
    assert row['state'] == 'excepted' and row['exception_expiring'] is True
    assert result['requires_review'] is True


def test_sensitive_drift_cannot_be_excepted_by_a_forged_record():
    raw = _request(setting_id='AdminPassword', accepted_value='hunter2')
    forged = {'contract_version': fx.CONTRACT_VERSION, **{k: raw[k] for k in raw}}
    forged['digest'] = fx._digest(forged)
    result = _evaluate([forged])
    row = _row(result, 'AdminPassword')
    assert row['state'] == 'drifted' and row['exception_reasons'] == ['sensitive_setting_not_exceptable']
    assert 'hunter2' not in repr(result)


def test_apply_inputs_are_untouched_and_bad_context_fails_closed():
    settings = _settings()
    rows = fbs.drift(settings, BASELINE)
    before = repr(rows)
    exc = _make()
    fx.apply(rows, settings, [exc], 'h1', NOW + DAY)
    assert repr(rows) == before
    for host, now in ((None, NOW), ('h1', None), ('', NOW)):
        result = fx.apply(rows, settings, [exc], host, now)
        assert result['state'] == 'not_evaluable' and result['requires_review'] is True
        assert result['authorizes_change'] is False
