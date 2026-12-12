"""Pure ticket/SIEM field-mapping contract (#2462, part of #337)."""
import math
from types import SimpleNamespace

import pytest

from app import alert_mappings as am

MAPPING = [
    {'target': 'external_id', 'source': 'event_id'},
    {'target': 'summary', 'source': 'message'},
    {'target': 'asset', 'source': 'host_id'},
    {'target': 'category', 'source': 'kind'},
    {'target': 'occurred_at', 'source': 'created_iso'},
    {'target': 'queue', 'literal': 'SECOPS'},
]
ALERT = {'id': 'alert-1', 'host_id': 'host-1', 'kind': 'stale', 'message': 'Host stopped reporting', 'created': 1767225600.5}


def test_valid_mapping_renders_payload_with_stable_id_and_origin():
    result = am.render(MAPPING, ALERT)
    assert result['ok'] and result['reasons'] == []
    payload = result['payload']
    assert payload == {
        'external_id': am.event_id('alert-1', 1767225600.5),
        'summary': 'Host stopped reporting',
        'asset': 'host-1',
        'category': 'stale',
        'occurred_at': '2026-01-01T00:00:00.500000Z',
        'queue': 'SECOPS',
        am.ORIGIN_FIELD: am.ORIGIN_VALUE,
    }
    assert result['event_id'] == payload['external_id']
    # Rendering is deterministic, so a retry sends the same remote identity.
    assert am.render(MAPPING, dict(ALERT)) == result


def test_event_id_matches_existing_webhook_delivery(admin, monkeypatch):
    from app import operations
    from app.db import Session, Setting
    from app.security import seal
    with Session() as s:
        s.add(operations.Alert(id='alert-parity', host_id='host', kind='stale', message='test', created=1767225600.25))
        s.add(Setting(key='notifications', value={'encrypted': seal('{"enabled":true,"url":"https://example.test","token":""}')}))
        s.commit()
    calls = []
    monkeypatch.setattr(operations.httpx, 'post',
                        lambda *a, **k: calls.append(k['json']) or SimpleNamespace(raise_for_status=lambda: None))
    operations.deliver_one()
    assert len(calls) == 1
    with Session() as s:
        row = s.get(operations.Alert, 'alert-parity')
        alert = {'id': row.id, 'host_id': row.host_id, 'kind': row.kind, 'message': row.message, 'created': row.created}
    rendered = am.render([{'target': 'event_id', 'source': 'event_id'}], alert)
    assert rendered['ok'] and rendered['event_id'] == calls[0]['event_id']
    assert rendered['payload']['event_id'] == calls[0]['event_id']
    # The existing webhook shape is unchanged by this contract.
    assert set(calls[0]) == {'id', 'event_id', 'host_id', 'kind', 'message', 'created'}


def test_integer_created_hashes_like_the_float_column():
    as_int = am.render(MAPPING, {**ALERT, 'created': 1767225600})
    as_float = am.render(MAPPING, {**ALERT, 'created': 1767225600.0})
    assert as_int['ok'] and as_int['event_id'] == as_float['event_id'] == am.event_id('alert-1', 1767225600.0)


@pytest.mark.parametrize('mapping,reason', [
    ('not-a-list', 'not_a_list'),
    ({'target': 'a', 'source': 'event_id'}, 'not_a_list'),
    ([], 'empty'),
    ([{'target': 'id', 'source': 'event_id'}, 'x'], '1:not_an_object'),
    ([{'target': 'id', 'source': 'event_id', 'literal': 'x'}], '0:invalid_keys'),
    ([{'target': 'id'}], '0:invalid_keys'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': '1bad', 'literal': 'x'}], '1:invalid_target'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 'a b', 'literal': 'x'}], '1:invalid_target'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 'a' * 65, 'literal': 'x'}], '1:invalid_target'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 7, 'literal': 'x'}], '1:invalid_target'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': am.ORIGIN_FIELD, 'literal': 'x'}], '1:reserved_target'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 'X_MR_PATCHY_ORIGIN', 'literal': 'x'}], '1:reserved_target'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 'id', 'source': 'kind'}], '1:duplicate_target'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 'b', 'literal': 'x' * 257}], '1:literal_too_long'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 'b', 'literal': 'a\nb'}], '1:literal_control_character'),
    ([{'target': 'id', 'source': 'event_id'}, {'target': 'b', 'literal': 5}], '1:invalid_literal'),
    ([{'target': 'summary', 'source': 'message'}], 'missing_event_id'),
    ([{'target': 'id', 'source': 'event_id'}] + [{'target': f'f{i}', 'literal': 'x'} for i in range(32)], 'too_many_fields'),
])
def test_invalid_mappings_are_rejected(mapping, reason):
    result = am.validate_mapping(mapping)
    assert result['ok'] is False and result['fields'] == []
    assert reason in result['reasons']
    rendered = am.render(mapping, ALERT)
    assert rendered == {'ok': False, 'payload': None, 'event_id': None, 'reasons': ['invalid_mapping']}


@pytest.mark.parametrize('source', ['url', 'token', 'password', 'error', 'attempts', 'evidence', 'EVENT_ID', None, ['event_id']])
def test_sources_outside_the_allowlist_are_rejected(source):
    result = am.validate_mapping([{'target': 'id', 'source': 'event_id'}, {'target': 'leak', 'source': source}])
    assert result == {'ok': False, 'fields': [], 'reasons': ['1:unknown_source']}


def test_reasons_never_echo_submitted_values():
    secret = 'hunter2-secret-value'
    result = am.validate_mapping([{'target': secret + ' ', 'source': secret}, {'target': 'b', 'source': secret},
                                  {'target': 'c', 'literal': secret * 20}])
    assert result['ok'] is False
    assert all(secret not in reason for reason in result['reasons'])


def test_every_bad_entry_is_reported_with_its_index():
    result = am.validate_mapping([{'target': 'id', 'source': 'event_id'}, {'target': 'a', 'source': 'token'}, 3])
    assert result['reasons'] == ['1:unknown_source', '2:not_an_object']


@pytest.mark.parametrize('change', [
    {'id': ''}, {'id': None}, {'id': 5}, {'id': 'x' * 65},
    {'host_id': None}, {'host_id': 'h' * 37},
    {'kind': ''}, {'kind': None}, {'kind': 'k' * 41},
    {'message': None}, {'message': b'bytes'},
    {'created': None}, {'created': '1767225600'}, {'created': True}, {'created': False},
    {'created': math.nan}, {'created': math.inf}, {'created': -math.inf}, {'created': -1},
    {'created': am.MAX_TIMESTAMP + 1}, {'created': 10 ** 400},
])
def test_invalid_alerts_fail_closed(change):
    assert am.render(MAPPING, {**ALERT, **change}) == {'ok': False, 'payload': None, 'event_id': None, 'reasons': ['invalid_alert']}


@pytest.mark.parametrize('alert', [None, 'alert', [], SimpleNamespace(**ALERT)])
def test_non_mapping_alerts_fail_closed(alert):
    assert am.render(MAPPING, alert)['reasons'] == ['invalid_alert']


def test_boundary_alert_values_render():
    edge = {'id': 'a' * 64, 'host_id': '', 'kind': 'k' * 40, 'message': '', 'created': 0}
    assert am.render(MAPPING, edge)['ok']
    assert am.render(MAPPING, {**edge, 'created': am.MAX_TIMESTAMP})['payload']['occurred_at'] == '9999-12-31T23:59:59Z'


def test_message_is_bounded():
    payload = am.render(MAPPING, {**ALERT, 'message': 'm' * 10000})['payload']
    assert payload['summary'] == 'm' * am.MAX_MESSAGE_LENGTH


def test_origin_marker_always_present_and_recognised():
    payload = am.render([{'target': 'id', 'source': 'event_id'}], ALERT)['payload']
    assert payload[am.ORIGIN_FIELD] == am.ORIGIN_VALUE
    assert am.is_own_event(payload)
    assert am.is_own_event({'X_Mr_Patchy_Origin': am.ORIGIN_VALUE})
    assert not am.is_own_event({am.ORIGIN_FIELD: 'someone-else'})
    assert not am.is_own_event({'id': 'x'})
    assert not am.is_own_event(None)
    assert not am.is_own_event([(am.ORIGIN_FIELD, am.ORIGIN_VALUE)])


def test_validation_does_not_mutate_the_mapping():
    mapping = [dict(entry) for entry in MAPPING]
    snapshot = [dict(entry) for entry in mapping]
    am.validate_mapping(mapping)
    am.render(mapping, ALERT)
    assert mapping == snapshot


def test_contract_reads_no_settings_and_sends_nothing(monkeypatch):
    import httpx
    monkeypatch.setattr(httpx, 'post', lambda *a, **k: (_ for _ in ()).throw(AssertionError('network')))
    from pathlib import Path
    source = Path(am.__file__).read_text(encoding='utf-8')
    for forbidden in ('httpx', 'Session', 'Setting', 'unseal', 'smtplib', 'requests'):
        assert forbidden not in source.split('"""', 2)[2]
    assert am.render(MAPPING, ALERT)['ok']
