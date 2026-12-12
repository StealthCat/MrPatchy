import ast
import pathlib
from email.utils import formatdate

import pytest

from app import transport_azure_errors as ae

REQUEST_ID = '0f8fad5b-d9cb-469f-a165-70867728950e'
CORRELATION_ID = '7c9e6679-7425-40de-944b-e07fc1f90ae7'
NOW = 1_800_000_000


def classify(phase='submit', status=500, code=None, **kwargs):
    error = kwargs.pop('error', {'code': code, 'message': 'x'} if code is not None else None)
    return ae.classify(phase=phase, status=status, error=error, now=NOW, **kwargs)


def test_catalogue_covers_every_category_and_message():
    assert set(ae.MESSAGES) == {
        ae.TOKEN, ae.PERMISSION, ae.POLICY, ae.NOT_FOUND, ae.CONFLICT, ae.THROTTLED, ae.QUOTA,
        ae.VM_AGENT, ae.VM_STATE, ae.INVALID_REQUEST, ae.TRANSIENT, ae.TRANSPORT, ae.UNKNOWN}
    assert set(ae.CODE_CATEGORIES.values()) <= set(ae.MESSAGES)
    assert set(ae.STATUS_CATEGORIES.values()) <= set(ae.MESSAGES)
    assert all(key == key.lower() for key in ae.CODE_CATEGORIES)


@pytest.mark.parametrize('code,category', sorted(ae.CODE_CATEGORIES.items()))
@pytest.mark.parametrize('phase', ae.PHASES)
def test_every_catalogued_code_classifies_and_never_resubmits_uncertain(code, category, phase):
    # Status 500 is deliberately inconsistent: the documented code wins.
    result = classify(phase=phase, status=500, code=code.upper())
    assert result.category == category
    assert result.action in ae.ACTIONS
    assert result.message == ae.MESSAGES[category]
    if result.resubmit_allowed:
        assert phase == ae.SUBMIT and result.action in (ae.RETRY, ae.REFRESH_TOKEN)
        assert category in (ae.THROTTLED, ae.TOKEN)


@pytest.mark.parametrize('code,action', [
    ('AuthorizationFailed', ae.OPERATOR),
    ('LinkedAuthorizationFailed', ae.OPERATOR),
    ('RequestDisallowedByPolicy', ae.OPERATOR),
    ('QuotaExceeded', ae.OPERATOR),
    ('OperationNotAllowed', ae.OPERATOR),
    ('VMAgentStatusCommunicationError', ae.OPERATOR),
    ('VMExtensionProvisioningTimeout', ae.OPERATOR),
    ('InvalidAuthenticationTokenTenant', ae.OPERATOR),
    ('InvalidAuthenticationTokenAudience', ae.OPERATOR),
    ('InvalidParameter', ae.FAIL),
    ('MissingApiVersionParameter', ae.FAIL),
])
@pytest.mark.parametrize('phase', ae.PHASES)
def test_configuration_errors_need_an_administrator_or_are_defects(code, action, phase):
    result = classify(phase=phase, status=400, code=code)
    assert result.action == action
    assert result.delay_seconds == 0 and not result.resubmit_allowed


@pytest.mark.parametrize('status', [500, 502, 503, 504, 408, 599])
def test_uncertain_submission_is_reconciled_never_resubmitted(status):
    result = classify(status=status, headers={'Retry-After': '5'})
    assert result.category == ae.TRANSIENT
    assert result.action == ae.RECONCILE
    assert result.delay_seconds == 0 and not result.resubmit_allowed


@pytest.mark.parametrize('code', ['Conflict', 'AnotherOperationInProgress', 'OperationPreempted', None])
def test_conflicting_submission_is_reconciled(code):
    result = classify(status=409, code=code)
    assert result.category == ae.CONFLICT
    assert result.action == ae.RECONCILE and not result.resubmit_allowed


@pytest.mark.parametrize('phase', [ae.READ, ae.DELETE])
def test_conflict_on_read_or_delete_waits_and_retries(phase):
    result = classify(phase=phase, status=409, code='AnotherOperationInProgress', jitter=0.5)
    assert result.action == ae.RETRY and result.delay_seconds >= ae.MIN_DELAY_SECONDS
    assert not result.resubmit_allowed


def test_transport_error_after_sending_a_submission_is_reconciled():
    result = classify(status=None, sent=True)
    assert result.category == ae.TRANSPORT
    assert result.action == ae.RECONCILE and not result.resubmit_allowed


def test_transport_error_before_sending_may_repeat_the_same_submission():
    result = classify(status=None, sent=False, attempt=1, jitter=0.0)
    assert result.action == ae.RETRY and result.resubmit_allowed
    assert result.delay_seconds == ae.MIN_DELAY_SECONDS


@pytest.mark.parametrize('phase', [ae.READ, ae.DELETE])
@pytest.mark.parametrize('sent', [True, False])
def test_reads_and_deletes_retry_transient_and_transport_errors(phase, sent):
    assert classify(phase=phase, status=None, sent=sent).action == ae.RETRY
    assert classify(phase=phase, status=503).action == ae.RETRY


@pytest.mark.parametrize('code', ['TooManyRequests', 'SubscriptionRequestsThrottled', None])
def test_throttled_submission_is_rejected_before_processing_and_may_repeat(code):
    result = classify(status=429, code=code, headers={'Retry-After': '17'})
    assert result.category == ae.THROTTLED
    assert result.action == ae.RETRY and result.delay_seconds == 17 and result.resubmit_allowed


def test_retry_after_http_date():
    headers = {'retry-after': formatdate(NOW + 42, usegmt=True)}
    assert ae.retry_after_seconds(headers, NOW) == 42
    assert classify(status=429, headers=headers).delay_seconds == 42


@pytest.mark.parametrize('value,expected', [
    ('0', ae.MIN_DELAY_SECONDS),
    ('99999999', ae.MAX_DELAY_SECONDS),
    (formatdate(NOW - 600, usegmt=True), ae.MIN_DELAY_SECONDS),
    (formatdate(NOW + 86_400, usegmt=True), ae.MAX_DELAY_SECONDS),
    ('  12 ', 12),
])
def test_retry_after_is_bounded(value, expected):
    assert ae.retry_after_seconds({'Retry-After': value}, NOW) == expected


@pytest.mark.parametrize('value', ['', '-5', '1.5', 'soon', '123456789', '٣', 'Mon, 99 Foo 2026 25:61:61 GMT',
                                   'Wed, 21 Oct 2026 07:28:00 -0000'])
def test_malformed_retry_after_falls_back_to_backoff(value):
    assert ae.retry_after_seconds({'Retry-After': value}, NOW) is None
    result = classify(status=429, headers={'Retry-After': value}, attempt=3, jitter=0.5)
    assert result.delay_seconds == ae.backoff_seconds(3, 0.5)


def test_retry_after_ignores_non_dict_and_non_string_headers():
    assert ae.retry_after_seconds(None, NOW) is None
    assert ae.retry_after_seconds([('Retry-After', '5')], NOW) is None
    assert ae.retry_after_seconds({'Retry-After': 5}, NOW) is None


def test_backoff_is_exponential_capped_and_jittered():
    assert [ae.backoff_seconds(n, 0.999999) for n in range(1, 10)] == [2, 4, 8, 16, 32, 64, 128, 256, 300]
    assert ae.backoff_seconds(1000, 0.999999) == ae.BACKOFF_CAP_SECONDS
    assert ae.backoff_seconds(5, 0.0) == ae.MIN_DELAY_SECONDS
    assert ae.backoff_seconds(5, 0.5) == 16


@pytest.mark.parametrize('jitter', [-0.1, 1, 1.5, True, None, 'x', float('nan')])
def test_backoff_rejects_invalid_jitter(jitter):
    with pytest.raises(ValueError):
        ae.backoff_seconds(1, jitter)


def test_retries_stop_after_the_attempt_limit():
    assert classify(phase=ae.READ, status=503, attempt=4, max_attempts=5).action == ae.RETRY
    exhausted = classify(phase=ae.READ, status=503, attempt=5, max_attempts=5)
    assert exhausted.action == ae.OPERATOR and exhausted.delay_seconds == 0
    assert classify(status=429, attempt=1, max_attempts=1).action == ae.OPERATOR
    assert not classify(status=429, attempt=1, max_attempts=1).resubmit_allowed


@pytest.mark.parametrize('code', ['ExpiredAuthenticationToken', 'InvalidAuthenticationToken'])
def test_expired_token_is_refreshed_once(code):
    first = classify(status=401, code=code, attempt=1)
    assert first.category == ae.TOKEN and first.action == ae.REFRESH_TOKEN and first.resubmit_allowed
    assert classify(status=401, code=code, attempt=2).action == ae.OPERATOR
    assert not classify(phase=ae.READ, status=401, code=code).resubmit_allowed


def test_bare_401_and_403_need_an_administrator():
    assert classify(status=401).action == ae.OPERATOR
    assert classify(status=403).category == ae.PERMISSION
    assert classify(status=403).action == ae.OPERATOR


@pytest.mark.parametrize('code', ['ResourceNotFound', 'NotFound', None])
def test_missing_run_command_on_read_goes_to_the_status_contract(code):
    assert classify(phase=ae.READ, status=404, code=code).action == ae.RECONCILE


@pytest.mark.parametrize('code', ['ResourceNotFound', 'NotFound', None])
def test_missing_run_command_on_delete_is_already_absent(code):
    assert classify(phase=ae.DELETE, status=404, code=code).action == ae.ABSENT


@pytest.mark.parametrize('code', ['ResourceGroupNotFound', 'SubscriptionNotFound', 'ParentResourceNotFound'])
@pytest.mark.parametrize('phase', ae.PHASES)
def test_missing_parent_needs_rediscovery(code, phase):
    result = classify(phase=phase, status=404, code=code)
    assert result.category == ae.NOT_FOUND and result.action == ae.OPERATOR


def test_submission_to_a_missing_vm_is_operator_work():
    assert classify(status=404, code='ResourceNotFound').action == ae.OPERATOR


def test_specific_inner_code_refines_a_generic_outer_code():
    error = {'code': 'BadRequest', 'details': [{'code': 'Unrelated'}, {'code': 'QuotaExceeded'}]}
    result = classify(status=400, error=error)
    assert result.category == ae.QUOTA and result.code == 'QuotaExceeded'
    error = {'code': 'AuthorizationFailed', 'details': [{'code': 'InvalidParameter'}]}
    assert classify(status=403, error=error).category == ae.PERMISSION


def test_inner_details_are_bounded():
    details = [{'code': 'Unrelated'}] * 10 + [{'code': 'QuotaExceeded'}]
    result = classify(status=400, error={'code': 'BadRequest', 'details': details})
    assert result.category == ae.INVALID_REQUEST


@pytest.mark.parametrize('status,category', [(400, ae.INVALID_REQUEST), (418, ae.UNKNOWN), (507, ae.TRANSIENT)])
def test_unknown_code_falls_back_to_status(status, category):
    assert classify(status=status, code='SomethingNew').category == category


def test_unknown_4xx_needs_an_administrator():
    result = classify(phase=ae.READ, status=418)
    assert result.category == ae.UNKNOWN and result.action == ae.OPERATOR


@pytest.mark.parametrize('error', [None, 'oops', 42, [], {}, {'code': 5}, {'code': ''},
                                   {'code': 'has space'}, {'code': 'x' * 81}, {'code': '<script>'},
                                   {'code': 'Bad', 'details': 'nope'}, {'details': [None, 7, {'code': None}]}])
def test_malformed_error_bodies_use_the_status(error):
    result = classify(status=403, error=error)
    assert result.category == ae.PERMISSION
    assert result.code in ('', 'Bad')


def test_provider_message_and_target_are_never_echoed():
    secret = 'principal 11111111-2222-3333-4444-555555555555 on /subscriptions/abc vm secret-host'
    result = classify(status=403, error={'code': 'AuthorizationFailed', 'message': secret,
                                         'target': secret, 'details': [{'message': secret}]})
    assert secret not in repr(result)
    assert 'secret-host' not in repr(result)


def test_support_ids_are_kept_only_when_well_formed():
    result = classify(status=503, headers={'x-ms-request-id': REQUEST_ID,
                                           'X-MS-Correlation-Request-Id': f' {CORRELATION_ID} '})
    assert result.request_id == REQUEST_ID and result.correlation_id == CORRELATION_ID
    junk = classify(status=503, headers={'x-ms-request-id': 'token=abc',
                                         'x-ms-correlation-request-id': REQUEST_ID + 'x'})
    assert junk.request_id == '' and junk.correlation_id == ''


@pytest.mark.parametrize('kwargs', [
    {'phase': 'patch', 'status': 500},
    {'phase': 'submit', 'status': 200},
    {'phase': 'submit', 'status': 302},
    {'phase': 'submit', 'status': 99},
    {'phase': 'submit', 'status': 600},
    {'phase': 'submit', 'status': '500'},
    {'phase': 'submit', 'status': True},
    {'phase': 'submit', 'status': 500, 'sent': 'yes'},
    {'phase': 'submit', 'status': 500, 'attempt': 0},
    {'phase': 'submit', 'status': 500, 'attempt': True},
    {'phase': 'submit', 'status': 500, 'max_attempts': 0},
    {'phase': 'submit', 'status': 500, 'max_attempts': ae.MAX_ATTEMPTS + 1},
])
def test_invalid_input_is_rejected(kwargs):
    with pytest.raises(ValueError):
        ae.classify(**kwargs)


def test_no_submission_is_ever_resubmitted_unless_azure_proved_non_acceptance():
    statuses = [None, *range(400, 600)]
    codes = [None, *ae.CODE_CATEGORIES]
    for status in statuses:
        for code in codes:
            for sent in (True, False):
                for attempt in (1, 2, ae.DEFAULT_MAX_ATTEMPTS):
                    error = {'code': code} if code else None
                    result = ae.classify(phase=ae.SUBMIT, status=status, error=error, sent=sent,
                                         attempt=attempt, now=NOW)
                    assert result.action in ae.ACTIONS
                    assert result.action != ae.ABSENT
                    if result.resubmit_allowed:
                        assert (result.category == ae.THROTTLED
                                or (result.category == ae.TRANSPORT and not sent)
                                or result.action == ae.REFRESH_TOKEN)
                    if result.action == ae.RETRY:
                        assert result.resubmit_allowed
                        assert ae.MIN_DELAY_SECONDS <= result.delay_seconds <= ae.MAX_DELAY_SECONDS
                    else:
                        assert result.delay_seconds == 0


def test_module_is_pure():
    tree = ast.parse(pathlib.Path(ae.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or '')
    assert imported <= {'re', 'dataclasses', 'email.utils'}


def test_nothing_imports_the_module_yet():
    root = pathlib.Path(ae.__file__).resolve().parents[1]
    users = [path for path in (root / 'app').rglob('*.py')
             if path.name != 'transport_azure_errors.py' and 'transport_azure_errors' in path.read_text()]
    assert users == []
