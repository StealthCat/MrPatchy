"""Pure Azure Resource Manager error classification contract (#2552, part of #362).

No Azure SDK, credentials, network calls, storage, routes or runtime wiring live here.
The caller supplies what it already observed for one failed Azure Resource Manager
(ARM) call made by the Managed Run Command transport: the phase of the call, the HTTP
status (``None`` when no response arrived), the parsed ``error`` object of the body,
the response headers, whether the request bytes were sent, and how many attempts
were already made. This module decides what that failure means and what may happen
next:

* ``retry``          Repeat the same request after ``delay_seconds``.
* ``refresh_token``  Obtain a fresh access token once, then repeat the same request.
* ``reconcile``      The submission may have been accepted. Read the run command
                     through the run-command status contract (#1957) before anything
                     else; never submit again from this decision.
* ``operator``       An administrator must fix permissions, policy, quota, the VM or
                     its guest agent. Nothing is retried automatically.
* ``fail``           The request itself is wrong (a defect). Nothing is retried.
* ``absent``         A delete found the run command already gone; nothing remains to delete.

A run-command submission is only repeated when the failure proves Azure did not
accept it: ARM throttling (429) rejects before processing, and a transport error
before any byte was sent never reached Azure. A 5xx, a gateway timeout, a conflict
or a transport error after sending leaves acceptance uncertain, so the answer is
always ``reconcile``.

The operator message is fixed text per category. Provider messages can carry
resource names, principal IDs or policy details and are never echoed; only a
well-formed error code and GUID request and correlation IDs are kept for support.
"""
import re
from dataclasses import dataclass
from email.utils import parsedate_to_datetime

SUBMIT = 'submit'
READ = 'read'
DELETE = 'delete'
PHASES = (SUBMIT, READ, DELETE)

RETRY = 'retry'
REFRESH_TOKEN = 'refresh_token'
RECONCILE = 'reconcile'
OPERATOR = 'operator'
FAIL = 'fail'
ABSENT = 'absent'
ACTIONS = (RETRY, REFRESH_TOKEN, RECONCILE, OPERATOR, FAIL, ABSENT)

TOKEN = 'token'
PERMISSION = 'permission'
POLICY = 'policy'
NOT_FOUND = 'not_found'
CONFLICT = 'conflict'
THROTTLED = 'throttled'
QUOTA = 'quota'
VM_AGENT = 'vm_agent'
VM_STATE = 'vm_state'
INVALID_REQUEST = 'invalid_request'
TRANSIENT = 'transient'
TRANSPORT = 'transport'
UNKNOWN = 'unknown'

MESSAGES = {
    TOKEN: 'Azure rejected the access token. Check the connection tenant, managed identity or '
           'federated credential, and the controller clock.',
    PERMISSION: 'The Azure identity lacks a required permission. Grant the documented minimum '
                'role for virtual machine run commands on this scope.',
    POLICY: 'An Azure Policy assignment denied the request. Review the policy for this '
            'subscription or resource group.',
    NOT_FOUND: 'The subscription, resource group, virtual machine or run command was not found. '
               'Re-run discovery; enrollment does not move to a re-created machine.',
    CONFLICT: 'Another operation on this virtual machine or run command is in progress. The '
              'outcome is reconciled before anything is submitted again.',
    THROTTLED: 'Azure throttled the request. It is retried after the advised delay.',
    QUOTA: 'An Azure quota or limit was reached. Raise the quota or remove unused run commands.',
    VM_AGENT: 'The Azure VM Agent or run-command extension is not responding. Check the agent '
              'service and its outbound access to Azure.',
    VM_STATE: 'Azure did not allow the operation. The virtual machine may be stopped or '
              'deallocated, or a subscription limit was reached.',
    INVALID_REQUEST: 'Azure rejected the request as invalid. This is a Mr Patchy defect; '
                     'nothing is retried.',
    TRANSIENT: 'Azure reported a temporary service error.',
    TRANSPORT: 'The connection to Azure failed.',
    UNKNOWN: 'Azure returned an unrecognized error.',
}

# Documented ARM and Compute error codes, compared case-insensitively.
CODE_CATEGORIES = {
    'authenticationfailed': TOKEN,
    'expiredauthenticationtoken': TOKEN,
    'invalidauthenticationtoken': TOKEN,
    'invalidauthenticationtokenaudience': TOKEN,
    'invalidauthenticationtokentenant': TOKEN,
    'authorizationfailed': PERMISSION,
    'linkedauthorizationfailed': PERMISSION,
    'requestdisallowedbypolicy': POLICY,
    'resourcenotfound': NOT_FOUND,
    'resourcegroupnotfound': NOT_FOUND,
    'subscriptionnotfound': NOT_FOUND,
    'parentresourcenotfound': NOT_FOUND,
    'notfound': NOT_FOUND,
    'conflict': CONFLICT,
    'anotheroperationinprogress': CONFLICT,
    'operationpreempted': CONFLICT,
    'toomanyrequests': THROTTLED,
    'subscriptionrequeststhrottled': THROTTLED,
    'quotaexceeded': QUOTA,
    'operationnotallowed': VM_STATE,
    'vmagentstatuscommunicationerror': VM_AGENT,
    'vmextensionprovisioningerror': VM_AGENT,
    'vmextensionprovisioningtimeout': VM_AGENT,
    'vmextensionhandlernontransienterror': VM_AGENT,
    'badrequest': INVALID_REQUEST,
    'invalidparameter': INVALID_REQUEST,
    'invalidrequestcontent': INVALID_REQUEST,
    'invalidrequestformat': INVALID_REQUEST,
    'invalidapiversionparameter': INVALID_REQUEST,
    'missingapiversionparameter': INVALID_REQUEST,
    'noregisteredproviderfound': INVALID_REQUEST,
    'internalservererror': TRANSIENT,
    'internalexecutionerror': TRANSIENT,
    'serviceunavailable': TRANSIENT,
    'gatewaytimeout': TRANSIENT,
    'servertimeout': TRANSIENT,
    'requesttimeout': TRANSIENT,
}

STATUS_CATEGORIES = {
    400: INVALID_REQUEST,
    401: TOKEN,
    403: PERMISSION,
    404: NOT_FOUND,
    408: TRANSIENT,
    409: CONFLICT,
    429: THROTTLED,
    500: TRANSIENT,
    502: TRANSIENT,
    503: TRANSIENT,
    504: TRANSIENT,
}

# Only an expired token is worth one automatic refresh; a wrong tenant or audience is
# configuration and needs an administrator.
_REFRESHABLE_TOKEN_CODES = frozenset({'expiredauthenticationtoken', 'invalidauthenticationtoken'})
# Not-found codes that name the run command itself rather than a missing parent
# (subscription, resource group or virtual machine).
_LEAF_NOT_FOUND_CODES = frozenset({'', 'resourcenotfound', 'notfound'})

DEFAULT_MAX_ATTEMPTS = 5
MAX_ATTEMPTS = 10
MIN_DELAY_SECONDS = 1
MAX_DELAY_SECONDS = 3600
BACKOFF_BASE_SECONDS = 2
BACKOFF_CAP_SECONDS = 300

_CODE = re.compile(r'^[A-Za-z][A-Za-z0-9.]{0,79}$')
_GUID = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
_SUPPORT_HEADERS = {
    'x-ms-request-id': 'request_id',
    'x-ms-correlation-request-id': 'correlation_id',
}


@dataclass(frozen=True)
class Classification:
    category: str
    action: str
    delay_seconds: int
    message: str
    code: str
    request_id: str
    correlation_id: str
    resubmit_allowed: bool


def _headers(headers):
    if not isinstance(headers, dict):
        return {}
    out = {}
    for name, value in headers.items():
        if isinstance(name, str) and isinstance(value, str):
            out[name.strip().lower()] = value.strip()
    return out


def _code(error):
    if not isinstance(error, dict):
        return ''
    code = error.get('code')
    if not isinstance(code, str) or not _CODE.match(code):
        return ''
    return code


def _inner_code(error):
    """Prefer a known code from ``details`` when the outer code is generic."""
    outer = _code(error)
    if outer.lower() in CODE_CATEGORIES and CODE_CATEGORIES[outer.lower()] not in (TRANSIENT, INVALID_REQUEST):
        return outer
    details = error.get('details') if isinstance(error, dict) else None
    if isinstance(details, list):
        for detail in details[:10]:
            inner = _code(detail)
            if inner.lower() in CODE_CATEGORIES:
                return inner
    return outer


def retry_after_seconds(headers, now):
    """Parse ``Retry-After`` as seconds or an HTTP date relative to ``now`` (epoch seconds).

    Returns ``None`` when absent or malformed; otherwise a value bounded to
    ``MIN_DELAY_SECONDS``..``MAX_DELAY_SECONDS``.
    """
    value = _headers(headers).get('retry-after')
    if not value:
        return None
    if re.fullmatch(r'[0-9]{1,8}', value):
        seconds = int(value)
    else:
        try:
            when = parsedate_to_datetime(value)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
        if when is None or when.tzinfo is None:
            return None
        if not isinstance(now, (int, float)) or isinstance(now, bool):
            return None
        seconds = int(when.timestamp() - now + 0.999)
    return max(MIN_DELAY_SECONDS, min(MAX_DELAY_SECONDS, seconds))


def backoff_seconds(attempt, jitter):
    """Capped exponential backoff with caller-supplied jitter in ``[0, 1)``.

    ``attempt`` is the number of attempts already made (1 for the first failure).
    Full jitter keeps at least ``MIN_DELAY_SECONDS``.
    """
    if not isinstance(jitter, (int, float)) or isinstance(jitter, bool) or not 0 <= jitter < 1:
        raise ValueError('jitter must be a number in [0, 1)')
    exponent = max(0, min(attempt, 20) - 1)
    ceiling = min(BACKOFF_CAP_SECONDS, BACKOFF_BASE_SECONDS * (2 ** exponent))
    return max(MIN_DELAY_SECONDS, int(ceiling * jitter + 0.5))


def _category(status, code):
    known = CODE_CATEGORIES.get(code.lower())
    if known:
        return known
    if status is None:
        return TRANSPORT
    if status in STATUS_CATEGORIES:
        return STATUS_CATEGORIES[status]
    if 500 <= status <= 599:
        return TRANSIENT
    return UNKNOWN


def classify(*, phase, status, error=None, headers=None, sent=True, attempt=1, now=0.0,
             jitter=0.5, max_attempts=DEFAULT_MAX_ATTEMPTS):
    """Classify one failed ARM call and decide the next step.

    ``status`` is the HTTP status, or ``None`` when no response arrived. ``sent`` is
    whether the request bytes may have reached Azure; it only matters without a
    response. ``attempt`` counts attempts already made, including this one.
    """
    if phase not in PHASES:
        raise ValueError('unknown phase')
    if status is not None and (not isinstance(status, int) or isinstance(status, bool)
                               or not 100 <= status <= 599):
        raise ValueError('status must be an HTTP status code or None')
    if not isinstance(sent, bool):
        raise ValueError('sent must be a boolean')
    if not isinstance(attempt, int) or isinstance(attempt, bool) or attempt < 1:
        raise ValueError('attempt must be a positive integer')
    if (not isinstance(max_attempts, int) or isinstance(max_attempts, bool)
            or not 1 <= max_attempts <= MAX_ATTEMPTS):
        raise ValueError(f'max_attempts must be between 1 and {MAX_ATTEMPTS}')
    if status is not None and status < 400:
        raise ValueError('status is not an error')

    code = _inner_code(error)
    category = _category(status, code)
    hdrs = _headers(headers)
    support = {field: hdrs[name] for name, field in _SUPPORT_HEADERS.items()
               if _GUID.match(hdrs.get(name, ''))}

    delay = 0
    resubmit = False
    if category in (PERMISSION, POLICY, QUOTA, VM_AGENT, VM_STATE, UNKNOWN):
        action = OPERATOR
    elif category == INVALID_REQUEST:
        action = FAIL
    elif category == TOKEN:
        action = REFRESH_TOKEN if code.lower() in _REFRESHABLE_TOKEN_CODES and attempt == 1 else OPERATOR
    elif category == NOT_FOUND:
        # A missing run command on read is reconciliation evidence for the status
        # contract (which applies its grace period), and on delete it is already gone.
        # A missing subscription, resource group or VM is operator work.
        leaf = code.lower() in _LEAF_NOT_FOUND_CODES
        if leaf and phase == READ:
            action = RECONCILE
        elif leaf and phase == DELETE:
            action = ABSENT
        else:
            action = OPERATOR
    elif category == CONFLICT:
        action = RECONCILE if phase == SUBMIT else RETRY
    elif category == THROTTLED:
        action = RETRY
    elif category == TRANSPORT and not sent:
        action = RETRY
    else:  # TRANSIENT, or TRANSPORT after sending
        action = RECONCILE if phase == SUBMIT else RETRY

    if action == RETRY:
        if attempt >= max_attempts:
            action = OPERATOR
        else:
            advised = retry_after_seconds(hdrs, now)
            delay = advised if advised is not None else backoff_seconds(attempt, jitter)
            resubmit = phase == SUBMIT
    elif action == REFRESH_TOKEN:
        resubmit = phase == SUBMIT

    return Classification(
        category=category,
        action=action,
        delay_seconds=delay,
        message=MESSAGES[category],
        code=code,
        request_id=support.get('request_id', ''),
        correlation_id=support.get('correlation_id', ''),
        resubmit_allowed=resubmit,
    )
