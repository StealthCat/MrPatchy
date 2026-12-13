"""RPM receipts are scoped to observed request-key files. No helper is invoked."""
import time

import pytest

from app import persistence, rpm_provenance, startup_ai
from app.db import Session
from target import agent
from tests.test_request_key_dpkg import A, CONF, MD5, inventory, store, view
from tests.test_request_key_rpm import KEYUTILS, PACKAGE_LINES, SEARCH, unowned


def capture(monkeypatch):
    assert agent.REQUEST_RPM_OWNER_FORMAT == rpm_provenance.OWNER_FORMAT
    assert agent.REQUEST_RPM_PACKAGE_FORMAT == rpm_provenance.PACKAGE_FORMAT

    def bounded(args, **kwargs):
        assert args[:2] == ['rpm', '--noplugins']
        assert 0 < kwargs['timeout'] <= 3
        if args[2] == '-qf':
            result = unowned(A) if args[-1] == A else SEARCH[CONF]
            return result['stdout'], result['stderr'], result['returncode']
        assert args[-2:] == ['--', KEYUTILS.replace('\t', '-')]
        return '\n'.join(PACKAGE_LINES[KEYUTILS]) + '\n', '', 0

    monkeypatch.setattr(agent._bridge(), 'bounded', bounded)
    inv = inventory()
    inv['request_key_rpm'] = agent.request_key_rpm({CONF: MD5, A: MD5}, time.monotonic()+5)
    assert '/usr/bin/keyctl' not in repr(inv['request_key_rpm'])
    return inv


def test_rpm_review(admin, monkeypatch):
    inv = capture(monkeypatch)
    store(inv)
    records = view(admin)
    assert records[CONF]['backend'] == 'rpm'
    assert records[CONF]['provenance'] == 'modified'
    assert records[A]['provenance'] == 'custom'
    with Session() as s:
        plan = startup_ai.file_review(s, 'one', inv)
    by_path = {row['path']: row for row in plan['items']}
    assert by_path[CONF]['request_key']['shadowed'] == 1
    assert by_path[A]['package_origin']['provenance'] == 'custom'
    assert all(value not in repr(plan) for value in ('/usr/sbin/helper', 'mpk:', '%k', KEYUTILS))


@pytest.mark.parametrize('mutate', [
    lambda d: d['search'].reverse(),
    lambda d: d['search'][0].update(returncode=True),
    lambda d: d['search'][0].update(stderr='unexpected'),
    lambda d: d['files'].pop(),
    lambda d: d['packages'].update(stdout=PACKAGE_LINES[KEYUTILS][-1]+'\n'),
    lambda d: d.update(packages=None),
])
def test_bad_rpm_receipt(monkeypatch, mutate):
    inv = capture(monkeypatch)
    persistence.validate(inv)
    mutate(inv['request_key_rpm'])
    with pytest.raises(ValueError):
        persistence.validate(inv)


def test_query_failure_is_not_unowned(monkeypatch):
    monkeypatch.setattr(agent._bridge(), 'bounded', lambda *a, **kw: ('', 'diagnostic', 1))
    for deadline in (0, time.monotonic()+5):
        data = agent.request_key_rpm({A: MD5}, deadline)
        assert data['error'] == 'query_failed' and 'diagnostic' not in repr(data)


def test_signed_noble_defaults_and_conflicts():
    from app import request_key_provenance
    from tests.test_request_key_provenance import PACKAGES, SEARCH, SEARCH_DIVERTED, STOCK

    def records(files=STOCK, search=SEARCH, packages=PACKAGES):
        result = request_key_provenance.evaluate(files, search, packages, use_archive=True)
        assert result['authorizes_response'] is False
        return result['records']

    release = dict(PACKAGES, stdout=PACKAGES['stdout'].replace('2:7.0-2ubuntu0.6','2:7.0-2build1')
                   .replace('1:2.6.4-3ubuntu5.1','1:2.6.4-3ubuntu5'))
    assert [r['provenance'] for r in records(packages=release)] == ['verified_default'] * 4
    assert [r['provenance'] for r in records()] == ['verified_default'] + ['unverifiable'] * 3
    assert records(search=SEARCH_DIVERTED)[0]['provenance'] == 'unknown'
    assert records([dict(STOCK[0], sha256='1'*64), *STOCK[1:]])[0]['provenance'] == 'modified'
    assert records([dict(STOCK[0], md5='0'*32), *STOCK[1:]])[0]['provenance'] == 'unknown'
