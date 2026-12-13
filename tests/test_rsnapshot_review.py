import time

import pytest

from app import persistence, rsnapshot_review, startup_ai
from app.db import Session
from target import agent
from tests.test_request_key_dpkg import store
from tests.test_request_key_rpm import unowned
from tests.test_rsnapshot_levels import BASE, CONF, _inventory, _with_include


def capture(monkeypatch, rpm):
    report = _with_include('cmd_preexec\t/private/old\ncmd_preexec\t/private/SECRET | /bin/sh\n')
    def bounded(args, **kwargs):
        assert args[-1] == CONF
        if rpm:
            assert args[:3] == ['rpm', '--noplugins', '-qf']
            return unowned(CONF)['stdout'], '', 1
        assert args[:3] == ['dpkg-query', '-S', '--']
        return '', f'dpkg-query: no path found matching pattern {CONF}\n', 1

    monkeypatch.setattr(agent._bridge(), 'rpm_backend', lambda: rpm)
    monkeypatch.setattr(agent._bridge(), 'bounded', bounded)
    agent.rsnapshot_package(report, '1' * 32, time.monotonic() + 10)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('rpm', [True, False])
def test_advisory_distinguishes_config_and_hooks(admin, monkeypatch, rpm):
    report = capture(monkeypatch, rpm)
    store(report)
    rows = admin.get('/api/hosts/one/security/startup-inventory').json()['items']
    assert next(row for row in rows if row['path'] == CONF)['rsnapshot_origin'] == 'custom'
    with Session() as session:
        plan = startup_ai.file_review(session, 'one', report)
    review = next(item for item in plan['items'] if item['path'] == CONF)['rsnapshot']
    assert review['configuration_origin'] == 'custom' and review['hook_origin'] == 'not_assessed'
    assert review['kinds'] == {'cmd_preexec': 1}
    assert review['shell_commands'] == review['from_includes'] == 1
    assert review['authorizes_response'] is False
    assert 'SECRET' not in repr(plan) and 'levels.conf' not in repr(plan)


def test_package_requires_matching_regular_config(monkeypatch):
    report = capture(monkeypatch, False)
    report['rsnapshot_package']['packages']['files'][0]['path'] = '/etc/other'
    with pytest.raises(ValueError):
        persistence.validate(report)
    report = capture(monkeypatch, True)
    report['entries'].pop()
    with pytest.raises(ValueError):
        rsnapshot_review.validate(report)


def test_old_and_over_budget_receipts_remain_usable(monkeypatch):
    report = _inventory(BASE)
    agent.rsnapshot_package(report, '1' * 32, time.monotonic() - 1)
    assert 'rsnapshot_package' not in report
    assert rsnapshot_review.advisory(report)['configuration_origin'] == 'unknown'
    report = capture(monkeypatch, False)
    monkeypatch.setattr(agent, 'SECURITY_INSPECTION_REPORT_LIMIT', 1)
    agent.trim_startup_packages({'persistence': report})
    assert 'rsnapshot_package' not in report
    persistence.validate(report)
