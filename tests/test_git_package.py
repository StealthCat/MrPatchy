import time

import pytest

from app import persistence, config_origin, startup_ai
from app.db import Session
from target import agent
from tests.test_request_key_dpkg import store
from tests.test_request_key_rpm import unowned
from tests.test_gitconfig_agent_view import CONF, _entry


def inventory():
    entry = _entry('[alias]\nprivatealias = !/private/SECRET\n')
    return {'scope': [CONF], 'entries': [entry], 'skipped': 0, 'gaps': [], 'missing_roots': [], 'state': 'collected'}


def capture(monkeypatch, rpm):
    report = inventory()
    def bounded(args, **kwargs):
        assert args[-1] == CONF
        if rpm:
            assert args[:3] == ['rpm', '--noplugins', '-qf']
            return unowned(CONF)['stdout'], '', 1
        assert args[:3] == ['dpkg-query', '-S', '--']
        return '', f'dpkg-query: no path found matching pattern {CONF}\n', 1

    monkeypatch.setattr(agent._bridge(), 'rpm_backend', lambda: rpm)
    monkeypatch.setattr(agent._bridge(), 'bounded', bounded)
    agent.startup_config_package(report, 'git', CONF, '1' * 32, time.monotonic() + 10)
    persistence.validate(report)
    return report


@pytest.mark.parametrize('rpm', [True, False])
def test_advisory_distinguishes_config_and_hooks(admin, monkeypatch, rpm):
    report = capture(monkeypatch, rpm)
    store(report)
    rows = admin.get('/api/hosts/one/security/startup-inventory').json()['items']
    assert next(row for row in rows if row['path'] == CONF)['git_origin'] == 'custom'
    with Session() as session:
        plan = startup_ai.file_review(session, 'one', report)
    review = next(item for item in plan['items'] if item['path'] == CONF)['git_system']
    assert review['configuration_origin'] == 'custom' and review['program_origin'] == 'not_assessed'
    assert review['possible_commands'] == review['shell_commands'] == 1
    assert review['from_includes'] == review['conditional'] == 0
    assert review['authorizes_response'] is False
    assert 'SECRET' not in repr(plan) and 'privatealias' not in repr(plan)


def test_package_requires_matching_regular_config(monkeypatch):
    report = capture(monkeypatch, False)
    report['git_package']['packages']['files'][0]['path'] = '/etc/other'
    with pytest.raises(ValueError):
        persistence.validate(report)
    report = capture(monkeypatch, True)
    report['entries'].pop()
    with pytest.raises(ValueError):
        config_origin.validate(report, 'git', CONF, 'git_config')


def test_old_and_over_budget_receipts_remain_usable(monkeypatch):
    report = inventory()
    agent.startup_config_package(report, 'git', CONF, '1' * 32, time.monotonic() - 1)
    assert 'git_package' not in report
    assert config_origin.origin(report, report['entries'][0], 'git', CONF) == 'unknown'
    report = capture(monkeypatch, False)
    monkeypatch.setattr(agent, 'SECURITY_INSPECTION_REPORT_LIMIT', 1)
    agent.trim_startup_packages({'persistence': report})
    assert 'git_package' not in report
    persistence.validate(report)


def test_included_programs_have_no_inherited_ownership_or_command_text(admin, monkeypatch):
    report = capture(monkeypatch, False)
    entry = _entry('[include]\npath = private.inc\n')
    report['entries'] = [entry]

    def read(path, deadline):
        assert path == '/etc/private.inc'
        return 'regular', agent.parse_git_system_config(b'[alias]\nprivatealias = !/private/SECRET\n')

    entry['git_config_includes'] = agent.git_config_includes(entry['git_config'], time.monotonic()+5, read)
    persistence.validate(report)
    store(report)
    with Session() as session:
        plan = startup_ai.file_review(session, 'one', report)
    review = next(item for item in plan['items'] if item['path'] == CONF)['git_system']
    assert review['from_includes'] == review['possible_commands'] == 1
    assert review['program_origin'] == 'not_assessed'
    assert all(value not in repr(plan) for value in ('private.inc', 'privatealias', 'SECRET'))
