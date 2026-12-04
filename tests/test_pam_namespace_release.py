"""The installed Linux-PAM build decides the pam_namespace model only when natively verified (#1564 increment 4).

Agents query the package that ships pam_namespace.so (libpam-modules with dpkg, pam with rpm) once, with a
bounded read-only package query, when /etc/security/namespace.conf is in Startup Files scope. The controller
validates the report strictly, and the view selects the contract model only for an exact build whose
pam_namespace was run natively. Any other build, a missing package, a failed query or an older agent keeps
the blocking version_unverified gap.
"""
import json
import shutil
import subprocess
import time

import pytest

from app import pam_namespace_init as pni, persistence, startup_inventory as si
from target import agent, bridge

CONF = persistence.PAM_NAMESPACE_CONF
D = persistence.PAM_NAMESPACE_D
INIT = persistence.PAM_NAMESPACE_INIT
VERIFIED = {'state': 'observed', 'package': 'libpam-modules', 'version': '1.5.3-5ubuntu5.7'}


def bare(scope=(CONF, D, INIT)):
    return {'scope': list(scope), 'entries': [], 'entries_examined': 0, 'state': 'collected', 'skipped': 0,
            'gaps': [], 'missing_roots': []}


def inspect(monkeypatch, rpm, reply, scope=(CONF, D, INIT)):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: rpm)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: bare(scope))
    calls = []

    def bounded(args, **kwargs):
        calls.append((args, kwargs))
        if callable(reply):
            return reply()
        return reply

    monkeypatch.setattr(bridge, 'bounded', bounded)
    result = agent.security_inspect([], cron_jobs=True)['persistence']
    persistence.validate(result)
    return result, calls


@pytest.mark.parametrize(('rpm', 'reply', 'expected'), [
    (False, ('installed 1.5.3-5ubuntu5.7\n', '', 0), VERIFIED),
    # Multi-Arch: same lists one line per architecture; one build is still one build.
    (False, ('installed 1.5.3-5ubuntu5.7\ninstalled 1.5.3-5ubuntu5.7\n', '', 0), VERIFIED),
    (False, ('installed 1.5.3-5ubuntu5.7\ninstalled 1.5.3-5ubuntu5.6\n', '', 0), {'state': 'unrecognized'}),
    (False, ('config-files 1.5.3-5ubuntu5.7\n', '', 0), {'state': 'not_installed', 'package': 'libpam-modules'}),
    (False, ('', 'dpkg-query: no packages found matching libpam-modules\n', 1), {'state': 'not_installed', 'package': 'libpam-modules'}),
    (False, ('installed 1.5.3 extra\n', '', 0), {'state': 'unrecognized'}),
    (False, ('installed <b>1</b>\n', '', 0), {'state': 'unrecognized'}),
    (False, ('installed 1.5.3\x00\n', '', 0), {'state': 'unrecognized'}),
    (False, ('installed 1.5.3\n', 'warning\n', 0), {'state': 'unrecognized'}),
    (False, ('', '', 0), {'state': 'unrecognized'}),
    (True, ('pam 0:1.5.1-19.el9\n', '', 0), {'state': 'observed', 'package': 'pam', 'version': '0:1.5.1-19.el9'}),
    (True, ('pam 0:1.5.1-19.el9\npam 0:1.5.1-19.el9\n', '', 0), {'state': 'observed', 'package': 'pam', 'version': '0:1.5.1-19.el9'}),
    (True, ('package pam is not installed\n', '', 1), {'state': 'not_installed', 'package': 'pam'}),
    (True, ('pam-devel 0:1.5.1-19.el9\n', '', 0), {'state': 'unrecognized'}),
])
def test_agent_reports_only_the_normalized_build(monkeypatch, rpm, reply, expected):
    result, calls = inspect(monkeypatch, rpm, reply)
    assert result['linux_pam_release'] == expected
    assert 'warning' not in json.dumps(result) and 'no packages' not in json.dumps(result)
    assert len(calls) == 1
    args, options = calls[0]
    package = 'pam' if rpm else 'libpam-modules'
    assert args[-2:] == ['--', package] and args[0] == ('rpm' if rpm else 'dpkg-query')
    assert options['limit'] == 4096 and 0 < options['timeout'] <= 5 and options['allowed_codes'] == (0, 1)
    assert options['env']['LC_ALL'] == 'C' and options['return_status'] is True


@pytest.mark.parametrize('error', [FileNotFoundError, TimeoutError, RuntimeError, subprocess.TimeoutExpired])
def test_failed_query_is_unavailable_and_keeps_the_inventory(monkeypatch, error):
    def fail():
        raise error('dpkg-query', 1) if error is subprocess.TimeoutExpired else error('diagnostic text')
    result, _ = inspect(monkeypatch, False, fail)
    assert result['linux_pam_release'] == {'state': 'unavailable'}
    assert 'diagnostic' not in json.dumps(result)


def test_no_query_without_namespace_conf_in_scope_or_without_cron_jobs(monkeypatch):
    result, calls = inspect(monkeypatch, False, ('installed 1\n', '', 0), scope=('/etc/crontab',))
    assert 'linux_pam_release' not in result and calls == []
    monkeypatch.setattr(bridge, 'bounded', lambda *_, **__: pytest.fail('queried without cron_jobs'))
    assert 'linux_pam_release' not in agent.security_inspect([], cron_jobs=False)['persistence']


def test_exhausted_deadline_does_not_query(monkeypatch):
    assert agent.inspect_linux_pam_release(lambda *_, **__: pytest.fail('queried'), time.monotonic() - 1, False) == {'state': 'unavailable'}


@pytest.mark.parametrize('report', [
    'observed', {'state': 'observed'}, {'state': 'observed', 'package': 'libpam-modules'},
    {'state': 'observed', 'package': 'libpam0g', 'version': '1.5.3'},
    {'state': 'observed', 'package': 'pam', 'version': ''},
    {'state': 'observed', 'package': 'pam', 'version': '1.5 3'},
    {'state': 'observed', 'package': 'pam', 'version': 'x' * 129},
    {'state': 'observed', 'package': 'pam', 'version': '<script>'},
    {'state': 'observed', 'package': 'pam', 'version': 1},
    {'state': 'observed', 'package': 'pam', 'version': '1', 'extra': 1},
    {'state': 'not_installed'}, {'state': 'not_installed', 'package': 'sudo'},
    {'state': 'unavailable', 'package': 'pam'}, {'state': 'unknown'},
])
def test_validator_rejects_reports_agents_never_produce(report):
    with pytest.raises(ValueError):
        persistence.validate({**bare(), 'linux_pam_release': report})


def test_validator_rejects_an_unscoped_report():
    with pytest.raises(ValueError, match='Unscoped'):
        persistence.validate({**bare(('/etc/crontab',)), 'linux_pam_release': VERIFIED})


CONF_TEXT = '/tmp /tmp-inst/ user root\n'


def view(release=None):
    entries = [{'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1,
                'sha256': 'a' * 64, 'pam_namespace': agent.parse_pam_namespace(CONF_TEXT.encode())},
               {'path': INIT, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o755, 'size': 4, 'mtime_ns': 1, 'sha256': 'b' * 64}]
    inv = {**bare(), 'entries': entries}
    if release is not None:
        inv['linux_pam_release'] = release
    persistence.validate(inv)
    return si.pam_namespace_view(inv)


def test_natively_verified_build_selects_the_1_7_model_and_drops_the_version_gap():
    result = view(VERIFIED)
    assert result['model'] == '1.7' and result['model_verified'] is True
    assert result['linux_pam_release'] == VERIFIED
    assert not any(g['code'] == 'version_unverified' for g in result['gaps'])
    # Native: namespace.init|/tmp|/tmp-inst/nsuser|1|nsuser|1|1 on this build (six arguments, the 1.7 form).
    assert len(result['commands'][0]['argv']) == 7
    # The PAM-stack join is still disclosed, but every remaining gap here is non-blocking.
    assert result['complete'] is True and [g['code'] for g in result['gaps']] == ['pam_stack_not_joined']
    assert result['origin'] == 'not_assessed' and result['authorizes_response'] is False


@pytest.mark.parametrize('release', [
    None,
    {'state': 'observed', 'package': 'libpam-modules', 'version': '1.5.3-5ubuntu5.6'},
    {'state': 'observed', 'package': 'libpam-modules', 'version': '1.7.0-5'},
    {'state': 'observed', 'package': 'pam', 'version': '1.5.3-5ubuntu5.7'},
    {'state': 'observed', 'package': 'pam', 'version': '0:1.5.1-19.el9'},
    {'state': 'not_installed', 'package': 'libpam-modules'},
    {'state': 'unavailable'}, {'state': 'unrecognized'},
])
def test_every_other_build_keeps_the_blocking_version_gap(release):
    result = view(release)
    assert result['model_verified'] is False and result['complete'] is False
    assert result['linux_pam_release'] == (release or {'state': 'not_reported'})
    gap = next(g for g in result['gaps'] if g['code'] == 'version_unverified')
    assert gap['blocking'] is True


def test_verified_builds_map_only_to_known_contract_models():
    assert set(si.PAM_NAMESPACE_VERIFIED_BUILDS.values()) <= set(pni.MODELS)
    for package, version in si.PAM_NAMESPACE_VERIFIED_BUILDS:
        persistence.validate_linux_pam_release({'state': 'observed', 'package': package, 'version': version})


def test_refused_evaluation_still_names_the_build(monkeypatch):
    def refuse(_):
        raise pni.Invalid('refused')
    monkeypatch.setattr(pni, 'resolve', refuse)
    entries = []
    result = si.pam_namespace_page_view({**bare(), 'entries': entries, 'linux_pam_release': VERIFIED})
    assert result['linux_pam_release'] == VERIFIED and result['model_verified'] is False


@pytest.mark.skipif(shutil.which('dpkg-query') is None, reason='needs a dpkg host')
def test_native_query_on_this_host_is_valid():
    result = agent.inspect_linux_pam_release(bridge.bounded, time.monotonic() + 5, False)
    persistence.validate_linux_pam_release(result)
    assert result['state'] in ('observed', 'not_installed')
