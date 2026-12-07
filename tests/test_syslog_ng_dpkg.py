"""syslog-ng package provenance from agent dpkg-query evidence (#1570 increment 11).

On dpkg hosts the agent runs ``dpkg-query -S`` for every syslog-ng file it reduced (each regular file below
/etc/syslog-ng and the /etc/default and /etc/sysconfig option files) and ``dpkg-query -W`` for their owners,
and reports the raw output with an md5 of the bytes it hashed. The controller checks the shape strictly, and
the Startup Files syslog-ng view classifies each file with app/syslog_ng_provenance and names the file and
class behind each command. Never verified_default, never a safety verdict, never a response authorization.

The digests and dpkg-query output are the native Ubuntu 24.04 syslog-ng-core 4.3.1-2build5 captures from
tests/test_syslog_ng_provenance.py.
"""
import copy
import hashlib
import subprocess
import time
from pathlib import Path

import pytest

from app import persistence, syslog_ng_provenance
from app import startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_syslog_ng_provenance import (
    DEFAULTS,
    DEFAULTS_FILE,
    EDITED_MAIN,
    MAIN,
    MAIN_FILE,
    MAIN_TEXT,
    PACKAGES,
    ZZ,
    ZZ_FILE,
    ZZ_TEXT,
)

SYSCONFIG = '/etc/sysconfig/syslog-ng'
DEFAULTS_TEXT = '# SYSLOGNG_OPTS="--no-caps"\n'
SCOPE = ['/etc/syslog-ng', DEFAULTS, SYSCONFIG]
# dpkg-query -S output for exactly the paths the agent queries: it does not reduce /etc/init.d/syslog-ng, so
# that owner line is absent (an owner line for an unqueried path fails closed as unexpected_search_line).
OWNED = 'syslog-ng-core: /etc/syslog-ng/syslog-ng.conf\nsyslog-ng-core: /etc/default/syslog-ng\n'
SEARCH = {'stdout': OWNED, 'stderr': '', 'returncode': 0}
SEARCH_CUSTOM = {'stdout': OWNED, 'stderr': f'dpkg-query: no path found matching pattern {ZZ}\n', 'returncode': 1}
SEARCH_DIVERTED = {'stdout': f'local diversion from: {MAIN}\nlocal diversion to: {MAIN}.distrib\n' + OWNED,
                   'stderr': '', 'returncode': 0}


def row(path, text, digest):
    value = {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
             'sha256': digest['sha256']}
    if path.startswith('/etc/syslog-ng/'):
        value['syslog_ng'] = agent.parse_syslog_ng_config(text.encode())
    else:
        value['syslog_ng_options'] = agent.parse_syslog_ng_options(text.encode())
    return value


STOCK_ROWS = [row(MAIN, MAIN_TEXT, MAIN_FILE), row(DEFAULTS, DEFAULTS_TEXT, DEFAULTS_FILE)]
STOCK = [MAIN_FILE, DEFAULTS_FILE]


def evidence(search=SEARCH, packages=PACKAGES, digests=STOCK):
    return {'files': [{'path': d['path'], 'md5': d['md5']} for d in sorted(digests, key=lambda d: d['path'])],
            'search': dict(search), 'packages': None if packages is None else dict(packages), 'error': None}


def inventory(dpkg=None, rows=None):
    rows = copy.deepcopy(rows if rows is not None else STOCK_ROWS)
    # Only /etc/syslog-ng/conf.d/zz.conf is listed when present; the empty conf.d is then an assumed directory.
    value = {'scope': list(SCOPE), 'state': 'collected', 'entries': rows, 'gaps': [], 'skipped': 0,
             'missing_roots': [SYSCONFIG]}
    if dpkg is not None:
        value['syslog_ng_dpkg'] = dpkg
    return value


def provenance(value):
    persistence.validate(value)
    return si.syslog_ng_view(value)['provenance']


def command(view, path):
    return next(c for c in view['commands'] if c['path'] == path and c['status'] == 'runs')


# Agent collection.

def walk(tmp_path, monkeypatch, bounded=None, rpm=False):
    etc = tmp_path / 'syslog-ng'
    (etc / 'conf.d').mkdir(parents=True)
    (etc / 'syslog-ng.conf').write_text(MAIN_TEXT)
    (etc / 'conf.d' / 'zz.conf').write_text(ZZ_TEXT)
    defaults = tmp_path / 'default-syslog-ng'
    defaults.write_text(DEFAULTS_TEXT)
    monkeypatch.setattr(agent, 'SYSLOG_NG_DIR', str(etc) + '/')
    monkeypatch.setattr(agent, 'SYSLOG_NG_OPTION_FILES', (str(defaults),))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(etc),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(defaults),))
    bridge = agent._bridge()
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: rpm)
    calls = []

    def fake(args, **kwargs):
        calls.append((list(args), kwargs))
        return bounded(args) if bounded else ('', '', 1)
    monkeypatch.setattr(bridge, 'bounded', fake)
    report = agent.persistence_inventory(time.monotonic() + 30, cron_jobs=True)
    return etc, defaults, calls, report


def test_agent_reports_dpkg_evidence_for_every_reduced_file_with_md5_of_the_hashed_bytes(tmp_path, monkeypatch):
    def bounded(args):
        if args[1] == '-S':
            return (f'syslog-ng-core: {args[4]}\n', f'dpkg-query: no path found matching pattern {args[3]}\n', 1)
        return ('syslog-ng-core\t4.3.1-2build5\n', '', 0)
    etc, defaults, calls, report = walk(tmp_path, monkeypatch, bounded)
    paths = sorted([str(defaults), str(etc / 'conf.d' / 'zz.conf'), str(etc / 'syslog-ng.conf')])
    data = report['syslog_ng_dpkg']
    assert data['error'] is None
    assert data['files'] == [{'path': p, 'md5': hashlib.md5(Path(p).read_bytes()).hexdigest()} for p in paths]
    assert calls[0][0] == ['dpkg-query', '-S', '--', *paths]
    assert calls[1][0] == ['dpkg-query', '-W', agent.REQUEST_KEY_DPKG_FORMAT, '--', 'syslog-ng-core']
    assert all(kw['allowed_codes'] == (0, 1) and kw['limit'] == agent.REQUEST_KEY_DPKG_OUTPUT and kw['timeout'] <= 10
               for _, kw in calls)
    assert data['packages'] == {'stdout': 'syslog-ng-core\t4.3.1-2build5\n', 'returncode': 0}
    assert 'lvm_dpkg' not in report and 'request_key_dpkg' not in report
    # The evidence names exactly the reduced rows, so the controller accepts the report as sent.
    reduced = {r['path'] for r in report['entries'] if 'syslog_ng' in r or 'syslog_ng_options' in r}
    assert reduced == set(paths)
    persistence.validate_syslog_ng_dpkg(data, report['entries'])


def test_agent_skips_the_owner_query_when_nothing_is_owned(tmp_path, monkeypatch):
    def bounded(args):
        return ('', ''.join(f'dpkg-query: no path found matching pattern {p}\n' for p in args[3:]), 1)
    _, _, calls, report = walk(tmp_path, monkeypatch, bounded)
    assert len(calls) == 1 and report['syslog_ng_dpkg']['packages'] is None


@pytest.mark.parametrize('error', [RuntimeError('exit 2'), TimeoutError('slow'), FileNotFoundError('dpkg-query'),
                                   subprocess.TimeoutExpired(['dpkg-query'], 1)])
def test_agent_reports_a_failed_query_without_output(tmp_path, monkeypatch, error):
    def bounded(args):
        raise error
    _, _, _, report = walk(tmp_path, monkeypatch, bounded)
    data = report['syslog_ng_dpkg']
    assert (data['error'], data['search'], data['packages']) == ('query_failed', None, None)
    assert report['state'] == 'collected'
    persistence.validate_syslog_ng_dpkg(data, report['entries'])


def test_agent_does_not_query_dpkg_on_rpm_hosts(tmp_path, monkeypatch):
    _, _, calls, report = walk(tmp_path, monkeypatch, rpm=True)
    assert calls == [] and 'syslog_ng_dpkg' not in report


def test_agent_refuses_more_files_than_the_contract_accepts(monkeypatch):
    monkeypatch.setattr(agent._bridge(), 'bounded', lambda *a, **k: pytest.fail('must not run'))
    digests = {f'/etc/syslog-ng/conf.d/c{i:03}.conf': '0' * 32 for i in range(agent.SYSLOG_NG_DPKG_FILES + 1)}
    data = agent.dpkg_evidence(digests, time.monotonic() + 30, agent.SYSLOG_NG_DPKG_FILES)
    assert (data['error'], data['search'], data['packages']) == ('too_many_files', None, None)


def test_agent_and_controller_limits_match_the_contract():
    assert agent.SYSLOG_NG_DPKG_FILES == persistence.SYSLOG_NG_DPKG_FILES == syslog_ng_provenance.MAX_FILES


# Controller validation.

BAD = [
    lambda v: v.update(syslog_ng_dpkg=None),
    lambda v: v['syslog_ng_dpkg'].update(extra=1),
    lambda v: v['syslog_ng_dpkg'].update(files=[]),
    lambda v: v['syslog_ng_dpkg']['files'].pop(),
    lambda v: v['syslog_ng_dpkg']['files'].append(dict(v['syslog_ng_dpkg']['files'][0])),
    lambda v: v['syslog_ng_dpkg']['files'].append({'path': ZZ, 'md5': ZZ_FILE['md5']}),
    lambda v: v['syslog_ng_dpkg']['files'][0].update(md5='A' * 32),
    lambda v: v['syslog_ng_dpkg']['files'][0].update(sha256='a' * 64),
    lambda v: v['syslog_ng_dpkg'].update(error='timeout'),
    lambda v: v['syslog_ng_dpkg'].update(error='query_failed'),
    lambda v: v['syslog_ng_dpkg'].update(error='too_many_files', search=None, packages=None),
    lambda v: v['syslog_ng_dpkg'].update(search=None),
    lambda v: v['syslog_ng_dpkg']['search'].update(returncode=2),
    lambda v: v['syslog_ng_dpkg']['search'].update(stdout='x\x00'),
    lambda v: v['syslog_ng_dpkg']['packages'].update(stderr=''),
    # Evidence must name exactly the files the agent reduced: not an unreduced row.
    lambda v: v['entries'][1].pop('syslog_ng_options'),
    lambda v: v['entries'][0].pop('syslog_ng'),
]


def test_valid_evidence_is_accepted():
    persistence.validate(inventory(evidence()))
    persistence.validate(inventory(evidence(packages=None)))
    persistence.validate(inventory({**evidence(), 'search': None, 'packages': None, 'error': 'query_failed'}))
    persistence.validate(inventory())


@pytest.mark.parametrize('mutate', BAD)
def test_controller_rejects_malformed_evidence(mutate):
    value = inventory(evidence())
    mutate(value)
    with pytest.raises(ValueError):
        persistence.validate(value)


def test_evidence_is_not_part_of_baseline_comparison():
    before = inventory(evidence())
    after = copy.deepcopy(before)
    after['syslog_ng_dpkg']['files'][0]['md5'] = 'f' * 32
    assert persistence.compare(before, after)['changes'] == []


# Startup Files evaluation.

def test_stock_files_are_unverifiable_and_the_running_hook_comes_from_the_packaged_main_config():
    view = provenance(inventory(evidence()))
    assert view['state'] == 'evaluated' and view['gaps'] == []
    assert {p: (r['provenance'], r['basis'], r['syslog_ng_file']) for p, r in view['records'].items()} == {
        MAIN: ('unverifiable', 'package_db_digest_match', 'main_config'),
        DEFAULTS: ('unverifiable', 'package_db_digest_match', 'service_defaults')}
    hook = command(view, MAIN)
    assert (hook['hook'], hook['file_provenance'], hook['file_basis']) == ('startup', 'unverifiable', 'package_db_digest_match')
    assert view['environment_files'] == [
        {'path': DEFAULTS, 'file_provenance': 'unverifiable', 'file_basis': 'package_db_digest_match'},
        {'path': SYSCONFIG, 'file_provenance': 'not_observed', 'file_basis': None}]
    # unverifiable is still listed for review: a matching md5 comes from the host's own database.
    assert MAIN in view['review'] and DEFAULTS in view['review']
    assert all(r['provenance'] != 'verified_default' for r in view['records'].values())
    assert view['safety'] == 'not_assessed' and view['authorizes_response'] is False


def test_a_planted_conf_d_file_is_custom_and_its_running_program_is_listed_for_review():
    rows = [*STOCK_ROWS, row(ZZ, ZZ_TEXT, ZZ_FILE)]
    view = provenance(inventory(evidence(search=SEARCH_CUSTOM, digests=[*STOCK, ZZ_FILE]), rows))
    assert (view['records'][ZZ]['provenance'], view['records'][ZZ]['syslog_ng_file']) == ('custom', 'config_include')
    zz = command(view, ZZ)
    assert (zz['driver'], zz['file_provenance']) == ('program', 'custom')
    assert f"{ZZ}:{zz['line']}" in view['review']
    assert {f['path']: f['file_provenance'] for f in view['configuration_files']}[ZZ] == 'custom'


def test_an_edited_main_config_is_modified():
    rows = [row(MAIN, MAIN_TEXT, EDITED_MAIN), STOCK_ROWS[1]]
    view = provenance(inventory(evidence(digests=[EDITED_MAIN, DEFAULTS_FILE]), rows))
    assert (view['records'][MAIN]['provenance'], view['records'][MAIN]['basis']) == ('modified', 'package_db_digest_differs')
    assert command(view, MAIN)['file_provenance'] == 'modified'


def test_a_diverted_file_fails_closed():
    view = provenance(inventory(evidence(search=SEARCH_DIVERTED)))
    assert view['records'][MAIN]['provenance'] == 'unknown'
    assert view['complete'] is False and view['records'][MAIN]['gaps']


@pytest.mark.parametrize('dpkg,state,code', [
    (None, 'not_reported', 'provenance_not_reported'),
    ({'files': [{'path': d['path'], 'md5': d['md5']} for d in STOCK], 'search': None, 'packages': None,
      'error': 'query_failed'}, 'query_failed', 'query_failed')])
def test_missing_evidence_is_a_gap_and_leaves_the_command_view_unchanged(dpkg, state, code):
    view = provenance(inventory(dpkg))
    assert (view['state'], view['records'], view['commands'], view['complete']) == (state, {}, [], False)
    assert view['gaps'][0]['code'] == code
    with_evidence = si.syslog_ng_view(inventory(evidence()))
    without = si.syslog_ng_view(inventory(dpkg))
    assert {k: v for k, v in with_evidence.items() if k != 'provenance'} == {k: v for k, v in without.items() if k != 'provenance'}


def test_startup_files_api_shows_the_provenance_on_the_syslog_ng_row(admin):
    value = inventory(evidence())
    persistence.validate(value)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': value}))
        s.commit()
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    view = rows[MAIN]['syslog_ng']['provenance']
    assert view['state'] == 'evaluated'
    assert view['records'][MAIN]['provenance'] == 'unverifiable'
    assert view['authorizes_response'] is False
