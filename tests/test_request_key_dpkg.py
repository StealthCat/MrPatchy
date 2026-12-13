"""request-key package provenance from agent dpkg-query evidence (#1632 increment 6).

On dpkg hosts the agent runs ``dpkg-query -S`` for the request-key files it parsed and ``dpkg-query -W``
for their owners, and reports the raw output with an md5 of the bytes it hashed. The controller checks
the shape strictly, and the Startup Files view classifies each file with app/request_key_provenance:
custom, modified, unverifiable or unknown, never verified_default and never a safety verdict.
"""
import copy
import hashlib
import subprocess
import time

import pytest

from app import persistence
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = '/etc/request-key.conf'
A = '/etc/request-key.d/a.conf'
RULE = 'create user mpk:* * /usr/sbin/helper %k\n'
MD5 = hashlib.md5(RULE.encode()).hexdigest()
SEARCH_OUT = f'keyutils: {CONF}\n'
SEARCH_ERR = f'dpkg-query: no path found matching pattern {A}\n'
PACKAGES_OUT = f'keyutils\t1.6.3-3build1\n {CONF} {MD5}\n'


def entry(path, text=RULE):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': hashlib.sha256(text.encode()).hexdigest(), 'request_key': agent.parse_request_key(text.encode())}


def evidence(search_out=SEARCH_OUT, search_err=SEARCH_ERR, code=1, packages_out=PACKAGES_OUT, files=(A, CONF)):
    return {'files': [{'path': p, 'md5': MD5} for p in sorted(files)],
            'search': {'stdout': search_out, 'stderr': search_err, 'returncode': code},
            'packages': None if packages_out is None else {'stdout': packages_out, 'returncode': 0}, 'error': None}


def inventory(dpkg=None, files=(A, CONF)):
    value = {'scope': [CONF, '/etc/request-key.d'], 'state': 'collected', 'entries': [entry(p) for p in files],
             'gaps': [], 'skipped': 0, 'missing_roots': [], 'request_key_order': [p for p in files if p != CONF]}
    if dpkg is not None:
        value['request_key_dpkg'] = dpkg
    return value


def walk(tmp_path, monkeypatch, bounded=None, rpm=False):
    conf = tmp_path / 'request-key.conf'
    conf.write_text(RULE)
    dropins = tmp_path / 'request-key.d'
    dropins.mkdir()
    (dropins / 'a.conf').write_text(RULE + '# local\n')
    (dropins / 'notes.txt').write_text(RULE)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(dropins),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    monkeypatch.setattr(agent, 'REQUEST_KEY_CONF', str(conf))
    monkeypatch.setattr(agent, 'REQUEST_KEY_DIR', str(dropins))
    monkeypatch.setattr(persistence, 'REQUEST_KEY_CONF', str(conf))
    monkeypatch.setattr(persistence, 'REQUEST_KEY_DIR', str(dropins))
    bridge = agent._bridge()
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: rpm)
    calls = []

    def fake(args, **kwargs):
        calls.append((list(args), kwargs))
        return bounded(args) if bounded else ('', '', 0)
    monkeypatch.setattr(bridge, 'bounded', fake)
    return conf, dropins / 'a.conf', calls, agent.persistence_inventory(time.monotonic() + 30, cron_jobs=True)


def test_agent_reports_dpkg_evidence_with_md5_of_the_hashed_bytes(tmp_path, monkeypatch):
    outputs = {'-S': None, '-W': ('pkg\t1\n', '', 0)}

    def bounded(args):
        if args[1] == '-S':
            return (f'keyutils: {args[3]}\nlocal diversion from: {args[4]}\nlocal diversion to: /x\n'
                    f'other, keyutils:amd64: {args[4]}\n', '', 0)
        return outputs['-W']
    conf, dropin, calls, report = walk(tmp_path, monkeypatch, bounded)
    data = report['request_key_dpkg']
    assert data['error'] is None
    assert data['files'] == sorted([{'path': str(conf), 'md5': hashlib.md5(conf.read_bytes()).hexdigest()},
                                    {'path': str(dropin), 'md5': hashlib.md5(dropin.read_bytes()).hexdigest()}],
                                   key=lambda f: f['path'])
    assert calls[0][0] == ['dpkg-query', '-S', '--', *sorted([str(conf), str(dropin)])]
    # Diversion lines are skipped; the owners asked for are exactly the named packages.
    assert calls[1][0] == ['dpkg-query', '-W', agent.REQUEST_KEY_DPKG_FORMAT, '--', 'keyutils', 'keyutils:amd64', 'other']
    assert all(kw['allowed_codes'] == (0, 1) and kw['limit'] == agent.REQUEST_KEY_DPKG_OUTPUT and kw['timeout'] <= 10
               for _, kw in calls)
    assert data['packages'] == {'stdout': 'pkg\t1\n', 'returncode': 0}
    persistence.validate(report)


def test_agent_skips_the_owner_query_when_nothing_is_owned(tmp_path, monkeypatch):
    _, _, calls, report = walk(tmp_path, monkeypatch, lambda args: ('', 'dpkg-query: no path found matching pattern x\n', 1))
    assert len(calls) == 1
    assert report['request_key_dpkg']['packages'] is None
    assert report['request_key_dpkg']['search']['returncode'] == 1
    persistence.validate(report)


@pytest.mark.parametrize('error', [RuntimeError('exit 2'), TimeoutError('slow'), FileNotFoundError('dpkg-query'),
                                   subprocess.TimeoutExpired(['dpkg-query'], 1)])
def test_agent_reports_a_failed_query_without_output(tmp_path, monkeypatch, error):
    def bounded(args):
        raise error
    _, _, _, report = walk(tmp_path, monkeypatch, bounded)
    data = report['request_key_dpkg']
    assert (data['error'], data['search'], data['packages']) == ('query_failed', None, None)
    assert report['state'] == 'collected'
    persistence.validate(report)


def test_agent_does_not_query_dpkg_on_rpm_hosts(tmp_path, monkeypatch):
    _, _, calls, report = walk(tmp_path, monkeypatch, rpm=True)
    assert calls and all(args[0]=='rpm' for args,_ in calls) and 'request_key_dpkg' not in report
    assert report['request_key_rpm']['error']=='query_failed'


def test_agent_refuses_more_files_than_the_contract_accepts(monkeypatch):
    monkeypatch.setattr(agent._bridge(), 'bounded', lambda *a, **k: pytest.fail('must not run'))
    digests = {f'/etc/request-key.d/{i:02}.conf': MD5 for i in range(agent.REQUEST_KEY_DPKG_FILES + 1)}
    data = agent.request_key_dpkg(digests, time.monotonic() + 30)
    assert (data['error'], data['search'], data['packages']) == ('too_many_files', None, None)


def test_agent_owner_parse_matches_the_controller_owner_set():
    from app import request_key_provenance
    stdout = (f'diversion by foo from: {CONF}\ndiversion by foo to: {CONF}.distrib\nkeyutils: {CONF}\n'
              f'nfs-common, cifs-utils: {A}\n')
    parsed = request_key_provenance.parse_search([CONF, A], stdout, '', 0)
    owners = sorted({n for r in parsed['paths'].values() for n in r['owners']})
    assert agent.request_key_owners(stdout) == owners == ['cifs-utils', 'keyutils', 'nfs-common']


BAD = [
    lambda v: v.update(request_key_dpkg=None),
    lambda v: v['request_key_dpkg'].update(extra=1),
    lambda v: v['request_key_dpkg'].update(files=[]),
    lambda v: v['request_key_dpkg']['files'].pop(),
    lambda v: v['request_key_dpkg']['files'].append({'path': A, 'md5': MD5}),
    lambda v: v['request_key_dpkg']['files'].append({'path': '/etc/request-key.d/z.conf', 'md5': MD5}),
    lambda v: v['request_key_dpkg']['files'][0].update(md5='A' * 32),
    lambda v: v['request_key_dpkg']['files'][0].update(sha256='a' * 64),
    lambda v: v['request_key_dpkg'].update(error='timeout'),
    lambda v: v['request_key_dpkg'].update(error='query_failed'),
    lambda v: v['request_key_dpkg'].update(error='too_many_files', search=None, packages=None),
    lambda v: v['request_key_dpkg'].update(search=None),
    lambda v: v['request_key_dpkg']['search'].update(returncode=2),
    lambda v: v['request_key_dpkg']['search'].update(returncode=True),
    lambda v: v['request_key_dpkg']['search'].update(stderr=None),
    lambda v: v['request_key_dpkg']['search'].update(stdout='x\x00'),
    lambda v: v['request_key_dpkg']['search'].update(stdout='x' * (256 * 1024 + 1)),
    lambda v: v['request_key_dpkg']['packages'].update(stderr=''),
    lambda v: v['request_key_dpkg']['packages'].update(returncode=-1),
]


def test_valid_evidence_is_accepted():
    persistence.validate(inventory(evidence()))
    persistence.validate(inventory(evidence(packages_out=None)))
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
    after['request_key_dpkg']['files'][0]['md5'] = 'f' * 32
    assert persistence.compare(before, after)['changes'] == []


def store(value):
    persistence.validate(value)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': value}))
        s.commit()


def view(admin):
    rows = admin.get('/api/hosts/one/security/startup-inventory').json()['items']
    return {r['path']: r['request_key']['provenance'] for r in rows}


def test_view_classifies_owned_and_custom_files(admin):
    store(inventory(evidence()))
    rows = view(admin)
    assert (rows[CONF]['state'], rows[CONF]['provenance'], rows[CONF]['basis']) == ('evaluated', 'unverifiable', 'package_db_digest_match')
    assert (rows[A]['provenance'], rows[A]['state']) == ('custom', 'evaluated')
    for row in rows.values():
        assert row['safety'] == 'not_assessed' and row['authorizes_response'] is False
        assert row['provenance'] != 'verified_default'


def test_view_marks_a_changed_conffile_modified(admin):
    store(inventory(evidence(packages_out=f'keyutils\t1.6.3-3build1\n {CONF} {"0" * 32}\n')))
    assert view(admin)[CONF]['provenance'] == 'modified'


def test_view_fails_closed_on_a_diversion(admin):
    out = f'local diversion from: {CONF}\nlocal diversion to: {CONF}.distrib\nkeyutils: {CONF}\n'
    store(inventory(evidence(search_out=out, search_err='', code=0, files=(CONF,)), files=(CONF,)))
    row = view(admin)[CONF]
    assert row['provenance'] == 'unknown' and row['complete'] is False


def test_view_fails_closed_when_owner_records_do_not_match(admin):
    store(inventory(evidence(packages_out=None)))
    rows = view(admin)
    assert rows[CONF]['provenance'] == 'unknown'
    assert rows[A]['provenance'] == 'unknown'
    assert any(g['code'] for g in rows[CONF]['gaps'])


@pytest.mark.parametrize('dpkg,state', [(None, 'not_reported'),
                                        ({'files': [{'path': A, 'md5': MD5}, {'path': CONF, 'md5': MD5}],
                                          'search': None, 'packages': None, 'error': 'query_failed'}, 'query_failed')])
def test_view_reports_missing_evidence_as_a_gap(admin, dpkg, state):
    store(inventory(dpkg))
    for row in view(admin).values():
        assert (row['state'], row['provenance'], row['complete']) == (state, 'unknown', False)
        assert row['gaps'][0]['code'] in ('provenance_not_reported', 'query_failed')
