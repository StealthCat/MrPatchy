"""#1375 increment 10: autofs package provenance from agent dpkg-query evidence, shown in Startup Files.

On dpkg hosts the agent runs the shared bounded ``dpkg-query -S`` (and ``-W`` for any owner) for every regular
autofs file it parsed or reduced among ``/etc/auto.master``, ``/etc/autofs.conf`` and ``/etc/default/autofs``, and
reports the raw output as ``autofs_dpkg`` with the md5 of the bytes it hashed. The controller checks the shape
strictly, and the Startup Files autofs view gains ``provenance`` from ``app/autofs_provenance.evaluate`` and
``view_origins``. Never verified_default, never a safety verdict, never a response authorization.

The template bytes and dpkg-query output are the native Ubuntu 24.04 autofs 5.1.9-1ubuntu4.1 captures from
tests/test_autofs_provenance.py (increment 8).
"""
import copy
import hashlib
import subprocess
import time

import pytest

from app import autofs_provenance, persistence, startup_inventory as si
from target import agent
from tests.test_autofs_provenance import (CONF, EDITED_CONF, EDITED_MASTER, ENV, MASTER, NO_PATH, RPM_ENV, SEARCH_DIVERTED,
                                          STOCK)


def row(path, data, **extra):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(data), 'mtime_ns': 1,
            'sha256': hashlib.sha256(data).hexdigest(), **extra}


def rows(master=STOCK[MASTER], conf=STOCK[CONF], env=STOCK[ENV], env_path=ENV):
    out = [row(MASTER, master, autofs=agent.parse_autofs_master(master))]
    if conf is not None:
        out.append(row(CONF, conf, autofs_config=agent.reduce_autofs_config(conf, False)))
    if env is not None:
        out.append(row(env_path, env, autofs_config=agent.reduce_autofs_config(env, True)))
    return out


def evidence(entries, search=None, packages=None):
    data = {e['path']: e for e in entries if e['path'] in persistence.AUTOFS_DPKG_PATHS}
    files = [{'path': p, 'md5': hashlib.md5(bytes_for(data[p])).hexdigest()} for p in sorted(data)]
    if search is None:
        search = {'stdout': '', 'stderr': ''.join(NO_PATH.format(f['path']) for f in files), 'returncode': 1}
    return {'files': files, 'search': dict(search), 'packages': packages, 'error': None}


_BYTES = {}


def bytes_for(entry):
    return _BYTES[entry['sha256']]


for _data in (*STOCK.values(), EDITED_CONF, EDITED_MASTER):
    _BYTES[hashlib.sha256(_data).hexdigest()] = _data


def inventory(entries=None, dpkg='auto'):
    entries = entries if entries is not None else rows()
    scope = [MASTER, CONF, ENV, RPM_ENV]
    present = {e['path'] for e in entries}
    value = {'scope': scope, 'state': 'collected', 'entries': entries, 'gaps': [], 'skipped': 0,
             'missing_roots': [p for p in scope if p not in present]}
    if dpkg == 'auto':
        dpkg = evidence(entries)
    if dpkg is not None:
        value['autofs_dpkg'] = dpkg
    return value


def view(value, family='debian'):
    persistence.validate(value)
    master = next(e for e in value['entries'] if e['path'] == MASTER)
    return si.autofs_view(master, value, family)


# Startup Files view.

def test_stock_install_files_are_maintainer_templates_in_startup_files():
    result = view(inventory())
    prov = result['provenance']
    assert prov['state'] == 'evaluated' and prov['complete'] is True and prov['gaps'] == []
    assert {p: r['provenance'] for p, r in prov['records'].items()} == {MASTER: 'unverifiable', CONF: 'unverifiable',
                                                                        ENV: 'unverifiable'}
    assert {r['basis'] for r in prov['records'].values()} == {'maintainer_script_template'}
    assert prov['records'][CONF]['generated_by']['tool'] == 'ucf'
    assert [(f['path'], f['role']) for f in prov['files']] == [(CONF, 'autofs_conf'), (ENV, 'environment_file'),
                                                                (MASTER, 'master_map')]
    assert prov['selection'] == {'source': 'autofs.conf', 'decided_by': CONF, 'file_provenance': 'unverifiable',
                                 'reads_auto_master': True}
    assert prov['review'] == {'required': True, 'files': [CONF, ENV, MASTER], 'entries': []}
    assert prov['safety'] == 'not_assessed' and prov['authorizes_response'] is False
    # Provenance never changes the master-map evaluation itself.
    assert result['complete'] is False and result['origin'] == 'not_assessed' and result['authorizes_response'] is False


def test_added_master_map_entry_is_custom_and_listed_for_review():
    entries = rows(master=EDITED_MASTER)
    prov = view(inventory(entries))['provenance']
    assert prov['records'][MASTER]['provenance'] == 'custom'
    assert 'ucf_managed_path' in {g['code'] for g in prov['records'][MASTER]['gaps']}
    srv = [e for e in prov['entries'] if e['mount_point'] == '/srv']
    assert srv and srv[0]['file_provenance'] == 'custom' and srv[0]['defined_in'] == MASTER
    assert '/srv' in prov['review']['entries'] and MASTER in prov['review']['files']


def test_edited_autofs_conf_selecting_another_map_is_custom_and_incomplete():
    prov = view(inventory(rows(conf=EDITED_CONF)))['provenance']
    assert prov['records'][CONF]['provenance'] == 'custom'
    assert prov['selection']['decided_by'] == CONF and prov['selection']['file_provenance'] == 'custom'
    assert prov['selection']['reads_auto_master'] is False
    assert MASTER not in [f['path'] for f in prov['files']]
    assert prov['complete'] is False
    assert 'selected_master_not_classified' in {g['code'] for g in prov['gaps']}


def test_diverted_master_map_is_unknown():
    entries = rows()
    search = {'stdout': SEARCH_DIVERTED['stdout'], 'stderr': SEARCH_DIVERTED['stderr'], 'returncode': 1}
    prov = view(inventory(entries, evidence(entries, search)))['provenance']
    assert prov['records'][MASTER]['provenance'] == 'unknown'
    assert prov['complete'] is False


def test_absent_configuration_files_are_not_queried_and_the_default_applies():
    entries = rows(conf=None, env=None)
    value = inventory(entries)
    assert [f['path'] for f in value['autofs_dpkg']['files']] == [MASTER]
    prov = view(value)['provenance']
    assert prov['selection']['source'] == 'default' and prov['selection']['decided_by'] is None
    assert [f['path'] for f in prov['files']] == [MASTER] and prov['complete'] is True


def test_older_agent_reports_no_evidence_as_a_gap_without_changing_the_evaluation():
    value = inventory(dpkg=None)
    result = view(value)
    prov = result['provenance']
    assert prov['state'] == 'not_reported' and prov['complete'] is False and prov['records'] == {}
    assert prov['review'] == {'required': False, 'files': [], 'entries': []}
    assert prov['gaps'][0]['code'] == 'provenance_not_reported'
    with_evidence = view(inventory())
    strip = lambda v: {k: x for k, x in v.items() if k != 'provenance'}
    assert strip(result) == strip(with_evidence)


@pytest.mark.parametrize('error', ['query_failed', 'too_many_files'])
def test_failed_or_refused_query_is_a_gap(error):
    entries = rows()
    data = {**evidence(entries), 'search': None, 'packages': None, 'error': error}
    if error == 'too_many_files':
        with pytest.raises(ValueError):  # three files never exceed the limit
            persistence.validate(inventory(entries, data))
        return
    prov = view(inventory(entries, data))['provenance']
    assert prov['state'] == 'query_failed' and prov['complete'] is False and prov['gaps'][0]['code'] == 'query_failed'


def test_rpm_family_environment_file_is_never_in_the_evidence_and_stays_unknown():
    entries = rows(env_path=RPM_ENV)
    value = inventory(entries)
    assert RPM_ENV not in [f['path'] for f in value['autofs_dpkg']['files']]
    prov = view(value, family='rpm')['provenance']
    env = next(f for f in prov['files'] if f['path'] == RPM_ENV)
    assert env['file_provenance'] == 'unknown' and env['file_basis'] == 'rpm_family_not_classified'
    assert prov['complete'] is False


def test_startup_files_rows_and_label_carry_the_provenance():
    value = inventory(rows(master=EDITED_MASTER))
    persistence.validate(value)
    master = next(e for e in value['entries'] if e['path'] == MASTER)
    assert si.autofs_view(master, value, 'debian')['provenance']['review']['entries'] == ['/srv']
    # The search text is unchanged by provenance.
    assert '/srv' in si.autofs_text(master, value, 'debian')


# Controller validation.

BAD = [
    lambda v: v.update(autofs_dpkg=None),
    lambda v: v['autofs_dpkg'].update(extra=1),
    lambda v: v['autofs_dpkg'].update(files=[]),
    lambda v: v['autofs_dpkg']['files'].pop(),
    lambda v: v['autofs_dpkg']['files'].append(dict(v['autofs_dpkg']['files'][0])),
    lambda v: v['autofs_dpkg']['files'].append({'path': RPM_ENV, 'md5': '0' * 32}),
    lambda v: v['autofs_dpkg']['files'].append({'path': '/etc/auto.misc', 'md5': '0' * 32}),
    lambda v: v['autofs_dpkg']['files'][0].update(md5='A' * 32),
    lambda v: v['autofs_dpkg']['files'][0].update(sha256='a' * 64),
    lambda v: v['autofs_dpkg'].update(error='timeout'),
    lambda v: v['autofs_dpkg'].update(error='query_failed'),
    lambda v: v['autofs_dpkg'].update(search=None),
    lambda v: v['autofs_dpkg']['search'].update(returncode=2),
    lambda v: v['autofs_dpkg']['search'].update(returncode=True),
    lambda v: v['autofs_dpkg']['search'].update(stdout='x\x00'),
    lambda v: v['autofs_dpkg']['search'].update(stderr='x' * (256 * 1024 + 1)),
    lambda v: v['autofs_dpkg'].update(packages={'stdout': '', 'returncode': 0, 'stderr': ''}),
    # Evidence must name exactly the autofs files the agent parsed or reduced.
    lambda v: v['entries'][1].pop('autofs_config'),
    lambda v: v['entries'][0].pop('autofs'),
]


def test_valid_evidence_is_accepted():
    entries = rows()
    persistence.validate(inventory(entries))
    persistence.validate(inventory(entries, {**evidence(entries), 'packages': {'stdout': '', 'returncode': 1}}))
    persistence.validate(inventory(entries, {**evidence(entries), 'search': None, 'packages': None,
                                             'error': 'query_failed'}))
    persistence.validate(inventory(entries, None))


@pytest.mark.parametrize('mutate', BAD)
def test_controller_rejects_malformed_evidence(mutate):
    value = copy.deepcopy(inventory())
    mutate(value)
    with pytest.raises(ValueError):
        persistence.validate(value)


def test_agent_controller_and_contract_paths_match():
    assert agent.AUTOFS_DPKG_PATHS == persistence.AUTOFS_DPKG_PATHS == autofs_provenance.PATHS
    assert agent.AUTOFS_DPKG_FILES == persistence.AUTOFS_DPKG_FILES == len(autofs_provenance.PATHS)
    assert agent.AUTOFS_MASTER == MASTER and agent.AUTOFS_CONF == CONF and ENV in agent.AUTOFS_ENVIRONMENT_FILES


# Agent collection.

def relocate(text, local):
    for path, there in sorted(local.items(), key=lambda item: -len(item[1])):
        text = text.replace(there, path)
    return text


def walk(tmp_path, monkeypatch, bounded=None, rpm=False, rpm_env=False, conf=True):
    etc = tmp_path / 'etc'
    (etc / 'default').mkdir(parents=True)
    (etc / 'sysconfig').mkdir()
    paths = {MASTER: etc / 'auto.master', CONF: etc / 'autofs.conf', ENV: etc / 'default' / 'autofs',
             RPM_ENV: etc / 'sysconfig' / 'autofs'}
    paths[MASTER].write_bytes(EDITED_MASTER)
    if conf:
        paths[CONF].write_bytes(STOCK[CONF])
    paths[ENV].write_bytes(STOCK[ENV])
    if rpm_env:
        paths[RPM_ENV].write_bytes(STOCK[ENV])
    local = {k: str(v) for k, v in paths.items()}
    monkeypatch.setattr(agent, 'AUTOFS_MASTER', local[MASTER])
    monkeypatch.setattr(agent, 'AUTOFS_CONF', local[CONF])
    monkeypatch.setattr(agent, 'AUTOFS_ENVIRONMENT_FILES', (local[ENV], local[RPM_ENV]))
    monkeypatch.setattr(agent, 'AUTOFS_DPKG_PATHS', (local[MASTER], local[CONF], local[ENV]))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', tuple(local.values()))
    bridge = agent._bridge()
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: rpm)
    calls = []

    def fake(args, **kwargs):
        calls.append((list(args), kwargs))
        return bounded(args) if bounded else ('', ''.join(NO_PATH.format(p) for p in args[3:]), 1)
    monkeypatch.setattr(bridge, 'bounded', fake)
    report = agent.persistence_inventory(time.monotonic() + 30, cron_jobs=True)
    back = {v: k for k, v in local.items()}
    swap = lambda p: back.get(p, p)
    value = {**report, 'scope': [swap(p) for p in report['scope']],
             'missing_roots': [swap(p) for p in report['missing_roots']],
             'entries': [{**r, 'path': swap(r['path'])} for r in report['entries']]}
    if 'autofs_dpkg' in report:
        data = report['autofs_dpkg']
        search = data['search'] and {k: (relocate(v, local) if isinstance(v, str) else v) for k, v in data['search'].items()}
        value['autofs_dpkg'] = {**data, 'search': search, 'files': [{**f, 'path': swap(f['path'])} for f in data['files']]}
    return local, calls, report, value


def test_agent_reports_dpkg_evidence_with_md5_of_the_hashed_bytes(tmp_path, monkeypatch):
    local, calls, report, value = walk(tmp_path, monkeypatch)
    data = report['autofs_dpkg']
    expected = sorted((local[MASTER], local[CONF], local[ENV]))
    assert data['error'] is None and data['packages'] is None
    assert data['files'] == [{'path': p, 'md5': hashlib.md5(open(p, 'rb').read()).hexdigest()} for p in expected]
    assert len(calls) == 1 and calls[0][0] == ['dpkg-query', '-S', '--', *expected]
    kw = calls[0][1]
    assert kw['allowed_codes'] == (0, 1) and kw['limit'] == agent.REQUEST_KEY_DPKG_OUTPUT and kw['timeout'] <= 10
    assert 'lvm_dpkg' not in report and 'request_key_dpkg' not in report
    prov = view(value)['provenance']
    assert prov['state'] == 'evaluated'
    assert {p: r['provenance'] for p, r in prov['records'].items()} == {MASTER: 'custom', CONF: 'unverifiable',
                                                                        ENV: 'unverifiable'}
    assert '/srv' in prov['review']['entries']


def test_agent_queries_the_owner_when_one_is_reported(tmp_path, monkeypatch):
    def bounded(args):
        if args[1] == '-S':
            return (f'autofs: {args[3]}\n', ''.join(NO_PATH.format(p) for p in args[4:]), 1)
        return ('autofs\t5.1.9-1ubuntu4.1\n', '', 0)
    _, calls, report, _ = walk(tmp_path, monkeypatch, bounded)
    assert calls[1][0] == ['dpkg-query', '-W', agent.REQUEST_KEY_DPKG_FORMAT, '--', 'autofs']
    assert report['autofs_dpkg']['packages'] == {'stdout': 'autofs\t5.1.9-1ubuntu4.1\n', 'returncode': 0}


def test_agent_never_queries_the_rpm_environment_file(tmp_path, monkeypatch):
    local, calls, report, value = walk(tmp_path, monkeypatch, rpm_env=True)
    assert local[RPM_ENV] not in calls[0][0] and local[RPM_ENV] not in [f['path'] for f in report['autofs_dpkg']['files']]
    assert any(e['path'] == RPM_ENV and 'autofs_config' in e for e in value['entries'])
    persistence.validate(value)


def test_agent_queries_only_present_files(tmp_path, monkeypatch):
    local, calls, report, value = walk(tmp_path, monkeypatch, conf=False)
    assert calls[0][0] == ['dpkg-query', '-S', '--', *sorted((local[MASTER], local[ENV]))]
    persistence.validate(value)


@pytest.mark.parametrize('error', [RuntimeError('exit 2'), TimeoutError('slow'), FileNotFoundError('dpkg-query'),
                                   subprocess.TimeoutExpired(['dpkg-query'], 1)])
def test_agent_reports_a_failed_query_without_output(tmp_path, monkeypatch, error):
    def bounded(args):
        raise error
    _, _, report, value = walk(tmp_path, monkeypatch, bounded)
    data = report['autofs_dpkg']
    assert (data['error'], data['search'], data['packages']) == ('query_failed', None, None)
    assert report['state'] == 'collected'
    persistence.validate(value)


def test_agent_does_not_query_dpkg_on_rpm_hosts(tmp_path, monkeypatch):
    _, calls, report, _ = walk(tmp_path, monkeypatch, rpm=True)
    assert calls == [] and 'autofs_dpkg' not in report


def test_evidence_is_not_part_of_baseline_comparison():
    before = inventory()
    after = copy.deepcopy(before)
    after['autofs_dpkg']['files'][0]['md5'] = 'f' * 32
    assert persistence.compare(before, after)['changes'] == []
