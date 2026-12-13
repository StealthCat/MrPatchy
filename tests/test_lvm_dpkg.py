"""LVM cascade package provenance from agent dpkg-query evidence (#1599 increment 7).

On dpkg hosts the agent runs ``dpkg-query -S`` for every LVM cascade file it reduced (lvm.conf,
lvmlocal.conf and host-tag lvm_<tag>.conf) and ``dpkg-query -W`` for their owners, and reports the raw
output with an md5 of the bytes it hashed. The controller checks the shape strictly, and the Startup
Files LVM view classifies each file with app/lvm_provenance and names the file and class behind each
program setting. Never verified_default, never a safety verdict, never a response authorization.

The digests and dpkg-query output are the native Ubuntu 24.04 lvm2 2.03.16-3ubuntu3.2 captures from
tests/test_lvm_provenance.py.
"""
import copy
import hashlib
import subprocess
import time

import pytest

from app import persistence, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent
from tests.test_lvm_provenance import (LOCAL, MAIN, MODIFIED_LVM_CONF, MODIFIED_MAIN, PACKAGED_LVM_CONF,
                                       PACKAGED_LVMLOCAL_CONF, PACKAGES, SEARCH, SEARCH_DIVERTED, SEARCH_WITH_TAG,
                                       STOCK, TAG, TAG_FILE)

DIGESTS = {d['path']: d for d in (*STOCK, TAG_FILE)}
TAG_TEXT = 'global {\n\tthin_check_executable = "/opt/db/thin_check"\n}\n'
TAGGED_MAIN = PACKAGED_LVM_CONF + 'tags {\n\thosttags = 0\n\tdb { }\n}\n'


def row(path, text, sha256=None):
    report = agent.parse_lvm_conf(text.encode())
    report['nodename'] = 'vm'
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': sha256 or DIGESTS[path]['sha256'], 'lvm': report}


def evidence(search=SEARCH, packages=PACKAGES, digests=STOCK):
    return {'files': [{'path': d['path'], 'md5': d['md5']} for d in sorted(digests, key=lambda d: d['path'])],
            'search': dict(search), 'packages': None if packages is None else dict(packages), 'error': None}


def inventory(dpkg=None, rows=None):
    rows = rows if rows is not None else [row(MAIN, PACKAGED_LVM_CONF), row(LOCAL, PACKAGED_LVMLOCAL_CONF)]
    value = {'scope': [*persistence.LVM_FILES, '/etc/lvm'], 'state': 'collected', 'entries': rows,
             'gaps': [], 'skipped': 0, 'missing_roots': []}
    if dpkg is not None:
        value['lvm_dpkg'] = dpkg
    return value


def provenance(value):
    persistence.validate(value)
    return si.lvm_view(value)['provenance']


def origin(view, setting):
    return next(s for s in view['settings'] if s['setting'] == setting)


# Agent collection.

def walk(tmp_path, monkeypatch, bounded=None, rpm=False, tag=True):
    lvm = tmp_path / 'lvm'
    lvm.mkdir()
    (lvm / 'lvm.conf').write_text(TAGGED_MAIN)
    (lvm / 'lvmlocal.conf').write_text(PACKAGED_LVMLOCAL_CONF)
    if tag:
        (lvm / 'lvm_db.conf').write_text(TAG_TEXT)
    files = (str(lvm / 'lvm.conf'), str(lvm / 'lvmlocal.conf'))
    monkeypatch.setattr(agent, 'LVM_TAG_ROOT', str(lvm))
    monkeypatch.setattr(agent, 'LVM_FILES', files)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', files)
    monkeypatch.setattr(agent, 'NESTED_PERSISTENCE_FILES', files)
    bridge = agent._bridge()
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: rpm)
    calls = []

    def fake(args, **kwargs):
        calls.append((list(args), kwargs))
        return bounded(args) if bounded else ('', '', 1)
    monkeypatch.setattr(bridge, 'bounded', fake)
    return lvm, calls, agent.persistence_inventory(time.monotonic() + 30, cron_jobs=True)


def as_etc(report, lvm):
    swap = lambda p: '/etc/lvm' + p[len(str(lvm)):] if p == str(lvm) or p.startswith(str(lvm) + '/') else p
    value = {**report, 'scope': [swap(p) for p in report['scope']], 'missing_roots': [swap(p) for p in report['missing_roots']],
             'entries': [{**r, 'path': swap(r['path'])} for r in report['entries']]}
    if 'lvm_dpkg' in report:
        data = report['lvm_dpkg']
        search = data['search'] and {k: v.replace(str(lvm), '/etc/lvm') if isinstance(v, str) else v for k, v in data['search'].items()}
        value['lvm_dpkg'] = {**data, 'search': search, 'files': [{**f, 'path': swap(f['path'])} for f in data['files']]}
    return value


def test_agent_reports_dpkg_evidence_for_every_cascade_file_with_md5_of_the_hashed_bytes(tmp_path, monkeypatch):
    def bounded(args):
        if args[1] == '-S':
            return (f'lvm2: {args[3]}\nlvm2: {args[4]}\n', f'dpkg-query: no path found matching pattern {args[5]}\n', 1)
        return ('lvm2\t2.03.16-3ubuntu3.2\n', '', 0)
    lvm, calls, report = walk(tmp_path, monkeypatch, bounded)
    paths = sorted(str(lvm / n) for n in ('lvm.conf', 'lvm_db.conf', 'lvmlocal.conf'))
    data = report['lvm_dpkg']
    assert data['error'] is None
    assert data['files'] == [{'path': p, 'md5': hashlib.md5(open(p, 'rb').read()).hexdigest()} for p in paths]
    assert calls[0][0] == ['dpkg-query', '-S', '--', *paths]
    assert calls[1][0] == ['dpkg-query', '-W', agent.REQUEST_KEY_DPKG_FORMAT, '--', 'lvm2']
    assert all(kw['allowed_codes'] == (0, 1) and kw['limit'] == agent.REQUEST_KEY_DPKG_OUTPUT and kw['timeout'] <= 10
               for _, kw in calls)
    assert data['packages'] == {'stdout': 'lvm2\t2.03.16-3ubuntu3.2\n', 'returncode': 0}
    assert 'request_key_dpkg' not in report
    persistence.validate(as_etc(report, lvm))


def test_agent_skips_the_owner_query_when_nothing_is_owned(tmp_path, monkeypatch):
    def bounded(args):
        return ('', ''.join(f'dpkg-query: no path found matching pattern {p}\n' for p in args[3:]), 1)
    lvm, calls, report = walk(tmp_path, monkeypatch, bounded)
    assert len(calls) == 1 and report['lvm_dpkg']['packages'] is None
    value = as_etc(report, lvm)
    persistence.validate(value)
    view = si.lvm_view(value)['provenance']
    assert view['state'] == 'evaluated'
    assert {r['provenance'] for r in view['records'].values()} == {'custom'}


@pytest.mark.parametrize('error', [RuntimeError('exit 2'), TimeoutError('slow'), FileNotFoundError('dpkg-query'),
                                   subprocess.TimeoutExpired(['dpkg-query'], 1)])
def test_agent_reports_a_failed_query_without_output(tmp_path, monkeypatch, error):
    def bounded(args):
        raise error
    lvm, _, report = walk(tmp_path, monkeypatch, bounded)
    data = report['lvm_dpkg']
    assert (data['error'], data['search'], data['packages']) == ('query_failed', None, None)
    assert report['state'] == 'collected'
    persistence.validate(as_etc(report, lvm))


def test_agent_does_not_query_dpkg_on_rpm_hosts(tmp_path, monkeypatch):
    _, calls, report = walk(tmp_path, monkeypatch, rpm=True)
    assert calls and all(args[:3]==['rpm','--noplugins','-qf'] for args,_ in calls)
    assert 'lvm_dpkg' not in report and report['lvm_rpm']['error']=='query_failed'


def test_agent_refuses_more_files_than_the_contract_accepts(monkeypatch):
    monkeypatch.setattr(agent._bridge(), 'bounded', lambda *a, **k: pytest.fail('must not run'))
    digests = {f'/etc/lvm/lvm_t{i:02}.conf': '0' * 32 for i in range(agent.LVM_DPKG_FILES + 1)}
    data = agent.dpkg_evidence(digests, time.monotonic() + 30, agent.LVM_DPKG_FILES)
    assert (data['error'], data['search'], data['packages']) == ('too_many_files', None, None)


def test_agent_and_controller_limits_match_the_contract():
    from app import lvm_provenance
    assert agent.LVM_DPKG_FILES == persistence.LVM_DPKG_FILES == lvm_provenance.MAX_FILES


# Controller validation.

BAD = [
    lambda v: v.update(lvm_dpkg=None),
    lambda v: v['lvm_dpkg'].update(extra=1),
    lambda v: v['lvm_dpkg'].update(files=[]),
    lambda v: v['lvm_dpkg']['files'].pop(),
    lambda v: v['lvm_dpkg']['files'].append(dict(v['lvm_dpkg']['files'][0])),
    lambda v: v['lvm_dpkg']['files'].append({'path': TAG, 'md5': TAG_FILE['md5']}),
    lambda v: v['lvm_dpkg']['files'][0].update(md5='A' * 32),
    lambda v: v['lvm_dpkg']['files'][0].update(sha256='a' * 64),
    lambda v: v['lvm_dpkg'].update(error='timeout'),
    lambda v: v['lvm_dpkg'].update(error='query_failed'),
    lambda v: v['lvm_dpkg'].update(error='too_many_files', search=None, packages=None),
    lambda v: v['lvm_dpkg'].update(search=None),
    lambda v: v['lvm_dpkg']['search'].update(returncode=2),
    lambda v: v['lvm_dpkg']['search'].update(returncode=False),
    lambda v: v['lvm_dpkg']['search'].update(stdout='x\x00'),
    lambda v: v['lvm_dpkg']['search'].update(stderr='x' * (256 * 1024 + 1)),
    lambda v: v['lvm_dpkg']['packages'].update(stderr=''),
    lambda v: v['lvm_dpkg']['packages'].update(returncode=-1),
    # Evidence must name exactly the files the agent reduced: not request-key files, not an unparsed row.
    lambda v: v['entries'][1].pop('lvm'),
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
    after['lvm_dpkg']['files'][0]['md5'] = 'f' * 32
    assert persistence.compare(before, after)['changes'] == []


# Startup Files evaluation.

def test_stock_files_are_unverifiable_and_settings_come_from_build_defaults():
    view = provenance(inventory(evidence()))
    assert view['state'] == 'evaluated' and view['complete'] is True
    assert {p: (r['provenance'], r['basis'], r['lvm_file']) for p, r in view['records'].items()} == {
        MAIN: ('unverifiable', 'package_db_digest_match', 'main'),
        LOCAL: ('unverifiable', 'package_db_digest_match', 'local')}
    thin = origin(view, 'global/thin_check_executable')
    assert (thin['value_source'], thin['file_provenance']) == ('build_default', 'not_configured')
    assert view['review'] == []
    assert view['safety'] == 'not_assessed' and view['authorizes_response'] is False


def test_an_edited_lvm_conf_is_modified_and_its_program_setting_is_listed_for_review():
    rows = [row(MAIN, MODIFIED_LVM_CONF, MODIFIED_MAIN['sha256']), row(LOCAL, PACKAGED_LVMLOCAL_CONF)]
    view = provenance(inventory(evidence(digests=[MODIFIED_MAIN, STOCK[1]]), rows))
    assert (view['records'][MAIN]['provenance'], view['records'][MAIN]['basis']) == ('modified', 'package_db_digest_differs')
    thin = origin(view, 'global/thin_check_executable')
    assert (thin['configured_in'], thin['file_provenance']) == (MAIN, 'modified')
    assert 'global/thin_check_executable' in view['review']
    assert all(r['provenance'] != 'verified_default' for r in view['records'].values())


def test_an_unowned_host_tag_file_is_custom_and_names_the_setting_it_sets():
    rows = [row(MAIN, TAGGED_MAIN, STOCK[0]['sha256']), row(LOCAL, PACKAGED_LVMLOCAL_CONF), row(TAG, TAG_TEXT)]
    view = provenance(inventory(evidence(search=SEARCH_WITH_TAG, digests=[*STOCK, TAG_FILE]), rows))
    assert (view['records'][TAG]['provenance'], view['records'][TAG]['lvm_file']) == ('custom', 'host_tag')
    thin = origin(view, 'global/thin_check_executable')
    assert (thin['configured_in'], thin['file_provenance']) == (TAG, 'custom')
    assert view['review'] == ['global/thin_check_executable']


def test_a_diverted_file_fails_closed():
    view = provenance(inventory(evidence(search=SEARCH_DIVERTED)))
    assert view['records'][LOCAL]['provenance'] == 'unknown'
    assert view['complete'] is False and view['records'][LOCAL]['gaps']


@pytest.mark.parametrize('dpkg,state,code', [
    (None, 'not_reported', 'provenance_not_reported'),
    ({'files': [{'path': d['path'], 'md5': d['md5']} for d in STOCK], 'search': None, 'packages': None,
      'error': 'query_failed'}, 'query_failed', 'query_failed')])
def test_missing_evidence_is_a_gap(dpkg, state, code):
    view = provenance(inventory(dpkg))
    assert (view['state'], view['records'], view['complete']) == (state, {}, False)
    assert view['gaps'][0]['code'] == code
    # The LVM program view itself is unaffected by missing provenance.
    assert si.lvm_view(inventory(dpkg))['complete'] is True


def test_startup_files_api_shows_the_provenance_on_the_lvm_row(admin):
    value = inventory(evidence())
    persistence.validate(value)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': value}))
        s.commit()
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    view = rows[MAIN]['lvm']['provenance']
    assert view['state'] == 'evaluated'
    assert view['records'][MAIN]['provenance'] == 'unverifiable'
    assert view['authorizes_response'] is False


def lvm_rows(admin, value, host='one'):
    persistence.validate(value)
    with Session() as s:
        s.add(Host(id=host, name=host, address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id=host + '-new', host_id=host, created=time.time() - 1, report={'persistence': value}))
        s.commit()
    return {r['path']: r for r in admin.get(f'/api/hosts/{host}/security/startup-inventory').json()['items']}


def test_every_lvm_row_carries_its_own_file_provenance(admin):
    # #1599 increment 8: the Origin line of each cascade file's row, including host-tag files, which
    # do not carry the LVM view themselves.
    rows = [row(MAIN, TAGGED_MAIN, STOCK[0]['sha256']), row(LOCAL, PACKAGED_LVMLOCAL_CONF), row(TAG, TAG_TEXT)]
    items = lvm_rows(admin, inventory(evidence(search=SEARCH_WITH_TAG, digests=[*STOCK, TAG_FILE]), rows))
    assert items[TAG]['lvm_origin'] == {'state': 'evaluated', 'provenance': 'custom', 'basis': 'no_owning_package',
                                        'verification': 'none'}
    assert items[LOCAL]['lvm_origin'] == {'state': 'evaluated', 'provenance': 'unverifiable',
                                          'basis': 'package_db_digest_match', 'verification': 'unauthenticated'}
    assert items[MAIN]['lvm_origin']['provenance'] == 'unverifiable'
    # Only lvm.conf carries the whole view; the other rows reuse it rather than repeating it.
    assert 'lvm' in items[MAIN] and 'lvm' not in items[LOCAL] and 'lvm' not in items[TAG]
    assert items[MAIN]['lvm']['provenance']['review'] == ['global/thin_check_executable']
    assert all(r['origin'] == 'not_assessed' for r in items.values())


@pytest.mark.parametrize('dpkg,state', [
    (None, 'not_reported'),
    ({'files': [{'path': d['path'], 'md5': d['md5']} for d in STOCK], 'search': None, 'packages': None,
      'error': 'query_failed'}, 'query_failed')])
def test_lvm_rows_without_provenance_evidence_have_no_class(admin, dpkg, state):
    items = lvm_rows(admin, inventory(dpkg))
    for path in (MAIN, LOCAL):
        assert items[path]['lvm_origin'] == {'state': state, 'provenance': None, 'basis': None, 'verification': None}


def test_a_file_without_a_provenance_record_has_no_class():
    view = provenance(inventory(evidence()))
    assert si.lvm_origin(view, TAG) == {'state': 'evaluated', 'provenance': None, 'basis': None, 'verification': None}


def test_rows_outside_the_lvm_cascade_have_no_lvm_origin(admin):
    value = inventory(evidence())
    value['entries'].append({'path': '/etc/lvm/archive', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644,
                             'size': 1, 'mtime_ns': 1, 'sha256': 'e' * 64})
    items = lvm_rows(admin, value)
    assert 'lvm_origin' not in items.get('/etc/lvm/archive', {})
