"""lighttpd configuration package provenance from agent dpkg-query evidence (#1603 increment 6).

On dpkg hosts the agent runs ``dpkg-query -S`` for every /etc/lighttpd file it reduced and ``dpkg-query -W`` for
their owners. It reports the raw output with an md5 of the bytes it hashed. The controller checks the shape
strictly. The Startup Files lighttpd view classifies each file with app/lighttpd_provenance and names the
defining file and its class for every command, following conf-enabled symlinks to the file they name. The
result is never verified_default, never a safety verdict and never a response authorization.

The digests and dpkg-query output were captured natively on Ubuntu 24.04 (dpkg 1.22.6) with lighttpd
1.4.74-1ubuntu3, lighttpd-mod-openssl and lighttpd-mod-deflate installed. After ``lighty-enable-mod fastcgi
fastcgi-php``, an edit of the php-cgi ``bin-path`` and a new ``conf-available/99-custom.conf``, the native
inventory gave 24 unverifiable files, one modified file and one custom file. The commands were attributed
through conf-enabled as below.
"""
from __future__ import annotations

import copy
import hashlib
import subprocess
import time

import pytest

from app import lighttpd_provenance as lp
from app import persistence, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

from tests.test_lighttpd_commands import PHP

CONF = '/etc/lighttpd/lighttpd.conf'
SSL = '/etc/lighttpd/conf-available/10-ssl.conf'
FCGI = '/etc/lighttpd/conf-available/15-fastcgi-php.conf'
FCGI_LINK = '/etc/lighttpd/conf-enabled/15-fastcgi-php.conf'
CUSTOM = '/etc/lighttpd/conf-available/99-custom.conf'
CUSTOM_LINK = '/etc/lighttpd/conf-enabled/99-custom.conf'

# Native md5 values: the packaged conffile digests, the edited 15-fastcgi-php.conf and the new custom file.
MD5 = {CONF: 'e6d610336c8fba0a7c5e6fb725b8e998', SSL: '235876cd121902cf5f705b2fd7e5bea9',
       FCGI: '455941d4c5672c894edeacc8f7de8369', CUSTOM: 'c1464e866432affdfe8f0188cd1d08e5'}
EDITED_FCGI_MD5 = 'd2eae5da5785f48d41cd7c5814fdbec4'

SEARCH = {'stdout': f'lighttpd-mod-openssl: {SSL}\nlighttpd: {FCGI}\nlighttpd: {CONF}\n',
          'stderr': f'dpkg-query: no path found matching pattern {CUSTOM}\n', 'returncode': 1}
SEARCH_OWNED = {'stdout': f'lighttpd-mod-openssl: {SSL}\nlighttpd: {FCGI}\nlighttpd: {CONF}\n', 'stderr': '', 'returncode': 0}
PACKAGES = {'stdout': ('lighttpd\t1.4.74-1ubuntu3\n'
                       ' /etc/cron.daily/lighttpd 19efc590c45a0b1ebdd2b9757874e4fa\n'
                       ' /etc/init.d/lighttpd e3d7ea3470fedca43ea0b4225476a3b0\n'
                       ' /etc/lighttpd/conf-available/15-fastcgi-php-fpm.conf 68331130d8f3ebd05c8d6ffc050fea86\n'
                       f' {FCGI} 455941d4c5672c894edeacc8f7de8369\n'
                       f' {CONF} e6d610336c8fba0a7c5e6fb725b8e998\n'
                       ' /etc/logrotate.d/lighttpd 877d9400f84d19ee51af273f5e110b9d\n'
                       'lighttpd-mod-openssl\t1.4.74-1ubuntu3\n'
                       f' {SSL} 235876cd121902cf5f705b2fd7e5bea9\n'),
            'returncode': 0}

MAIN_TEXT = 'server.username = "www-data"\ninclude "conf-enabled/*.conf"\n'
SSL_TEXT = 'server.modules += ( "mod_openssl" )\n'
CUSTOM_TEXT = 'accesslog.filename = "|/usr/local/bin/logship"\n'
EDITED_PHP = PHP.replace('/usr/bin/php-cgi', '/opt/app/php-cgi')


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def row(path, text):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': sha(text), 'lighttpd': agent.parse_lighttpd(text.encode())}


def link(path, target):
    return {'path': path, 'kind': 'symlink', 'uid': 0, 'gid': 0, 'mode': 0o777, 'size': len(target), 'mtime_ns': 1, 'target': target}


@pytest.fixture(autouse=True)
def fixed_nss(monkeypatch):
    import grp
    import pwd
    monkeypatch.setattr(pwd, 'getpwnam', lambda name: pwd.struct_passwd((name, 'x', 33, 33, '', '/', '/bin/false')))
    monkeypatch.setattr(grp, 'getgrnam', lambda name: grp.struct_group((name, 'x', 33, [])))


def inventory(dpkg=None, php=PHP, custom=True):
    texts = {CONF: MAIN_TEXT, SSL: SSL_TEXT, FCGI: php}
    links = [link(FCGI_LINK, '../conf-available/15-fastcgi-php.conf')]
    if custom:
        texts[CUSTOM] = CUSTOM_TEXT
        links.append(link(CUSTOM_LINK, '../conf-available/99-custom.conf'))
    value = {'scope': ['/etc/lighttpd'], 'state': 'collected', 'entries': [row(p, t) for p, t in texts.items()] + links,
             'gaps': [], 'skipped': 0, 'missing_roots': []}
    if dpkg is not None:
        value['lighttpd_dpkg'] = dpkg
    return value


def evidence(search=SEARCH, packages=PACKAGES, md5=None, custom=True):
    digests = dict(MD5, **(md5 or {}))
    if not custom:
        digests.pop(CUSTOM)
    return {'files': [{'path': p, 'md5': digests[p]} for p in sorted(digests)],
            'search': dict(search), 'packages': None if packages is None else dict(packages), 'error': None}


def view_of(value):
    persistence.validate(value)
    return si.lighttpd_view(value)


def files_for(value):
    sha256 = {e['path']: e['sha256'] for e in value['entries'] if 'lighttpd' in e}
    return [{'path': f['path'], 'sha256': sha256[f['path']], 'md5': f['md5']} for f in value['lighttpd_dpkg']['files']]


# Pure contract.

@pytest.mark.parametrize('path,accepted', [
    (CONF, True), (SSL, True), (CUSTOM_LINK, True), ('/etc/lighttpd/conf.d/fastcgi.conf', True), ('/etc/lighttpd/x/y/z.conf', True),
    ('/etc/lighttpd/lighttpd.conf.bak', False), ('/etc/lighttpd/../passwd.conf', False), ('/etc/lighttpd//a.conf', False),
    ('/etc/lighttpd/.conf', False), ('/etc/lighttpdx/a.conf', False), ('/usr/share/lighttpd/a.conf', False),
    ('/etc/lighttpd/a\n.conf', False), ('/etc/lighttpd/' + 'a' * 4096 + '.conf', False), (None, False)])
def test_only_reduced_lighttpd_paths_are_accepted(path, accepted):
    assert lp.lighttpd_path(path) is accepted


def test_native_stock_files_are_unverifiable_and_a_custom_file_is_custom():
    value = inventory(evidence())
    result = lp.evaluate(files_for(value), SEARCH, PACKAGES)
    records = {r['path']: (r['provenance'], r['basis'], r['lighttpd_file']) for r in result['records']}
    assert records == {CONF: ('unverifiable', 'package_db_digest_match', 'main'),
                       SSL: ('unverifiable', 'package_db_digest_match', 'conf_available'),
                       FCGI: ('unverifiable', 'package_db_digest_match', 'conf_available'),
                       CUSTOM: ('custom', 'no_owning_package', 'conf_available')}
    assert result['complete'] is True
    assert all(r['provenance'] != 'verified_default' for r in result['records'])
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False


def test_paths_outside_the_contract_are_refused():
    files = [{'path': '/etc/passwd', 'sha256': 'a' * 64, 'md5': 'b' * 32}]
    result = lp.evaluate(files, SEARCH, PACKAGES)
    assert result['records'] == [] and result['complete'] is False and result['gaps'][0]['code'] == 'malformed_files'


def test_command_origins_follow_links_and_fail_closed_without_a_record():
    provenance = lp.evaluate([{'path': CONF, 'sha256': 'a' * 64, 'md5': MD5[CONF]}],
                             {'stdout': f'lighttpd: {CONF}\n', 'stderr': '', 'returncode': 0},
                             {'stdout': f'lighttpd\t1.4.74-1ubuntu3\n {CONF} {MD5[CONF]}\n', 'returncode': 0})
    commands = [{'kind': 'include_shell', 'source': CONF, 'line': 3},
                {'kind': 'fastcgi', 'source': FCGI_LINK, 'line': 7}]
    origins = lp.command_origins(commands, provenance, {FCGI_LINK: FCGI})
    assert [(c['defined_in'], c['file_provenance']) for c in origins['commands']] == [
        (CONF, 'unverifiable'), (FCGI, 'unknown')]
    assert origins['review'] == [0, 1] and origins['complete'] is False
    assert origins['gaps'][0]['code'] == 'command_file_unclassified'
    assert lp.command_origins(None, provenance)['gaps'][0]['code'] == 'malformed_commands'
    assert lp.command_origins([{'line': 1}], provenance)['gaps'][0]['code'] == 'malformed_commands'
    assert lp.command_origins([], {'schema': 'other'})['gaps'][0]['code'] == 'malformed_provenance'
    assert lp.command_origins([], provenance)['complete'] is True


# Agent collection.

def walk(tmp_path, monkeypatch, bounded=None, rpm=False):
    root = tmp_path / 'lighttpd'
    (root / 'conf-available').mkdir(parents=True)
    (root / 'conf-enabled').mkdir()
    (root / 'lighttpd.conf').write_text(MAIN_TEXT)
    (root / 'conf-available' / '15-fastcgi-php.conf').write_text(PHP)
    (root / 'conf-enabled' / '15-fastcgi-php.conf').symlink_to('../conf-available/15-fastcgi-php.conf')
    (root / 'server.pem').write_text('-----BEGIN CERTIFICATE-----\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'LIGHTTPD_DIR', str(root))
    bridge = agent._bridge()
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: rpm)
    calls = []

    def fake(args, **kwargs):
        calls.append((list(args), kwargs))
        return bounded(args) if bounded else ('', '', 1)
    monkeypatch.setattr(bridge, 'bounded', fake)
    return root, calls, agent.persistence_inventory(time.monotonic() + 30, cron_jobs=True)


def as_etc(report, root):
    value = eval(repr(report).replace(str(root), '/etc/lighttpd'))  # noqa: S307 - repr of plain literals produced by the agent
    value['scope'] = ['/etc/lighttpd']
    return value


def test_agent_reports_dpkg_evidence_for_every_reduced_file_with_md5_of_the_hashed_bytes(tmp_path, monkeypatch):
    def bounded(args):
        if args[1] == '-S':
            return (''.join(f'lighttpd: {p}\n' for p in args[3:]), '', 0)
        return ('lighttpd\t1.4.74-1ubuntu3\n', '', 0)
    root, calls, report = walk(tmp_path, monkeypatch, bounded)
    paths = sorted(str(root / n) for n in ('conf-available/15-fastcgi-php.conf', 'lighttpd.conf'))
    data = report['lighttpd_dpkg']
    assert data['error'] is None
    # Only reduced regular files: not the symlink in conf-enabled, not the certificate.
    assert data['files'] == [{'path': p, 'md5': hashlib.md5(open(p, 'rb').read()).hexdigest()} for p in paths]
    assert calls[0][0] == ['dpkg-query', '-S', '--', *paths]
    assert calls[1][0] == ['dpkg-query', '-W', agent.REQUEST_KEY_DPKG_FORMAT, '--', 'lighttpd']
    assert all(kw['allowed_codes'] == (0, 1) and kw['limit'] == agent.REQUEST_KEY_DPKG_OUTPUT and kw['timeout'] <= 10
               for _, kw in calls)
    assert 'lvm_dpkg' not in report and 'request_key_dpkg' not in report
    value = as_etc(report, root)
    persistence.validate(value)
    provenance = si.lighttpd_view(value)['provenance']
    assert provenance['state'] == 'evaluated'
    # The fake -W output names no conffile, so the owned files are classified by ownership only.
    assert {(r['provenance'], r['basis']) for r in provenance['records'].values()} == {('unverifiable', 'package_owned')}
    assert all(r['gaps'][0]['code'] == 'not_a_conffile' for r in provenance['records'].values())


def test_agent_skips_the_owner_query_when_nothing_is_owned(tmp_path, monkeypatch):
    def bounded(args):
        return ('', ''.join(f'dpkg-query: no path found matching pattern {p}\n' for p in args[3:]), 1)
    root, calls, report = walk(tmp_path, monkeypatch, bounded)
    assert len(calls) == 1 and report['lighttpd_dpkg']['packages'] is None
    value = as_etc(report, root)
    view = view_of(value)
    assert {r['provenance'] for r in view['provenance']['records'].values()} == {'custom'}
    fastcgi = next(c for c in view['provenance']['commands'] if c['kind'] == 'fastcgi')
    assert (fastcgi['source'], fastcgi['defined_in'], fastcgi['file_provenance']) == (FCGI_LINK, FCGI, 'custom')


@pytest.mark.parametrize('error', [RuntimeError('exit 2'), TimeoutError('slow'), FileNotFoundError('dpkg-query'),
                                   subprocess.TimeoutExpired(['dpkg-query'], 1)])
def test_agent_reports_a_failed_query_without_output(tmp_path, monkeypatch, error):
    def bounded(args):
        raise error
    root, _, report = walk(tmp_path, monkeypatch, bounded)
    data = report['lighttpd_dpkg']
    assert (data['error'], data['search'], data['packages']) == ('query_failed', None, None)
    assert report['state'] == 'collected'
    persistence.validate(as_etc(report, root))


def test_agent_does_not_query_dpkg_on_rpm_hosts(tmp_path, monkeypatch):
    _, calls, report = walk(tmp_path, monkeypatch, rpm=True)
    assert len(calls)==1 and calls[0][0][:3]==['rpm','--noplugins','-q']
    assert calls[0][0][-2:]==['--','lighttpd']
    assert 'lighttpd_dpkg' not in report and report['lighttpd_rpm'] is None


def test_agent_refuses_more_files_than_the_contract_accepts(monkeypatch):
    monkeypatch.setattr(agent._bridge(), 'bounded', lambda *a, **k: pytest.fail('must not run'))
    digests = {f'/etc/lighttpd/conf.d/{i:03}.conf': '0' * 32 for i in range(agent.LIGHTTPD_DPKG_FILES + 1)}
    data = agent.dpkg_evidence(digests, time.monotonic() + 30, agent.LIGHTTPD_DPKG_FILES)
    assert (data['error'], data['search'], data['packages']) == ('too_many_files', None, None)


def test_agent_and_controller_limits_match_the_contract():
    assert agent.LIGHTTPD_DPKG_FILES == persistence.LIGHTTPD_DPKG_FILES == lp.MAX_FILES


# Controller validation.

BAD = [
    lambda v: v.update(lighttpd_dpkg=None),
    lambda v: v['lighttpd_dpkg'].update(extra=1),
    lambda v: v['lighttpd_dpkg'].update(files=[]),
    lambda v: v['lighttpd_dpkg']['files'].pop(),
    lambda v: v['lighttpd_dpkg']['files'].append(dict(v['lighttpd_dpkg']['files'][0])),
    lambda v: v['lighttpd_dpkg']['files'].append({'path': FCGI_LINK, 'md5': '0' * 32}),
    lambda v: v['lighttpd_dpkg']['files'][0].update(md5='A' * 32),
    lambda v: v['lighttpd_dpkg']['files'][0].update(sha256='a' * 64),
    lambda v: v['lighttpd_dpkg'].update(error='timeout'),
    lambda v: v['lighttpd_dpkg'].update(error='query_failed'),
    lambda v: v['lighttpd_dpkg'].update(error='too_many_files', search=None, packages=None),
    lambda v: v['lighttpd_dpkg'].update(search=None),
    lambda v: v['lighttpd_dpkg']['search'].update(returncode=2),
    lambda v: v['lighttpd_dpkg']['search'].update(returncode=False),
    lambda v: v['lighttpd_dpkg']['search'].update(stdout='x\x00'),
    lambda v: v['lighttpd_dpkg']['search'].update(stderr='x' * (256 * 1024 + 1)),
    lambda v: v['lighttpd_dpkg']['packages'].update(stderr=''),
    lambda v: v['lighttpd_dpkg']['packages'].update(returncode=-1),
    # Evidence must name exactly the files the agent reduced.
    lambda v: v['entries'][1].pop('lighttpd'),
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
    after['lighttpd_dpkg']['files'][0]['md5'] = 'f' * 32
    assert persistence.compare(before, after)['changes'] == []


# Startup Files evaluation.

def test_stock_backend_is_attributed_through_conf_enabled_to_an_unverifiable_file():
    view = view_of(inventory(evidence(search=SEARCH_OWNED, custom=False), custom=False))
    provenance = view['provenance']
    assert provenance['state'] == 'evaluated' and provenance['complete'] is True
    assert [(c['kind'], c['source'], c['defined_in'], c['file_provenance'], c['file_basis']) for c in provenance['commands']] == [
        ('fastcgi', FCGI_LINK, FCGI, 'unverifiable', 'package_db_digest_match')]
    # unverifiable is never a clean bill: the target's own database supplied the digest.
    assert provenance['review'] == [0]
    assert provenance['records'][SSL]['provenance'] == 'unverifiable'
    assert provenance['safety'] == 'not_assessed' and provenance['authorizes_response'] is False


def test_an_edited_backend_file_is_modified_and_a_custom_logger_file_is_custom():
    view = view_of(inventory(evidence(md5={FCGI: EDITED_FCGI_MD5}), php=EDITED_PHP))
    provenance = view['provenance']
    rows = {c['command']: (c['source'], c['account']) for c in view['commands']}
    assert rows == {'/opt/app/php-cgi': (FCGI_LINK, 'www-data'), '/usr/local/bin/logship': (CUSTOM_LINK, 'www-data')}
    origins = {(c['kind'], c['defined_in']): (c['file_provenance'], c['file_basis']) for c in provenance['commands']}
    assert origins == {('fastcgi', FCGI): ('modified', 'package_db_digest_differs'),
                       ('piped_logger', CUSTOM): ('custom', 'no_owning_package')}
    assert sorted(provenance['review']) == [0, 1] and provenance['complete'] is True
    assert provenance['records'][CONF]['lighttpd_file'] == 'main'


def test_a_diverted_file_fails_closed():
    diverted = {**SEARCH, 'stdout': f'local diversion from: {FCGI}\nlocal diversion to: {FCGI}.distrib\n' + SEARCH['stdout']}
    provenance = view_of(inventory(evidence(search=diverted)))['provenance']
    assert provenance['records'][FCGI]['provenance'] == 'unknown' and provenance['records'][FCGI]['gaps']
    fastcgi = next(c for c in provenance['commands'] if c['kind'] == 'fastcgi')
    assert fastcgi['file_provenance'] == 'unknown' and provenance['complete'] is False


def test_an_incomplete_collection_attributes_a_command_to_its_own_path():
    value = inventory(evidence())
    value['state'] = 'incomplete'
    value['gaps'] = ['/etc/lighttpd/x: PermissionError']
    value['skipped'] = 1
    view = view_of(value)
    # conf-enabled is not observed without a complete collection, so nothing it enables is attributed.
    assert view['provenance']['commands'] == [] and view['provenance']['state'] == 'evaluated'


@pytest.mark.parametrize('dpkg,state,code', [
    (None, 'not_reported', 'provenance_not_reported'),
    ({'files': [{'path': p, 'md5': MD5[p]} for p in sorted(MD5)], 'search': None, 'packages': None,
      'error': 'query_failed'}, 'query_failed', 'query_failed')])
def test_missing_evidence_is_a_gap_and_leaves_the_command_view_unchanged(dpkg, state, code):
    view = view_of(inventory(dpkg))
    assert (view['provenance']['state'], view['provenance']['records'], view['provenance']['complete']) == (state, {}, False)
    assert view['provenance']['gaps'][0]['code'] == code
    plain = si.lighttpd_view(inventory())
    assert {k: v for k, v in view.items() if k != 'provenance'} == {k: v for k, v in plain.items() if k != 'provenance'}


def test_startup_files_api_shows_the_provenance_on_the_lighttpd_row(admin):
    value = inventory(evidence(md5={FCGI: EDITED_FCGI_MD5}), php=EDITED_PHP)
    persistence.validate(value)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': value}))
        s.commit()
    rows = {r['path']: r for r in admin.get('/api/hosts/one/security/startup-inventory').json()['items']}
    provenance = rows[CONF]['lighttpd']['provenance']
    assert provenance['state'] == 'evaluated'
    assert provenance['records'][FCGI]['provenance'] == 'modified'
    assert provenance['authorizes_response'] is False


def test_rpm_origins_follow_only_observed_links():
    value = inventory()
    value['lighttpd_rpm'] = {FCGI:'a'*64,CONF:sha(MAIN_TEXT)}
    result = view_of(value)['provenance']
    assert result['records'][CONF]['basis']=='rpm_local_match'
    assert result['records'][CUSTOM]['provenance']=='unknown'
    command = next(c for c in result['commands'] if c['source']==FCGI_LINK)
    assert command['defined_in']==FCGI and command['file_basis']=='rpm_local_mismatch'
    for bad in ({FCGI_LINK:'a'*64},{CONF:'private'}, {'/etc/shadow':None}):
        with pytest.raises(ValueError):
            persistence.validate({**value,'lighttpd_rpm':bad})
    with pytest.raises(ValueError):
        persistence.validate({**value,'lighttpd_dpkg':evidence()})


def test_explicit_lighttpd_review_uses_only_categories(admin):
    import time
    from app import startup_ai
    from app.db import Host, Session
    from app.incidents import Inspection
    value = inventory(evidence())
    with Session() as session:
        session.add(Host(id='light',name='light',address='192.0.2.1',fingerprint='test'))
        session.add(Inspection(id='light-report',host_id='light',created=time.time()-1,report={'persistence':value}))
        session.commit()
        plan = startup_ai.file_review(session,'light',value)
    items = {row['path']:row for row in plan['items']}
    assert items[CUSTOM]['package_origin']['provenance']=='custom'
    assert items[CUSTOM]['lighttpd_commands'][0]['kind']=='piped_logger'
    assert 'logship' not in repr(plan) and 'php-cgi' not in repr(plan)
