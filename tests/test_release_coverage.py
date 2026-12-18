"""Release plans account for every installed package and running service (#3200)."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import uuid

import httpx
import pytest

from app import release_coverage as coverage
from app import releases, ssh
from app.db import Session, Setting
from app.security import seal
from target import release
from tests.test_releases import inventory, ready_plan, saved

REPO = '        500 http://deb.debian.org/debian trixie/main amd64 Packages\n'
LOCAL = '        100 /var/lib/dpkg/status\n'


def package(name, version='1', conffile=None, content=b''):
    text = f'Package: {name}\nStatus: install ok installed\nArchitecture: amd64\nVersion: {version}\n'
    if conffile:
        text += 'Conffiles:\n ' + conffile + ' ' + hashlib.md5(content, usedforsecurity=False).hexdigest() + '\n'
    return text + '\n'


class FakeApt:
    """Answers the planner's APT queries from fixtures and records them."""

    def __init__(self, installed, offered, transactions, replaces=None, provides=None):
        self.installed, self.offered = installed, offered
        # The order of requested additions does not change what APT resolves.
        self.transactions = {tuple(sorted(key)): value for key, value in transactions.items()}
        self.replaces, self.provides, self.calls = replaces or {}, provides or {}, []

    def policy(self, name):
        local, remote = self.installed.get(name), self.offered.get(name)
        if local is None and remote is None:
            return ''
        text = f'{name}:\n  Installed: {local or "(none)"}\n  Candidate: {remote or local}\n  Version table:\n'
        if remote and remote != local:
            text += f'     {remote} 500\n{REPO}'
        if local:
            text += f' *** {local} {500 if remote == local else 100}\n' + (REPO if remote == local else '') + LOCAL
        return text

    def __call__(self, cfg, args):
        self.calls.append(args)
        if args[:3] == ['apt-get', '-s', 'dist-upgrade']:
            answer = self.transactions[tuple(sorted(args[3:]))]
            if isinstance(answer, Exception):
                raise answer
            return answer
        if args[:2] == ['apt-cache', 'policy']:
            return ''.join(self.policy(name) for name in args[3:])
        if args[:2] == ['apt-cache', 'pkgnames']:
            return '\n'.join(name for name in sorted(set(self.offered) | set(self.installed)) if name.startswith(args[2]))
        if args[:2] == ['apt-cache', 'rdepends']:
            return args[-1] + '\nReverse Depends:\n' + ''.join('  ' + name + '\n' for name in self.replaces.get(args[-1], []))
        if args[:2] == ['apt-cache', 'showpkg']:
            return ('Package: ' + args[-1] + '\nVersions: \n\nReverse Depends: \nDependencies: \nProvides: \nReverse Provides: \n'
                    + ''.join(name + ' 2 (= )\n' for name in self.provides.get(args[-1], [])))
        raise AssertionError('Unexpected APT query: ' + ' '.join(args))


def test_every_installed_package_gets_one_outcome():
    apt = FakeApt({'kept': '1', 'gone': '1', 'stuck': '1'}, {'kept': '1', 'stuck': '2'}, {})
    installed = {'up': '1', 'out': '1', 'kept': '1', 'gone': '1', 'stuck': '1'}
    transaction = [{'action': 'install', 'package': 'up', 'version': '2'}, {'action': 'remove', 'package': 'out', 'version': ''},
                   {'action': 'install', 'package': 'fresh', 'version': '1'}]
    policies = coverage.apt.parse_policy(''.join(apt.policy(name) for name in ('kept', 'gone', 'stuck')))
    outcomes = coverage.classify(installed, transaction, policies)
    assert outcomes == {'up': 'upgrade', 'out': 'remove', 'kept': 'unchanged', 'gone': 'unavailable', 'stuck': 'held'}
    assert coverage.summary(outcomes, transaction, installed) == {
        'upgrade': 1, 'unchanged': 1, 'remove': 1, 'unavailable': 1, 'held': 1, 'installed': 5, 'new': 1}


def test_only_purposeful_or_service_packages_need_a_successor():
    outcomes = {'manual-gone': 'unavailable', 'auto-gone': 'unavailable', 'auto-service': 'remove', 'fine': 'upgrade'}
    assert coverage.need_successor(outcomes, ['auto-gone', 'auto-service'], {'auto-service': ['a.service']}) == ['auto-service', 'manual-gone']
    # Without the automatic list, only service packages are known to matter.
    assert coverage.need_successor(outcomes, None, {'auto-service': ['a.service']}) == ['auto-service']


def test_library_packages_follow_their_programs_instead_of_getting_successors():
    status = ('Package: libavcodec60\nSection: libs\n\nPackage: libfoo-dev\nSection: universe/libdevel\n\n'
              'Package: libapache2-mod-php8.2\nSection: httpd\n\nPackage: nosection\n\n')
    library = coverage.libraries(status)
    assert library == {'libavcodec60', 'libfoo-dev'}
    outcomes = {'libavcodec60': 'unavailable', 'libfoo-dev': 'remove', 'libapache2-mod-php8.2': 'remove'}
    assert coverage.need_successor(outcomes, [], {}, library) == ['libapache2-mod-php8.2']
    # A library that ships a running service is still accounted for.
    assert coverage.need_successor(outcomes, [], {'libavcodec60': ['x.service']}, library) == ['libapache2-mod-php8.2', 'libavcodec60']


@pytest.mark.parametrize(('name', 'offered', 'expected'), [
    ('php7.4-fpm', {'php8.2-fpm': '2', 'php8.4-fpm': '2'}, ('php8.2-fpm', '7.4', '8.2')),
    ('libapache2-mod-php7.4', {'libapache2-mod-php8.2': '2', 'libapache3-mod-php7.4': '2'}, ('libapache2-mod-php8.2', '7.4', '8.2')),
    ('postgresql-13', {'postgresql-15': '2', 'postgresql-9': '2', 'postgresql-contrib': '2'}, ('postgresql-15', '13', '15')),
    ('linux-image-6.1.0-9-amd64', {'linux-image-6.12.0-1-amd64': '2'}, None),
    ('nginx', {'nginx': '2'}, None),
])
def test_versioned_successor_is_the_closest_newer_package_the_release_offers(monkeypatch, name, offered, expected):
    apt = FakeApt({name: '1', 'php9.9-fpm': '1'}, offered, {})
    monkeypatch.setattr(coverage.apt, 'run', apt)
    # php9.9-fpm is only installed locally: the new release does not offer it.
    assert coverage.versioned_successor('cfg', name, lambda names: coverage.policy('cfg', names)) == expected


def test_versioned_paths_and_units_follow_the_successor():
    successor = {'old': '7.4', 'new': '8.2'}
    assert coverage.mapped('/etc/php/7.4/fpm/pool.d/www.conf', successor) == '/etc/php/8.2/fpm/pool.d/www.conf'
    assert coverage.mapped('php7.4-fpm.service', successor) == 'php8.2-fpm.service'
    assert coverage.mapped('/etc/app/17.4/7.40.conf', successor) == '/etc/app/17.4/7.40.conf'
    assert coverage.mapped('/etc/mysql/my.cnf', {'old': '', 'new': ''}) == '/etc/mysql/my.cnf'


def test_metadata_takeover_needs_replaces_and_provides(monkeypatch):
    installed = {'mysql-server-8.0': '1', 'old-mta': '1', 'transitional': '1', 'newcore': '1'}
    apt = FakeApt(installed, {'mariadb-server': '2', 'new-mta': '2', 'newcore': '2'}, {},
                  replaces={'mysql-server-8.0': ['mariadb-server'], 'old-mta': ['new-mta'], 'transitional': ['newcore']},
                  provides={'old-mta': ['new-mta']})
    monkeypatch.setattr(coverage.apt, 'run', apt)
    outcomes = {'mysql-server-8.0': 'unavailable', 'old-mta': 'unavailable', 'transitional': 'remove', 'newcore': 'upgrade'}
    transaction = [{'action': 'install', 'package': 'newcore', 'version': '2'}, {'action': 'remove', 'package': 'transitional', 'version': ''}]
    found, unresolved = coverage.find_successors('cfg', ['mysql-server-8.0', 'old-mta', 'transitional'], outcomes, transaction, installed)
    # A package that only Replaces another is never added on that evidence alone.
    assert unresolved == {'mysql-server-8.0': ['mariadb-server']}
    assert found['old-mta'] == {'package': 'new-mta', 'source': 'metadata', 'covered': False, 'old': '', 'new': ''}
    # The transaction already upgrades the package that takes over.
    assert found['transitional']['package'] == 'newcore' and found['transitional']['covered'] is True


def test_ai_proposals_are_checked_against_the_new_release(monkeypatch):
    apt = FakeApt({'a': '1', 'b': '1', 'c': '1', 'd': '1'}, {'real': '2'}, {})
    monkeypatch.setattr(coverage.apt, 'run', apt)
    proposals = [{'package': 'a', 'successor': 'real', 'reason': 'renamed'},
                 {'package': 'b', 'successor': 'imaginary', 'reason': 'guess'},
                 {'package': 'c', 'successor': '--purge', 'reason': 'x'},
                 {'package': 'unasked', 'successor': 'real', 'reason': 'x'},
                 {'package': 'd', 'successor': '', 'reason': 'discontinued upstream'}]
    found, rejected = coverage.accept_ai('cfg', ['a', 'b', 'c', 'd', 'e'], proposals, {}, [], {'a': '1'})
    assert set(found) == {'a'} and found['a']['source'] == 'ai' and found['a']['covered'] is False
    assert 'not provided by the new release' in rejected['b']
    assert rejected['c'] == 'The proposed replacement name was not accepted'
    assert 'discontinued upstream' in rejected['d'] and rejected['e'] == 'No replacement proposed'
    assert 'unasked' not in found and 'unasked' not in rejected
    # Only syntactically valid names ever reach APT.
    assert all('--purge' not in call for call in apt.calls)


OLD_INI = 'memory_limit = 512M\n'
STATUS = (package('nginx') + package('php8.2-fpm', conffile='/etc/php/8.2/fpm/php.ini', content=b'vendor82\n')
          + package('legacyd') + package('oldtool') + package('libfoo1') + package('steady'))
BASE = 'Inst nginx [1] (2 Debian:13 [amd64])\nRemv php8.2-fpm [1]\nRemv legacyd [1]\n'
WITH_PHP = BASE + 'Inst php8.4-fpm (3 Debian:13 [amd64])\n'
WITH_BOTH = WITH_PHP + 'Inst newtool (5 Debian:13 [amd64])\n'


def coverage_fixture(monkeypatch, tmp_path, s, *, ai=True, proposals=None, transactions=None, service_packages='default',
                     vendor=None, custom_validator=True, content=OLD_INI, status=STATUS, replaces=None):
    """A Debian 12 host whose PHP service package is removed by the upgrade."""
    inv = inventory()
    inv['status'] = status
    owners = {'nginx.service': 'nginx', 'php8.2-fpm.service': 'php8.2-fpm', 'legacyd.service': 'legacyd', 'custom.service': ''}
    inspect = {'inventory': inv, 'fingerprint': release.fingerprint(inv), 'target': release.transition(inv), 'blockers': [],
               'custom_validator': custom_validator, 'execution_files': {}, 'services': sorted(owners),
               'service_packages': owners if service_packages == 'default' else service_packages,
               'automatic': ['libfoo1'], 'runner_sha256': release.digest(Path(release.__file__).read_bytes())}
    apt = FakeApt({'nginx': '1', 'php8.2-fpm': '1', 'legacyd': '1', 'oldtool': '1', 'libfoo1': '1', 'steady': '1'},
                  {'nginx': '2', 'php8.4-fpm': '3', 'newtool': '5', 'steady': '1'},
                  transactions or {(): BASE, ('php8.4-fpm',): WITH_PHP, ('php8.4-fpm', 'newtool'): WITH_BOTH}, replaces=replaces)
    monkeypatch.setattr(releases.apt, 'run', apt)
    monkeypatch.setattr(releases.apt, 'DATA', tmp_path)
    monkeypatch.setattr(releases, 'simulate', lambda identifier, inventory_, target: (
        tmp_path, tmp_path / 'apt.conf', {'/etc/apt/sources.list': 'deb https://deb.debian.org/debian trixie main\n'}, [],
        releases.resolve(tmp_path / 'apt.conf', inventory_)))
    downloads = []

    def vendor_files(root, cfg, name, version, names, optional=()):
        downloads.append((name, version, sorted(names), sorted(optional)))
        return (vendor or {'php8.4-fpm': {'/etc/php/8.4/fpm/php.ini': 'vendor84\n',
                                           '/lib/systemd/system/php8.4-fpm.service': '[Unit]\n'}}).get(name, {})
    monkeypatch.setattr(releases, 'vendor_files', vendor_files)
    sent = []

    def post(*args, **kwargs):
        payload = kwargs['json']
        sent.append(payload)
        if payload['text']['format']['name'] == 'release_successors':
            asked = json.loads(payload['input'])['packages']
            answer = {'successors': proposals if proposals is not None else [
                {'package': item['package'], 'successor': 'newtool' if item['package'] == 'oldtool' else '', 'reason': 'fixture'}
                for item in asked]}
        else:
            answer = {'content': 'memory_limit = 512M ; kept\n', 'reason': 'Carried the local memory limit', 'blockers': []}
        return httpx.Response(200, json={'status': 'completed', 'output': [{'content': [{'type': 'output_text', 'text': json.dumps(answer)}]}]},
                              request=httpx.Request('POST', releases.ai.URL))
    monkeypatch.setattr(releases.ai.transport, 'post', post)
    if ai:
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture-model', 'ai_control_mode': 'unthrottled'}))
        s.merge(Setting(key='openai_key', value={'encrypted': seal('fixture-key')}))
        s.commit()
    config_sha = release.digest(content.encode())

    def call(host, req, **kwargs):
        if req['action'] == 'release-inspect':
            return inspect
        assert req['action'] == 'release-configs'
        known = release.conffiles(status)
        return {'configs': {path: {'package': known[path]['package'], 'content': content, 'sha256': config_sha, 'uid': 0, 'gid': 0, 'mode': 0o644}
                            for path in req['paths']}}
    monkeypatch.setattr(ssh, 'call', call)
    return SimpleNamespace(apt=apt, sent=sent, downloads=downloads, config_sha=config_sha)


def test_plan_adds_successors_migrates_configuration_and_reports_every_gap(admin, monkeypatch, tmp_path):
    with Session() as s:
        host, row = saved(s, 'planning')
        fixture = coverage_fixture(monkeypatch, tmp_path, s)
        outcome = releases.build(s, host, row.id)
        plan = releases.body(row)
    # The versioned successor is found without AI; the AI is asked only about the rest.
    [proposal] = [p for p in fixture.sent if p['text']['format']['name'] == 'release_successors']
    asked = json.loads(proposal['input'])['packages']
    assert [item['package'] for item in asked] == ['legacyd', 'oldtool']
    assert asked[0] == {'package': 'legacyd', 'installed_version': '1', 'outcome': 'remove', 'services': ['legacyd.service'], 'options': []}
    assert plan['additions'] == [
        {'package': 'php8.4-fpm', 'version': '3', 'replaces': ['php8.2-fpm'], 'source': 'versioned-name',
         'reason': 'Closest newer version of php8.2-fpm that Debian 13 provides'},
        {'package': 'newtool', 'version': '5', 'replaces': ['oldtool'], 'source': 'ai', 'reason': 'Proposed by the AI model: fixture'}]
    assert plan['transaction'] == release.parse_transaction(WITH_BOTH)
    assert 'replacement packages listed under Coverage' in plan['authorization']
    assert plan['coverage']['packages'] == {'upgrade': 1, 'unchanged': 1, 'remove': 2, 'unavailable': 2, 'held': 0, 'installed': 6, 'new': 2}
    attention = {item['package']: item for item in plan['coverage']['attention']}
    assert attention['php8.2-fpm']['successor'] == 'php8.4-fpm' and attention['php8.2-fpm']['services'] == ['php8.2-fpm.service']
    assert attention['oldtool'] == {'package': 'oldtool', 'installed': '1', 'outcome': 'unavailable', 'services': [], 'successor': 'newtool',
                                    'source': 'ai', 'note': 'Stays installed next to its replacement'}
    assert attention['legacyd']['successor'] == '' and 'No replacement proposed' in attention['legacyd']['note']
    assert 'libfoo1' not in attention  # an automatic library needs no successor of its own
    services = {item['unit']: item for item in plan['coverage']['services']}
    assert services['php8.2-fpm.service'] == {'unit': 'php8.2-fpm.service', 'package': 'php8.2-fpm', 'outcome': 'remove',
                                             'successor': 'php8.4-fpm', 'after': 'php8.4-fpm.service'}
    assert services['custom.service']['outcome'] == 'unpackaged' and services['nginx.service']['outcome'] == 'upgrade'
    # Rollback still expects the original services; the upgraded system expects the successor's unit.
    assert plan['services'] == ['custom.service', 'legacyd.service', 'nginx.service', 'php8.2-fpm.service']
    assert plan['services_after'] == ['custom.service', 'nginx.service', 'php8.4-fpm.service']
    # The removed service without a replacement blocks now instead of failing after the reboot.
    assert outcome['state'] == 'blocked'
    assert plan['blockers'] == ['legacyd.service is provided by legacyd, which this upgrade removes, and no replacement was found in '
                                'Debian 13. Install its replacement or stop relying on this service, then prepare a new plan.']
    # The local change moves into the successor's file as a reviewed edit of a file the upgrade creates.
    [edit] = plan['edits']
    assert edit['path'] == '/etc/php/8.4/fpm/php.ini' and edit['created'] is True and edit['migrated_from'] == '/etc/php/8.2/fpm/php.ini'
    assert edit['before_sha256'] == '' and edit['vendor_sha256'] == release.digest(b'vendor84\n')
    assert edit['after'] == 'memory_limit = 512M ; kept\n' and '/etc/php/8.4/fpm/php.ini (planned)' in edit['diff']
    assert plan['configs'] == [{'path': '/etc/php/8.2/fpm/php.ini', 'sha256': fixture.config_sha, 'mode': 0o644, 'uid': 0, 'gid': 0}]
    [review] = [p for p in fixture.sent if p['text']['format']['name'] == 'release_configuration']
    sent = json.loads(review['input'])
    assert sent['path'] == '/etc/php/8.4/fpm/php.ini' and sent['current'] == OLD_INI and sent['new_vendor_default'] == 'vendor84\n'
    assert sent['migrated_from'] == {'path': '/etc/php/8.2/fpm/php.ini', 'package': 'php8.2-fpm', 'successor': 'php8.4-fpm'}
    assert 'migrated_from' in review['instructions']
    # One archive read serves both the configuration and the unit lookup.
    assert fixture.downloads == [('php8.4-fpm', '3', ['/etc/php/8.4/fpm/php.ini'],
                                  ['/lib/systemd/system/php8.4-fpm.service', '/usr/lib/systemd/system/php8.4-fpm.service'])]
    assert any(w.endswith('does not update their software: custom.service') for w in plan['warnings'])
    assert any('does not migrate application data' in w for w in plan['warnings'])
    assert release.addition_names(plan) == ['php8.4-fpm', 'newtool']


def test_without_ai_deterministic_successors_still_apply_and_gaps_are_named(admin, monkeypatch, tmp_path):
    with Session() as s:
        host, row = saved(s, 'planning')
        # The PHP configuration is the unmodified package default here, so nothing needs an AI review.
        fixture = coverage_fixture(monkeypatch, tmp_path, s, ai=False, content='vendor82\n')
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert fixture.sent == []
    assert [item['package'] for item in plan['additions']] == ['php8.4-fpm']
    attention = {item['package']: item for item in plan['coverage']['attention']}
    assert 'Enable the AI integration' in attention['oldtool']['note'] and attention['oldtool']['successor'] == ''
    assert any(w.startswith('These packages were installed on purpose') and w.endswith(': oldtool') for w in plan['warnings'])
    assert plan['edits'] == [] and plan['reviews'] == [{'path': '/etc/php/8.2/fpm/php.ini', 'changed': False,
        'reason': 'Unmodified default of php8.2-fpm; its replacement php8.4-fpm installs its own defaults'}]
    assert plan['services_after'] == ['custom.service', 'nginx.service', 'php8.4-fpm.service']


def test_a_successor_that_does_not_resolve_is_dropped_and_explained(admin, monkeypatch, tmp_path):
    transactions = {(): BASE, ('php8.4-fpm', 'newtool'): RuntimeError('unresolvable'), ('php8.4-fpm',): WITH_PHP}
    with Session() as s:
        host, row = saved(s, 'planning')
        coverage_fixture(monkeypatch, tmp_path, s, transactions=transactions)
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert [item['package'] for item in plan['additions']] == ['php8.4-fpm']
    assert plan['transaction'] == release.parse_transaction(WITH_PHP)
    attention = {item['package']: item for item in plan['coverage']['attention']}
    assert attention['oldtool']['successor'] == '' and 'does not resolve in Debian 13 without removing other packages' in attention['oldtool']['note']


def test_a_successor_that_would_remove_other_packages_is_not_added(admin, monkeypatch, tmp_path):
    # newtool resolves only by removing the unrelated package steady.
    transactions = {(): BASE, ('php8.4-fpm', 'newtool'): WITH_BOTH + 'Remv steady [1]\n', ('php8.4-fpm',): WITH_PHP}
    with Session() as s:
        host, row = saved(s, 'planning')
        coverage_fixture(monkeypatch, tmp_path, s, transactions=transactions)
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert [item['package'] for item in plan['additions']] == ['php8.4-fpm']
    assert not any(row['package'] == 'steady' for row in plan['transaction'])
    attention = {item['package']: item for item in plan['coverage']['attention']}
    assert 'without removing other packages' in attention['oldtool']['note']


def test_an_addition_may_retire_only_the_package_it_replaces(admin, monkeypatch, tmp_path):
    # Installing newtool removes its own predecessor oldtool, which the base upgrade left in place.
    retiring = WITH_BOTH + 'Remv oldtool [1]\n'
    with Session() as s:
        host, row = saved(s, 'planning')
        coverage_fixture(monkeypatch, tmp_path, s, transactions={(): BASE, ('php8.4-fpm', 'newtool'): retiring})
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert [item['package'] for item in plan['additions']] == ['php8.4-fpm', 'newtool']
    attention = {item['package']: item for item in plan['coverage']['attention']}
    assert attention['oldtool']['outcome'] == 'remove' and attention['oldtool']['note'] == ''


def test_unmatched_local_configuration_blocks_instead_of_being_left_behind(admin, monkeypatch, tmp_path):
    vendor = {'php8.4-fpm': {'/lib/systemd/system/php8.4-fpm.service': '[Unit]\n'}}
    with Session() as s:
        host, row = saved(s, 'planning')
        fixture = coverage_fixture(monkeypatch, tmp_path, s, vendor=vendor)
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert plan['edits'] == []
    assert ('Local changes in /etc/php/8.2/fpm/php.ini (php8.2-fpm) cannot be carried into its replacement php8.4-fpm automatically: '
            'no matching configuration file. Move them by hand or restore the packaged default, then prepare a new plan.') in plan['blockers']
    assert [p for p in fixture.sent if p['text']['format']['name'] == 'release_configuration'] == []


def test_a_package_taken_over_by_metadata_keeps_its_configuration_note_without_blocking(admin, monkeypatch, tmp_path):
    # nginx Replaces legacyd and stays in the plan, so legacyd is explained rather than left without a successor.
    status = STATUS.replace(package('legacyd'), package('legacyd', conffile='/etc/legacyd.conf', content=b'default\n'))
    with Session() as s:
        host, row = saved(s, 'planning')
        coverage_fixture(monkeypatch, tmp_path, s, ai=False, status=status, replaces={'legacyd': ['nginx']},
                         content='vendor82\n', transactions={(): BASE, ('php8.4-fpm',): WITH_PHP})
        outcome = releases.build(s, host, row.id)
        plan = releases.body(row)
    attention = {item['package']: item for item in plan['coverage']['attention']}
    assert attention['legacyd']['successor'] == 'nginx' and attention['legacyd']['source'] == 'metadata'
    assert outcome['state'] == 'ready' and plan['blockers'] == []
    assert ('Package removal retains configuration: legacyd /etc/legacyd.conf. Its replacement nginx has no matching file, '
            'so the local changes are not carried over.') in plan['warnings']
    assert any(w.startswith('legacyd.service ends with legacyd.') for w in plan['warnings'])
    assert 'legacyd.service' not in plan['services_after']


def test_a_successor_without_a_matching_unit_is_not_expected_after_reboot(admin, monkeypatch, tmp_path):
    vendor = {'php8.4-fpm': {'/etc/php/8.4/fpm/php.ini': 'vendor84\n'}}
    with Session() as s:
        host, row = saved(s, 'planning')
        coverage_fixture(monkeypatch, tmp_path, s, vendor=vendor)
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert plan['services_after'] == ['custom.service', 'nginx.service']
    assert any(w.startswith('php8.2-fpm.service ends with php8.2-fpm.') and 'not checked after the reboot' in w for w in plan['warnings'])


def test_hosts_that_cannot_report_service_owners_still_get_a_plan(admin, monkeypatch, tmp_path):
    with Session() as s:
        host, row = saved(s, 'planning')
        coverage_fixture(monkeypatch, tmp_path, s, service_packages=None)
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert 'services_after' not in plan
    assert {item['outcome'] for item in plan['coverage']['services']} == {'unknown'}
    assert any('did not report which packages provide its running services' in w for w in plan['warnings'])
    # Manual packages are still covered without the service hint.
    assert [item['package'] for item in plan['additions']] == ['newtool', 'php8.4-fpm']


def test_old_runners_without_coverage_hints_get_counts_but_no_additions(admin, monkeypatch, tmp_path):
    with Session() as s:
        host, row = saved(s, 'planning')
        fixture = coverage_fixture(monkeypatch, tmp_path, s, service_packages=None, content='vendor82\n')
        monkeypatch.setattr(ssh, 'call', lambda host_, req, _call=ssh.call, **kw: (
            {k: v for k, v in _call(host_, req, **kw).items() if k not in ('service_packages', 'automatic')}
            if req['action'] == 'release-inspect' else _call(host_, req, **kw)))
        outcome = releases.build(s, host, row.id)
        plan = releases.body(row)
    # Nothing an older runner cannot execute is ever planned.
    assert outcome['state'] == 'ready' and plan['additions'] == [] and plan['edits'] == [] and 'services_after' not in plan
    assert plan['transaction'] == release.parse_transaction(BASE) and fixture.sent == []
    assert plan['coverage']['packages']['installed'] == 6 and plan['coverage']['attention'] == []
    assert any('installed on purpose' in w and 'only service packages were checked' in w for w in plan['warnings'])


def test_invalid_ai_proposals_never_reach_the_transaction(admin, monkeypatch, tmp_path):
    proposals = [{'package': 'oldtool', 'successor': 'imaginary', 'reason': 'guess'},
                 {'package': 'legacyd', 'successor': 'nginx; rm -rf /', 'reason': 'x'}]
    with Session() as s:
        host, row = saved(s, 'planning')
        fixture = coverage_fixture(monkeypatch, tmp_path, s, proposals=proposals)
        releases.build(s, host, row.id)
        plan = releases.body(row)
    assert [item['package'] for item in plan['additions']] == ['php8.4-fpm']
    assert all('imaginary' not in call and 'nginx; rm -rf /' not in call
               for call in fixture.apt.calls if call[:3] == ['apt-get', '-s', 'dist-upgrade'])
    attention = {item['package']: item for item in plan['coverage']['attention']}
    assert 'not provided by the new release' in attention['oldtool']['note']
    assert attention['legacyd']['note'] == 'The proposed replacement name was not accepted'


def test_malformed_ai_successor_response_blocks_the_plan(admin, monkeypatch, tmp_path):
    with Session() as s:
        host, row = saved(s, 'planning')
        coverage_fixture(monkeypatch, tmp_path, s, proposals=[{'package': 'oldtool'}])
        outcome = releases.build(s, host, row.id)
        plan = releases.body(row)
    assert outcome['state'] == 'blocked' and plan['blockers'] == ['Invalid AI replacement package response']
    assert 'review_progress' not in plan


# ---- target runner

def stub_bridge(monkeypatch, **overrides):
    stub = SimpleNamespace(**overrides)
    monkeypatch.setattr(release, 'bridge', lambda: stub)
    return stub


def test_target_reports_the_package_behind_each_running_service(monkeypatch):
    shown = ('Id=nginx.service\nFragmentPath=/lib/systemd/system/nginx.service\n\n'
             'Id=postgresql@15-main.service\nFragmentPath=/usr/lib/systemd/system/postgresql@.service\n\n'
             'Id=custom.service\nFragmentPath=/etc/systemd/system/custom.service\n\n'
             'Id=transient.service\nFragmentPath=/run/systemd/transient/transient.service\n\n'
             'Id=evil.service\nFragmentPath=/lib/systemd/system/evil.service\n')
    asked = []

    def owners(paths):
        asked.append(paths)
        return {'owners': {'/lib/systemd/system/nginx.service': {'package': 'nginx'},
                           '/usr/lib/systemd/system/postgresql@.service': {'package': 'postgresql-common'},
                           '/etc/systemd/system/custom.service': None,
                           '/lib/systemd/system/evil.service': {'package': 'Bad Name; rm'}}}
    stub_bridge(monkeypatch, bounded=lambda *a, **k: (shown, ''), package_owners=owners)
    units = ['nginx.service', 'postgresql@15-main.service', 'custom.service', 'transient.service', 'evil.service', 'silent.service']
    assert release.service_packages(units) == {'nginx.service': 'nginx', 'postgresql@15-main.service': 'postgresql-common',
                                               'custom.service': '', 'transient.service': '', 'evil.service': '', 'silent.service': ''}
    # Only unit files under systemd's own directories are looked up.
    assert asked == [['/etc/systemd/system/custom.service', '/lib/systemd/system/evil.service',
                      '/lib/systemd/system/nginx.service', '/usr/lib/systemd/system/postgresql@.service']]
    assert release.service_packages([]) == {}


def test_target_lists_dependency_only_packages(tmp_path, monkeypatch):
    states = tmp_path / 'extended_states'
    states.write_text('Package: libfoo1\nArchitecture: amd64\nAuto-Installed: 1\n\nPackage: nginx\nAuto-Installed: 0\n\nPackage: Bad Name\nAuto-Installed: 1\n\n')
    monkeypatch.setattr(release, 'EXTENDED_STATES_PATH', states)
    assert release.automatic_packages() == ['libfoo1']
    monkeypatch.setattr(release, 'EXTENDED_STATES_PATH', tmp_path / 'absent')
    assert release.automatic_packages() == []


@pytest.mark.parametrize(('additions', 'services_after', 'error'), [
    ([{'package': 'php8.4-fpm'}], ['php8.4-fpm.service'], None),
    ([{'package': 'unreviewed'}], [], 'not part of the approved transaction'),
    ([{'package': '-o'}], [], 'Invalid package additions'),
    ([{'package': 'php8.4-fpm'}, {'package': 'php8.4-fpm'}], [], 'Invalid package additions'),
    ('php8.4-fpm', [], 'Invalid package additions'),
    ([{'package': 'php8.4-fpm'}], ['bad unit.service'], 'Invalid service expectations'),
    ([{'package': 'php8.4-fpm'}], 'php8.4-fpm.service', 'Invalid service expectations'),
])
def test_target_validates_additions_and_service_expectations(monkeypatch, additions, services_after, error):
    monkeypatch.setattr(release, 'execution_files', lambda: {})
    plan = ready_plan()
    plan.update(transaction=[{'action': 'install', 'package': 'php8.4-fpm', 'version': '3'}], additions=additions, services_after=services_after)
    if error:
        with pytest.raises(ValueError, match=error):
            release.validate_plan(plan)
    else:
        release.validate_plan(plan)


def run_fixture(tmp_path, monkeypatch, plan, *, distribution='debian', simulated=''):
    monkeypatch.setattr(release, 'execution_files', lambda: {})
    monkeypatch.setattr(release, 'ROOT', tmp_path)
    monkeypatch.setattr(release, 'SERVICE_POLICY_PATH', tmp_path / 'policy-rc.d')
    osfile = tmp_path / 'os-release'
    osfile.write_text('ID=debian\nVERSION_ID="13"\n' if distribution == 'debian' else 'ID=ubuntu\nVERSION_ID="24.04"\n')
    monkeypatch.setattr(release, 'OS_RELEASE', osfile)
    status = tmp_path / 'status'
    status.write_text('')
    monkeypatch.setattr(release, 'STATUS_PATH', status)
    monkeypatch.setattr(release, 'EXTENDED_STATES_PATH', tmp_path / 'extended_states')
    identifier = str(uuid.uuid4())
    folder = release.directory(identifier)
    (folder / 'plan.json').write_text(json.dumps(plan))
    (folder / 'state.json').write_text(json.dumps({'state': 'accepted', 'job': identifier, 'digest': release.digest(release.canonical(plan))}))
    simulations, commands, hooks = [], [], []

    def bounded(args, **kwargs):
        simulations.append(args)
        return (simulated(args) if callable(simulated) else simulated, '')

    def hook(action, value):
        hooks.append(action)
        return {'snapshot': '42'} if action == 'snapshot' else {'reboot_required': True}
    stub_bridge(monkeypatch, atomic=lambda path, data, *a: Path(path).write_bytes(data), run=lambda cmd, **k: '',
                bounded=bounded, boot_id=lambda: 'old', recovery_hook=hook)
    monkeypatch.setattr(release, 'inspection', lambda: {'blockers': []})
    monkeypatch.setattr(release, 'check_drift', lambda p: None)
    return SimpleNamespace(identifier=identifier, simulations=simulations, commands=commands, hooks=hooks, status=status, folder=folder)


def test_debian_runner_verifies_and_installs_the_reviewed_additions_and_keeps_them_manual(tmp_path, monkeypatch):
    plan = ready_plan()
    plan.update(transaction=[{'action': 'install', 'package': 'libphp', 'version': '3'}, {'action': 'install', 'package': 'php8.4-fpm', 'version': '3'}],
                additions=[{'package': 'php8.4-fpm'}])
    raw = 'Inst php8.4-fpm (3 Debian:13 [amd64])\nInst libphp (3 Debian:13 [amd64])\n'
    fixture = run_fixture(tmp_path, monkeypatch, plan, simulated=lambda args: '' if 'upgrade' in args and 'dist-upgrade' not in args else raw)

    def command(cmd, *args):
        fixture.commands.append(cmd)
        if cmd[0] == 'apt-get' and 'install' in cmd:
            fixture.status.write_text('Package: php8.4-fpm\nStatus: install ok installed\nVersion: 3\n\nPackage: libphp\nStatus: install ok installed\nVersion: 3\n\n')
    monkeypatch.setattr(release, 'command', command)
    release.run_upgrade(fixture.identifier)
    assert release.read_state(fixture.identifier)['state'] == 'reboot_pending'
    # The drift check simulates the same request that was reviewed, additions included.
    assert ['apt-get', '-s', 'dist-upgrade', 'php8.4-fpm'] in fixture.simulations
    assert any('php8.4-fpm=3' in cmd for cmd in fixture.commands)
    # The dependency becomes automatic; the reviewed successor stays manual.
    assert fixture.commands[-1] == ['apt-mark', 'auto', '--', 'libphp']


def test_debian_runner_rolls_back_when_additions_no_longer_resolve_as_reviewed(tmp_path, monkeypatch):
    plan = ready_plan()
    plan.update(transaction=[{'action': 'install', 'package': 'php8.4-fpm', 'version': '3'}], additions=[{'package': 'php8.4-fpm'}])
    fixture = run_fixture(tmp_path, monkeypatch, plan, simulated='Inst php8.4-fpm (4 Debian:13 [amd64])\n')
    monkeypatch.setattr(release, 'command', lambda cmd, *a: fixture.commands.append(cmd))
    release.run_upgrade(fixture.identifier)
    state = release.read_state(fixture.identifier)
    assert state['state'] == 'rollback_reboot_pending' and 'Repository candidates changed' in state['error']
    assert not any('install' in cmd for cmd in fixture.commands) and fixture.hooks == ['snapshot', 'rollback']


@pytest.mark.parametrize(('simulated', 'error'), [
    ('Inst php8.3-fpm (3 Ubuntu:24.04 [amd64])\nInst libphp (3 Ubuntu:24.04 [amd64])\n', None),
    ('Inst php8.3-fpm (3 Ubuntu:24.04 [amd64])\nRemv apache2 [1]\n', 'cannot be installed as approved'),
    ('Inst libphp (3 Ubuntu:24.04 [amd64])\n', 'cannot be installed as approved'),
])
def test_ubuntu_runner_installs_additions_after_the_vendor_upgrader_without_removals(tmp_path, monkeypatch, simulated, error):
    inv = inventory('ubuntu', '22.04', 'jammy')
    plan = ready_plan()
    plan.update(target=release.transition(inv), transaction=[{'action': 'install', 'package': 'php8.3-fpm', 'version': '3'}],
                additions=[{'package': 'php8.3-fpm'}])
    fixture = run_fixture(tmp_path, monkeypatch, plan, distribution='ubuntu', simulated=simulated)

    def command(cmd, *args):
        fixture.commands.append(cmd)
        if cmd[0] == 'apt-get' and 'install' in cmd:
            fixture.status.write_text('Package: php8.3-fpm\nStatus: install ok installed\nVersion: 3\n\n')
    monkeypatch.setattr(release, 'command', command)
    release.run_upgrade(fixture.identifier)
    state = release.read_state(fixture.identifier)
    assert fixture.commands[0] == ['do-release-upgrade', '-f', 'DistUpgradeViewNonInteractive']
    if error:
        assert state['state'] == 'rollback_reboot_pending' and error in state['error']
        assert len(fixture.commands) == 1
    else:
        assert state['state'] == 'reboot_pending'
        assert fixture.simulations == [['apt-get', '-s', 'install', '--no-remove', '--', 'php8.3-fpm']]
        assert fixture.commands[1] == ['apt-get', '-y', '-o', 'Dpkg::Options::=--force-confold', 'install', '--no-remove', '--', 'php8.3-fpm']


@pytest.mark.parametrize(('installed', 'accepted'), [('vendor84\n', True), ('someone else wrote this\n', False), ('memory_limit = 512M\n', False)])
def test_runner_writes_a_successor_file_only_over_its_reviewed_default(tmp_path, monkeypatch, installed, accepted):
    target = tmp_path / 'php.ini'
    target.write_text(installed)
    plan = ready_plan()
    plan['edits'] = [{'path': '/etc/php/8.4/fpm/php.ini', 'before_sha256': '', 'vendor_sha256': release.digest(b'vendor84\n'), 'created': True,
                      'migrated_from': '/etc/php/8.2/fpm/php.ini', 'after': 'merged\n', 'mode': 0o644, 'uid': 0, 'gid': 0}]
    fixture = run_fixture(tmp_path, monkeypatch, plan)
    monkeypatch.setattr(release, 'command', lambda cmd, *a: fixture.commands.append(cmd))
    monkeypatch.setattr(release, 'safe_file', lambda name: (target, target.stat()))
    monkeypatch.setattr(release.os, 'chown', lambda *a: None)
    monkeypatch.setattr(release, 'debian_transaction', lambda *a: None)
    release.run_upgrade(fixture.identifier)
    state = release.read_state(fixture.identifier)
    if accepted:
        assert state['state'] == 'reboot_pending' and target.read_text() == 'merged\n'
    else:
        assert state['state'] == 'rollback_reboot_pending' and 'Unexpected post-upgrade configuration' in state['error']
        assert target.read_text() == installed


def test_post_reboot_verification_expects_the_successor_unit_and_rollback_the_original(tmp_path, monkeypatch):
    monkeypatch.setattr(release, 'execution_files', lambda: {})
    monkeypatch.setattr(release, 'ROOT', tmp_path)
    monkeypatch.setattr(release, 'check_drift', lambda p: None)
    plan = ready_plan()
    plan.update(services=['php8.2-fpm.service', 'nginx.service'], services_after=['nginx.service', 'php8.4-fpm.service'])
    identifier = str(uuid.uuid4())
    folder = release.directory(identifier)
    (folder / 'plan.json').write_text(json.dumps(plan))
    (folder / 'state.json').write_text(json.dumps({'state': 'reboot_pending', 'job': identifier, 'boot_before': 'old', 'digest': 'x'}))
    checked = []

    def run(cmd, **kwargs):
        if cmd[:2] == ['systemctl', 'is-active']:
            checked.append(cmd[-1])
            return 'active\n'
        return ''
    health = {'failed_units': '', 'collector_active': True}
    stub_bridge(monkeypatch, run=run, boot_id=lambda: 'new', atomic=lambda path, data, *a: Path(path).write_bytes(data),
                handle=lambda req: {'os': 'ID=debian\nVERSION_ID="13"\n'} if req['action'] == 'inventory' else health)
    assert release.verify(identifier)['state'] == 'complete'
    assert checked == ['nginx.service', 'php8.4-fpm.service']
    checked.clear()
    release.restored(plan)
    assert checked == ['php8.2-fpm.service', 'nginx.service']
    # Plans made before this change have no services_after and keep the old check.
    del plan['services_after']
    (folder / 'plan.json').write_text(json.dumps(plan))
    (folder / 'state.json').write_text(json.dumps({'state': 'reboot_pending', 'job': identifier, 'boot_before': 'old', 'digest': 'x'}))
    checked.clear()
    release.verify(identifier)
    assert checked == ['php8.2-fpm.service', 'nginx.service']


def test_archive_reader_returns_optional_unit_files_and_skips_irregular_ones(tmp_path, monkeypatch):
    import shutil
    import subprocess
    if not shutil.which('dpkg-deb'):
        pytest.skip('dpkg-deb required')
    tree = tmp_path / 'pkg'
    for directory in ('DEBIAN', 'lib/systemd/system', 'etc/php/8.4/fpm'):
        (tree / directory).mkdir(parents=True)
    for directory in [tree, *(p for p in tree.rglob('*') if p.is_dir())]:
        directory.chmod(0o755)
    (tree / 'DEBIAN/control').write_text('Package: php8.4-fpm\nVersion: 3\nArchitecture: all\nMaintainer: Test <test@example.invalid>\nDescription: fixture\n')
    (tree / 'lib/systemd/system/php8.4-fpm.service').write_text('[Unit]\n')
    (tree / 'lib/systemd/system/alias.service').symlink_to('php8.4-fpm.service')
    (tree / 'etc/php/8.4/fpm/php.ini').write_text('vendor84\n')
    deb = tmp_path / 'fixture.deb'
    subprocess.run(['dpkg-deb', '--build', str(tree), str(deb)], check=True, capture_output=True)
    from app import process
    original = process.bounded

    def download(args, **kwargs):
        if args[0] == 'apt-get':
            shutil.copy2(deb, Path(kwargs['cwd']) / 'fixture.deb')
            return ('', '')
        return original(args, **kwargs)
    monkeypatch.setattr(process, 'bounded', download)
    monkeypatch.setattr(releases.apt, 'run', lambda *a: 'Package: php8.4-fpm\nVersion: 3\nSize: ' + str(deb.stat().st_size) + '\n')
    root = tmp_path / 'apt'
    root.mkdir()
    found = releases.vendor_files(root, root / 'apt.conf', 'php8.4-fpm', '3', ['/etc/php/8.4/fpm/php.ini'],
                                  ('/lib/systemd/system/php8.4-fpm.service', '/lib/systemd/system/alias.service', '/usr/lib/systemd/system/php8.4-fpm.service'))
    assert found == {'/etc/php/8.4/fpm/php.ini': 'vendor84\n', '/lib/systemd/system/php8.4-fpm.service': '[Unit]\n'}
