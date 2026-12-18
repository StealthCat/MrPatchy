import re
import time

import pytest

from app import persistence, startup_inventory
from target import agent
from tests.test_runit_view import entry, inventory, link

RUN = '/etc/sv/ssh/run'


def sample():
    data = inventory([link('/etc/service/alias', '/etc/sv/ssh'), entry(RUN)])
    data['runit_dpkg'] = {
        'files': [{'path': RUN, 'md5': 'a' * 32}], 'error': None,
        'search': {'stdout': f'openssh-server: {RUN}\n', 'stderr': '', 'returncode': 0},
        'packages': {'stdout': f'openssh-server\t1.2\n {RUN} {"a" * 32}\n', 'returncode': 0}}
    return data


def program(data):
    persistence.validate(data)
    view = startup_inventory.runit_view(data)
    assert not view['authorizes_response']
    return view['services'][0]['programs'][0]


@pytest.mark.parametrize('changed', [True, False])
def test_resolved_program_comparison(changed):
    data = sample()
    if changed:
        data['runit_dpkg']['files'][0]['md5'] = 'b' * 32
    row = program(data)
    assert row['path'] == '/etc/service/alias/run'
    origin = row['package_origin']
    assert origin['path'] == RUN
    assert origin['owner'] == {'package': 'openssh-server', 'version': '1.2'}
    assert origin['basis'] == ('package_db_digest_differs' if changed else 'package_db_digest_match')
    assert origin['verification'] == 'unauthenticated'


def test_missing_and_failed_collection():
    data = sample()
    data['runit_dpkg'].update(error='query_failed', search=None, packages=None)
    assert 'package_origin' not in program(data)
    del data['runit_dpkg']
    assert 'package_origin' not in program(data)


@pytest.mark.parametrize('path', ['/etc/sv/ssh/control/u', '/etc/sv/ssh/log/run', '/etc/sv/ssh/finish'])
def test_partial_report_rejected(path):
    data = sample()
    data['entries'].append(entry(path))
    with pytest.raises(ValueError, match='runit package'):
        persistence.validate(data)


def test_program_paths():
    assert agent.RUNIT_PROGRAM.pattern == persistence.RUNIT_PROGRAM.pattern
    for path in ('*/run', 'a?/run', '[a]/run', '../run', 'a/down', 'a/log/finish', 'a/control/z'):
        assert not agent.RUNIT_PROGRAM.fullmatch('/etc/sv/' + path)


def test_descriptor_digest_and_budget(tmp_path, monkeypatch):
    root = tmp_path / 'sv'
    service = root / 'demo'
    service.mkdir(parents=True)
    path = service / 'run'
    path.write_bytes(b'never execute me')
    (service / 'finish').symlink_to(path)
    monkeypatch.setattr(agent, 'RUNIT_PROGRAM', re.compile(re.escape(str(root)) + r'/demo/(run|finish)'))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent._bridge(), 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent, 'dpkg_evidence', lambda files, deadline, limit: (files, limit))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert result['runit_dpkg'] == ({str(path): agent.package_md5(path.read_bytes()).hexdigest()}, 128)


def test_native_debian_database(tmp_path, monkeypatch):
    import shutil
    import subprocess

    if not shutil.which('dpkg-query'):
        pytest.skip('requires dpkg-query')
    info = tmp_path / 'info'
    info.mkdir()
    (info / 'openssh-server.list').write_text(RUN + '\n')
    (tmp_path / 'status').write_text(
        'Package: openssh-server\nStatus: install ok installed\nArchitecture: all\n'
        'Version: 1.2\nMaintainer: Test <test@example.org>\nDescription: Fixture\n'
        f'Conffiles:\n {RUN} {"a" * 32}\n\n')

    def query(argv, **options):
        result = subprocess.run([argv[0], f'--admindir={tmp_path}', *argv[1:]], text=True,
                                capture_output=True, timeout=options['timeout'], env={'LC_ALL': 'C'})
        return result.stdout, result.stderr, result.returncode

    monkeypatch.setattr(agent._bridge(), 'bounded', query)
    data = sample()
    for path, basis in [(RUN, 'package_db_digest_match'), ('/etc/sv/ssh/finish', 'no_owning_package')]:
        data['entries'][-1] = entry(path)
        data['runit_dpkg'] = agent.dpkg_evidence({path: 'a' * 32}, time.monotonic() + 5, 128)
        persistence.validate(data)
        row = startup_inventory.runit_origins(data, {path: entry(path)})[path]
        assert row['basis'] == basis
