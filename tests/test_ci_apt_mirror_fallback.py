"""Runner setup keeps a reachable mirror when Canonical's archive hosts fail (#1899).

The hosted runner's mirror list names the regional Azure mirror first, then the
primary and security archives. ``configure-ci-apt.sh`` used to rewrite the regional
entry into the primary archive, so the list held only Canonical hosts and a
Canonical outage failed every required index. These tests run real APT against a
local signed repository to show the generated list still refreshes then.
"""
import functools
import gzip
import hashlib
import http.server
import os
from pathlib import Path
import shutil
import socket
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / '.github/scripts/configure-ci-apt.sh'
# The exact 3-entry list on ubuntu-24.04 runners. Rewritten by main, it is the
# 139-byte list in the failing #2009 setup log (run 46669259981, job 142719756869).
RUNNER_MIRRORS = ('http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n'
                  'https://archive.ubuntu.com/ubuntu/\tpriority:2\n'
                  'https://security.ubuntu.com/ubuntu/\tpriority:3\n')
# The list main's sed rewrite produced from RUNNER_MIRRORS.
MAIN_REWRITE = ('https://archive.ubuntu.com/ubuntu/\tpriority:1\n'
                'https://archive.ubuntu.com/ubuntu/\tpriority:2\n'
                'https://security.ubuntu.com/ubuntu/\tpriority:3\n')

pytestmark = pytest.mark.skipif(not shutil.which('apt-get'), reason='APT required')


def configure(tmp_path, mirrors):
    root = tmp_path / 'etc-apt'
    (root / 'sources.list.d').mkdir(parents=True, exist_ok=True)
    (root / 'apt-mirrors.txt').write_text(mirrors)
    binary = tmp_path / 'bin'
    binary.mkdir(exist_ok=True)
    (binary / 'sudo').write_text('#!/bin/sh\nexec "$@"\n')
    (binary / 'sudo').chmod(0o755)
    env = {**os.environ, 'PATH': f'{binary}{os.pathsep}{os.environ["PATH"]}', 'MRPATCHY_CI_APT_ROOT': str(root)}
    subprocess.run(['bash', str(SCRIPT)], env=env, check=True)
    return (root / 'apt-mirrors.txt').read_text()


def test_runner_list_keeps_primary_first_and_regional_mirror_last(tmp_path):
    configured = configure(tmp_path, RUNNER_MIRRORS)
    assert configured == ('https://archive.ubuntu.com/ubuntu/\tpriority:1\n'
                          'https://security.ubuntu.com/ubuntu/\tpriority:3\n'
                          'http://azure.archive.ubuntu.com/ubuntu/\tpriority:4\n')
    # A rerun regenerates the same list from the runner's original.
    assert configure(tmp_path, configured) == configured


def _signed_repository(path):
    from pgpy import PGPKey, PGPMessage, PGPUID
    from pgpy.constants import CompressionAlgorithm, HashAlgorithm, KeyFlags, PubKeyAlgorithm, SymmetricKeyAlgorithm
    key = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    key.add_uid(PGPUID.new('Mr Patchy CI Test', email='test@example.invalid'), usage={KeyFlags.Sign},
                hashes=[HashAlgorithm.SHA256], ciphers=[SymmetricKeyAlgorithm.AES256],
                compression=[CompressionAlgorithm.ZLIB])
    dist = path / 'dists/noble'
    binary = dist / 'main/binary-amd64'
    binary.mkdir(parents=True)
    packages = (b'Package: patchy-test\nVersion: 1.0-1\nArchitecture: amd64\n'
                b'Maintainer: Test <test@example.invalid>\nDescription: CI fixture\n'
                b'Filename: pool/patchy-test.deb\nSize: 1\nSHA256: ' + b'0' * 64 + b'\n\n')
    (binary / 'Packages').write_bytes(packages)
    (binary / 'Packages.gz').write_bytes(gzip.compress(packages))
    now = datetime.now(timezone.utc)
    release = ('Origin: Patchy Test\nLabel: Patchy Test\nSuite: noble\nCodename: noble\nArchitectures: amd64\n'
               f'Components: main\nDate: {format_datetime(now)}\n'
               f'Valid-Until: {format_datetime(now + timedelta(days=1))}\nSHA256:\n')
    for name in ['Packages', 'Packages.gz']:
        data = (binary / name).read_bytes()
        release += f' {hashlib.sha256(data).hexdigest()} {len(data)} main/binary-amd64/{name}\n'
    message = PGPMessage.new(release, cleartext=True)
    message |= key.sign(message, hash=HashAlgorithm.SHA256)
    (dist / 'InRelease').write_text(str(message))
    return bytes(key.pubkey)


class _Logged(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        self.server.requests.append(self.path)


@pytest.fixture
def mirror(tmp_path):
    repo = tmp_path / 'repo'
    key = _signed_repository(repo)
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(_Logged, directory=str(repo)))
    server.requests = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # A bound-then-released port refuses connections, like the outage. It uses its own
    # loopback address: APT's HTTP method remembers a failed connection per host
    # for the rest of the run, so a shared 127.0.0.1 would also block the live mirror.
    with socket.socket() as closed:
        closed.bind(('127.0.0.2', 0))
        dead = closed.getsockname()[1]
    yield {'live': f'http://127.0.0.1:{server.server_port}', 'dead': f'http://127.0.0.2:{dead}',
           'key': key, 'server': server}
    server.shutdown()
    server.server_close()


def refresh(tmp_path, mirrors, key, *, transport_config=None, retries=2, timeout=120):
    """Run real ``apt-get update --error-on=any`` as ci-apt-update.sh does, isolated in tmp_path."""
    work = tmp_path / 'apt-run'
    for name in ['parts', 'prefs', 'conf', 'state/lists/partial', 'cache/archives/partial']:
        (work / name).mkdir(parents=True, exist_ok=True)
    (work / 'status').write_text('')
    (work / 'key.gpg').write_bytes(key)
    (work / 'mirrors.txt').write_text(mirrors)
    (work / 'sources.list').write_text(
        f'deb [signed-by={work / "key.gpg"}] mirror+file:{work / "mirrors.txt"} noble main\n')
    options = {
        'Dir::Etc::sourcelist': work / 'sources.list', 'Dir::Etc::sourceparts': work / 'parts',
        'Dir::Etc::preferencesparts': work / 'prefs', 'Dir::Etc::parts': work / 'conf',
        'Dir::State': work / 'state', 'Dir::State::status': work / 'status', 'Dir::Cache': work / 'cache',
        'APT::Architecture': 'amd64', 'APT::Architectures': 'amd64', 'Debug::NoLocking': 'true',
        'APT::Sandbox::User': 'root' if os.geteuid() == 0 else os.environ.get('USER', ''),
        'Acquire::Retries': retries, 'Acquire::Languages': 'none',
    }
    command = ['apt-get', 'update', '--error-on=any']
    if transport_config is None:
        options['Acquire::http::Timeout'] = '30'
    else:
        command += ['-c', str(transport_config)]
    for name, value in options.items():
        command += ['-o', f'{name}={value}']
    env = {**os.environ, 'APT_CONFIG': '/dev/null', 'LC_ALL': 'C'}
    result = subprocess.run(command, env=env, capture_output=True, text=True, timeout=timeout)
    return result.returncode, result.stdout + result.stderr, list((work / 'state/lists').glob('*_Packages*'))


def to_local(mirrors, mirror, reachable):
    """Point each configured host at the local signed repository or a refused port."""
    for host in ['https://archive.ubuntu.com/ubuntu/', 'https://security.ubuntu.com/ubuntu/',
                 'http://azure.archive.ubuntu.com/ubuntu/']:
        mirrors = mirrors.replace(host, mirror['live' if host in reachable else 'dead'] + '/')
    return mirrors


def test_canonical_outage_fails_main_list_but_refreshes_through_regional_fallback(tmp_path, mirror):
    """Before/after: archive and security hosts refuse; only the regional mirror answers."""
    regional = {'http://azure.archive.ubuntu.com/ubuntu/'}
    status, output, lists = refresh(tmp_path / 'main', to_local(MAIN_REWRITE, mirror, regional), mirror['key'])
    assert status != 0 and not lists, output
    assert 'InRelease' in output and 'Could not connect' in output

    configured = configure(tmp_path, RUNNER_MIRRORS)
    status, output, lists = refresh(tmp_path / 'fix', to_local(configured, mirror, regional), mirror['key'])
    assert status == 0, output
    assert lists, 'the signed package index must be installed from the fallback mirror'
    assert '/dists/noble/InRelease' in mirror['server'].requests


def test_healthy_primary_is_used_without_touching_regional_fallback(tmp_path, mirror):
    configured = configure(tmp_path, RUNNER_MIRRORS)
    # Only the primary archive answers; the regional entry is a refused port.
    status, output, lists = refresh(tmp_path, to_local(configured, mirror, {'https://archive.ubuntu.com/ubuntu/'}),
                                    mirror['key'])
    assert status == 0 and lists, output
    assert 'Could not connect' not in output and 'Ign:' not in output, output


def test_fallback_mirror_still_requires_the_archive_signature(tmp_path, mirror):
    """A fallback serving an index signed by another key fails closed."""
    configured = configure(tmp_path, RUNNER_MIRRORS)
    other = _signed_repository(tmp_path / 'other')
    status, output, lists = refresh(tmp_path, to_local(configured, mirror, {'http://azure.archive.ubuntu.com/ubuntu/'}),
                                    other)
    assert status != 0 and not lists, output
    assert 'NO_PUBKEY' in output or 'not signed' in output or 'signature' in output.lower(), output


# A valid list whose entries omit ``priority``. APT ranks such entries after every
# explicit priority, so the regional fallback must not get a lower number than them.
UNRANKED_MIRRORS = ('http://azure.archive.ubuntu.com/ubuntu/\n'
                    'https://archive.ubuntu.com/ubuntu/\n')


def test_omitted_priorities_still_rank_primary_ahead_of_regional_fallback(tmp_path):
    configured = configure(tmp_path, UNRANKED_MIRRORS)
    assert configured == ('https://archive.ubuntu.com/ubuntu/\tpriority:1\n'
                          'http://azure.archive.ubuntu.com/ubuntu/\tpriority:2\n')
    assert configure(tmp_path, configured) == configured
    # Mixed: an explicit regional priority and an unranked security entry.
    mixed = configure(tmp_path / 'mixed', '# runner list\n'
                      'http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n'
                      'https://security.ubuntu.com/ubuntu/\n')
    assert mixed == ('# runner list\n'
                     'https://archive.ubuntu.com/ubuntu/\tpriority:1\n'
                     'https://security.ubuntu.com/ubuntu/\tpriority:2\n'
                     'http://azure.archive.ubuntu.com/ubuntu/\tpriority:3\n')


def test_omitted_priorities_use_healthy_primary_without_touching_fallback(tmp_path, mirror):
    configured = configure(tmp_path, UNRANKED_MIRRORS)
    status, output, lists = refresh(tmp_path, to_local(configured, mirror, {'https://archive.ubuntu.com/ubuntu/'}),
                                    mirror['key'])
    assert status == 0 and lists, output
    assert 'Could not connect' not in output and 'Ign:' not in output, output



def test_stalled_primary_reaches_signed_fallback_within_setup_budget(tmp_path, mirror):
    # Model a connected archive that never produces headers, not a refused port.
    release = threading.Event()

    class Stalled(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            release.wait(timeout=30)

    with http.server.ThreadingHTTPServer(('127.0.0.2', 0), Stalled) as primary:
        thread = threading.Thread(target=primary.serve_forever, daemon=True)
        thread.start()
        try:
            configured = configure(tmp_path, RUNNER_MIRRORS)
            configured = configured.replace('https://archive.ubuntu.com/ubuntu/',
                                            f'http://127.0.0.2:{primary.server_port}/')
            configured = configured.replace('https://security.ubuntu.com/ubuntu/', mirror['dead'] + '/')
            configured = configured.replace('http://azure.archive.ubuntu.com/ubuntu/', mirror['live'] + '/')
            # Disable internal retries only in this fixture to isolate one inactivity timeout.
            # The runner still retries; the fixture's deadline distinguishes 10s from 30s.
            options = tmp_path / 'etc-apt/apt.conf.d/99-mrpatchy-ci-network'
            status, output, lists = refresh(tmp_path, configured, mirror['key'],
                                            transport_config=options, retries=0, timeout=24)
            assert status == 0, output
            assert lists and '/dists/noble/InRelease' in mirror['server'].requests
        finally:
            release.set()
            primary.shutdown()
            thread.join(timeout=2)
