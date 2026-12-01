"""Controller APT index refresh survives a short mirror outage without weakening verification (#1899)."""
import base64
import functools
import gzip
import hashlib
import http.server
import shutil
import socket
import threading
import time
from datetime import datetime, timezone, timedelta
from email.utils import format_datetime

import pytest

from app import apt

# Exact failure from the #2007 Ubuntu SSH job (run 46661111927, job 142699285232).
CI_FAILURE = (
    'Get:1 http://archive.ubuntu.com/ubuntu noble InRelease [256 kB]\n'
    'Ign:2 http://security.ubuntu.com/ubuntu noble-security InRelease\n'
    'Err:2 http://security.ubuntu.com/ubuntu noble-security InRelease\n'
    '  Connection failed [IP: 185.125.190.82 80]\n'
    'Fetched 22.6 MB in 2min 16s (167 kB/s)\n'
    'Reading package lists...\n'
    'E: Failed to fetch http://security.ubuntu.com/ubuntu/dists/noble-security/InRelease  '
    'Connection failed [IP: 185.125.190.82 80]\n'
    'E: Some index files failed to download. They have been ignored, or old ones used instead.\n'
)


@pytest.mark.parametrize('text', [
    CI_FAILURE,
    'E: Failed to fetch http://127.0.0.1:1/dists/stable/InRelease  Could not connect to 127.0.0.1:1 (127.0.0.1). '
    '- connect (111: Connection refused)\n',
    'E: Failed to fetch http://mirror.example/dists/stable/InRelease  Temporary failure resolving \'mirror.example\'\n',
    'E: Failed to fetch http://mirror.example/dists/stable/InRelease  503  Service Unavailable [IP: 192.0.2.1 80]\n'
    'E: The repository \'http://mirror.example stable InRelease\' is not signed.\n',
])
def test_network_fetch_failures_are_transient(text):
    assert apt.transient_update_failure(text)


@pytest.mark.parametrize('text', [
    # A verification failure is never retried, even when another repository also lost its connection.
    CI_FAILURE + 'W: GPG error: http://mirror.example stable InRelease: The following signatures were invalid: BADSIG 0123\n',
    'E: Failed to fetch http://mirror.example/dists/stable/main/binary-arm64/Packages.gz  Hash Sum mismatch\n',
    'W: GPG error: http://mirror.example stable InRelease: NO_PUBKEY 0123456789ABCDEF\n'
    'E: The repository \'http://mirror.example stable InRelease\' is not signed.\n',
    'E: Release file for http://mirror.example/dists/stable/InRelease is expired (invalid since 1d).\n',
    'E: Failed to fetch http://mirror.example/dists/stable/InRelease  404  Not Found [IP: 192.0.2.1 80]\n',
    'E: Malformed entry 1 in list file /etc/apt/sources.list\n',
    # Mixed diagnostics (#2010 review): an independent permanent failure vetoes the retry.
    CI_FAILURE + 'E: Failed to fetch http://other.example/dists/stable/InRelease  404  Not Found [IP: 192.0.2.2 80]\n',
    CI_FAILURE + ("E: Repository 'http://other.example stable InRelease' changed its 'Origin' value from 'Old' to 'New'\n"
                  'N: This must be accepted explicitly before updates for this repository can be applied.\n'),
    # "Not signed" for a source whose own fetch did not fail transiently is not secondary.
    ('E: Failed to fetch http://mirror.example/dists/stable/InRelease  503  Service Unavailable [IP: 192.0.2.1 80]\n'
     "E: The repository 'http://other.example stable InRelease' is not signed.\n"),
])
def test_verification_and_configuration_failures_are_not_transient(text):
    assert not apt.transient_update_failure(text)


def test_update_retries_transient_failure_then_returns_output(monkeypatch):
    calls, sleeps = [], []

    def run(cfg, args):
        calls.append(args)
        if len(calls) == 1:
            raise RuntimeError(CI_FAILURE)
        return 'Hit:1 http://security.ubuntu.com/ubuntu noble-security InRelease\n'
    monkeypatch.setattr(apt, 'run', run)
    log = apt.update('cfg', sleep=sleeps.append)
    assert calls == [['apt-get', 'update']] * 2 and sleeps == [apt.UPDATE_RETRY_DELAYS[0]]
    assert log.startswith('APT index refresh attempt 1 lost a repository connection')
    assert log.endswith('Hit:1 http://security.ubuntu.com/ubuntu noble-security InRelease\n')


def test_update_is_bounded_and_fails_closed(monkeypatch):
    calls, sleeps = [], []
    monkeypatch.setattr(apt, 'run', lambda cfg, args: calls.append(args) or (_ for _ in ()).throw(RuntimeError(CI_FAILURE)))
    with pytest.raises(RuntimeError, match='Connection failed'):
        apt.update('cfg', sleep=sleeps.append)
    assert len(calls) == len(apt.UPDATE_RETRY_DELAYS) + 1 and sleeps == list(apt.UPDATE_RETRY_DELAYS)


@pytest.mark.parametrize('error', [RuntimeError('W: GPG error: x: NO_PUBKEY 0123\nE: Failed to fetch x  Connection failed\n'),
                                   TimeoutError('Operation timed out; verify target state before retrying')])
def test_update_does_not_retry_verification_failures_or_stalls(monkeypatch, error):
    calls, sleeps = [], []
    monkeypatch.setattr(apt, 'run', lambda cfg, args: calls.append(args) or (_ for _ in ()).throw(error))
    with pytest.raises(type(error)):
        apt.update('cfg', sleep=sleeps.append)
    assert len(calls) == 1 and sleeps == []


def test_every_controller_index_refresh_uses_bounded_update():
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / 'app'
    for path in root.rglob('*.py'):
        if 'target' in path.relative_to(root).parts:
            continue
        text = path.read_text().replace(' ', '')
        assert "['apt-get','update']" not in text or path.name == 'apt.py', path


# --------------------------------------------------------------------------- real APT

def _signed_repository(tmp_path):
    from pgpy import PGPKey, PGPUID, PGPMessage
    from pgpy.constants import PubKeyAlgorithm, KeyFlags, HashAlgorithm, SymmetricKeyAlgorithm, CompressionAlgorithm
    signing = PGPKey.new(PubKeyAlgorithm.RSAEncryptOrSign, 2048)
    signing.add_uid(PGPUID.new('Mr Patchy Test', email='test@example.invalid'), usage={KeyFlags.Sign},
                    hashes=[HashAlgorithm.SHA256], ciphers=[SymmetricKeyAlgorithm.AES256],
                    compression=[CompressionAlgorithm.ZLIB])
    repo = tmp_path / 'repo'; dist = repo / 'dists/stable'; binary = dist / 'main/binary-arm64'
    binary.mkdir(parents=True)
    packages = (b'Package: patchy-test\nVersion: 2.0-1\nArchitecture: arm64\nMaintainer: Test <test@example.invalid>\n'
                b'Description: Integration fixture\nFilename: pool/patchy-test.deb\nSize: 1\nSHA256: ' + b'0' * 64 + b'\n\n')
    (binary / 'Packages').write_bytes(packages); (binary / 'Packages.gz').write_bytes(gzip.compress(packages))
    now = datetime.now(timezone.utc)
    release = ('Origin: Patchy Test\nLabel: Patchy Test\nSuite: stable\nCodename: stable\nArchitectures: arm64\n'
               'Components: main\nDate: ' + format_datetime(now) + '\nValid-Until: '
               + format_datetime(now + timedelta(days=1)) + '\nSHA256:\n')
    for name in ['Packages', 'Packages.gz']:
        data = (binary / name).read_bytes()
        release += f' {hashlib.sha256(data).hexdigest()} {len(data)} main/binary-arm64/{name}\n'
    message = PGPMessage.new(release, cleartext=True)
    message |= signing.sign(message, hash=HashAlgorithm.SHA256)
    (dist / 'InRelease').write_text(str(message))
    return repo, bytes(signing.pubkey)


def _inventory(port, key):
    return {'architecture': 'arm64', 'foreign_architectures': [], 'machine_id': 'a' * 32,
            'status': 'Package: patchy-test\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.0-1\n'
                      'Maintainer: Test <test@example.invalid>\nDescription: Integration fixture\n\n',
            'keys': {'/etc/apt/keyrings/test.gpg': base64.b64encode(key).decode()},
            'files': {'/etc/apt/sources.list': f'deb [signed-by=/etc/apt/keyrings/test.gpg] http://127.0.0.1:{port} stable main\n'}}


class _Quiet(http.server.SimpleHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass


@pytest.mark.skipif(not shutil.which('apt-get'), reason='APT required')
@pytest.mark.parametrize('outage', [0.5, None])
def test_real_apt_refresh_recovers_from_short_mirror_outage(tmp_path, monkeypatch, outage):
    """The mirror refuses connections, then comes back. Before #1899 the controller failed the refresh;
    a persistent outage still fails closed after the bounded attempts."""
    repo, key = _signed_repository(tmp_path)
    probe = socket.socket(); probe.bind(('127.0.0.1', 0)); port = probe.getsockname()[1]; probe.close()
    servers, started = [], time.monotonic()

    def serve_later():
        time.sleep(outage)
        server = http.server.ThreadingHTTPServer(('127.0.0.1', port), functools.partial(_Quiet, directory=str(repo)))
        servers.append(server); server.serve_forever()
    if outage is not None:
        threading.Thread(target=serve_later, daemon=True).start()
    monkeypatch.setattr(apt, 'DATA', tmp_path / 'central')
    monkeypatch.setattr(apt, 'UPDATE_RETRY_DELAYS', (2, 1))
    runs = []
    real_run = apt.run
    monkeypatch.setattr(apt, 'run', lambda cfg, args: runs.append(args[:2]) or real_run(cfg, args))
    try:
        if outage is None:
            with pytest.raises(RuntimeError, match='Could not connect'):
                apt.refresh('retry-test', _inventory(port, key), {})
            assert runs == [['apt-get', 'update']] * 3
            return
        rows, log = apt.refresh('retry-test', _inventory(port, key), {})
        assert rows[0]['candidate'] == '2.0-1', rows
        assert 'attempt 1 lost a repository connection' in log
        assert runs[:2] == [['apt-get', 'update']] * 2
    finally:
        while outage is not None and not servers and time.monotonic() - started < outage + 5:
            time.sleep(.05)
        for server in servers:
            server.shutdown(); server.server_close()
