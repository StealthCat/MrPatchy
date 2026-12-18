"""Database pagination limits and shutdown with an open event stream."""
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time

import httpx
import pytest


@pytest.mark.parametrize('path', [
    '/api/jobs?offset=', '/api/audit?offset=', '/api/audit/entries/',
    '/api/audit/export?after=', '/api/patch-attention?offset=',
    '/api/firmware/compliance?offset=', '/api/notifications/arrivals?after=',
])
def test_oversized_database_integer(admin, path):
    for value in (2**63, -(2**63)-1):
        result = admin.get(path + str(value))
        assert result.status_code == 400, result.text
        assert 'database range' in result.text and len(result.text) < 128


@pytest.mark.parametrize('path', ['/api/jobs?offset=', '/api/audit?offset=', '/api/audit/export?after='])
def test_largest_database_integer(admin, path):
    assert admin.get(path + str(2**63-1)).status_code == 200


@pytest.mark.skipif(os.name != 'posix', reason='Requires POSIX SIGTERM and descriptor inheritance')
def test_controller_stops_with_open_stream(tmp_path):
    root = Path(__file__).resolve().parents[1]
    command = next(line[4:] for line in (root/'Dockerfile').read_text().splitlines() if line.startswith('CMD '))
    args = json.loads(command)
    env = dict(os.environ, DATA_DIR=str(tmp_path), TLS_DIR=str(tmp_path/'tls'),
               DATABASE_URL='', COOKIE_SECURE='false', DISABLE_SCHEDULER='1',
               ADMIN_PASSWORD='test-only-stream-shutdown')
    env.pop('TEST_DATABASE_URL', None)
    with socket.socket() as listener, (tmp_path/'controller.log').open('w+') as log:
        listener.bind(('127.0.0.1', 0))
        base = 'http://127.0.0.1:' + str(listener.getsockname()[1])
        args[args.index('--host'):args.index('--port')+2] = ['--fd', str(listener.fileno())]
        process = subprocess.Popen([sys.executable, '-m', *args], cwd=root, env=env,
                                   pass_fds=(listener.fileno(),), stdout=log, stderr=log)
        try:
            with httpx.Client(base_url=base, trust_env=False, timeout=8) as client:
                start = time.monotonic()
                while True:
                    try:
                        if client.get('/healthz').status_code == 200:
                            break
                    except httpx.ConnectError:
                        pass
                    if process.poll() is not None or time.monotonic()-start > 30:
                        log.seek(0)
                        pytest.fail(log.read()[-1500:])
                    time.sleep(0.1)
                client.post('/api/login', json={'password':env['ADMIN_PASSWORD']}).raise_for_status()
                with client.stream('GET', '/api/notifications/stream') as response:
                    response.raise_for_status()
                    assert next(response.iter_lines())
                    process.terminate()
                    process.wait(timeout=9)
            log.seek(0)
            assert 'Application shutdown complete.' in log.read()
            with sqlite3.connect(tmp_path/'mrpatchy.db') as db:
                rows = db.execute("SELECT value FROM settings WHERE key LIKE 'controller-node:%'").fetchall()
                assert [json.loads(row[0])['state'] for row in rows] == ['stopped']
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
