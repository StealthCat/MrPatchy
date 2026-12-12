"""Native HTTP notification reconnect against separate controller processes."""
from contextlib import contextmanager
import json
import re
import subprocess
import sys
import time

import httpx
import pytest

from app.db import Session
from app.identity import User
from tests.test_notification_api import add_user, login


CONTROLLER = """
from pathlib import Path
import socket
import sys

import uvicorn
from app.main import app

# The test fixture already initialized the schema and private key. Serve only
# the ASGI app here so each child cannot start workers or bootstrap shared state.
with socket.socket() as listener:
    listener.bind(('127.0.0.1', 0))
    address = 'http://127.0.0.1:' + str(listener.getsockname()[1])
    Path(sys.argv[1]).write_text(address, encoding='ascii')
    config = uvicorn.Config(app, lifespan='off', log_level='warning', access_log=False)
    uvicorn.Server(config).run(sockets=[listener])
"""

PUBLISH = """
from app.db import Session
from tests.test_notification_api import publish

with Session.begin() as session:
    visible = publish(session, 'worker-visible')
    private = publish(session, 'worker-admin-only', 'admin')
    print(visible.id, private.id)
"""


@contextmanager
def controller(marker, log_path, cookie):
    with log_path.open('w+', encoding='utf-8') as log:
        process = subprocess.Popen(
            [sys.executable, '-c', CONTROLLER, str(marker)],
            stdout=log, stderr=log,
        )
        try:
            deadline = time.monotonic() + 20
            address = ''
            with httpx.Client(trust_env=False, timeout=0.5) as probe:
                while process.poll() is None and time.monotonic() < deadline:
                    if marker.exists():
                        address = marker.read_text(encoding='ascii')
                        if re.fullmatch(r'http://127\.0\.0\.1:\d+', address):
                            try:
                                if probe.get(address + '/healthz').status_code == 200:
                                    break
                            except httpx.TransportError:
                                pass
                    time.sleep(0.05)
                else:
                    log.seek(0)
                    pytest.fail(f'Fixture controller did not start: {log.read()}')
            with httpx.Client(base_url=address, cookies={'mrpatchy': cookie},
                              trust_env=False, timeout=8) as client:
                yield client
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=8)


def read_frame(lines):
    fields = {}
    for line in lines:
        if not line and fields:
            return fields
        if ': ' in line and not line.startswith(':'):
            key, value = line.split(': ', 1)
            fields[key] = value
    pytest.fail('Notification stream ended before a frame arrived')


def notification_cursor(frame):
    assert frame['event'] == 'notifications'
    cursor = frame['id']
    assert re.fullmatch(r'[a-f0-9]{64}', cursor)
    assert json.loads(frame['data']) == {'cursor': cursor}
    assert frame['retry'] == '3000'
    return cursor


def test_controller_reconnect_catches_up_worker_events_and_closes_revoked_session(admin, tmp_path):
    add_user('stream-reader', 'viewer')
    login(admin, 'stream-reader')
    cookie = admin.cookies.get('mrpatchy')
    assert cookie
    baseline = admin.get('/api/notifications/arrivals').json()['cursor']

    with controller(tmp_path / 'first.address', tmp_path / 'first.log', cookie) as first:
        with first.stream('GET', '/api/notifications/stream') as stream:
            assert stream.status_code == 200
            assert stream.headers['content-type'].startswith('text/event-stream')
            assert stream.headers['x-accel-buffering'] == 'no'
            old_cursor = notification_cursor(read_frame(stream.iter_lines()))

    published = subprocess.run([sys.executable, '-c', PUBLISH], capture_output=True,
                               text=True, timeout=20, check=True)
    visible_id, private_id = published.stdout.split()
    assert visible_id != private_id

    with controller(tmp_path / 'next.address', tmp_path / 'next.log', cookie) as next_controller:
        with next_controller.stream('GET', '/api/notifications/stream',
                                    headers={'Last-Event-ID': old_cursor}) as stream:
            assert stream.status_code == 200
            lines = stream.iter_lines()
            assert notification_cursor(read_frame(lines)) != old_cursor

            arrivals = next_controller.get('/api/notifications/arrivals', params={'after': baseline})
            history = next_controller.get('/api/notifications')
            unread = next_controller.get('/api/notifications/unread-count')
            for response in (arrivals, history, unread):
                assert response.status_code == 200
            assert [item['id'] for item in arrivals.json()['items']] == [visible_id]
            assert [item['id'] for item in history.json()['items']] == [visible_id]
            assert unread.json() == {'unread': 1}

            with Session.begin() as session:
                session.get(User, 'stream-reader').enabled = False
            assert read_frame(lines) == {'event': 'close', 'data': '{}'}
            assert list(lines) == []
        assert next_controller.get('/api/notifications').status_code == 401
