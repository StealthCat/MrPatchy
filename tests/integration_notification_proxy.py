"""Real Compose/Caddy HTTPS notification stream and authoritative catch-up."""
import json
import re
import ssl
import subprocess
import uuid

import httpx


COMPOSE = ['docker', 'compose', '--env-file', '.env.ci']
STREAM = '/api/notifications/stream'
REASON = 'A disposable Compose worker published this notice.'
PUBLISH = """
import sys

from app.db import Session
from app.notifications import publish

with Session.begin() as session:
    event, created = publish(
        session, source='ci-notification-proxy', kind='attention',
        subject_type='job', subject_id=sys.argv[1], subject_revision='1',
        severity='info', reason=sys.argv[2], minimum_role='admin',
    )
    assert created
    identifier = event.id
print(identifier)
"""


def publish_from_worker():
    result = subprocess.run(
        [*COMPOSE, 'exec', '-T', '-u', 'mrpatchy', 'worker', 'python', '-c',
         PUBLISH, uuid.uuid4().hex, REASON],
        check=True, capture_output=True, text=True, timeout=25,
    )
    identifier = result.stdout.strip()
    assert re.fullmatch(r'[0-9a-f]{64}', identifier)
    return identifier


def read_cursor(lines):
    fields = {}
    for line in lines:
        if not line and fields:
            break
        if ': ' in line and not line.startswith(':'):
            key, value = line.split(': ', 1)
            fields[key] = value
    assert fields.get('event') == 'notifications', fields
    cursor = fields['id']
    assert re.fullmatch(r'[0-9a-f]{64}', cursor)
    assert json.loads(fields['data']) == {'cursor': cursor}
    return cursor


def verify(client):
    with client.stream('GET', STREAM) as anonymous:
        assert anonymous.status_code == 401

    login = client.post('/api/login', json={'password': 'ci-disposable-password-only'})
    login.raise_for_status()
    baseline = client.get('/api/notifications/arrivals')
    baseline.raise_for_status()
    after = baseline.json()['cursor']

    with client.stream('GET', STREAM) as stream:
        stream.raise_for_status()
        assert stream.headers['content-type'].startswith('text/event-stream')
        assert stream.headers['cache-control'] == 'no-store'
        lines = stream.iter_lines()
        original_cursor = read_cursor(lines)
        event_id = publish_from_worker()
        assert read_cursor(lines) != original_cursor, 'Live stream did not invalidate after the worker commit'

    arrivals = client.get('/api/notifications/arrivals', params={'after': after})
    arrivals.raise_for_status()
    item = next(item for item in arrivals.json()['items'] if item['id'] == event_id)
    assert item['reason'] == REASON and not item['read']


if __name__ == '__main__':
    context = ssl.create_default_context(cafile='/tmp/mrpatchy-ci-root.crt')
    with httpx.Client(base_url='https://localhost', verify=context,
                      trust_env=False, timeout=10) as client:
        verify(client)
    print('Authenticated notification stream and worker catch-up passed through Caddy HTTPS.')
