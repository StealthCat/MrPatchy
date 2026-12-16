import asyncio

import pytest
from starlette.requests import ClientDisconnect, Request
from sqlalchemy import select
from fastapi.testclient import TestClient

from app import main, notifications
from app.db import Audit, Session, Setting
from app.identity import User
from app.security import password_hash
from app.security import token_hash
from app.main import (_notification_sse, _notification_stream_session,
                      notification_streams)


PASSWORD = 'notification-test-password'


def add_user(username, role):
    with Session() as session:
        session.add(User(username=username, password=password_hash(PASSWORD), role=role))
        session.commit()


def login(client, username):
    result = client.post('/api/login', json={'username': username, 'password': PASSWORD})
    assert result.status_code == 200
    client.headers['X-CSRF-Token'] = result.json()['csrf']


def publish(session, subject_id, minimum_role='viewer', now=100, **changes):
    values = {
        'source': 'operations', 'kind': 'attention', 'subject_type': 'job',
        'subject_id': subject_id, 'subject_revision': 'revision-1',
        'severity': 'high', 'reason': 'A bounded fixture needs human attention.',
        'deep_link': '#/operations?job=' + subject_id,
        'minimum_role': minimum_role, 'now': now,
    }
    values.update(changes)
    event, _ = notifications.publish(
        session, **values)
    return event


def seed_events():
    with Session() as session:
        first = publish(session, 'viewer-first', now=300)
        second = publish(session, 'viewer-second', now=200)
        operator = publish(session, 'operator-only', 'operator', now=100)
        session.commit()
        return first.id, second.id, operator.id


def test_dismiss_all_is_per_account_role_filtered_and_revision_scoped(admin):
    add_user('reader', 'viewer')
    with Session() as session:
        ids = [publish(session, str(i)).id for i in range(105)]
        hidden = publish(session, 'private', 'operator').id
        session.commit()
    login(admin, 'reader')
    endpoint = '/api/notifications/dismiss-all'
    assert admin.post('/api/notifications/' + ids[0] + '/read', json={'revision': 1}).is_success
    assert admin.post(endpoint).json() == {'dismissed': 105}
    assert admin.post(endpoint).json() == {'dismissed': 0}
    assert admin.get('/api/notifications').json()['total'] == 0
    assert admin.get('/api/notifications/unread-count').json() == {'unread': 0}
    with Session() as session:
        assert notifications.unread_count(session, 'admin') == 106
        assert session.get(notifications.NotificationUserState, (hidden, 'reader')) is None
        publish(session, '0', subject_revision='next')
        session.commit()
    assert admin.post('/api/notifications/' + ids[1] + '/restore', json={'revision': 1}).is_success
    page = admin.get('/api/notifications').json()
    assert {i['id']: i['read'] for i in page['items']} == {ids[0]: False, ids[1]: True}


def test_list_count_role_filter_and_pagination_use_authenticated_identity(admin):
    add_user('reader', 'viewer')
    first, second, operator = seed_events()
    login(admin, 'reader')

    count = admin.get('/api/notifications/unread-count')
    assert count.status_code == 200 and count.json() == {'unread': 2}
    page = admin.get('/api/notifications?limit=1&offset=0').json()
    assert page['total'] == 2 and page['more'] is True
    assert page['offset'] == 0 and page['limit'] == 1
    assert [item['id'] for item in page['items']] == [first]
    assert set(page['items'][0]) == {
        'id', 'revision', 'source', 'kind', 'subject_type', 'subject_id',
        'host_id', 'severity', 'reason', 'deep_link', 'lifecycle', 'created',
        'read', 'dismissed'}
    last = admin.get('/api/notifications?limit=1&offset=1').json()
    assert [item['id'] for item in last['items']] == [second]
    assert last['more'] is False and operator not in {item['id'] for item in page['items'] + last['items']}

    assert admin.get('/api/notifications?limit=0').status_code == 400
    assert admin.get('/api/notifications?limit=101').status_code == 400
    assert admin.get('/api/notifications?offset=-1').status_code == 400


def test_list_filters_are_authoritative_and_keep_role_boundaries(admin):
    add_user('reader', 'viewer')
    with Session() as session:
        match = publish(session, 'matching', source='scanner', severity='critical',
                        host_id='host-1', now=400)
        publish(session, 'wrong-source', source='operations', severity='critical',
                host_id='host-1', now=300)
        publish(session, 'wrong-severity', source='scanner', severity='info',
                host_id='host-1', now=200)
        publish(session, 'higher-role', 'operator', source='scanner',
                severity='critical', host_id='host-1', now=100)
        session.commit()
    login(admin, 'reader')

    page = admin.get('/api/notifications?severity=critical&source=scanner&host_id=host-1').json()
    assert page['total'] == 1 and [item['id'] for item in page['items']] == [match.id]
    assert admin.post(f'/api/notifications/{match.id}/read', json={'revision': 1}).status_code == 200
    assert admin.get('/api/notifications?severity=critical&source=scanner&host_id=host-1&unread_only=true').json()['total'] == 0

    for query in ('severity=urgent', 'source=Scanner', 'source=' + 'x' * 41,
                  'host_id=' + 'x' * 37):
        assert admin.get('/api/notifications?' + query).status_code == 400


def test_read_and_dismiss_are_csrf_protected_isolated_and_revision_bound(admin):
    add_user('reader', 'viewer')
    add_user('other-reader', 'viewer')
    first, _, operator = seed_events()
    login(admin, 'reader')
    csrf = admin.headers.pop('X-CSRF-Token')
    assert admin.post(f'/api/notifications/{first}/read', json={'revision': 1}).status_code == 403
    admin.headers['X-CSRF-Token'] = csrf

    read = admin.post(f'/api/notifications/{first}/read', json={'revision': 1})
    assert read.status_code == 200
    assert read.json()['read_revision'] == 1 and read.json()['dismissed_revision'] == 0
    assert admin.get('/api/notifications/unread-count').json() == {'unread': 1}

    dismissed = admin.post(f'/api/notifications/{first}/dismiss', json={'revision': 1})
    assert dismissed.status_code == 200
    assert dismissed.json()['read_revision'] == dismissed.json()['dismissed_revision'] == 1
    assert first not in {item['id'] for item in admin.get('/api/notifications').json()['items']}
    included = admin.get('/api/notifications?include_dismissed=true').json()['items']
    assert next(item for item in included if item['id'] == first)['dismissed'] is True

    # A lower-role account cannot infer that a higher-role event exists.
    assert admin.post(f'/api/notifications/{operator}/read', json={'revision': 1}).status_code == 404
    assert admin.post('/api/notifications/not-an-id/read', json={'revision': 1}).status_code == 404
    assert admin.post(f'/api/notifications/{first}/read', json={'revision': 2}).status_code == 400
    assert admin.post(f'/api/notifications/{first}/read', json={'revision': True}).status_code == 422

    login(admin, 'other-reader')
    assert admin.get('/api/notifications/unread-count').json() == {'unread': 2}
    other = admin.get('/api/notifications?include_dismissed=true').json()['items']
    assert next(item for item in other if item['id'] == first)['dismissed'] is False

    with Session() as session:
        actions = list(session.scalars(select(Audit.action).where(
            Audit.action.in_(['read notification', 'dismiss notification']))
            .order_by(Audit.id)))
        assert actions == ['read notification', 'dismiss notification']


def test_old_tab_revision_does_not_mark_changed_notification_read(admin):
    add_user('reader', 'viewer')
    first, _, _ = seed_events()
    login(admin, 'reader')
    with Session() as session:
        notifications.publish(
            session, source='operations', kind='attention', subject_type='job',
            subject_id='viewer-first', subject_revision='revision-2',
            severity='critical', reason='The condition escalated.',
            deep_link='#/operations?job=viewer-first', minimum_role='viewer', now=400)
        session.commit()

    stale = admin.post(f'/api/notifications/{first}/read', json={'revision': 1})
    assert stale.status_code == 200 and stale.json()['read_revision'] == 1
    rows = admin.get('/api/notifications?unread_only=true').json()['items']
    changed = next(item for item in rows if item['id'] == first)
    assert changed['revision'] == 2 and changed['read'] is False


def test_stream_requires_authentication_and_reports_capacity(admin, monkeypatch):
    anonymous = TestClient(admin.app)
    try:
        assert anonymous.get('/api/notifications/stream').status_code == 401
    finally:
        anonymous.close()
    add_user('reader', 'viewer')
    login(admin, 'reader')
    monkeypatch.setattr(notification_streams, 'acquire', lambda: False)
    result = admin.get('/api/notifications/stream')
    assert result.status_code == 429
    assert result.json() == {'detail': 'Notification stream capacity reached'}
    assert result.headers['retry-after'] == '3'


@pytest.mark.parametrize('phase', ['headers', 'event'])
def test_disconnected_notification_response_returns_its_slot(admin, monkeypatch, phase):
    add_user('reader', 'viewer')
    login(admin, 'reader')
    token = admin.cookies.get('mrpatchy')
    with Session() as session:
        generation = session.get(Setting, 'session:' + token_hash(token)).value['generation']
    gate = notifications.StreamConnections(1)
    monkeypatch.setattr(main, 'notification_streams', gate)

    async def exercise():
        scope = {
            'type': 'http', 'asgi': {'spec_version': '2.4'}, 'method': 'GET',
            'headers': [(b'cookie', b'mrpatchy=' + token.encode())],
        }

        async def receive():
            await asyncio.Event().wait()

        async def send(message):
            if message['type'] == 'http.response.body':
                assert b'event: notifications' in message['body']
            assert gate.active == 1
            if phase == 'headers' or message['type'] == 'http.response.body':
                raise OSError('Fixture connection closed')

        for _ in range(2):
            response = await main.notification_stream(
                Request(scope, receive), {'username': 'reader', 'generation': generation, 'role': 'viewer'},
            )
            with pytest.raises(ClientDisconnect):
                await response(scope, receive, send)
            # Keep the response alive. Cleanup should precede garbage collection.
            assert gate.active == 0

    asyncio.run(exercise())


@pytest.mark.parametrize('blocked_message', ['http.response.start', 'http.response.body'])
@pytest.mark.parametrize('spec, disconnect', [('2.3', TimeoutError), ('2.4', ClientDisconnect)])
def test_notification_write_deadline_returns_slot(monkeypatch, blocked_message, spec, disconnect):
    gate = notifications.StreamConnections(1)
    monkeypatch.setattr(main, 'notification_streams', gate)
    monkeypatch.setattr(main._NotificationStreamResponse, '_write_timeout', 0.02, raising=False)

    async def events():
        yield 'event: notifications'
        pytest.fail('The stream cannot produce another event while a write is blocked')

    async def exercise():
        scope = {'type': 'http', 'asgi': {'spec_version': spec}}
        cancelled = asyncio.Event()

        async def receive():
            await asyncio.Event().wait()

        async def blocked_send(message):
            if message['type'] == blocked_message:
                try:
                    await asyncio.Event().wait()
                finally:
                    cancelled.set()

        response = main._NotificationStreamResponse(events())
        task = asyncio.create_task(response(scope, receive, blocked_send))
        done, _ = await asyncio.wait({task}, timeout=1)
        if not done:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            pytest.fail('The pending transport write exceeded its deadline')
        with pytest.raises(disconnect):
            task.result()
        assert cancelled.is_set()
        assert gate.active == 0

        async def healthy_events():
            yield 'first event'
            yield 'second event'

        delivered = []

        async def healthy_send(message):
            if message['type'] == 'http.response.body' and message['more_body']:
                delivered.append(message['body'])

        response = main._NotificationStreamResponse(healthy_events())
        await response(scope, receive, healthy_send)
        assert delivered == [b'first event', b'second event']
        assert gate.active == 0

    asyncio.run(exercise())



def test_stream_session_rechecks_generation_enablement_and_expiry(admin):
    add_user('reader', 'viewer')
    login(admin, 'reader')
    token = admin.cookies.get('mrpatchy')
    key = 'session:' + token_hash(token)
    with Session() as session:
        row = session.get(Setting, key)
        generation = row.value['generation']
        assert _notification_stream_session(session, key, 'reader', generation, 'viewer')
        user = session.get(User, 'reader')
        user.role = 'operator'
        session.commit()
        assert not _notification_stream_session(session, key, 'reader', generation, 'viewer')
        user.role = 'viewer'
        user.generation += 1
        session.commit()
        assert not _notification_stream_session(session, key, 'reader', generation, 'viewer')


def test_stream_frame_contains_only_valid_cursor_and_reconnect_metadata():
    cursor = 'a' * 64
    assert _notification_sse(cursor) == (
        'id: ' + cursor + '\nretry: 3000\nevent: notifications\n'
        'data: {"cursor":"' + cursor + '"}\n\n')


def test_read_batch_marks_only_shown_revisions_and_reports_unavailable(admin):
    add_user('reader', 'viewer')
    first, second, operator = seed_events()
    login(admin, 'reader')
    shown = admin.get('/api/notifications').json()['items']
    assert {item['id'] for item in shown} == {first, second}
    # The first event escalates after the page was loaded.
    with Session() as session:
        publish(session, 'viewer-first', subject_revision='revision-2',
                severity='critical', reason='The condition escalated.', now=500)
        session.commit()
    csrf = admin.headers.pop('X-CSRF-Token')
    body = {'items': [{'id': item['id'], 'revision': item['revision']} for item in shown]
            + [{'id': operator, 'revision': 1}, {'id': 'f' * 64, 'revision': 1}]}
    assert admin.post('/api/notifications/read-batch', json=body).status_code == 403
    admin.headers['X-CSRF-Token'] = csrf

    result = admin.post('/api/notifications/read-batch', json=body)
    assert result.status_code == 200
    # Hidden and missing events are indistinguishable and never written.
    assert result.json() == {'marked': 2, 'already_read': 0, 'unavailable': 2}
    unread = admin.get('/api/notifications?unread_only=true').json()['items']
    assert [(item['id'], item['revision']) for item in unread] == [(first, 2)]
    assert admin.get('/api/notifications/unread-count').json() == {'unread': 1}

    repeat = admin.post('/api/notifications/read-batch', json=body).json()
    assert repeat == {'marked': 0, 'already_read': 2, 'unavailable': 2}
    with Session() as session:
        states = session.scalars(select(notifications.NotificationUserState)).all()
        assert {(state.username, state.event_id) for state in states} == {
            ('reader', first), ('reader', second)}
        assert all(state.dismissed_revision == 0 for state in states)
        actions = list(session.scalars(select(Audit.action).where(
            Audit.action == 'read notifications')))
        assert actions == ['read notifications']

    add_user('other-reader', 'viewer')
    login(admin, 'other-reader')
    assert admin.get('/api/notifications/unread-count').json() == {'unread': 2}


def test_read_batch_rejects_malformed_batches_without_writes(admin):
    add_user('reader', 'viewer')
    first, second, _ = seed_events()
    login(admin, 'reader')
    url = '/api/notifications/read-batch'
    valid = {'id': first, 'revision': 1}
    for body, status in [
            ({'items': []}, 422),
            ({'items': [valid] * 101}, 422),
            ({'items': [valid, valid]}, 400),
            ({'items': [{'id': second, 'revision': 1}, {'id': first, 'revision': 2}]}, 400),
            ({'items': [{'id': 'NOT-HEX', 'revision': 1}]}, 400),
            ({'items': [{'id': first, 'revision': 0}]}, 422),
            ({'items': [{'id': first, 'revision': True}]}, 422),
            ({'items': [{'id': first}]}, 422)]:
        assert admin.post(url, json=body).status_code == status, body
    assert admin.get('/api/notifications/unread-count').json() == {'unread': 2}
    with Session() as session:
        assert session.scalars(select(notifications.NotificationUserState)).all() == []


def test_read_batch_requires_authentication(client):
    assert client.post('/api/notifications/read-batch',
                       json={'items': [{'id': 'a' * 64, 'revision': 1}]}).status_code in {401, 403}
