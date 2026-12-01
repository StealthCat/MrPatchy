"""Triage notifications open the exact finding (#1979)."""
import time

from sqlalchemy import select

from app import notifications, triage_notifications
from app.db import Behavior, Host, Session
from test_operations import login_as


def seed_rows(count=60):
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint=''))
        s.add(Host(id='two', name='two', address='192.0.2.2', fingerprint=''))
        for n in range(count):
            s.add(Behavior(id=f'b{n:03d}', host_id='one', verdict='low', analysis='Fine',
                           evidence={'executable': f'/usr/bin/x{n}', 'uid': '0'}, last_seen=time.time() - n))
        s.add(Behavior(id='other', host_id='two', verdict='high', analysis='Odd', evidence={'executable': '/x', 'uid': '0'}))
        s.commit()


def test_new_notifications_link_to_the_exact_finding(client):
    with Session() as s:
        s.add(Host(id='h/1', name='h', address='192.0.2.9', fingerprint=''))
        row = Behavior(id='a b/c', host_id='h/1', verdict='high', evidence={})
        s.add(row)
        s.flush()
        triage_notifications.publish_verdict(s, row)
        s.commit()
        (rev,) = s.scalars(select(notifications.NotificationRevision)).all()
    assert rev.deep_link == '#servers/h%2F1/investigations/finding/a%20b%2Fc'


def legacy_event(s, behavior_id, host_id):
    """Store a revision exactly as releases before #1979 did."""
    notifications.publish(s, source='ai-triage', kind='process-verdict', subject_type='behavior',
                          subject_id=behavior_id, host_id=host_id, minimum_role='viewer',
                          deep_link='#servers/' + host_id + '/investigations',
                          subject_revision='risk:high', severity='high',
                          reason=('AI triage rated an observed process behavior as high risk. The '
                                  'assessment is advisory: review the evidence on the server '
                                  'Investigations tab. It does not approve the behavior or '
                                  'authorize any response.'))


def test_legacy_generic_links_are_served_as_exact_links_without_churn(admin):
    seed_rows(1)
    with Session() as s:
        legacy_event(s, 'other', 'two')
        s.commit()
    with Session() as s:
        items = notifications.list_for_user(s, 'admin')
        assert [i['deep_link'] for i in items] == ['#servers/two/investigations/finding/other']
        # Re-publishing the unchanged verdict must not add a revision just because
        # the link format changed, or every legacy event would resurface as unread.
        assert triage_notifications.publish_verdict(s, s.get(Behavior, 'other')) is False
        s.commit()
        assert len(s.scalars(select(notifications.NotificationRevision)).all()) == 1


def test_unrelated_links_are_not_rewritten(client):
    with Session() as s:
        notifications.publish(s, source='ai-triage', kind='blocked', subject_type='queue', subject_id='q',
                              host_id='two', minimum_role='viewer', deep_link='#servers/two/investigations',
                              subject_revision='1', severity='medium', reason='Blocked')
        s.commit()
        event = s.scalars(select(notifications.NotificationEvent)).one()
        assert triage_notifications.current_link(event, '#servers/two/investigations') == '#servers/two/investigations'


def test_id_filter_returns_one_finding_beyond_first_page_for_viewers(client):
    seed_rows(60)
    login_as(client, 'reader', 'viewer')
    first = client.get('/api/investigations?host_id=one&offset=0&limit=50').json()
    assert 'b055' not in [r['id'] for r in first]
    rows = client.get('/api/investigations?host_id=one&id=b055&limit=1').json()
    assert [r['id'] for r in rows] == ['b055']
    assert rows[0]['evidence']['executable'] == '/usr/bin/x55'
    # Another server's finding is never returned through this server's scope.
    assert client.get('/api/investigations?host_id=one&id=other&limit=1').json() == []
    assert client.get('/api/investigations?host_id=one&id=missing&limit=1').json() == []
    # id requires a server scope and is bounded.
    assert client.get('/api/investigations?id=b055').status_code == 400
    assert client.get('/api/investigations?host_id=one&id=' + 'x' * 65).status_code == 400
    # Viewers still cannot approve or retry from the exact finding.
    assert client.put('/api/investigations/b055', json={'approved': True, 'expected_revision': 'a' * 64}).status_code == 403
    assert client.post('/api/investigations/b055/retry').status_code == 403


def test_deleted_server_finding_requires_administrator(client):
    seed_rows(1)
    with Session() as s:
        s.get(Host, 'one').deleted_at = time.time()
        s.commit()
    login_as(client, 'reader', 'viewer')
    assert client.get('/api/investigations?host_id=one&id=b000&limit=1').status_code == 403
