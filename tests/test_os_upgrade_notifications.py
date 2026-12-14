"""Admin-only in-app notification when a distribution upgrade is available (#1935, part of #96)."""
from types import SimpleNamespace

from sqlalchemy import event, func, select

from app import notifications, operations, os_upgrade
from app import os_upgrade_notifications as upgrade
from app.db import Host, Session, Setting, engine

HOST = 'ou'
NOW = 1_800_000_000.0
DEBIAN_11 = 'ID=debian\nVERSION_ID="11"'
DEBIAN_12 = 'ID=debian\nVERSION_ID="12"'
DEBIAN_13 = 'ID=debian\nVERSION_ID="13"'
UBUNTU_2404 = 'ID=ubuntu\nVERSION_ID="24.04"'


def seed(os_release, now=NOW, collected_age=60.0, host_id=HOST, **fields):
    """Store the inventory and its snapshot the way worker ingestion does."""
    with Session() as s:
        host = s.get(Host, host_id)
        if not host:
            host = Host(id=host_id, name='upgrade target', address='192.0.2.60', fingerprint='test', state='online')
            s.add(host)
        host.last_seen = now
        host.inventory = {'os': os_release, 'collected': now - collected_age}
        for key, value in fields.items():
            setattr(host, key, value)
        os_upgrade.store(s, host, host.inventory)
        s.commit()
    return now


def collect(now):
    operations.collect_alerts(now=now)


def items(client):
    response = client.get('/api/notifications', params={'source': upgrade.SOURCE, 'include_dismissed': True})
    assert response.status_code == 200, response.text
    return response.json()['items']


def revisions():
    with Session() as s:
        return s.scalar(select(func.count()).select_from(notifications.NotificationRevision).join(
            notifications.NotificationEvent,
            notifications.NotificationEvent.id == notifications.NotificationRevision.event_id).where(
            notifications.NotificationEvent.source == upgrade.SOURCE))


def test_available_upgrade_opens_one_admin_event_linked_to_overview(admin):
    now = seed(DEBIAN_12 + '\nPRETTY_NAME="<script>endpoint</script>"')
    collect(now)
    [item] = items(admin)
    assert item['kind'] == upgrade.KIND and item['subject_type'] == 'server' and item['subject_id'] == HOST
    assert item['host_id'] == HOST and item['lifecycle'] == 'active' and item['severity'] == 'low'
    assert item['deep_link'] == '#servers/ou/overview'
    assert item['reason'].startswith('Debian 12 can move to Debian 13.')
    assert 'nothing is started automatically' in item['reason'] and '<script>' not in item['reason']
    with Session() as s:
        event = s.get(notifications.NotificationEvent, item['id'])
        assert event.minimum_role == 'admin'
        assert s.get(notifications.NotificationRevision, (event.id, 1)).subject_revision == 'available:debian:12:13'
    collect(now + 60)  # unchanged status never notifies again
    collect(now + 3600)
    assert revisions() == 1


def test_supported_unsupported_unknown_and_stale_never_raise(admin):
    collect(seed(UBUNTU_2404))                 # Ubuntu offer is only verified at plan time: supported
    collect(seed(DEBIAN_13))                   # no reviewed transition: unsupported
    collect(seed('ID=fedora\nVERSION_ID=41'))  # unsupported distribution
    collect(seed(''))                          # no OS inventory: unknown
    collect(seed(DEBIAN_12, collected_age=os_upgrade.STALE_AFTER + 60))
    assert items(admin) == []


def test_ubuntu_point_offer_revision_and_recovery(admin):
    seed('ID=ubuntu\nVERSION_ID="22.04"')

    def observe(offset, version):
        raw = {'result': 'timeout'}
        if version:
            raw = {'result': 'completed', 'exit': 0, 'output': (
                "Checking for a new Ubuntu release\n"
                f"New release '{version} LTS' available.\n"
                "Run 'do-release-upgrade' to upgrade to it.\n")}
        with Session() as s:
            os_upgrade.record_offer(s, s.get(Host, HOST), raw, NOW + offset)
            s.commit()
        collect(NOW + offset)
        [item] = items(admin)
        return item

    first = observe(0, '24.04.4')
    assert observe(30, '24.04.4')['id'] == first['id'] and revisions() == 1
    changed = observe(60, '24.04.5')
    assert changed['id'] == first['id'] and revisions() == 2
    assert 'Ubuntu 24.04.5' in changed['reason']
    assert observe(90, None)['lifecycle'] == 'resolved'
    recovered = observe(120, '24.04.5')
    assert recovered['id'] == first['id'] and recovered['lifecycle'] == 'active'
    observe(150, '24.04.5')
    assert revisions() == 4


def test_changed_target_version_updates_the_same_event(admin):
    collect(seed(DEBIAN_11))
    [first] = items(admin)
    assert first['reason'].startswith('Debian 11 can move to Debian 12.')
    collect(seed(DEBIAN_12, now=NOW + 60))
    [second] = items(admin)
    assert second['id'] == first['id'] and second['lifecycle'] == 'active'
    assert second['reason'].startswith('Debian 12 can move to Debian 13.')
    assert revisions() == 2


def test_status_leaving_available_or_going_stale_resolves(admin):
    collect(seed(DEBIAN_12))
    collect(seed(DEBIAN_13, now=NOW + 60))     # upgraded: no longer available
    [item] = items(admin)
    assert item['lifecycle'] == 'resolved' and item['severity'] == 'info'
    collect(seed(DEBIAN_12, now=NOW + 120))    # reopens as a new revision
    assert items(admin)[0]['lifecycle'] == 'active'
    collect(NOW + 120 + os_upgrade.STALE_AFTER + 60)  # no fresh inventory: stale
    assert items(admin)[0]['lifecycle'] == 'resolved'


def test_missing_or_malformed_snapshot_resolves(admin):
    collect(seed(DEBIAN_12))
    with Session() as s:
        s.merge(Setting(key=os_upgrade.PREFIX + HOST, value={'version': 99}))
        s.commit()
    collect(NOW + 60)
    assert items(admin)[0]['lifecycle'] == 'resolved'
    collect(seed(DEBIAN_12, now=NOW + 120))
    with Session() as s:
        s.delete(s.get(Setting, os_upgrade.PREFIX + HOST))
        s.commit()
    collect(NOW + 180)
    assert items(admin)[0]['lifecycle'] == 'resolved'


def test_disabled_enrolling_and_deleted_servers_resolve(admin):
    for change in ({'enabled': False}, {'state': 'enrolling'}, {'deleted_at': 1.0}):
        reset = {'enabled': True, 'state': 'online', 'deleted_at': 0.0}
        collect(seed(DEBIAN_12, **reset))
        assert items(admin)[0]['lifecycle'] == 'active', change
        collect(seed(DEBIAN_12, **change))
        assert items(admin)[0]['lifecycle'] == 'resolved', change


def test_offline_server_holds_until_its_snapshot_goes_stale(admin):
    collect(seed(DEBIAN_12))
    collect(seed(DEBIAN_12, state='unreachable', collected_age=120))
    assert items(admin)[0]['lifecycle'] == 'active' and revisions() == 1
    collect(NOW + os_upgrade.STALE_AFTER + 60)
    assert items(admin)[0]['lifecycle'] == 'resolved'


def test_notifications_are_hidden_from_viewers_and_operators(admin):
    from app.identity import User
    collect(seed(DEBIAN_12))
    with Session() as s:
        s.add_all([User(username='upgrade-viewer', password='x', role='viewer'),
                   User(username='upgrade-operator', password='x', role='operator')])
        s.commit()
        assert notifications.unread_count(s, 'upgrade-viewer') == 0
        assert notifications.unread_count(s, 'upgrade-operator') == 0
        assert notifications.unread_count(s, 'admin') >= 1


class NoInventory:
    """A server row whose inventory must never be read by the producer."""

    def __init__(self, host_id):
        self.id, self.deleted_at, self.enabled, self.state = host_id, 0.0, True, 'online'

    @property
    def inventory(self):
        raise AssertionError('the producer must not load full inventories')


def test_producer_reads_snapshots_only_and_never_inventories(admin):
    seed(DEBIAN_12)
    seed(DEBIAN_12, host_id='ou2')
    statements = []

    def record(conn, cursor, statement, *args):
        statements.append(statement.lower())
    event.listen(engine, 'before_cursor_execute', record)
    try:
        with Session() as s:
            assert upgrade.publish(s, [NoInventory(HOST), NoInventory('ou2')], NOW) == {HOST, 'ou2'}
            s.commit()
    finally:
        event.remove(engine, 'before_cursor_execute', record)
    assert not any('from hosts' in sql for sql in statements)
    assert sum('from settings' in sql for sql in statements) == 1


def test_snapshot_reads_are_chunked(admin, monkeypatch):
    monkeypatch.setattr(upgrade, 'CHUNK', 2)
    ids = [f'oc{index}' for index in range(5)]
    for host_id in ids:
        seed(DEBIAN_12, host_id=host_id)
    with Session() as s:
        assert set(upgrade.snapshots(s, ids)) == set(ids)
        assert upgrade.snapshots(s, []) == {}


def test_classify_rejects_a_status_outside_the_reviewed_labels(monkeypatch):
    host = SimpleNamespace(deleted_at=0, enabled=True, state='online', inventory=None)
    monkeypatch.setattr(upgrade.os_upgrade, 'status', lambda *a, **k: {'status': 'available', 'distribution': 'x'})
    assert upgrade.classify(host, {}, NOW) is None


def test_rejected_payload_never_blocks_alert_collection(admin, monkeypatch):
    def reject(*args, **kwargs):
        raise ValueError('rejected')
    monkeypatch.setattr(upgrade.notifications, 'publish', reject)
    now = seed(DEBIAN_12, integrity=[{'path': 'x', 'issue': 'y'}])
    collect(now)
    with Session() as s:
        alert = s.scalar(select(operations.Alert).where(operations.Alert.host_id == HOST,
                                                         operations.Alert.kind == 'integrity'))
        assert alert.state == 'open'
        host = s.get(Host, HOST)  # availability changes no patching, upgrade or host state
        assert host.state == 'online' and host.enabled


def test_alert_loop_reuses_its_settings_preload(admin, monkeypatch):
    """collect_alerts passes the snapshots it already preloaded; the producer issues no settings read of its own."""
    def unexpected(*args):
        raise AssertionError('collect_alerts must pass its preloaded snapshots')
    monkeypatch.setattr(upgrade, 'snapshots', unexpected)
    collect(seed(DEBIAN_12))
    [item] = items(admin)
    assert item['lifecycle'] == 'active' and item['reason'].startswith('Debian 12 can move to Debian 13.')
