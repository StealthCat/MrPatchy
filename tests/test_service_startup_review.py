import json

from app import startup_ai
from app.db import Session
from target import agent
from tests.test_autofs_master_effective import MASTER, inventory, row
from tests.test_dhcpd_tokens import CONF, SECRET, STOCK_LIKE


def test_dhcpd_review_keeps_only_counts(admin):
    entry = row(CONF, dhcpd=agent.parse_dhcpd(STOCK_LIKE.encode()))
    data = inventory(entry, scope=(CONF,))
    data['entries'] = [entry]
    with Session() as session:
        review = startup_ai.file_review(session, 'test', data)
    labels = review['items'][0]['service_review']
    assert labels['root_at_startup'] == 3
    assert labels['lease_events']['commit'] >= 1
    assert not labels['complete'] and not labels['authorizes_response']
    assert not any(v in json.dumps(labels) for v in ('lease-hook', 'boot-hook', SECRET, '10.5.5.0'))


def test_autofs_review_preserves_missing_provenance():
    data = inventory()
    assert not startup_ai.service_review(data, [])
    labels = startup_ai.service_review(data, [MASTER])[MASTER]
    assert labels['package_review'] is None and labels['reported_gaps'] > 0
    assert '/opt/p' not in json.dumps(labels)
    assert not labels['authorizes_response']


def test_cluster_counts_and_cap():
    paths = [f'/etc/postgresql/16/cluster{i}/postgresql.conf' for i in range(6)]
    raw = b"archive_mode=on\narchive_command='private_command %p'\nshared_preload_libraries='private_lib'\n"
    entries = [row(path, postgresql=agent.parse_postgresql(raw, path)) for path in paths]
    data = {'scope': ['/etc/postgresql'], 'state': 'collected', 'entries': entries, 'missing_roots': []}
    labels = startup_ai.service_review(data, paths[1:])
    assert paths[0] not in labels
    assert labels[paths[1]]['archive_commands'] == 1 and labels[paths[1]]['libraries'] == 1
    assert labels[paths[-1]]['limit_reached'] and not labels[paths[-1]]['complete']
    assert 'private' not in json.dumps(labels)
