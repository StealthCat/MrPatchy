"""Cross the production export cap without materializing the full package fleet."""
import time
import tracemalloc

from app import fleet_queries as fleet
from app.db import Host, Package, Session, engine


def test_compliance_across_export_boundary(client):
    now = int(time.time())
    per_group = 3340
    total = 3 * per_group
    with Session() as session:
        for start in range(0, total, 200):
            hosts, packages = [], []
            for i in range(start, min(start + 200, total)):
                name = f'h{i:05d}'
                seen = now if i % 3 != 2 else now - 86400
                hosts.append(dict(id=name, name=name, address='192.0.2.9', fingerprint='',
                                  state='online', last_seen=seen, enabled=True, deleted_at=0,
                                  inventory={'os': 'Ubuntu', 'collected': seen}))
                for j, age in enumerate((3, 4, 15, 40)):
                    packages.append(dict(id=f'{name}:{j}', host_id=name, name=f'p{j}',
                                         installed='1', candidate='2' if i % 3 else '',
                                         priority='critical', available_since=now - age * 86400))
            session.bulk_insert_mappings(Host, hosts)
            session.bulk_insert_mappings(Package, packages)
        session.commit()
        fleet.config(session)
        trace = not tracemalloc.is_tracing()
        if trace:
            tracemalloc.start()
        try:
            summary = fleet.compliance_summary(session, now)
            assert summary['denominator']['servers'] == total
            assert {g['key']: g['servers'] for g in summary['groups']} == dict.fromkeys(
                ['overdue', 'compliant', 'unknown'], per_group)
            assert {b['key']: (b['servers'], b['packages']) for b in summary['overdue_age_buckets']} == {
                '0-7': (per_group, per_group * 2), '8-30': (per_group, per_group), '31+': (per_group, per_group)}
            page = fleet.evaluate(session, fleet.drilldown_filter('overdue', '0-7'),
                                  offset=per_group - 5, limit=50, now=now)
            assert page['matched_hosts'] == per_group
            assert [h['id'] for h in page['hosts']] == [f'h{i:05d}' for i in range(total - 14, total, 3)]
            assert all(h['matching_package_count'] == len(h['matching_packages']) == 2 for h in page['hosts'])
            result = fleet.compliance_servers(session, now)
            assert result['truncated'] and len(result['servers']) == fleet.EXPORT_MAX_SERVERS
            for i, row in enumerate(result['servers']):
                assert row['id'] == f'h{i:05d}'
                assert row['group'] == ('compliant', 'overdue', 'unknown')[i % 3]
                assert row['overdue_packages'] == ([0, 0, 0, 0], [4, 2, 1, 1], None)[i % 3]
            csv = fleet.compliance_servers_csv(result)
            assert csv.count('\r\n') == fleet.EXPORT_MAX_SERVERS + 1
            if trace:
                print(engine.dialect.name, 'report peak Python bytes', tracemalloc.get_traced_memory()[1])
        finally:
            if trace:
                tracemalloc.stop()
