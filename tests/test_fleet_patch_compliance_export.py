"""Per-server patch compliance CSV export (#2130): consistent with the summary, honest unknowns, bounded."""
import csv
import io
import time
from sqlalchemy import event
from test_operations import login_as
from test_fleet_patch_compliance import add_host, fleet, DAY
from app import fleet_queries
from app.db import Session, Host, Package, engine

URL='/api/fleet/patch-compliance/servers.csv'


def rows(response):
    assert response.status_code==200,response.text
    return list(csv.DictReader(io.StringIO(response.text)))


def test_export_rows_agree_with_the_summary_at_the_same_time(admin):
    fleet()
    now=time.time()
    with Session() as s:
        summary=fleet_queries.compliance_summary(s,now=now)
        result=fleet_queries.compliance_servers(s,now=now)
    by_group={}
    for row in result['servers']:by_group[row['group']]=by_group.get(row['group'],0)+1
    assert by_group=={g['key']:g['servers'] for g in summary['groups'] if g['servers']}
    assert len(result['servers'])==summary['denominator']['servers'] and not result['truncated']
    for i,bucket in enumerate(summary['overdue_age_buckets']):
        assert sum(r['overdue_packages'][1+i] for r in result['servers'] if r['group']=='overdue')==bucket['packages']
        assert sum(1 for r in result['servers'] if r['group']=='overdue' and r['overdue_packages'][1+i])==bucket['servers']
    assert result['as_of']==summary['as_of'] and result['definition_version']==summary['definition_version']


def test_csv_lists_every_server_with_group_counts_and_metadata(admin):
    fleet()
    response=admin.get(URL)
    assert response.headers['content-type'].startswith('text/csv')
    assert response.headers['cache-control']=='no-store'
    assert response.headers['x-mrpatchy-compliance-export-truncated']=='false'
    assert response.headers['x-mrpatchy-compliance-definition-version']==str(fleet_queries.COMPLIANCE_DEFINITION_VERSION)
    assert 'attachment;' in response.headers['content-disposition']
    assert '-partial.csv' not in response.headers['content-disposition']
    assert response.text.splitlines()[0].split(',')==list(fleet_queries.EXPORT_COLUMNS)
    data=rows(response)
    groups={r['server_name']:r['compliance_group'] for r in data}
    # Disabled and removed servers are outside the population, exactly as in the summary.
    assert groups=={'c1':'compliant','c2':'compliant','c3':'compliant','o1':'overdue','o2':'overdue',
        'future':'unknown','missing':'unknown','stale':'unknown'}
    o1=next(r for r in data if r['server_name']=='o1')
    assert (o1['overdue_packages'],o1['overdue_packages_0-7'],o1['overdue_packages_8-30'],o1['overdue_packages_31+'])==('2','1','1','0')
    c2=next(r for r in data if r['server_name']=='c2')
    assert c2['overdue_packages']=='0' and c2['last_contact_utc'].endswith('Z') and c2['inventory_collected_utc'].endswith('Z')
    assert {r['as_of_utc'] for r in data}=={data[0]['as_of_utc']} and data[0]['as_of_utc'].endswith('Z')
    assert {r['definition_version'] for r in data}=={str(fleet_queries.COMPLIANCE_DEFINITION_VERSION)}
    assert {r['freshness_window_seconds'] for r in data}=={str(2*60*60)}
    assert [r['server_name'] for r in data]==sorted(groups)


def test_unknown_servers_never_report_stale_evidence_as_counts(admin):
    fleet()
    data={r['server_name']:r for r in rows(admin.get(URL))}
    # 'stale' has an overdue package, but its observation is too old to count.
    for name in ('stale','missing','future'):
        row=data[name]
        assert row['compliance_group']=='unknown'
        assert [row[k] for k in fleet_queries.EXPORT_COLUMNS[9:]]==['']*4
    assert data['missing']['inventory_collected_utc']==''


def test_text_cells_cannot_become_spreadsheet_formulas(admin):
    # Short IDs: MySQL host IDs are bounded, and only the names carry the formula text.
    for host_id,name in (('h-formula','=HYPERLINK("http://example.invalid")'),('h-minus',' -2+3')):
        with Session() as s:
            s.add(Host(id=host_id,name=name,address='192.0.2.9',fingerprint='',state='online',last_seen=time.time(),enabled=True,
                deleted_at=0,inventory={'os':'Ubuntu 24.04','collected':time.time()}));s.commit()
    names=[r['server_name'] for r in rows(admin.get(URL))]
    assert names==["' -2+3","'=HYPERLINK(\"http://example.invalid\")"]


def test_export_is_capped_with_an_explicit_truncation_flag(admin,monkeypatch):
    for name in ('a','b','c'):add_host(name)
    with Session() as s:result=fleet_queries.compliance_servers(s,limit=2)
    assert [r['name'] for r in result['servers']]==['a','b'] and result['truncated'] is True and result['limit']==2
    monkeypatch.setattr(fleet_queries,'compliance_servers',lambda s:result)
    response=admin.get(URL)
    assert response.headers['x-mrpatchy-compliance-export-truncated']=='true'
    assert response.headers['content-disposition'].endswith('-partial.csv"')


def test_all_roles_can_download_and_anonymous_cannot(client):
    add_host('seen')
    assert client.get(URL).status_code==401
    for role in ('viewer','operator'):
        login_as(client,'user-'+role,role)
        assert [r['server_name'] for r in rows(client.get(URL))]==['seen']


def test_export_is_one_bounded_statement_and_loads_no_rows(admin):
    hosts=[{'id':'h%04d'%i,'name':'h%04d'%i,'address':'192.0.2.9','fingerprint':'','state':'online','last_seen':time.time(),
        'enabled':True,'deleted_at':0,'inventory':{'os':'Ubuntu','collected':time.time()}} for i in range(300)]
    packages=[{'id':'h%04d:p%d'%(i,j),'host_id':'h%04d'%i,'name':'p%d'%j,'installed':'1','candidate':'2','priority':'critical',
        'available_since':time.time()-(j+2)*DAY} for i in range(300) for j in range(20)]
    with Session() as s:
        s.bulk_insert_mappings(Host,hosts);s.bulk_insert_mappings(Package,packages);s.commit()
    statements=[];loaded=[]
    capture=lambda conn,cursor,statement,*a:statements.append(statement)
    load=lambda target,context:loaded.append(target)
    with Session() as s:
        fleet_queries.config(s)
        event.listen(engine,'before_cursor_execute',capture);event.listen(Host,'load',load);event.listen(Package,'load',load)
        try:result=fleet_queries.compliance_servers(s)
        finally:
            event.remove(engine,'before_cursor_execute',capture);event.remove(Host,'load',load);event.remove(Package,'load',load)
    assert len([q for q in statements if 'hosts' in q])==1 and not loaded
    assert len(result['servers'])==300 and {r['group'] for r in result['servers']}=={'overdue'}
    assert sum(r['overdue_packages'][0] for r in result['servers'])==300*20
