import json

from app import startup_ai
from app.db import Session
from tests.test_runit_dpkg import RUN, sample
from tests.test_runit_view import debian, entry, inventory, link


def test_advisory_uses_existing_review_rows_only(admin):
    data = sample()
    data['runit_runtime'] = {'service_uid': 44321}
    with Session() as session:
        review = startup_ai.file_review(session, 'runit-test', data)
    items = {item['path']: item for item in review['items']}
    assert 'runit' not in items['/etc/service/alias']
    labels = items[RUN]['runit']
    assert not labels['complete'] and not labels['authorizes_response']
    assert labels['programs'] == [{
        'role': 'run', 'outcome': 'runs', 'automatic': True, 'wanted_down': False,
        'basis': 'package_db_digest_match', 'provenance': 'unverifiable', 'final_account': 'unknown'}]
    for hidden in ('44321', 'openssh-server', 'argv', 'alias', 'cmdline', 'environment'):
        assert hidden not in json.dumps(labels)


def test_unselected_and_unresolved_files_have_no_labels():
    assert not startup_ai.runit_review(sample(), ['/etc/service/alias/run'])
    data = inventory([link('/etc/service/alias', '/opt/custom'), entry(RUN)])
    assert not startup_ai.runit_review(data, [RUN])
    assert not startup_ai.runit_review({}, [])


def test_multiple_aliases_are_bounded():
    data = inventory([entry(RUN), *(link(f'/etc/service/alias{i}', '/etc/sv/ssh') for i in range(8))])
    record = startup_ai.runit_review(data, [RUN])[RUN]
    assert record['truncated'] and len(record['programs']) == 4
    assert all(p['automatic'] is None and p['basis'] == 'unknown' for p in record['programs'])


def test_log_and_service_down_are_separate():
    data = inventory(debian(entry('/etc/sv/ssh/log/down')))
    log = '/etc/sv/ssh/log/run'
    records = startup_ai.runit_review(data, [RUN, log])
    assert records[RUN]['programs'][0]['wanted_down'] is False
    assert records[log]['programs'][0]['wanted_down'] is True
