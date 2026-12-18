from app import worker
from app.db import Session, InventoryRevision
from test_review_regressions import create_host, inventory


def test_microcode_is_separate_from_package_revisions_and_clears_on_missing_input(admin):
    reading = dict(vendor='AMD', logical_cpus=4, revision='0x810101')
    url = '/api/hosts/review-host/summary'
    with Session() as s:
        host = create_host(s)
        inv = dict(inventory(), architecture='amd64')
        for value, expected in [(reading, reading), (dict(reading, revision='mixed'), dict(reading, revision='mixed')),
                                (dict(reading, logical_cpus=True), None), (dict(reading, revision='private'), None),
                                (dict(reading, extra='private'), None), (reading, reading), (None, None)]:
            sample = dict(inv, cpu_microcode=value) if value is not None else dict(inv)
            worker.save_inventory(s, host, sample)
            s.commit()
            assert host.inventory.get('cpu_microcode') == expected
            response = admin.get(url)
            assert response.status_code == 200 and response.json()['cpu_microcode'] == expected
            assert 'private' not in str(response.json()['cpu_microcode'])
        assert s.query(InventoryRevision).filter_by(host_id=host.id).count() == 1
