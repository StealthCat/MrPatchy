import time
from types import SimpleNamespace

import pytest

from app import boot_observations as boots, worker
from app.advisories import ExposureHistory
from app.db import Host, Session, Setting
from target import agent, bridge
from tests.test_exposure_timing import seed, STATUS, URL


@pytest.mark.parametrize('value', ['invalid', None, '00000000-0000-0000-0000-000000000000',
                                   '11234567-1234-4321-8123-123456789abc'])
def test_agent_never_returns_boot_id(value):
    source = SimpleNamespace(boot_id=lambda: value, valid_boot_id=bridge.valid_boot_id)
    result = agent.inventory_boot(source)
    if value and value.startswith('11'):
        assert result != value and len(result) == 64
    else:
        assert result is None
    assert agent.inventory_boot(None) is None


def test_kernel_name_comparison_is_fresh_private_and_not_a_fix(admin, monkeypatch):
    seed()
    release = '6.1.0-28-amd64'
    monkeypatch.setattr(agent.os, 'uname', lambda: SimpleNamespace(release=release), raising=False)
    digest = agent.inventory_kernel_release()
    assert digest and release not in digest
    with Session() as s:
        h = s.get(Host, '0')
        row = s.get(ExposureHistory, '0')
        row.ecosystem, row.package = 'Debian:12', 'linux'
        for suffix, reported, expected in [('generic', digest, None), (release, digest, 'name_matches'),
                                           ('unsigned-' + release, digest, 'name_matches'),
                                           ('6.1.0-29-amd64', digest, 'name_differs'),
                                           (release, None, 'unknown'), (release, '0'*64, 'unknown')]:
            status = STATUS.replace('libc-bin', 'linux-image-' + suffix).replace('libc (2)', 'linux (2)')
            h.inventory = dict(h.inventory, os='ID=debian\nVERSION_ID=12', status=status,
                               kernel_release_digest=reported)
            s.commit()
            response = admin.get(URL, params={'inspect_id': '0'})
            assert response.status_code == 200
            assert digest not in response.text and release not in response.text
            data = response.json()
            assert data['items'][0]['installed_source']['state'] == 'matches_resolution'
            assert data['items'][0]['installed_source'].get('kernel_release') == expected
            assert data['effective_fix_verified'] == 0
    for release in ('private', '6.2.0/foo', '1' * 65, None):
        assert agent.inventory_kernel_release() is None


@pytest.fixture
def sample_clock():
    # MySQL JSON can round a wall-clock float by one ULP. Keep the fractional
    # second exact across storage so the assertions compare the same sample.
    return int(time.time()) - 0.25


def test_post_resolution_change_requires_same_source_and_identity(admin, sample_clock):
    seed()
    now = sample_clock
    with Session() as s:
        h = s.get(Host, '0')
        h.fingerprint = 'PRIVATE'
        s.get(ExposureHistory, '0').ecosystem = 'Debian:12'
        def capture(index, boot='b', **changes):
            inv = dict(h.inventory, os='ID=debian\nVERSION_ID=12', status=STATUS,
                       collected=now-index, machine_id='c'*32)
            inv.update(changes)
            boots.observe(s, h, inv, boot*64, now-index)
            h.inventory = inv
            s.commit()
        def inspect():
            response = admin.get(URL, params={'inspect_id': '0'})
            assert response.status_code == 200
            assert all(key not in response.text for key in ('PRIVATE', 'fingerprint', 'lifecycle_revision', 'c'*32, 'b'*64))
            data = response.json()
            assert data['effective_fix_verified'] == 0
            return data['items'][0]['boot_change']
        capture(90, 'a')
        assert inspect() is None
        capture(80)
        assert inspect() == {'before': now-90, 'after': now-80}
        capture(70)
        assert inspect()['after'] == now-80
        capture(60, 'a', machine_id='d'*32)
        assert inspect() is None
        capture(50, status=STATUS+'\n')
        assert inspect() is None
        capture(40, 'a', status=STATUS+'\n')
        assert inspect()
        h.lifecycle_revision = 'replacement'
        s.commit()
        assert inspect() is None
        capture(30, '')
        assert not s.get(Setting, 'boot-change:0')


def test_worker_strips_agent_digest_and_older_inventory_breaks_chain(admin):
    from test_review_regressions import create_host
    with Session() as s:
        h = create_host(s)
        inv = dict(h.inventory, os='ID=debian', machine_id='c'*32, collected=time.time(), boot_digest='d'*64,
                   kernel_release_digest='malformed')
        worker.save_inventory(s, h, inv)
        s.commit()
        assert 'boot_digest' not in h.inventory
        assert 'kernel_release_digest' not in h.inventory
        assert s.get(Setting, 'boot-change:'+h.id)
        worker.save_inventory(s, h, h.inventory)
        s.commit()
        assert not s.get(Setting, 'boot-change:'+h.id)


def test_pre_resolution_sample_and_clock_gaps_are_not_proof(admin, sample_clock):
    seed()
    now = sample_clock
    with Session() as s:
        h = s.get(Host, '0')
        item = {'host_id': h.id, 'resolved_at': now-60}
        identity = h.fingerprint, h.lifecycle_revision
        def sample(offset, boot, skew=0):
            inv = {'machine_id': 'a'*32, 'os': 'ID=debian', 'status': STATUS, 'collected': now-offset+skew}
            boots.observe(s, h, inv, boot*64, now-offset)
            s.commit()
            return boots.transition(s, item, inv, identity, now)
        assert sample(61, 'a') is None
        assert sample(55, 'b') is None
        assert sample(50, 'c', 301) is None
        assert sample(40, 'd') is None
        assert sample(41, 'e') is None
        assert sample(30, 'f') == {'before': now-41, 'after': now-30}
        other = {'machine_id': 'a'*32, 'os': 'ID=debian', 'status': STATUS, 'collected': now-30.25}
        assert boots.transition(s, item, other, identity, now) is None
