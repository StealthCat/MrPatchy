import time

import pytest

from app import persistence, startup_inventory
from target import agent
from tests.test_runit_view import by_name, codes, debian, inventory


def process(proc, pid=20, uid=0, args=b'-P\0/etc/service\0secret\0'):
    root = proc / str(pid)
    root.mkdir()
    (root / 'exe').symlink_to('/usr/bin/runsvdir')
    (root / 'cmdline').write_bytes(b'runsvdir\0' + args)
    (root / 'status').write_bytes(f'Uid:\t100\t{uid}\t100\t100\n'.encode())
    (root / 'ns').mkdir()
    for name in ('ns/mnt', 'ns/user', 'root'):
        (root / name).symlink_to(proc)
    return root


@pytest.fixture
def proc(tmp_path):
    (tmp_path / '1').mkdir()
    (tmp_path / '1/exe').symlink_to('/sbin/runit')
    (tmp_path / 'self').mkdir()
    (tmp_path / 'self/ns').mkdir()
    for name in ('ns/mnt', 'ns/user', 'root'):
        (tmp_path / 'self' / name).symlink_to(tmp_path)
    return tmp_path


@pytest.mark.parametrize('uid', [0, 142])
def test_live_supervisor_account(proc, uid):
    process(proc, uid=uid)
    runtime = agent.runit_runtime(time.monotonic() + 2, proc)
    assert runtime == {'pid1': 'runit', 'service_uid': uid}
    data = dict(inventory(debian()), runit_runtime=runtime)
    persistence.validate(data)
    view = startup_inventory.runit_view(data)
    assert view['boot']['runtime'] == runtime
    assert 'supervisor_not_observed' not in codes(view)
    assert not view['authorizes_response']
    assert by_name(view)['ssh']['programs'][0]['automatic'] is True


@pytest.mark.parametrize('args', [b'/tmp\0/etc/service\0', b'/etc/service', b'../etc/service\0', b'x' * 4097])
def test_unrelated_and_truncated(proc, args):
    process(proc, args=args)
    assert agent.runit_runtime(time.monotonic() + 1, proc) == {'pid1': 'runit'}


def test_ambiguous_and_other_namespace(proc):
    process(proc)
    other = process(proc, pid=40, uid=123)
    assert agent.runit_runtime(time.monotonic() + 1, proc) == {'pid1': 'runit'}
    (other / 'ns/mnt').unlink()
    (other / 'ns/mnt').touch()
    assert agent.runit_runtime(time.monotonic() + 1, proc)['service_uid'] == 0
    assert agent.runit_runtime(time.monotonic() - 1, proc) == {}


@pytest.mark.parametrize('bad', [{}, {'service_uid': True}, {'service_uid': -1}, {'service_uid': 2**32 - 1},
                                 {'pid1': 'init'}, {'pid1': 'systemd', 'cmdline': 'private'}])
def test_invalid_evidence(bad):
    with pytest.raises(ValueError, match='runit runtime'):
        persistence.validate(dict(inventory(debian()), runit_runtime=bad))


@pytest.mark.parametrize(('raw', 'label'), [
    (b'PATH=/usr/bin:/bin\0', 'path_only'), (b'', 'empty'),
    (b'PATH=/bin\0CUSTOM=private\0', 'other'), (b'OTHER=private\0', 'other'),
    (b'PATH=/bin', None), (b'x' * 8193, None)])
def test_environment_summary_only(proc, raw, label):
    root = process(proc)
    (root / 'environ').write_bytes(raw)
    runtime = agent.runit_runtime(time.monotonic() + 1, proc)
    assert runtime.get('initial_environment') == label
    assert 'private' not in str(runtime) and 'CUSTOM' not in str(runtime)
    persistence.validate(dict(inventory(debian()), runit_runtime=runtime))


def test_environment_requires_observed_uid():
    for bad in ({'initial_environment': 'empty'}, {'service_uid': 0, 'initial_environment': 'PATH=/bin'}):
        with pytest.raises(ValueError, match='runit runtime'):
            persistence.validate(dict(inventory(debian()), runit_runtime=bad))
