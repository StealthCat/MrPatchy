import io
from types import SimpleNamespace

import pytest
from target import agent


def cpu(index=0, vendor='GenuineIntel', revision='0x20'):
    return ('processor\t: %s\nvendor_id\t: %s\nmodel name\t: private model\nmicrocode\t: %s\n\n'
            % (index, vendor, revision)).encode()


def observe(monkeypatch, contents, machine='x86_64'):
    def read(path, mode):
        assert path == '/proc/cpuinfo' and mode == 'rb'
        if contents is None:
            raise PermissionError
        return io.BytesIO(contents)
    monkeypatch.setattr(agent, 'open', read, raising=False)
    monkeypatch.setattr(agent, 'os', SimpleNamespace(uname=lambda: SimpleNamespace(machine=machine)))
    return agent.inventory_microcode()


@pytest.mark.parametrize('vendor,label', [('GenuineIntel', 'Intel'), ('AuthenticAMD', 'AMD')])
def test_projection_keeps_only_revision_vendor_and_logical_count(monkeypatch, vendor, label):
    raw = cpu(0, vendor, '0x020') + cpu(3, vendor)
    assert observe(monkeypatch, raw) == {'cpu_microcode': {'vendor': label, 'logical_cpus': 2, 'revision': '0x20'}}
    assert observe(monkeypatch, raw + cpu(4, vendor, '0xAA'))['cpu_microcode']['revision'] == 'mixed'


@pytest.mark.parametrize('raw', [None, b'', b'x' * (2*1024*1024+1), cpu()[:-1], cpu()+cpu(),
                                 cpu()+cpu(1, 'AuthenticAMD'), cpu(vendor='unknown'), cpu(revision='0x0'),
                                 cpu(revision='secret'), cpu(revision='0x123456789'), cpu()+b'processor: 1\n\n',
                                 cpu()[:-1]+b'microcode: 0x1\n\n'])
def test_incomplete_or_invalid_fields_are_unavailable(monkeypatch, raw):
    assert observe(monkeypatch, raw) == {}


def test_unsupported_machine_never_reads_cpuinfo(monkeypatch):
    assert observe(monkeypatch, cpu(), 'aarch64') == {}
