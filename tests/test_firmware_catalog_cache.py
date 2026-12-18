import json
import os
import sys

import pytest

pytest.importorskip('fcntl')
from app import firmware_catalog_cache as cache
from tests.test_firmware_catalog_signature import META, cert, jcat, openssl


@pytest.fixture(scope='module')
def signing(tmp_path_factory):
    root = tmp_path_factory.mktemp('catalog-cache')
    pin, key = cert(root, 'pin')
    def sign(value):
        return jcat(openssl('smime', '-sign', '-binary', '-outform', 'PEM', '-md', 'sha256',
                            '-signer', pin, '-inkey', key, source=value).decode())
    return pin, sign, cert(root, 'wrong')[0]


@pytest.fixture
def slot(tmp_path, signing):
    pin, sign, other = signing
    folder = tmp_path/'cache'
    folder.mkdir(mode=0o700)
    data, signature = tmp_path/'metadata', tmp_path/'signature'
    data.write_bytes(META)
    signature.write_bytes(sign(META))
    opts = dict(source='mirror', trust_revision='v1', name='firmware.xml', pins=[pin])
    return (folder, data, signature), opts


def test_reverify_and_preserve_last_good_copy(slot, signing, monkeypatch):
    args, opts = slot
    folder, data, signature = args
    first = cache.store(*args, **opts)
    check = dict(opts, expected=first['receipt'], max_age=600)
    assert cache.load(folder, **check)[0] == META
    with pytest.raises(cache.Rejected, match='receipt_mismatch'):
        cache.store(*args, **opts)
    with pytest.raises(cache.Rejected, match='binding_changed'):
        cache.load(folder, **dict(check, trust_revision='v2'))
    with pytest.raises(cache.Rejected, match='binding_changed'):
        cache.load(folder, **dict(check, source='alternate'))
    with pytest.raises(cache.Rejected):
        cache.load(folder, **dict(check, pins=[signing[2]]))
    data.write_bytes(b'changed')
    with pytest.raises(cache.Rejected):
        cache.store(*args, **opts, expected=first['receipt'])
    assert cache.load(folder, **check)[0] == META
    signature.write_bytes(signing[1](data.read_bytes()))
    with monkeypatch.context() as patch:
        def fail(*a, **kw):
            raise OSError('write failed')
        patch.setattr(os, 'replace', fail)
        with pytest.raises(OSError):
            cache.store(*args, **opts, expected=first['receipt'])
    assert cache.load(folder, **check)[0] == META
    assert not (folder/cache.PENDING).exists()
    second = cache.store(*args, **opts, expected=first['receipt'])
    assert second['receipt'] != first['receipt']
    with pytest.raises(cache.Rejected, match='receipt_mismatch'):
        cache.load(folder, **check)
    assert cache.load(folder, **dict(check, expected=second['receipt']))[0] == b'changed'


def test_age_and_duplicate_import(slot, monkeypatch):
    args, opts = slot
    first = cache.store(*args, **opts)
    with monkeypatch.context() as patch:
        patch.setattr(cache.time, 'time', lambda:first['stored_at']+61)
        duplicate = cache.store(*args, **opts, expected=first['receipt'])
        assert duplicate['status']=='unchanged' and duplicate['stored_at']==first['stored_at']
        with pytest.raises(cache.Rejected, match='outside_retention'):
            cache.load(args[0], **opts, expected=first['receipt'], max_age=60)
        patch.setattr(cache.time, 'time', lambda:first['stored_at']-1)
        with pytest.raises(cache.Rejected, match='outside_retention'):
            cache.load(args[0], **opts, expected=first['receipt'], max_age=60)


@pytest.mark.parametrize('kind',['busy','link','fifo','shared','staging','oversize','tamper'])
def test_unsafe_slot_and_input(slot, kind):
    args, opts = slot
    folder, data, signature = args
    if kind == 'busy':
        with cache._locked(folder), pytest.raises(cache.Rejected, match='busy'):
            cache.store(*args, **opts)
        return
    if kind == 'tamper':
        first = cache.store(*args, **opts)
        (folder/cache.CURRENT).write_bytes(b'changed')
        with pytest.raises(cache.Rejected, match='receipt_mismatch'):
            cache.load(folder, **opts, expected=first['receipt'], max_age=60)
        return
    if kind == 'shared':
        folder.chmod(0o755)
    if kind == 'staging':
        (folder/cache.PENDING).symlink_to(data)
    if kind == 'link':
        (folder/cache.CURRENT).symlink_to(data)
    if kind == 'fifo':
        data.unlink()
        os.mkfifo(data)
    if kind == 'oversize':
        with signature.open('wb') as stream:
            stream.truncate(cache.signatures.MAX_SIGNATURE+1)
    with pytest.raises((cache.Rejected, OSError)):
        cache.store(*args, **opts)
    if kind != 'fifo':
        assert data.read_bytes() == META


def test_offline_receipt_command(slot, monkeypatch, capsys):
    (folder,data,sig), opts = slot
    cmd = ['cache',str(folder),'--source','mirror','--trust-revision','v1',
           '--name','firmware.xml','--metadata-signer',str(opts['pins'][0])]
    monkeypatch.setattr(sys, 'argv', cmd+['store',str(data),str(sig)])
    assert cache.main() == 0
    receipt = json.loads(capsys.readouterr().out)
    assert not receipt['authorizes_installation']
    monkeypatch.setattr(sys,'argv',cmd+['check','--expected',receipt['receipt'],'--max-age','600'])
    assert cache.main() == 0
    assert json.loads(capsys.readouterr().out)['status']=='checked'


def test_dual_signed_replacement_requires_both_signers(slot, signing):
    from tests.test_firmware_catalog_signature import dual

    args, opts = slot
    pin, _, other = signing
    def sign(pem, source):
        return openssl('smime', '-sign', '-binary', '-outform', 'PEM', '-md', 'sha256',
                       '-signer', pem, '-inkey', pem.with_suffix('.key'), source=source).decode()

    opts['pins'] = [pin, other]
    args[2].write_bytes(dual(sign(pin, META), sign(other, META)))
    first = cache.store(*args, **opts)
    assert len(first['proof']['signers_sha256']) == 2
    args[2].write_bytes(dual(sign(pin, META), sign(other, b'different')))
    with pytest.raises(cache.Rejected, match='verification_failed'):
        cache.store(*args, **opts, expected=first['receipt'])
    opts['pins'].reverse()
    assert cache.load(args[0], **opts, expected=first['receipt'], max_age=600)[0] == META
    opts['pins'].pop()
    with pytest.raises(cache.Rejected, match='signer_count_mismatch'):
        cache.load(args[0], **opts, expected=first['receipt'], max_age=600)
