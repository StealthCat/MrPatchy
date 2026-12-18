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


def test_compare_signed_catalog_file(slot, signing, monkeypatch, capsys):
    from tests.test_firmware_bundle import FW
    from tests.test_firmware_catalog_releases import XML, TARGET

    args, opts = slot
    folder, metadata, signature = args
    metadata.write_bytes(XML.encode())
    signature.write_bytes(signing[1](metadata.read_bytes()))
    receipt = cache.store(*args, **opts)['receipt']
    artifact = folder.parent/'private-name.cab'
    artifact.write_bytes(FW)
    argv = ['cache', str(folder), '--source', 'mirror', '--trust-revision', 'v1', '--name', 'firmware.xml',
            '--metadata-signer', str(signing[0]), 'compare', str(artifact), '--expected', receipt,
            '--max-age', '600', '--release-id', 'acme-1.2', '--release-version', '1.2', '--target-guid', TARGET]
    monkeypatch.setattr(sys, 'argv', argv)
    assert cache.main() == 0
    output = capsys.readouterr().out
    report = json.loads(output)
    assert 'private-name' not in output and report['catalog']['receipt'] == receipt
    assert report['status'] == 'matched' and report['target_guid'] == TARGET
    assert not report['authorizes_installation'] and not report['staging_authorized']
    assert report['firmware_requirements'] and not report['requirements_evaluated']
    artifact.write_bytes(FW+b'x')
    assert cache.main() == 1
    assert json.loads(capsys.readouterr().out)['reason'] == 'unconfirmed_container'
    artifact.write_bytes(FW)
    argv[argv.index(receipt)] = 'a'*64
    assert cache.main() == 1
    assert json.loads(capsys.readouterr().out)['reason'] == 'receipt_mismatch'
    argv[argv.index('a'*64)] = receipt
    argv[argv.index(str(signing[0]))] = str(signing[2])
    assert cache.main() == 1
    assert json.loads(capsys.readouterr().out)['status'] == 'rejected'
    assert sorted(folder.iterdir()) == [folder/cache.CURRENT]


@pytest.mark.parametrize('change,reason', [
    ('none', None), ('file', 'unconfirmed_container'), ('empty', 'artifact_size_limit'),
    ('too_large', 'artifact_size_limit'), ('version', 'version_mismatch'), ('release', 'missing_release'),
    ('target', 'target_mismatch'), ('xml', 'invalid_metadata'), ('invalid_target', 'invalid_target'),
    ('invalid_release', 'invalid_release_id'), ('invalid_version', 'invalid_release_version'),
])
def test_compare_observed_file(tmp_path, monkeypatch, change, reason):
    from tests.test_firmware_bundle import FW, sha
    from tests.test_firmware_catalog_releases import XML, TARGET, OTHER
    from app import firmware_bundle

    path = tmp_path/'file.cab'
    path.write_bytes(b'' if change == 'empty' else FW+b'1' if change == 'file' else FW)
    if change == 'too_large':
        monkeypatch.setattr(firmware_bundle, 'MAX_MEMBER_SIZE', len(FW)-1)
    raw = b'bad' if change == 'xml' else XML.encode()
    monkeypatch.setattr(cache, 'load', lambda **kw: (raw, {'receipt':kw['expected']}))
    opts = dict(release_id={'invalid_release':' ', 'release':'other'}.get(change, 'acme-1.2'),
                release_version={'invalid_version':'1\n2', 'version':'1.3'}.get(change, '1.2'),
                target_guid={'target':OTHER, 'invalid_target':'bad'}.get(change, TARGET), expected='proof')
    if reason:
        with pytest.raises(cache.Rejected, match=reason):
            cache.compare_artifact(path, **opts)
    else:
        result = cache.compare_artifact(path, **opts)
        assert result['artifact']['sha256'] == sha(FW)
        assert result['catalog']['receipt'] == 'proof'
        assert result['status'] == 'matched' and result['artifact']['size'] == len(FW)


def test_compare_refuses_changed_or_linked_input_before_catalog_access(tmp_path, monkeypatch):
    from tests.test_firmware_catalog_releases import TARGET
    path = tmp_path/'firmware.cab'
    path.write_bytes(b'firmware')
    link = tmp_path/'link.cab'
    link.symlink_to(path)
    opts = dict(release_id='acme-1.2', release_version='1.2', target_guid=TARGET)
    monkeypatch.setattr(cache, 'load', lambda **kw: pytest.fail('unexpected catalog access'))
    with pytest.raises(OSError):
        cache.compare_artifact(link, **opts)
    digest = cache.hashlib.sha256()

    class GrowingFile:
        def update(self, data):
            digest.update(data)
            with path.open('ab') as stream:
                stream.write(b'x')

    monkeypatch.setattr(cache.hashlib, 'sha256', GrowingFile)
    with pytest.raises(cache.Rejected, match='artifact_changed'):
        cache.compare_artifact(path, **opts)
