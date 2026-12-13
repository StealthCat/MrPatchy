"""End-to-end LVM evidence with synthetic local RPM receipts."""
import hashlib
import time

import pytest

from app import persistence, startup_ai
from app.db import Session
from target import agent
from tests.test_lvm_dpkg import MAIN, inventory, provenance, row

OWNER='lvm2\t0:2.03.16-1.el9.x86_64'
TEXT='global {\n thin_check_executable = "/private/thin-check"\n}\n'
SHA=hashlib.sha256(TEXT.encode()).hexdigest()


def sample(monkeypatch,digest):
    def query(args,**options):
        assert args[:2]==['rpm','--noplugins']
        assert 0<options['timeout']<=3
        if args[2]=='-qf':
            assert args[-1]==MAIN
            return (OWNER+'\n','',0) if digest else (f'file {MAIN} is not owned by any package\n','',1)
        assert args[2]=='-q' and args[-1]==OWNER.replace('\t','-')
        return (f'{OWNER}\t8\t{digest}\tnormal\tcn\t{MAIN}\n'
                f'{OWNER}\t8\t{digest}\tnormal\t\t/usr/bin/unrelated\n','',0)
    monkeypatch.setattr(agent._bridge(),'bounded',query)
    inv=inventory(rows=[row(MAIN,TEXT,SHA)])
    monkeypatch.setattr(agent._bridge(),'rpm_backend',lambda:True)
    inv.update(agent.lvm_package_evidence({MAIN:hashlib.md5(TEXT.encode(),usedforsecurity=False).hexdigest()},
                                           time.monotonic()+5))
    return inv


@pytest.mark.parametrize('digest,expected',[(None,'custom'),(SHA,'unverifiable'),('a'*64,'modified')])
def test_rpm_review(admin,monkeypatch,digest,expected):
    inv=sample(monkeypatch,digest)
    assert 'unrelated' not in repr(inv)
    view=provenance(inv)
    assert view['backend']=='rpm' and not view['authorizes_response']
    assert view['records'][MAIN]['provenance']==expected
    assert 'global/thin_check_executable' in view['review']
    with Session() as s:
        plan=startup_ai.file_review(s,'one',inv)
    item=plan['items'][0]['lvm_review'][0]
    assert item['file_provenance']==expected and item['setting']=='global/thin_check_executable'
    assert '/private/' not in repr(plan) and OWNER.split('\t')[1] not in repr(plan)


@pytest.mark.parametrize('mutation',['both','owner','package','extra'])
def test_reject_inconsistent_rpm(monkeypatch,mutation):
    inv=sample(monkeypatch,SHA)
    evidence=inv['lvm_rpm']
    if mutation=='both':inv['lvm_dpkg']=evidence
    if mutation=='owner':evidence['search'][0]['path']='/etc/request-key.conf'
    if mutation=='package':evidence['packages']['stdout']=evidence['packages']['stdout'].replace(MAIN,'/other')
    if mutation=='extra':evidence['files'].append({'path':'/other','md5':'a'*32})
    with pytest.raises(ValueError):
        persistence.validate(inv)
