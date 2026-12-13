from uuid import UUID

import pytest

from app.db import Host, Package, Session
from app.identity import User


def seed_host(admin, manager='deb', populated=True):
    host_id=admin.post('/api/hosts',json={'name':'SBOM fixture','address':'192.0.2.21'}).json()['id']
    with Session() as s:
        s.get(Host,host_id).inventory={'package_manager':manager}
        if populated:
            name='Example_pkg:x86_64' if manager=='rpm' else 'example-pkg:amd64'
            s.add(Package(id=host_id+':'+name,host_id=host_id,name=name,installed='1:2.0+fix-3'))
        s.commit()
    return host_id


@pytest.mark.parametrize('manager,name,version,purl',[
    ('deb','example-pkg','1:2.0+fix-3','pkg:deb/example-pkg@1%3A2.0%2Bfix-3?arch=amd64'),
    ('rpm','Example_pkg','2.0+fix-3','pkg:rpm/Example_pkg@2.0%2Bfix-3?arch=x86_64&epoch=1'),
])
def test_populated_sbom(admin,manager,name,version,purl):
    host_id=seed_host(admin,manager)
    seed_host(admin,manager)  # Another server's packages must not leak into this export.
    response=admin.get(f'/api/hosts/{host_id}/sbom')
    assert response.status_code==200
    bom=response.json()
    assert bom['bomFormat']=='CycloneDX' and bom['specVersion']=='1.5' and bom['version']==1
    UUID(bom['serialNumber'].removeprefix('urn:uuid:'))
    assert bom['components']==[{'type':'library','name':name,'version':version,'purl':purl}]


def test_empty_and_missing_sbom(admin):
    host_id=seed_host(admin,populated=False)
    response=admin.get(f'/api/hosts/{host_id}/sbom')
    assert response.status_code==200 and response.json()['components']==[]
    assert admin.get('/api/hosts/missing/sbom').status_code==404


@pytest.mark.parametrize('role',['admin','operator','viewer'])
def test_sbom_role_and_lifecycle_access(admin,role):
    host_id=seed_host(admin)
    with Session() as s:
        s.get(User,'admin').role=role
        s.commit()
    assert admin.get(f'/api/hosts/{host_id}/sbom').status_code==200
    with Session() as s:
        s.get(Host,host_id).enabled=False
        s.commit()
    assert admin.get(f'/api/hosts/{host_id}/sbom').status_code==200
    with Session() as s:
        s.get(Host,host_id).deleted_at=1
        s.commit()
    assert admin.get(f'/api/hosts/{host_id}/sbom').status_code==(200 if role=='admin' else 403)
    admin.cookies.clear()
    assert admin.get(f'/api/hosts/{host_id}/sbom').status_code==401


def test_rpm_sbom_lists_every_installed_version_with_distro_purls(admin):
    host_id=seed_host(admin,'rpm')
    with Session() as s:
        s.get(Host,host_id).inventory={'package_manager':'rpm','os':'ID="rocky"\nVERSION_ID="9.4"\n','rpm_packages':[
            {'name':'kernel','arch':'x86_64','evr':'0:5.14.0-427.el9'},
            {'name':'kernel','arch':'x86_64','evr':'0:5.14.0-503.el9'},
            {'name':'bash','arch':'x86_64','evr':'2:5.1-1.el9'}]}
        s.commit()
    components=admin.get(f'/api/hosts/{host_id}/sbom').json()['components']
    assert [(c['name'],c['version']) for c in components]==[('bash','5.1-1.el9'),('kernel','5.14.0-427.el9'),('kernel','5.14.0-503.el9')]
    assert components[0]['purl']=='pkg:rpm/rocky/bash@5.1-1.el9?arch=x86_64&epoch=2&distro=rocky-9.4'
    assert components[2]['purl']=='pkg:rpm/rocky/kernel@5.14.0-503.el9?arch=x86_64&distro=rocky-9.4'


def test_deb_sbom_purl_has_vendor_namespace_and_distro(admin):
    host_id=seed_host(admin,'deb')
    with Session() as s:
        s.get(Host,host_id).inventory={'package_manager':'deb','os':'ID=debian\nVERSION_ID="12"\n'}
        s.commit()
    component=admin.get(f'/api/hosts/{host_id}/sbom').json()['components'][0]
    assert component['purl']=='pkg:deb/debian/example-pkg@1%3A2.0%2Bfix-3?arch=amd64&distro=debian-12'


def test_workload_download_uses_only_host_evidence(admin):
    from tests.test_workload_evidence import container, report, store, now, ID_A, ID_B, IMG_1
    host = seed_host(admin)
    other = seed_host(admin)
    url = f'/api/hosts/{host}/sbom?workloads=true'
    assert admin.get(url).status_code == 409
    at = now()
    store(report(at, [container(ID_B, 'elsewhere', 'running', IMG_1, 'other')]), other)
    store(report(at, [container(ID_A, 'app', 'running', IMG_1, 'app:stable')]), host)
    with Session() as session:
        session.get(User, 'admin').role = 'viewer'
        session.commit()
    assert len(admin.get(url.split('?')[0]).json()['components']) == 1
    document = admin.get(url).json()
    assert 'elsewhere' not in str(document)
    assert document['components'][0]['type'] == 'library'
    edges = {d['ref']: d['dependsOn'] for d in document['dependencies']}
    ref = 'mrpatchy:workload:docker:' + ID_A
    assert edges['mrpatchy:runtime:docker'] == [ref]
    assert edges[ref] == ['mrpatchy:oci-image:' + IMG_1]
    assert any(c['aggregate'] == 'complete' and 'mrpatchy:runtime:docker' in c['dependencies']
               for c in document['compositions'])
    store({'probe_error':'timeout'}, host)
    stale = admin.get(url).json()
    props = {p['name']:p['value'] for p in stale['metadata']['properties']}
    assert props['mrpatchy:workload-state'] == 'stale'
    assert float(props['mrpatchy:workload-collected-at-epoch']) == at
    assert stale['dependencies'] == document['dependencies']
    assert any(c['aggregate'] == 'incomplete' and 'mrpatchy:runtime:docker' in c['dependencies']
               for c in stale['compositions'])
    with Session() as session:
        session.get(Host, host).deleted_at = 1
        session.commit()
    assert admin.get(url).status_code == 403
