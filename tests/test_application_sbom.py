from app import python_dependency_evidence as py, npm_dependency_evidence as npm, jar_dependency_evidence as jar
from app.db import Session
from tests import test_python_dependency_evidence as p, test_npm_dependency_evidence as n
from tests import test_jar_dependency_evidence as j, test_workload_evidence as w
from tests.test_sbom import seed_host


def test_combined_dependencies(admin):
    host = seed_host(admin)
    url = f'/api/hosts/{host}/sbom?applications=true'
    assert 'not_collected' in admin.get(url).text
    now = p.now()
    target = dict(scope='workload', runtime='docker', container_id=w.ID_A)
    env = dict(p.env(p.SITE, [p.dist('demo', '1.0')]), **target)
    project = dict(n.project(n.WEB, n.pad()), **target)
    root = dict(j.root(j.JAVA, [j.archive(j.JAVA+'/demo.jar', ('org.demo','app','1.0'))]), **target)
    with Session() as session:
        for source, raw in [(py, p.report(now, [env, p.env(p.LOCAL, [p.dist('other','1.0')])])),
                            (npm, n.report(now, [project])), (jar, j.report(now, [root]))]:
            assert source.store(session, host, raw)['outcome'] == 'stored'
        session.commit()
    missing = admin.get(url).json()
    assert 'No current matching workload' in str(missing)
    w.store(w.report(now, [w.container(w.ID_A, 'service', 'running', w.IMG_1, 'stable')]), host)
    doc = admin.get(url).json()
    edges = {row['ref']: row['dependsOn'] for row in doc['dependencies']}
    ids = [item['bom-ref'] for item in doc['components'] if 'bom-ref' in item]
    assert len(ids) == len(set(ids))
    assert len(edges) == len(doc['dependencies']) and set(edges) <= set(ids)
    unknown = {ref for row in doc['compositions'] if row['aggregate'] == 'unknown' for ref in row['dependencies']}
    assert set(ids) - set(edges) <= unknown
    assert all(set(values) <= set(ids) for values in edges.values())
    owner = 'mrpatchy:workload:docker:' + w.ID_A
    assert {ref.split(':')[1] for ref in edges[owner]} == {'oci-image', 'pypi-env', 'npm-project', 'maven-root'}
    assert len(edges[owner]) == 4 and not edges['mrpatchy:oci-image:' + w.IMG_1]
    assert any(row['aggregate'] == 'incomplete' and owner in row['dependencies'] for row in doc['compositions'])
    assert 'No current matching workload' not in str(doc)
    assert all(name in str(doc['components']) for name in ['demo','other','left-pad','org.demo'])
    with Session() as session:
        py.store(session, host, {'probe_error':'timeout'})
        session.commit()
    stale = admin.get(url).json()
    remaining = next(row['dependsOn'] for row in stale['dependencies'] if row['ref'] == owner)
    assert len(remaining) == 3 and not any('pypi-env' in ref for ref in remaining)
    assert 'No current matching workload' in str(stale)
