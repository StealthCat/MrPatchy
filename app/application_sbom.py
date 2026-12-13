"""Combine per-server observations without treating runtime installs as image contents."""
from . import (jar_dependency_evidence, jar_sbom, npm_dependency_evidence, npm_sbom,
               python_dependency_evidence, python_sbom, workload_sbom)

SOURCES = (
    ('pypi', python_dependency_evidence, python_sbom, 'environments', python_sbom.ENV_REF_PREFIX),
    ('npm', npm_dependency_evidence, npm_sbom, 'projects', npm_sbom.PROJECT_REF_PREFIX),
    ('maven', jar_dependency_evidence, jar_sbom, 'roots', jar_sbom.ROOT_REF_PREFIX),
)


def include_applications(session, host_id, document, workload_state):
    properties = document.setdefault('metadata', {}).setdefault('properties', [])
    edges = {edge['ref']: edge['dependsOn'] for edge in document.get('dependencies', [])}

    def note(key, value):
        properties.append({'name': 'mrpatchy:' + key, 'value': str(value)})

    note('application-coverage', 'Selected environments only. Container links match observed runtime and ID across separate collections. Image contents are unknown.')
    if not edges:
        note('workload-state', workload_state)
    for ecosystem, source, exporter, roots, prefix in SOURCES:
        report = source.report(session, host_id)
        note(ecosystem + '-state', report['state'])
        evidence = report['evidence']
        if not evidence:
            continue
        note(ecosystem + '-collected-at-epoch', evidence['collected_at'])
        note(ecosystem + '-coverage', report['coverage'])
        result = exporter.export(evidence)
        fragment = result['bom']
        for gap in result['gaps']:
            note(ecosystem + '-gap', gap)
        if report['state'] != 'current':
            for composition in fragment['compositions']:
                if composition['aggregate'] == 'complete':
                    composition['aggregate'] = 'incomplete'
        kept = {row['bom-ref'] for row in fragment['components']}
        for root in evidence[roots]:
            ref = prefix + root['key']
            if root['scope'] != 'workload' or ref not in kept:
                continue
            owner = workload_sbom.WORKLOAD_REF_PREFIX + root['workload']
            if owner in edges and report['state'] == workload_state == 'current':
                edges[owner].append(ref)
            else:
                note(ecosystem + '-gap', 'No current matching workload for ' + ref)
        for field in ('components', 'dependencies', 'compositions'):
            document.setdefault(field, []).extend(fragment[field])
    # The collectors only cover selected locations. No container has a complete
    # dependency list once the graph includes application-level dependencies.
    for composition in document.get('compositions', []):
        if composition['aggregate'] == 'complete' and any(
                ref.startswith(workload_sbom.WORKLOAD_REF_PREFIX) for ref in composition.get('dependencies', [])):
            composition['aggregate'] = 'incomplete'
