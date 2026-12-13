"""Bind reduced PAM session dispatch to namespace initialization evidence."""
from collections import Counter
import json
import posixpath
import re

from . import dpkg_provenance, pam_stacks, rpm_provenance

ROOTS=(pam_stacks.CONFIG_DIR,pam_stacks.DIST_DIR)
NAMESPACE=('/etc/security/namespace.conf','/etc/security/namespace.init')
FLAGS=frozenset(('debug','unmnt_remnt','unmnt_only','require_selinux','use_current_context',
                 'use_default_context','mount_private','ignore_config_error','ignore_instance_parent_mode',
                 'iscript','no_unmount_on_close','unmount_on_close','use_cwd'))
TARGET=r'[A-Za-z0-9_./+-]{1,240}'
REFERENCE=re.compile(r'(?:@include|-?session (?:include|substack)) '+TARGET)
MODULE=re.compile(r'-?session (?:[a-z]+|\[[a-z0-9_= \t-]+\]) (?:[A-Za-z0-9_./+-]+/)?pam_namespace\.so((?: [a-z_]+)*)')


def reduced(text):
    if text is None:
        return True
    if not isinstance(text,str) or text.count('\n')>=4096:
        return False
    for line in text.split('\n'):
        if not line or line=='session optional other.so' or REFERENCE.fullmatch(line):
            continue
        if len(line)>1000:
            return False
        module=MODULE.fullmatch(line)
        if not module or len(module[1].split())>32 or not set(module[1].split())<=FLAGS:
            return False
    return True


def stack(path):
    return posixpath.dirname(path) in ROOTS


def inputs(inv):
    return {e['path']:e for e in inv['entries'] if e['kind']=='regular' and (
        stack(e['path']) or e['path'] in NAMESPACE or e['path'].startswith('/etc/security/namespace.d/'))}


def validate(inv):
    from . import persistence
    data=inv['pam_stack']
    bad=ValueError('Invalid PAM session evidence')
    if not isinstance(data,dict) or set(data)!={'stacks','backend','packages'}:
        raise bad
    files=inputs(inv)
    values=data['stacks']
    if (not 1<=len(files)<=128 or not isinstance(values,dict) or data['backend'] not in ('dpkg','rpm')
            or set(values)!={p for p in files if stack(p)} or len(json.dumps(values))>196608
            or not all(reduced(v) for v in values.values())):
        raise bad
    if data['packages'] is not None:
        check=persistence._validate_file_rpm if data['backend']=='rpm' else persistence._validate_dpkg
        check(data['packages'],set(files),128,'PAM session')


def origins(inv):
    data=inv['pam_stack']
    files=inputs(inv)
    evidence=data['packages']
    if not evidence or evidence['error']:
        return {p:'unknown' for p in files}
    engine=rpm_provenance if data['backend']=='rpm' else dpkg_provenance
    result=engine.evaluate([dict(f,sha256=files[f['path']]['sha256']) for f in evidence['files']],
        evidence['search'],evidence['packages'],schema='mrpatchy.pam.v1',contract_version=1,
        max_files=128,accepts_path=files.__contains__,label='PAM',role_key='role',describe=lambda p:'config')
    return {r['path']:r['provenance'] for r in result['records']}


def services(inv,release):
    data=inv['pam_stack']
    family='upstream' if data['backend']=='rpm' else 'debian'
    version=release.get('version') or ''
    files=[{'path':e['path'],'text':data['stacks'].get(e['path'])}
           for e in inv['entries'] if stack(e['path'])]
    assessment=pam_stacks.evaluate(files,family,version)
    output={'calls':[],'gaps':[],'authorizes_response':False}
    issues={g['code'] for g in assessment['gaps']}
    if not set(ROOTS).issubset(inv['scope']) or inv['state']!='collected':
        issues.add('stack_coverage_incomplete')
    if ROOTS[0] in inv['missing_roots']:
        issues.add('pam_conf_unobserved')
    default=next((s for s in assessment['services'] if s['service']=='other'),None)
    for service in assessment['services']:
        if not service['selectable']:
            continue
        issues.update(g['code'] for g in service['gaps'])
        fallback='session' in service['uses_other_for']
        source=default if fallback else service
        if not source:
            continue
        for item in source['entries']:
            if item['type']!='session' or posixpath.basename(item['module'] or '')!='pam_namespace.so':
                continue
            if len(output['calls'])>=128:
                issues.add('service_display_limit')
                break
            output['calls'].append({'service':service['service'],'source':item['source'],
                'via':[step['path'] for step in item['via'][:8]],'fallback':fallback,
                'control':item['control'],'args':item['args']})
    output['gaps']=sorted(issues)
    return output


def review(inv):
    result=services(inv,inv.get('linux_pam_release',{}))
    counts=Counter(c['source']['path'] for c in result['calls'])
    return {p:{'provenance':origin,'namespace_references':counts[p],
               'gaps':result['gaps'][:6],'authorizes_response':False}
            for p,origin in origins(inv).items()}
