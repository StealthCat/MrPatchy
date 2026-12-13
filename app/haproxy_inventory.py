"""Review of stored HAProxy manager and file observations."""
import re

from . import dpkg_provenance, haproxy_command_line as command, rpm_provenance

ENV=(command.DEFAULTS_PATH,command.SYSCONFIG_PATH)


def word(value):
    return isinstance(value,str) and bool(re.fullmatch(r'/[A-Za-z0-9_./+:@,-]*|-[A-Za-z]+|[0-9]+',value))


def settings(values):
    return isinstance(values,dict) and all(
        k in command.INERT_VARIABLES and isinstance(v,str) and len(v)<=1024
        and re.fullmatch(r'[A-Za-z0-9_./ +:@,-]*',v) and all(word(w) for w in v.split())
        for k,v in values.items())


def manager(unit):
    if not isinstance(unit,dict) or set(unit)!={'argv','environment','files','user','group','dropins'}:
        return False
    args,files,drops=unit['argv'],unit['files'],unit['dropins']
    return (settings(unit['environment']) and isinstance(files,list) and len(files)<=2
            and all(p in ENV for p in files) and len(set(files))==len(files)
            and isinstance(drops,list) and len(drops)<=32
            and all(isinstance(p,str) and re.fullmatch(r'/[a-zA-Z0-9._/@+-]{1,255}\.conf',p) for p in drops)
            and isinstance(args,list) and 1<=len(args)<=64 and args[0]=='/usr/sbin/haproxy'
            and all(isinstance(a,str) and len(a)<=1024 and (word(a) or
                    a.startswith('$') and a[1:] in command.INERT_VARIABLES) for a in args)
            and all(isinstance(v,str) and re.fullmatch('[A-Za-z0-9_.-]{1,64}',v)
                    for v in ([unit['user']] if unit['group'] is None else [unit['user'],unit['group']])))


def paths(inventory):
    from . import persistence
    return {e['path']:e for e in inventory['entries'] if e['kind']=='regular'
            and (e['path'] in (*ENV,command.HAPROXY_CONF) or persistence.haproxy_loads(e['path']))}


def validate(inventory):
    from . import persistence
    bad=ValueError('Invalid HAProxy service evidence')
    data=inventory['haproxy_host']
    if not isinstance(data,dict) or set(data)!={'backend','packages','environment','unit'}:
        raise bad
    files=paths(inventory)
    env=data['environment']
    if (not 1<=len(files)<=64 or not isinstance(env,dict) or set(env)!=set(files).intersection(ENV)
            or not all(v is None or settings(v) for v in env.values()) or data['backend'] not in ('rpm','dpkg')
            or data['unit'] is not None and not manager(data['unit'])):
        raise bad
    if data['packages'] is not None:
        validate_package=persistence._validate_file_rpm if data['backend']=='rpm' else persistence._validate_dpkg
        validate_package(data['packages'],set(files),64,'HAProxy')


def origins(inventory):
    data=inventory['haproxy_host']
    files=paths(inventory)
    evidence=data['packages']
    if not evidence or evidence['error']:
        return {p:'unknown' for p in files}
    engine=rpm_provenance if data['backend']=='rpm' else dpkg_provenance
    result=engine.evaluate([dict(f,sha256=files[f['path']]['sha256']) for f in evidence['files']],
        evidence['search'],evidence['packages'],schema='mrpatchy.haproxy.v1',contract_version=1,
        max_files=64,accepts_path=files.__contains__,label='HAProxy',role_key='role',describe=lambda p:'config')
    return {r['path']:r['provenance'] for r in result['records']}


def selection(inventory):
    data=inventory.get('haproxy_host')
    if not data:
        return None
    unit=data['unit']
    files={}
    for path in ENV:
        if path in inventory['missing_roots']:
            files[path]={'state':'absent'}
        values=data['environment'].get(path)
        if values is not None:
            files[path]={'state':'regular','text':'\n'.join(k+'='+v for k,v in values.items())}
    result=command.assess('rpm' if data['backend']=='rpm' else 'debian',files,unit=unit)
    result.update(observed=unit is not None,dropins=unit['dropins'] if unit else [],
                  user=unit['user'] if unit else None,group=unit['group'] if unit else None)
    if unit is None:
        result['complete']=False
        result['gaps'].append({'code':'unit_unobserved','blocking':True,
            'detail':'The merged service settings were unavailable. The command assumes the packaged unit.'})
    return result
