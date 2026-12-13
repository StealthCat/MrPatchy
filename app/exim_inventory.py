"""Exim Startup Files projection. Never reopen a path from a receipt."""
import json
import re

from . import exim_commands as contract, exim_provenance

RPM='/etc/exim/exim.conf'
ROOTS=('/etc/exim','/etc/exim4','/var/lib/exim4')
INPUT=re.compile(r'/etc/exim4?/(?:conf\.d/(?:[a-z_]+/)?[A-Za-z0-9_.-]+|[A-Za-z0-9_.-]+\.conf)')
NAME=r'[A-Za-z0-9_.-]{1,128}'
PATH=r'/[A-Za-z0-9_./+-]{1,512}'
LINE=re.compile(
    r'begin\s+[a-z_]+|'+NAME+r'\s*:|\.(?:else|endif)|\.(?:ifn?def|elifn?def)\s+[A-Za-z0-9_]{1,128}'
    r'|\.(?:include|include_if_exists) '+PATH+
    r'|[A-Z][A-Za-z0-9_]{0,127}==?(?:'+PATH+r'|\$withheld)'
    r'|(?:command|system_filter)=(?:(?:[A-Z][A-Z0-9_]{0,127})?'+PATH+r'|[A-Z][A-Z0-9_]{0,127}|\$withheld)'
    r'|(?:driver|user|group|command_user|command_group|transport|pipe_transport|system_filter_user|'
    r'system_filter_group|system_filter_pipe_transport)=(?:'+NAME+r'|\$withheld)'
    r'|perl_startup=\$withheld|(?:(?:no|not)_)?(?:use_shell|force_command)(?:=(?:yes|no|true|false))?')
SITE=re.compile(r'\$\{(?:run|perl)\{\}\}')


def reduced(text):
    if text is None:
        return True
    if not isinstance(text,str) or text.count('\n')>=16384:
        return False
    for line in text.split('\n'):
        if not line:
            continue
        if len(line)>65536:
            return False
        token,sep,sites=line.partition(' $')
        if sep and not all(SITE.fullmatch(s) for s in ('$'+sites).split(' ')):
            return False
        if not (token=='observed=' and sep or LINE.fullmatch(token)):
            return False
    return True


def validate(inventory):
    data=inventory['exim_host']
    error=ValueError('Invalid Exim configuration evidence')
    if not isinstance(data,dict) or set(data)-{'rpm'}!={'files','macros','split','runtime'}:
        raise error
    files=data['files']
    entries={entry['path'] for entry in inventory['entries'] if entry['kind']=='regular'}
    if (not isinstance(files,dict) or not 1<=len(files)<=64 or len(json.dumps(files))>196608
            or not set(files).intersection((*contract.CONFIGURE_FILES,RPM))):
        raise error
    for path,text in files.items():
        if path not in entries or not (path==exim_provenance.GENERATED or INPUT.fullmatch(path)) or not reduced(text):
            raise error
    if data['split'] is not None and (type(data['split']) is not bool or '/etc/exim4/update-exim4.conf.conf' not in entries):
        raise error
    if data['runtime'] not in ('not_seen','observed','override','unknown'):
        raise error
    macros=data['macros']
    if macros is not None and (not isinstance(macros,list) or not 1<=len(macros)<=512
            or any(not isinstance(n,str) or not re.fullmatch(r'_[A-Za-z0-9_]{1,127}',n) for n in macros)
            or macros!=sorted(set(macros))):
        raise error
    owners=data.get('rpm')
    if 'rpm' in data and 'startup_dpkg' in inventory:
        raise error
    if owners is not None and (not isinstance(owners,dict) or len(owners)>512 or any(
            p not in entries or not p.startswith('/etc/exim/') or
            (d is not None and (not isinstance(d,str) or not re.fullmatch('[0-9a-f]{64}',d)))
            for p,d in owners.items())):
        raise error


def view(inventory,packages):
    data=inventory.get('exim_host')
    if not data:
        return None
    rpm='rpm' in data
    output={'runtime':data['runtime'],'split':data['split'],'files':list(data['files']),
            'sites':[],'gaps':[],'config':None,'authorizes_response':False}
    gaps=output['gaps']
    if data['runtime']=='override':
        gaps.append('process_override')
    entries={e['path']:e for e in inventory['entries']}
    choices=(RPM,) if rpm else contract.CONFIGURE_FILES
    files={p:text for p,text in data['files'].items() if text is not None}
    for path in choices:
        if path in entries:
            if path not in files:
                gaps.append('configuration_unavailable')
                return output
            break
        if inventory['state']!='collected' or path.rpartition('/')[0] not in inventory['scope']:
            gaps.append('configuration_selection_unobserved')
            return output
        files[path]=None
    if inventory['state']!='collected':
        gaps.append('partial_walk')
    else:
        # A missing direct child in a fully covered directory is observed absent.
        # Never infer this for custom includes, nested directories or symlinks.
        for text in data['files'].values():
            for include in re.findall(r'^\.include_if_exists (/[A-Za-z0-9_./+-]+)$',text or '',re.M):
                parent,_,name=include.rpartition('/')
                if (parent in ROOTS and parent in inventory['scope'] and name not in ('','.','..')
                        and include not in entries):
                    files[include]=None
    if any(value is None or '$withheld' in value for value in data['files'].values()):
        gaps.append('incomplete_projection')
    macros=data['macros']
    builtins={name:'$withheld' for name in macros} if macros else None
    result=contract.evaluate(files=files,config_path=RPM if rpm else None,builtin_macros=builtins)
    output['config']=result['config_path']
    gaps.extend(g['code'] for g in result['gaps'])
    records=[dict(value,path=p,exim_file='rpm_config' if rpm else 'configuration') for p,value in packages.items()]
    linked=exim_provenance.command_origins(result,{'schema':exim_provenance.SCHEMA,'records':records})
    gaps.extend(g['code'] for g in linked['gaps'])
    commands=result['pipe_transports']+result['queryprogram_routers']
    if len(linked['sites'])>128:
        gaps.append('display_limit')
    for i,site in enumerate(linked['sites'][:128]):
        if i<len(commands):
            row=commands[i]
            command=row.get('command')
            account=row.get('command_user') or row.get('user')
            executable=command['value'].split(' ',1)[0] if command else ''
            site.update(executable=executable if re.fullmatch(PATH,executable) else None,
                        from_address=row.get('command_from_address',False),shell=row.get('use_shell',False),
                        account=account['value'] if account and re.fullmatch(NAME,account['value']) else None,
                        account_source=account['source'] if account else None,
                        routers=[r['router'] or 'system_filter' for r in row.get('used_by',[])[:16]])
        elif site['kind']=='system_filter':
            value=result['system_filter']['pipe_transport']
            site['transport']=value['value'] if value and re.fullmatch(NAME,value['value']) else None
        output['sites'].append(site)
    output['gaps']=list(dict.fromkeys(gaps))
    return output


def review(result):
    rows={}
    if result:
        for path in result['files']:
            sites=[s for s in result['sites'] if s['path']==path]
            rows[path]={'kinds':sorted({s['kind'] for s in sites}),'sites':len(sites),
                        'shell':any(s.get('shell') for s in sites),'gaps':result['gaps'][:6],
                        'authorizes_response':False}
    return rows
