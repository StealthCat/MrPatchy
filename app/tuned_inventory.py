"""Bounded, configuration-only TuneD review. No commands or profile functions run."""
import json
import re

from . import dpkg_provenance, rpm_provenance, tuned_profiles as contract, tuned_recommend as recommend

MAIN='/etc/tuned/tuned-main.conf'
RULE_PREFIXES=tuple(d+'/' for d in recommend.RECOMMEND_DIRECTORIES)
ROOTS = contract.LOAD_DIRECTORIES
STATE = (contract.ACTIVE_PROFILE_FILE,contract.PROFILE_MODE_FILE,contract.POST_LOADED_PROFILE_FILE)
PROFILE = re.compile(r'/(?:etc|usr/lib)/tuned/([A-Za-z0-9_.-]+)/tuned\.conf')
SECTION = re.compile(r'\[[A-Za-z0-9_.:-]{1,128}\]')
OPTION = re.compile(r'(?:include|drop|enabled|replace|type|priority)=[A-Za-z0-9_.,; +-]{0,256}')
SCRIPT = re.compile(r'script(?:_pre|_post)?=(?:\$\{i:PROFILE_DIR\})?[a-zA-Z0-9_./+-]{1,512}')


def reduced(path,text):
    if path==MAIN:
        return text is None or isinstance(text,str) and bool(re.fullmatch(r'[01]:-?[0-9]{1,9}',text))
    if path==recommend.RECOMMEND_CONF_FILE or path.startswith(RULE_PREFIXES):
        return text is None or isinstance(text,str) and (not text or all(
            re.fullmatch(r'\[[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)?\]|(?:virt|system|chassis_type|syspurpose_role|process[0-9]+)=unknown',line)
            and len(line)<=130 for line in text.split('\n')))
    if path not in STATE and not PROFILE.fullmatch(path):
        return False
    if text is None:
        return True
    if not isinstance(text,str) or len(text)>65536:
        return False
    if path in STATE:
        return bool(re.fullmatch(r'[A-Za-z0-9_. \t-]{0,1024}',text))
    return not text or all(SECTION.fullmatch(line) or OPTION.fullmatch(line) or SCRIPT.fullmatch(line)
                           or line in ('cpuinfo_regex=conditional','uname_regex=conditional')
                           for line in text.split('\n'))


def validate(inventory):
    from . import persistence
    data=inventory['tuned']
    bad=ValueError('Invalid TuneD inspection')
    if not isinstance(data,dict) or set(data)!={'files','backend','installed','packages'}:
        raise bad
    if data['installed'] is not True and data['installed'] is not None:
        raise bad
    files=data['files']
    if (not set(ROOTS).issubset(inventory['scope']) or not isinstance(files,dict)
            or not 1<=len(files)<=64 or len(json.dumps(files))>131072 or data['backend'] not in ('rpm','dpkg')):
        raise bad
    entries={e['path']:e for e in inventory['entries']}
    for path,text in files.items():
        if entries.get(path,{}).get('kind')!='regular' or not reduced(path,text):
            raise bad
    check=persistence._validate_file_rpm if data['backend']=='rpm' else persistence._validate_dpkg
    check(data['packages'],set(files),64,'TuneD')


def origins(data,entries):
    evidence=data['packages']
    if evidence['error']:
        return {}
    engine=rpm_provenance if data['backend']=='rpm' else dpkg_provenance
    files=[dict(item,sha256=entries[item['path']]['sha256']) for item in evidence['files']]
    result=engine.evaluate(files,evidence['search'],evidence['packages'],
        schema='mrpatchy.tuned.v1',contract_version=1,max_files=64,
        accepts_path=data['files'].__contains__,label='TuneD',role_key='role',describe=lambda p:'config')
    return {r['path']:r['provenance'] for r in result['records']}


def recommendation(entries,files,enabled):
    def observed(path):
        if path not in entries:return {'type':'absent'}
        if files.get(path) is None:return {'type':'unreadable'}
        return {'type':'file','text':files[path]}
    listings={directory:[] for directory in recommend.RECOMMEND_DIRECTORIES}
    rules={}
    for path in entries:
        directory,_,name=path.rpartition('/')
        if directory in listings:
            listings[directory].append(name)
            rules[path]=observed(path)
    return recommend.evaluate({'recommend_command':enabled,'listings':listings,
        'recommend_conf':observed(recommend.RECOMMEND_CONF_FILE),'files':rules,'facts':{}})


def view(inventory):
    data=inventory.get('tuned')
    if not data:
        return None
    entries={e['path']:e for e in inventory['entries'] if e['path'].startswith(tuple(r+'/' for r in ROOTS))}
    provenance=origins(data,entries)
    files=data['files']
    output={'status':'incomplete','files':{p:provenance.get(p,'unknown') for p in files},
            'loaded':[],'items':[],'gaps':[],'authorizes_response':False}
    if inventory['state']!='collected' or inventory['gaps'] or inventory['skipped']:
        output['gaps'].append('incomplete_inventory')
        return output
    profiles={}
    listings={r:[] for r in ROOTS}
    names=set()
    for path,entry in entries.items():
        if entry['kind']=='symlink':
            output['gaps'].append('unresolved_symlink')
            return output
        if path in STATE or path.startswith(RULE_PREFIXES):
            continue
        root=next(r for r in ROOTS if path.startswith(r+'/'))
        parts=path[len(root)+1:].split('/')
        if len(parts)!=2 or parts[1]!='tuned.conf':
            continue
        names.add(parts[0])
        listings[root].append(parts[0])
        text=files.get(path)
        profiles[path]={'type':'file','readable':text is not None,'text':text}
        for line in (text or '').splitlines():
            if line.startswith('include='):
                names.update(n.strip().removeprefix('-') for n in re.split('[;,]',line[8:]) if n.strip())
    # Only infer absence from a complete walk of both roots.
    if len(names)>256:
        output['gaps'].append('input_over_limit')
        return output
    for name in names:
        if name in ('.','..',''):
            continue
        for root in ROOTS:
            profiles.setdefault(root+'/'+name+'/tuned.conf',{'type':'absent'})
    capture={'installed':data['installed'],'family':'rpm' if data['backend']=='rpm' else 'debian',
             'files':profiles,'listings':listings}
    for path in STATE:
        text=files.get(path)
        if path in entries and text is None:
            output['gaps'].append('state_file_unobserved')
            return output
        state='absent' if path not in entries else 'present'
        capture[path.rsplit('/',1)[1]]={'state':state,'text':text or ''}
    setting=files.get(MAIN)
    if MAIN in entries and setting is None:
        output['gaps'].append('setting_unobserved')
        return output
    enabled,priority=setting.split(':') if setting else (None,'0')
    result=contract.evaluate(capture,default_instance_priority=int(priority))
    if result['mode']=='auto' and setting:
        choice=recommendation(entries,files,enabled=='1')
        output['recommendation']={'status':choice['status'],'possible':choice['possible_profiles'][:32],
            'programs':[item['argv'] for item in choice['invocations'][:32]]}
        if not choice['complete']:
            output.update(mode='auto',gaps=list(dict.fromkeys(g['kind'] for g in choice['gaps'])))
            return output
        capture['active_profile']={'state':'present','text':choice['recommended_profile']}
        capture['profile_mode']={'state':'present','text':'manual'}
        result=contract.evaluate(capture,default_instance_priority=int(priority))
        result['mode']='auto'
    output.update(status=result['status'],loaded=result['loaded_files'],
                  gaps=[g['kind'] for g in result['gaps']],mode=result['mode'])
    if result['detail']:
        output['gaps'].append(result['detail']['reason'])
    if len(result['invocations'])>128:
        output.update(status='incomplete',gaps=['display_limit'])
    else:
        output['items']=result['invocations']
    return output


def review(inventory):
    result=view(inventory)
    if not result:
        return {}
    return {path:{'status':result['status'],'provenance':origin,'loaded':path in result['loaded'],
                  'profile_scripts':len(result['items']),'gaps':result['gaps'][:4],'authorizes_response':False}
            for path,origin in result['files'].items()}
