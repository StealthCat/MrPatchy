"""Bounded system Mercurial evidence. All decisions are local to the stored inspection."""
import json
import posixpath
import re

from . import dpkg_provenance, mercurial_system_config as contract, rpm_provenance

ROOTS = ('/etc/mercurial', '/usr/local/etc/mercurial', '/usr/etc/mercurial')
BINARIES = tuple(d + '/hg' for d in ('/usr/local/bin','/usr/local/sbin','/usr/bin','/usr/sbin','/bin','/sbin'))


def system(path):
    return any(path == root or path.startswith(root + '/') for root in ROOTS)


def reduced(text):
    if text is None:
        return True
    if not isinstance(text, str) or '\0' in text or text.count('\n') > 2048 or not text.endswith('\n'):
        return False
    for line in text.split('\n'):
        if len(line) > 2064 or '\r' in line:
            return False
        if line in ('','invalid',' more','[hooks]','[extensions]','[alias]','[other]'):
            continue
        if line.startswith(('%include ', '%unset ')):
            continue
        key, sep, value = line.partition('=')
        markers = ('','invalid','python:call','shell','!shell','alias','!','$unknown','/path','relative')
        if not key or len(key)>256 or not sep or (value not in markers and not re.fullmatch('-?[0-9]{1,15}',value)):
            return False
    return True


def validate(inventory):
    from . import persistence
    data = inventory['mercurial']
    bad = ValueError('Invalid Mercurial inspection')
    if not isinstance(data,dict) or set(data) != {'binary','files','directories','backend','packages'}:
        raise bad
    dirs, files = data['directories'], data['files']
    if data['binary'] not in (*BINARIES,None) or not isinstance(dirs,list) or len(dirs)>256:
        raise bad
    entries = {e['path']:e for e in inventory['entries']}
    if any(not isinstance(d,str) or len(d)>4096 or not system(d) or d in entries or '\0' in d
           or posixpath.normpath(d)!=d or not any(d==s or d.startswith(s+'/') for s in inventory['scope'])
           for d in dirs) or len(set(dirs))!=len(dirs):
        raise bad
    if not isinstance(files,dict) or not 1<=len(files)<=64 or sum(len(json.dumps(v)) for v in files.values())>131072:
        raise bad
    if not any(system(p) for p in files if isinstance(p,str)):
        raise bad
    for path, text in files.items():
        if entries.get(path,{}).get('kind')!='regular' or not reduced(text):
            raise bad
        if not system(path) and not path.endswith(('.rc','/hgrc')):
            raise bad
    if data['backend'] is None and data['packages'] is None:
        return
    check = {'rpm':persistence._validate_file_rpm, 'dpkg':persistence._validate_dpkg}
    if data['backend'] not in ('rpm','dpkg'):
        raise bad
    check[data['backend']](data['packages'],set(files),64,'Mercurial')


def origins(data,entries):
    evidence = data['packages']
    if not evidence or evidence['error']:
        return {}
    files = [dict(item,sha256=entries[item['path']]['sha256']) for item in evidence['files']]
    engine = rpm_provenance if data['backend']=='rpm' else dpkg_provenance
    result = engine.evaluate(files,evidence['search'],evidence['packages'],
        schema='mrpatchy.mercurial.v1',contract_version=1,max_files=64,
        accepts_path=data['files'].__contains__,label='Mercurial',role_key='role',describe=lambda p:'config')
    return {r['path']:r['provenance'] for r in result['records']}


def view(inventory):
    data = inventory.get('mercurial')
    if not data:
        return None
    entries = {e['path']:e for e in inventory['entries']}
    provenance = origins(data,entries)
    binary = data['binary'] or contract.DEFAULT_HG
    output = {'binary':binary,'assumed':not data['binary'],'backend':data['backend'],
              'files':{p:provenance.get(p,'unknown') for p in data['files']},
              'items':[],'gaps':[],'starts':None,'authorizes_response':False}
    if inventory['state']!='collected' and (len(inventory['gaps'])>=50 or any(
            g.startswith(('Inventory:',*ROOTS)) for g in inventory['gaps'])):
        output['gaps'].append('incomplete_inventory')
        return output
    files = {p:data['files'].get(p) for p in entries if system(p) or p in data['files']}
    if any(entries[p]['kind']=='symlink' for p in files):
        output['gaps'].append('unresolved_symlink')
        return output
    result = contract.assess(files,data['directories'],binary,
                             missing_roots=set(inventory['missing_roots']).intersection(ROOTS))
    output['starts'] = result['starts']
    output['gaps'] += [g['code'] for g in result['gaps']]
    if result['parse_error']:
        output['gaps'].append('parse_error at '+result['parse_error']['location'])
    for group in ('hooks','extensions','shell_aliases'):
        for item in result[group]:
            path, line = item['source'].rsplit(':',1)
            if len(output['items'])>=128:
                output['gaps'].append('display_limit')
                return output
            output['items'].append({'group':group,'kind':item.get('kind',item.get('load','shell')),
                'priority':item.get('priority'),'name':item['name'][:256],'path':path,'line':int(line),
                'provenance':provenance.get(path,'unknown')})
    return output


def review(inventory):
    result = view(inventory)
    if not result:
        return {}
    files = {p:{'provenance':origin,'assumed_path':result['assumed'],
                'partial':bool(result['gaps']),'entries':[]} for p,origin in result['files'].items()}
    for item in result['items']:
        row = files[item['path']]
        if len(row['entries'])<16:
            row['entries'].append({k:item[k] for k in ('line','group','kind')})
        else:
            row['partial']=True
    return files
