"""Reviewed service dependency groups for application health gates (#338, #2490).

This is a pure, unwired contract. An administrator groups the checks that must hold
together for one application (loopback probes, systemd units and replication adapters)
and records which groups depend on others. ``evaluate`` turns per-member verdicts into a
verdict per group, and ``comparison`` classifies groups before and after a change. A
missing or malformed verdict is never healthy, and a group whose own members pass while
a group it depends on fails is ``blocked``, never healthy.
"""
import re

MAX_GROUPS=16
MAX_MEMBERS=16
TYPES=('probe','unit','replication')
NAME=re.compile(r'[a-z0-9][a-z0-9_.-]{0,39}')
UNIT=re.compile(r'[A-Za-z0-9:_.@-]{1,200}')
FIELDS={'name','members','depends_on','required','reason'}


def _member(member,known):
    if not isinstance(member,dict) or set(member)!={'type','name'}:
        raise ValueError('Each group member is an object with exactly type and name')
    kind,name=member['type'],member['name']
    if kind not in TYPES:raise ValueError('Member type must be probe, unit or replication')
    pattern=UNIT if kind=='unit' else NAME
    if not isinstance(name,str) or not pattern.fullmatch(name):raise ValueError('Invalid '+kind+' member name')
    if name not in known.get(kind,()):raise ValueError('Unknown '+kind+' member: '+name)
    return kind,name


def _order(groups):
    """Dependencies first; ties broken by name so the order is deterministic."""
    pending={g['name']:set(g['depends_on']) for g in groups}
    ordered=[]
    while pending:
        ready=sorted(n for n,deps in pending.items() if not deps)
        if not ready:raise ValueError('Group dependencies form a cycle: '+', '.join(sorted(pending)))
        for name in ready:
            ordered.append(name);del pending[name]
        for deps in pending.values():deps.difference_update(ready)
    by_name={g['name']:g for g in groups}
    return [by_name[n] for n in ordered]


def normalize(groups,known_members):
    """Validate reviewed groups against the reviewed member names; return them in dependency order.

    ``known_members`` maps each member type to the names the administrator has already
    reviewed for that host, so a group can only reference an existing check.
    """
    if not isinstance(known_members,dict) or not all(isinstance(v,(set,frozenset,list,tuple)) for v in known_members.values()):
        raise ValueError('Known members must map type to names')
    if not isinstance(groups,list) or len(groups)>MAX_GROUPS:raise ValueError('Provide at most '+str(MAX_GROUPS)+' groups')
    result=[];names=set()
    for group in groups:
        if not isinstance(group,dict):raise ValueError('Each group must be an object')
        extra=set(group)-FIELDS
        if extra:raise ValueError('Unsupported group field: '+sorted(extra)[0])
        name=group.get('name')
        if not isinstance(name,str) or not NAME.fullmatch(name):
            raise ValueError('Group names use 1–40 lowercase letters, digits, dot, dash or underscore')
        if name in names:raise ValueError('Duplicate group name: '+name)
        names.add(name)
        members=group.get('members')
        if not isinstance(members,list) or not 1<=len(members)<=MAX_MEMBERS:
            raise ValueError('A group needs 1–'+str(MAX_MEMBERS)+' members')
        parsed=[_member(m,known_members) for m in members]
        if len(set(parsed))!=len(parsed):raise ValueError('Duplicate member in group '+name)
        depends=group.get('depends_on',[])
        if not isinstance(depends,list) or len(depends)>MAX_GROUPS or not all(isinstance(d,str) for d in depends):
            raise ValueError('depends_on must be a list of group names')
        if len(set(depends))!=len(depends):raise ValueError('Duplicate dependency in group '+name)
        if name in depends:raise ValueError('A group cannot depend on itself: '+name)
        required=group.get('required',True)
        if type(required) is not bool:raise ValueError('Group required must be true or false')
        reason=group.get('reason')
        if not isinstance(reason,str) or not 1<=len(reason.strip())<=200 or any(ord(c)<32 for c in reason):
            raise ValueError('Record why the group is required (1–200 characters)')
        result.append({'name':name,'members':[{'type':t,'name':n} for t,n in sorted(parsed)],
                       'depends_on':sorted(depends),'required':required,'reason':reason.strip()})
    for group in result:
        unknown=[d for d in group['depends_on'] if d not in names]
        if unknown:raise ValueError('Unknown dependency group: '+unknown[0])
    return _order(result)


def _verdict(verdicts,member):
    """True or False for one explicit boolean verdict; None for anything else."""
    rows=verdicts.get(member['type']) if isinstance(verdicts,dict) else None
    value=rows.get(member['name']) if isinstance(rows,dict) else None
    return value if type(value) is bool else None


def evaluate(groups,verdicts):
    """Return name -> {state, failed_members, untrusted_members, blocked_by} in dependency order.

    ``verdicts`` maps member type to ``{name: bool}``. State is ``healthy``, ``failed``
    (an own member failed or has no trustworthy verdict) or ``blocked`` (own members pass
    but a group it depends on is not healthy).
    """
    out={}
    for group in groups:
        failed=[];untrusted=[]
        for member in group['members']:
            value=_verdict(verdicts,member)
            label=member['type']+':'+member['name']
            if value is None:untrusted.append(label)
            elif not value:failed.append(label)
        blocked=[d for d in group['depends_on'] if out[d]['state']!='healthy']
        state='failed' if failed or untrusted else 'blocked' if blocked else 'healthy'
        out[group['name']]={'state':state,'failed_members':failed,'untrusted_members':untrusted,'blocked_by':blocked}
    return out


def baseline_trusted(groups,verdicts):
    """Every member of every group needs one explicit boolean baseline verdict."""
    return all(_verdict(verdicts,m) is not None for g in groups for m in g['members'])


def comparison(groups,before,after):
    """Pre/post contract: only a required group that newly fails stops a rollout.

    A group is new when it was healthy before and is not now, or when one of its own
    members fails now that passed before. A group still blocked only by a dependency
    that was already failing is pre-existing, not new.
    """
    valid=baseline_trusted(groups,before)
    previous=evaluate(groups,before);current=evaluate(groups,after)
    new=[];pre=[];recovered=[]
    for group in groups:
        if not group['required']:continue
        name=group['name'];was,now=previous[name],current[name]
        if now['state']=='healthy':
            if valid and was['state']!='healthy':recovered.append(name)
            continue
        newly_failed=set(now['failed_members']+now['untrusted_members'])-set(was['failed_members'])
        if was['state']=='healthy' or valid and newly_failed:new.append(name)
        elif valid:pre.append(name)
    return {'groups':len(groups),'new_group_failures':new,'pre_existing_group_failures':pre,
            'recovered_groups':recovered,'details':{n:current[n] for n in new+pre},
            'baseline_valid':valid,'passed':valid and not new}
