import copy

import pytest

from app import posture,posture_sudo as ps

NOW=1_800_000_000.0
GOOD_DEFAULTS=[{'name':'env_reset','negated':False,'value':None},{'name':'use_pty','negated':False,'value':None},
               {'name':'logfile','negated':False,'value':'/srv/private/sudo.log'}]
GOOD_RULES=[{'principal':'root','nopasswd':False,'all_commands':True},{'principal':'%sudo','nopasswd':False,'all_commands':True},
            {'principal':'backup','nopasswd':True,'all_commands':False}]


def ev(**kw):
    d={'collected_at':NOW-60,'source':'sudoers','complete':True,'sudo_version':'1.9.5p2',
       'defaults':copy.deepcopy(GOOD_DEFAULTS),'rules':copy.deepcopy(GOOD_RULES)}
    d.update(kw);return d


def by_setting(report):return {r['setting']:r for r in report['results']}
def states(report):return {k:v['state'] for k,v in by_setting(report).items()}


def test_compliant_evidence_passes_every_rule_in_the_ssh_report_shape():
    report=ps.evaluate_sudo(ev(),NOW)
    ssh=posture.evaluate_ssh(None,NOW)
    assert set(report)==set(ssh) and set(report['results'][0])==set(ssh['results'][0])
    assert report['ruleset']=='sudo' and report['version']==ps.RULESET_VERSION and report['state']=='pass'
    assert report['counts']=={'pass':4,'fail':0,'not_applicable':0,'unknown':0}
    assert [r['rule'] for r in report['results']]==[r[0] for r in ps.SUDO_RULES]
    assert all(r['remediation'] is None and r['rule_version']==ps.RULESET_VERSION and r['expected'] for r in report['results'])
    assert report['collected_at']==NOW-60 and report['source']=='sudoers'


def test_passwordless_all_grant_fails_with_bounded_principals():
    rules=GOOD_RULES+[{'principal':'deploy','nopasswd':True,'all_commands':True},{'principal':'%wheel','nopasswd':True,'all_commands':True}]
    r=by_setting(ps.evaluate_sudo(ev(rules=rules),NOW))['nopasswd_all']
    assert r['state']=='fail' and r['measured']=='deploy, %wheel' and r['remediation'] and '2 rule' in r['reason']


def test_nopasswd_for_specific_commands_or_password_all_is_not_a_failure():
    assert states(ps.evaluate_sudo(ev(),NOW))['nopasswd_all']=='pass'


@pytest.mark.parametrize('defaults,expected',[
    ([{'name':'authenticate','negated':True,'value':None}],'fail'),
    ([{'name':'authenticate','negated':True,'value':None},{'name':'authenticate','negated':False,'value':None}],'pass'),
    ([{'name':'authenticate','negated':False,'value':None},{'name':'authenticate','negated':True,'value':None}],'fail'),
    ([],'pass'),
])
def test_authenticate_uses_the_last_global_default(defaults,expected):
    r=by_setting(ps.evaluate_sudo(ev(defaults=GOOD_DEFAULTS+defaults),NOW))['authenticate']
    assert r['state']==expected and (r['remediation'] is not None)==(expected=='fail')


@pytest.mark.parametrize('defaults,version,expected,measured',[
    ([{'name':'use_pty','negated':False,'value':None}],'1.8.31','pass','enabled'),
    ([{'name':'use_pty','negated':True,'value':None}],'1.9.15p5','fail','disabled'),
    ([],'1.9.14','pass','enabled (default)'),
    ([],'1.9.15p5','pass','enabled (default)'),
    ([],'1.9.13p3','fail','not set'),
    ([],'1.8.31','fail','not set'),
    ([],None,'unknown',None),
    ([],'garbage','unknown',None),
    ([],19,'unknown',None),
])
def test_use_pty_explicit_or_version_default(defaults,version,expected,measured):
    base=[d for d in GOOD_DEFAULTS if d['name']!='use_pty']
    r=by_setting(ps.evaluate_sudo(ev(defaults=base+defaults,sudo_version=version),NOW))['use_pty']
    assert (r['state'],r['measured'])==(expected,measured)


@pytest.mark.parametrize('entry,expected,measured',[
    (None,'fail','not configured'),
    ({'name':'logfile','negated':True,'value':None},'fail','disabled'),
    ({'name':'logfile','negated':False,'value':'   '},'unknown',None),
    ({'name':'logfile','negated':False,'value':None},'unknown',None),
    ({'name':'LOGFILE','negated':False,'value':'/secret/path/sudo.log'},'pass','configured'),
])
def test_logfile_rule_never_echoes_the_path(entry,expected,measured):
    base=[d for d in GOOD_DEFAULTS if d['name']!='logfile']+([entry] if entry else [])
    report=ps.evaluate_sudo(ev(defaults=base),NOW)
    r=by_setting(report)['logfile']
    assert (r['state'],r['measured'])==(expected,measured) and '/secret' not in repr(report) and '/srv/private' not in repr(report)


def test_unusable_evidence_is_never_compliant():
    absent={'applicable':False,'source':'sudoers'}
    for evidence in (None,'x',[],{},ev(error='permission denied'),ev(collected_at=NOW-90000),ev(collected_at=NOW+10000),ev(collected_at=True),
                     ev(collected_at=float('nan')),ev(collected_at='1'),absent,{**absent,'collected_at':NOW-365*86400},{**absent,'collected_at':NOW+10**7},
                     ev(applicable=False),ev(applicable=False,rules=[],defaults=[{'name':'use_pty','negated':False,'value':None}]),ev(applicable='no')):
        report=ps.evaluate_sudo(evidence,NOW)
        assert report['state']=='unknown' and report['counts']['pass']==0 and report['collected_at'] is None
        assert all(r['remediation'] is None for r in report['results'])


def test_fresh_absent_sudo_is_not_applicable():
    for evidence in ({'applicable':False,'collected_at':NOW-60,'source':'sudoers'},{'applicable':False,'collected_at':NOW-60,'defaults':[],'rules':[]}):
        report=ps.evaluate_sudo(evidence,NOW)
        assert report['state']=='not_applicable' and report['counts']['not_applicable']==4 and report['collected_at']==NOW-60


@pytest.mark.parametrize('field,value',[
    ('defaults',None),('defaults','use_pty'),('defaults',[{'name':'use_pty'}]),('defaults',[{'name':1,'negated':False}]),
    ('defaults',[{'name':'logfile','negated':False,'value':5}]),('defaults',[{'name':'use_pty','negated':'false','value':None}]),
    ('defaults',[{'name':'use_pty','negated':False,'value':None}]*(ps.MAX_ENTRIES+1)),
])
def test_malformed_defaults_make_every_defaults_rule_unknown(field,value):
    evidence=ev()
    if value is None:del evidence[field]
    else:evidence[field]=value
    s=states(ps.evaluate_sudo(evidence,NOW))
    assert s['authenticate']==s['use_pty']==s['logfile']=='unknown' and s['nopasswd_all']=='pass'


@pytest.mark.parametrize('value',[None,{},[{'principal':'x','nopasswd':1,'all_commands':True}],[{'principal':None,'nopasswd':True,'all_commands':True}],
                                  ['ALL'],[{'principal':'x','nopasswd':True}],[GOOD_RULES[0]]*(ps.MAX_ENTRIES+1)])
def test_malformed_rules_make_nopasswd_rule_unknown(value):
    evidence=ev()
    if value is None:del evidence['rules']
    else:evidence['rules']=value
    report=ps.evaluate_sudo(evidence,NOW)
    s=states(report)
    assert s['nopasswd_all']=='unknown' and s['use_pty']=='pass' and report['state']=='unknown'


@pytest.mark.parametrize('complete',[False,None,'yes',1])
def test_incomplete_evidence_is_unknown_unless_a_grant_is_observed(complete):
    evidence=ev(complete=complete)
    if complete is None:del evidence['complete']
    s=states(ps.evaluate_sudo(evidence,NOW))
    assert s=={'nopasswd_all':'unknown','authenticate':'unknown','use_pty':'unknown','logfile':'unknown'}
    bad=ev(complete=complete,rules=GOOD_RULES+[{'principal':'ops','nopasswd':True,'all_commands':True}],defaults=[{'name':'authenticate','negated':True,'value':None}])
    report=ps.evaluate_sudo(bad,NOW)
    s=states(report)
    assert s['nopasswd_all']=='fail' and s['authenticate']=='unknown' and report['state']=='fail'


def test_measured_principals_are_bounded_and_sanitized():
    grants=[{'principal':f'user{i}'+'x'*200,'nopasswd':True,'all_commands':True} for i in range(25)]
    grants+=[{'principal':'evil\nname\x1b[31m','nopasswd':True,'all_commands':True},{'principal':'user0'+'x'*200,'nopasswd':True,'all_commands':True},
             {'principal':'  ','nopasswd':True,'all_commands':True}]
    r=by_setting(ps.evaluate_sudo(ev(rules=grants),NOW))['nopasswd_all']
    shown=r['measured'].split(' (+')[0].split(', ')
    assert len(shown)==ps.MAX_PRINCIPALS and all(len(p)<=ps.PRINCIPAL_CHARS for p in shown)
    assert r['measured'].endswith('(+17 more)') and '28 rule' in r['reason']
    assert len(r['measured'])<ps.MAX_PRINCIPALS*(ps.PRINCIPAL_CHARS+2)+20


def test_no_command_arguments_or_file_content_are_echoed():
    rules=[{'principal':'ops','nopasswd':True,'all_commands':True,'commands':'/usr/bin/secret-tool --token=abc123','raw':'ops ALL=(ALL) NOPASSWD: ALL # hunter2'}]
    defaults=GOOD_DEFAULTS+[{'name':'secure_path','negated':False,'value':'/opt/hunter2/bin'},{'name':'mailto','negated':False,'value':'root@example.invalid'}]
    report=ps.evaluate_sudo(ev(rules=rules,defaults=defaults,source='sudoers\n\x00injected'),NOW)
    text=repr(report)
    assert 'abc123' not in text and 'hunter2' not in text and 'example.invalid' not in text and '\x00' not in report['source']


def test_error_reason_is_bounded_and_sanitized():
    report=ps.evaluate_sudo(ev(error='denied\n'+'y'*1000),NOW)
    reason=report['results'][0]['reason']
    assert '\n' not in reason and len(reason)<=len('Collection failed: ')+200


def test_evaluation_is_deterministic_and_does_not_mutate_evidence():
    evidence=ev(rules=GOOD_RULES+[{'principal':'b','nopasswd':True,'all_commands':True},{'principal':'a','nopasswd':True,'all_commands':True}])
    snapshot=copy.deepcopy(evidence)
    first=ps.evaluate_sudo(evidence,NOW)
    assert ps.evaluate_sudo(evidence,NOW)==first and evidence==snapshot
    assert by_setting(first)['nopasswd_all']['measured']=='b, a'


def test_max_age_is_configurable():
    evidence=ev(collected_at=NOW-3600)
    assert ps.evaluate_sudo(evidence,NOW,max_age=60)['state']=='unknown'
    assert ps.evaluate_sudo(evidence,NOW,max_age=7200)['state']=='pass'


def test_duplicate_principals_are_listed_once():
    rules=[{'principal':'ops','nopasswd':True,'all_commands':True}]*3
    r=by_setting(ps.evaluate_sudo(ev(rules=rules),NOW))['nopasswd_all']
    assert r['measured']=='ops' and '3 rule' in r['reason']


@pytest.mark.parametrize('collected_at',[10**400,-10**400,0,-1,253402300800,float('nan'),float('inf'),-float('inf'),True])
def test_out_of_range_collection_times_fail_closed_without_overflow(collected_at):
    report=ps.evaluate_sudo(ev(collected_at=collected_at),NOW)
    assert report['state']=='unknown' and report['counts']['pass']==0
    assert report['counts']['unknown']==len(ps.SUDO_RULES)
