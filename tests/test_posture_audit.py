import copy

import pytest

from app import posture,posture_audit as pa

NOW=1_800_000_000.0
GOOD_AUDIT={'daemon_active':True,'enabled_at_boot':True,'kernel_enabled':1,'rule_count':42}
GOOD_LOGGING={'journald_active':True,'journald_storage':'persistent','journal_dir_exists':True,'syslog_daemons':[]}


def ev(**kw):
    d={'collected_at':NOW-60,'source':'auditctl -s','complete':True,'audit':copy.deepcopy(GOOD_AUDIT),'logging':copy.deepcopy(GOOD_LOGGING)}
    d.update(kw);return d


def audit(**kw):
    a=copy.deepcopy(GOOD_AUDIT);a.update(kw);return a


def logging(**kw):
    lg=copy.deepcopy(GOOD_LOGGING);lg.update(kw);return lg


def by_setting(report):return {r['setting']:r for r in report['results']}
def states(report):return {k:v['state'] for k,v in by_setting(report).items()}


def test_compliant_evidence_passes_every_rule_in_the_ssh_report_shape():
    report=pa.evaluate_audit(ev(),NOW)
    ssh=posture.evaluate_ssh(None,NOW)
    assert set(report)==set(ssh) and set(report['results'][0])==set(ssh['results'][0])
    assert report['ruleset']=='audit' and report['version']==pa.RULESET_VERSION and report['state']=='pass'
    assert report['counts']=={'pass':5,'fail':0,'not_applicable':0,'unknown':0}
    assert [r['rule'] for r in report['results']]==[r[0] for r in pa.AUDIT_RULES]
    assert all(r['remediation'] is None and r['rule_version']==pa.RULESET_VERSION and r['expected'] for r in report['results'])
    r=by_setting(report)
    assert r['auditd_active']['measured']=='running' and r['auditd_enabled_at_boot']['measured']=='enabled'
    assert r['kernel_audit_enabled']['measured']=='enabled' and r['audit_rule_count']['measured']=='42'
    assert r['log_retention']['measured']=='journald persistent'
    assert report['collected_at']==NOW-60 and report['source']=='auditctl -s'


def test_locked_kernel_audit_passes():
    r=by_setting(pa.evaluate_audit(ev(audit=audit(kernel_enabled=2)),NOW))['kernel_audit_enabled']
    assert r['state']=='pass' and r['measured']=='enabled (locked)'


@pytest.mark.parametrize('key,value,setting,measured',[
    ('daemon_active',False,'auditd_active','not running'),
    ('enabled_at_boot',False,'auditd_enabled_at_boot','disabled'),
    ('kernel_enabled',0,'kernel_audit_enabled','disabled'),
    ('rule_count',0,'audit_rule_count','0'),
])
def test_each_observed_audit_negative_fails_with_remediation(key,value,setting,measured):
    report=pa.evaluate_audit(ev(audit=audit(**{key:value})),NOW)
    r=by_setting(report)[setting]
    assert report['state']=='fail' and report['counts']['fail']==1
    assert r['state']=='fail' and r['measured']==measured and r['remediation']


def test_audit_negatives_are_direct_observations_and_still_fail_when_logging_is_incomplete():
    report=pa.evaluate_audit(ev(complete=False,audit=audit(daemon_active=False,kernel_enabled=0)),NOW)
    s=states(report)
    assert s['auditd_active']=='fail' and s['kernel_audit_enabled']=='fail' and s['log_retention']=='pass'


@pytest.mark.parametrize('key,value',[
    ('daemon_active',None),('daemon_active',1),('daemon_active','true'),
    ('enabled_at_boot',None),('enabled_at_boot',0),
    ('kernel_enabled',None),('kernel_enabled',True),('kernel_enabled',False),('kernel_enabled',3),('kernel_enabled',-1),('kernel_enabled','1'),('kernel_enabled',1.0),
    ('rule_count',None),('rule_count',True),('rule_count',-1),('rule_count',pa.MAX_RULE_COUNT+1),('rule_count','5'),('rule_count',2.0),
])
def test_missing_or_malformed_audit_fields_are_unknown(key,value):
    report=pa.evaluate_audit(ev(audit=audit(**{key:value})),NOW)
    assert report['state']=='unknown' and report['counts']=={'pass':4,'fail':0,'not_applicable':0,'unknown':1}
    assert all(r['measured'] is None for r in report['results'] if r['state']=='unknown')
    d=ev();del d['audit'][key]
    r=[r for r in pa.evaluate_audit(d,NOW)['results'] if r['state']=='unknown']
    assert len(r)==1 and 'not reported' in r[0]['reason'].lower()


@pytest.mark.parametrize('section',[None,[],'auditd',42])
def test_missing_or_malformed_audit_section_is_unknown_for_every_audit_rule(section):
    s=states(pa.evaluate_audit(ev(audit=section),NOW))
    assert [s[k] for k in ('auditd_active','auditd_enabled_at_boot','kernel_audit_enabled','audit_rule_count')]==['unknown']*4
    assert s['log_retention']=='pass'


def test_rule_count_bounds():
    assert states(pa.evaluate_audit(ev(audit=audit(rule_count=pa.MAX_RULE_COUNT)),NOW))['audit_rule_count']=='pass'
    assert states(pa.evaluate_audit(ev(audit=audit(rule_count=10**30)),NOW))['audit_rule_count']=='unknown'


@pytest.mark.parametrize('lg,measured',[
    (logging(journald_storage='auto',journal_dir_exists=True),'journald auto'),
    (logging(journald_storage='volatile',syslog_daemons=[{'name':'rsyslog','active':True}]),'rsyslog'),
    (logging(journald_active=False,syslog_daemons=[{'name':'syslog-ng','active':True},{'name':'rsyslog','active':False}]),'syslog-ng'),
    (logging(syslog_daemons=[{'name':'syslog-ng','active':True},{'name':'rsyslog','active':True}]),'journald persistent, rsyslog, syslog-ng'),
    (logging(journald_active=None,journald_storage=None,journal_dir_exists=None,syslog_daemons=[{'name':'sysklogd','active':True}]),'sysklogd'),
])
def test_each_retaining_logger_passes(lg,measured):
    r=by_setting(pa.evaluate_audit(ev(logging=lg),NOW))['log_retention']
    assert r['state']=='pass' and r['measured']==measured
    # A positively observed retaining logger passes even when other loggers were not queried.
    assert states(pa.evaluate_audit(ev(logging=lg,complete=False),NOW))['log_retention']=='pass'


@pytest.mark.parametrize('lg,measured',[
    (logging(journald_storage='volatile'),'journald volatile; no syslog daemon'),
    (logging(journald_storage='none'),'journald none; no syslog daemon'),
    (logging(journald_storage='auto',journal_dir_exists=False),'journald auto without /var/log/journal; no syslog daemon'),
    (logging(journald_active=False,syslog_daemons=[{'name':'rsyslog','active':False}]),'journald inactive; no syslog daemon'),
])
def test_no_retaining_logger_fails_only_when_complete(lg,measured):
    report=pa.evaluate_audit(ev(logging=lg),NOW)
    r=by_setting(report)['log_retention']
    assert report['state']=='fail' and r['state']=='fail' and r['measured']==measured and r['remediation']
    for complete in (False,None,'true',1):
        r=by_setting(pa.evaluate_audit(ev(logging=lg,complete=complete),NOW))['log_retention']
        assert r['state']=='unknown' and r['measured'] is None and 'incomplete' in r['reason']


@pytest.mark.parametrize('lg',[
    logging(journald_active=None,journald_storage='volatile'),
    logging(journald_storage=None),
    logging(journald_storage='auto',journal_dir_exists=None),
])
def test_partly_reported_journald_without_syslog_is_unknown_even_when_complete(lg):
    r=by_setting(pa.evaluate_audit(ev(logging=lg),NOW))['log_retention']
    assert r['state']=='unknown' and r['measured'] is None and 'not fully reported' in r['reason']


@pytest.mark.parametrize('lg',[
    None,[],'journald',
    logging(journald_active='yes'),logging(journald_active=1),
    logging(journald_storage='Persistent'),logging(journald_storage='disk'),logging(journald_storage=1),
    logging(journal_dir_exists='yes'),
    logging(syslog_daemons=None),logging(syslog_daemons={}),logging(syslog_daemons='rsyslog'),
    logging(syslog_daemons=[{'name':'rsyslog','active':True},{'name':'rsyslog','active':True}]),
    logging(syslog_daemons=[{'name':'metalog','active':True}]),
    logging(syslog_daemons=[{'name':'rsyslog','active':'yes'}]),
    logging(syslog_daemons=[{'name':'rsyslog'}]),
    logging(syslog_daemons=['rsyslog']),
])
def test_malformed_logging_evidence_is_unknown(lg):
    r=by_setting(pa.evaluate_audit(ev(logging=lg),NOW))['log_retention']
    assert r['state']=='unknown' and r['measured'] is None and r['remediation'] is None
    d=ev();del d['logging']
    assert states(pa.evaluate_audit(d,NOW))['log_retention']=='unknown'


@pytest.mark.parametrize('evidence,reason',[
    (None,'No evidence collected'),
    ('auditd',"No evidence collected"),
    (ev(error='permission denied'),'Collection failed: permission denied'),
    (ev(collected_at=None),'Evidence has no valid collection time'),
    (ev(collected_at='1'),'Evidence has no valid collection time'),
    (ev(collected_at=True),'Evidence has no valid collection time'),
    (ev(collected_at=float('nan')),'Evidence has no valid collection time'),
    (ev(collected_at=float('inf')),'Evidence has no valid collection time'),
    (ev(collected_at=float('-inf')),'Evidence has no valid collection time'),
    (ev(collected_at=10**400),'Evidence has no valid collection time'),
    (ev(collected_at=-10**400),'Evidence has no valid collection time'),
    (ev(collected_at=0),'Evidence has no valid collection time'),
    (ev(collected_at=-1),'Evidence has no valid collection time'),
    (ev(collected_at=posture.MAX_COLLECTED_AT),'Evidence has no valid collection time'),
    (ev(collected_at=NOW+pa.FUTURE_SKEW+1),'Evidence collection time is in the future'),
    (ev(collected_at=NOW-pa.DEFAULT_MAX_AGE-1),'Evidence is stale'),
    (ev(applicable='no'),'Evidence has an invalid applicability value'),
    (ev(applicable=0),'Evidence has an invalid applicability value'),
])
def test_unusable_evidence_is_unknown_for_every_rule(evidence,reason):
    report=pa.evaluate_audit(evidence,NOW)
    assert report['state']=='unknown' and report['counts']['unknown']==5 and report['collected_at'] is None
    assert all(r['reason']==reason and r['measured'] is None and r['remediation'] is None for r in report['results'])


def test_custom_max_age_and_future_skew_boundaries():
    assert pa.evaluate_audit(ev(collected_at=NOW-100),NOW,max_age=50)['state']=='unknown'
    assert pa.evaluate_audit(ev(collected_at=NOW-100),NOW,max_age=100)['state']=='pass'
    assert pa.evaluate_audit(ev(collected_at=NOW+pa.FUTURE_SKEW),NOW)['state']=='pass'


def test_not_applicable_only_when_fresh_and_reporting_no_state():
    report=pa.evaluate_audit({'collected_at':NOW-10,'source':'probe','applicable':False},NOW)
    assert report['state']=='not_applicable' and report['counts']['not_applicable']==5 and report['collected_at']==NOW-10
    assert pa.evaluate_audit({'collected_at':NOW-10,'applicable':False,'audit':{},'logging':None},NOW)['state']=='not_applicable'
    for key in ('audit','logging'):
        report=pa.evaluate_audit({'collected_at':NOW-10,'applicable':False,key:{'x':1}},NOW)
        assert report['state']=='unknown' and report['counts']['unknown']==5
    assert pa.evaluate_audit({'collected_at':NOW-pa.DEFAULT_MAX_AGE-1,'applicable':False},NOW)['state']=='unknown'


def test_error_and_source_text_are_bounded_and_control_free():
    report=pa.evaluate_audit(ev(error='bad\x1b[31m\n'+'x'*500,source='s\r\n'+'y'*500),NOW)
    reason=report['results'][0]['reason']
    assert len(reason)<=len('Collection failed: ')+200 and not any(ord(c)<32 or ord(c)==127 for c in reason)
    report=pa.evaluate_audit(ev(source='s\r\n'+'y'*500),NOW)
    assert len(report['source'])==100 and '\r' not in report['source'] and '\n' not in report['source']


def test_measured_values_never_echo_untrusted_text():
    allowed={'running','not running','enabled','disabled','enabled (locked)','0','42'}
    report=pa.evaluate_audit(ev(),NOW)
    for r in report['results'][:4]:assert r['measured'] in allowed
    lg=logging(journald_storage='volatile',syslog_daemons=[{'name':'rsyslog','active':True,'path':'/secret/\x00log'}])
    m=by_setting(pa.evaluate_audit(ev(logging=lg),NOW))['log_retention']['measured']
    assert m=='rsyslog'


def test_evaluation_is_deterministic_and_does_not_mutate_input():
    d=ev(logging=logging(syslog_daemons=[{'name':'syslog-ng','active':True},{'name':'rsyslog','active':True}]))
    before=copy.deepcopy(d)
    assert pa.evaluate_audit(d,NOW)==pa.evaluate_audit(copy.deepcopy(d),NOW)
    assert d==before


def test_posture_module_is_unchanged_and_shares_constants():
    assert pa.STATES is posture.STATES and pa.DEFAULT_MAX_AGE==posture.DEFAULT_MAX_AGE and pa.FUTURE_SKEW==posture.FUTURE_SKEW
