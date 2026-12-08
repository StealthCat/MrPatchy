import copy

import pytest

from app import posture,posture_firewall as pf

NOW=1_800_000_000.0
GOOD_BACKENDS=[{'name':'nftables','active':True,'enabled_at_boot':True},{'name':'ufw','active':False,'enabled_at_boot':False}]


def ev(**kw):
    d={'collected_at':NOW-60,'source':'nft list ruleset','complete':True,'backends':copy.deepcopy(GOOD_BACKENDS),
       'inbound_default':{'ipv4':'drop','ipv6':'reject'},'ipv6_enabled':True}
    d.update(kw);return d


def by_setting(report):return {r['setting']:r for r in report['results']}
def states(report):return {k:v['state'] for k,v in by_setting(report).items()}


def test_compliant_evidence_passes_every_rule_in_the_ssh_report_shape():
    report=pf.evaluate_firewall(ev(),NOW)
    ssh=posture.evaluate_ssh(None,NOW)
    assert set(report)==set(ssh) and set(report['results'][0])==set(ssh['results'][0])
    assert report['ruleset']=='firewall' and report['version']==pf.RULESET_VERSION and report['state']=='pass'
    assert report['counts']=={'pass':4,'fail':0,'not_applicable':0,'unknown':0}
    assert [r['rule'] for r in report['results']]==[r[0] for r in pf.FIREWALL_RULES]
    assert all(r['remediation'] is None and r['rule_version']==pf.RULESET_VERSION and r['expected'] for r in report['results'])
    r=by_setting(report)
    assert r['active_backend']['measured']=='nftables' and r['inbound_default_ipv4']['measured']=='drop' and r['inbound_default_ipv6']['measured']=='reject'
    assert report['collected_at']==NOW-60 and report['source']=='nft list ruleset'


def test_no_active_backend_fails_active_and_boot_rules_when_complete():
    report=pf.evaluate_firewall(ev(backends=[{'name':'ufw','active':False,'enabled_at_boot':True}],inbound_default={'ipv4':'accept','ipv6':'accept'}),NOW)
    r=by_setting(report)
    assert report['state']=='fail' and report['counts']['fail']==4
    assert r['active_backend']['measured']=='none' and r['active_backend']['remediation']
    assert r['inbound_default_ipv4']['measured']=='accept' and r['enabled_at_boot']['measured']=='none'
    assert pf.evaluate_firewall(ev(backends=[]),NOW)['results'][0]['state']=='fail'


def test_accepting_inbound_default_fails_per_family():
    s=states(pf.evaluate_firewall(ev(inbound_default={'ipv4':'accept','ipv6':'drop'}),NOW))
    assert s['inbound_default_ipv4']=='fail' and s['inbound_default_ipv6']=='pass'
    s=states(pf.evaluate_firewall(ev(inbound_default={'ipv4':'reject','ipv6':'accept'}),NOW))
    assert s['inbound_default_ipv4']=='pass' and s['inbound_default_ipv6']=='fail'


def test_ipv6_disabled_is_not_applicable_but_unreported_status_is_unknown():
    s=states(pf.evaluate_firewall(ev(ipv6_enabled=False,inbound_default={'ipv4':'drop'}),NOW))
    assert s['inbound_default_ipv6']=='not_applicable'
    report=pf.evaluate_firewall(ev(ipv6_enabled=False,inbound_default={'ipv4':'drop'}),NOW)
    assert report['state']=='pass' and report['counts']['not_applicable']==1
    for value in (None,'false',0,1):
        r=by_setting(pf.evaluate_firewall(ev(ipv6_enabled=value),NOW))['inbound_default_ipv6']
        assert r['state']=='unknown' and r['measured'] is None
    d=ev();del d['ipv6_enabled']
    assert states(pf.evaluate_firewall(d,NOW))['inbound_default_ipv6']=='unknown'


def test_incomplete_evidence_never_passes_what_a_hidden_backend_could_contradict():
    # Not seeing an active backend, or seeing accept, proves nothing when a backend was unreadable.
    report=pf.evaluate_firewall(ev(complete=False,backends=[],inbound_default={'ipv4':'accept','ipv6':'accept'}),NOW)
    assert report['state']=='unknown' and report['counts']['pass']==0 and report['counts']['fail']==0
    # Positively observed deny and active backends remain valid: netfilter drops are final on any hook.
    for complete in (False,None,'true',1):
        s=states(pf.evaluate_firewall(ev(complete=complete),NOW))
        assert s=={'active_backend':'pass','inbound_default_ipv4':'pass','inbound_default_ipv6':'pass','enabled_at_boot':'pass'}
    for complete in (None,'true',1):
        s=states(pf.evaluate_firewall(ev(complete=complete,backends=[],inbound_default={'ipv4':'accept','ipv6':'accept'}),NOW))
        assert set(s.values())=={'unknown'}
    d=ev(inbound_default={'ipv4':'accept','ipv6':'drop'});del d['complete']
    assert states(pf.evaluate_firewall(d,NOW))['inbound_default_ipv4']=='unknown'


def test_boot_enablement_fails_names_backends_and_is_unknown_when_unreported():
    backends=[{'name':'nftables','active':True,'enabled_at_boot':False},{'name':'firewalld','active':True,'enabled_at_boot':False},{'name':'ufw','active':False,'enabled_at_boot':None}]
    r=by_setting(pf.evaluate_firewall(ev(backends=backends),NOW))['enabled_at_boot']
    assert r['state']=='fail' and r['measured']=='not enabled: firewalld, nftables' and r['remediation']
    backends=[{'name':'nftables','active':True,'enabled_at_boot':None}]
    assert states(pf.evaluate_firewall(ev(backends=backends),NOW))['enabled_at_boot']=='unknown'
    backends=[{'name':'nftables','active':True}]
    assert states(pf.evaluate_firewall(ev(backends=backends),NOW))['enabled_at_boot']=='unknown'
    # An inactive backend's boot state is irrelevant.
    backends=[{'name':'nftables','active':True,'enabled_at_boot':True},{'name':'iptables','active':False,'enabled_at_boot':None}]
    assert states(pf.evaluate_firewall(ev(backends=backends),NOW))['enabled_at_boot']=='pass'


@pytest.mark.parametrize('backends',[
    None,'nftables',{'name':'nftables'},[None],[{'name':'pf','active':True,'enabled_at_boot':True}],
    [{'name':'nftables','active':'yes','enabled_at_boot':True}],[{'name':'nftables','active':1,'enabled_at_boot':True}],
    [{'name':'nftables','active':True,'enabled_at_boot':'yes'}],[{'name':'nftables','active':True,'enabled_at_boot':1}],
    [{'name':'nftables','active':True,'enabled_at_boot':True}]*2,
    [{'name':'nftables','active':True,'enabled_at_boot':True}]+[{'name':n,'active':False,'enabled_at_boot':None} for n in pf.BACKENDS],
])
def test_malformed_backends_make_backend_rules_unknown(backends):
    s=states(pf.evaluate_firewall(ev(backends=backends),NOW))
    assert s['active_backend']=='unknown' and s['enabled_at_boot']=='unknown'
    assert s['inbound_default_ipv4']=='pass' and s['inbound_default_ipv6']=='pass'


@pytest.mark.parametrize('defaults',[None,[],'drop',{'ipv4':'DROP'},{'ipv4':'deny'},{'ipv4':True},{'ipv4':1},{'ipv6':'drop'}])
def test_malformed_or_missing_ipv4_inbound_default_is_unknown(defaults):
    r=by_setting(pf.evaluate_firewall(ev(inbound_default=defaults),NOW))['inbound_default_ipv4']
    assert r['state']=='unknown' and r['measured'] is None and r['remediation'] is None


def test_unusable_evidence_is_never_compliant():
    absent={'applicable':False,'source':'probe'}
    for evidence in (None,'x',{},[],ev(error='permission denied'),ev(collected_at=NOW-90000),ev(collected_at=NOW+10000),ev(collected_at=True),
                     ev(collected_at='1'),ev(collected_at=float('nan')),ev(collected_at=float('inf')),ev(applicable='no'),ev(applicable=0),
                     absent,{**absent,'collected_at':NOW-365*86400},{**absent,'collected_at':NOW+10**7},
                     ev(applicable=False),ev(applicable=False,backends=[],inbound_default={'ipv4':'accept'})):
        report=pf.evaluate_firewall(evidence,NOW)
        assert report['state']=='unknown' and report['counts']['pass']==0 and report['counts']['fail']==0 and report['collected_at'] is None
        assert all(r['remediation'] is None for r in report['results'])


@pytest.mark.parametrize('at',[10**400,-10**400,2**1024,-1,0,253402300800,float('-inf')],ids=['huge','huge_negative','2^1024','negative','zero','year_10000','minus_inf'])
def test_out_of_range_collection_time_is_unknown_not_an_exception(at):
    # An oversized int overflows float conversion; it must fail closed like any other unusable timestamp.
    for evidence in (ev(collected_at=at),{'applicable':False,'source':'probe','collected_at':at}):
        report=pf.evaluate_firewall(evidence,NOW)
        assert report['state']=='unknown' and report['counts']['unknown']==4 and report['collected_at'] is None


def test_not_applicable_only_when_fresh_and_reporting_no_firewall_state():
    for extra in ({},{'backends':[]},{'inbound_default':{}},{'backends':None,'inbound_default':None}):
        report=pf.evaluate_firewall({'applicable':False,'collected_at':NOW-60,'source':'probe',**extra},NOW)
        assert report['state']=='not_applicable' and report['counts']['not_applicable']==4 and report['collected_at']==NOW-60


def test_collection_error_overrides_not_applicable_flag_and_is_sanitized():
    report=pf.evaluate_firewall({'applicable':False,'collected_at':NOW-60,'error':'denied\n\x1b[31m'+'x'*500},NOW)
    assert report['state']=='unknown'
    reason=report['results'][0]['reason']
    assert '\n' not in reason and '\x1b' not in reason and len(reason)<=len('Collection failed: ')+200


def test_source_is_sanitized_and_bounded_and_no_rule_text_is_echoed():
    report=pf.evaluate_firewall(ev(source='nft\nlist\x00'+'y'*300,extra_rules=['tcp dport 22 accept'],addresses=['10.0.0.1']),NOW)
    assert len(report['source'])==100 and '\n' not in report['source'] and '\x00' not in report['source']
    text=repr(report)
    assert 'dport' not in text and '10.0.0.1' not in text


def test_max_age_is_respected():
    assert pf.evaluate_firewall(ev(collected_at=NOW-3600),NOW,max_age=1800)['state']=='unknown'
    assert pf.evaluate_firewall(ev(collected_at=NOW-3600),NOW,max_age=7200)['state']=='pass'
    assert pf.evaluate_firewall(ev(collected_at=NOW+posture.FUTURE_SKEW),NOW)['state']=='pass'


def test_evaluation_is_deterministic_and_does_not_mutate_evidence():
    evidence=ev(backends=[{'name':'ufw','active':True,'enabled_at_boot':True},{'name':'nftables','active':True,'enabled_at_boot':True}])
    before=copy.deepcopy(evidence)
    first=pf.evaluate_firewall(evidence,NOW)
    assert evidence==before and pf.evaluate_firewall(evidence,NOW)==first
    assert by_setting(first)['active_backend']['measured']=='nftables, ufw'


def test_overall_state_precedence_matches_ssh_report():
    report=pf.evaluate_firewall(ev(inbound_default={'ipv4':'accept'}),NOW)
    assert report['counts']['fail']==1 and report['counts']['unknown']==1 and report['state']=='fail'
    report=pf.evaluate_firewall(ev(inbound_default={'ipv4':'drop'}),NOW)
    assert report['counts']['unknown']==1 and report['state']=='unknown'
