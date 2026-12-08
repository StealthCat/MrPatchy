import copy
import pytest

from app import posture_mac as mac

NOW=1_800_000_000.0
SE={'present':True,'mode':'enforcing','config_mode':'enforcing'}
AA={'present':True,'enabled':True,'enforce':40,'complain':0}
SE_ABSENT={'present':False}
AA_ABSENT={'present':False}


def ev(selinux=SE_ABSENT,apparmor=AA,**kw):
    d={'collected_at':NOW-60,'source':'getenforce; aa-status --json','selinux':selinux,'apparmor':apparmor}
    d.update(kw);return d


def by_rule(report):return {r['rule']:r for r in report['results']}
def states(report):return {r['rule']:r['state'] for r in report['results']}


def test_apparmor_host_passes_and_selinux_rules_are_not_applicable():
    report=mac.evaluate_mac(ev(),NOW)
    s=states(report)
    assert report['state']=='pass' and report['ruleset']=='mac' and report['version']==mac.RULESET_VERSION
    assert s=={'mac.confinement':'pass','mac.selinux_enforcing':'not_applicable','mac.selinux_boot_enforcing':'not_applicable',
               'mac.apparmor_enabled':'pass','mac.apparmor_profiles_enforced':'pass'}
    r=by_rule(report)
    assert r['mac.confinement']['measured']=='apparmor' and r['mac.apparmor_profiles_enforced']['measured']=='40 enforce, 0 complain'
    assert all(x['remediation'] is None for x in report['results'])
    assert report['collected_at']==NOW-60 and report['counts']=={'pass':3,'fail':0,'not_applicable':2,'unknown':0}


def test_selinux_host_passes_and_apparmor_rules_are_not_applicable():
    report=mac.evaluate_mac(ev(selinux=SE,apparmor=AA_ABSENT),NOW)
    assert report['state']=='pass'
    assert states(report)['mac.apparmor_enabled']=='not_applicable' and states(report)['mac.apparmor_profiles_enforced']=='not_applicable'
    assert by_rule(report)['mac.confinement']['measured']=='selinux'


def test_both_frameworks_confining_passes():
    report=mac.evaluate_mac(ev(selinux=SE,apparmor=AA),NOW)
    assert report['state']=='pass' and by_rule(report)['mac.confinement']['measured']=='selinux, apparmor'


def test_no_framework_present_fails_confinement():
    report=mac.evaluate_mac(ev(selinux=SE_ABSENT,apparmor=AA_ABSENT),NOW)
    r=by_rule(report)
    assert report['state']=='fail' and r['mac.confinement']['state']=='fail' and r['mac.confinement']['remediation']
    assert report['counts']=={'pass':0,'fail':1,'not_applicable':4,'unknown':0}


def test_permissive_selinux_fails_runtime_and_confinement():
    for mode in ('permissive','disabled'):
        report=mac.evaluate_mac(ev(selinux={**SE,'mode':mode},apparmor=AA_ABSENT),NOW)
        r=by_rule(report)
        assert r['mac.selinux_enforcing']['state']=='fail' and r['mac.selinux_enforcing']['measured']==mode
        assert r['mac.confinement']['state']=='fail' and r['mac.selinux_enforcing']['remediation'] and report['state']=='fail'


def test_selinux_enforcing_now_but_not_at_boot_fails_boot_rule_only():
    for config in ('permissive','disabled'):
        report=mac.evaluate_mac(ev(selinux={**SE,'config_mode':config},apparmor=AA_ABSENT),NOW)
        s=states(report)
        assert s['mac.selinux_boot_enforcing']=='fail' and s['mac.selinux_enforcing']=='pass' and s['mac.confinement']=='pass'
        assert by_rule(report)['mac.selinux_boot_enforcing']['measured']==config


def test_selinux_config_mode_not_reported_is_unknown():
    for selinux in ({**SE,'config_mode':None},{'present':True,'mode':'enforcing'}):
        report=mac.evaluate_mac(ev(selinux=selinux,apparmor=AA_ABSENT),NOW)
        assert states(report)['mac.selinux_boot_enforcing']=='unknown' and report['state']=='unknown'


def test_disabled_apparmor_fails_enabled_and_confinement():
    report=mac.evaluate_mac(ev(apparmor={'present':True,'enabled':False}),NOW)
    s=states(report)
    assert s['mac.apparmor_enabled']=='fail' and s['mac.apparmor_profiles_enforced']=='not_applicable' and s['mac.confinement']=='fail'
    assert report['state']=='fail'
    report=mac.evaluate_mac(ev(apparmor={'present':True,'enabled':False,'enforce':0,'complain':0}),NOW)
    assert states(report)['mac.apparmor_enabled']=='fail'


def test_complain_or_missing_profiles_fail_profile_rule():
    report=mac.evaluate_mac(ev(apparmor={**AA,'complain':3}),NOW)
    r=by_rule(report)
    assert r['mac.apparmor_profiles_enforced']['state']=='fail' and r['mac.apparmor_profiles_enforced']['measured']=='40 enforce, 3 complain'
    assert r['mac.confinement']['state']=='pass' and report['state']=='fail'
    report=mac.evaluate_mac(ev(apparmor={**AA,'enforce':0,'complain':5}),NOW)
    r=by_rule(report)
    assert r['mac.apparmor_profiles_enforced']['state']=='fail' and r['mac.confinement']['state']=='fail'
    assert r['mac.apparmor_enabled']['state']=='pass'
    report=mac.evaluate_mac(ev(apparmor={**AA,'enforce':0,'complain':0}),NOW)
    assert states(report)['mac.apparmor_profiles_enforced']=='fail' and states(report)['mac.confinement']=='fail'


def test_unusable_evidence_is_never_compliant():
    for evidence in (None,'x',[],{},ev(error='permission denied'),ev(collected_at=NOW-90000),ev(collected_at=NOW+10000),
                     ev(collected_at=True),ev(collected_at=float('nan')),ev(collected_at=float('inf')),ev(collected_at='1')):
        report=mac.evaluate_mac(evidence,NOW)
        assert report['state']=='unknown' and report['counts']['unknown']==len(mac.MAC_RULES) and report['collected_at'] is None


def test_error_overrides_otherwise_compliant_status():
    report=mac.evaluate_mac(ev(selinux=SE,apparmor=AA,error='aa-status timed out'),NOW)
    assert report['state']=='unknown' and report['counts']['pass']==0
    assert by_rule(report)['mac.confinement']['reason']=='Collection failed: aa-status timed out'


def test_unchecked_framework_keeps_confinement_unknown_unless_other_confines():
    report=mac.evaluate_mac(ev(selinux=None,apparmor=AA_ABSENT),NOW)
    s=states(report)
    assert s['mac.confinement']=='unknown' and s['mac.selinux_enforcing']=='unknown' and report['state']=='unknown'
    report=mac.evaluate_mac({'collected_at':NOW-60,'source':'x','apparmor':AA_ABSENT},NOW)
    assert states(report)['mac.confinement']=='unknown'
    report=mac.evaluate_mac(ev(selinux=SE_ABSENT,apparmor=None),NOW)
    assert states(report)['mac.confinement']=='unknown' and states(report)['mac.apparmor_enabled']=='unknown'
    # A confining framework is a real pass even when the other was not checked; the unchecked
    # framework's own rules stay unknown, so the report is never overall compliant.
    report=mac.evaluate_mac(ev(selinux=None,apparmor=AA),NOW)
    assert states(report)['mac.confinement']=='pass' and report['state']=='unknown'


def test_malformed_framework_status_is_unknown_not_absent():
    bad_selinux=('enforcing',{},{'present':'yes'},{'present':1,'mode':'enforcing'},{'present':True},{'present':True,'mode':'Enforcing'},
                 {'present':True,'mode':'enforcing','config_mode':'strict'},{'present':True,'mode':'enforcing','extra':1},
                 {'present':False,'mode':'disabled'},{'present':False,'config_mode':'enforcing'})
    for selinux in bad_selinux:
        report=mac.evaluate_mac(ev(selinux=selinux,apparmor=AA_ABSENT),NOW)
        s=states(report)
        assert s['mac.selinux_enforcing']=='unknown' and s['mac.selinux_boot_enforcing']=='unknown' and s['mac.confinement']=='unknown',selinux
    bad_apparmor=({'present':True},{'present':True,'enabled':1,'enforce':1,'complain':0},{'present':True,'enabled':True},
                  {'present':True,'enabled':True,'enforce':-1,'complain':0},{'present':True,'enabled':True,'enforce':1.0,'complain':0},
                  {'present':True,'enabled':True,'enforce':True,'complain':0},{'present':True,'enabled':True,'enforce':mac.MAX_PROFILES+1,'complain':0},
                  {'present':True,'enabled':True,'enforce':'40','complain':0},{**AA,'profiles':['/usr/bin/x']},
                  {'present':True,'enabled':False,'enforce':3,'complain':0},{'present':False,'enabled':False})
    for apparmor in bad_apparmor:
        report=mac.evaluate_mac(ev(selinux=SE_ABSENT,apparmor=apparmor),NOW)
        s=states(report)
        assert s['mac.apparmor_enabled']=='unknown' and s['mac.apparmor_profiles_enforced']=='unknown' and s['mac.confinement']=='unknown',apparmor
        assert report['state']=='unknown'


def test_absent_framework_with_null_fields_is_still_absent():
    report=mac.evaluate_mac(ev(selinux={'present':False,'mode':None,'config_mode':None}),NOW)
    assert states(report)['mac.selinux_enforcing']=='not_applicable' and report['state']=='pass'


def test_bounds_and_no_echo_of_unbounded_content():
    report=mac.evaluate_mac(ev(source='x\n'*500,error=None,apparmor={**AA,'enforce':mac.MAX_PROFILES}),NOW)
    assert len(report['source'])==100 and '\n' not in report['source']
    report=mac.evaluate_mac(ev(error='e\x1b[31m'+'y'*1000),NOW)
    reason=by_rule(report)['mac.confinement']['reason']
    assert '\x1b' not in reason and len(reason)<=len('Collection failed: ')+200
    allowed={None,'selinux','apparmor','selinux, apparmor','none','enabled','disabled',*mac.MODES}
    for evidence in (ev(),ev(selinux=SE,apparmor=AA_ABSENT),ev(selinux={**SE,'mode':'permissive','config_mode':'disabled'}),ev(apparmor={**AA,'complain':2})):
        for r in mac.evaluate_mac(evidence,NOW)['results']:
            assert r['measured'] in allowed or r['rule']=='mac.apparmor_profiles_enforced'


def test_every_rule_reports_expected_version_and_remediation_only_on_fail():
    for evidence in (ev(),ev(selinux={**SE,'mode':'permissive'},apparmor={'present':True,'enabled':False}),None):
        report=mac.evaluate_mac(evidence,NOW)
        assert [r['rule'] for r in report['results']]==[rule[0] for rule in mac.MAC_RULES]
        for r in report['results']:
            assert r['state'] in mac.STATES and r['expected'] and r['rule_version']==mac.RULESET_VERSION
            assert (r['remediation'] is not None)==(r['state']=='fail')


def test_custom_max_age_and_future_skew_boundaries():
    assert mac.evaluate_mac(ev(collected_at=NOW-100),NOW,max_age=50)['state']=='unknown'
    assert mac.evaluate_mac(ev(collected_at=NOW-100),NOW,max_age=100)['state']=='pass'
    assert mac.evaluate_mac(ev(collected_at=NOW+mac.FUTURE_SKEW),NOW)['state']=='pass'
    assert mac.evaluate_mac(ev(collected_at=NOW+mac.FUTURE_SKEW+1),NOW)['state']=='unknown'


def test_pure_and_deterministic():
    evidence=ev(selinux={**SE,'config_mode':'permissive'},apparmor={**AA,'complain':1})
    before=copy.deepcopy(evidence)
    first=mac.evaluate_mac(evidence,NOW)
    assert mac.evaluate_mac(evidence,NOW)==first and evidence==before


@pytest.mark.parametrize('collected_at',[10**400,-10**400,0,-1,253402300800,float('nan'),float('inf'),-float('inf'),True])
def test_out_of_range_collection_times_fail_closed_without_overflow(collected_at):
    report=mac.evaluate_mac(ev(collected_at=collected_at),NOW)
    assert report['state']=='unknown' and report['counts']['pass']==0
    assert report['counts']['unknown']==len(mac.MAC_RULES)
