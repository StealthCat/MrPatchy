import copy

import pytest

from app import posture_accounts as pa

NOW=1_800_000_000.0


def acct(name,uid,password='locked'):return {'name':name,'uid':uid,'password':password}
def kfile(account,keys=None,writable=False,owner_ok=True):
    return {'account':account,'writable_by_others':writable,'owner_ok':owner_ok,'keys':keys if keys is not None else [{'type':'ssh-ed25519','bits':256}]}


GOOD={'collected_at':NOW-60,'source':'passwd/shadow and authorized_keys metadata','uid_min':1000,'accounts_complete':True,'keys_complete':True,
      'accounts':[acct('root',0,'usable'),acct('daemon',1),acct('sshd',110),acct('alice',1000,'usable'),acct('nobody',65534)],
      'key_files':[kfile('alice',[{'type':'ssh-ed25519','bits':256},{'type':'ssh-rsa','bits':4096},{'type':'ecdsa-sha2-nistp256','bits':256}]),kfile('root',[{'type':'ssh-rsa','bits':2048}])]}


def ev(**kw):
    d=copy.deepcopy(GOOD);d.update(kw);return d


def by_setting(report):return {r['setting']:r for r in report['results']}
def states(report):return {k:v['state'] for k,v in by_setting(report).items()}


def test_compliant_evidence_passes_every_rule_in_report_shape():
    report=pa.evaluate_accounts(ev(),NOW)
    assert report['ruleset']=='accounts' and report['version']==pa.RULESET_VERSION and report['state']=='pass'
    assert report['counts']=={'pass':len(pa.ACCOUNTS_RULES),'fail':0,'not_applicable':0,'unknown':0}
    assert report['collected_at']==NOW-60 and report['source']==GOOD['source']
    for r in report['results']:
        assert set(r)=={'rule','setting','state','measured','expected','reason','remediation','rule_version'}
        assert r['remediation'] is None and r['rule_version']==pa.RULESET_VERSION


def test_extra_uid0_account_fails_with_names_and_remediation():
    report=pa.evaluate_accounts(ev(accounts=GOOD['accounts']+[acct('toor',0),acct('backdoor',0)]),NOW)
    r=by_setting(report)['uid0']
    assert r['state']=='fail' and r['measured']=='toor, backdoor' and r['remediation'] and '2 account' in r['reason'] and report['state']=='fail'
    assert states(report)['empty_password']=='pass'


def test_empty_password_fails():
    r=by_setting(pa.evaluate_accounts(ev(accounts=GOOD['accounts']+[acct('bob',1001,'empty')]),NOW))['empty_password']
    assert r['state']=='fail' and r['measured']=='bob'


@pytest.mark.parametrize('password',['usable','empty'])
def test_system_account_with_usable_password_fails(password):
    r=by_setting(pa.evaluate_accounts(ev(accounts=GOOD['accounts']+[acct('svc',998,password)]),NOW))['system_password']
    assert r['state']=='fail' and r['measured']=='svc'


def test_system_range_excludes_root_and_regular_accounts_and_follows_uid_min():
    # root (UID 0) and alice (UID 1000) have usable passwords but are not system accounts.
    assert states(pa.evaluate_accounts(ev(),NOW))['system_password']=='pass'
    r=by_setting(pa.evaluate_accounts(ev(uid_min=1001),NOW))['system_password']
    assert r['state']=='fail' and r['measured']=='alice'
    assert states(pa.evaluate_accounts(ev(uid_min=500,accounts=GOOD['accounts']+[acct('old',600,'usable')]),NOW))['system_password']=='pass'


@pytest.mark.parametrize('uid_min',[None,True,'1000',1000.0,0,1,60001])
def test_invalid_uid_min_makes_only_the_system_rule_unknown(uid_min):
    s=states(pa.evaluate_accounts(ev(uid_min=uid_min),NOW))
    assert s['system_password']=='unknown' and s['uid0']=='pass' and s['empty_password']=='pass'


def test_unreadable_password_state_is_unknown_not_pass():
    s=states(pa.evaluate_accounts(ev(accounts=GOOD['accounts']+[acct('svc',998,'unreadable')]),NOW))
    assert s['empty_password']=='unknown' and s['system_password']=='unknown' and s['uid0']=='pass'
    # An unreadable regular account leaves the system rule decidable.
    s=states(pa.evaluate_accounts(ev(accounts=GOOD['accounts']+[acct('carol',1002,'unreadable')]),NOW))
    assert s['empty_password']=='unknown' and s['system_password']=='pass'
    # A positively observed violation still fails.
    assert states(pa.evaluate_accounts(ev(accounts=GOOD['accounts']+[acct('svc',998,'unreadable'),acct('bob',1001,'empty')]),NOW))['empty_password']=='fail'


def test_writable_or_foreign_owned_key_file_fails():
    for f in (kfile('bob',writable=True),kfile('bob',owner_ok=False)):
        r=by_setting(pa.evaluate_accounts(ev(key_files=GOOD['key_files']+[f]),NOW))['authorized_keys_permissions']
        assert r['state']=='fail' and r['measured']=='bob' and r['remediation']


@pytest.mark.parametrize('key',[{'type':'ssh-dss','bits':1024},{'type':'ssh-dss','bits':None},{'type':'ssh-rsa','bits':1024},{'type':'ssh-rsa','bits':2047},
                                {'type':'ssh-rsa-cert-v01@openssh.com','bits':1024},{'type':'ssh-dss-cert-v01@openssh.com','bits':None}])
def test_weak_key_fails(key):
    r=by_setting(pa.evaluate_accounts(ev(key_files=GOOD['key_files']+[kfile('bob',[key])]),NOW))['authorized_key_algorithms']
    assert r['state']=='fail' and r['measured']=='bob'


@pytest.mark.parametrize('key',[{'type':'ssh-rsa','bits':None},{'type':'ssh-unknown@example.com','bits':256},{'type':'','bits':None}])
def test_unassessable_key_is_unknown(key):
    report=pa.evaluate_accounts(ev(key_files=GOOD['key_files']+[kfile('bob',[key])]),NOW)
    assert states(report)['authorized_key_algorithms']=='unknown' and report['state']=='unknown'
    weak=pa.evaluate_accounts(ev(key_files=GOOD['key_files']+[kfile('bob',[key]),kfile('eve',[{'type':'ssh-dss','bits':1024}])]),NOW)
    assert by_setting(weak)['authorized_key_algorithms']['measured']=='eve'


def test_no_key_files_with_complete_evidence_passes():
    s=states(pa.evaluate_accounts(ev(key_files=[]),NOW))
    assert s['authorized_keys_permissions']=='pass' and s['authorized_key_algorithms']=='pass'


@pytest.mark.parametrize('flag',[False,None,1,'true'])
def test_incomplete_evidence_never_passes_but_observed_violations_fail(flag):
    s=states(pa.evaluate_accounts(ev(accounts_complete=flag),NOW))
    assert s['uid0']==s['empty_password']==s['system_password']=='unknown'
    assert s['authorized_keys_permissions']=='pass'
    s=states(pa.evaluate_accounts(ev(accounts_complete=flag,accounts=GOOD['accounts']+[acct('toor',0),acct('svc',998,'usable')]),NOW))
    assert s['uid0']=='fail' and s['system_password']=='fail' and s['empty_password']=='unknown'
    s=states(pa.evaluate_accounts(ev(keys_complete=flag),NOW))
    assert s['authorized_keys_permissions']==s['authorized_key_algorithms']=='unknown' and s['uid0']=='pass'
    s=states(pa.evaluate_accounts(ev(keys_complete=flag,key_files=[kfile('bob',[{'type':'ssh-dss','bits':1024}],writable=True)]),NOW))
    assert s['authorized_keys_permissions']=='fail' and s['authorized_key_algorithms']=='fail'


def test_unusable_evidence_is_never_compliant():
    for evidence in (None,'x',[],{},ev(error='permission denied'),ev(collected_at=NOW-90000),ev(collected_at=NOW+10000),ev(collected_at=True),
                     ev(collected_at=float('nan')),ev(collected_at=float('inf')),ev(collected_at='1'),ev(applicable=False),ev(applicable=False,accounts=[],key_files=[]),
                     ev(applicable='yes'),ev(applicable=0)):
        report=pa.evaluate_accounts(evidence,NOW)
        assert report['state']=='unknown' and report['counts']['unknown']==len(pa.ACCOUNTS_RULES) and report['collected_at'] is None
    assert pa.evaluate_accounts(ev(applicable=True),NOW)['state']=='pass'


@pytest.mark.parametrize('at',[10**400,-10**400,0,-1,0.0,pa.MAX_COLLECTED_AT,pa.MAX_COLLECTED_AT+1,1e300,float('-inf')])
def test_out_of_range_collection_time_is_unknown_without_raising(at):
    report=pa.evaluate_accounts(ev(collected_at=at),10**500)
    assert report['state']=='unknown' and report['counts']['unknown']==len(pa.ACCOUNTS_RULES) and report['collected_at'] is None
    assert all(r['reason']=='Evidence has no valid collection time' for r in report['results'])


def test_custom_max_age_and_future_skew():
    assert pa.evaluate_accounts(ev(collected_at=NOW-3600),NOW,max_age=1800)['state']=='unknown'
    assert pa.evaluate_accounts(ev(collected_at=NOW+200),NOW)['state']=='pass'


@pytest.mark.parametrize('accounts',[None,{},'x',[None],[{'name':'a','uid':1}],[{**acct('a',1),'hash':'$6$x'}],[acct(1,1)],[acct('a',True)],[acct('a',1.0)],
                                     [acct('a',-1)],[acct('a',2**32)],[acct('a',1,'*')],[acct('a',1,'LOCKED')],[acct('a',1)]*(pa.MAX_ACCOUNTS+1)])
def test_malformed_accounts_make_account_rules_unknown(accounts):
    s=states(pa.evaluate_accounts(ev(accounts=accounts),NOW))
    assert s['uid0']==s['empty_password']==s['system_password']=='unknown'
    assert s['authorized_keys_permissions']==s['authorized_key_algorithms']=='pass'


@pytest.mark.parametrize('files',[None,{},[None],[{'account':'a','writable_by_others':False,'owner_ok':True}],[{**kfile('a'),'path':'/home/a/.ssh/authorized_keys'}],
                                  [kfile(1)],[kfile('a',writable=0)],[kfile('a',owner_ok=1)],[kfile('a',keys='x')],[kfile('a',[None])],
                                  [kfile('a',[{'type':'ssh-ed25519','bits':256,'key':'AAAA'}])],[kfile('a',[{'type':'ssh-ed25519','bits':256,'comment':'me@host'}])],
                                  [kfile('a',[{'type':1,'bits':256}])],[kfile('a',[{'type':'ssh-rsa','bits':True}])],[kfile('a',[{'type':'ssh-rsa','bits':2048.0}])],
                                  [kfile('a',[{'type':'ssh-rsa','bits':0}])],[kfile('a',[{'type':'ssh-rsa','bits':70000}])],
                                  [kfile('a',[{'type':'ssh-ed25519','bits':256}]*(pa.MAX_KEYS_PER_FILE+1))],[kfile('a')]*(pa.MAX_KEY_FILES+1)])
def test_malformed_key_files_make_key_rules_unknown(files):
    s=states(pa.evaluate_accounts(ev(key_files=files),NOW))
    assert s['authorized_keys_permissions']==s['authorized_key_algorithms']=='unknown'
    assert s['uid0']=='pass'


def test_measured_names_are_bounded_deduplicated_and_sanitized():
    extra=[acct(f'u{i}',0) for i in range(25)]+[acct('u0',0),acct('x'*500,0),acct('evil\nname\x1b',0),acct('\x00\x01',0)]
    r=by_setting(pa.evaluate_accounts(ev(accounts=GOOD['accounts']+extra),NOW))['uid0']
    names=r['measured'].split(', ')
    assert r['state']=='fail' and len(names)==pa.MAX_NAMES and r['measured'].endswith('(+18 more)')
    assert '28 account' in r['reason']
    r=by_setting(pa.evaluate_accounts(ev(accounts=GOOD['accounts']+[acct('x'*500,0),acct('evil\nname\x1b',0),acct('\x00\x01',0)]),NOW))['uid0']
    assert r['measured']=='x'*pa.NAME_CHARS+', evilname, (unnamed)'
    r=by_setting(pa.evaluate_accounts(ev(key_files=[kfile('bob',writable=True),kfile('bob',owner_ok=False)]),NOW))['authorized_keys_permissions']
    assert r['measured']=='bob' and '1 account' in r['reason']


def test_error_and_source_are_sanitized_and_bounded():
    report=pa.evaluate_accounts(ev(error='bad\n'+'e'*1000,source='s\x1b'*200),NOW)
    assert all('\n' not in r['reason'] and len(r['reason'])<=len('Collection failed: ')+200 for r in report['results'])
    assert len(report['source'])<=100 and '\x1b' not in report['source']


def test_no_secret_or_path_is_echoed():
    report=pa.evaluate_accounts(ev(key_files=GOOD['key_files']+[kfile('bob',[{'type':'ssh-dss','bits':1024}],writable=True)]),NOW)
    text=repr(report)
    for secret in ('$6$','AAAA','/home/','@host'):
        assert secret not in text


def test_evaluation_is_deterministic_and_does_not_mutate_input():
    evidence=ev(accounts=GOOD['accounts']+[acct('toor',0)])
    before=copy.deepcopy(evidence)
    assert pa.evaluate_accounts(evidence,NOW)==pa.evaluate_accounts(evidence,NOW)
    assert evidence==before
