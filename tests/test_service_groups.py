import pytest
from app import service_groups as sg

KNOWN={'probe':{'web','api'},'unit':{'nginx.service','postgresql@16-main.service'},'replication':{'db'}}


def groups():
    return sg.normalize([
        {'name':'web','members':[{'type':'probe','name':'web'},{'type':'unit','name':'nginx.service'}],
         'depends_on':['database'],'reason':'storefront'},
        {'name':'database','members':[{'type':'unit','name':'postgresql@16-main.service'},{'type':'replication','name':'db'}],
         'reason':'orders database'},
        {'name':'reports','members':[{'type':'probe','name':'api'}],'required':False,'reason':'reporting'},
    ],KNOWN)


def verdicts(**overrides):
    rows={'probe':{'web':True,'api':True},'unit':{'nginx.service':True,'postgresql@16-main.service':True},'replication':{'db':True}}
    for key,value in overrides.items():
        kind,name={'web':('probe','web'),'api':('probe','api'),'nginx':('unit','nginx.service'),
                   'pg':('unit','postgresql@16-main.service'),'db':('replication','db')}[key]
        if value is ...:rows[kind].pop(name)
        else:rows[kind][name]=value
    return rows


def test_normalize_is_canonical_and_dependency_ordered():
    g=groups()
    assert [x['name'] for x in g]==['database','reports','web']
    assert g[2]=={'name':'web','members':[{'type':'probe','name':'web'},{'type':'unit','name':'nginx.service'}],
                  'depends_on':['database'],'required':True,'reason':'storefront'}
    assert g[1]['required'] is False and g[0]['depends_on']==[]


def base(**extra):
    return {'name':'g','members':[{'type':'probe','name':'web'}],'reason':'r',**extra}


@pytest.mark.parametrize('bad,message',[
    ('x','at most'),([base()]*17,'at most'),(['x'],'must be an object'),
    ([base(host='h')],'Unsupported group field: host'),([base(command='rm')],'Unsupported'),
    ([base(name='Bad Name')],'Group names'),([base(),base()],'Duplicate group name'),
    ([base(members=[])],'1–16 members'),([base(members=[{'type':'probe','name':'web'}]*17)],'1–16 members'),
    ([base(members=[{'type':'probe'}])],'exactly type and name'),
    ([base(members=[{'type':'probe','name':'web','port':1}])],'exactly type and name'),
    ([base(members=[{'type':'shell','name':'web'}])],'Member type'),
    ([base(members=[{'type':'probe','name':'missing'}])],'Unknown probe member: missing'),
    ([base(members=[{'type':'unit','name':'nginx.service; rm'}])],'Invalid unit'),
    ([base(members=[{'type':'probe','name':'web'},{'type':'probe','name':'web'}])],'Duplicate member'),
    ([base(depends_on='other')],'depends_on'),([base(depends_on=[1])],'depends_on'),
    ([base(depends_on=['g'])],'cannot depend on itself'),([base(depends_on=['nope'])],'Unknown dependency group: nope'),
    ([base(depends_on=['h','h']),base(name='h')],'Duplicate dependency'),
    ([base(required='yes')],'required'),([base(reason='')],'Record why'),([base(reason='a\nb')],'Record why'),
    ([base(reason='x'*201)],'Record why'),
])
def test_normalize_rejects_invalid_groups(bad,message):
    with pytest.raises(ValueError,match=message):sg.normalize(bad,KNOWN)


def test_normalize_rejects_cycles():
    cycle=[base(name='a',depends_on=['b']),base(name='b',depends_on=['c']),base(name='c',depends_on=['a']),base(name='d')]
    with pytest.raises(ValueError,match='cycle: a, b, c'):sg.normalize(cycle,KNOWN)
    with pytest.raises(ValueError,match='Known members'):sg.normalize([base()],None)
    with pytest.raises(ValueError,match='Known members'):sg.normalize([base()],{'probe':5})


def test_healthy_fleet_and_member_failure():
    g=groups()
    assert all(v['state']=='healthy' for v in sg.evaluate(g,verdicts()).values())
    out=sg.evaluate(g,verdicts(nginx=False))
    assert out['web']=={'state':'failed','failed_members':['unit:nginx.service'],'untrusted_members':[],'blocked_by':[]}
    assert out['database']['state']=='healthy'


def test_failed_dependency_blocks_dependents_and_is_never_healthy():
    out=sg.evaluate(groups(),verdicts(db=False))
    assert out['database']['state']=='failed' and out['database']['failed_members']==['replication:db']
    assert out['web']=={'state':'blocked','failed_members':[],'untrusted_members':[],'blocked_by':['database']}
    assert sg.evaluate(groups(),verdicts(db=False,web=False))['web']['state']=='failed'


@pytest.mark.parametrize('value',[...,None,1,0,'true',[True]])
def test_missing_or_malformed_verdicts_are_never_healthy(value):
    out=sg.evaluate(groups(),verdicts(pg=value))
    assert out['database']['state']=='failed' and out['database']['untrusted_members']==['unit:postgresql@16-main.service']
    assert out['web']['state']=='blocked'
    for broken in (None,[],{'probe':[]},{'probe':{'web':True}}):
        assert sg.evaluate(groups(),broken)['web']['state']!='healthy'


def test_comparison_passes_when_nothing_changes():
    c=sg.comparison(groups(),verdicts(),verdicts())
    assert c=={'groups':3,'new_group_failures':[],'pre_existing_group_failures':[],'recovered_groups':[],
               'details':{},'baseline_valid':True,'passed':True}


def test_new_dependency_failure_fails_both_groups():
    c=sg.comparison(groups(),verdicts(),verdicts(db=False))
    assert c['new_group_failures']==['database','web'] and not c['passed']
    assert c['details']['web']['blocked_by']==['database']


def test_blocked_by_already_failing_dependency_is_pre_existing():
    c=sg.comparison(groups(),verdicts(db=False),verdicts(db=False))
    assert c['new_group_failures']==[] and c['pre_existing_group_failures']==['database','web'] and c['passed']


def test_new_own_failure_behind_a_pre_existing_block_is_new():
    c=sg.comparison(groups(),verdicts(db=False),verdicts(db=False,web=False))
    assert c['new_group_failures']==['web'] and c['pre_existing_group_failures']==['database'] and not c['passed']
    c=sg.comparison(groups(),verdicts(db=False),verdicts(db=False,pg=...))
    assert c['new_group_failures']==['database'] and c['pre_existing_group_failures']==['web']
    c=sg.comparison(groups(),verdicts(db=False),verdicts(db=...))
    assert c['new_group_failures']==[] and c['pre_existing_group_failures']==['database','web']


def test_recovery_and_optional_groups():
    c=sg.comparison(groups(),verdicts(db=False,api=False),verdicts())
    assert c['recovered_groups']==['database','web'] and c['passed']
    c=sg.comparison(groups(),verdicts(),verdicts(api=False))
    assert c['new_group_failures']==[] and c['passed']


@pytest.mark.parametrize('before',[None,{},verdicts(pg=...),verdicts(pg='yes')])
def test_untrusted_baseline_never_passes(before):
    c=sg.comparison(groups(),before,verdicts())
    assert c['baseline_valid'] is False and c['passed'] is False and c['recovered_groups']==[]
    assert sg.comparison(groups(),before,verdicts(nginx=False))['passed'] is False
