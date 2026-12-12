"""Fleet coverage rollup for host Python dependency evidence (#2616, part of #336)."""
import copy
import math

import pytest

from app import python_dependency_coverage as cov
from app import python_dependency_evidence as pe

NOW=1_800_000_000
DAY=86400
SITE='/usr/lib/python3.12/site-packages'
LOCAL='/usr/local/lib/python3.12/dist-packages'


def env(path,dists=(),accessible=True):
    item={'id':path.strip('/').replace('/','-'),'scope':'host','path':path,'accessible':accessible}
    if accessible:item['distributions']=list(dists)
    return item


def dist(name,version,fmt='dist-info'):
    return {'name':name,'version':version,'format':fmt}


def evidence(environments,at=NOW-60,truncated=False):
    """Verified evidence exactly as python_dependency_evidence stores it."""
    raw={'version':1,'collected_at':at,'environments':list(environments),'truncated':truncated}
    result,reason=pe.classify(raw,NOW)
    assert reason is None,reason
    return result


def current(ev):
    return {'state':'current','evidence':ev,'last_attempt':{'outcome':'stored'}}


def stale(ev):
    return {'state':'stale','evidence':ev,'last_attempt':{'outcome':'failed','reason':'timeout'}}


NOT_COLLECTED={'state':'not_collected','evidence':None,'last_attempt':None}
UNAVAILABLE={'state':'unavailable','evidence':None,'last_attempt':{'outcome':'failed','reason':'timeout'}}
FULL=evidence([env(SITE,[dist('requests','2.32.3'),dist('urllib3','2.2.2')]),env(LOCAL,[dist('requests','2.31.0')])])
EMPTY=evidence([env(SITE,[])])


def summarize(reports,max_age=DAY):
    return cov.summarize(reports,NOW,max_age)


def status(report,max_age=DAY):
    out=summarize({'srv-1':report},max_age)
    return out['servers'][0]['status'],out['servers'][0]['reasons']


def test_complete_server_counts_packages_and_environments():
    out=summarize({'srv-1':current(FULL)})
    assert out['counts']['complete']==1 and out['complete_servers']==['srv-1']
    assert out['unknown']==[] and out['servers_without_dependencies']==[]
    assert out['packages']=={'requests':1,'urllib3':1}
    assert out['components']==3
    assert out['environments']['accessible']==2
    row=out['servers'][0]
    assert row['environments']==2 and row['components']==3 and row['collected_at']==NOW-60


def test_only_complete_empty_servers_count_as_without_dependencies():
    out=summarize({'empty':current(EMPTY),'none':NOT_COLLECTED,'gone':UNAVAILABLE,
                   'old':current(evidence([env(SITE,[])],at=NOW-10*DAY)),
                   'failed':stale(EMPTY),'nope':current(evidence([env(SITE,accessible=False),env(LOCAL,[])]))})
    assert out['servers_without_dependencies']==['empty']
    assert {u['server'] for u in out['unknown']}=={'none','gone','old','failed','nope'}
    assert all(u['messages'] for u in out['unknown'])


def test_not_collected_and_unavailable():
    assert status(NOT_COLLECTED)==('not_collected',['not_collected'])
    assert status(UNAVAILABLE)==('unavailable',['no_verified_report'])
    # A current state without evidence is not a complete server.
    assert status({'state':'current','evidence':None})==('unavailable',['no_verified_report'])
    # not_collected with stored evidence is contradictory.
    assert status({'state':'not_collected','evidence':FULL})==('unavailable',['malformed_report'])


@pytest.mark.parametrize('report',[None,[],'current',{},{'state':'healthy','evidence':None},{'state':None}])
def test_malformed_report_is_unavailable(report):
    assert status(report)==('unavailable',['malformed_report'])


def _mutate(path,value):
    ev=copy.deepcopy(FULL);target=ev
    for key in path[:-1]:target=target[key]
    if value is KeyError:del target[path[-1]]
    else:target[path[-1]]=value
    return current(ev)


@pytest.mark.parametrize('path,value',[
    (('collected_at',),'1'),(('collected_at',),0),(('collected_at',),True),(('collected_at',),1.5),
    (('collected_at',),KeyError),(('environments',),None),(('components',),{}),(('conflicts',),None),
    (('rejected',),-1),(('rejected',),True),(('rejected',),KeyError),(('truncated',),'no'),
    (('environments',0,'status'),'readable'),(('environments',0,'truncated'),None),
    (('environments',0,'key'),''),(('environments',0,'rejected'),-2),(('environments',0,'components'),'3'),
    (('environments',0),'env'),(('components',0,'environment'),'host:other'),
    (('components',0,'name'),''),(('components',0,'version'),None),(('components',0),'pkg'),
])
def test_malformed_evidence_is_unavailable_never_complete(path,value):
    assert status(_mutate(path,value))==('unavailable',['malformed_report'])


@pytest.mark.parametrize('link',[[],['host:x'],{},{'key':'host:x'},None,5])
def test_non_string_environment_link_is_malformed_not_a_crash(link):
    """#2619: an unhashable link raised TypeError and aborted the whole fleet rollup."""
    out=summarize({'bad':_mutate(('components',0,'environment'),link),'good':current(FULL)})
    rows={row['server']:row for row in out['servers']}
    assert (rows['bad']['status'],rows['bad']['reasons'])==('unavailable',['malformed_report'])
    assert rows['good']['status']=='complete' and out['complete_servers']==['good']
    assert out['components']==3 and 'bad' not in out['servers_without_dependencies']


def test_large_finite_arguments_remain_valid():
    out=cov.summarize({'srv-1':current(FULL)},float(NOW),10**15)
    assert out['servers'][0]['status']=='complete'
    out=cov.summarize({'srv-1':current(FULL)},2**62,DAY)
    assert out['servers'][0]['status']=='stale'


def test_duplicate_environment_keys_are_malformed():
    ev=copy.deepcopy(FULL);ev['environments'][1]['key']=ev['environments'][0]['key']
    assert status(current(ev))==('unavailable',['malformed_report'])


def test_too_many_environments_are_malformed():
    ev=copy.deepcopy(EMPTY)
    ev['environments']=[dict(ev['environments'][0],key=f'host:e{i}') for i in range(cov.MAX_ENVIRONMENTS+1)]
    assert status(current(ev))==('unavailable',['malformed_report'])


def test_future_dated_evidence_fails_closed():
    ev=copy.deepcopy(FULL);ev['collected_at']=NOW+cov.FUTURE_SKEW+1
    assert status(current(ev))==('unavailable',['future_dated'])
    ev['collected_at']=NOW+cov.FUTURE_SKEW
    assert status(current(ev))==('complete',[])


def test_stale_when_latest_probe_failed_or_evidence_old():
    assert status(stale(FULL))==('stale',['latest_probe_failed'])
    old=evidence([env(SITE,[dist('six','1.16.0')])],at=NOW-DAY-1)
    assert status(current(old))==('stale',['evidence_old'])
    assert status(current(old),max_age=DAY+1)==('complete',[])
    assert status(stale(old))==('stale',['latest_probe_failed','evidence_old'])


def test_stale_takes_precedence_over_partial_and_keeps_partial_reasons():
    partial=evidence([env(SITE,accessible=False),env(LOCAL,[dist('six','1.16.0')])])
    assert status(stale(partial))==('stale',['latest_probe_failed','environment_inaccessible'])


def test_stale_and_partial_evidence_is_not_counted_in_rollups_unless_fresh():
    partial=evidence([env(SITE,accessible=False),env(LOCAL,[dist('six','1.16.0')])])
    out=summarize({'a':stale(FULL),'b':current(partial)})
    assert out['packages']=={'six':1} and out['components']==1
    assert out['environments']=={'accessible':1,'inaccessible':1,'unreadable':0,'truncated':0,'with_skipped_records':0}
    stale_row=next(r for r in out['servers'] if r['server']=='a')
    assert stale_row['components'] is None and stale_row['collected_at'] is None


@pytest.mark.parametrize('environments,reasons',[
    ([],['no_environments']),
    ([env(SITE,accessible=False),env(LOCAL,[])],['environment_inaccessible']),
    ([{**env(SITE),'distributions':None},env(LOCAL,[])],['environment_unreadable']),
    ([env(SITE,[dist('six','1.16.0'),{'name':'bad name','version':'1','format':'dist-info'}])],['records_skipped']),
    ([env(SITE,[dist('six','1.16.0'),dist('six','1.15.0')])],['records_skipped','conflicting_versions']),
])
def test_partial_reasons(environments,reasons):
    assert status(current(evidence(environments)))==('partial',reasons)


def test_environment_truncation_is_partial(monkeypatch):
    from app import python_dependency_inventory as inventory
    monkeypatch.setattr(inventory,'MAX_DISTRIBUTIONS',1)
    ev=evidence([env(SITE,[dist('six','1.16.0'),dist('idna','3.7')])])
    assert status(current(ev))==('partial',['environment_truncated'])
    out=summarize({'s':current(ev)})
    assert out['environments']['truncated']==1


def test_source_truncation_is_partial():
    ev=evidence([env(SITE,[dist('six','1.16.0')])],truncated=True)
    assert status(current(ev))==('partial',['report_truncated'])


def test_unattributed_skipped_environment_records_are_partial():
    ev=evidence([env(SITE,[dist('six','1.16.0')]),{'id':'x','scope':'host','path':'relative','accessible':True}])
    assert ev['rejected']==1 and all(e['rejected']==0 for e in ev['environments'])
    assert status(current(ev))==('partial',['records_skipped'])


def test_partial_servers_are_unknown_never_without_dependencies():
    ev=evidence([env(SITE,accessible=False),env(LOCAL,[])])
    out=summarize({'s':current(ev)})
    assert out['servers_without_dependencies']==[] and out['complete_servers']==[]
    assert out['unknown'][0]['status']=='partial'
    assert any('partial' in g for g in out['gaps'])


def test_duplicate_packages_across_servers_and_environments():
    out=summarize({'a':current(FULL),'b':current(evidence([env(SITE,[dist('Requests','2.32.3')])]))})
    assert out['packages']=={'requests':2,'urllib3':1}
    assert out['components']==4


@pytest.mark.parametrize('bad',['',' srv','srv/1','x'*37,'-srv',1,None,True,('a',)])
def test_malformed_server_ids_are_gaps(bad):
    out=summarize({bad:current(FULL),'ok':current(EMPTY)})
    assert [r['server'] for r in out['servers']]==['ok']
    assert out['skipped_server_ids']==1
    assert any('malformed' in g for g in out['gaps'])


class _BadStr:
    """A hashable key whose str() raises."""
    def __hash__(self):return 1
    def __str__(self):raise RuntimeError('no str')
    __repr__=__str__


class _StrSubclass(str):
    pass


@pytest.mark.parametrize('bad',[10**5000,-10**5000,_BadStr(),_StrSubclass('srv-2')],
                         ids=['huge-int','huge-negative-int','unprintable','str-subclass'])
def test_unprintable_server_ids_are_skipped_not_raised(bad):
    """#2648: str() of an oversized int raised and aborted the fleet rollup."""
    out=summarize({bad:current(FULL),'ok':current(EMPTY)})
    assert [r['server'] for r in out['servers']]==['ok']
    assert out['skipped_server_ids']==1
    assert out['complete_servers']==['ok']
    assert any('1 malformed' in g for g in out['gaps'])


def test_uuid_server_ids_are_accepted():
    sid='3f2b8c1e-8d6a-4c55-9a7e-1b2c3d4e5f60'
    assert summarize({sid:current(FULL)})['complete_servers']==[sid]


def test_server_bound_truncates_and_never_reports_the_rest(monkeypatch):
    monkeypatch.setattr(cov,'MAX_SERVERS',2)
    out=summarize({'a':current(EMPTY),'b':current(EMPTY),'c':current(EMPTY)})
    assert out['truncated'] is True and len(out['servers'])==2
    assert out['servers_without_dependencies']==['a','b']
    assert any('More than 2 servers' in g for g in out['gaps'])


@pytest.mark.parametrize('now',[0,-1,math.nan,math.inf,True,'1',None,10**400,-10**400])
def test_invalid_now_raises(now):
    with pytest.raises(ValueError):cov.summarize({},now,DAY)


@pytest.mark.parametrize('max_age',[0,-1,math.nan,math.inf,True,'1',None,10**400,-10**400])
def test_invalid_max_age_raises(max_age):
    with pytest.raises(ValueError):cov.summarize({},NOW,max_age)


@pytest.mark.parametrize('reports',[None,[],'srv'])
def test_reports_must_be_a_mapping(reports):
    with pytest.raises(ValueError):cov.summarize(reports,NOW,DAY)


def test_empty_fleet():
    out=summarize({})
    assert out['counts']=={s:0 for s in cov.STATUSES}
    assert out['servers']==[] and out['servers_without_dependencies']==[] and out['gaps']==cov.GAPS


def test_output_is_deterministic_and_input_is_not_mutated():
    reports={'b':current(FULL),'a':stale(EMPTY),'c':NOT_COLLECTED}
    before=copy.deepcopy(reports)
    first=summarize(reports);second=summarize(dict(reversed(list(reports.items()))))
    assert first==second and reports==before
    assert [r['server'] for r in first['servers']]==['a','b','c']


def test_every_status_has_a_count_and_every_reason_a_message():
    out=summarize({'c':current(FULL),'p':current(evidence([])),'s':stale(FULL),'u':UNAVAILABLE,'n':NOT_COLLECTED})
    assert out['counts']=={'complete':1,'partial':1,'stale':1,'unavailable':1,'not_collected':1}
    for row in out['servers']:
        assert row['messages']==[cov.REASONS[r] for r in row['reasons']]


def test_works_with_stored_report_shape(monkeypatch):
    """The real python_dependency_evidence.report() shape is accepted end to end."""
    class Row:
        def __init__(self):
            self.evidence=FULL;self.collected_at=FULL['collected_at']
            self.last_attempt={'at':NOW,'outcome':'stored','reason':None}

    class FakeSession:
        def get(self,_model,_host):return Row()

    out=summarize({'srv':pe.report(FakeSession(),'srv')})
    assert out['complete_servers']==['srv']


def test_module_is_pure():
    with open(cov.__file__,encoding='utf-8') as handle:source=handle.read()
    for forbidden in ('import httpx','import subprocess','import socket','from .db','from app.db','open(','Session'):
        assert forbidden not in source
