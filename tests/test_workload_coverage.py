"""Pure fleet container-workload coverage rollup (#2615, part of #336)."""
import math
from pathlib import Path

import pytest

from app import workload_coverage as wc
from app import workload_evidence as we

NOW=1_800_000_000.0
DAY=86400
IMG_1='sha256:'+'1'*64
IMG_2='sha256:'+'2'*64


def container(cid,image,state='running',runtime='docker',name=None):
    return {'runtime':runtime,'id':cid*12,'name':name or f'app-{cid}','state':state,'image_digest':image,
            'image_tag':'app:1','pids':[42] if state=='running' else []}


def evidence(containers=(),runtimes=None,not_installed=('podman',),at=NOW-60,truncated=False):
    raw={'version':1,'collected_at':at,'runtimes':runtimes if runtimes is not None else {'docker':{'accessible':True}},
         'not_installed':list(not_installed),'containers':list(containers),'truncated':truncated}
    result,reason=we.classify(raw,NOW)
    assert reason is None
    return result


def current(ev):
    return {'state':'current','evidence':ev,'last_attempt':{'outcome':'stored'},'coverage':we.COVERAGE,'failure':None}


def stale(ev):
    return {'state':'stale','evidence':ev,'last_attempt':{'outcome':'failed','reason':'timeout'},
            'coverage':we.COVERAGE,'failure':'Container collection timed out.'}


def run(reports,max_age=DAY):
    return wc.summarize(reports,NOW,max_age)


def status(report,max_age=DAY):
    return run({'s':report},max_age)['servers'][0]


def test_complete_server_with_containers_and_one_empty_server():
    out=run({'a':current(evidence([container('a',IMG_1),container('b',IMG_1,'stopped')])),'b':current(evidence())})
    assert out['counts']=={'complete':2,'partial':0,'stale':0,'unavailable':0,'not_collected':0}
    assert out['servers_without_workloads']==['b'] and out['unknown']==[]
    assert out['workloads']=={'running':1,'stopped':1}
    assert out['images']==[{'digest':IMG_1,'servers':1,'scanned':False}]
    assert out['gaps']==[wc.IMAGES_NOT_SCANNED_GAP] and out['complete'] is True
    assert out['runtimes']['docker']['accessible']==2 and out['runtimes']['podman']['not_installed']==2


def test_not_collected_and_unavailable_are_unknown_not_empty():
    out=run({'n':{'state':'not_collected','evidence':None,'last_attempt':None},
             'u':{'state':'unavailable','evidence':None,'last_attempt':{'outcome':'failed','reason':'timeout'}}})
    assert [r['status'] for r in out['servers']]==['not_collected','unavailable']
    assert out['servers_without_workloads']==[] and len(out['unknown'])==2
    assert out['complete'] is False and out['images']==[] and out['gaps'][0].startswith('2 server(s)')
    assert out['runtimes']['docker']=={'accessible':0,'inaccessible':0,'not_installed':0,'not_reported':0,'incomplete':0}


@pytest.mark.parametrize('runtimes,not_installed',[
    ({'docker':{'accessible':True},'podman':{'accessible':False,'reason':'permission_denied'}},()),
    ({'docker':{'accessible':True}},()),  # podman did not report
    ({'docker':{'accessible':True,'incomplete':'changed_during_collection'}},('podman',)),
])
def test_uncovered_runtime_makes_an_empty_server_partial(runtimes,not_installed):
    row=status(current(evidence(runtimes=runtimes,not_installed=not_installed)))
    assert row['status']=='partial' and row['reasons']==['runtime_uncovered'] and row['workloads']==0
    assert run({'s':current(evidence(runtimes=runtimes,not_installed=not_installed))})['servers_without_workloads']==[]


def test_missing_runtime_row_is_uncovered():
    ev=evidence();ev['runtimes']=[r for r in ev['runtimes'] if r['runtime']=='docker']
    row=status(current(ev))
    assert row['status']=='partial' and row['uncovered_runtimes']==['podman']
    assert run({'s':current(ev)})['runtimes']['podman']['not_reported']==1


@pytest.mark.parametrize('change',[{'truncated':True,'workloads_truncated':True},{'source_truncated':True},
                                   {'rejected':1},{'rejected':0.0},{'rejected':False},{'workloads_truncated':None}])
def test_cut_or_skipped_listing_is_partial(change):
    ev=dict(evidence(),**change)
    row=status(current(ev))
    assert row['status']=='partial' and 'listing_cut' in row['reasons']


def test_failed_latest_probe_or_old_evidence_is_stale_and_outranks_partial():
    assert status(stale(evidence()))['reasons']==['probe_failed']
    old=status(current(evidence(at=NOW-2*DAY)))
    assert old['status']=='stale' and old['reasons']==['too_old']
    both=status(stale(evidence(runtimes={'docker':{'accessible':True}},not_installed=(),at=NOW-2*DAY)))
    assert both['status']=='stale' and both['reasons']==['probe_failed','too_old','runtime_uncovered']
    assert status(current(evidence(at=NOW-2*DAY)),max_age=3*DAY)['status']=='complete'


def test_evidence_exactly_at_the_limit_is_fresh():
    assert status(current(evidence(at=NOW-DAY)))['status']=='complete'
    assert status(current(evidence(at=NOW-DAY-1)))['status']=='stale'


def test_future_dated_evidence_beyond_skew_fails_closed():
    ev=evidence(at=NOW);ev['collected_at']=NOW+we.FUTURE_SKEW+1
    assert status(current(ev))['reasons']==['future'] and status(current(ev))['status']=='unavailable'
    ev['collected_at']=NOW+we.FUTURE_SKEW
    assert status(current(ev))['status']=='complete'


@pytest.mark.parametrize('mutate',[
    lambda r:'not a dict',
    lambda r:dict(r,state='bogus'),
    lambda r:dict(r,state='current',evidence=None),
    lambda r:dict(r,state='unavailable'),
    lambda r:dict(r,evidence=[]),
    lambda r:dict(r,evidence=dict(r['evidence'],collected_at=10**400)),
    lambda r:dict(r,evidence=dict(r['evidence'],collected_at=math.nan)),
    lambda r:dict(r,evidence=dict(r['evidence'],collected_at=True)),
    lambda r:dict(r,evidence=dict(r['evidence'],collected_at=0)),
    lambda r:dict(r,evidence=dict(r['evidence'],workloads=None)),
    lambda r:dict(r,evidence=dict(r['evidence'],workloads=['x'])),
    lambda r:dict(r,evidence=dict(r['evidence'],images={})),
    lambda r:dict(r,evidence=dict(r['evidence'],runtimes={'docker':'accessible'})),
    lambda r:dict(r,evidence=dict(r['evidence'],runtimes=[{'runtime':'lxc','status':'accessible'}])),
    lambda r:dict(r,evidence=dict(r['evidence'],runtimes=[{'runtime':'docker','status':'fine'}])),
    lambda r:dict(r,evidence=dict(r['evidence'],runtimes=[{'runtime':'docker','status':'accessible'}]*2)),
])
def test_malformed_report_is_unavailable_never_complete(mutate):
    out=run({'s':mutate(current(evidence([container('a',IMG_1)])))})
    assert out['servers'][0]['status']=='unavailable' and out['servers'][0]['reasons']==['malformed']
    assert out['servers_without_workloads']==[] and out['images']==[] and out['workloads']=={'running':0,'stopped':0}


def test_duplicate_digest_across_servers_counts_servers_once():
    out=run({'a':current(evidence([container('a',IMG_1),container('b',IMG_1)])),
             'b':current(evidence([container('c',IMG_1),container('d',IMG_2)])),
             'c':stale(evidence([container('e',IMG_2)]))})
    assert out['images']==[{'digest':IMG_1,'servers':2,'scanned':False},{'digest':IMG_2,'servers':2,'scanned':False}]
    assert out['workloads']['running']==5 and out['counts']['stale']==1


def test_invalid_digest_in_stored_image_is_not_counted():
    ev=evidence([container('a',IMG_1)]);ev['images']=[dict(ev['images'][0],digest='latest')]
    out=run({'s':current(ev)})
    assert out['images']==[] and out['servers'][0]['reasons']==['malformed']


def _workload(ev,**change):
    return dict(ev,workloads=[dict(ev['workloads'][0],**change)])


@pytest.mark.parametrize('mutate',[
    # #2620: the three reported cases.
    lambda ev:dict(ev,workloads=[{'state':[]}],images=[]),
    lambda ev:dict(ev,workloads=[],images=[{}]),
    lambda ev:dict(ev,workloads=[{}]),
    # Wrong-type or missing fields the rollup reads.
    lambda ev:_workload(ev,state=[]),lambda ev:_workload(ev,state={}),lambda ev:_workload(ev,state='paused'),
    lambda ev:_workload(ev,runtime=['docker']),lambda ev:_workload(ev,runtime='lxc'),
    lambda ev:_workload(ev,container_id=None),lambda ev:_workload(ev,container_id=['a'*12]),
    lambda ev:_workload(ev,image_digest={}),lambda ev:_workload(ev,image_digest='latest'),
    lambda ev:dict(ev,images=[dict(ev['images'][0],digest=[IMG_1])]),
    lambda ev:dict(ev,images=[dict(ev['images'][0],digest=None)]),
    lambda ev:dict(ev,images=ev['images']+['x']),
])
def test_malformed_rows_are_unavailable_and_keep_a_valid_peer(mutate):
    good=evidence([container('a',IMG_1),container('b',IMG_1,state='stopped'),container('c',IMG_2)])
    out=run({'bad':current(mutate(evidence([container('d',IMG_1)]))),'good':current(good)})
    bad=next(row for row in out['servers'] if row['server_id']=='bad')
    assert bad['status']=='unavailable' and bad['reasons']==['malformed'] and bad['workloads'] is None
    assert out['servers_without_workloads']==[] and out['complete'] is False
    assert [row['server_id'] for row in out['unknown']]==['bad']
    assert out['counts']['complete']==1 and out['workloads']=={'running':2,'stopped':1}
    assert out['images']==[{'digest':IMG_1,'servers':1,'scanned':False},{'digest':IMG_2,'servers':1,'scanned':False}]


def test_unknown_rows_carry_reasons_without_runtime_text():
    out=run({'s':stale(evidence())})
    assert out['unknown']==[{'server_id':'s','status':'stale','messages':[wc.REASONS['probe_failed']]}]


@pytest.mark.parametrize('now,max_age',[(math.nan,DAY),(NOW,0),(NOW,-1),(NOW,math.inf),(NOW,wc.MAX_AGE_LIMIT+1),
                                         (0,DAY),(NOW,10**400),(True,DAY),(NOW,'1')])
def test_invalid_time_inputs_raise(now,max_age):
    with pytest.raises(ValueError):wc.summarize({},now,max_age)


def test_reports_must_be_a_mapping():
    with pytest.raises(TypeError):wc.summarize([],NOW,DAY)


def test_empty_fleet_is_not_complete():
    out=run({})
    assert out['complete'] is False and out['servers']==[] and out['gaps']==[]


class _BadStr:
    """A hashable key whose str() raises."""
    def __hash__(self):return 1
    def __str__(self):raise RuntimeError('no str')
    __repr__=__str__


class _StrSubclass(str):
    pass


@pytest.mark.parametrize('bad',[10**5000,_BadStr(),7,None,True,('a',),'',' srv','srv/1','x'*37,'-srv',
                                 _StrSubclass('srv-2')],
                         ids=['huge-int','unprintable','int','none','bool','tuple','empty','leading-space','slash',
                              'too-long','leading-dash','str-subclass'])
def test_malformed_server_ids_are_skipped_and_never_emitted(bad):
    """#2648: non-string IDs were emitted or str() raised and aborted the rollup."""
    out=run({bad:current(evidence()),'ok':current(evidence())})
    assert [row['server_id'] for row in out['servers']]==['ok']
    assert out['servers_without_workloads']==['ok'] and out['unknown']==[]
    assert out['skipped_server_ids']==1 and out['counts']['complete']==1
    assert out['complete'] is False
    assert '1 malformed server ID(s) were skipped; their container coverage is unknown.' in out['gaps']


def test_int_and_string_ids_are_not_two_servers():
    out=run({7:current(evidence()),'7':current(evidence())})
    assert [row['server_id'] for row in out['servers']]==['7'] and out['skipped_server_ids']==1


def test_valid_fleet_reports_no_skipped_ids():
    sid='3f2b8c1e-8d6a-4c55-9a7e-1b2c3d4e5f60'
    out=run({sid:current(evidence()),'host-1.example:a':current(evidence())})
    assert out['skipped_server_ids']==0 and out['complete'] is True
    assert [row['server_id'] for row in out['servers']]==[sid,'host-1.example:a']


def test_module_is_pure():
    source=Path(wc.__file__).read_text()
    for forbidden in ('import httpx','import subprocess','import socket','open(','Session','import os'):
        assert forbidden not in source
