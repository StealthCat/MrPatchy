"""Container workload inventory contract (issue #336 first slice)."""
from app import workload_inventory as wi

D1='sha256:'+'a'*64
D2='sha256:'+'b'*64


def c(cid='1'*12,name='web',digest=D1,tag='nginx:1',state='running',runtime='docker',**extra):
    return {'runtime':runtime,'id':cid,'name':name,'image_digest':digest,'image_tag':tag,'state':state,'pids':[10],**extra}


def report(*containers,docker=True,podman=False):
    runtimes={}
    if docker is not None:runtimes['docker']={'accessible':docker}
    if podman is not None:runtimes['podman']={'accessible':podman}
    return {'runtimes':runtimes,'containers':list(containers)}


def test_same_image_in_two_containers_stays_distinct_instances():
    inv=wi.normalize(report(c('1'*12,'a'),c('2'*12,'b')))
    assert [w['key'] for w in inv['workloads']]==['docker:'+'1'*12,'docker:'+'2'*12]
    assert len(inv['images'])==1 and inv['images'][0]['workloads']==[w['key'] for w in inv['workloads']]


def test_duplicate_container_reports_collapse():
    inventory=wi.normalize(report(c(),c()))
    assert len(inventory['workloads'])==1
    assert inventory['images'][0]['workloads']==[inventory['workloads'][0]['key']]


def test_tag_is_label_not_identity():
    inv=wi.normalize(report(c('1'*12,'a',D1,'app:latest'),c('2'*12,'b',D2,'app:latest')))
    assert [i['digest'] for i in inv['images']]==[D1,D2]
    assert all(i['tags']==['app:latest'] for i in inv['images'])


def test_malformed_records_are_skipped_and_reported():
    bad=[c(cid='XYZ'),c(digest='nginx:latest'),c(state='paused'),c(name='-bad'),c(runtime='lxc'),'x',c(cid='3'*12,name='ok')]
    inv=wi.normalize(report(*bad))
    assert [w['name'] for w in inv['workloads']]==['ok'] and inv['rejected']==6
    assert any('6 malformed' in g for g in inv['gaps'])


def test_inaccessible_or_missing_runtime_is_explicit_gap_and_drops_its_records():
    inv=wi.normalize(report(c(),c('2'*12,'p',runtime='podman'),docker=True,podman=False))
    assert [w['runtime'] for w in inv['workloads']]==['docker']
    assert any('podman runtime was present but not accessible' in g for g in inv['gaps'])
    assert any('podman runtime did not report' in g for g in wi.normalize(report(docker=True,podman=None))['gaps'])


def test_oversize_report_sets_truncated_and_gap():
    many=[c('%012x'%i,'w%d'%i) for i in range(wi.MAX_CONTAINERS+5)]
    inv=wi.normalize(report(*many))
    assert inv['truncated'] and len(inv['workloads'])==wi.MAX_CONTAINERS and any('incomplete' in g for g in inv['gaps'])


def test_stopped_workload_has_no_pids_and_hostile_input_is_inert():
    inv=wi.normalize(report(c(state='stopped',pids=[1,2])))
    assert inv['workloads'][0]['pids']==[] and inv['workloads'][0]['state']=='stopped'
    for junk in (None,[],'x',{'runtimes':[],'containers':'x'}):
        assert wi.normalize(junk)['workloads']==[]
    assert wi.normalize(report(c(pids=[True,-1,0,5,5,'x'])))['workloads'][0]['pids']==[5]
    assert wi.normalize(report(c(tag='bad tag;rm')))['workloads'][0]['image_tag'] is None


def test_every_inventory_states_scope_gaps():
    assert any('not assessed for advisories' in g for g in wi.normalize(report())['gaps'])


def test_compare_replacement_tag_movement_and_state_change():
    old=wi.normalize(report(c('1'*12,'web',D1,'app:1'),c('2'*12,'db',D1,'app:1')))
    new=wi.normalize(report(c('3'*12,'web',D2,'app:1'),c('2'*12,'db',D1,'app:1',state='stopped')))
    diff=wi.compare(old,new)
    assert diff['replaced']==[['docker:'+'1'*12,'docker:'+'3'*12]]
    assert diff['added']==['docker:'+'3'*12] and diff['removed']==['docker:'+'1'*12]
    assert diff['changed']==['docker:'+'2'*12]
    assert diff['retagged']=={'app:1':[D2]}
    # podman reported inaccessible in report(): it is listed as not compared.
    assert wi.compare(old,old)=={'added':[],'removed':[],'replaced':[],'changed':[],'retagged':{},'unknown_runtimes':['podman']}


def test_conflicting_duplicate_identity_is_unknown_and_leaves_no_stale_image_link():
    inv=wi.normalize(report(c(),c(digest=D2)))
    assert not inv['workloads'] and not inv['images'] and inv['rejected']==2


def test_replacement_does_not_cross_runtime_namespace():
    old=wi.normalize(report(c(),docker=True,podman=True))
    new=wi.normalize(report(c(cid='2'*12,runtime='podman'),docker=True,podman=True))
    assert wi.compare(old,new)['replaced']==[]


def test_newline_is_not_an_immutable_identity():
    assert not wi.normalize(report(c(digest=D1+'\n')))['workloads']


def test_tag_overflow_has_an_explicit_coverage_gap():
    inv=wi.normalize(report(*(c(cid=f'{i:012x}',name='w'+str(i),tag='app:'+str(i)) for i in range(17))))
    assert len(inv['images'][0]['tags'])==wi.MAX_TAGS
    assert inv['truncated'] and any('tag' in gap and 'incomplete' in gap for gap in inv['gaps'])


def test_tag_comparison_retains_every_new_observed_digest():
    d3='sha256:'+'c'*64
    old=wi.normalize(report(c(tag='app:latest')))
    new=wi.normalize(report(c(cid='2'*12,digest=D2,tag='app:latest'),c(cid='3'*12,digest=d3,tag='app:latest')))
    assert wi.compare(old,new)['retagged']=={'app:latest':[D2,d3]}


# Issue #2590: a runtime that was not fully read is not compared.
WEB='docker:'+'1'*12
DB='podman:'+'2'*12


def both(*extra,docker=True,podman=True):
    return wi.normalize(report(c(),c('2'*12,'db',runtime='podman'),*extra,docker=docker,podman=podman))


def test_inaccessible_runtime_is_unknown_not_removed_or_added():
    full=both();partial=wi.normalize(report(c('2'*12,'db',runtime='podman'),docker=False,podman=True))
    for diff in (wi.compare(full,partial),wi.compare(partial,full)):
        assert diff['removed']==[] and diff['added']==[] and diff['unknown_runtimes']==['docker']
    gone=wi.normalize(report(c('2'*12,'db',runtime='podman'),docker=True,podman=True))
    assert wi.compare(full,gone)['removed']==[WEB] and wi.compare(gone,full)['added']==[WEB]
    assert wi.compare(full,gone)['unknown_runtimes']==[]


def test_skipped_records_and_truncation_make_every_runtime_unknown():
    full=both()
    skipped=wi.normalize(report(c('2'*12,'db',runtime='podman'),c(digest='bad'),docker=True,podman=True))
    assert skipped['rejected']==1
    conflict=wi.normalize(report(c('2'*12,'db',runtime='podman'),c('3'*12,'x'),c('3'*12,'x',digest=D2),docker=True,podman=True))
    assert conflict['rejected']==2
    for current in (skipped,conflict):
        diff=wi.compare(full,current)
        assert diff['removed']==[] and diff['added']==[] and diff['unknown_runtimes']==['docker','podman']
    many=[c('%012x'%(i+16),'w%d'%i) for i in range(wi.MAX_CONTAINERS)]
    cut=wi.normalize(report(c('2'*12,'db',runtime='podman'),*many,docker=True,podman=True))
    assert cut['workloads_truncated'] and WEB not in {w['key'] for w in cut['workloads']}
    assert wi.compare(full,cut)['removed']==[] and wi.compare(full,cut)['unknown_runtimes']==['docker','podman']


def test_tag_overflow_alone_keeps_the_comparison():
    tagged=[c(f'{i:012x}',name='w'+str(i),tag='app:'+str(i)) for i in range(16,16+wi.MAX_TAGS+1)]
    old=wi.normalize(report(c(),*tagged));new=wi.normalize(report(*tagged))
    assert new['truncated'] and not new['workloads_truncated']
    assert wi.compare(old,new)['removed']==[WEB]


def test_stored_runtime_rows_with_incomplete_listing_are_unknown():
    def evidence(workloads,incomplete=None,**extra):
        docker={'runtime':'docker','status':'accessible'}
        if incomplete:docker['incomplete']=incomplete
        return {'runtimes':[docker,{'runtime':'podman','status':'accessible'}],'workloads':workloads,'images':[],
                'rejected':0,'truncated':False,'source_truncated':False,**extra}
    full=both();old=evidence(full['workloads'])
    only_db=[w for w in full['workloads'] if w['runtime']=='podman']
    assert wi.compare(old,evidence(only_db))['removed']==[WEB]
    diff=wi.compare(old,evidence(only_db,'changed_during_collection'))
    assert diff['removed']==[] and diff['unknown_runtimes']==['docker']
    assert wi.compare(old,evidence(only_db,source_truncated=True))['unknown_runtimes']==['docker','podman']
    # Evidence stored before #2590 has no workloads_truncated flag; its combined flag still counts.
    legacy=evidence(only_db,truncated=True)
    assert wi.compare(old,legacy)['removed']==[]
    assert wi.covered_runtimes(None)==set() and wi.covered_runtimes({'runtimes':'x','rejected':0,'truncated':False})==set()


def test_normalized_collector_truncation_and_incomplete_runtime_are_unknown():
    """HT review of #2590: coverage signals must survive normalize() for compare()."""
    full=wi.normalize(report(c()))
    cut=wi.normalize({**report(),'truncated':True})
    assert cut['truncated'] and cut['workloads_truncated'] and wi.SOURCE_TRUNCATED_GAP in cut['gaps']
    partial=report();partial['runtimes']['docker']['incomplete']='changed_during_collection'
    incomplete=wi.normalize(partial)
    assert incomplete['incomplete_runtimes']==['docker'] and any('listing was incomplete' in g for g in incomplete['gaps'])
    for current in (cut,incomplete):
        assert wi.compare(full,current)['removed']==[] and 'docker' in wi.compare(full,current)['unknown_runtimes']
        assert wi.compare(current,full)['added']==[] and 'docker' in wi.compare(current,full)['unknown_runtimes']
    # A malformed incomplete marker still counts as incomplete; a complete listing still compares.
    odd=report();odd['runtimes']['docker']['incomplete']=['x']
    assert wi.normalize(odd)['incomplete_runtimes']==['docker']
    assert wi.compare(full,wi.normalize(report()))['removed']==[WEB]
    assert not wi.normalize(report())['workloads_truncated'] and wi.normalize(report())['incomplete_runtimes']==[]
    # A map-shaped inventory without the incomplete list (older shape) is not trusted.
    legacy=dict(wi.normalize(report()));del legacy['incomplete_runtimes']
    assert wi.compare(full,legacy)['removed']==[]
