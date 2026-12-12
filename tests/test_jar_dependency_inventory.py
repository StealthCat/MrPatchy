import ast
import pathlib

import pytest

from app import jar_dependency_inventory as jdi

CID='a'*64
CID2='b'*64
SHA='c'*64
LOG4J={'group_id':'org.apache.logging.log4j','artifact_id':'log4j-core','version':'2.17.1'}
GUAVA={'group_id':'com.google.guava','artifact_id':'guava','version':'32.1.3-jre'}


def jar(path='/opt/app/lib/log4j-core.jar',poms=(LOG4J,),**over):
    item={'path':path,'readable':True,
          'poms':[dict(p) if isinstance(p,dict) else p for p in poms] if isinstance(poms,(list,tuple)) else poms}
    item.update(over);return item


def host_root(*archives,**over):
    root={'id':'app','scope':'host','path':'/opt/app','accessible':True,
          'archives':list(archives) if archives else [jar()]}
    root.update(over);return root


def wl_root(*archives,cid=CID,**over):
    root={'id':'app','scope':'workload','runtime':'docker','container_id':cid,'path':'/opt/app','accessible':True,
          'archives':list(archives) if archives else [jar()]}
    root.update(over);return root


def inv(*roots,collected_at=1765300000):
    return jdi.normalize({'collected_at':collected_at,'roots':list(roots)})


HOST_LOG4J='host:app|/opt/app/lib/log4j-core.jar|org.apache.logging.log4j:log4j-core'


def test_host_and_workload_attribution_keep_identical_coordinates_distinct():
    out=inv(host_root(),wl_root(),wl_root(cid=CID2))
    keys=[c['key'] for c in out['components']]
    assert keys==[HOST_LOG4J,
                  f'workload:docker:{CID}:app|/opt/app/lib/log4j-core.jar|org.apache.logging.log4j:log4j-core',
                  f'workload:docker:{CID2}:app|/opt/app/lib/log4j-core.jar|org.apache.logging.log4j:log4j-core']
    host,first,_=out['components']
    assert host['scope']=='host' and host['workload'] is None and host['archive_path']=='/opt/app/lib/log4j-core.jar'
    assert first['scope']=='workload' and first['workload']==f'docker:{CID}'
    assert all(c['ecosystem']=='maven' and c['purl']=='pkg:maven/org.apache.logging.log4j/log4j-core@2.17.1' for c in out['components'])
    assert [r['components'] for r in out['roots']]==[1,1,1] and [r['archives'] for r in out['roots']]==[1,1,1]
    assert [a['status'] for a in out['archives']]==['identified']*3
    assert out['rejected']==0 and not out['truncated'] and out['collected_at']==1765300000 and out['conflicts']==[]


def test_same_coordinates_in_two_archives_of_one_root_are_two_components():
    out=inv(host_root(jar(),jar('/opt/app/plugins/log4j-core-copy.jar')))
    assert [c['archive_path'] for c in out['components']]==['/opt/app/lib/log4j-core.jar','/opt/app/plugins/log4j-core-copy.jar']
    assert len({c['key'] for c in out['components']})==2


def test_nested_archive_is_distinct_from_its_outer_archive():
    outer=jar('/opt/app/service.jar',poms=({'group_id':'com.example','artifact_id':'service','version':'1.0.0'},))
    inner=jar('/opt/app/service.jar!/BOOT-INF/lib/guava.jar',poms=(GUAVA,))
    deeper=jar('/opt/app/service.war!/WEB-INF/lib/a.jar!/lib/b.jar',poms=(LOG4J,))
    out=inv(host_root(outer,inner,deeper))
    by_path={a['path']:a for a in out['archives']}
    assert by_path['/opt/app/service.jar']['nested'] is False
    assert by_path['/opt/app/service.jar!/BOOT-INF/lib/guava.jar']['nested'] is True
    assert by_path['/opt/app/service.war!/WEB-INF/lib/a.jar!/lib/b.jar']['nested'] is True
    guava=[c for c in out['components'] if c['artifact_id']=='guava'][0]
    assert guava['archive']=='host:app|/opt/app/service.jar!/BOOT-INF/lib/guava.jar'
    assert guava['purl']=='pkg:maven/com.google.guava/guava@32.1.3-jre'
    assert out['rejected']==0


@pytest.mark.parametrize('path',[
    '/opt/app/a.jar!/b.jar!/c.jar!/d.jar',          # beyond MAX_NESTING
    '/opt/app/../etc/a.jar',
    '/opt/app//a.jar',
    '/opt/app/./a.jar',
    '/opt/app/a.jar!/../b.jar',
    '/opt/app/a.jar!//b.jar',
    '/opt/app/a.txt',
    '/opt/app/a.jar!/b.class',
    '/opt/app/a b.jar',
    '/opt/app/a\nb.jar',
    '/opt/app/a\x00.jar',
    '/opt/application/a.jar',                        # outside the root, shares a prefix
    '/srv/a.jar',
    'opt/app/a.jar',
    '/opt/app/'+'x'*1100+'.jar',
    '/opt/app',
    None,7,['/opt/app/a.jar'],
])
def test_hostile_or_out_of_root_archive_paths_are_rejected(path):
    out=inv(host_root(jar(path)))
    assert out['archives']==[] and out['components']==[] and out['rejected']==1
    assert any('out-of-root' in g for g in out['gaps'])


def test_extension_check_is_case_insensitive_and_covers_war_and_ear():
    out=inv(host_root(jar('/opt/app/A.JAR'),jar('/opt/app/b.war',poms=(GUAVA,)),jar('/opt/app/c.ear',poms=())))
    assert [a['status'] for a in out['archives']]==['identified','identified','unidentified']


def test_archive_without_pom_properties_is_unidentified_and_never_guessed_from_name_or_hash():
    out=inv(host_root(jar('/opt/app/lib/log4j-core-2.14.1.jar',poms=(),sha256=SHA,
                         manifest={'Implementation-Title':'log4j-core','Implementation-Version':'2.14.1'})))
    archive,=out['archives']
    assert archive['status']=='unidentified' and archive['sha256']==SHA and archive['components']==0
    assert out['components']==[] and out['rejected']==0
    assert 'manifest' not in archive
    assert any('embed no pom.properties' in g for g in out['gaps'])


def test_shaded_archive_lists_every_embedded_coordinate_without_claiming_its_own_identity():
    out=inv(host_root(jar('/opt/app/uber.jar',poms=(LOG4J,GUAVA,LOG4J))))
    archive,=out['archives']
    assert archive['status']=='shaded' and archive['components']==2
    assert sorted(c['artifact_id'] for c in out['components'])==['guava','log4j-core']
    assert all(c['archive']==archive['key'] for c in out['components'])
    assert 'group_id' not in archive and 'version' not in archive
    assert out['rejected']==0  # the exact duplicate collapses


def test_conflicting_versions_in_one_archive_are_rejected_and_reported():
    other=dict(LOG4J,version='2.14.1')
    out=inv(host_root(jar('/opt/app/uber.jar',poms=(LOG4J,GUAVA,other,dict(LOG4J,version='2.0')))))
    assert [c['artifact_id'] for c in out['components']]==['guava']
    assert out['conflicts']==['host:app|/opt/app/uber.jar|org.apache.logging.log4j:log4j-core']
    assert out['archives'][0]['status']=='shaded' and out['rejected']==3
    assert any('conflicting versions' in g for g in out['gaps'])


def test_single_conflict_only_archive_is_identified_not_unidentified():
    out=inv(host_root(jar(poms=(LOG4J,dict(LOG4J,version='1.0')))))
    assert out['archives'][0]['status']=='identified' and out['archives'][0]['components']==0 and out['components']==[]


@pytest.mark.parametrize('pom',[
    {'group_id':'org.example','artifact_id':'lib','version':'${project.version}'},
    {'group_id':'org..example','artifact_id':'lib','version':'1'},
    {'group_id':'.org','artifact_id':'lib','version':'1'},
    {'group_id':'org/example','artifact_id':'lib','version':'1'},
    {'group_id':'org.example','artifact_id':'.lib','version':'1'},
    {'group_id':'org.example','artifact_id':'li b','version':'1'},
    {'group_id':'org.example','artifact_id':'lib','version':'-1'},
    {'group_id':'org.example','artifact_id':'lib','version':'1'*200},
    {'group_id':'o'*300,'artifact_id':'lib','version':'1'},
    {'group_id':'org.example','artifact_id':'lib'},
    {'group_id':'org.example','artifact_id':'lib','version':1},
    'org.example:lib:1',None,
])
def test_malformed_pom_properties_are_counted_and_skipped(pom):
    out=inv(host_root(jar(poms=(LOG4J,pom))))
    assert [c['artifact_id'] for c in out['components']]==['log4j-core'] and out['rejected']==1
    assert any('malformed or conflicting pom.properties' in g for g in out['gaps'])


def test_purl_percent_encodes_reserved_characters():
    assert jdi.purl('org.example','lib','1.0+build.5')=='pkg:maven/org.example/lib@1.0%2Bbuild.5'
    out=inv(host_root(jar(poms=({'group_id':'org.example','artifact_id':'lib','version':'1.0+build.5'},))))
    assert out['components'][0]['purl']=='pkg:maven/org.example/lib@1.0%2Bbuild.5'


@pytest.mark.parametrize('over',[{'sha256':'C'*64},{'sha256':'c'*63},{'sha256':7},{'readable':'yes'},{'readable':None}])
def test_malformed_archive_metadata_rejects_the_archive(over):
    out=inv(host_root(jar(**over)))
    assert out['archives']==[] and out['components']==[] and out['rejected']==1


def test_unreadable_archive_yields_no_components_even_if_it_lists_some():
    out=inv(host_root(jar(readable=False),jar('/opt/app/b.jar',poms=(GUAVA,)),jar('/opt/app/c.jar',poms='junk')))
    statuses={a['path']:a['status'] for a in out['archives']}
    assert statuses=={'/opt/app/lib/log4j-core.jar':'unreadable','/opt/app/b.jar':'identified','/opt/app/c.jar':'unreadable'}
    assert [c['artifact_id'] for c in out['components']]==['guava']
    assert any('2 archive(s) could not be read' in g for g in out['gaps'])


def test_inaccessible_and_unreadable_roots_are_gaps_not_empty_inventories():
    out=inv(host_root(accessible=False),wl_root(archives='junk'))
    assert out['components']==[] and out['archives']==[]
    assert [r['status'] for r in out['roots']]==['inaccessible','unreadable']
    assert any('/opt/app (host:app) was not accessible' in g for g in out['gaps'])
    assert any(f'(workload:docker:{CID}:app) returned no readable archive list' in g for g in out['gaps'])


@pytest.mark.parametrize('root',[
    {'id':'app','scope':'host','path':'/opt/app','accessible':'true'},
    {'id':'app','scope':'other','path':'/opt/app','accessible':True},
    {'id':'','scope':'host','path':'/opt/app','accessible':True},
    {'id':'app','scope':'host','path':'/opt/../app','accessible':True},
    {'id':'app','scope':'host','path':'/','accessible':True},
    {'id':'app','scope':'host','path':'/opt/app','accessible':True,'container_id':CID},
    {'id':'app','scope':'workload','runtime':'lxc','container_id':CID,'path':'/opt/app','accessible':True},
    {'id':'app','scope':'workload','runtime':'docker','container_id':'XYZ','path':'/opt/app','accessible':True},
    {'id':'app','scope':'workload','runtime':'docker','path':'/opt/app','accessible':True},
    'host',None,
])
def test_malformed_or_unattributable_roots_are_skipped(root):
    out=inv(root,host_root(id='other'))
    assert [r['key'] for r in out['roots']]==['host:other'] and out['rejected']==1


def test_duplicate_root_report_is_rejected_with_its_archives():
    out=inv(host_root(),host_root(jar('/opt/app/b.jar',poms=(GUAVA,))),host_root(),wl_root())
    assert [r['key'] for r in out['roots']]==[f'workload:docker:{CID}:app']
    assert all(c['root']==f'workload:docker:{CID}:app' for c in out['components'])
    assert all(a['root']==f'workload:docker:{CID}:app' for a in out['archives'])
    assert out['rejected']==3


def test_duplicate_archive_report_is_rejected_with_its_components_and_conflicts():
    clash=jar(poms=(LOG4J,dict(LOG4J,version='1.0')))
    out=inv(host_root(clash,jar(),jar('/opt/app/b.jar',poms=(GUAVA,)),jar()))
    assert [a['path'] for a in out['archives']]==['/opt/app/b.jar']
    assert [c['artifact_id'] for c in out['components']]==['guava'] and out['conflicts']==[]
    assert any('3 malformed, out-of-root or duplicate archive' in g for g in out['gaps'])


def test_bounds_set_truncated_and_explain_the_gap():
    many=[jar(f'/opt/app/lib/a{i}.jar',poms=()) for i in range(jdi.MAX_ARCHIVES+1)]
    out=inv(host_root(*many))
    assert out['truncated'] and out['roots'][0]['truncated'] and len(out['archives'])==jdi.MAX_ARCHIVES
    assert any('more than 4096 archives' in g for g in out['gaps'])
    poms=[{'group_id':'org.example','artifact_id':f'a{i}','version':'1'} for i in range(jdi.MAX_POMS+5)]
    out=inv(host_root(jar(poms=poms)))
    assert out['truncated'] and out['archives'][0]['truncated'] and len(out['components'])==jdi.MAX_POMS
    out=inv(*[host_root(id=f'r{i}') for i in range(jdi.MAX_ROOTS+1)])
    assert out['truncated'] and len(out['roots'])==jdi.MAX_ROOTS
    assert any('More than 64 scan roots' in g for g in out['gaps'])


@pytest.mark.parametrize('report',[None,[],'x',{},{'roots':'x'},{'roots':None}])
def test_nothing_reported_is_unknown_not_absent(report):
    out=jdi.normalize(report)
    assert out['components']==[] and out['roots']==[] and out['collected_at'] is None
    assert any('unknown, not absent' in g for g in out['gaps'])
    assert any('Collection time is unknown' in g for g in out['gaps'])


@pytest.mark.parametrize('stamp',[True,0,-1,2**40,'1765300000',1.5])
def test_invalid_collection_time_is_unknown(stamp):
    assert inv(host_root(),collected_at=stamp)['collected_at'] is None


def test_static_gaps_keep_inventories_separate_and_refuse_name_guessing():
    gaps=inv(host_root())['gaps']
    assert gaps[:len(jdi.GAPS)]==jdi.GAPS
    assert any('never used to guess coordinates' in g for g in gaps)
    assert any('no advisory matching' in g for g in gaps)


def test_compare_classifies_changes_by_component_key():
    before=inv(host_root(jar(),jar('/opt/app/b.jar',poms=(GUAVA,))))
    after=inv(host_root(jar(poms=(dict(LOG4J,version='2.24.0'),)),
                        jar('/opt/app/c.jar',poms=({'group_id':'org.example','artifact_id':'new','version':'1'},))))
    diff=jdi.compare(before,after)
    assert diff['changed']==[HOST_LOG4J]
    assert diff['removed']==['host:app|/opt/app/b.jar|com.google.guava:guava']
    assert diff['added']==['host:app|/opt/app/c.jar|org.example:new']
    assert diff['unknown_roots']==[] and diff['unknown_archives']==[]


def test_compare_never_reports_an_unreadable_root_or_archive_as_removed():
    before=inv(host_root(jar(),jar('/opt/app/b.jar',poms=(GUAVA,))),wl_root())
    after=inv(host_root(jar(readable=False),jar('/opt/app/b.jar',poms=())),wl_root(accessible=False))
    diff=jdi.compare(before,after)
    assert diff['removed']==['host:app|/opt/app/b.jar|com.google.guava:guava'] and diff['added']==[]
    assert diff['unknown_roots']==[f'workload:docker:{CID}:app']
    assert diff['unknown_archives']==['host:app|/opt/app/lib/log4j-core.jar']
    many=[jar(f'/opt/app/lib/a{i}.jar',poms=()) for i in range(jdi.MAX_ARCHIVES+1)]
    assert jdi.compare(before,inv(host_root(*many),wl_root()))['removed']==[]
    poms=[{'group_id':'org.example','artifact_id':f'a{i}','version':'1'} for i in range(jdi.MAX_POMS+1)]
    cut=jdi.compare(inv(host_root(jar(poms=poms))),inv(host_root(jar(poms=poms[:1]))))
    assert cut['removed']==[] and cut['unknown_archives']==['host:app|/opt/app/lib/log4j-core.jar']


def test_replaced_container_is_a_different_root():
    diff=jdi.compare(inv(wl_root()),inv(wl_root(cid=CID2)))
    assert diff['added']==[] and diff['removed']==[]
    assert diff['unknown_roots']==sorted([f'workload:docker:{CID}:app',f'workload:docker:{CID2}:app'])


def test_input_is_not_mutated():
    root=host_root(jar('/opt/app/uber.jar',poms=(LOG4J,GUAVA)))
    snapshot=repr(root)
    inv(root)
    assert repr(root)==snapshot


def test_module_is_pure_stdlib_only():
    tree=ast.parse(pathlib.Path(jdi.__file__).read_text())
    imported=set()
    for node in ast.walk(tree):
        if isinstance(node,ast.Import):imported.update(a.name for a in node.names)
        elif isinstance(node,ast.ImportFrom):imported.add(node.module)
    assert imported<={'re','urllib.parse','app.workload_inventory'}
    names={n.id for n in ast.walk(tree) if isinstance(n,ast.Name)}|{n.attr for n in ast.walk(tree) if isinstance(n,ast.Attribute)}
    assert not names&{'open','exec','eval','subprocess','system','ZipFile','__import__'}


FAT='/opt/app/lib/fat.jar'
HOST_FAT='host:app|'+FAT


@pytest.mark.parametrize('skipped',[
    [LOG4J,{**GUAVA,'version':5}],                          # malformed record
    [LOG4J,{'group_id':'com.google.guava'}],                # missing coordinates
    [LOG4J,GUAVA,{**GUAVA,'version':'33.0.0-jre'}],         # conflicting versions: guava is still embedded
])
def test_compare_treats_an_archive_with_skipped_pom_records_as_unknown(skipped):
    """A skipped pom.properties record may still be embedded: unknown, never removed or added (#2659)."""
    clean=inv(host_root(jar(FAT,poms=(LOG4J,GUAVA))))
    partial=inv(host_root(jar(FAT,poms=skipped)))
    assert clean['archives'][0]['rejected']==0 and partial['archives'][0]['rejected']>0
    for old,new in ((clean,partial),(partial,clean)):
        diff=jdi.compare(old,new)
        assert diff=={'added':[],'removed':[],'changed':[],'unknown_roots':[],'unknown_archives':[HOST_FAT]}


def test_skipped_pom_records_in_one_archive_leave_other_archives_comparable():
    old=inv(host_root(jar(FAT,poms=(LOG4J,GUAVA)),jar()))
    new=inv(host_root(jar(FAT,poms=(LOG4J,{**GUAVA,'version':5})),jar(poms=({**LOG4J,'version':'2.17.2'},))))
    diff=jdi.compare(old,new)
    assert diff=={'added':[],'removed':[],'changed':[HOST_LOG4J],'unknown_roots':[],'unknown_archives':[HOST_FAT]}


GOOD=jar('/opt/app/lib.jar',poms=(LOG4J,),sha256=SHA)
HOST_LIB='host:app|/opt/app/lib.jar|org.apache.logging.log4j:log4j-core'


@pytest.mark.parametrize('archives',[
    [jar('/opt/app/lib.jar',poms=(LOG4J,),sha256='not-a-digest')],   # malformed digest
    [jar('/opt/app/lib.jar',poms=(LOG4J,),readable='yes')],           # malformed readable flag
    [jar('/opt/app/elsewhere/../lib.jar',poms=(LOG4J,))],             # hostile path
    [GOOD,GOOD],                                                      # duplicate record
    [GOOD,jar('/opt/srv/lib.jar',poms=(LOG4J,))],                     # out-of-root record beside the real one
])
def test_compare_treats_a_root_with_skipped_archive_records_as_unknown(archives):
    """A skipped archive record may hold packages still installed: unknown, never removed or added (#2666)."""
    clean=inv(host_root(GOOD));partial=inv(host_root(*archives))
    assert clean['roots'][0]['rejected']==0 and partial['roots'][0]['rejected']>0
    for old,new in ((clean,partial),(partial,clean)):
        diff=jdi.compare(old,new)
        assert diff=={'added':[],'removed':[],'changed':[],'unknown_roots':['host:app'],'unknown_archives':[]}


def test_skipped_archive_records_in_one_root_leave_other_roots_comparable():
    other=lambda version:wl_root(jar(poms=({**LOG4J,'version':version},)))
    old=inv(host_root(GOOD),other('2.17.1'))
    new=inv(host_root(GOOD,GOOD),other('2.17.2'))
    diff=jdi.compare(old,new)
    assert diff=={'added':[],'removed':[],'changed':[f'workload:docker:{CID}:app|/opt/app/lib/log4j-core.jar|org.apache.logging.log4j:log4j-core'],
                  'unknown_roots':['host:app'],'unknown_archives':[]}


def test_clean_roots_still_report_real_archive_removal_and_addition():
    old=inv(host_root(GOOD,jar('/opt/app/b.jar',poms=(GUAVA,))));new=inv(host_root(GOOD))
    assert new['roots'][0]['rejected']==0
    assert jdi.compare(old,new)['removed']==['host:app|/opt/app/b.jar|com.google.guava:guava']
    assert jdi.compare(new,old)['added']==['host:app|/opt/app/b.jar|com.google.guava:guava']
    assert jdi.compare(old,old)=={'added':[],'removed':[],'changed':[],'unknown_roots':[],'unknown_archives':[]}


def test_skipped_archive_records_are_counted_per_root():
    out=inv(host_root(GOOD,GOOD,GOOD,jar('/opt/app/c.jar',sha256=7)),wl_root())
    assert {r['key']:r['rejected'] for r in out['roots']}=={'host:app':4,f'workload:docker:{CID}:app':0}
    assert out['rejected']==4
    assert any('/opt/app (host:app) skipped 4 malformed, out-of-root or duplicate archive record(s)' in g for g in out['gaps'])
