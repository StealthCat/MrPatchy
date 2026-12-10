"""Read-only host Python distribution collector bridge action (#2572, part of #336)."""
import os
import time

import pytest

from app import python_dependency_inventory as pdi
from app import transport_capabilities as tc
from target import bridge


def dist_info(env,name,version,installer=None,metadata=None,dirname=None):
    path=env/(dirname or f'{name}-{version}.dist-info');path.mkdir(parents=True)
    (path/'METADATA').write_text(metadata if metadata is not None else f'Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n\nName: ignored-body\n')
    if installer is not None:(path/'INSTALLER').write_text(installer+'\n')
    return path


@pytest.fixture
def roots(tmp_path,monkeypatch):
    lib=tmp_path/'usr-lib';local=tmp_path/'usr-local-lib';lib.mkdir();local.mkdir()
    monkeypatch.setattr(bridge,'PYDEP_ROOTS',(str(lib),str(tmp_path/'absent'),str(local)))
    return lib,local


def collect():
    return bridge.handle({'action':'python-dependencies'})


def env_by_path(report):
    return {env['path']:env for env in report['environments']}


def test_fixed_roots_report_host_environments_for_normalize(roots):
    lib,local=roots
    site=lib/'python3.12'/'site-packages';deb=lib/'python3'/'dist-packages';loc=local/'python3.12'/'dist-packages'
    dist_info(site,'Requests','2.31.0',installer='pip')
    dist_info(deb,'certifi','2024.2.2',installer='debian')
    egg=deb/'six-1.16.0.egg-info';egg.mkdir();(egg/'PKG-INFO').write_text('Metadata-Version: 1.1\nName: six\nVersion: 1.16.0\n')
    loc.mkdir(parents=True)
    (loc/'legacy_tool-0.1.egg-info').write_text('Name: legacy_tool\nVersion: 0.1\n')
    (lib/'python3.12'/'lib-dynload').mkdir()
    (lib/'perl5').mkdir()
    report=collect()
    assert report['version']==1 and isinstance(report['collected_at'],int) and report['truncated'] is False
    envs=env_by_path(report)
    assert set(envs)=={str(site),str(deb),str(loc)}
    assert envs[str(site)]['scope']=='host' and envs[str(site)]['accessible'] is True
    assert envs[str(site)]['distributions']==[{'name':'Requests','version':'2.31.0','format':'dist-info','installer':'pip'}]
    assert envs[str(deb)]['distributions']==[
        {'name':'certifi','version':'2024.2.2','format':'dist-info','installer':'debian'},
        {'name':'six','version':'1.16.0','format':'egg-info'}]
    assert envs[str(loc)]['distributions']==[{'name':'legacy_tool','version':'0.1','format':'egg-info'}]
    normalized=pdi.normalize(report)
    assert normalized['rejected']==0 and normalized['truncated'] is False
    assert {c['purl'] for c in normalized['components']}=={
        'pkg:pypi/requests@2.31.0','pkg:pypi/certifi@2024.2.2','pkg:pypi/six@1.16.0','pkg:pypi/legacy-tool@0.1'}
    assert all(c['scope']=='host' and c['workload'] is None for c in normalized['components'])
    assert next(c for c in normalized['components'] if c['name']=='requests')['installer']=='pip'


def test_only_the_header_name_and_version_are_read(roots):
    lib,_=roots;site=lib/'python3.11'/'site-packages'
    dist_info(site,'pkg','1.0',metadata='Metadata-Version: 2.1\nname:  pkg \nSummary: x\n Name: continuation\nVERSION: 1.0\nVersion: 9.9\n\nVersion: 2.0\n')
    (site/'pkg-1.0.dist-info'/'RECORD').write_text('secret,sha256=x,1\n')
    env=env_by_path(collect())[str(site)]
    assert env['distributions']==[{'name':'pkg','version':'1.0','format':'dist-info'}]


def test_malformed_and_unreadable_metadata_is_passed_on_for_normalize_to_count(roots):
    lib,_=roots;site=lib/'python3.12'/'site-packages'
    dist_info(site,'noversion','1',metadata='Name: noversion\n')
    dist_info(site,'bad name','1',dirname='bad-1.dist-info')
    (site/'missing-1.dist-info').mkdir()
    dist_info(site,'body','1',metadata='Summary: x\n\nName: body\nVersion: 1\n')
    dist_info(site,'binary','1',metadata='Name: caf\xe9\nVersion: 1\n')
    dist_info(site,'ok','1')
    report=collect();env=env_by_path(report)[str(site)]
    assert len(env['distributions'])==6
    assert {'name':None,'version':None,'format':'dist-info'} in env['distributions']
    normalized=pdi.normalize(report)
    assert [c['name'] for c in normalized['components']]==['ok'] and normalized['rejected']==5


def test_oversized_metadata_is_bounded(roots,monkeypatch):
    lib,_=roots;site=lib/'python3.12'/'site-packages'
    monkeypatch.setattr(bridge,'PYDEP_METADATA_BYTES',64)
    dist_info(site,'late','1',metadata='Metadata-Version: 2.1\nSummary: '+'x'*200+'\nName: late\nVersion: 1\n')
    dist_info(site,'early','1')
    reads=[]
    real=bridge._pydep_read
    monkeypatch.setattr(bridge,'_pydep_read',lambda fd,name,limit:reads.append(limit) or real(fd,name,limit))
    env=env_by_path(collect())[str(site)]
    assert max(reads)==64
    assert {'name':None,'version':None,'format':'dist-info'} in env['distributions']
    assert {'name':'early','version':'1','format':'dist-info'} in env['distributions']


def test_symlinks_are_never_followed(roots,tmp_path):
    lib,local=roots
    outside=tmp_path/'outside';dist_info(outside,'evil','6.6.6')
    (outside/'METADATA').write_text('Name: linked\nVersion: 1\n')
    site=lib/'python3.12'/'site-packages';site.mkdir(parents=True)
    os.symlink(outside/'evil-6.6.6.dist-info',site/'evil-6.6.6.dist-info')
    linked=site/'linked-1.dist-info';linked.mkdir();os.symlink(outside/'METADATA',linked/'METADATA')
    os.symlink(outside,site/'linked-2.egg-info')
    # A symlinked environment is reported as not accessible; a symlinked interpreter dir is skipped.
    (lib/'python3.11').mkdir();os.symlink(outside,lib/'python3.11'/'site-packages')
    os.symlink(lib/'python3.12',local/'python3.12')
    report=collect();envs=env_by_path(report)
    assert set(envs)=={str(site),str(lib/'python3.11'/'site-packages')}
    assert envs[str(lib/'python3.11'/'site-packages')]=={'id':envs[str(lib/'python3.11'/'site-packages')]['id'],
        'scope':'host','path':str(lib/'python3.11'/'site-packages'),'accessible':False,'reason':'symlink'}
    assert envs[str(site)]['distributions']==[{'name':None,'version':None,'format':'dist-info'}]
    assert 'evil' not in repr(report)


def test_symlinked_root_is_not_followed(tmp_path,monkeypatch):
    real=tmp_path/'real';dist_info(real/'python3.12'/'site-packages','x','1')
    os.symlink(real,tmp_path/'lib64')
    monkeypatch.setattr(bridge,'PYDEP_ROOTS',(str(tmp_path/'lib64'),))
    assert collect()['environments']==[]


@pytest.mark.skipif(os.geteuid()==0,reason='root bypasses directory permissions')
def test_unreadable_environment_is_an_explicit_gap(roots):
    lib,_=roots;site=lib/'python3.12'/'site-packages';dist_info(site,'x','1')
    site.chmod(0)
    try:report=collect()
    finally:site.chmod(0o755)
    env=env_by_path(report)[str(site)]
    assert env['accessible'] is False and env['reason']=='unreadable' and 'distributions' not in env
    assert any('was not accessible' in gap for gap in pdi.normalize(report)['gaps'])


def test_unreadable_environment_via_open_failure(roots,monkeypatch):
    lib,_=roots;site=lib/'python3.12'/'site-packages';dist_info(site,'x','1')
    real_scandir=os.scandir
    def deny(path='.'):
        if isinstance(path,int):raise PermissionError('denied')
        return real_scandir(path)
    monkeypatch.setattr(bridge.os,'scandir',deny)
    env=env_by_path(collect())[str(site)]
    assert env['accessible'] is False and env['reason']=='unreadable' and 'distributions' not in env


def test_unreadable_root_beside_a_readable_environment_survives_normalize(roots,monkeypatch):
    # #2575: the unreadable-root gap must reach the normalized inventory, and an
    # absent root (roots fixture includes one) must still be left out.
    lib,local=roots;site=local/'python3.12'/'dist-packages';dist_info(site,'x','1')
    real_scandir=os.scandir
    def deny(path='.'):
        if path==str(lib):raise PermissionError('denied')
        return real_scandir(path)
    monkeypatch.setattr(bridge.os,'scandir',deny)
    report=collect()
    assert report['unreadable_roots']==[str(lib)]
    assert report['environments'][0]=={'id':str(lib).strip('/').replace('/','-'),'scope':'host','path':str(lib),
                                       'accessible':False,'reason':'unreadable'}
    normalized=pdi.normalize(report)
    assert [c['name'] for c in normalized['components']]==['x'] and normalized['rejected']==0
    assert any(gap.startswith(str(lib)+' ') and 'was not accessible' in gap for gap in normalized['gaps'])
    assert not any('absent' in gap for gap in normalized['gaps'])
    assert {env['path'] for env in normalized['environments']}=={str(lib),str(site)}


def test_root_entry_bound_is_a_normalized_gap(roots,monkeypatch):
    lib,_=roots
    monkeypatch.setattr(bridge,'PYDEP_MAX_ROOT_ENTRIES',1)
    for name in ('a','b'):(lib/name).mkdir()
    report=collect()
    assert report['environments'][0]['path']==str(lib) and report['environments'][0]['reason']=='entry_limit'
    assert any(gap.startswith(str(lib)+' ') for gap in pdi.normalize(report)['gaps'])


def test_distribution_bound_lets_normalize_report_truncation(roots,monkeypatch):
    lib,_=roots;site=lib/'python3.12'/'site-packages'
    monkeypatch.setattr(bridge,'PYDEP_MAX_DISTRIBUTIONS',3)
    monkeypatch.setattr(pdi,'MAX_DISTRIBUTIONS',3)
    for index in range(6):dist_info(site,f'p{index}','1')
    report=collect();env=env_by_path(report)[str(site)]
    assert len(env['distributions'])==4
    normalized=pdi.normalize(report)
    assert normalized['truncated'] is True and normalized['environments'][0]['truncated'] is True


def test_entry_bound_fails_closed(roots,monkeypatch):
    lib,_=roots;site=lib/'python3.12'/'site-packages'
    monkeypatch.setattr(bridge,'PYDEP_MAX_ENV_ENTRIES',2)
    for index in range(3):(site/f'module{index}').mkdir(parents=True)
    env=env_by_path(collect())[str(site)]
    assert env['accessible'] is False and env['reason']=='entry_limit' and 'distributions' not in env


def test_environment_bound_sets_truncated(roots,monkeypatch):
    lib,_=roots
    monkeypatch.setattr(bridge,'PYDEP_MAX_ENVIRONMENTS',2)
    for minor in (10,11,12):(lib/f'python3.{minor}'/'site-packages').mkdir(parents=True)
    report=collect()
    assert report['truncated'] is True and len(report['environments'])==3
    assert report['environments'][2]['reason']=='environment_limit' and report['environments'][2]['accessible'] is False
    assert [env['accessible'] for env in report['environments'][:2]]==[True,True]


def test_more_than_the_contract_environment_bound_stays_truncated_after_normalize(roots):
    # #2575: a collector that crops to exactly the bound would hide the limit from normalize.
    lib,local=roots
    for minor in range(40):
        (lib/f'python3.{minor}'/'site-packages').mkdir(parents=True)
        (local/f'python3.{minor}'/'dist-packages').mkdir(parents=True)
    report=collect()
    assert len(report['environments'])==pdi.MAX_ENVIRONMENTS+1 and report['truncated'] is True
    normalized=pdi.normalize(report)
    assert normalized['truncated'] is True and len(normalized['environments'])==pdi.MAX_ENVIRONMENTS
    assert any(f'More than {pdi.MAX_ENVIRONMENTS} environments' in gap for gap in normalized['gaps'])


def test_unreadable_roots_count_toward_the_environment_bound(roots,monkeypatch):
    lib,local=roots
    monkeypatch.setattr(bridge,'PYDEP_MAX_ENVIRONMENTS',2)
    monkeypatch.setattr(pdi,'MAX_ENVIRONMENTS',2)
    for minor in (11,12):(local/f'python3.{minor}'/'dist-packages').mkdir(parents=True)
    real_scandir=os.scandir
    def deny(path='.'):
        if path==str(lib):raise PermissionError('denied')
        return real_scandir(path)
    monkeypatch.setattr(bridge.os,'scandir',deny)
    report=collect()
    assert [env.get('reason') for env in report['environments']]==['unreadable',None,'environment_limit']
    normalized=pdi.normalize(report)
    assert normalized['truncated'] is True and any(gap.startswith(str(lib)+' ') for gap in normalized['gaps'])


class Clock:
    """Monotonic clock that jumps past the collection deadline once ``expire()`` is called."""

    def __init__(self,monkeypatch):
        self.start=time.monotonic();self.expired=False
        monkeypatch.setattr(bridge.time,'monotonic',lambda:self.start+(1000 if self.expired else 0))
        monkeypatch.setattr(bridge,'PYDEP_SECONDS',10)

    def expire(self):self.expired=True


def test_spent_budget_reports_every_root_as_a_time_budget_gap(roots,monkeypatch):
    # #2573 review: discovery itself shares the deadline. Unvisited roots, including
    # one that may be absent, are reported as unknown rather than dropped.
    lib,local=roots
    for minor in (11,12):dist_info(lib/f'python3.{minor}'/'site-packages','x','1')
    monkeypatch.setattr(bridge,'PYDEP_SECONDS',-1)
    report=collect()
    assert {env['path']:env['reason'] for env in report['environments']}=={p:'time_budget' for p in bridge.PYDEP_ROOTS}
    assert all(env['accessible'] is False and 'distributions' not in env for env in report['environments'])
    normalized=pdi.normalize(report)
    assert normalized['components']==[] and sum('was not accessible' in gap for gap in normalized['gaps'])==3


def test_deadline_while_listing_a_root_stops_discovery(roots,monkeypatch):
    lib,local=roots
    dist_info(lib/'python3.12'/'site-packages','x','1');dist_info(local/'python3.12'/'dist-packages','y','1')
    clock=Clock(monkeypatch);real_scandir=os.scandir
    def scandir(path='.'):
        if path==str(lib):clock.expire()
        return real_scandir(path)
    monkeypatch.setattr(bridge.os,'scandir',scandir)
    report=collect()
    assert {env['path']:env['reason'] for env in report['environments']}=={
        str(lib):'time_budget',bridge.PYDEP_ROOTS[1]:'time_budget',str(local):'time_budget'}
    assert set(report['unreadable_roots'])=={str(lib),bridge.PYDEP_ROOTS[1],str(local)}


def test_deadline_between_interpreter_directories_reports_the_rest(roots,monkeypatch):
    lib,local=roots
    for minor in (11,12):dist_info(lib/f'python3.{minor}'/'site-packages','x','1')
    dist_info(local/'python3.12'/'dist-packages','y','1')
    clock=Clock(monkeypatch);real_lstat=os.lstat
    def lstat(path,*args,**kwargs):
        if str(path)==str(lib/'python3.11'/'site-packages'):clock.expire()
        return real_lstat(path,*args,**kwargs)
    monkeypatch.setattr(bridge.os,'lstat',lstat)
    envs={env['path']:env.get('reason') for env in collect()['environments']}
    assert envs=={str(lib/'python3.11'/'site-packages'):'time_budget',str(lib/'python3.12'):'time_budget',
                  bridge.PYDEP_ROOTS[1]:'time_budget',str(local):'time_budget'}


def test_deadline_inside_a_listing_drops_the_partial_environment(roots,monkeypatch):
    lib,_=roots;site=lib/'python3.12'/'site-packages'
    for index in range(3):dist_info(site,f'p{index}','1')
    clock=Clock(monkeypatch);real_scandir=os.scandir
    def scandir(path='.'):
        if isinstance(path,int):clock.expire()
        return real_scandir(path)
    monkeypatch.setattr(bridge.os,'scandir',scandir)
    report=collect();env=env_by_path(report)[str(site)]
    assert env['accessible'] is False and env['reason']=='time_budget' and 'distributions' not in env


def test_no_python_roots_is_an_empty_report_with_a_gap(tmp_path,monkeypatch):
    monkeypatch.setattr(bridge,'PYDEP_ROOTS',(str(tmp_path/'none'),))
    report=collect()
    assert report['environments']==[] and report['unreadable_roots']==[]
    assert any('No Python environment was reported' in gap for gap in pdi.normalize(report)['gaps'])


def test_environment_ids_and_paths_satisfy_the_contract(roots):
    lib,_=roots;dist_info(lib/'python3.12'/'site-packages','x','1')
    env=collect()['environments'][0]
    assert pdi.ENV_ID.fullmatch(env['id']) and pdi._path(env['path'])==env['path']


@pytest.mark.parametrize('extra',[{'path':'/srv/venv'},{'roots':['/']},{'scope':'workload'}])
def test_arguments_are_rejected(extra):
    with pytest.raises(ValueError,match='accepts no arguments'):
        bridge.handle({'action':'python-dependencies',**extra})


def test_nothing_is_executed_or_imported(roots,monkeypatch):
    lib,_=roots;dist_info(lib/'python3.12'/'site-packages','x','1')
    def forbid(*args,**kwargs):raise AssertionError('no subprocess')
    monkeypatch.setattr(bridge,'bounded',forbid);monkeypatch.setattr(bridge.subprocess,'run',forbid)
    monkeypatch.setattr(bridge.subprocess,'Popen',forbid)
    monkeypatch.setattr(bridge,'managed',forbid)
    assert collect()['environments'][0]['accessible'] is True


def test_bounds_match_the_controller_contract_and_catalog():
    assert bridge.PYDEP_MAX_ENVIRONMENTS==pdi.MAX_ENVIRONMENTS
    assert bridge.PYDEP_MAX_DISTRIBUTIONS==pdi.MAX_DISTRIBUTIONS
    entry=tc.CAPABILITIES['python-dependencies']
    assert entry.category=='inventory' and entry.mutates_host is False
    assert tc.is_supported('ssh','python-dependencies')==(True,'supported')
    assert tc.is_supported('azure_run_command','python-dependencies')==(False,'adapter_not_implemented')


def test_sibling_alias_is_the_same_environment_but_other_links_are_gaps(roots,tmp_path):
    lib,local=roots
    real=local/'python3.13'/'dist-packages';dist_info(real,'x','1')
    os.symlink('dist-packages',local/'python3.13'/'site-packages')
    # A link to a sibling that is itself missing, or to an absolute path, stays a reported gap.
    (lib/'python3.12').mkdir();os.symlink('dist-packages',lib/'python3.12'/'site-packages')
    (lib/'python3.11').mkdir();os.symlink(str(real),lib/'python3.11'/'site-packages')
    (lib/'python3.10').mkdir();(lib/'python3.10'/'site-packages').write_text('not a directory')
    envs=env_by_path(collect())
    assert set(envs)=={str(real),str(lib/'python3.12'/'site-packages'),str(lib/'python3.11'/'site-packages'),
                       str(lib/'python3.10'/'site-packages')}
    assert envs[str(real)]['accessible'] is True
    assert envs[str(lib/'python3.12'/'site-packages')]['reason']=='symlink'
    assert envs[str(lib/'python3.11'/'site-packages')]['reason']=='symlink'
    assert envs[str(lib/'python3.10'/'site-packages')]['reason']=='not_directory'


def test_more_than_the_bound_of_inaccessible_paths_is_capped_and_truncated(roots,monkeypatch):
    # #2575 review: inaccessible entries alone must respect the combined bound.
    lib,_=roots
    for minor in range(80):(lib/f'python3.{minor}').mkdir()
    real_lstat=os.lstat
    def deny(path,*args,**kwargs):
        if str(path).endswith(('/site-packages','/dist-packages')):raise PermissionError('denied')
        return real_lstat(path,*args,**kwargs)
    monkeypatch.setattr(bridge.os,'lstat',deny)
    report=collect()
    assert report['truncated'] is True
    assert len(report['environments'])==pdi.MAX_ENVIRONMENTS+1
    assert len(report['unreadable_roots'])==pdi.MAX_ENVIRONMENTS
    assert [env['reason'] for env in report['environments']]==['unreadable']*pdi.MAX_ENVIRONMENTS+['environment_limit']
    assert all(env['accessible'] is False for env in report['environments'])
    normalized=pdi.normalize(report)
    assert normalized['truncated'] is True and len(normalized['environments'])==pdi.MAX_ENVIRONMENTS
    assert normalized['components']==[]
