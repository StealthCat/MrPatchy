"""Scoring idle fleets must use bounded SQL round trips, without changing eligibility."""
import hashlib
import json
import time
import pytest
from sqlalchemy import event,select
from app import ai,ai_policy,ai_runs,scoring_queue_status,update_scores
from app.db import Session,Host,Package,Setting,engine
from app.security import seal


def seed(count,state='complete',completed=None,host_count=2):
    now=time.time()
    with Session() as s:
        hosts=[Host(id='bulk-'+str(i),name='Fixture',address='192.0.2.1',fingerprint='',inventory={'os':'ID=debian\nVERSION_ID=12'}) for i in range(host_count)]
        s.add_all(hosts)
        s.merge(Setting(key='config',value={'ai_enabled':True,'ai_updates_enabled':True,'ai_model':'fixture','ai_control_mode':'unthrottled'}))
        s.merge(Setting(key='openai_key',value={'encrypted':seal('fixture-key')}))
        packages=[Package(id=hosts[i%host_count].id+':pkg'+str(i//host_count).zfill(4),host_id=hosts[i%host_count].id,name='pkg'+str(i//host_count).zfill(4),installed='1',candidate='2',available_since=now-10000+i) for i in range(count)]
        s.add_all(packages);s.flush()
        for i,p in enumerate(packages):
            if completed is not None and i>=completed:continue
            s.add(update_scores.UpdateScore(id=update_scores.identity(hosts[i%host_count],p),host_id=p.host_id,name=p.name,installed='1',candidate='2',state=state,score=50 if state=='complete' else None,attempted=now-7000,next_at=now+600 if state=='deferred' else 0))
        s.commit()
        return [p.id for p in packages]


def measure(monkeypatch):
    statements=[]
    def observe(conn,cursor,statement,parameters,context,executemany):
        if statement.lstrip().upper().startswith('SELECT'):statements.append(statement)
    monkeypatch.setattr(ai,'request',lambda *a,**k:pytest.fail('Completed/deferred fleet must not call provider'))
    event.listen(engine,'before_cursor_execute',observe)
    started=time.perf_counter()
    try:update_scores.run_one()
    finally:event.remove(engine,'before_cursor_execute',observe)
    return len(statements),time.perf_counter()-started


def capture_assessments(monkeypatch):
    sent=[]
    def assess(payload,key):
        batch=json.loads(payload['input']);sent.extend(batch)
        return {'assessments':[{'id':r['id'],'score':50,'confidence':'low','explanation':'Fixture','limitations':'No advisory verification'} for r in batch]}
    monkeypatch.setattr(ai,'request',assess)
    return sent


def test_candidate_host_reads_only_load_scoring_inputs(admin):
    expected_order=seed(450,completed=0)
    with Session() as s:
        host=s.get(Host,'bulk-1')
        host.inventory={'package_manager':'rpm','os':'ID=almalinux\nVERSION_ID=9',
            'rpm_packages':[{'name':'pkg0000','arch':'x86_64','evr':'0:1-1'}],
            'files':{'/etc/yum.repos.d/example.repo':'[example]\n'}}
        package=s.get(Package,'bulk-1:pkg0000')
        package.name='pkg0000:x86_64'
        package.id='bulk-1:'+package.name
        expected_order[1]=package.id
        s.commit()

    host_selects=[]
    def observe(conn,cursor,statement,parameters,context,executemany):
        if statement.startswith('SELECT hosts.'):
            host_selects.append((statement.partition('\n')[0].strip(), parameters))

    with Session() as s:
        event.listen(engine,'before_cursor_execute',observe)
        try:
            candidates=list(update_scores.scoring_candidates(s))
        finally:
            event.remove(engine,'before_cursor_execute',observe)
        assert len(host_selects) == 1
        query, bindings = host_selects[0]
        assert 'JSON_EXTRACT' in query.upper()
        assert 'hosts.id, hosts.inventory,' not in query
        assert all(field in str(bindings) for field in ('os', 'package_manager', 'rpm_packages'))
        assert [package.id for package,*_ in candidates]==expected_order
        full_hosts={host.id:host for host in s.scalars(select(Host))}
        for package,host,key,score,deferred,run_live in candidates:
            full_host=full_hosts[package.host_id]
            assert host.context == ({
                'distribution': {'ID': 'almalinux', 'VERSION_ID': '9'}, 'package_manager': 'rpm',
            } if host.id == 'bulk-1' else {
                'distribution': {'ID': 'debian', 'VERSION_ID': '12'}, 'package_manager': 'apt',
            })
            assert update_scores.evidence(host,package)==update_scores.evidence(full_host,package)
            assert key==update_scores.identity(full_host,package)
            assert score is None and not deferred and not run_live
        rpm_package,rpm_host,*_=candidates[1]
        assert update_scores.evidence(rpm_host,rpm_package)['installed']==['0:1-1']


def test_candidate_host_projection_preserves_inventory_defaults_and_nulls(admin):
    seed(3, completed=0, host_count=3)
    inventories = [{}, {'os': None, 'package_manager': None}, {'package_manager': 'rpm'}]
    with Session() as session:
        for index, inventory in enumerate(inventories):
            session.get(Host, f'bulk-{index}').inventory = inventory
        session.commit()
    with Session() as session:
        actual = list(update_scores.scoring_candidates(session))
        assert len(actual) == len(inventories)
        for package, projected, identity, _, _, _ in actual:
            original = session.get(Host, package.host_id)
            assert update_scores.evidence(projected, package) == update_scores.evidence(original, package)
            assert identity == update_scores.identity(original, package)


def test_scoring_memo_survives_unrelated_inventory_refresh(admin, monkeypatch):
    seed(2, completed=0)
    with Session() as session:
        rpm_host = session.get(Host, 'bulk-1')
        rpm_host.inventory = {
            'package_manager': 'rpm',
            'os': 'ID=almalinux\nVERSION_ID=9',
            'rpm_packages': [{'name': 'pkg0000', 'arch': 'x86_64', 'evr': '0:1-1', 'held': False}],
            'files': {'/etc/yum.repos.d/example.repo': '[example]\n'},
            'collected': 1,
        }
        rpm_package = session.get(Package, 'bulk-1:pkg0000')
        rpm_package.name = 'pkg0000:x86_64'
        rpm_package.id = 'bulk-1:' + rpm_package.name
        for package in session.scalars(select(Package)):
            host = session.get(Host, package.host_id)
            session.add(update_scores.UpdateScore(
                id=update_scores.identity(host, package), host_id=host.id,
                name=package.name, installed=package.installed,
                candidate=package.candidate, state='complete', score=50,
            ))
        session.commit()

    def candidates():
        with Session() as session:
            return {host.id: (key, score.state if score else None)
                    for _, host, key, score, _, _ in update_scores.scoring_candidates(session)}

    monkeypatch.setattr(update_scores, '_MEMO', {})
    original = candidates()
    assert set(original) == {'bulk-0', 'bulk-1'}
    assert all(state == 'complete' for _, state in original.values())
    memo = update_scores._MEMO.copy()
    with Session() as session:
        rpm_host = session.get(Host, 'bulk-1')
        rpm_host.inventory = {
            **rpm_host.inventory,
            'files': {'/etc/yum.repos.d/example.repo': '[example]\n# refreshed\n'},
            'os': rpm_host.inventory['os'] + '\nUNUSED_FIELD=ignored',
            'rpm_packages': [{**rpm_host.inventory['rpm_packages'][0], 'held': True}],
            'collected': 2,
        }
        apt_host = session.get(Host, 'bulk-0')
        apt_host.inventory = {**apt_host.inventory, 'status': 'unrelated dpkg data', 'collected': 2}
        session.commit()

    with monkeypatch.context() as patch:
        def unexpected(*args):
            pytest.fail('Unrelated inventory changes must reuse the warm scoring memo')

        patch.setattr(update_scores, 'identity', unexpected)
        patch.setattr(update_scores, 'version_index', unexpected)
        assert candidates() == original
        assert all(update_scores._MEMO[host_id] is entry for host_id, entry in memo.items())

    for changes in (
        {'rpm_packages': [{'name': 'different', 'arch': 'x86_64', 'evr': '0:1-1'}]},
        {'rpm_packages': [{'name': 'pkg0000', 'arch': 'aarch64', 'evr': '0:1-1'}]},
        {'rpm_packages': [{'name': 'pkg0000', 'arch': 'x86_64', 'evr': '0:1-2'}]},
        {'os': 'ID=almalinux\nVERSION_ID=10'},
        {'package_manager': 'apt'},
    ):
        with Session() as session:
            host = session.get(Host, 'bulk-1')
            before = host.inventory
            host.inventory = {**before, **changes}
            expected = update_scores.identity(host, session.get(Package, 'bulk-1:pkg0000:x86_64'))
            session.commit()
        current = candidates()
        assert expected != original['bulk-1'][0]
        assert current == {**original, 'bulk-1': (expected, None)}
        with Session() as session:
            session.get(Host, 'bulk-1').inventory = before
            session.commit()
        assert candidates() == original

    rpm_memo = update_scores._MEMO['bulk-1']
    with Session() as session:
        package = session.get(Package, 'bulk-1:pkg0000:x86_64')
        package.held = True
        expected = update_scores.identity(session.get(Host, 'bulk-1'), package)
        session.commit()
    assert expected != original['bulk-1'][0]
    assert candidates() == {**original, 'bulk-1': (expected, None)}
    assert update_scores._MEMO['bulk-1'] is rpm_memo


def test_scoring_memo_retains_warm_hosts_above_capacity(admin, monkeypatch):
    seed(402)
    monkeypatch.setattr(update_scores, '_MEMO', {})
    monkeypatch.setattr(update_scores, '_MEMO_HOSTS', 1)
    original_index = update_scores.version_index
    builds = 0

    def version_index(inventory):
        nonlocal builds
        builds += 1
        return original_index(inventory)

    monkeypatch.setattr(update_scores, 'version_index', version_index)

    def candidates():
        with Session() as session:
            rows = list(update_scores.scoring_candidates(session))
            assert all(score and score.state == 'complete' for _, _, _, score, _, _ in rows)
            return {package.id: key for package, _, key, _, _, _ in rows}

    original = candidates()
    assert len(original) == 402
    builds = 0
    assert candidates() == original
    assert builds == 1
    assert set(update_scores._MEMO) == {'bulk-0'}
    warm = update_scores._MEMO['bulk-0']

    with Session() as session:
        for package in session.scalars(select(Package).where(Package.host_id == 'bulk-1')):
            package.available_since = 1
        session.commit()
        # The first chunk contains only the overflow host. Closing the iterator
        # here must not drop the retained host that is still eligible.
        partial = update_scores.scoring_candidates(session)
        assert next(partial)[1].id == 'bulk-1'
        partial.close()
    assert update_scores._MEMO['bulk-0'] is warm

    with Session() as session:
        session.get(Host, 'bulk-0').enabled = False
        session.commit()
    remaining = {package_id: key for package_id, key in original.items()
                 if package_id.startswith('bulk-1:')}
    assert candidates() == remaining
    assert not update_scores._MEMO

    builds = 0
    assert candidates() == remaining
    assert set(update_scores._MEMO) == {'bulk-1'}
    assert builds == 1
    assert candidates() == remaining
    assert builds == 1


@pytest.mark.parametrize('count',[100,1000])
@pytest.mark.parametrize('state',['complete','deferred'])
def test_idle_fleet_selects_scale_by_chunks_not_packages(admin,monkeypatch,count,state):
    seed(count,state)
    queries,elapsed=measure(monkeypatch)
    print(f'{count} {state} candidates: {queries} SELECTs, {elapsed:.4f}s')
    assert queries<=12+4*((count+199)//200),f'{queries} SELECTs for {count} idle candidates'
    with Session() as s:
        rows=list(s.scalars(select(update_scores.UpdateScore)))
        assert len(rows)==count and all(r.state==state for r in rows)
        assert not list(s.scalars(select(ai_runs.AIRun)))


def test_complete_current_scores_still_supersede_changed_deferred_history(admin,monkeypatch):
    seed(450)
    with Session() as s:
        current=list(s.scalars(select(update_scores.UpdateScore)))
        for row in current:
            s.add(update_scores.UpdateScore(id=hashlib.sha256(('stale'+row.id).encode()).hexdigest(),host_id=row.host_id,name=row.name,installed='0',candidate='1',state='deferred',next_at=time.time()+10000))
        s.commit()
    queries,_=measure(monkeypatch)
    assert queries<30
    with Session() as s:
        rows=list(s.scalars(select(update_scores.UpdateScore)))
        assert sum(r.state=='complete' for r in rows)==450
        assert sum(r.state=='superseded' and r.next_at==0 for r in rows)==450


@pytest.mark.parametrize('state', ['complete', 'deferred'])
def test_scoring_candidate_page_reads_exact_and_deferred_together(admin, state):
    package_ids = seed(450, state)
    score_reads = []

    def observe(conn, cursor, statement, parameters, context, executemany):
        if statement.startswith('SELECT update_scores.'):
            score_reads.append(statement)

    with Session() as session:
        event.listen(engine, 'before_cursor_execute', observe)
        try:
            candidates = list(update_scores.scoring_candidates(session))
        finally:
            event.remove(engine, 'before_cursor_execute', observe)

        assert len(score_reads) == 3
        fields = ('id', 'host_id', 'name', 'state', 'attempted', 'next_at', 'configuration')
        projection = 'SELECT ' + ', '.join('update_scores.' + field for field in fields)
        for statement in score_reads:
            first, second = statement.split(' UNION ALL ')
            for branch in (first, second):
                assert branch.partition(' AS scope_match')[0].rsplit(', ', 1)[0] == projection

        assert [package.id for package, *_ in candidates] == package_ids
        for _, _, key, row, deferred, _ in candidates:
            assert row.id == key and row.state == state
            if state == 'deferred':
                assert deferred == [row]
            else:
                assert not deferred

def test_scoring_and_queue_status_omit_unused_package_columns_across_pages(admin):
    expected_order = seed(450)
    with Session() as session:
        full_hosts = {host.id: host for host in session.scalars(select(Host))}
        keys = {package.id: update_scores.identity(full_hosts[package.host_id], package)
                for package in session.scalars(select(Package))}

    package_reads = []

    def observe(conn, cursor, statement, parameters, context, executemany):
        if statement.lstrip().lower().startswith('select packages.'):
            package_reads.append(statement.partition('\n')[0].strip().lower())

    event.listen(engine, 'before_cursor_execute', observe)
    try:
        with Session() as session:
            candidate_order = [(package.id, key)
                               for package, _, key, _, _, _ in update_scores.scoring_candidates(session)]
        with Session() as session:
            status_order = [(package.id, key)
                            for package, key in scoring_queue_status._current_candidates(session)]
    finally:
        event.remove(engine, 'before_cursor_execute', observe)

    assert candidate_order == status_order == [(identifier, keys[identifier]) for identifier in expected_order]
    columns = ('id', 'host_id', 'name', 'installed', 'candidate', 'priority',
               'priority_manual', 'available_since', 'held', 'dpkg_state')
    expected_columns = sorted('packages.' + field for field in columns)
    selected_columns = [sorted(read.removeprefix('select ').split(', ')) for read in package_reads]
    assert selected_columns == [expected_columns] * 8


@pytest.mark.parametrize('count,completed',[(513,505),(1000,0)])
def test_new_candidates_after_multiple_completed_chunks_keep_oldest_order_and_batch_limit(admin,monkeypatch,count,completed):
    ids=seed(count,completed=completed);sent=capture_assessments(monkeypatch)
    update_scores.run_one()
    with Session() as s:
        expected=[update_scores.identity(s.get(Host,s.get(Package,p).host_id),s.get(Package,p)) for p in ids[completed:completed+5]]
        assert [r['id'] for r in sent]==expected
        assert all(s.get(update_scores.UpdateScore,identifier).state=='complete' for identifier in expected)
        last=s.get(Package,ids[-1])
        assert s.get(update_scores.UpdateScore,update_scores.identity(s.get(Host,last.host_id),last)) is None


def test_due_deferred_items_across_chunk_boundaries_are_not_starved(admin,monkeypatch):
    ids=seed(513,'deferred');due=[199,200,399,400,512];expected=[]
    with Session() as s:
        for i in due:
            p=s.get(Package,ids[i]);key=update_scores.identity(s.get(Host,p.host_id),p)
            expected.append(key);s.get(update_scores.UpdateScore,key).next_at=time.time()-1
        s.commit()
    sent=capture_assessments(monkeypatch);update_scores.run_one()
    assert [row['id'] for row in sent]==expected
    with Session() as s:
        assert sum(row.state=='deferred' for row in s.scalars(select(update_scores.UpdateScore)))==508


@pytest.mark.parametrize('outcome', ['complete', 'superseded', 'deferred', 'error', 'blocked'])
def test_scoring_batch_links_and_persists_outcomes_with_bounded_reads(admin, monkeypatch, outcome):
    seed(5, completed=0)
    if outcome in ('complete', 'superseded'):
        capture_assessments(monkeypatch)
        if outcome == 'superseded':
            assess = ai.request

            def replace_candidates(*args, **kwargs):
                with Session() as session:
                    for package in session.scalars(select(Package)):
                        package.candidate = '3'
                    session.commit()
                return assess(*args, **kwargs)

            monkeypatch.setattr(ai, 'request', replace_candidates)
    else:
        def reject(*args, **kwargs):
            if outcome == 'deferred':
                raise ai.AIError('Fixture wait', policy_wait=True, retry_after=600)
            if outcome == 'error':  # transient without a retry delay keeps the hourly error retry
                raise ai.AIError('Fixture provider error', transient=True)
            raise ai.AIError('Fixture provider error')  # non-transient: blocked until model/key change

        monkeypatch.setattr(ai, 'request', reject)

    provider = ai.request
    linked_at_request = []

    def check_committed_link(payload, key):
        assert payload['model'] == 'fixture'
        assert key == 'fixture-key'
        ids = {item['id'] for item in json.loads(payload['input'])}
        with Session() as session:
            run = session.scalars(select(ai_runs.AIRun)).one()
            scores = session.scalars(select(update_scores.UpdateScore)).all()
            linked_at_request.append((run.state, {row.id for row in scores} == ids,
                                      {row.run_id for row in scores} == {run.id},
                                      {row.state for row in scores} == {'running'}))
        return provider(payload, key)

    monkeypatch.setattr(ai, 'request', check_committed_link)
    setting_reads = []
    score_reads = []
    link_updates = []

    def observe(conn, cursor, statement, parameters, context, executemany):
        query = statement.lower()
        if query.startswith('select settings.') and 'settings.value' in query:
            keys = set(parameters.values() if isinstance(parameters, dict) else parameters)
            if keys.intersection({'config', 'openai_key'}):
                setting_reads.append(keys)
        if 'from update_scores' in query and 'where update_scores.id ' in query:
            score_reads.append(query)
        if query.startswith('update update_scores set ') and 'run_id=' in query:
            link_updates.append((query, executemany))

    event.listen(engine, 'before_cursor_execute', observe)
    try:
        update_scores.run_one()
    finally:
        event.remove(engine, 'before_cursor_execute', observe)

    with Session() as session:
        run = session.scalars(select(ai_runs.AIRun)).one()
        rows = session.scalars(select(update_scores.UpdateScore)).all()
        assert run.state == {'superseded': 'complete', 'blocked': 'error'}.get(outcome, outcome)
        assert len(rows) == 5
        assert {row.run_id for row in rows} == {run.id}
        assert {row.state for row in rows} == {outcome}
        assert {row.score for row in rows} == ({50} if outcome == 'complete' else {None})
        assert all((row.next_at > time.time()) == (outcome == 'deferred') for row in rows)

    assert linked_at_request == [('running', True, True, True)]
    # Admission reads the pair together. Provider policy still reloads configuration.
    # Confirm the admitted model against current settings before publishing the run.
    assert setting_reads == [{'config', 'openai_key'}, {'config'}, {'config'}]
    # Read exact scores for candidate admission, plus evidence revalidation when a
    # result is persisted. Error outcomes are one attempt-fenced write (#2214).
    assert len(score_reads) == (2 if outcome in ('complete', 'superseded') else 1)
    assert all('where update_scores.id in (' in query for query in score_reads)
    [(link_update, executemany)] = link_updates
    assert not executemany and 'where update_scores.id in (' in link_update and 'state=' in link_update


@pytest.mark.parametrize('missing_key', ['config', 'openai_key'])
def test_scoring_without_settings_or_saved_key_does_not_start_a_run(admin, monkeypatch, missing_key):
    seed(1, completed=0)
    with Session() as session:
        session.delete(session.get(Setting, missing_key))
        session.commit()
    monkeypatch.setattr(ai, 'request', lambda *_: pytest.fail('Unconfigured worker called the provider'))

    update_scores.run_one()

    with Session() as session:
        assert session.scalars(select(ai_runs.AIRun)).first() is None
        assert session.scalars(select(update_scores.UpdateScore)).first() is None


def test_partial_scoring_run_link_rolls_back_before_provider(admin, monkeypatch):
    seed(5, completed=0)
    monkeypatch.setattr(ai, 'request', lambda *_: pytest.fail('Partially linked batch called provider'))

    def omit_score(conn, cursor, statement, parameters, context, executemany):
        query = statement.lower()
        if query.startswith('update update_scores set ') and 'run_id=' in query:
            statement += " AND update_scores.name != 'pkg0002'"
        return statement, parameters

    event.listen(engine, 'before_cursor_execute', omit_score, retval=True)
    try:
        update_scores.run_one()
    finally:
        event.remove(engine, 'before_cursor_execute', omit_score)

    with Session() as session:
        assert session.scalar(select(ai_runs.AIRun.id)) is None
        assert session.scalar(select(ai_runs.AIRunHost.run_id)) is None
        rows = session.scalars(select(update_scores.UpdateScore)).all()
        assert len(rows) == 5
        assert {row.run_id for row in rows} == {''}
        assert {row.state for row in rows} == {'error'}


def test_scoring_revalidates_five_results_in_two_evidence_queries(admin, monkeypatch):
    packages = seed(5, completed=0, host_count=5)
    sent = capture_assessments(monkeypatch)
    assess = ai.request
    response_returned = False
    reads = []
    package_columns = []

    def change_evidence(*args, **kwargs):
        nonlocal response_returned
        with Session() as session:
            session.get(Package, packages[0]).origin = 'unrelated repository metadata changed'
            session.get(Package, packages[1]).candidate = '3'
            session.get(Host, 'bulk-2').inventory = {'os': 'ID=debian\nVERSION_ID=13'}
            session.delete(session.get(Package, packages[3]))
            session.delete(session.get(Host, 'bulk-4'))
            session.commit()
        result = assess(*args, **kwargs)
        response_returned = True
        return result

    def observe(conn, cursor, statement, parameters, context, executemany):
        query = statement.lower()
        if response_returned and query.lstrip().startswith('select'):
            if 'from packages ' in query or 'from packages\n' in query:
                reads.append('package')
                package_columns.append(query.partition('from packages')[0])
            if 'from hosts ' in query or 'from hosts\n' in query:
                reads.append('host')

    monkeypatch.setattr(ai, 'request', change_evidence)
    event.listen(engine, 'before_cursor_execute', observe)
    try:
        update_scores.run_one()
    finally:
        event.remove(engine, 'before_cursor_execute', observe)

    with Session() as session:
        scored = {row.host_id: (row.state, row.score)
                  for row in session.scalars(select(update_scores.UpdateScore))}
    assert len(sent) == 5
    assert scored == {'bulk-0': ('complete', 50), **{
        f'bulk-{index}': ('superseded', None) for index in range(1, 5)
    }}
    assert sorted(reads) == ['host', 'package']
    for unused in ('origin', 'repository_priority', 'available_since'):
        assert f'packages.{unused}' not in package_columns[0]


def test_equal_age_candidates_keep_id_tiebreak_order_across_chunks(admin,monkeypatch):
    seed(413,completed=405)
    with Session() as s:
        for p in s.scalars(select(Package)):p.available_since=1000
        s.commit()
        ordered=list(s.scalars(select(Package).order_by(Package.id)))
        expected=[]
        for p in ordered:
            key=update_scores.identity(s.get(Host,p.host_id),p)
            if not s.get(update_scores.UpdateScore,key):expected.append(key)
        expected=expected[:5]
    sent=capture_assessments(monkeypatch);update_scores.run_one()
    assert [row['id'] for row in sent]==expected


def test_reply_revalidation_scans_rpm_inventory_once_for_five_packages(admin, monkeypatch):
    package_ids = seed(5, completed=0, host_count=1)
    expected = []
    with Session() as session:
        host = session.get(Host, 'bulk-0')
        host.inventory = {
            'package_manager': 'rpm',
            'os': 'ID=almalinux\nVERSION_ID=9',
            'rpm_packages': [
                {'name': 'pkg0000', 'arch': 'x86_64', 'evr': '0:1.2-1'},
                {'name': 'pkg0000', 'arch': 'aarch64', 'evr': '0:9-1'},
                {'name': 'pkg0000', 'arch': 'x86_64', 'evr': '0:1.1-1'},
                {'name': 'pkg0000', 'arch': 'x86_64', 'evr': '0:1.1-1'},
                {'name': 'pkg0001', 'arch': 'x86_64', 'evr': '0:1-1'},
                *[{'name': f'other{index}', 'arch': 'x86_64', 'evr': '0:1-1'}
                  for index in range(100)],
            ],
        }
        for identifier in package_ids:
            package = session.get(Package, identifier)
            package.name += ':x86_64'
            package.id = host.id + ':' + package.name
            expected.append({'id': update_scores.identity(host, package),
                             **update_scores.evidence(host, package)})
        session.commit()

    sent = capture_assessments(monkeypatch)
    assess = ai.request
    versions = update_scores.versions
    version_index = update_scores.version_index
    reply_started = False
    scans = []
    host_reads = []

    def change_inventory(*args, **kwargs):
        nonlocal reply_started
        result = assess(*args, **kwargs)
        with Session() as session:
            host = session.get(Host, 'bulk-0')
            first, *remaining = host.inventory['rpm_packages']
            host.inventory = {**host.inventory, 'rpm_packages': [{**first, 'evr': '0:1.3-1'}, *remaining]}
            session.commit()
        reply_started = True
        return result

    def observe_versions(inventory, name, fallback, index=None):
        if reply_started and index is None and inventory.get('package_manager') == 'rpm':
            scans.append('unindexed')
        return versions(inventory, name, fallback, index)

    def observe_index(inventory, *args, **kwargs):
        index = version_index(inventory, *args, **kwargs)
        if reply_started and inventory.get('package_manager') == 'rpm':
            scans.append(('indexed', set(index)))
        return index

    def observe_host_read(_connection, _cursor, statement, parameters, _context, _many):
        if reply_started and statement.startswith('SELECT hosts.'):
            host_reads.append((statement.partition('\n')[0], parameters))

    monkeypatch.setattr(ai, 'request', change_inventory)
    monkeypatch.setattr(update_scores, 'versions', observe_versions)
    monkeypatch.setattr(update_scores, 'version_index', observe_index)
    event.listen(engine, 'before_cursor_execute', observe_host_read)
    try:
        update_scores.run_one()
    finally:
        event.remove(engine, 'before_cursor_execute', observe_host_read)

    assert len(host_reads) == 1
    query, bindings = host_reads[0]
    assert 'JSON_EXTRACT' in query.upper()
    assert not query.startswith('SELECT hosts.id, hosts.inventory')
    assert all(field in str(bindings) for field in ('os', 'package_manager', 'rpm_packages'))
    assert sent == expected
    assert sent[0]['installed'] == ['0:1.1-1', '0:1.2-1']
    assert sent[-1]['installed'] == ['1']
    with Session() as session:
        rows = {row.id: (row.state, row.score)
                for row in session.scalars(select(update_scores.UpdateScore))}
    assert rows == {expected[0]['id']: ('superseded', None),
                    **{item['id']: ('complete', 50) for item in expected[1:]}}
    assert scans == [('indexed', {'pkg0000:x86_64', 'pkg0001:x86_64'})]


def test_paused_and_inactive_hosts_stay_out_of_scoring_and_stale_supersession(admin,monkeypatch):
    seed(450,'deferred')
    with Session() as s:
        s.add(Setting(key='server-ai:bulk-0',value={'paused':True}))
        s.get(Host,'bulk-1').enabled=False
        s.commit()
    measure(monkeypatch)
    with Session() as s:
        assert all(r.state=='deferred' for r in s.scalars(select(update_scores.UpdateScore)))
        assert ai_policy.status(s,'bulk-0')['paused']


@pytest.mark.parametrize("evidence_changed", [False, True])
def test_scoring_sends_indexed_rpm_versions_and_rechecks_live_inventory(admin, monkeypatch, evidence_changed):
    seed(2, completed=0)
    with Session() as session:
        host = session.get(Host, "bulk-1")
        host.inventory = {
            "package_manager": "rpm",
            "os": 'ID=almalinux\nVERSION_ID="9"\nPRETTY_NAME="Fixture"\nID=almalinux',
            "files": {"/etc/example.repo": "private fixture marker"},
            "rpm_packages": [
                {"name": "pkg0000", "arch": "x86_64", "evr": "0:1.1-1"},
                {"name": "pkg0000", "arch": "aarch64", "evr": "0:0.1-1"},
                {"name": "pkg0000", "arch": "x86_64", "evr": "0:1.0-1"},
                {"name": "pkg0000", "arch": "x86_64", "evr": "0:1.1-1"},
            ],
        }
        package = session.get(Package, "bulk-1:pkg0000")
        package.name = "pkg0000:x86_64"
        package.id = "bulk-1:" + package.name
        expected_key = update_scores.identity(host, package)
        expected = {"id": expected_key, **update_scores.evidence(host, package)}
        assert expected["installed"] == ["0:1.0-1", "0:1.1-1"]
        session.commit()

    sent = capture_assessments(monkeypatch)
    if evidence_changed:
        provider = ai.request

        def change_inventory(*args, **kwargs):
            with Session() as session:
                host = session.get(Host, "bulk-1")
                records = host.inventory["rpm_packages"]
                host.inventory = {
                    **host.inventory, "rpm_packages": [
                        {**records[0], "evr": "0:1.2-1"}, *records[1:],
                    ],
                }
                session.commit()
            return provider(*args, **kwargs)

        monkeypatch.setattr(ai, "request", change_inventory)

    update_scores.run_one()
    actual, = [item for item in sent if item["package"] == "pkg0000:x86_64"]
    assert actual == expected
    with Session() as session:
        score = session.get(update_scores.UpdateScore, expected_key)
        assert score.state == ("superseded" if evidence_changed else "complete")
