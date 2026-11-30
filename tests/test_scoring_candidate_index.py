from sqlalchemy import event, insert, inspect, select, text

from app import ai_policy, db, update_scores


INDEX = 'ix_packages_scoring_candidate'


def _fixture(session, hosts=40, per_host=300, pending_every=50):
    session.add_all([
        db.Host(id=f'host-{h}', name=f'Fixture {h}', address=f'192.0.2.{h + 1}', fingerprint='', inventory={},
                enabled=h != hosts - 2, deleted_at=100.0 if h == hosts - 1 else 0)
        for h in range(hosts)
    ])
    session.flush()
    rows = []
    for h in range(hosts):
        for n in range(per_host):
            pending = n % pending_every == 0
            rows.append({'id': f'host-{h}:pkg-{n}', 'host_id': f'host-{h}', 'name': f'pkg-{n}',
                         'installed': '1', 'candidate': '2' if pending else '',
                         'available_since': float((n * 7 + h) % 97) if pending else 0.0,
                         'priority': 'normal', 'priority_manual': False, 'held': False,
                         'dpkg_state': 'install ok installed'})
    for start in range(0, len(rows), 2000):
        session.execute(insert(db.Package), rows[start:start + 2000])
    session.commit()


def _walk(session, limit=7):
    cursor, seen = None, []
    while True:
        page = update_scores.scoring_package_page(session, cursor, limit)
        if not page:
            return seen
        seen.extend((p.available_since, p.id, p.host_id) for p in page)
        cursor = (page[-1].available_since, page[-1].id)


def _plan(connection, sql, parameters):
    sqlite = connection.dialect.name == 'sqlite'
    if sqlite:
        # EXPLAIN alone does not reload a pooled connection's cached schema
        # after another connection changed indexes. A catalog read does.
        connection.execute(text('SELECT name FROM sqlite_master LIMIT 1')).all()
        return [row[3] for row in connection.exec_driver_sql('EXPLAIN QUERY PLAN ' + sql, parameters)]
    return [row['key'] for row in connection.exec_driver_sql('EXPLAIN ' + sql, parameters).mappings()]


def _drop(connection):
    if INDEX in {index['name'] for index in inspect(connection).get_indexes('packages')}:
        connection.execute(text(f'DROP INDEX {INDEX}' if connection.dialect.name == 'sqlite'
                                else f'DROP INDEX {INDEX} ON packages'))


def test_startup_adds_candidate_index_idempotently_and_keeps_package_rows(admin):
    with db.Session() as session:
        _fixture(session, hosts=2, per_host=20)
    with db.engine.begin() as connection:
        _drop(connection)
        before = {index['name'] for index in inspect(connection).get_indexes('packages')}
        assert INDEX not in before

    db.init()
    db.init()

    with db.engine.connect() as connection:
        indexes = {index['name']: index for index in inspect(connection).get_indexes('packages')}
        assert indexes.keys() == before | {INDEX}
        if connection.dialect.name == 'sqlite':
            assert indexes[INDEX]['column_names'] == ['host_id']
            ddl = connection.scalar(text("SELECT sql FROM sqlite_master WHERE name = :name"), {'name': INDEX})
            assert "WHERE candidate != ''" in ddl
        else:
            assert indexes[INDEX]['column_names'] == ['candidate']
        assert connection.scalar(select(text('count(*)')).select_from(db.Package)) == 40


def test_candidate_page_uses_index_and_keeps_order_filters_and_keyset(admin):
    with db.Session() as session:
        _fixture(session)
        host = session.get(db.Host, 'host-3')
        ai_policy.save(session, host, True, ai_policy.status(session, 'host-3')['revision'],
                       'Fixture pause for candidate order', 'admin')

    queries = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        if 'from packages' in statement.lower() and 'available_since' in statement.lower():
            queries.append((statement, parameters))

    with db.engine.begin() as connection:
        _drop(connection)
    event.listen(db.engine, 'before_cursor_execute', capture)
    try:
        with db.Session() as session:
            baseline = _walk(session)
    finally:
        event.remove(db.engine, 'before_cursor_execute', capture)
    with db.engine.connect() as connection:
        if connection.dialect.name != 'sqlite':
            connection.execute(text('ANALYZE TABLE packages')).all()
        before_plan = _plan(connection, *queries[-1])

    db.init()
    # Plan on a connection opened after startup, as production connections
    # are. A SQLite connection pooled by an earlier test can keep a plan from
    # before the index existed, which made this assertion depend on test order.
    db.engine.dispose()
    with db.engine.connect() as connection:
        if connection.dialect.name != 'sqlite':
            connection.execute(text('ANALYZE TABLE packages')).all()
        after_plan = _plan(connection, *queries[-1])
    with db.Session() as session:
        indexed = _walk(session)

    assert any(INDEX in (part or '') for part in after_plan), after_plan
    assert not any(INDEX in (part or '') for part in before_plan), before_plan
    assert indexed == baseline
    # The database collation orders IDs; Python string order differs on MySQL.
    assert [since for since, _, _ in indexed] == sorted(since for since, _, _ in indexed)
    assert len({package for _, package, _ in indexed}) == len(indexed)
    hosts = {host for _, _, host in indexed}
    # Paused host-3, disabled host-38 and deleted host-39 stay excluded.
    assert hosts == {f'host-{h}' for h in range(38)} - {'host-3'}
    assert len(indexed) == 37 * 6


def test_candidate_page_reads_values_without_loading_package_entities(admin):
    with db.Session() as session:
        _fixture(session, hosts=5, per_host=50, pending_every=10)

    with db.Session() as session:
        loaded = []

        def remember_package(_session, instance):
            if isinstance(instance, db.Package):
                loaded.append(instance.id)

        event.listen(session, 'loaded_as_persistent', remember_package)
        indexed = _walk(session, limit=4)

    assert len(indexed) == 15
    assert not loaded

def test_sqlite_startup_rebuilds_candidate_index_after_a_newer_host_index(admin):
    with db.engine.begin() as connection:
        if connection.dialect.name != 'sqlite':
            return
        # A host index created after the candidate index wins SQLite's tie-break.
        connection.execute(text('DROP INDEX ix_packages_host_id'))
        connection.execute(text('CREATE INDEX ix_packages_host_id ON packages (host_id)'))
    with db.Session() as session:
        _fixture(session, hosts=4, per_host=50)
    order = "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'packages' AND sql IS NOT NULL ORDER BY rowid"
    with db.engine.connect() as connection:
        assert connection.execute(text(order)).scalars().all() == [INDEX, 'ix_packages_host_id']

    db.init()
    db.init()

    with db.engine.connect() as connection:
        assert connection.execute(text(order)).scalars().all() == ['ix_packages_host_id', INDEX]
        assert connection.scalar(text('SELECT count(*) FROM packages')) == 200
    with db.Session() as session:
        assert [host for _, _, host in _walk(session)] == ['host-0', 'host-1']  # host-2 disabled, host-3 deleted


def test_scoring_existence_check_uses_candidate_index(admin):
    with db.Session() as session:
        _fixture(session, hosts=4, per_host=50)
    queries = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        if 'from packages' in statement.lower() and 'exists' in statement.lower():
            queries.append((statement, parameters))

    event.listen(db.engine, 'before_cursor_execute', capture)
    try:
        with db.Session() as session:
            assert session.scalar(select(update_scores._scoring_candidates_exist()))
    finally:
        event.remove(db.engine, 'before_cursor_execute', capture)
    with db.engine.connect() as connection:
        if connection.dialect.name != 'sqlite':
            return  # MySQL may stop at the first qualifying row from any access path.
        assert any(INDEX in part for part in _plan(connection, *queries[-1]))
