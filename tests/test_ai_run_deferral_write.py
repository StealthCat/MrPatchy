"""Controlled policy waits persist an atomic run diagnostic."""
import pytest
from sqlalchemy import event as sql_event, select

from app import ai_runs
from app.db import Session, engine


def add_run(identifier, state):
    with Session() as session:
        session.add(ai_runs.AIRun(id=identifier, purpose="triage", state=state, stage="initial", finished=1))
        session.commit()


def events(session, identifier):
    return list(session.scalars(select(ai_runs.AIEvent).where(ai_runs.AIEvent.run_id == identifier)))


@pytest.mark.parametrize("next_at,message_fragment", [
    (124.0, "shared AI eligibility"), (0, "server and global AI resume"),
])
def test_defer_writes_one_guarded_update_without_run_read(client, next_at, message_fragment):
    identifier = "wait-write"
    add_run(identifier, "error")
    statements = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement.lower())

    sql_event.listen(engine, "before_cursor_execute", capture)
    try:
        ai_runs.defer(identifier, next_at)
    finally:
        sql_event.remove(engine, "before_cursor_execute", capture)

    assert not any(sql.startswith("select") and "ai_runs" in sql for sql in statements), statements
    assert sum(sql.startswith("update ai_runs") for sql in statements) == 1
    ai_runs.defer(identifier, next_at)  # An already-deferred run gets no second event.
    with Session() as session:
        run = session.get(ai_runs.AIRun, identifier)
        assert (run.state, run.stage) == ("deferred", "deferred")
        assert run.finished > 1
        assert message_fragment in run.message
        assert [(item.stage, item.message) for item in events(session, identifier)] == [("deferred", run.message)]


def test_defer_leaves_other_run_states_and_invalid_times_alone(client):
    for state in ("running", "complete", "deferred", "error"):
        add_run("wait-" + state, state)
        if state != "error":
            ai_runs.defer("wait-" + state, 123.0)

    ai_runs.defer("unrecorded-run", 123.0)
    for invalid in (None, -1, float("inf"), float("nan"), "tomorrow"):
        ai_runs.defer("wait-error", invalid)

    with Session() as session:
        for state in ("running", "complete", "deferred", "error"):
            run = session.get(ai_runs.AIRun, "wait-" + state)
            assert (run.state, run.stage, run.finished) == (state, "initial", 1)
        assert session.scalar(select(ai_runs.AIEvent.id)) is None


def test_defer_rolls_back_state_if_event_insert_fails(client):
    identifier = "wait-rollback"
    add_run(identifier, "error")

    def fail_insert(connection, cursor, statement, parameters, context, executemany):
        if statement.lower().startswith("insert into ai_events"):
            raise RuntimeError("fixture insert failure")

    sql_event.listen(engine, "before_cursor_execute", fail_insert)
    try:
        with pytest.raises(RuntimeError, match="fixture insert failure"):
            ai_runs.defer(identifier, 124.0)
    finally:
        sql_event.remove(engine, "before_cursor_execute", fail_insert)

    with Session() as session:
        run = session.get(ai_runs.AIRun, identifier)
        assert (run.state, run.stage, run.finished) == ("error", "initial", 1)
        assert events(session, identifier) == []
