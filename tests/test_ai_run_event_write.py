"""Run stage diagnostics preserve their lifecycle and transaction boundary."""
import pytest
from sqlalchemy import event as sql_event, select

from app import ai_runs
from app.db import Session, engine


@pytest.fixture
def run_id(client):
    identifier = "diagnostic-write-case"
    with Session() as session:
        session.add(ai_runs.AIRun(id=identifier, purpose="triage"))
        session.commit()
    return identifier


def record(identifier, stage, message, **options):
    token = ai_runs.active.set(identifier)
    try:
        ai_runs.event(stage, message, **options)
    finally:
        ai_runs.active.reset(token)


def run_events(session, identifier):
    return list(session.scalars(select(ai_runs.AIEvent).where(
        ai_runs.AIEvent.run_id == identifier,
    ).order_by(ai_runs.AIEvent.id)))


def test_active_diagnostic_writes_without_loading_run(run_id):
    statements = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        statements.append(statement.lower())

    sql_event.listen(engine, "before_cursor_execute", capture)
    try:
        message = "m" * 2100
        record(run_id, "provider", message)
        record(run_id, "provider", message)  # An identical stage still records another event.
    finally:
        sql_event.remove(engine, "before_cursor_execute", capture)

    assert not any(sql.startswith("select") and "ai_runs" in sql for sql in statements), statements
    assert sum(sql.startswith("update ai_runs") for sql in statements) == 2
    with Session() as session:
        row = session.get(ai_runs.AIRun, run_id)
        assert (row.stage, row.message, row.state) == ("provider", "m" * 2000, "running")
        assert [(entry.stage, entry.message) for entry in run_events(session, run_id)] == [
            ("provider", "m" * 2000), ("provider", "m" * 2000),
        ]


@pytest.mark.parametrize("state", ["complete", "error"])
def test_late_diagnostic_preserves_terminal_run_and_events(run_id, state):
    record(run_id, "terminal", "Finished", state=state)
    record(run_id, "provider", "Late stage")
    record("no-such-run", "provider", "No run")
    with Session() as session:
        row = session.get(ai_runs.AIRun, run_id)
        assert (row.state, row.stage, row.message) == (state, "terminal", "Finished")
        assert row.finished > row.started
        assert [entry.stage for entry in run_events(session, run_id)] == ["terminal"]
        assert run_events(session, "no-such-run") == []


def test_event_insert_failure_rolls_back_run_update(run_id):
    def fail_event_insert(connection, cursor, statement, parameters, context, executemany):
        if statement.lower().startswith("insert into ai_events"):
            raise RuntimeError("fixture insert failure")

    sql_event.listen(engine, "before_cursor_execute", fail_event_insert)
    try:
        with pytest.raises(RuntimeError, match="fixture insert failure"):
            record(run_id, "complete", "Finished", state="complete")
    finally:
        sql_event.remove(engine, "before_cursor_execute", fail_event_insert)

    with Session() as session:
        row = session.get(ai_runs.AIRun, run_id)
        assert (row.state, row.stage, row.finished) == ("running", "starting", 0)
        assert run_events(session, run_id) == []
