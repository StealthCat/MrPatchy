"""Diagnostic lookups materialize only the fields needed by the caller."""
from contextlib import contextmanager

import pytest
from sqlalchemy import event as sql_event, select

from app import ai_runs
from app.db import Session, engine


@contextmanager
def projections():
    selected = []

    def capture(connection, cursor, statement, parameters, context, executemany):
        sql = " ".join(statement.lower().replace("`", "").split())
        if sql.startswith("select ") and " from ai_runs" in sql:
            selected.append(sql.split(" from ai_runs", 1)[0][7:].split(", "))

    sql_event.listen(engine, "before_cursor_execute", capture)
    try:
        yield selected
    finally:
        sql_event.remove(engine, "before_cursor_execute", capture)


def add_run(identifier, state="running"):
    with Session() as session:
        session.add(ai_runs.AIRun(
            id=identifier, purpose="triage", model="fixture-model", host_id="fixture-host",
            subject="Fixture-Subject", state=state, message="retained diagnostic",
        ))
        session.commit()


def test_track_verifies_pre_admitted_run_using_identity_fields(client):
    add_run("admitted")
    with projections() as selected:
        with ai_runs.track("triage", "fixture-model", "fixture-host", "Fixture-Subject", run_id="admitted") as identifier:
            assert identifier == "admitted"
    assert selected[0] == [
        "ai_runs.id", "ai_runs.purpose", "ai_runs.model", "ai_runs.host_id",
        "ai_runs.subject", "ai_runs.state",
    ]


def test_track_rejects_changed_missing_and_terminal_admissions(client):
    add_run("admitted")
    add_run("ended", state="complete")
    for purpose, model, host, subject, identifier in [
        ("wrong", "fixture-model", "fixture-host", "Fixture-Subject", "admitted"),
        ("triage", "wrong", "fixture-host", "Fixture-Subject", "admitted"),
        ("triage", "fixture-model", "wrong", "Fixture-Subject", "admitted"),
        ("triage", "fixture-model", "fixture-host", "fixture-subject", "admitted"),
        ("triage", "fixture-model", "fixture-host", "Fixture-Subject", "ended"),
        ("triage", "fixture-model", "fixture-host", "Fixture-Subject", "missing"),
    ]:
        with pytest.raises(ValueError, match="Pre-admitted AI run changed"):
            with ai_runs.track(purpose, model, host, subject, run_id=identifier):
                pytest.fail("Mismatched run entered execution")


def flush(identifier):
    buffer = [("provider", "provider: 5.000 ms; outcome=complete", 100.0)]
    active_token = ai_runs.active.set(identifier)
    timings_token = ai_runs.pending_timings.set(buffer)
    try:
        ai_runs.flush_timings()
        assert buffer == []
    finally:
        ai_runs.pending_timings.reset(timings_token)
        ai_runs.active.reset(active_token)


def test_flush_timings_reads_only_id_and_keeps_terminal_events(client):
    add_run("ended", state="complete")
    with projections() as selected:
        flush("ended")
        flush("missing")
    assert selected == [["ai_runs.id"], ["ai_runs.id"]]
    with Session() as session:
        rows = list(session.scalars(select(ai_runs.AIEvent)))
        assert [(row.run_id, row.stage, row.created) for row in rows] == [
            ("ended", "timing_provider", 100.0),
        ]


def test_flush_clears_buffer_after_insert_failure(client):
    add_run("ended", state="complete")

    def fail_insert(connection, cursor, statement, parameters, context, executemany):
        if statement.lower().startswith("insert into ai_events"):
            raise RuntimeError("fixture insert failure")

    sql_event.listen(engine, "before_cursor_execute", fail_insert)
    try:
        flush("ended")
    finally:
        sql_event.remove(engine, "before_cursor_execute", fail_insert)

    with Session() as session:
        assert session.scalar(select(ai_runs.AIEvent.id)) is None
