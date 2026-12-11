"""CSV download of current-window AI spend by activity (issue #2724)."""
import csv
from datetime import datetime, timezone
from decimal import Decimal
import io
import time

from sqlalchemy import event

from app import ai_budget, ai_runs
from app.db import Session, engine
from tests.test_ai_budget import configure
from tests.test_ai_spend_by_purpose import _entry, _seed

PATH = '/api/settings/ai-spend-by-purpose.csv'


def _utc(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat().replace('+00:00', 'Z')


def test_csv_matches_the_json_split_without_a_second_ledger_read(admin):
    configure(cap=Decimal('100'))
    _seed(time.time())
    loaded, ledger_queries = [], []

    def on_load(*args):
        loaded.append(1)

    def on_query(_connection, _cursor, statement, *_args):
        if 'ai_budget_entries' in statement:
            ledger_queries.append(statement)

    for model in (ai_budget.BudgetEntry, ai_runs.AIRun):
        event.listen(model, 'load', on_load)
    event.listen(engine, 'before_cursor_execute', on_query)
    try:
        response = admin.get(PATH)
    finally:
        event.remove(engine, 'before_cursor_execute', on_query)
        for model in (ai_budget.BudgetEntry, ai_runs.AIRun):
            event.remove(model, 'load', on_load)
    assert response.status_code == 200 and not loaded
    assert len(ledger_queries) == 1
    assert response.headers['content-type'].startswith('text/csv')
    assert response.headers['content-disposition'] == 'attachment; filename="mrpatchy-ai-spend-by-activity.csv"'
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['x-mrpatchy-spend-cap-enabled'] == 'true'
    rows = list(csv.reader(io.StringIO(response.text)))
    assert rows[0] == list(ai_budget.PURPOSE_CSV_COLUMNS)
    data = admin.get('/api/settings/ai-spend-by-purpose').json()
    window = [_utc(data['window_start']), _utc(data['next_reset']), 'UTC', 'true']
    assert rows[1:-1] == [[group['purpose'], str(group['call_count']), group['settled_usd'], group['reserved_usd'],
                           group['sent_usd'], group['uncertain_outcome_usd'], group['counted_usd'], *window]
                          for group in data['groups']]
    assert [row[0] for row in rows[1:-1]] == ['triage', 'update_scoring', 'security_plan', 'release_configuration',
                                              'connection_test', 'other', 'unattributed']
    assert rows[1][:7] == ['triage', '3', '0.125', '0.2', '0.3', '0', '0.625']
    assert rows[-1] == ['all', '10', '', '', '', '', '1.636', *window]
    assert sum(Decimal(row[6]) for row in rows[1:-1]) == Decimal(rows[-1][6])
    for private in ('private-model-name', 'private-host', 'private-subject', 'retired_private_purpose',
                    'pricing.example.test', 'run-triage', 'run-pruned-long-ago'):
        assert private not in response.text, private


def test_carried_window_marks_the_reset_as_a_recheck_boundary(admin):
    configure(cap=Decimal('100'))
    reset = ai_budget._window(time.time(), 'UTC')[1]
    with Session() as session:
        session.add(ai_runs.AIRun(id='run-old-window', purpose='update_scoring', model='m', state='complete'))
        session.add(_entry('carried', 'run-old-window', 'sent', '0.25', created=reset - 86400 - 60, reset=reset + 3600))
        session.commit()
    rows = list(csv.reader(io.StringIO(admin.get(PATH).text)))
    assert [row[0] for row in rows[1:]] == ['update_scoring', 'all']
    assert rows[1][4] == '0.25' and rows[1][-1] == 'false' and rows[2][-1] == 'false'


def test_modes_without_a_cap_export_only_the_header(admin):
    for mode in ('rate', 'unthrottled', 'legacy'):
        configure(mode=mode, cap=Decimal('100'))
        _seed(time.time()) if mode == 'rate' else None
        response = admin.get(PATH)
        assert response.status_code == 200, mode
        assert response.headers['x-mrpatchy-spend-cap-enabled'] == 'false'
        assert response.text == ','.join(ai_budget.PURPOSE_CSV_COLUMNS) + '\r\n'


def test_cells_cannot_become_spreadsheet_formulas():
    result = {'enabled': True, 'window_start': None, 'next_reset': None, 'timezone': '=cmd|"/c calc"!A1',
              'next_reset_authoritative': True, 'call_count': 1, 'counted_usd': '0.1',
              'groups': [{'purpose': '+evil', 'call_count': 1, 'settled_usd': '-1', 'reserved_usd': '@x',
                          'sent_usd': '0', 'uncertain_outcome_usd': '0', 'counted_usd': '0.1'}]}
    rows = list(csv.reader(io.StringIO(ai_budget.by_purpose_csv(result))))
    assert rows[1][:4] == ["'+evil", '1', "'-1", "'@x"]
    assert rows[1][7:10] == ['', '', '\'=cmd|"/c calc"!A1']
    assert all(not cell or cell[0] not in '=+-@\t\r' for row in rows[1:] for cell in row)


def test_viewer_and_operator_are_refused(admin):
    from app.identity import User
    configure(cap=Decimal('100'))
    for role in ('operator', 'viewer'):
        with Session() as session:
            session.get(User, 'admin').role = role
            session.commit()
        assert admin.get(PATH).status_code == 403, role
