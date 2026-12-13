import ssl
from unittest.mock import MagicMock, Mock

import pytest

from app import mysql_writer_probe as probe

A, B, C, GROUP = [str(i) * 8 + "-0000-4000-8000-000000000000" for i in range(1, 5)]
BASE = ["--user", "observer", "--port", "6446", "--ca", "trust.pem", "--writer", A]
ROUTER = ["router", "--host", "router.example", *BASE, "--group", GROUP,
          "--member", A, "--member", B, "--member", C]
RDS = ["rds", "--host", "writer.abcdef.us-east-1.rds.amazonaws.com", *BASE]
DB = (A, "8.4.10", "MySQL Community Server - GPL", 0, 0)
ROWS = tuple(DB + (GROUP, 1, member, "ONLINE", role, DB[1])
             for member, role in [(A, "PRIMARY"), (B, "SECONDARY"), (C, "SECONDARY")])


@pytest.fixture
def client(monkeypatch):
    ctx = ssl.create_default_context()
    factory = Mock(return_value=ctx)
    connect = MagicMock()
    sleep = Mock()
    monkeypatch.setattr(probe.getpass, "getpass", lambda: "sensitive")
    monkeypatch.setattr(probe.ssl, "create_default_context", factory)
    monkeypatch.setattr(probe.pymysql, "connect", connect)
    monkeypatch.setattr(probe.time, "sleep", sleep)
    cursor = connect.return_value.cursor.return_value.__enter__.return_value
    return connect, cursor, factory, sleep


@pytest.mark.parametrize("argv, rows", [(ROUTER, ROWS), (RDS, (DB,))])
def test_two_consistent_samples_one_verified_session(client, argv, rows, capsys):
    connect, cursor, factory, sleep = client
    cursor.fetchall.side_effect = [rows, rows[::-1]]
    assert probe.main(argv) == 0
    assert "ownership remain unverified" in capsys.readouterr().out
    connect.assert_called_once()
    factory.assert_called_once_with(cafile="trust.pem")
    options = connect.call_args.kwargs
    ctx = options["ssl"]
    assert ctx.check_hostname and ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert options["password"] == "sensitive" and not options["local_infile"]
    assert options["host"] == argv[2]
    assert options["autocommit"] is None
    assert cursor.execute.call_count == 2
    for call in cursor.execute.call_args_list:
        assert call.args == (probe.SERVER + (probe.GROUP if argv == ROUTER else ""),)
    connect.return_value.close.assert_called_once()
    sleep.assert_not_called()


@pytest.mark.parametrize("row, field, value", [
    (0, 0, B), (0, 1, "8.0.40"), (0, 2, "MariaDB"), (0, 3, 1), (0, 4, 1),
    (0, 5, C), (0, 6, 0), (1, 7, C), (2, 8, "RECOVERING"), (0, 8, "OFFLINE"),
    (1, 9, "PRIMARY"), (0, 9, "SECONDARY"), (2, 10, "8.4.9"),
])
def test_changed_or_invalid_view_refused_without_retry(client, row, field, value):
    connect, cursor, _, sleep = client
    changed = list(ROWS)
    changed[row] = ROWS[row][:field] + (value,) + ROWS[row][field+1:]
    cursor.fetchall.side_effect = [ROWS, changed]
    assert probe.main(ROUTER) == 1
    connect.return_value.close.assert_called_once()
    sleep.assert_not_called()


@pytest.mark.parametrize("rows", [(), ROWS[:2], ROWS + ROWS[:1]])
def test_missing_or_extra_members(rows):
    assert not probe.matches(probe.parse(ROUTER), rows)


@pytest.mark.parametrize("argv", [
    ROUTER[:-2], ROUTER[:-1] + [A], ROUTER + ["--writer", GROUP],
    ROUTER + ["--host", "127.0.0.1"], ROUTER + ["--host", "localhost"],
    RDS + ["--group", GROUP], RDS + ["--host", "reader.cluster-ro-id.us-east-1.rds.amazonaws.com"],
    RDS + ["--host", "writer.id.us-east-1.rds.amazonaws.com.evil"],
    RDS + ["--port", "0"], RDS + ["--writer", "wrong"],
])
def test_invalid_config_before_connect(client, argv):
    with pytest.raises(SystemExit):
        probe.main(argv)
    client[0].assert_not_called()


@pytest.mark.parametrize("code, attempts", [(1045, 1), (1142, 1), (2013, 3), (2003, 3)])
def test_errors_are_bounded_and_redacted(client, code, attempts, capsys):
    connect, _, _, sleep = client
    connect.side_effect = probe.pymysql.OperationalError(code, "sensitive")
    assert probe.main(RDS) == 1
    assert connect.call_count == attempts
    assert [c.args[0] for c in sleep.call_args_list] == [0.25, 0.5][:attempts-1]
    assert "sensitive" not in str(capsys.readouterr())


def test_disconnect_discards_partial_sample_and_stale_writer(client):
    connect, cursor, _, sleep = client
    cursor.fetchall.side_effect = [(DB,), probe.pymysql.OperationalError(2013, "lost"),
                                   ((B, *DB[1:]),)]
    assert probe.main(RDS) == 1
    assert connect.call_count == connect.return_value.close.call_count == 2
    sleep.assert_called_once_with(0.25)


def test_pinned_driver_refuses_plaintext_before_authentication(client):
    connect, cursor, _, _ = client
    cursor.fetchall.side_effect = [(DB,), (DB,)]
    assert probe.main(RDS) == 0
    driver = probe.pymysql.connections.Connection(defer_connect=True, **connect.call_args.kwargs)
    driver.server_version = "8.4.10"
    driver.server_capabilities = 0
    driver.write_packet = Mock()
    with pytest.raises(probe.pymysql.OperationalError) as exc:
        driver._request_authentication()
    assert exc.value.args[0] == 2026
    driver.write_packet.assert_not_called()
