"""Operator-only MySQL 8.4 observation. Never authorizes a controller or changes a database."""

import argparse
import getpass
import re
import ssl
import time
import warnings
from contextlib import closing
from uuid import UUID

import pymysql

SERVER = """SELECT @@global.server_uuid, @@global.version, @@global.version_comment,
                   @@global.read_only, @@global.super_read_only"""
GROUP = """, @@global.group_replication_group_name, @@global.group_replication_single_primary_mode,
             MEMBER_ID, MEMBER_STATE, MEMBER_ROLE, MEMBER_VERSION
             FROM performance_schema.replication_group_members LIMIT 4"""


def identity(value):
    parsed = UUID(value)
    if not parsed.int or str(parsed) != value.lower():
        raise ValueError
    return str(parsed)


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("router", "rds"))
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--user", required=True)
    parser.add_argument("--ca", required=True)
    parser.add_argument("--writer", required=True, type=identity)
    parser.add_argument("--group", type=identity)
    parser.add_argument("--member", type=identity, action="append", default=[])
    args = parser.parse_args(argv)
    if (not 1 <= args.port <= 65535 or not args.user.strip() or not args.ca
            or len(args.host) > 253 or "." not in args.host
            or not re.search("[A-Za-z]", args.host)
            or any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                   for label in args.host.split("."))):
        parser.error("provide a DNS name, valid port, CA bundle and named account")
    if args.mode == "router":
        if (not args.group or args.group in args.member or len(args.member) != 3
                or len(set(args.member)) != 3 or args.writer not in args.member):
            parser.error("provide a group and three distinct members including the expected writer")
    elif args.group or args.member or not re.fullmatch(
            r"[a-z0-9-]+\.[a-z0-9]+\.[a-z0-9-]+\.rds\.amazonaws\.com(?:\.cn)?", args.host):
        parser.error("provide the RDS DB instance endpoint and omit group membership")
    return args


def matches(args, rows):
    if len(rows) != (3 if args.mode == "router" else 1):
        return False
    members = set()
    for writer, version, comment, ro, super_ro, *details in rows:
        if (writer != args.writer or not re.fullmatch(r"8\.4\.[0-9]+", version)
                or "MySQL" not in comment or "MariaDB" in comment
                or (ro, super_ro) != (0, 0)):
            return False
        if args.mode == "router":
            group, single, member, state, role, release = details
            expected = "PRIMARY" if member == writer else "SECONDARY"
            if (group != args.group or single != 1 or state != "ONLINE"
                    or role != expected or release != version):
                return False
            members.add(member)
    return members == set(args.member)


def observe(args, password):
    """One isolated session per attempt. Retry transport loss only, never a failed assertion."""
    context = ssl.create_default_context(cafile=args.ca)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    query = SERVER + (GROUP if args.mode == "router" else "")
    for attempt in range(3):
        try:
            with closing(pymysql.connect(
                host=args.host, port=args.port, user=args.user, password=password,
                ssl=context, connect_timeout=4, read_timeout=4, write_timeout=4,
                autocommit=None, local_infile=False,
            )) as connection, connection.cursor() as cursor:
                cursor.execute(query)
                first = cursor.fetchall()
                if not matches(args, first):
                    return False
                cursor.execute(query)
                second = cursor.fetchall()
                return matches(args, second) and set(first) == set(second)
        except pymysql.err.OperationalError as error:
            if attempt == 2 or not error.args or error.args[0] not in (2003, 2006, 2013):
                raise
            time.sleep(0.25 * 2 ** attempt)


def main(argv=None):
    args = parse(argv)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            password = getpass.getpass()
        if password and observe(args, password):
            print("Expected writer observed. Fencing and ownership remain unverified.")
            return 0
    except (OSError, ValueError, TypeError, pymysql.Error, getpass.GetPassWarning):
        pass
    print("Writer unverified. Keep producers paused and investigate independently.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
