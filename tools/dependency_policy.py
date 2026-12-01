#!/usr/bin/env python3
"""Enforce the dependency-vulnerability policy (issue #201).

Reads ``pip-audit --format json`` and ``npm audit --json`` reports and
``docs/dependency-exceptions.json``.
Fails when a vulnerability has no active exception, when an exception is malformed,
expired or unused, or when a report is not a recognisable pip-audit or npm audit report.
Accepted exceptions need an owner, a reason and an expiry (at most 90 days ahead).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

MAX_EXCEPTION_DAYS = 90
REQUIRED = ("id", "owner", "reason", "expires")


def load_exceptions(data, today):
    problems, active = [], {}
    if not isinstance(data, dict) or not isinstance(data.get("exceptions"), list):
        return ['exceptions file must be an object with an "exceptions" list'], active
    for index, item in enumerate(data["exceptions"]):
        label = f"exception #{index + 1}"
        if not isinstance(item, dict):
            problems.append(f"{label} is not an object")
            continue
        missing = [k for k in REQUIRED if not isinstance(item.get(k), str) or not item[k].strip()]
        if missing:
            problems.append(f"{label} is missing {', '.join(missing)}")
            continue
        label = f"exception {item['id']}"
        try:
            expires = dt.date.fromisoformat(item["expires"])
        except ValueError:
            problems.append(f"{label} has an invalid expiry date {item['expires']!r}")
            continue
        if expires < today:
            problems.append(f"{label} expired on {expires}; fix the dependency or renew with review")
        elif (expires - today).days > MAX_EXCEPTION_DAYS:
            problems.append(f"{label} expires more than {MAX_EXCEPTION_DAYS} days ahead")
        else:
            active[item["id"]] = item
    return problems, active


def _advisory_id(advisory):
    """Return the GHSA id of an npm advisory from its URL, or its numeric source id."""
    url = advisory.get("url")
    if isinstance(url, str) and "/advisories/" in url:
        tail = url.rstrip("/").rsplit("/", 1)[-1]
        if tail:
            return tail
    source = advisory.get("source")
    return f"npm:{source}" if source is not None else None


def _pip_findings(report):
    findings = []
    for dep in report["dependencies"]:
        for vuln in dep.get("vulns") or []:
            fixes = ", ".join(vuln.get("fix_versions") or []) or "none published"
            findings.append((f"{dep.get('name')} {dep.get('version')}", vuln.get("id"),
                             [vuln.get("id"), *(vuln.get("aliases") or [])], fixes))
    return findings, []


def _npm_findings(report):
    """Findings from an ``npm audit --json`` (auditReportVersion 2) report.

    Each advisory is reported once, on the package it was published against. Entries
    whose ``via`` lists only package names are packages that depend on a vulnerable
    one; the advisory itself appears on that package's own entry.
    """
    findings, problems, seen = [], [], set()
    for key, entry in sorted(report["vulnerabilities"].items()):
        if not isinstance(entry, dict) or not isinstance(entry.get("via"), list):
            problems.append(f"npm audit entry {key!r} is not recognisable")
            continue
        fix = entry.get("fixAvailable")
        if isinstance(fix, dict):
            fixes = f"{fix.get('name')} {fix.get('version')}"
        else:
            fixes = "npm audit fix" if fix is True else "none published"
        for advisory in entry["via"]:
            if isinstance(advisory, str):
                if advisory not in report["vulnerabilities"]:
                    problems.append(f"npm audit entry {key!r} depends on {advisory!r}, "
                                    "which is missing from the report")
                continue
            if not isinstance(advisory, dict):
                problems.append(f"npm audit entry {key!r} has an unrecognisable via item")
                continue
            ident = _advisory_id(advisory)
            if not ident:
                problems.append(f"npm audit advisory for {key!r} has no identifier")
                continue
            name = advisory.get("name") or entry.get("name") or key
            if (name, ident) in seen:
                continue
            seen.add((name, ident))
            findings.append((f"{name} (npm {advisory.get('range') or entry.get('range') or 'any'})",
                             ident, [ident], fixes))
    total = ((report.get("metadata") or {}).get("vulnerabilities") or {}).get("total")
    if not findings and not problems:
        if report["vulnerabilities"]:
            problems.append(f"npm audit lists {len(report['vulnerabilities'])} vulnerable "
                            "packages but no advisories")
        elif isinstance(total, int) and total:
            problems.append(f"npm audit reports {total} vulnerable packages but no advisories")
    return findings, problems


def report_findings(report):
    """Return (findings, problems) for one pip-audit or npm audit JSON report."""
    if isinstance(report, dict) and isinstance(report.get("dependencies"), list):
        return _pip_findings(report)
    if isinstance(report, dict) and report.get("auditReportVersion") == 2 \
            and isinstance(report.get("vulnerabilities"), dict):
        return _npm_findings(report)
    return [], ["audit report is not a pip-audit or npm audit (version 2) JSON report"]


def evaluate(reports, exceptions, today):
    """Return (problems, accepted) for audit report(s) and the exceptions document.

    ``reports`` is one report or a list of pip-audit and npm audit reports; an
    exception counts as used when it matches a finding in any of them.
    """
    problems, active = load_exceptions(exceptions, today)
    accepted, used = [], set()
    for report in reports if isinstance(reports, list) else [reports]:
        findings, report_problems = report_findings(report)
        problems.extend(report_problems)
        for name, primary, ids, fixes in findings:
            hit = next((i for i in ids if i in active), None)
            if hit:
                used.add(hit)
                accepted.append(f"{name}: {hit} accepted until {active[hit]['expires']} (owner {active[hit]['owner']})")
            else:
                problems.append(f"{name}: {primary} is unresolved (fixed in: {fixes})")
    for ident in sorted(set(active) - used):
        problems.append(f"exception {ident} matches no finding; remove it")
    return problems, accepted


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+",
                        help="pip-audit --format json or npm audit --json output")
    parser.add_argument("--exceptions", type=Path, default=Path("docs/dependency-exceptions.json"))
    args = parser.parse_args(argv)
    try:
        reports = [json.loads(path.read_text()) for path in args.reports]
        exceptions = json.loads(args.exceptions.read_text())
    except (OSError, ValueError) as exc:
        print(f"dependency policy: cannot read inputs: {exc}", file=sys.stderr)
        return 2
    problems, accepted = evaluate(reports, exceptions, dt.datetime.now(dt.timezone.utc).date())
    for line in accepted:
        print(f"accepted: {line}")
    for line in problems:
        print(f"FAIL: {line}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
