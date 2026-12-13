#!/usr/bin/env python3
"""Enforce the dependency-vulnerability policy (issue #201).

Reads ``pip-audit --format json``, ``npm audit --json`` and Trivy container-image
(``trivy image --format json``) reports and ``docs/dependency-exceptions.json``.
Fails when a vulnerability has no active exception, when an exception is malformed,
expired or unused, or when a report is not a recognisable pip-audit, npm audit or
Trivy report. Accepted exceptions need an owner, a reason and an expiry (at most 90
days ahead).

Base-image OS packages follow a narrower rule: a HIGH or CRITICAL finding with a
published fixed version fails, and other OS findings (lower severity, or no fix
published by the distribution) are counted in a summary line without failing.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

MAX_EXCEPTION_DAYS = 90
REQUIRED = ("id", "owner", "reason", "expires")
# OS-package findings at these severities fail the gate once a fixed version exists.
OS_GATED_SEVERITIES = frozenset({"HIGH", "CRITICAL"})
# Each exception applies to one scope. CI evaluates the scopes in separate jobs, so an
# exception is checked for use only by a run that evaluates a report of its scope.
DEPENDENCY_SCOPE, IMAGE_OS_SCOPE = "dependencies", "image-os"
SCOPES = (DEPENDENCY_SCOPE, IMAGE_OS_SCOPE)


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
        scope = item.get("scope", DEPENDENCY_SCOPE)
        if scope not in SCOPES:
            problems.append(f"{label} has an unknown scope {scope!r}; use one of {', '.join(SCOPES)}")
            continue
        try:
            expires = dt.date.fromisoformat(item["expires"])
        except ValueError:
            problems.append(f"{label} has an invalid expiry date {item['expires']!r}")
            continue
        if expires < today:
            problems.append(f"{label} expired on {expires}; fix the dependency or renew with review")
        elif (expires - today).days > MAX_EXCEPTION_DAYS:
            problems.append(f"{label} expires more than {MAX_EXCEPTION_DAYS} days ahead")
        elif (scope, item["id"]) in active:
            problems.append(f"{label} is listed twice in scope {scope}; keep one entry")
        else:
            active[(scope, item["id"])] = item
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


def _trivy_findings(report):
    """Findings from a Trivy container-image JSON report (``SchemaVersion`` 2).

    Returns (gated, ungated, problems). Only OS-package results are read; the image's
    Python packages are already gated through pip-audit on the hash-pinned lock.
    The report must name a supported OS: without one Trivy found no OS packages
    to check, so a clean result would prove nothing.
    """
    gated, ungated, problems = [], [], []
    artifact = report.get("ArtifactName") or "image"
    os_info = (report.get("Metadata") or {}).get("OS")
    if not isinstance(os_info, dict) or not os_info.get("Family"):
        return gated, ungated, [(f"Trivy report for {artifact} detected no OS; "
                                 "base-image packages were not scanned")]
    if os_info.get("EOSL"):
        problems.append(f"Trivy reports {os_info.get('Family')} {os_info.get('Name')} in "
                        f"{artifact} as end of support; its packages get no security fixes")
    os_results = 0
    for result in report.get("Results") or []:
        if not isinstance(result, dict) or result.get("Class") != "os-pkgs":
            continue
        os_results += 1
        # A clean result omits the key (or gives null or []); any other non-list is malformed.
        vulns = result.get("Vulnerabilities")
        vulns = [] if vulns is None else vulns
        if not isinstance(vulns, list):
            problems.append(f"Trivy result {result.get('Target')!r} has unrecognisable vulnerabilities")
            continue
        for vuln in vulns:
            ident = vuln.get("VulnerabilityID") if isinstance(vuln, dict) else None
            if not isinstance(ident, str) or not ident:
                problems.append(f"Trivy result {result.get('Target')!r} has a vulnerability without an id")
                continue
            # Trivy emits a list of vendor advisory ids; a string would be unpacked into
            # single characters that an exception could match, so reject any other shape.
            vendor_ids = vuln.get("VendorIDs")
            vendor_ids = [] if vendor_ids is None else vendor_ids
            if not isinstance(vendor_ids, list) or not all(isinstance(v, str) and v for v in vendor_ids):
                problems.append(f"Trivy result {result.get('Target')!r} has unrecognisable vendor ids "
                                f"for {ident}")
                continue
            fixed = vuln.get("FixedVersion") or ""
            severity = str(vuln.get("Severity") or "UNKNOWN").upper()
            finding = (f"{artifact}: {vuln.get('PkgName')} {vuln.get('InstalledVersion')} (OS, {severity.lower()})",
                       ident, [ident, *vendor_ids], fixed or "none published")
            if fixed and severity in OS_GATED_SEVERITIES:
                gated.append(finding)
            else:
                ungated.append((finding, severity))
    if not os_results:
        problems.append(f"Trivy report for {artifact} has no OS-package result; "
                        "run trivy image with --pkg-types os")
    return gated, ungated, problems


def report_findings(report):
    """Return (findings, problems) for one pip-audit, npm audit or Trivy JSON report.

    For Trivy reports only the gated OS findings are returned; see ``evaluate``.
    """
    findings, _ungated, problems = _classify(report)
    return findings, problems


def _scope(report):
    """Return the exception scope a recognised report belongs to."""
    if isinstance(report, dict) and report.get("SchemaVersion") == 2:
        return IMAGE_OS_SCOPE
    return DEPENDENCY_SCOPE


def _classify(report):
    """Return (gated findings, ungated findings, problems) for one report."""
    if isinstance(report, dict) and isinstance(report.get("dependencies"), list):
        findings, problems = _pip_findings(report)
        return findings, [], problems
    if isinstance(report, dict) and report.get("auditReportVersion") == 2 \
            and isinstance(report.get("vulnerabilities"), dict):
        findings, problems = _npm_findings(report)
        return findings, [], problems
    if isinstance(report, dict) and report.get("SchemaVersion") == 2 \
            and report.get("ArtifactType") == "container_image":
        return _trivy_findings(report)
    return [], [], [("audit report is not a pip-audit or npm audit (version 2) JSON report, "
                     "or a Trivy (schema 2) container-image report")]


def evaluate(reports, exceptions, today):
    """Return (problems, accepted) for audit report(s) and the exceptions document.

    ``reports`` is one report or a list of pip-audit, npm audit and Trivy reports.
    An exception (``scope`` ``dependencies`` by default, or ``image-os``) matches only
    findings of its own scope. It must match a finding in some report of that scope
    when this run evaluates one; an exception of a scope this run did not evaluate is
    still validated but left for the run that does.
    """
    problems, valid = load_exceptions(exceptions, today)
    accepted, used, evaluated = [], set(), set()
    for report in reports if isinstance(reports, list) else [reports]:
        findings, ungated, report_problems = _classify(report)
        problems.extend(report_problems)
        scope = _scope(report)
        evaluated.add(scope)
        active = {ident: v for (s, ident), v in valid.items() if s == scope}
        for name, primary, ids, fixes in findings:
            hit = next((i for i in ids if i in active), None)
            if hit:
                used.add((scope, hit))
                accepted.append(f"{name}: {hit} accepted until {active[hit]['expires']} (owner {active[hit]['owner']})")
            else:
                problems.append(f"{name}: {primary} is unresolved (fixed in: {fixes})")
        # Ungated OS findings never fail, but an exception naming one is still in use.
        unfixed = 0
        fixable = {"MEDIUM": 0, "LOW": 0, "other": 0}
        for (_, _, ids, fixes), severity in ungated:
            used.update((scope, i) for i in ids if i in active)
            if fixes == "none published":
                unfixed += 1
            else:
                fixable[severity if severity in fixable else "other"] += 1
        if ungated:
            breakdown = ", ".join(f"{level} {count}" for level, count in fixable.items())
            accepted.append(f"not gated: {len(ungated)} OS-package findings in "
                            f"{report.get('ArtifactName') or 'image'} ({unfixed} with no published fix, "
                            f"fix available: {breakdown})")
    for scope, ident in sorted(set(valid) - used):
        if scope in evaluated:
            problems.append(f"exception {ident} matches no finding; remove it")
    return problems, accepted


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", type=Path, nargs="+",
                        help="pip-audit --format json, npm audit --json or trivy image --format json output")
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
