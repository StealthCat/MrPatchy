import datetime as dt
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("dependency_policy", ROOT / "tools" / "dependency_policy.py")
policy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(policy)

TODAY = dt.date(2026, 11, 4)


def report(*vulns):
    return {"dependencies": [{"name": "pkg", "version": "1.0", "vulns": list(vulns)}, {"name": "ok", "version": "2", "vulns": []}]}


def exc(**kw):
    item = {"id": "GHSA-aaaa", "owner": "ops", "reason": "no fix yet", "expires": "2026-12-01"}
    item.update(kw)
    return {"exceptions": [item]}


VULN = {"id": "PYSEC-1", "aliases": ["GHSA-aaaa"], "fix_versions": ["1.1"]}


def test_clean_report_passes():
    assert policy.evaluate(report(), {"exceptions": []}, TODAY) == ([], [])


def test_unexcepted_vulnerability_fails():
    problems, _ = policy.evaluate(report(VULN), {"exceptions": []}, TODAY)
    assert problems and "PYSEC-1" in problems[0] and "1.1" in problems[0]


def test_active_exception_matches_alias():
    problems, accepted = policy.evaluate(report(VULN), exc(), TODAY)
    assert problems == [] and "GHSA-aaaa" in accepted[0]


def test_expired_exception_fails_and_does_not_accept():
    problems, accepted = policy.evaluate(report(VULN), exc(expires="2026-11-03"), TODAY)
    assert accepted == [] and any("expired" in p for p in problems) and any("unresolved" in p for p in problems)


def test_malformed_and_overlong_exceptions_fail():
    assert any("owner" in p for p in policy.evaluate(report(), exc(owner=" "), TODAY)[0])
    assert any("invalid expiry" in p for p in policy.evaluate(report(), exc(expires="soon"), TODAY)[0])
    assert any("90 days" in p for p in policy.evaluate(report(), exc(expires="2027-06-01"), TODAY)[0])


def test_unused_exception_fails():
    assert any("matches no finding" in p for p in policy.evaluate(report(), exc(), TODAY)[0])


def test_non_audit_report_fails():
    assert policy.evaluate({"oops": 1}, {"exceptions": []}, TODAY)[0]


def test_committed_exceptions_file_is_valid_and_ci_runs_gate():
    data = json.loads((ROOT / "docs" / "dependency-exceptions.json").read_text())
    assert policy.load_exceptions(data, dt.datetime.now(dt.timezone.utc).date())[0] == []
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "pip-audit" in ci and "tools/dependency_policy.py" in ci and "--require-hashes" in ci


def npm_report(*entries, total=None):
    vulns = {e["name"]: e for e in entries}
    return {"auditReportVersion": 2, "vulnerabilities": vulns,
            "metadata": {"vulnerabilities": {"total": len(vulns) if total is None else total}}}


NPM_ROOT = {
    "name": "minimist", "severity": "critical", "range": "<0.2.4", "fixAvailable": True,
    "via": [{"source": 1096466, "name": "minimist", "title": "Prototype pollution",
             "url": "https://github.com/advisories/GHSA-aaaa", "severity": "critical", "range": "<0.2.4"}],
}
# A package that depends on a vulnerable one lists that package's name in via.
NPM_PARENT = {"name": "mkdirp", "severity": "critical", "range": "0.4.1 - 0.5.1",
              "via": ["minimist"], "fixAvailable": {"name": "mkdirp", "version": "0.5.6"}}


def test_clean_npm_report_passes():
    assert policy.evaluate(npm_report(), {"exceptions": []}, TODAY) == ([], [])


def test_npm_advisory_without_exception_fails_once():
    problems, accepted = policy.evaluate(npm_report(NPM_ROOT, NPM_PARENT), {"exceptions": []}, TODAY)
    assert accepted == [] and len(problems) == 1
    assert "minimist" in problems[0] and "GHSA-aaaa" in problems[0] and "npm audit fix" in problems[0]


def test_npm_advisory_accepted_by_ghsa_exception():
    problems, accepted = policy.evaluate(npm_report(NPM_ROOT, NPM_PARENT), exc(), TODAY)
    assert problems == [] and len(accepted) == 1 and "GHSA-aaaa" in accepted[0]


def test_npm_advisory_without_url_uses_source_id():
    entry = dict(NPM_ROOT, via=[{"source": 42, "name": "minimist", "title": "x"}])
    problems, _ = policy.evaluate(npm_report(entry), {"exceptions": []}, TODAY)
    assert problems and "npm:42" in problems[0]
    assert policy.evaluate(npm_report(entry), exc(id="npm:42"), TODAY)[0] == []


def test_npm_error_and_inconsistent_reports_fail():
    error = {"error": {"code": "ENOAUDIT", "summary": "audit endpoint returned an error"}}
    assert any("not a pip-audit or npm audit" in p for p in policy.evaluate(error, {"exceptions": []}, TODAY)[0])
    assert policy.evaluate({"auditReportVersion": 1, "advisories": {}}, {"exceptions": []}, TODAY)[0]
    assert any("missing from the report" in p
               for p in policy.evaluate(npm_report(NPM_PARENT), {"exceptions": []}, TODAY)[0])
    assert any("no advisories" in p for p in policy.evaluate(npm_report(total=2), {"exceptions": []}, TODAY)[0])
    bad = dict(NPM_ROOT, via="minimist")
    assert any("not recognisable" in p for p in policy.evaluate(npm_report(bad), {"exceptions": []}, TODAY)[0])


def test_npm_report_without_metadata_cannot_hide_vulnerable_packages():
    # A truncated report: a vulnerable package whose advisory entry is missing, and no metadata.
    truncated = {"auditReportVersion": 2, "vulnerabilities": {"a": {"name": "a", "via": ["b"]}}}
    problems, accepted = policy.evaluate(truncated, {"exceptions": []}, TODAY)
    assert accepted == [] and any("'b'" in p and "missing from the report" in p for p in problems)
    # Entries with no usable via items fail even when metadata is absent.
    hollow = {"auditReportVersion": 2, "vulnerabilities": {"a": {"name": "a", "via": []}}}
    assert any("no advisories" in p for p in policy.evaluate(hollow, {"exceptions": []}, TODAY)[0])
    odd = {"auditReportVersion": 2, "vulnerabilities": {"a": {"name": "a", "via": [7]}}}
    assert any("unrecognisable via" in p for p in policy.evaluate(odd, {"exceptions": []}, TODAY)[0])
    # A partial report still fails when another listed parent names a missing package.
    problems, _ = policy.evaluate(npm_report(NPM_ROOT, dict(NPM_PARENT, via=["absent"])), exc(), TODAY)
    assert any("'absent'" in p for p in problems)


def test_exception_used_by_either_report_is_not_unused():
    problems, accepted = policy.evaluate([report(), npm_report(NPM_ROOT)], exc(), TODAY)
    assert problems == [] and len(accepted) == 1
    problems, _ = policy.evaluate([report(VULN), npm_report()], exc(), TODAY)
    assert problems == []
    problems, _ = policy.evaluate([report(), npm_report()], exc(), TODAY)
    assert any("matches no finding" in p for p in problems)


def test_cli_reads_pip_and_npm_reports(tmp_path, capsys):
    pip_file, npm_file, exc_file = tmp_path / "pip.json", tmp_path / "npm.json", tmp_path / "exc.json"
    pip_file.write_text(json.dumps(report()))
    npm_file.write_text(json.dumps(npm_report(NPM_ROOT)))
    exc_file.write_text(json.dumps({"exceptions": []}))
    assert policy.main([str(pip_file), str(npm_file), "--exceptions", str(exc_file)]) == 1
    assert "GHSA-aaaa" in capsys.readouterr().err
    npm_file.write_text(json.dumps(npm_report()))
    assert policy.main([str(pip_file), str(npm_file), "--exceptions", str(exc_file)]) == 0


def test_ci_audits_npm_lockfile_through_the_policy():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    assert "npm audit --package-lock-only --json > npm-audit.json" in ci
    assert "tools/dependency_policy.py pip-audit.json npm-audit.json" in ci
