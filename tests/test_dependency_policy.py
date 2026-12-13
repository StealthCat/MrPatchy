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


def trivy_report(*vulns, os_info=None, results=None):
    os_info = {"Family": "debian", "Name": "12.12"} if os_info is None else os_info
    if results is None:
        results = [{"Target": "mrpatchy:test (debian 12.12)", "Class": "os-pkgs", "Type": "debian",
                    **({"Vulnerabilities": list(vulns)} if vulns else {})},
                   {"Target": "Python", "Class": "lang-pkgs", "Type": "python-pkg",
                    "Vulnerabilities": [dict(OS_FIXED_HIGH, VulnerabilityID="CVE-2099-0009")]}]
    return {"SchemaVersion": 2, "ArtifactName": "mrpatchy:test", "ArtifactType": "container_image",
            "Metadata": {"OS": os_info}, "Results": results}


OS_FIXED_HIGH = {"VulnerabilityID": "CVE-2026-0001", "PkgName": "libssl3", "InstalledVersion": "3.0.15-1~deb12u1",
                 "FixedVersion": "3.0.17-1~deb12u2", "Status": "fixed", "Severity": "HIGH"}
OS_UNFIXED_CRITICAL = {"VulnerabilityID": "CVE-2026-0002", "PkgName": "zlib1g", "InstalledVersion": "1:1.2.13",
                       "Status": "will_not_fix", "Severity": "CRITICAL"}
OS_FIXED_LOW = {"VulnerabilityID": "CVE-2026-0003", "PkgName": "tar", "InstalledVersion": "1.34",
                "FixedVersion": "1.34+dfsg-1.2+deb12u1", "Status": "fixed", "Severity": "LOW"}


def test_clean_trivy_os_report_passes():
    assert policy.evaluate(trivy_report(), {"exceptions": []}, TODAY) == ([], [])


def test_fixed_high_os_vulnerability_fails_with_fixed_version():
    problems, accepted = policy.evaluate(trivy_report(OS_FIXED_HIGH), {"exceptions": []}, TODAY)
    assert accepted == [] and len(problems) == 1
    assert "libssl3" in problems[0] and "CVE-2026-0001" in problems[0] and "3.0.17-1~deb12u2" in problems[0]


def test_fixable_os_severities_block_or_report_per_image(tmp_path, capsys):
    paths = []
    for image, levels in [('app', ['MEDIUM', 'low', 'medium']), ('proxy', ['LOW'])]:
        path = tmp_path / (image + '.json')
        findings = [dict(OS_FIXED_HIGH, Severity=level, VulnerabilityID=f'CVE-2026-{i:04d}')
                    for i, level in enumerate(levels)]
        path.write_text(json.dumps(dict(trivy_report(*findings), ArtifactName=image)))
        paths.append(str(path))
    exceptions = tmp_path / 'exceptions.json'
    exceptions.write_text(json.dumps({'exceptions': []}))
    args = [*paths, '--exceptions', str(exceptions)]
    assert policy.main(args) == 0
    lines = capsys.readouterr().out.splitlines()
    assert 'in app ' in lines[0] and 'MEDIUM 2, LOW 1' in lines[0]
    assert 'in proxy ' in lines[1] and 'MEDIUM 0, LOW 1' in lines[1]
    for level in ('HIGH', 'critical'):
        path.write_text(json.dumps(trivy_report(dict(OS_FIXED_HIGH, Severity=level))))
        assert policy.main(args) == 1
        output = capsys.readouterr()
        assert 'MEDIUM 2, LOW 1' in output.out
        assert 'CVE-2026-0001' in output.err


def test_unfixed_or_low_os_findings_are_summarised_not_gated():
    problems, accepted = policy.evaluate(trivy_report(OS_UNFIXED_CRITICAL, OS_FIXED_LOW), {"exceptions": []}, TODAY)
    assert problems == [] and len(accepted) == 1
    assert "not gated: 2 OS-package findings" in accepted[0] and "1 with no published fix" in accepted[0]
    # Only OS results are read: the lang-pkgs finding in the fixture never appears.
    assert "CVE-2099-0009" not in accepted[0]


def os_exc(**kw):
    return exc(scope="image-os", **kw)


def test_os_exception_accepts_gated_and_counts_ungated_use():
    problems, accepted = policy.evaluate(trivy_report(OS_FIXED_HIGH), os_exc(id="CVE-2026-0001"), TODAY)
    assert problems == [] and "CVE-2026-0001 accepted" in accepted[0]
    problems, _ = policy.evaluate(trivy_report(OS_UNFIXED_CRITICAL), os_exc(id="CVE-2026-0002"), TODAY)
    assert problems == []
    problems, _ = policy.evaluate(trivy_report(), os_exc(id="CVE-2026-0001"), TODAY)
    assert any("matches no finding" in p for p in problems)


def test_exceptions_apply_only_within_their_scope():
    # A dependency-scoped exception never accepts an OS finding with the same id, and vice versa.
    problems, accepted = policy.evaluate(trivy_report(OS_FIXED_HIGH), exc(id="CVE-2026-0001"), TODAY)
    assert accepted == [] and any("CVE-2026-0001 is unresolved" in p for p in problems)
    problems, accepted = policy.evaluate(report(VULN), os_exc(), TODAY)
    assert accepted == [] and any("PYSEC-1 is unresolved" in p for p in problems)
    assert any("unknown scope" in p for p in policy.evaluate(report(), exc(scope="os"), TODAY)[0])


def test_ci_jobs_each_validate_only_their_own_scope():
    # Mirrors CI: `static` evaluates pip-audit and npm audit; `smoke` evaluates Trivy alone.
    both = {"exceptions": exc()["exceptions"] + os_exc(id="CVE-2026-0001")["exceptions"]}
    static = policy.evaluate([report(VULN), npm_report()], both, TODAY)
    smoke = policy.evaluate([trivy_report(OS_FIXED_HIGH)], both, TODAY)
    assert static[0] == [] and smoke[0] == []
    # A clean image does not report the dependency-only exception as unused, and the
    # dependency job does not report the OS-only exception as unused.
    assert policy.evaluate([trivy_report()], exc(), TODAY)[0] == []
    assert policy.evaluate([report(), npm_report()], os_exc(id="CVE-2026-0001"), TODAY)[0] == []
    # Each run still rejects its own scope's unused, expired and malformed exceptions.
    assert any("CVE-2026-0001 matches no finding" in p
               for p in policy.evaluate([trivy_report()], both, TODAY)[0])
    assert any("GHSA-aaaa matches no finding" in p
               for p in policy.evaluate([report(), npm_report()], both, TODAY)[0])
    assert any("expired" in p for p in policy.evaluate([trivy_report()], exc(expires="2026-11-03"), TODAY)[0])
    assert any("owner" in p for p in policy.evaluate([report()], os_exc(owner=" "), TODAY)[0])


def test_trivy_report_without_os_coverage_fails():
    assert any("detected no OS" in p for p in policy.evaluate(trivy_report(os_info={}), {"exceptions": []}, TODAY)[0])
    no_os_result = trivy_report(results=[{"Target": "Python", "Class": "lang-pkgs"}])
    assert any("no OS-package result" in p for p in policy.evaluate(no_os_result, {"exceptions": []}, TODAY)[0])
    eosl = trivy_report(os_info={"Family": "debian", "Name": "10.13", "EOSL": True})
    assert any("end of support" in p for p in policy.evaluate(eosl, {"exceptions": []}, TODAY)[0])
    broken = trivy_report(results=[{"Target": "t", "Class": "os-pkgs", "Vulnerabilities": [{"PkgName": "x"}]}])
    assert any("without an id" in p for p in policy.evaluate(broken, {"exceptions": []}, TODAY)[0])
    other = dict(trivy_report(), ArtifactType="filesystem")
    assert any("not a pip-audit" in p for p in policy.evaluate(other, {"exceptions": []}, TODAY)[0])


def test_cli_reads_trivy_report(tmp_path, capsys):
    image, exc_file = tmp_path / "image.json", tmp_path / "exc.json"
    exc_file.write_text(json.dumps({"exceptions": []}))
    image.write_text(json.dumps(trivy_report(OS_FIXED_HIGH, OS_UNFIXED_CRITICAL)))
    assert policy.main([str(image), "--exceptions", str(exc_file)]) == 1
    assert "CVE-2026-0001" in capsys.readouterr().err
    image.write_text(json.dumps(trivy_report(OS_UNFIXED_CRITICAL)))
    assert policy.main([str(image), "--exceptions", str(exc_file)]) == 0
    assert "not gated: 1 OS-package findings" in capsys.readouterr().out


def test_ci_scans_built_image_os_packages_through_the_policy():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    smoke = ci.split("\n  smoke:\n", 1)[1].split("\n  mysql:\n", 1)[0]
    # A digest-pinned scanner reads the image this job just built, OS packages only.
    assert "ghcr.io/aquasecurity/trivy:0.76.2@sha256:" in smoke
    assert "image --scanners vuln --pkg-types os --format json" in smoke and "mrpatchy:test" in smoke
    assert "tools/dependency_policy.py trivy-image.json" in smoke
    assert smoke.index("docker build -t mrpatchy:test .") < smoke.index("tools/dependency_policy.py trivy-image.json")


def test_ci_scans_the_effective_compose_caddy_image():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    smoke = ci.split("\n  smoke:\n", 1)[1].split("\n  mysql:\n", 1)[0]
    assert "docker compose config --format json" in smoke
    assert "docker compose build caddy" in smoke
    assert 'caddy_image="$project-caddy"' in smoke
    assert smoke.index("docker compose build caddy") < smoke.index('scan_os "$caddy_image"')
    assert 'scan_os "$caddy_image" trivy-caddy.json' in smoke
    assert "tools/dependency_policy.py trivy-image.json trivy-caddy.json" in smoke


def test_two_image_reports_share_os_exceptions_and_require_both_coverages():
    app = trivy_report()
    caddy = dict(trivy_report(OS_FIXED_HIGH), ArtifactName="caddy:fixture")
    problems, accepted = policy.evaluate([app, caddy], {"exceptions": []}, TODAY)
    assert accepted == [] and len(problems) == 1
    assert "caddy:fixture" in problems[0] and "CVE-2026-0001" in problems[0]

    problems, accepted = policy.evaluate([app, caddy], os_exc(id="CVE-2026-0001"), TODAY)
    assert problems == [] and len(accepted) == 1
    assert "caddy:fixture" in accepted[0]

    no_os = dict(trivy_report(os_info={}), ArtifactName="caddy:fixture")
    problems, _ = policy.evaluate([app, no_os], {"exceptions": []}, TODAY)
    assert any("caddy:fixture detected no OS" in problem for problem in problems)


def test_runtime_image_installs_published_base_package_updates():
    lines = (ROOT / "Dockerfile").read_text().split("\nFROM runtime-base\n", 1)[1]
    run = next(line for line in lines.splitlines() if line.startswith("RUN apt-get update"))
    assert "apt-get upgrade -y --no-install-recommends" in run
    assert run.index("apt-get upgrade") < run.index("apt-get install") < run.index("rm -rf /var/lib/apt/lists/*")


def test_trivy_vulnerabilities_must_be_absent_null_or_a_list():
    def result(**kw):
        return trivy_report(results=[{"Target": "t", "Class": "os-pkgs", **kw}])
    for clean in (result(), result(Vulnerabilities=None), result(Vulnerabilities=[])):
        assert policy.evaluate(clean, {"exceptions": []}, TODAY)[0] == []
    for bad in ({}, "", {"x": 1}, 0):
        problems = policy.evaluate(result(Vulnerabilities=bad), {"exceptions": []}, TODAY)[0]
        assert any("unrecognisable vulnerabilities" in p for p in problems), bad


def test_same_id_can_have_one_exception_per_scope():
    both = {"exceptions": exc(id="CVE-2026-0001")["exceptions"] + os_exc(id="CVE-2026-0001")["exceptions"]}
    pip = report({"id": "CVE-2026-0001", "aliases": [], "fix_versions": []})
    for order in (both, {"exceptions": both["exceptions"][::-1]}):
        problems, accepted = policy.evaluate([pip, trivy_report(OS_FIXED_HIGH)], order, TODAY)
        assert problems == [] and len(accepted) == 2
    dup = {"exceptions": os_exc(id="CVE-2026-0001")["exceptions"] * 2}
    assert any("listed twice in scope image-os" in p
               for p in policy.evaluate(trivy_report(OS_FIXED_HIGH), dup, TODAY)[0])


def test_trivy_vendor_ids_must_be_absent_null_or_a_list_of_ids():
    def evaluate(vendor_ids, exception_id):
        finding = dict(OS_FIXED_HIGH, VulnerabilityID="CVE-1", VendorIDs=vendor_ids)
        return policy.evaluate(trivy_report(finding), os_exc(id=exception_id), TODAY)
    # A string used to be unpacked into characters, so an exception for "D" covered "DSA-1".
    for bad in ("DSA-1", {"id": "DSA-1"}, ["DSA-1", 2], [""], 0):
        problems, _ = evaluate(bad, "D")
        assert any("unrecognisable vendor ids for CVE-1" in p for p in problems), bad
    for absent in (None, []):
        assert evaluate(absent, "CVE-1")[0] == []
    problems, accepted = evaluate(["DSA-1"], "DSA-1")
    assert problems == [] and "DSA-1 accepted" in accepted[0]
