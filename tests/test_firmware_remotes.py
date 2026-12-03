import json
from pathlib import Path

import pytest

from app.firmware_remotes import MAX_OUTPUT, classify_collection


NOW = 1773365169
RECORDING = Path(__file__).with_name("fixtures") / "fwupd-remotes-2.1.1.json"


def test_fwupd_2_1_1_recorded_remote_subset():
    report = classify_collection(RECORDING.read_text(encoding="utf-8"), now=NOW)
    assert report["status"] == "collected"
    directory, testing, lvfs = report["remotes"]
    assert (directory["kind"], directory["metadata_status"], directory["metadata_age_seconds"]) == (
        "directory", "not_applicable", None,
    )
    assert testing["metadata_status"] == "disabled"
    assert testing["trust"] == "untrusted"
    assert lvfs == {
        "id": "lvfs", "kind": "download", "enabled": True, "signing": "jcat",
        "trust": "review_required", "metadata_host": "cdn.fwupd.org",
        "metadata_age_seconds": 3060, "metadata_status": "fresh", "refresh_error": None,
    }


def remote(**changes):
    row = {"Id": "site", "Kind": "download", "Enabled": True, "Mtime": NOW - 60}
    row.update(changes)
    return row


def classify(row, **kwargs):
    return classify_collection(json.dumps({"Remotes": [row]}), now=NOW, **kwargs)["remotes"][0]


def test_only_host_preserved_and_unsigned_legacy_remote_is_untrusted():
    item = remote(
        KeyringKind="none",
        MetadataUri="https://client:user-secret@firmware.example:8443/private-path?token=access-secret#private-fragment",
        Username="unused-user", Password="unused-password",
    )
    result = classify(item)
    assert result["metadata_host"] == "firmware.example"
    assert (result["signing"], result["trust"]) == ("none", "untrusted")
    serialized = json.dumps(result)
    for secret in ("client", "user-secret", "8443", "private-path", "access-secret", "private-fragment", "unused"):
        assert secret not in serialized


@pytest.mark.parametrize("url", ["file:///private", "https://user%20secret/path", "https://host:bad/", "https://bad\\host/path"])
def test_non_network_or_malformed_uri_has_no_host(url):
    assert classify(remote(MetadataUri=url))["metadata_host"] is None


def test_local_is_distinct_from_a_refreshable_remote():
    record = classify(remote(Kind="local", KeyringKind="gpg"))
    assert record["signing"] == "gpg"
    assert (record["metadata_age_seconds"], record["metadata_status"]) == (None, "not_applicable")


@pytest.mark.parametrize(("mtime", "expected"), [
    (NOW - 59, "fresh"), (NOW - 60, "fresh"), (NOW - 61, "stale"),
    (-1, "never_refreshed"), (0, "never_refreshed"), (2**64 - 1, "never_refreshed"),
    (NOW + 1, "unknown"), (None, "unknown"), (True, "unknown"),
])
def test_freshness_threshold_and_unavailable_mtime(mtime, expected):
    assert classify(remote(Mtime=mtime), max_age_seconds=60)["metadata_status"] == expected


def test_failed_refresh_retains_verified_age_and_redacts_arbitrary_error_text():
    result = classify(remote(Mtime=-1), refresh_errors={"site": "private download URL"},
                      last_verified_refresh={"site": NOW - 99})
    assert (result["metadata_status"], result["metadata_age_seconds"], result["refresh_error"]) == (
        "refresh_failed", 99, "failed",
    )
    result = classify(remote(), refresh_errors={"site": "signature_error"})
    assert result["metadata_age_seconds"] == 60
    assert result["refresh_error"] == "signature_error"


@pytest.mark.parametrize(("stdout", "named", "status"), [
    ("", {}, "empty"),
    ("  ", {}, "empty"),
    ("{}", {"tool_available": False}, "missing_tool"),
    ("{}", {"exit_code": 1}, "collection_failed"),
    ('{"Remotes":[]}', {}, "empty"),
    ("not json", {}, "invalid_json"),
    ('{"Remotes":[]}\ntext listing', {}, "invalid_json"),
    ('{"Remotes":[],"Remotes":[]}', {}, "invalid_json"),
    ('{"Remotes":[],"Extra":NaN}', {}, "invalid_json"),
    ("[" * 10000, {}, "invalid_json"),
    (" " * (MAX_OUTPUT + 1), {}, "oversized"),
    ('{"Remotes":"invalid"}', {}, "invalid_inventory"),
    ('{"Remotes":[{"Id":"a","Kind":"download","Enabled":"false"}]}', {}, "invalid_inventory"),
])
def test_incomplete_or_malformed_collection_cannot_appear_healthy(stdout, named, status):
    assert classify_collection(stdout, now=NOW, **named) == {"status": status, "remotes": []}


def test_duplicate_or_unbounded_inventory_is_rejected():
    for items in ([remote(), remote()], [remote(Id=f"r{i}") for i in range(129)]):
        assert classify_collection(json.dumps({"Remotes": items}), now=NOW)["status"] == "invalid_inventory"
