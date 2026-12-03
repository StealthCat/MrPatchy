import stat
from types import SimpleNamespace

import pytest

from app import ssh
from target import bridge


@pytest.mark.parametrize(
    ("metadata", "reason"),
    [
        (FileNotFoundError(), "missing"),
        (PermissionError(), "unavailable"),
        ((0, stat.S_IFLNK | 0o777), "symlink"),
        ((0, stat.S_IFDIR | 0o755), "not_regular"),
        ((1000, stat.S_IFREG | 0o755), "owner"),
        ((0, stat.S_IFREG | 0o775), "writable"),
        ((0, stat.S_IFREG | 0o646), "writable"),
        ((0, stat.S_IFREG | 0o644), "not_executable"),
        ((0, stat.S_IFREG | 0o755), None),
    ],
)
def test_recovery_status_checks_metadata_without_executing_adapter(monkeypatch, metadata, reason):
    def lstat():
        if isinstance(metadata, OSError):
            raise metadata
        uid, mode = metadata
        return SimpleNamespace(st_uid=uid, st_mode=mode)

    def execute(*args, **kwargs):
        pytest.fail("Recovery status must not execute the adapter")

    monkeypatch.setattr(bridge, "ROLLBACK_ADAPTER", SimpleNamespace(lstat=lstat), raising=False)
    monkeypatch.setattr(bridge, "boot_id", lambda: "fixture")
    monkeypatch.setattr(bridge, "bounded", execute)
    report = bridge.handle({"action": "recovery-status"})
    assert report["rollback_adapter"] is (reason is None)
    assert report["rollback_adapter_error"] == reason
    assert report["boot_id"] == "fixture"


@pytest.fixture
def recovery_target(admin, monkeypatch):
    response = admin.post("/api/hosts", json={"name": "Recovery fixture", "address": "192.0.2.15"})
    assert response.status_code == 200, response.text
    host = response.json()["id"]
    status = {"systemd": True}

    def call(target, request, **kwargs):
        assert target.id == host
        assert request == {"action": "recovery-status"}
        return status

    monkeypatch.setattr(ssh, "call", call)
    return admin, host, status


@pytest.mark.parametrize(
    ("reported_reason", "detail"),
    [
        ("missing", "No rollback adapter was found"),
        ("symlink", "is a symlink"),
        ("not_regular", "must be a regular file"),
        ("owner", "is not owned by root"),
        ("writable", "group- or world-writable"),
        ("not_executable", "owner execute permission is missing"),
        ("unavailable", "could not inspect"),
        (None, "did not confirm"),
        ("raw <untrusted> target output", "did not confirm"),
        (["invalid"], "did not confirm"),
    ],
)
def test_recovery_policy_rejects_with_actionable_guidance(recovery_target, reported_reason, detail):
    client, host, status = recovery_target
    status["rollback_adapter"] = False
    if reported_reason is not None:
        status["rollback_adapter_error"] = reported_reason

    response = client.put(f"/api/operations/{host}/recovery", json={"rollback": True, "reboot": True})

    assert response.status_code == 409
    reason = response.json()["detail"]
    assert detail in reason and "/etc/mrpatchy/rollback" in reason
    assert "untrusted" not in reason
    saved = client.get(f"/api/hosts/{host}/patch-policy").json()
    assert not saved["reboot"] and not saved["rollback"]


@pytest.mark.parametrize("legacy", [True, False])
def test_recovery_policy_accepts_available_adapter(recovery_target, legacy):
    client, host, status = recovery_target
    status["rollback_adapter"] = True
    if not legacy:
        status["rollback_adapter_error"] = None
    response = client.put(f"/api/operations/{host}/recovery", json={"rollback": True})
    assert response.status_code == 200
    assert client.get(f"/api/hosts/{host}/patch-policy").json()["rollback"] is True


def test_recovery_policy_allows_reboot_with_unavailable_adapter(recovery_target):
    client, host, status = recovery_target
    status.update(rollback_adapter=False, rollback_adapter_error="missing")
    response = client.put(f"/api/operations/{host}/recovery", json={"reboot": True})
    assert response.status_code == 200
    saved = client.get(f"/api/hosts/{host}/patch-policy").json()
    assert saved["reboot"] is True and saved["rollback"] is False
