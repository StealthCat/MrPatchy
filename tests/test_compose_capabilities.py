import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {
    "app": {"CHOWN", "SETUID", "SETGID"},
    "worker": {"CHOWN", "SETUID", "SETGID"},
    "caddy": {"NET_BIND_SERVICE", "DAC_READ_SEARCH"},
}


def _services():
    """Split compose.yaml into per-service text blocks without a YAML dependency."""
    text = (ROOT / "compose.yaml").read_text()
    section = re.search(r"^services:\n(.*?)(?=^\S)", text, re.S | re.M)
    body = section.group(1)
    blocks = re.split(r"^  (?=[A-Za-z0-9_-]+:\s*$)", body, flags=re.M)
    services = {}
    for block in filter(None, blocks):
        name, _, rest = block.partition(":")
        services[name.strip()] = rest
    return services


def _flow_list(block, key):
    match = re.search(rf"^    {key}: \[([^\]]*)\]\s*$", block, re.M)
    assert match, f"{key} must be a one-line flow list"
    return [item.strip() for item in match.group(1).split(",") if item.strip()]


def test_every_service_drops_all_capabilities_and_adds_back_only_what_it_needs():
    services = _services()
    assert set(services) == set(ALLOWED)
    for name, block in services.items():
        assert _flow_list(block, "cap_drop") == ["ALL"], name
        assert set(_flow_list(block, "cap_add")) == ALLOWED[name], name
        assert "no-new-privileges:true" in _flow_list(block, "security_opt"), name
        assert not re.search(r"^    privileged:\s*true", block, re.M), name


def test_every_service_bounds_process_count():
    for name, block in _services().items():
        match = re.search(r"^    pids_limit:\s*(\d+)\s*$", block, re.M)
        assert match, f"{name} must set pids_limit"
        assert 256 <= int(match.group(1)) <= 4096, name


def test_every_service_bounds_memory_with_overridable_default():
    for name, block in _services().items():
        match = re.search(
            r"^    mem_limit:\s*\$\{MRPATCHY_[A-Z]+_MEM_LIMIT:-(\d+)([mg])\}\s*$", block, re.M
        )
        assert match, f"{name} must set an overridable mem_limit default"
        megabytes = int(match.group(1)) * (1024 if match.group(2) == "g" else 1)
        assert 256 <= megabytes <= 16384, name


def test_every_service_has_read_only_root_with_tmp_tmpfs():
    for name, block in _services().items():
        assert re.search(r"^    read_only:\s*true\s*$", block, re.M), name
        assert "/tmp" in _flow_list(block, "tmpfs"), name


# Docker refuses to start a container whose `cpus` exceeds the host's CPU count, so a fixed
# ceiling would break small hosts. The relative weight is always valid and keeps the web UI and
# proxy responsive when workers saturate the CPU; the hard ceiling stays opt-in (#201).
CPU_SHARES = {"app": 1024, "worker": 512, "caddy": 1024}


def test_every_service_weights_cpu_and_keeps_hard_ceiling_opt_in():
    services = _services()
    assert set(services) == set(CPU_SHARES)
    for name, block in services.items():
        match = re.search(r"^    cpu_shares:\s*(\d+)\s*$", block, re.M)
        assert match, f"{name} must set cpu_shares"
        assert int(match.group(1)) == CPU_SHARES[name], name
        variable = f"MRPATCHY_{name.upper()}_CPUS"
        assert re.search(rf"^    cpus:\s*\$\{{{variable}:-0\}}\s*$", block, re.M), (
            f"{name} must take an opt-in CPU ceiling from {variable} defaulting to unlimited"
        )
    assert CPU_SHARES["worker"] < min(CPU_SHARES["app"], CPU_SHARES["caddy"])


def test_worker_only_file_keeps_the_same_cpu_controls():
    text = (ROOT / "compose.worker.yaml").read_text()
    assert re.search(r"^    cpu_shares:\s*512\s*$", text, re.M)
    assert re.search(r"^    cpus:\s*\$\{MRPATCHY_WORKER_CPUS:-0\}\s*$", text, re.M)


HARDENING_KEYS = (
    "cap_drop", "cap_add", "security_opt", "privileged", "read_only",
    "tmpfs", "pids_limit", "mem_limit", "cpu_shares", "cpus", "user", "network_mode", "pid", "ipc",
    "devices", "cgroup_parent", "extends",
)


def test_gcp_override_inherits_hardening_without_redefining_it():
    """Compose merges scalar/list keys by replacement, so the GCP override must not
    restate any hardening key: it then keeps the base file's capability, read-only
    root, PID and memory limits for the services it extends."""
    base = _services()
    text = (ROOT / "compose.gcp.yaml").read_text()
    section = re.search(r"^services:\n(.*?)(?=^\S|\Z)", text, re.S | re.M)
    blocks = re.split(r"^  (?=[A-Za-z0-9_-]+:\s*$)", section.group(1), flags=re.M)
    override = {}
    for block in filter(None, blocks):
        name, _, rest = block.partition(":")
        override[name.strip()] = rest
    assert set(override) <= set(base), "override may only extend base services"
    assert {"app", "worker"} <= set(override)
    for name, block in override.items():
        for key in HARDENING_KEYS:
            assert not re.search(rf"^    {key}:", block, re.M), f"{name} must inherit {key}"
        # the only writable gcloud state lives on the persistent data volume
        assert "CLOUDSDK_CONFIG: /data/gcloud" in block, name

