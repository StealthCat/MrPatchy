
"""Normalize captured fwupdmgr remote inventory without collection or I/O."""

import ipaddress
import json
import re
from typing import Literal, TypedDict
from urllib.parse import urlsplit

DEFAULT_MAX_AGE = 7 * 86400
MAX_OUTPUT = 256 * 1024
MAX_REMOTES = 128
UNAVAILABLE_MTIME = (-1, 0, 2**64 - 1)
KINDS = ("download", "local", "directory")
KEYRINGS = ("jcat", "gpg", "pkcs7", "none")
FAILURES = ("failed", "timeout", "permission_denied", "network_error", "signature_error")
REMOTE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
DNS_NAME = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")


class Remote(TypedDict):
    id: str
    kind: Literal["download", "local", "directory"]
    enabled: bool
    signing: str
    trust: Literal["untrusted", "review_required"]
    metadata_host: str | None
    metadata_age_seconds: int | None
    metadata_status: str
    refresh_error: str | None


class RemoteInventory(TypedDict):
    status: Literal["collected", "missing_tool", "collection_failed", "empty", "invalid_json", "invalid_inventory", "oversized"]
    remotes: list[Remote]


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON member")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError('Non-JSON numeric constant')


def _metadata_host(value):
    if not isinstance(value, str) or len(value) > 4096 or not value.isascii():
        return None
    if any(ord(char) <= 32 or ord(char) == 127 for char in value) or "\\" in value:
        return None
    try:
        uri = urlsplit(value)
        host = uri.hostname
        if uri.scheme not in ("https", "http", "ipfs", "ipns") or not host or len(host) > 253:
            return None
        # Reading port rejects invalid authorities. Never return userinfo or the port.
        uri.port
    except ValueError:
        return None
    if "%" in host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host if DNS_NAME.fullmatch(host.rstrip(".")) else None


def _signing(item):
    keyring = item.get("KeyringKind")
    if keyring in KEYRINGS:
        return keyring
    if "KeyringKind" in item:
        return "unknown"
    # fwupd 2.x removed KeyringKind. Signature locations indicate configuration,
    # not proof of signature validation or a trusted signing identity.
    for field in ("MetadataUriSig", "FilenameCacheSig"):
        value = item.get(field)
        if isinstance(value, str) and len(value) <= 4096:
            try:
                if urlsplit(value).path.endswith(".jcat"):
                    return "jcat"
            except ValueError:
                pass
    return "unknown"


def _age(mtime, now):
    if type(mtime) is int and 0 < mtime <= now:
        return now - mtime
    return None


def _metadata_status(kind, enabled, mtime, age, refresh_error, max_age_seconds):
    if not enabled:
        return "disabled"
    if refresh_error:
        return "refresh_failed"
    if kind != "download":
        return "not_applicable"
    if age is not None:
        return "fresh" if age <= max_age_seconds else "stale"
    if type(mtime) is int and mtime in UNAVAILABLE_MTIME:
        return "never_refreshed"
    return "unknown"


def classify_collection(
    stdout: str | None, *, now: int, tool_available: bool = True,
    exit_code: int = 0, max_age_seconds: int = DEFAULT_MAX_AGE,
    refresh_errors: dict[str, str] | None = None,
    last_verified_refresh: dict[str, int] | None = None,
) -> RemoteInventory:
    """Project only reviewed fields. Time values use UTC epoch seconds.

    fwupd supplies the cached metadata mtime. Pass refresh failures and any
    previously verified cache mtime separately from the captured JSON.
    """
    if type(now) is not int or not 0 < now < 2**63:
        raise ValueError("now must be an epoch timestamp in seconds")
    if type(max_age_seconds) is not int or max_age_seconds < 0:
        raise ValueError("max_age_seconds must be a nonnegative integer")
    if not tool_available:
        return {"status": "missing_tool", "remotes": []}
    if type(exit_code) is not int or exit_code != 0:
        return {"status": "collection_failed", "remotes": []}
    if stdout is None or stdout == "":
        return {"status": "empty", "remotes": []}
    if not isinstance(stdout, str):
        return {"status": "invalid_json", "remotes": []}
    if len(stdout) > MAX_OUTPUT:
        return {"status": "oversized", "remotes": []}
    try:
        if len(stdout.encode("utf-8")) > MAX_OUTPUT:
            return {"status": "oversized", "remotes": []}
        if not stdout.strip():
            return {"status": "empty", "remotes": []}
        payload = json.loads(stdout, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)
    except (ValueError, RecursionError):
        return {"status": "invalid_json", "remotes": []}

    entries = payload.get("Remotes") if isinstance(payload, dict) else None
    if not isinstance(entries, list) or len(entries) > MAX_REMOTES:
        return {"status": "invalid_inventory", "remotes": []}
    if not entries:
        return {"status": "empty", "remotes": []}

    remotes = []
    seen = set()
    for item in entries:
        if not isinstance(item, dict):
            return {"status": "invalid_inventory", "remotes": []}
        identifier, kind, enabled = item.get("Id"), item.get("Kind"), item.get("Enabled")
        if (not isinstance(identifier, str) or not REMOTE_ID.fullmatch(identifier)
                or identifier in seen or kind not in KINDS or type(enabled) is not bool):
            return {"status": "invalid_inventory", "remotes": []}
        seen.add(identifier)
        signing = _signing(item)
        testing = "testing" in re.split(r"[_.-]", identifier.lower())
        trust = "untrusted" if testing or signing in ("none", "unknown") else "review_required"

        mtime = item.get("Mtime")
        age = _age(mtime, now) if kind == "download" else None
        error = (refresh_errors or {}).get(identifier)
        refresh_error = (error if error in FAILURES else "failed") if error else None
        if refresh_error and kind == "download":
            verified_age = _age((last_verified_refresh or {}).get(identifier), now)
            if verified_age is not None:
                age = verified_age
        remotes.append({
            "id": identifier, "kind": kind, "enabled": enabled, "signing": signing,
            "trust": trust, "metadata_host": _metadata_host(item.get("MetadataUri")),
            "metadata_age_seconds": age, "refresh_error": refresh_error,
            "metadata_status": _metadata_status(kind, enabled, mtime, age, refresh_error, max_age_seconds),
        })
    return {"status": "collected", "remotes": remotes}
