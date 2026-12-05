#!/usr/bin/env python3
"""Publish one complete residential-only xncfbox manifest through the Worker.

Residential-only fork: in addition to the upstream checks (schema,
non-empty, not expired, no secret fields), every published node must be
strict_residential or likely_residential and expected_exit_ip must
equal actual_exit_ip.

Filter rule (same as the Worker): at least one residential node =
accept, non-residential nodes are dropped locally before PUT, zero
residential nodes = exit non-zero and do NOT PUT.
"""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


ALLOWED_IP_TYPES = {"strict_residential", "likely_residential"}


def fail(message: str) -> None:
    raise SystemExit("xncfbox publish: " + message)


def _is_residential_node(node) -> bool:
    return (isinstance(node, dict)
            and node.get("ip_type") in ALLOWED_IP_TYPES
            and node.get("expected_exit_ip") == node.get("actual_exit_ip")
            and bool(node.get("asn")) and bool(node.get("isp")))


def filter_residential_manifest(manifest: dict) -> dict | None:
    """Drop non-residential nodes; return the filtered manifest, or None
    if zero residential nodes remain (reject the whole publish)."""
    nodes = manifest.get("nodes")
    if not isinstance(nodes, list):
        return None
    kept = [node for node in nodes if _is_residential_node(node)]
    if not kept:
        return None
    filtered = dict(manifest)
    filtered["nodes"] = kept
    try:
        kept_expiry = min(datetime.fromisoformat(n["expires_at"].replace("Z", "+00:00")) for n in kept)
        orig_expiry = datetime.fromisoformat(manifest["expires_at"].replace("Z", "+00:00"))
        expiry = min(kept_expiry, orig_expiry)
        filtered["expires_at"] = expiry.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, TypeError, KeyError):
        pass
    return filtered


def main() -> int:
    path = Path(os.getenv("CF_MANIFEST_PATH", "data/xncfbox/cf_manifest.json"))
    if not path.is_file():
        fail("manifest_missing")
    try:
        manifest = json.loads(path.read_text())
        expiry = datetime.fromisoformat(manifest["expires_at"].replace("Z", "+00:00"))
    except (OSError, ValueError, TypeError, KeyError):
        fail("manifest_invalid")
    if manifest.get("schema_version") != 1 or manifest.get("kind") != "vpngate_cf_validated_nodes":
        fail("manifest_schema_mismatch")
    if not isinstance(manifest.get("nodes"), list) or not manifest["nodes"] or expiry <= datetime.now(timezone.utc):
        fail("manifest_empty_or_expired")
    if manifest.get("residential_only") is not True:
        fail("manifest_not_residential_only")
    # Filter rule: drop non-residential nodes locally; only reject (and
    # never PUT) when zero residential nodes remain.
    filtered = filter_residential_manifest(manifest)
    if filtered is None:
        fail("manifest_zero_residential_nodes")
    dropped = len(manifest["nodes"]) - len(filtered["nodes"])
    if dropped:
        # Rewrite the local file so diagnostics match what is published.
        path.write_text(json.dumps(filtered, ensure_ascii=False, indent=2) + "\n")
    flattened = json.dumps(filtered, ensure_ascii=False).lower()
    if any(field in flattened for field in ('"password"', '"token"', '"secret"', '"vless_uuid"')):
        fail("manifest_contains_secret_field")
    token = os.getenv("ADMIN_TOKEN", "")
    origin = os.getenv("WORKER_URL", "").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(origin)
    if not token or parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        fail("worker_credentials_missing")
    url = "https://" + parsed.hostname + (":" + str(parsed.port) if parsed.port else "") + "/api/manifest"
    body = json.dumps(filtered, ensure_ascii=False).encode()
    request = urllib.request.Request(url, data=body, method="PUT", headers={
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "User-Agent": "xncfbox-publish/1",
    })
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            payload = json.loads(response.read(64_000))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        fail("cloudflare_request_failed")
    if not isinstance(payload, dict) or payload.get("status") != "published":
        fail("worker_rejected")
    print(json.dumps({**payload, "dropped_non_residential": dropped}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except (OSError, ValueError, TypeError, KeyError):
        fail("invalid_input_or_filesystem_error")
