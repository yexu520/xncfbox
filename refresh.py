#!/usr/bin/env python3
"""Build a residential-only xncfbox manifest.

Residential-only fork of the upstream xncfbox refresh tool
(worker/xncfbox/refresh.py in hanhaoops/xnvgatebox, GPL-3.0-only).

Two gates, both must pass before a node is published:

  Gate 1 -- SSTP check (unchanged from upstream): the deployed Worker
  connects to the VPN Gate SSTP node twice; both runs must return the
  same public exit IP, matching the candidate hostname/port.
  Gate 2 -- Residential check (new in this fork): the exit IP is looked
  up with an IP-intelligence provider and classified. Only
  ``strict_residential`` (default mode) or ``strict`` + ``likely``
  (XNCFBOX_RESIDENTIAL_MODE=likely) are accepted. Datacenter/hosting,
  mobile, business, unknown, missing-field and conflicting-evidence
  IPs are rejected and never enter the manifest.

Pure Python standard library only. No new dependencies.
"""
from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path


CSV_URLS = (
    "https://www.vpngate.net/api/iphone/",
    "https://download.vpngate.jp/api/iphone/",
)
HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.opengw\.net$", re.I)
IP_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
RULE_VERSION = "residential-1"
CACHE_TTL_SECONDS = 24 * 3600

# Consumer / home-broadband ISP name fragments. Used only for the
# "likely_residential" class: an ISP-type ASN whose name matches one of
# these, with hosting explicitly False, is treated as likely home
# broadband. The list is deliberately conservative; an ISP not listed
# here can still qualify as strict_residential if the provider says
# is_residential=True explicitly.
CONSUMER_ISP_PATTERNS = (
    "comcast", "xfinity", "spectrum", "charter", "at&t", "att ",
    "verizon", "fios", "cox", "optimum", "frontier", "centurylink",
    "lumen", "ntt", "kddi", "softbank", "au ", "j:com", "jcom",
    "bt ", "british telecom", "virgin media", "sky broadband",
    "orange", "sfr", "free sas", "bouygues", "deutsche telekom",
    "telekom", "vodafone", "o2 ", "telefonica", "movistar",
    "tim ", "wind tre", "fastweb", "telia", "telenor", "telstra",
    "optus", "rogers", "bell canada", "shaw", "videotron",
    "pldt", "globe telecom", "chunghwa", "kt corporation",
    "sk broadband", "lg uplus", "singtel", "starhub",
)

_CACHE_LOCK = threading.Lock()


def fail(message: str) -> None:
    raise SystemExit("xncfbox refresh: " + message)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def public_ipv4(value: str) -> bool:
    if not isinstance(value, str) or not IP_RE.fullmatch(value):
        return False
    parts = [int(part) for part in value.split(".")]
    if any(part > 255 for part in parts):
        return False
    a, b, *_ = parts
    return a not in (0, 10, 127, 169, 192) and a < 224 and not (a == 100 and 64 <= b <= 127) and not (a == 172 and 16 <= b <= 31)


def int_value(value: str, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _flag(value):
    return value if type(value) is bool else None


# ---------------------------------------------------------------------------
# Residential classification
# ---------------------------------------------------------------------------

def _as_asn(value) -> str | None:
    """Normalise an ASN value to 'AS<number>' or None."""
    if isinstance(value, dict):
        value = value.get("asn") or value.get("number")
    if isinstance(value, int):
        value = str(value)
    if not isinstance(value, str):
        return None
    value = value.strip().upper()
    if value.isdigit():
        value = "AS" + value
    return value if re.fullmatch(r"AS[0-9]+", value) else None


def _norm_str(value):
    return value.strip() if isinstance(value, str) and value.strip() else None


def normalize_intelligence(raw: dict, provider: str) -> dict:
    """Normalise a provider response into one common shape.

    Providers differ in field names; this keeps the classifier provider
    agnostic. Supported shapes:
      * api.ipapi.is -- top-level is_residential/is_hosting/is_datacenter/
        is_mobile/is_proxy/is_vpn, asn{asn,org,descr,type}, company{name,
        type}, location{country_code}.
      * ipwho.is -- connection{asn,org,isp,type}, country_code.
      * Custom template (upstream classifier shape) -- privacy{is_residential,
        is_hosting, is_mobile, is_proxy, is_vpn}, asn{asn,name,org,type},
        company{name,type}, country_code.
    """
    if not isinstance(raw, dict):
        raw = {}
    privacy = raw.get("privacy") if isinstance(raw.get("privacy"), dict) else {}
    asn_d = raw.get("asn") if isinstance(raw.get("asn"), dict) else {}
    company = raw.get("company") if isinstance(raw.get("company"), dict) else {}
    connection = raw.get("connection") if isinstance(raw.get("connection"), dict) else {}
    location = raw.get("location") if isinstance(raw.get("location"), dict) else {}

    ip = _norm_str(raw.get("ip"))
    country = _norm_str(location.get("country_code") or raw.get("country_code")
                        or raw.get("country"))
    if country and len(country) == 2:
        country = country.upper()
    elif isinstance(raw.get("country"), dict):
        country = _norm_str(raw["country"].get("iso_code"))
        country = country.upper() if country else None
    else:
        country = None

    asn = _as_asn(asn_d.get("asn") or connection.get("asn") or raw.get("asn"))
    isp = (_norm_str(company.get("name")) or _norm_str(asn_d.get("org"))
           or _norm_str(asn_d.get("descr")) or _norm_str(asn_d.get("name"))
           or _norm_str(connection.get("isp")) or _norm_str(connection.get("org"))
           or _norm_str(raw.get("isp")))
    network_type = _norm_str(asn_d.get("type") or company.get("type")
                             or connection.get("type") or raw.get("network_type"))
    network_type = network_type.lower() if network_type else ""

    # ipwho.is encodes the class in connection.type, e.g. "residential".
    is_residential = _flag(privacy.get("is_residential", raw.get("is_residential")))
    is_hosting = _flag(privacy.get("is_hosting", raw.get("is_hosting")))
    is_mobile = _flag(privacy.get("is_mobile", raw.get("is_mobile")))
    if network_type == "residential" and is_residential is None:
        is_residential = True
    if network_type == "residential" and is_hosting is None:
        is_hosting = False
    if network_type in ("hosting", "datacenter", "data center") and is_hosting is None:
        is_hosting = True
    if raw.get("is_datacenter") is True and is_hosting is None:
        is_hosting = True
    if raw.get("is_datacenter") is True and is_residential is None:
        is_residential = False
    if network_type in ("mobile", "cellular") and is_mobile is None:
        is_mobile = True

    return {
        "ip": ip, "country": country, "asn": asn, "isp": isp,
        "network_type": network_type,
        "is_residential": is_residential, "is_hosting": is_hosting,
        "is_mobile": is_mobile,
        "is_proxy": _flag(privacy.get("is_proxy", raw.get("is_proxy"))),
        "is_vpn": _flag(privacy.get("is_vpn", raw.get("is_vpn"))),
        "provider": provider,
    }


def classify_residential(norm: dict, expected_ip: str) -> dict:
    """Classify one exit IP. Only strict/likely residential pass.

    Returns a dict with ip_type, reason, confidence, and the evidence
    fields. Anything that is not strict_residential / likely_residential
    is a rejection: the caller must drop the node.
    """
    base = {"ip": expected_ip, "country": norm.get("country"),
            "asn": norm.get("asn"), "isp": norm.get("isp"),
            "residential": norm.get("is_residential"),
            "hosting": norm.get("is_hosting"),
            "mobile": norm.get("is_mobile"),
            "proxy": norm.get("is_proxy"), "vpn": norm.get("is_vpn"),
            "provider": norm.get("provider")}

    def reject(ip_type, reason, confidence="high"):
        return {**base, "ip_type": ip_type, "reason": reason,
                "confidence": confidence}

    if norm.get("ip") and norm["ip"] != expected_ip:
        return reject("unknown", "intelligence_ip_mismatch")
    residential = norm.get("is_residential")
    hosting = norm.get("is_hosting")
    mobile = norm.get("is_mobile")
    kind = (norm.get("network_type") or "").lower()
    country, asn, isp = norm.get("country"), norm.get("asn"), norm.get("isp")
    dc = hosting is True or kind in ("hosting", "datacenter", "data center")
    mob = mobile is True or kind in ("mobile", "cellular")
    business = kind in ("business", "enterprise", "education", "government")
    conflict = sum((dc, mob, business)) > 1 or (residential is True and (dc or mob or business))
    if conflict:
        return reject("unknown", "conflicting_network_evidence")
    if dc:
        return reject("datacenter", "explicit_hosting")
    if mob:
        return reject("mobile", "explicit_mobile")
    if business:
        return reject("business_isp", "explicit_business")
    if residential is True and hosting is False and country and asn and isp:
        return {**base, "ip_type": "strict_residential",
                "reason": "explicit_residential", "confidence": "high"}
    consumer = bool(isp and any(p in isp.casefold() for p in CONSUMER_ISP_PATTERNS))
    if (residential is not False and hosting is False and kind == "isp"
            and consumer and country and asn and isp):
        return {**base, "ip_type": "likely_residential",
                "reason": "consumer_isp_no_hosting", "confidence": "medium"}
    return reject("unknown", "insufficient_fields", confidence="unknown")


# ---------------------------------------------------------------------------
# Intelligence fetching + cache
# ---------------------------------------------------------------------------

def _cache_path() -> Path:
    return Path(os.getenv("XNCFBOX_INTELLIGENCE_CACHE",
                         "data/xncfbox/intelligence-cache.json"))


def _load_cache(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_cache(path: Path, cache: dict) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_text(json.dumps(cache, ensure_ascii=False, indent=2) + "\n")
        tmp.replace(path)
    except OSError:
        pass  # Cache is best-effort; a failed cache write must not fail a run.


def _http_json(url: str, headers: dict, timeout: float = 15.0) -> dict:
    request = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read(256_000))


def _fetch_from_provider(ip: str) -> dict | None:
    """Query intelligence providers in order; return a classification."""
    template = os.getenv("INTELLIGENCE_URL_TEMPLATE", "").strip()
    if template:
        if not template.startswith("https://") or "{ip}" not in template:
            raise ValueError("invalid_intelligence_template")
        headers = {"User-Agent": "xncfbox-residential/1"}
        token = os.getenv("INTELLIGENCE_TOKEN", "").strip()
        if token:
            headers["X-API-Key"] = token
        raw = _http_json(template.replace("{ip}", urllib.parse.quote(ip)), headers)
        return classify_residential(normalize_intelligence(raw, "custom"), ip)

    # Primary: api.ipapi.is (no API key needed by default).
    try:
        raw = _http_json(f"https://api.ipapi.is/?q={urllib.parse.quote(ip)}",
                         {"User-Agent": "xncfbox-residential/1"})
        norm = normalize_intelligence(raw, "ipapi.is")
        # Missing fields = provider could not identify the IP; fall through.
        if norm.get("asn") or norm.get("isp") or norm.get("country"):
            return classify_residential(norm, ip)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            OSError, ValueError):
        pass
    # Fallback: ipwho.is (no API key needed by default).
    raw = _http_json(f"https://ipwho.is/{urllib.parse.quote(ip)}",
                     {"User-Agent": "xncfbox-residential/1"})
    if isinstance(raw, dict) and raw.get("success") is False:
        return classify_residential(normalize_intelligence(raw, "ipwho.is"), ip)
    return classify_residential(normalize_intelligence(raw, "ipwho.is"), ip)


def fetch_residential(ip: str) -> dict | None:
    """Classify an exit IP, using the 24h cache when possible.

    Returns the classification dict, or None if no provider could be
    reached at all (caller must reject the node: no evidence = no publish).
    """
    path = _cache_path()
    with _CACHE_LOCK:
        cache = _load_cache(path)
        entry = cache.get(ip) if isinstance(cache.get(ip), dict) else None
        if entry:
            try:
                queried = datetime.fromisoformat(str(entry["queried_at"]).replace("Z", "+00:00"))
                if utc_now() - queried < timedelta(seconds=CACHE_TTL_SECONDS):
                    result = dict(entry.get("classification") or {})
                    result["cache_hit"] = True
                    return result
            except (ValueError, TypeError, KeyError):
                pass
    try:
        result = _fetch_from_provider(ip)
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError,
            OSError, ValueError):
        return None
    if result is None:
        return None
    result = dict(result)
    result["cache_hit"] = False
    with _CACHE_LOCK:
        cache = _load_cache(path)
        cache[ip] = {"queried_at": iso(utc_now()), "classification": result}
        _save_cache(path, cache)
    return result


# ---------------------------------------------------------------------------
# VPN Gate CSV + Worker SSTP check (unchanged from upstream, except the
# residential gate added in check_node)
# ---------------------------------------------------------------------------

def parse_csv(data: bytes) -> list[dict]:
    """Parse only the data columns needed by the Cloudflare refresh."""
    try:
        lines = data.decode("utf-8-sig").splitlines()
    except UnicodeDecodeError:
        raise ValueError("csv_encoding") from None
    if len(lines) < 2 or lines[0].strip() != "*vpn_servers" or not lines[1].startswith("#HostName,"):
        raise ValueError("csv_format")
    reader = csv.DictReader(io.StringIO("\n".join([lines[1][1:]] + [line for line in lines[2:] if line and not line.startswith("*")])) )
    required = {"HostName", "CountryShort", "OpenVPN_ConfigData_Base64"}
    if not required.issubset(reader.fieldnames or set()):
        raise ValueError("csv_columns")
    candidates: dict[str, dict] = {}
    for row in reader:
        host = (row.get("HostName") or "").strip().lower()
        if "." not in host:
            host += ".opengw.net"
        if not HOST_RE.fullmatch(host):
            continue
        country = (row.get("CountryShort") or "").strip().upper()
        if not re.fullmatch(r"[A-Z]{2}", country):
            country = "UN"
        encoded = row.get("OpenVPN_ConfigData_Base64") or ""
        # The profile is only used as a conservative signal that this is a
        # real VPN Gate row; it is never executed or published.
        try:
            if len(encoded) > 180_000:
                continue
            base64.b64decode(encoded, validate=True)
        except (ValueError, TypeError):
            continue
        item = {"hostname": host, "country": country, "score": int_value(row.get("Score"))}
        previous = candidates.get(host)
        if previous is None or item["score"] > previous["score"]:
            candidates[host] = item
    return sorted(candidates.values(), key=lambda item: (-item["score"], item["hostname"]))


def fetch_csv(timeout: float = 30.0) -> bytes:
    urls = tuple(filter(None, (os.getenv("XNCFBOX_CSV_URL", "").strip(), *CSV_URLS)))
    last_error = "csv_unavailable"
    for url in urls:
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "xncfbox-refresh/1"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = response.read(8_000_000)
            parse_csv(data)
            return data
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            last_error = type(exc).__name__.lower()
    fail(last_error)


def worker_origin() -> str:
    # No default: WORKER_URL must come from the environment. Never point
    # at the upstream author's Worker by default.
    raw = os.getenv("WORKER_URL", "").strip().rstrip("/")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme != "https" or not parsed.hostname or parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        fail("invalid_worker_url")
    return "https://" + parsed.hostname + (":" + str(parsed.port) if parsed.port else "")


def residential_mode() -> str:
    mode = os.getenv("XNCFBOX_RESIDENTIAL_MODE", "strict").strip().lower()
    return mode if mode in ("strict", "likely") else "strict"


def check_node(origin: str, token: str, node: dict, timeout: float) -> dict | None:
    """Gate 1 (SSTP) then Gate 2 (residential). Return the node or None."""
    proxy = f"sstp://vpn:vpn@{node['hostname']}:443"
    url = origin + "/check?" + urllib.parse.urlencode({"proxy": proxy})
    observed: list[str] = []
    for _ in range(2):
        try:
            request = urllib.request.Request(url, headers={"Authorization": "Bearer " + token, "User-Agent": "xncfbox-refresh/1"})
            with urllib.request.urlopen(request, timeout=timeout) as response:
                payload = json.loads(response.read(64_000))
            if payload.get("type") != "sstp" or payload.get("success") is not True:
                return None
            if payload.get("hostname", "").lower() != node["hostname"] or payload.get("port") != 443:
                return None
            ip = (payload.get("exit") or {}).get("ip")
            if not public_ipv4(ip):
                return None
            observed.append(ip)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError):
            return None
    if len(observed) != 2 or observed[0] != observed[1]:
        return None
    exit_ip = observed[0]

    # Gate 2: residential classification. No evidence = reject.
    evidence = fetch_residential(exit_ip)
    if evidence is None:
        return None
    allowed = {"strict_residential"} if residential_mode() == "strict" else {"strict_residential", "likely_residential"}
    if evidence.get("ip_type") not in allowed:
        return None
    now = utc_now()
    expires = now + timedelta(seconds=int(os.getenv("XNCFBOX_MANIFEST_TTL_SECONDS", "3600")))
    return {
        "node_id": "vpngate-" + re.sub(r"[^a-z0-9-]", "-", node["hostname"].lower()),
        "hostname": node["hostname"],
        "country": evidence.get("country") or node["country"],
        "sstp_host": node["hostname"],
        "sstp_port": 443,
        "expected_exit_ip": exit_ip,
        "actual_exit_ip": exit_ip,
        "verified_at": iso(now),
        "expires_at": iso(expires),
        "ip_type": evidence["ip_type"],
        "asn": evidence.get("asn"),
        "isp": evidence.get("isp"),
        "residential_evidence": {
            "residential": evidence.get("residential"),
            "hosting": evidence.get("hosting"),
            "confidence": evidence.get("confidence"),
            "reason": evidence.get("reason"),
            "provider": evidence.get("provider"),
        },
    }


def main() -> int:
    token = os.getenv("CHECKER_TOKEN", "").strip()
    if not token:
        fail("checker_token_missing")
    origin = worker_origin()
    # Default 50 (up from upstream 20): most candidates are filtered out
    # by the residential gate, so more candidates are needed per run.
    candidate_limit = max(1, min(int(os.getenv("XNCFBOX_CANDIDATE_LIMIT", "50")), 100))
    max_nodes = max(1, min(int(os.getenv("XNCFBOX_MAX_NODES", "3")), 20))
    output = Path(os.getenv("CF_MANIFEST_PATH", "data/xncfbox/cf_manifest.json"))
    nodes = parse_csv(fetch_csv())[:candidate_limit]
    if not nodes:
        fail("no_candidates")
    verified: list[dict] = []
    workers = max(1, min(int(os.getenv("XNCFBOX_CHECK_CONCURRENCY", "3")), 8))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(check_node, origin, token, node, 35.0) for node in nodes]
        for future in as_completed(futures):
            result = future.result()
            if result:
                verified.append(result)
                if len(verified) >= max_nodes:
                    break
    if not verified:
        # Do NOT write a manifest. The Worker keeps serving the previous
        # manifest until it expires; after that /sub returns
        # manifest_unavailable. Never publish a non-residential fallback.
        fail("no_residential_nodes")
    generated = utc_now()
    manifest = {
        "schema_version": 1,
        "kind": "vpngate_cf_validated_nodes",
        "generated_at": iso(generated),
        "expires_at": min(node["expires_at"] for node in verified),
        "scope": "tcp_ipv4_ws",
        "data_plane": {"base_path": "/"},
        "residential_only": True,
        "residential_mode": residential_mode(),
        "nodes": sorted(verified, key=lambda node: node["node_id"]),
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"status": "passed", "candidates": len(nodes),
                      "verified": len(verified), "output": str(output),
                      "residential_mode": residential_mode()}))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except (ValueError, OSError, TypeError, KeyError):
        fail("invalid_input_or_filesystem_error")
