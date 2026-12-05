"""Unit tests for the residential classifier in refresh.py.

No live network is used: all provider responses are inline fixtures,
and the cache tests use a temporary directory.
"""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import refresh

IP = "203.0.113.10"


def ipapi_fixture(**overrides):
    data = {
        "ip": IP, "is_bogon": False, "is_mobile": False,
        "is_datacenter": False, "is_tor": False, "is_proxy": False,
        "is_vpn": False, "is_abuser": False,
        "is_residential": True, "is_hosting": False,
        "company": {"name": "Comcast Cable Communications, LLC", "type": "isp"},
        "asn": {"asn": 7922, "org": "Comcast Cable Communications, LLC", "type": "isp"},
        "location": {"country": "United States", "country_code": "US"},
    }
    data.update(overrides)
    return data


def ipwho_fixture(**overrides):
    data = {
        "ip": IP, "success": True, "type": "IPv4",
        "country": "Japan", "country_code": "JP",
        "connection": {"asn": 4713, "org": "NTT Communications Corporation",
                       "isp": "Open Computer Network", "domain": "ocn.ne.jp",
                       "type": "residential"},
    }
    data.update(overrides)
    return data


class ClassifyTests(unittest.TestCase):
    def classify(self, raw, provider="ipapi.is"):
        return refresh.classify_residential(refresh.normalize_intelligence(raw, provider), IP)

    def test_strict_residential(self):
        r = self.classify(ipapi_fixture())
        self.assertEqual(r["ip_type"], "strict_residential")
        self.assertEqual(r["confidence"], "high")
        self.assertEqual(r["asn"], "AS7922")
        self.assertEqual(r["country"], "US")

    def test_likely_residential_consumer_isp_no_explicit_flag(self):
        raw = ipapi_fixture(is_residential=None)
        raw.pop("is_residential")
        r = self.classify(raw)
        self.assertEqual(r["ip_type"], "likely_residential")
        self.assertEqual(r["confidence"], "medium")

    def test_ipwho_residential_type_is_strict_via_type_field(self):
        # ipwho.is has no is_residential boolean; connection.type=residential
        # normalises to is_residential=True, and NTT is a consumer ISP.
        r = self.classify(ipwho_fixture(), provider="ipwho.is")
        self.assertEqual(r["ip_type"], "strict_residential")

    def test_datacenter_rejected(self):
        raw = ipapi_fixture(is_residential=False, is_hosting=True, is_datacenter=True,
                            company={"name": "DigitalOcean, LLC", "type": "hosting"},
                            asn={"asn": 14061, "org": "DigitalOcean, LLC", "type": "hosting"})
        r = self.classify(raw)
        self.assertEqual(r["ip_type"], "datacenter")

    def test_mobile_rejected(self):
        raw = ipapi_fixture(is_residential=False, is_mobile=True,
                            asn={"asn": 21928, "org": "T-Mobile USA, Inc.", "type": "mobile"})
        r = self.classify(raw)
        self.assertEqual(r["ip_type"], "mobile")

    def test_unknown_missing_fields_rejected(self):
        # No ASN/ISP/country at all: insufficient evidence, never a pass.
        r = self.classify({"ip": IP})
        self.assertEqual(r["ip_type"], "unknown")
        self.assertEqual(r["reason"], "insufficient_fields")

    def test_conflicting_evidence_rejected(self):
        raw = ipapi_fixture(is_residential=True, is_hosting=True, is_datacenter=True)
        r = self.classify(raw)
        self.assertEqual(r["ip_type"], "unknown")
        self.assertEqual(r["reason"], "conflicting_network_evidence")

    def test_ip_mismatch_rejected(self):
        raw = ipapi_fixture(ip="198.51.100.99")
        r = self.classify(raw)
        self.assertEqual(r["ip_type"], "unknown")
        self.assertEqual(r["reason"], "intelligence_ip_mismatch")

    def test_business_isp_rejected(self):
        raw = ipapi_fixture(is_residential=False,
                            company={"name": "Example Corp", "type": "business"},
                            asn={"asn": 12345, "org": "Example Corp", "type": "business"})
        r = self.classify(raw)
        self.assertEqual(r["ip_type"], "business_isp")

    def test_residential_mode_default_strict(self):
        with patch.dict("os.environ", {}, clear=False):
            import os
            os.environ.pop("XNCFBOX_RESIDENTIAL_MODE", None)
            self.assertEqual(refresh.residential_mode(), "strict")

    def test_residential_mode_likely(self):
        with patch.dict("os.environ", {"XNCFBOX_RESIDENTIAL_MODE": "likely"}):
            self.assertEqual(refresh.residential_mode(), "likely")


class CacheTests(unittest.TestCase):
    def test_cache_hit_avoids_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "intelligence-cache.json"
            with patch.dict("os.environ", {"XNCFBOX_INTELLIGENCE_CACHE": str(cache_path)}):
                classification = {"ip_type": "strict_residential", "reason": "explicit_residential",
                                  "confidence": "high", "residential": True, "hosting": False,
                                  "asn": "AS7922", "isp": "Comcast", "country": "US",
                                  "provider": "ipapi.is"}
                refresh._save_cache(cache_path, {IP: {"queried_at": refresh.iso(refresh.utc_now()),
                                                      "classification": classification}})
                with patch.object(refresh, "_fetch_from_provider",
                                  side_effect=AssertionError("network must not be called")):
                    result = refresh.fetch_residential(IP)
                self.assertEqual(result["ip_type"], "strict_residential")
                self.assertTrue(result["cache_hit"])

    def test_cache_miss_fetches_and_stores(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_path = Path(tmp) / "intelligence-cache.json"
            classification = {"ip_type": "likely_residential", "reason": "consumer_isp_no_hosting",
                              "confidence": "medium", "residential": None, "hosting": False,
                              "asn": "AS7922", "isp": "Comcast", "country": "US",
                              "provider": "ipapi.is"}
            with patch.dict("os.environ", {"XNCFBOX_INTELLIGENCE_CACHE": str(cache_path)}), \
                    patch.object(refresh, "_fetch_from_provider", return_value=dict(classification)):
                result = refresh.fetch_residential(IP)
            self.assertEqual(result["ip_type"], "likely_residential")
            self.assertFalse(result["cache_hit"])
            saved = json.loads(cache_path.read_text())
            self.assertEqual(saved[IP]["classification"]["ip_type"], "likely_residential")


class PublishTests(unittest.TestCase):
    """publish_manifest.py must refuse a mixed / zero-residential manifest."""

    def _manifest(self, nodes):
        return {"schema_version": 1, "kind": "vpngate_cf_validated_nodes",
                "generated_at": "2030-01-01T00:00:00Z", "expires_at": "2030-01-01T01:00:00Z",
                "scope": "tcp_ipv4_ws", "data_plane": {"base_path": "/"},
                "residential_only": True, "residential_mode": "strict", "nodes": nodes}

    def _node(self, **overrides):
        node = {"node_id": "n1", "hostname": "vpn123.opengw.net", "country": "US",
                "sstp_host": "vpn123.opengw.net", "sstp_port": 443,
                "expected_exit_ip": IP, "actual_exit_ip": IP,
                "verified_at": "2030-01-01T00:00:00Z", "expires_at": "2030-01-01T01:00:00Z",
                "ip_type": "strict_residential", "asn": "AS7922", "isp": "Comcast",
                "residential_evidence": {"residential": True, "hosting": False}}
        node.update(overrides)
        return node

    def _run_publish(self, manifest, expect_put=True):
        import publish_manifest
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "cf_manifest.json"
            path.write_text(json.dumps(manifest))
            env = {"CF_MANIFEST_PATH": str(path), "WORKER_URL": "https://example.workers.dev",
                   "ADMIN_TOKEN": "admin"}
            sent = {}

            class Response:
                def __enter__(self): return self
                def __exit__(self, *_): return None
                def read(self, _): return json.dumps({"status": "published", "nodes": 1}).encode()

            def fake_urlopen(request, timeout=None):
                sent["body"] = json.loads(request.data.decode())
                return Response()

            with patch.dict("os.environ", env):
                if expect_put:
                    with patch.object(publish_manifest.urllib.request, "urlopen", side_effect=fake_urlopen):
                        self.assertEqual(publish_manifest.main(), 0)
                    return sent["body"]
                with patch.object(publish_manifest.urllib.request, "urlopen",
                                 side_effect=AssertionError("must not PUT")):
                    with self.assertRaises(SystemExit) as ctx:
                        publish_manifest.main()
                    return str(ctx.exception)

    def test_mixed_manifest_filtered_and_published(self):
        # Filter rule: at least one residential node = accept, drop the rest.
        body = self._run_publish(self._manifest([self._node(), self._node(node_id="n2", ip_type="datacenter")]))
        self.assertEqual(len(body["nodes"]), 1)
        self.assertEqual(body["nodes"][0]["ip_type"], "strict_residential")

    def test_zero_residential_rejected_without_put(self):
        msg = self._run_publish(self._manifest([self._node(ip_type="unknown")]), expect_put=False)
        self.assertIn("manifest_zero_residential_nodes", msg)

    def test_empty_manifest_rejected_without_put(self):
        msg = self._run_publish(self._manifest([]), expect_put=False)
        self.assertIn("manifest_empty_or_expired", msg)


if __name__ == "__main__":
    unittest.main()
