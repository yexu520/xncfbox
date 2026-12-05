"""Tests for refresh.py in the residential-only fork.

Adapted from the upstream tests/test_xncfbox_refresh.py: refresh.py now
lives at the project root (not worker/xncfbox/), and check_node has a
second gate (residential classification) which is mocked here -- no live
Cloudflare, VPN Gate or intelligence API is called.
"""
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import refresh


CSV = b"""*vpn_servers\n#HostName,IP,CountryShort,Score,OpenVPN_ConfigData_Base64\nvpn123,1.2.3.4,US,100,QUJD\nvpn123,1.2.3.4,US,50,QUJD\n"""

STRICT = {
    "ip_type": "strict_residential", "reason": "explicit_residential",
    "confidence": "high", "residential": True, "hosting": False,
    "mobile": False, "asn": "AS7922", "isp": "Comcast Cable Communications, LLC",
    "country": "US", "provider": "ipapi.is", "cache_hit": False,
}


class RefreshTests(unittest.TestCase):
    def test_parse_csv_is_self_contained(self):
        rows = refresh.parse_csv(CSV)
        self.assertEqual(rows, [{"hostname": "vpn123.opengw.net", "country": "US", "score": 100}])

    def test_check_node_requires_two_matching_exits_and_residential(self):
        responses = iter([
            {"type": "sstp", "success": True, "hostname": "vpn123.opengw.net", "port": 443, "exit": {"ip": "8.8.8.8"}},
            {"type": "sstp", "success": True, "hostname": "vpn123.opengw.net", "port": 443, "exit": {"ip": "8.8.8.8"}},
        ])

        class Response:
            def __enter__(self): return self
            def __exit__(self, *_): return None
            def read(self, _): return json.dumps(next(responses)).encode()

        with patch.object(refresh.urllib.request, "urlopen", return_value=Response()), \
                patch.object(refresh, "fetch_residential", return_value=dict(STRICT)):
            node = refresh.check_node("https://xncfbox.example", "token", {"hostname": "vpn123.opengw.net", "country": "US", "score": 1}, 1)
        self.assertEqual(node["expected_exit_ip"], "8.8.8.8")
        self.assertEqual(node["actual_exit_ip"], "8.8.8.8")
        self.assertEqual(node["ip_type"], "strict_residential")
        self.assertEqual(node["asn"], "AS7922")
        self.assertEqual(node["residential_evidence"]["reason"], "explicit_residential")

    def test_check_node_rejects_non_residential_after_sstp_pass(self):
        responses = iter([
            {"type": "sstp", "success": True, "hostname": "vpn123.opengw.net", "port": 443, "exit": {"ip": "8.8.8.8"}},
            {"type": "sstp", "success": True, "hostname": "vpn123.opengw.net", "port": 443, "exit": {"ip": "8.8.8.8"}},
        ])

        class Response:
            def __enter__(self): return self
            def __exit__(self, *_): return None
            def read(self, _): return json.dumps(next(responses)).encode()

        datacenter = dict(STRICT, ip_type="datacenter", reason="explicit_hosting", hosting=True)
        with patch.object(refresh.urllib.request, "urlopen", return_value=Response()), \
                patch.object(refresh, "fetch_residential", return_value=datacenter):
            node = refresh.check_node("https://xncfbox.example", "token", {"hostname": "vpn123.opengw.net", "country": "US", "score": 1}, 1)
        self.assertIsNone(node)


if __name__ == "__main__":
    unittest.main()
