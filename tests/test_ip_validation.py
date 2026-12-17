"""Real public IP filtering: only globally routable internet addresses are 'real public'."""

import unittest

from _support import PUB1  # noqa: F401  (adds the project to sys.path)
from ip_utils import INTERNAL, PUBLIC, REJECTED, classify_ip, is_real_public_ip
from threat_checker import INTERNAL_STATUS, INVALID_STATUS, ThreatChecker

PRIVATE = ["10.0.0.5", "10.255.255.254", "172.16.0.1", "172.26.208.1", "172.31.255.255", "192.168.1.10"]
LOOPBACK = ["127.0.0.1", "127.8.8.8", "::1"]
RFC5737 = ["192.0.2.1", "192.0.2.255", "198.51.100.7", "203.0.113.45", "2001:db8::1"]
MALFORMED = ["", "   ", "not-an-ip", "999.1.1.1", "1.2.3", "1.2.3.4.5", "8.8.8.8/32", "abc::zz", None]
OTHER_BOGONS = ["0.0.0.0", "224.0.0.1", "169.254.10.1", "fe80::1", "240.0.0.1", "255.255.255.255"]
PUBLIC_IPS = ["8.8.8.8", "1.1.1.1", PUB1, " 8.8.4.4 ", "2606:4700:4700::1111"]


class IsRealPublicIpTests(unittest.TestCase):
    def test_public_ips_pass(self):
        for ip in PUBLIC_IPS:
            with self.subTest(ip=ip):
                self.assertTrue(is_real_public_ip(ip))
                self.assertEqual(classify_ip(ip).kind, PUBLIC)

    def test_private_rejected(self):
        for ip in PRIVATE:
            with self.subTest(ip=ip):
                self.assertFalse(is_real_public_ip(ip))
                self.assertEqual(classify_ip(ip).kind, INTERNAL)

    def test_loopback_rejected(self):
        for ip in LOOPBACK:
            with self.subTest(ip=ip):
                self.assertFalse(is_real_public_ip(ip))
                self.assertEqual(classify_ip(ip).kind, INTERNAL)

    def test_rfc5737_documentation_ranges_rejected(self):
        for ip in RFC5737:
            with self.subTest(ip=ip):
                self.assertFalse(is_real_public_ip(ip))
                self.assertEqual(classify_ip(ip).kind, REJECTED)
                self.assertIn("documentation", classify_ip(ip).reason)

    def test_malformed_rejected_without_raising(self):
        for value in MALFORMED:
            with self.subTest(value=value):
                self.assertFalse(is_real_public_ip(value))
                info = classify_ip(value)
                self.assertEqual(info.kind, REJECTED)
                self.assertIsNone(info.ip)

    def test_other_bogons_rejected(self):
        for ip in OTHER_BOGONS:
            with self.subTest(ip=ip):
                self.assertFalse(is_real_public_ip(ip))
                self.assertEqual(classify_ip(ip).kind, REJECTED)

    def test_canonical_form(self):
        self.assertEqual(classify_ip(" 2606:4700:4700:0:0:0:0:1111 ").ip, "2606:4700:4700::1111")


class LocalClassificationTests(unittest.TestCase):
    """Non-public IPs are classified locally: no API call and no invented reputation score."""

    def test_private_is_internal_without_api(self):
        result = ThreatChecker.classify_locally("192.168.1.10")
        self.assertEqual(result["status"], INTERNAL_STATUS)
        self.assertEqual(result["abuse_score"], 0)

    def test_test_range_is_invalid_with_no_score(self):
        result = ThreatChecker.classify_locally("203.0.113.45")
        self.assertEqual(result["status"], INVALID_STATUS)
        self.assertIsNone(result["abuse_score"])
        self.assertIn("RFC 5737", result["error"])

    def test_public_needs_lookup(self):
        self.assertIsNone(ThreatChecker.classify_locally("8.8.8.8"))


if __name__ == "__main__":
    unittest.main()
