"""AbuseIPDB enrichment with every HTTP call mocked: no API quota, works offline."""

import os
import unittest
from unittest import mock

import requests

from _support import PUB1, PUB2, abuse_payload, http_response
import threat_checker
from threat_checker import ENV_VAR, ERROR_STATUS, ThreatChecker, enrich_findings

NO_DOTENV = mock.patch("threat_checker.load_dotenv")  # never read the real .env in tests


class ThreatCheckerTests(unittest.TestCase):
    def setUp(self):
        self.checker = ThreatChecker(api_key="test-key-not-real")
        self.get = mock.patch.object(self.checker._session, "get").start()
        self.addCleanup(mock.patch.stopall)

    def test_http_200_parsing_and_classification(self):
        for score, status in ((100, "Malicious"), (50, "Malicious"), (25, "Suspicious"), (10, "Suspicious"), (0, "Low Risk")):
            with self.subTest(score=score):
                self.get.return_value = http_response(200, abuse_payload(score))
                result = self.checker.check_ip(PUB1)
                self.assertEqual(result, {"ip": PUB1, "abuse_score": score, "country": "DE", "isp": "Example ISP",
                                          "total_reports": 7, "status": status})
        _args, kwargs = self.get.call_args
        self.assertEqual(kwargs["params"]["ipAddress"], PUB1)

    def test_non_public_ip_never_queried(self):
        for ip in ("192.168.1.10", "127.0.0.1", "203.0.113.45", "garbage"):
            self.checker.check_ip(ip)
        self.get.assert_not_called()

    def test_http_429_no_fake_score(self):
        self.get.return_value = http_response(429, headers={"Retry-After": "120"})
        result = self.checker.check_ip(PUB1)
        self.assertEqual(result["status"], ERROR_STATUS)
        self.assertIsNone(result["abuse_score"])
        self.assertTrue(result["rate_limited"])
        self.assertEqual(result["retry_after"], 120)
        self.assertIn("429", result["error"])

    def test_timeout_and_network_errors_no_fake_score(self):
        for exc, text in ((requests.Timeout(), "timed out"), (requests.ConnectionError(), "network error")):
            with self.subTest(exc=type(exc).__name__):
                self.get.side_effect = exc
                result = self.checker.check_ip(PUB1)
                self.assertEqual(result["status"], ERROR_STATUS)
                self.assertIsNone(result["abuse_score"])
                self.assertIn(text, result["error"])

    def test_rejected_key(self):
        self.get.return_value = http_response(401)
        result = self.checker.check_ip(PUB1)
        self.assertTrue(result["auth_failed"])
        self.assertIsNone(result["abuse_score"])

    def test_unexpected_body(self):
        self.get.return_value = http_response(200, {"unexpected": True})
        self.assertEqual(self.checker.check_ip(PUB1)["status"], ERROR_STATUS)

    def test_repr_hides_key(self):
        self.assertNotIn("test-key-not-real", repr(self.checker))


class MissingKeyTests(unittest.TestCase):
    def test_missing_or_placeholder_key_raises(self):
        for value in ("", "   ", "your_api_key_here"):
            with self.subTest(value=value), NO_DOTENV, mock.patch.dict(os.environ, {ENV_VAR: value}):
                with self.assertRaises(ValueError):
                    ThreatChecker()


class ReputationCacheTests(unittest.TestCase):
    """desktop_app.ReputationCache: the in-memory cache that auto-refresh relies on."""

    def setUp(self):
        import desktop_app
        self.cache = desktop_app.ReputationCache()
        for patcher in (NO_DOTENV, mock.patch.dict(os.environ, {ENV_VAR: "test-key-not-real"})):
            patcher.start()
        self.get = mock.patch.object(requests.Session, "get").start()
        self.addCleanup(mock.patch.stopall)

    def test_second_lookup_makes_no_http_call(self):
        self.get.return_value = http_response(200, abuse_payload(90))
        first, notice = self.cache.check(PUB1)
        second, _ = self.cache.check(PUB1)
        self.assertIsNone(notice)
        self.assertEqual(first, second)
        self.assertEqual(first["status"], "Malicious")
        self.assertEqual(self.get.call_count, 1)
        self.assertTrue(self.cache.is_cached(PUB1))
        self.assertFalse(self.cache.is_cached(PUB2))

    def test_private_ip_needs_no_key_or_http(self):
        result, _ = self.cache.check("172.26.208.1")
        self.assertEqual(result["status"], "Internal IP")
        self.get.assert_not_called()

    def test_429_pauses_lookups_and_is_not_cached(self):
        self.get.return_value = http_response(429, headers={"Retry-After": "60"})
        result, notice = self.cache.check(PUB1)
        self.assertEqual(result["status"], ERROR_STATUS)
        self.assertIn("paused", notice)
        self.assertFalse(self.cache.is_cached(PUB1))
        result2, _ = self.cache.check(PUB2)              # paused: answered without another request
        self.assertEqual(result2["status"], ERROR_STATUS)
        self.assertIsNone(result2["abuse_score"])
        self.assertEqual(self.get.call_count, 1)

    def test_timeout_is_an_error_not_a_score(self):
        self.get.side_effect = requests.Timeout()
        result, notice = self.cache.check(PUB1)
        self.assertEqual((result["status"], result["abuse_score"]), (ERROR_STATUS, None))
        self.assertIsNotNone(notice)

    def test_missing_key_blocks_without_http(self):
        with mock.patch.dict(os.environ, {ENV_VAR: ""}):
            result, notice = self.cache.check(PUB1)
        self.assertEqual(result["status"], ERROR_STATUS)
        self.assertIn("missing", notice)
        self.get.assert_not_called()


class EnrichFindingsTests(unittest.TestCase):
    def test_lookup_cap_and_cached_ips_are_free(self):
        findings = [{"source_ip": f"8.8.{i}.1", "lookup_ip": f"8.8.{i}.1", "flagged": False, "count": 1} for i in range(30)]
        lookup = mock.Mock(side_effect=lambda ip: {"ip": ip, "abuse_score": 0, "status": "Low Risk", "country": "US", "isp": "x"})
        stats = enrich_findings(findings, lookup, max_new_lookups=25, is_cached=lambda ip: ip == "8.8.29.1")
        self.assertEqual(stats, {"checked": 26, "not_checked": 4})
        self.assertEqual(lookup.call_count, 26)

    def test_no_api_marks_not_checked(self):
        findings = [{"source_ip": PUB1, "lookup_ip": PUB1, "flagged": True, "count": 3}]
        stats = enrich_findings(findings, None)
        self.assertEqual(stats["not_checked"], 1)
        self.assertEqual(findings[0]["status"], "Not checked")
        self.assertIsNone(findings[0]["abuse_score"])


if __name__ == "__main__":
    unittest.main()
