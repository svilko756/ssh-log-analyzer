"""SSH auth.log parsing: thresholds, probes, deduplication, successful logins and the Breach Alert."""

import tempfile
import unittest
from pathlib import Path

from _support import PUB1, PUB2, PUB3, accepted, failed
from log_parser import (
    EVENT_FAILED_PASSWORD, EVENT_INVALID_USER, EVENT_MAX_AUTH, EVENT_PREAUTH, LogParser,
)


def parse(lines, threshold=5, **kw):
    return LogParser.from_text("\n".join(lines) + "\n", threshold, **kw)


class FailedPasswordTests(unittest.TestCase):
    def test_threshold_filtering(self):
        lines = [failed(PUB1, port=4000 + i) for i in range(6)] + [failed(PUB2, port=4100 + i) for i in range(3)]
        parser = parse(lines, threshold=5)
        self.assertEqual(parser.get_suspicious_ips(), {PUB1: 6})
        self.assertEqual(dict(parser.extract_failed_ips()), {PUB1: 6, PUB2: 3})

    def test_threshold_must_be_positive(self):
        with self.assertRaises(ValueError):
            LogParser(None, threshold=0)

    def test_details_fields(self):
        lines = [failed(PUB1, "root", 4000, "Dec 16 10:00:01"), failed(PUB1, "admin", 4001, "Dec 16 10:00:09")]
        info = parse(lines, threshold=1).get_ip_details()[PUB1]
        self.assertEqual(info["failed_attempts"], 2)
        self.assertEqual(info["usernames"], ["admin", "root"])
        self.assertEqual((info["first_seen"], info["last_seen"]), ("Dec 16 10:00:01", "Dec 16 10:00:09"))
        self.assertEqual(len(info["raw_lines"]), 2)
        self.assertFalse(info["compromised"])

    def test_rsyslog_repeated_message(self):
        line = (f"Dec 16 10:00:00 kali sshd[1]: message repeated 3 times: "
                f"[ Failed password for root from {PUB1} port 4000 ssh2]")
        self.assertEqual(parse([line], threshold=1).get_suspicious_ips(), {PUB1: 3})

    def test_iso_timestamp(self):
        line = f"2026-12-16T10:00:00.123456+00:00 kali sshd[1]: Failed password for root from {PUB1} port 4000 ssh2"
        self.assertEqual(parse([line], threshold=1).get_ip_details()[PUB1]["first_seen"], "2026-12-16T10:00:00.123456+00:00")

    def test_ip_injected_in_username_is_ignored(self):
        line = f"Dec 16 10:00:00 kali sshd[1]: Failed password for invalid user x from 8.8.8.8 port 22 from {PUB1} port 4000 ssh2"
        self.assertEqual(set(parse([line], threshold=1).get_suspicious_ips()), {PUB1})

    def test_unrelated_and_garbage_lines(self):
        lines = ["", "garbage", "Dec 16 10:00:00 kali CRON[5]: session opened", failed("999.1.1.1")]
        self.assertEqual(parse(lines, threshold=1).get_suspicious_ips(), {})

    def test_reads_from_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log"
            path.write_text("\n".join(failed(PUB1, port=4000 + i) for i in range(5)) + "\n", encoding="utf-8")
            self.assertEqual(LogParser(path, 5).get_suspicious_ips(), {PUB1: 5})

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            LogParser(Path(tempfile.gettempdir()) / "definitely-missing-auth.log").get_suspicious_ips()


class IPFilterTests(unittest.TestCase):
    def test_private_and_test_ranges_dropped_by_default(self):
        lines = [failed(ip, port=4000 + i) for ip in ("192.168.1.5", "10.0.0.7", "203.0.113.45", PUB1) for i in range(5)]
        parser = parse(lines)
        self.assertEqual(set(parser.get_suspicious_ips()), {PUB1})
        self.assertEqual(parser.skipped_counts(), {"internal": 2, "rejected": 1})

    def test_include_private_still_drops_test_ranges(self):
        lines = [failed(ip, port=4000 + i) for ip in ("192.168.1.5", "203.0.113.45") for i in range(5)]
        self.assertEqual(set(parse(lines, public_only=False).get_suspicious_ips()), {"192.168.1.5"})


class ProbeTests(unittest.TestCase):
    def test_invalid_user_probe(self):
        line = f"Dec 16 10:00:00 kali sshd[1]: Invalid user oracle from {PUB1} port 4001"
        info = parse([line], threshold=1).get_ip_details()[PUB1]
        self.assertEqual(info["event_breakdown"], {EVENT_INVALID_USER: 1})
        self.assertEqual(info["usernames"], ["oracle"])

    def test_preauth_disconnect_probe(self):
        lines = [f"Dec 16 10:00:00 kali sshd[1]: Connection closed by {PUB1} port 4002 [preauth]",
                 f"Dec 16 10:00:01 kali sshd[1]: Disconnected from authenticating user root {PUB1} port 4003 [preauth]"]
        info = parse(lines, threshold=1).get_ip_details()[PUB1]
        self.assertEqual(info["event_breakdown"], {EVENT_PREAUTH: 2})

    def test_max_auth_exceeded_probe(self):
        line = (f"Dec 16 10:00:00 kali sshd[1]: error: maximum authentication attempts exceeded for root "
                f"from {PUB1} port 4004 ssh2 [preauth]")
        self.assertEqual(parse([line], threshold=1).get_ip_details()[PUB1]["event_breakdown"], {EVENT_MAX_AUTH: 1})

    def test_probes_ignored_in_strict_mode(self):
        lines = [f"Dec 16 10:00:00 kali sshd[1]: Invalid user oracle from {PUB1} port 4001",
                 f"Dec 16 10:00:01 kali sshd[1]: Connection closed by {PUB1} port 4002 [preauth]"]
        self.assertEqual(parse(lines, threshold=1, include_probes=False).get_suspicious_ips(), {})


class DeduplicationTests(unittest.TestCase):
    def test_invalid_user_plus_failed_password_counts_once(self):
        lines = [f"Dec 16 10:00:00 kali sshd[1]: Invalid user bob from {PUB1} port 4001",
                 failed(PUB1, "bob", 4001, invalid=True)]
        info = parse(lines, threshold=1).get_ip_details()[PUB1]
        self.assertEqual(info["failed_attempts"], 1)
        self.assertEqual(info["event_breakdown"], {EVENT_FAILED_PASSWORD: 1})

    def test_same_user_on_different_ports_counts_twice(self):
        lines = [f"Dec 16 10:00:00 kali sshd[1]: Invalid user bob from {PUB1} port 4001",
                 failed(PUB1, "bob", 4002, invalid=True)]
        self.assertEqual(parse(lines, threshold=1).get_ip_details()[PUB1]["failed_attempts"], 2)

    def test_preauth_after_failed_password_not_double_counted(self):
        lines = [failed(PUB1, "root", 4001), f"Dec 16 10:00:05 kali sshd[1]: Connection closed by {PUB1} port 4001 [preauth]"]
        info = parse(lines, threshold=1).get_ip_details()[PUB1]
        self.assertEqual(info["failed_attempts"], 1)
        self.assertEqual(info["event_breakdown"], {EVENT_FAILED_PASSWORD: 1})


class SuccessfulLoginTests(unittest.TestCase):
    def test_password_and_publickey_logins(self):
        logins = parse([accepted(PUB1, "kali", "password"), accepted(PUB2, "deploy", "publickey", 5001)]).parse_successful_logins()
        self.assertEqual([(l["ip"], l["username"], l["auth_method"], l["port"]) for l in logins],
                         [(PUB1, "kali", "password", "5000"), (PUB2, "deploy", "publickey", "5001")])
        self.assertFalse(any(l["after_failures"] for l in logins))

    def test_private_logins_hidden_by_default(self):
        parser = parse([accepted("192.168.1.20"), accepted(PUB1)])
        self.assertEqual([l["ip"] for l in parser.parse_successful_logins()], [PUB1])
        self.assertEqual(parser.skipped_logins["internal"], 1)


class BreachAlertTests(unittest.TestCase):
    def test_login_after_failures_is_compromised_below_threshold(self):
        lines = [failed(PUB1, "root", 4000), failed(PUB1, "root", 4001), accepted(PUB1, "root", "password", 4002)]
        parser = parse(lines, threshold=5)
        details = parser.get_ip_details()
        self.assertIn(PUB1, details)                     # 2 attempts < threshold 5, still flagged
        self.assertTrue(details[PUB1]["compromised"])
        login = parser.parse_successful_logins()[0]
        self.assertTrue(login["after_failures"])
        self.assertEqual(login["failures_before"], 2)

    def test_login_before_failures_is_not_compromised(self):
        lines = [accepted(PUB1), failed(PUB1, port=4001)]
        parser = parse(lines, threshold=1)
        self.assertFalse(parser.get_ip_details()[PUB1]["compromised"])
        self.assertFalse(parser.parse_successful_logins()[0]["after_failures"])

    def test_clean_login_from_other_ip(self):
        lines = [failed(PUB1, port=4000), accepted(PUB3)]
        parser = parse(lines, threshold=5)
        self.assertNotIn(PUB3, parser.get_ip_details())
        self.assertNotIn(PUB1, parser.get_ip_details())


if __name__ == "__main__":
    unittest.main()
