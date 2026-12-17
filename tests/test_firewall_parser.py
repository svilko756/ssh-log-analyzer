"""ufw / iptables firewall log parsing: blocks vs port scans and the IP rules."""

import unittest

from _support import PUB1, PUB2, PUB3, ufw
from network_parser import (
    CAT_FIREWALL, CAT_PORT_SCAN, EV_FIREWALL_BLOCK, EV_PORT_SCAN, FORMAT_FIREWALL, NetworkParser, PerimeterConfig, block_rule,
)


def analyze(lines, **kw):
    parser = NetworkParser.from_text("\n".join(lines) + "\n", PerimeterConfig(**kw))
    return parser, parser.analyze()


class FirewallParserTests(unittest.TestCase):
    def test_ufw_block_fields(self):
        parser, findings = analyze([ufw(PUB1, 22, 0, proto="TCP")])
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual((f["source_ip"], f["destination"], f["count"]), (PUB1, "172.26.212.118", 1))
        self.assertEqual(f["details"]["ports"], [22])
        self.assertEqual(f["details"]["protocols"], {"TCP": 1})
        self.assertEqual((f["category"], f["event_type"], f["flagged"]), (CAT_FIREWALL, EV_FIREWALL_BLOCK, False))
        self.assertEqual(parser.formats, {FORMAT_FIREWALL})
        self.assertEqual(f["first_seen"], "Dec 16 11:00:00")

    def test_plain_iptables_line(self):
        line = (f"Dec 16 10:00:00 kali kernel: [ 99.1] IPTABLES-DROP: IN=eth0 OUT= SRC={PUB2} DST=10.0.0.5 "
                f"LEN=60 PROTO=UDP SPT=5353 DPT=161")
        _parser, findings = analyze([line])
        self.assertEqual(findings[0]["source_ip"], PUB2)
        self.assertEqual(findings[0]["details"]["ports"], [161])
        self.assertEqual(findings[0]["details"]["protocols"], {"UDP": 1})

    def test_port_scan_vs_block(self):
        lines = [ufw(PUB1, 1000 + p, p) for p in range(10)] + [ufw(PUB2, 22, 20 + i) for i in range(30)]
        _parser, findings = analyze(lines, port_scan_threshold=10)
        by_ip = {f["source_ip"]: f for f in findings}
        self.assertEqual(by_ip[PUB1]["event_type"], EV_PORT_SCAN)
        self.assertEqual(by_ip[PUB1]["category"], CAT_PORT_SCAN)
        self.assertEqual(by_ip[PUB1]["unique_ports"], 10)
        self.assertTrue(by_ip[PUB1]["flagged"])
        self.assertEqual(by_ip[PUB2]["event_type"], EV_FIREWALL_BLOCK)   # many hits, one port
        self.assertEqual(findings[0]["source_ip"], PUB1)                 # scans sorted first

    def test_one_port_below_threshold_is_not_a_scan(self):
        _parser, findings = analyze([ufw(PUB1, 1000 + p, p) for p in range(9)], port_scan_threshold=10)
        self.assertEqual(findings[0]["event_type"], EV_FIREWALL_BLOCK)

    def test_allow_and_audit_lines_ignored(self):
        lines = [ufw(PUB1, 22, 0, tag="[UFW ALLOW]"), ufw(PUB2, 22, 1, tag="[UFW AUDIT]")]
        parser, findings = analyze(lines)
        self.assertEqual(findings, [])
        self.assertEqual(parser.total_events, 0)

    def test_private_and_invalid_sources_dropped(self):
        lines = [ufw("192.168.1.9", 22, 0), ufw("172.26.208.1", 23, 1), ufw("203.0.113.9", 24, 2), ufw("999.1.1.1", 25, 3),
                 ufw(PUB3, 26, 4)]
        parser, findings = analyze(lines)
        self.assertEqual([f["source_ip"] for f in findings], [PUB3])
        self.assertEqual(parser.skipped, {"internal": 2, "rejected": 1})

    def test_include_private_still_drops_test_ranges(self):
        _parser, findings = analyze([ufw("192.168.1.9", 22, 0), ufw("203.0.113.9", 22, 1)], public_only=False)
        self.assertEqual([f["source_ip"] for f in findings], ["192.168.1.9"])

    def test_non_firewall_lines_ignored(self):
        parser, findings = analyze(["Dec 16 10:00:00 kali sshd[1]: Failed password for root from 8.8.8.8 port 22 ssh2",
                                    "SRC=8.8.8.8 DST=1.1.1.1 but not a kernel line"])
        self.assertEqual((findings, parser.formats), ([], set()))

    def test_empty_log(self):
        parser, findings = analyze([""])
        self.assertEqual((findings, parser.total_events), ([], 0))

    def test_block_rule(self):
        self.assertEqual(block_rule({"source_ip": PUB1}), f"sudo ufw deny from {PUB1}")
        self.assertIsNone(block_rule({}))


if __name__ == "__main__":
    unittest.main()
