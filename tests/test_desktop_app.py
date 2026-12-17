"""desktop_app.py: headless logic (change detection, analysis, sorting, filtering) plus a GUI smoke test."""

import os
import tempfile
import time
import tkinter as tk
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from _support import PUB1, PUB2, PUB3, accepted, failed, ufw
import desktop_app
from desktop_app import SOCApp, analyze, analyze_perimeter_source, containment_commands, ip_line_matcher, load_with_signature
from network_parser import PerimeterConfig


class FakeCache:
    """Stands in for ReputationCache: records which IPs were looked up."""

    def __init__(self):
        self.calls = []

    def check(self, ip):
        self.calls.append(ip)
        return {"ip": ip, "abuse_score": 90, "country": "DE", "isp": "x", "total_reports": 1, "status": "Malicious"}, None

    def is_cached(self, ip):
        return ip in self.calls


class ChangeDetectionTests(unittest.TestCase):
    def test_local_file_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log"
            path.write_text(failed(PUB1) + "\n", encoding="utf-8")
            spec = {"kind": "file", "path": str(path)}
            text, _label, sig = load_with_signature(spec)
            self.assertIn("Failed password", text)
            self.assertEqual(sig[0], "file")
            self.assertIsNone(load_with_signature(spec, sig)[0])            # unchanged -> skipped
            with open(path, "a", encoding="utf-8") as f:
                f.write(failed(PUB1, port=4001) + "\n")
            os.utime(path, ns=(time.time_ns(), time.time_ns() + 10_000_000))
            self.assertIsNotNone(load_with_signature(spec, sig)[0])         # changed -> re-read

    def test_missing_file_is_a_source_error(self):
        with self.assertRaises(desktop_app.SourceError):
            load_with_signature({"kind": "file", "path": str(Path(tempfile.gettempdir()) / "nope-auth.log")})

    def test_remote_sha256_signature(self):
        spec = {"kind": "remote", "ip": "127.0.0.1", "port": 8000, "file": "kali_auth.log"}
        with mock.patch.object(desktop_app, "fetch_remote_log", return_value=("body-1", "http://127.0.0.1:8000/kali_auth.log")):
            _text, _url, sig = load_with_signature(spec)
            self.assertEqual(len(sig[2]), 64)
            self.assertIsNone(load_with_signature(spec, sig)[0])
        with mock.patch.object(desktop_app, "fetch_remote_log", return_value=("body-2", "http://127.0.0.1:8000/kali_auth.log")):
            self.assertEqual(load_with_signature(spec, sig)[0], "body-2")

    def test_analyze_skips_unchanged_source_without_lookups(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "auth.log"
            path.write_text("\n".join(failed(PUB1, port=4000 + i) for i in range(5)) + "\n", encoding="utf-8")
            spec, cache = {"kind": "file", "path": str(path)}, FakeCache()
            first = analyze(spec, 5, cache, None)
            again = analyze(spec, 5, cache, None, last_sig=first["sig"])
            self.assertTrue(again["unchanged"])
            self.assertEqual(cache.calls, [PUB1])


class AnalyzeTests(unittest.TestCase):
    def test_rows_threshold_and_breach(self):
        text = "\n".join([failed(PUB1, port=4000 + i) for i in range(6)] + [failed(PUB2, port=4100)]
                         + [failed(PUB3, port=4200), accepted(PUB3)] + [failed("10.0.0.9", port=4300 + i) for i in range(6)])
        cache = FakeCache()
        result = analyze({"kind": "file", "path": "x"}, 5, cache, text)
        rows = {r["ip"]: r for r in result["rows"]}
        self.assertEqual(set(rows), {PUB1, PUB3})          # PUB2 below threshold, PUB3 compromised, private hidden
        self.assertTrue(rows[PUB3]["compromised"])
        self.assertEqual(sorted(cache.calls), sorted([PUB1, PUB3]))
        self.assertEqual(result["hidden_attempts"], 6)
        self.assertEqual(result["skipped"]["internal"], 1)
        self.assertEqual(len(result["logins"]), 1)

    def test_empty_log(self):
        result = analyze({"kind": "file", "path": "x"}, 5, FakeCache(), "")
        self.assertEqual((result["rows"], result["total"], result["logins"]), ([], 0, []))

    def test_perimeter_partial_then_final(self):
        text = "\n".join(ufw(PUB1, 1000 + p, p) for p in range(12))
        partials = []
        result = analyze_perimeter_source({"kind": "file", "path": "x"}, PerimeterConfig(), FakeCache(), text, partials.append)
        self.assertEqual(partials[0]["findings"][0]["status"], "Checking...")
        self.assertEqual(result["findings"][0]["status"], "Malicious")
        self.assertEqual(result["findings"][0]["event_type"], "Port Scan")


class Entry:
    def __init__(self, value):
        self.value = value

    def get(self):
        return self.value


class TableLogicTests(unittest.TestCase):
    ROWS = [
        {"ip": "8.8.8.8", "failed_attempts": 9, "abuse_score": 10, "status": "Suspicious", "country": "US", "isp": "Google"},
        {"ip": "1.1.1.1", "failed_attempts": 10, "abuse_score": None, "status": "Error", "country": "N/A", "isp": "N/A"},
        {"ip": PUB1, "failed_attempts": 100, "abuse_score": 100, "status": "Malicious", "country": "DE", "isp": "Tor"},
        {"ip": "2606:4700:4700::1111", "failed_attempts": 5, "abuse_score": 0, "status": "Low Risk", "country": "US", "isp": "CF"},
    ]

    def sorted_ips(self, key, descending):
        fake = SimpleNamespace(sort_state=(key, descending), _sort_value=SOCApp._sort_value)
        return [r["ip"] for r in SOCApp._sorted(fake, list(self.ROWS))]

    def test_numeric_sort_not_lexicographic(self):
        self.assertEqual(self.sorted_ips("failed_attempts", True), [PUB1, "1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"])

    def test_missing_values_sort_last(self):
        self.assertEqual(self.sorted_ips("abuse_score", True)[-1], "1.1.1.1")
        self.assertEqual(self.sorted_ips("abuse_score", False)[-1], "1.1.1.1")

    def test_ip_sort_numeric_and_ipv4_first(self):
        self.assertEqual(self.sorted_ips("ip", False), ["1.1.1.1", "8.8.8.8", PUB1, "2606:4700:4700::1111"])

    def filtered(self, search, status):
        fake = SimpleNamespace(search_entry=Entry(search), status_filter=Entry(status), rows=self.ROWS)
        return [r["ip"] for r in SOCApp._filtered_rows(fake)]

    def test_filters(self):
        self.assertEqual(len(self.filtered("", "All")), 4)
        self.assertEqual(self.filtered("tor", "All"), [PUB1])
        self.assertEqual(self.filtered("", "Error"), ["1.1.1.1"])
        self.assertEqual(self.filtered("google", "Malicious"), [])

    def test_raw_line_matcher_exact_ip(self):
        matches = ip_line_matcher("1.2.3.4")
        self.assertTrue(matches("from 1.2.3.4 port 22"))
        self.assertFalse(matches("from 1.2.3.45 port 22"))
        self.assertTrue(ip_line_matcher("ROOT")("Failed password for root"))

    def test_containment_commands(self):
        self.assertEqual(containment_commands(PUB1), (f"sudo ufw deny from {PUB1}", f"sudo iptables -A INPUT -s {PUB1} -j DROP"))
        self.assertIn("ip6tables", containment_commands("2606:4700:4700::1111")[1])


class GuiSmokeTests(unittest.TestCase):
    """Builds the real window (skipped where no display is available)."""

    def setUp(self):
        try:
            self.app = SOCApp(autostart=False)
        except tk.TclError as exc:
            self.skipTest(f"no display: {exc}")
        self.app.withdraw()
        self.errors = []
        self.app.report_callback_exception = lambda *exc: self.errors.append(exc[1])

    def tearDown(self):
        if getattr(self, "app", None) is not None:
            try:
                self.app.destroy()
            except tk.TclError:
                pass

    def widgets(self, root):
        for child in root.winfo_children():
            yield child
            yield from self.widgets(child)

    def test_every_button_is_wired(self):
        import customtkinter as ctk
        buttons = [w for w in self.widgets(self.app) if isinstance(w, ctk.CTkButton)]
        self.assertGreater(len(buttons), 10)
        for button in buttons:
            with self.subTest(text=button.cget("text")):
                self.assertIsNotNone(button.cget("command"))
                self.assertNotIn("Analyze", button.cget("text"))

    def test_tabs_and_close_cancels_timers(self):
        names = list(self.app.tabs._tab_dict)
        self.assertEqual(names, ["Threat Table", "Successful Logins", "Firewall & Port Scans", "Single IP Check", "Raw Logs"])
        self.app.update()
        self.app._schedule("probe", 60_000, lambda: None)
        self.app.on_close()
        self.assertEqual(self.app._afters, {})
        self.app = None
        self.assertEqual(self.errors, [])

    def test_empty_exports_do_not_crash(self):
        self.app.export_csv(path=os.path.join(tempfile.gettempdir(), "never-written.csv"))
        self.app.export_logins_csv(path=os.path.join(tempfile.gettempdir(), "never-written-logins.csv"))
        self.app.export_perimeter_csv(path=os.path.join(tempfile.gettempdir(), "never-written-fw.csv"))
        self.assertEqual(self.app._status_level, "warn")
        self.assertEqual(str(self.app.export_btn.cget("state")), "disabled")

    def test_single_ip_check_rejects_non_public_without_lookup(self):
        with mock.patch.object(self.app.cache, "check") as check:
            for value in ("203.0.113.5", "192.168.1.1", "nonsense"):
                self.app._replace_text(self.app.lookup_entry, value)
                self.app.lookup_ip()
            check.assert_not_called()
        self.assertIsNone(self.app._lookup_thread)

    def test_view_state_preserved_on_rerender(self):
        self.app.rows = [dict(r) for r in TableLogicTests.ROWS]
        self.app.log_text = "x"
        self.app.sort_by("failed_attempts")
        self.app._render_table()
        self.app.tree.selection_set(PUB1)
        self.app._on_select()
        self.app._render_table()                                  # what a refresh does
        self.assertEqual(self.app.tree.selection(), (PUB1,))
        self.assertEqual(self.app.sort_state, ("failed_attempts", True))


if __name__ == "__main__":
    unittest.main()
