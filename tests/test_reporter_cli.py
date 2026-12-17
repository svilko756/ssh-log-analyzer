"""CSV reports and the main.py command line (AbuseIPDB mocked)."""

import argparse
import csv
import io
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from rich.console import Console

from _support import PROJECT, PUB1, PUB2, accepted, failed, ufw
import main
from reporter import CSV_FIELDS, LOGIN_CSV_FIELDS, PERIMETER_CSV_FIELDS, Reporter


def read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.reader(f))


class CsvTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.reporter = Reporter(Console(file=io.StringIO()))

    def test_empty_inputs_write_header_only(self):
        for method, fields in ((self.reporter.save_to_csv, CSV_FIELDS), (self.reporter.save_logins_to_csv, LOGIN_CSV_FIELDS),
                               (self.reporter.save_perimeter_to_csv, PERIMETER_CSV_FIELDS)):
            with self.subTest(method=method.__name__):
                path = self.dir / f"{method.__name__}.csv"
                method([], str(path))
                self.assertEqual(read_csv(path), [fields])

    def test_ssh_report_rows(self):
        row = {"ip": PUB1, "failed_attempts": 6, "status": "Malicious", "abuse_score": 100, "country": "DE", "isp": "=HYPERLINK(1)",
               "total_reports": 7, "usernames": ["root", "admin"], "event_breakdown": {"Failed Password": 6}, "compromised": True}
        path = self.dir / "report.csv"
        self.reporter.save_to_csv([row], str(path))
        header, data = read_csv(path)
        record = dict(zip(header, data))
        self.assertEqual(record["ip"], PUB1)
        self.assertEqual(record["isp"], "'=HYPERLINK(1)")          # formula injection neutralised
        self.assertEqual(record["usernames"], "root; admin")
        self.assertEqual(record["event_breakdown"], "Failed Password: 6")
        self.assertEqual(record["compromised"], "True")
        self.assertEqual(record["error"], "")

    def test_logins_and_perimeter_rows(self):
        login = {"timestamp": "Dec 16 10:05:00", "username": "kali", "ip": PUB1, "auth_method": "password", "port": "5000",
                 "after_failures": True, "failures_before": 2, "raw_line": "x"}
        self.reporter.save_logins_to_csv([login], str(self.dir / "logins.csv"))
        self.assertEqual(dict(zip(*read_csv(self.dir / "logins.csv")))["after_failures"], "True")
        finding = {"event_type": "Port Scan", "source_ip": PUB2, "destination": "10.0.0.5", "count_label": "12 ports · 12 hits",
                   "abuse_score": None, "status": "Not checked", "count": 12, "unique_ports": 12}
        self.reporter.save_perimeter_to_csv([finding], str(self.dir / "fw.csv"))
        record = dict(zip(*read_csv(self.dir / "fw.csv")))
        self.assertEqual((record["source_ip"], record["abuse_score"], record["unique_ports"]), (PUB2, "", "12"))

    def test_creates_missing_folders(self):
        path = self.dir / "a" / "b" / "report.csv"
        self.reporter.save_to_csv([], str(path))
        self.assertTrue(path.exists())

    def test_terminal_tables_render(self):
        console = Console(file=io.StringIO(), width=200)
        reporter = Reporter(console)
        reporter.print_table([{"ip": PUB1, "failed_attempts": 5, "status": "Error", "error": "HTTP 429"}])
        reporter.print_logins_table([])
        reporter.print_perimeter_table([])
        self.assertIn(PUB1, console.file.getvalue())


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def run_cli(self, argv, checker=None):
        args = main.build_arg_parser().parse_args(argv)
        out = io.StringIO()
        console = Console(file=out, width=200)
        fake = mock.Mock()
        fake.return_value.check_ip.side_effect = checker or (lambda ip: {"ip": ip, "abuse_score": 80, "country": "DE",
                                                                         "isp": "Example", "total_reports": 3, "status": "Malicious"})
        with mock.patch("main.ThreatChecker", fake):
            code = main.run(args, console)
        return code, out.getvalue(), fake

    def test_help(self):
        proc = subprocess.run([sys.executable, str(PROJECT / "main.py"), "--help"], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("--perimeter", proc.stdout)

    def test_no_source_is_a_usage_error(self):
        proc = subprocess.run([sys.executable, str(PROJECT / "main.py")], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 2)

    def test_ssh_report_end_to_end(self):
        log = self.dir / "auth.log"
        log.write_text("\n".join([failed(PUB1, port=4000 + i) for i in range(6)]
                                 + [failed(PUB2, port=4100), failed(PUB2, port=4101), accepted(PUB2, "root")]
                                 + [failed("192.168.1.9", port=4200 + i) for i in range(6)]) + "\n", encoding="utf-8")
        report, logins = self.dir / "report.csv", self.dir / "logins.csv"
        code, output, fake = self.run_cli(["-f", str(log), "-t", "5", "-o", str(report), "--logins-csv", str(logins)])
        self.assertEqual(code, 0, output)
        self.assertIn("BREACH ALERT", output)
        with open(report, encoding="utf-8-sig", newline="") as f:
            rows = {r["ip"]: r for r in csv.DictReader(f)}
        self.assertEqual(set(rows), {PUB1, PUB2})                    # PUB2 is below 5 but compromised
        self.assertEqual(rows[PUB2]["compromised"], "True")
        self.assertEqual(rows[PUB1]["status"], "Malicious")
        self.assertEqual(fake.return_value.check_ip.call_count, 2)   # private IP never looked up
        self.assertEqual(len(read_csv(logins)), 2)

    def test_no_threats_writes_no_report(self):
        log = self.dir / "auth.log"
        log.write_text(failed(PUB1) + "\n", encoding="utf-8")
        report = self.dir / "report.csv"
        code, output, fake = self.run_cli(["-f", str(log), "-o", str(report)])
        self.assertEqual(code, 0)
        self.assertFalse(report.exists())
        fake.assert_not_called()

    def test_empty_log(self):
        log = self.dir / "empty.log"
        log.write_text("", encoding="utf-8")
        code, output, _fake = self.run_cli(["-f", str(log)])
        self.assertEqual(code, 0)
        self.assertIn("No threats found", output)

    def test_missing_file(self):
        code, output, _fake = self.run_cli(["-f", str(self.dir / "missing.log")])
        self.assertEqual(code, 1)
        self.assertIn("not found", output)

    def test_perimeter_without_api_key(self):
        log = self.dir / "ufw.log"
        log.write_text("\n".join(ufw(PUB1, 1000 + p, p) for p in range(12)) + "\n", encoding="utf-8")
        out_csv = self.dir / "fw.csv"
        args = main.build_arg_parser().parse_args(["--perimeter", str(log), "--perimeter-csv", str(out_csv)])
        console = Console(file=io.StringIO(), width=200)
        with mock.patch("main.ThreatChecker", side_effect=ValueError("ABUSEIPDB_API_KEY is missing")):
            code = main.run(args, console)
        self.assertEqual(code, 0)
        with open(out_csv, encoding="utf-8-sig", newline="") as f:
            rows = list(csv.DictReader(f))
        self.assertEqual((rows[0]["event_type"], rows[0]["status"], rows[0]["abuse_score"]), ("Port Scan", "Not checked", ""))

    def test_positive_int(self):
        self.assertEqual(main.positive_int("3"), 3)
        for bad in ("0", "-1", "x"):
            with self.subTest(bad=bad), self.assertRaises(argparse.ArgumentTypeError):
                main.positive_int(bad)


if __name__ == "__main__":
    unittest.main()
