"""kali_log_server.py on an ephemeral localhost port, serving temporary files."""

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from _support import PUB1, failed, ufw
import kali_log_server as kls


class LogServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        root = Path(cls.tmp.name)
        cls.auth = root / "auth.log"
        cls.auth.write_text("\n".join(failed(PUB1, port=4000 + i) for i in range(3)) + "\n", encoding="utf-8")
        cls.ufw = root / "ufw.log"
        cls.ufw.write_text(ufw(PUB1, 22) + "\n", encoding="utf-8")
        cls.missing = root / "not-there.log"
        routes = {
            kls.ROUTE: (kls.file_reader(cls.auth, 1024 * 1024), str(cls.auth), ""),
            kls.UFW_ROUTE: (kls.firewall_reader(cls.ufw, 1024 * 1024, allow_journal=False), str(cls.ufw), kls.UFW_HINT),
            "/missing.log": (kls.file_reader(cls.missing, 1024), str(cls.missing), "hint text"),
        }
        cls.server = kls.LogServer(("127.0.0.1", 0), routes)
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(5)
        cls.tmp.cleanup()

    def get(self, path, method="GET"):
        request = urllib.request.Request(self.base + path, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read().decode(), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode(), dict(exc.headers)

    def test_auth_log(self):
        status, body, headers = self.get(kls.ROUTE)
        self.assertEqual(status, 200)
        self.assertEqual(body.count("Failed password"), 3)
        self.assertTrue(headers["Cache-Control"].startswith("no-store"))
        self.assertTrue(headers["Content-Type"].startswith("text/plain"))

    def test_ufw_log(self):
        status, body, _ = self.get(kls.UFW_ROUTE)
        self.assertEqual(status, 200)
        self.assertIn("[UFW BLOCK]", body)

    def test_reads_fresh_each_request(self):
        with open(self.ufw, "a", encoding="utf-8") as f:
            f.write(ufw(PUB1, 23, 1) + "\n")
        self.assertIn("DPT=23", self.get(kls.UFW_ROUTE)[1])

    def test_status(self):
        status, body, headers = self.get(kls.STATUS_ROUTE)
        self.assertEqual(status, 200)
        self.assertTrue(headers["Content-Type"].startswith("application/json"))
        data = json.loads(body)
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["endpoints"][kls.ROUTE]["state"], "ok")
        self.assertIn(kls.UFW_ROUTE, data["endpoints"])

    def test_unknown_paths_404(self):
        for path in ("/", "/etc/passwd", "/../auth.log", "/syslog", "/secrets.txt", "/kali_auth.log/x"):
            with self.subTest(path=path):
                self.assertEqual(self.get(path)[0], 404)

    def test_query_string_ignored(self):
        self.assertEqual(self.get(kls.ROUTE + "?t=123")[0], 200)

    def test_missing_file_404_with_hint(self):
        status, body, _ = self.get("/missing.log")
        self.assertEqual(status, 404)
        self.assertIn("hint text", body)

    def test_head(self):
        status, body, headers = self.get(kls.ROUTE, method="HEAD")
        self.assertEqual((status, body), (200, ""))
        self.assertGreater(int(headers["Content-Length"]), 0)

    def test_max_bytes_drops_partial_first_line(self):
        data = kls.file_reader(self.auth, 120)()
        self.assertLessEqual(len(data), 120)
        self.assertTrue(data.decode().startswith("Dec 16"))


if __name__ == "__main__":
    unittest.main()
