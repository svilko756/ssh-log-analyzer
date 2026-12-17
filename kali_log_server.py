#!/usr/bin/env python3
"""Live SSH log server for the SSH Threat Analyzer dashboard.

Run this on the Kali / Linux VM. It uses only the Python standard library.

    sudo python3 kali_log_server.py              # port 8000
    sudo python3 kali_log_server.py --port 9000

Read-only endpoints (everything else returns 404, no other file on the VM can be requested):

    GET /kali_auth.log   SSH auth log   (/var/log/auth.log, or `journalctl -u ssh` on journald-only systems)
    GET /ufw.log         firewall log   (/var/log/ufw.log, or kernel messages from `journalctl -k`)   --ufw-log
    GET /status          JSON health check: which log each endpoint serves and whether it is readable

Each request reads the log fresh, so the desktop app's auto-refresh always sees the newest lines.
If the firewall log is not available, /ufw.log returns 404 with a hint explaining how to enable it.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

ROUTE = "/kali_auth.log"
DEFAULT_LOG = "/var/log/auth.log"
UFW_ROUTE = "/ufw.log"
STATUS_ROUTE = "/status"
DEFAULT_UFW_LOG = "/var/log/ufw.log"
UFW_HINT = ("Enable the firewall log: sudo apt install ufw; sudo ufw allow 22/tcp; sudo ufw allow 8000/tcp; "
            "sudo ufw enable; sudo ufw logging on")
DEFAULT_MAX_BYTES = 5 * 1024 * 1024  # dashboard accepts up to 10 MB
NO_CACHE_HEADERS = {
    "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    "Pragma": "no-cache",
    "Expires": "0",
    "X-Content-Type-Options": "nosniff",
}

PERMISSION_HINT = (
    "Permission denied reading {source}.\n"
    "  Fix one of these ways:\n"
    "    sudo python3 kali_log_server.py\n"
    "    sudo usermod -aG adm $USER     (then log out and back in)"
)


class LogReadError(Exception):
    """The log source could not be read."""


def _drop_partial_first_line(data: bytes, truncated: bool) -> bytes:
    if not truncated:
        return data
    newline = data.find(b"\n")
    return data[newline + 1:] if newline != -1 else data


def file_reader(path: Path, max_bytes: int) -> Callable[[], bytes]:
    """Return a function that reads the newest `max_bytes` of the file, fresh each call."""

    def read() -> bytes:
        with path.open("rb") as log_file:
            log_file.seek(0, os.SEEK_END)
            size = log_file.tell()
            start = max(0, size - max_bytes)
            log_file.seek(start)
            return _drop_partial_first_line(log_file.read(), truncated=start > 0)

    return read


def journal_reader(max_bytes: int, command: list[str] | None = None, must_contain: bytes | None = None) -> Callable[[], bytes]:
    """Return a function that reads entries from the systemd journal, fresh each call.
    Default: SSH entries. must_contain keeps only lines with that text (e.g. b"SRC=" for firewall logs)."""
    command = command or ["journalctl", "-u", "ssh.service", "--no-pager", "-o", "short", "-n", "50000"]

    def read() -> bytes:
        try:
            result = subprocess.run(command, capture_output=True, timeout=10, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LogReadError(f"journalctl failed: {exc}") from None
        stderr = result.stderr.decode("utf-8", "replace")
        if result.returncode != 0:
            raise LogReadError(f"journalctl exited with {result.returncode}: {stderr.strip()}")
        if "not seeing messages" in stderr or "insufficient permissions" in stderr:
            raise PermissionError("journal")
        data = result.stdout
        if must_contain is not None:
            data = b"\n".join(line for line in data.splitlines() if must_contain in line) + b"\n"
        truncated = len(data) > max_bytes
        return _drop_partial_first_line(data[-max_bytes:], truncated)

    return read


class LogHandler(BaseHTTPRequestHandler):
    server_version = "kali-log-server/1.0"
    sys_version = ""  # don't advertise the Python version

    def do_GET(self) -> None:  # noqa: N802 (http.server naming)
        self._serve(send_body=True)

    def do_HEAD(self) -> None:  # noqa: N802
        self._serve(send_body=False)

    def _serve(self, send_body: bool) -> None:
        # Only the exact allowlisted paths are served. Query strings (cache busters) are ignored.
        path = urlsplit(self.path).path
        if path == STATUS_ROUTE:
            self._send(HTTPStatus.OK, self.server.status_json(), send_body, "application/json")
            return
        route = self.server.routes.get(path)
        if route is None:
            self._send(HTTPStatus.NOT_FOUND, b"Not found\n", send_body)
            return
        read_log, source_label, missing_hint = route
        try:
            body = read_log()
        except PermissionError:
            hint = PERMISSION_HINT.format(source=source_label)
            print(f"[!] {hint}", file=sys.stderr)
            self._send(HTTPStatus.FORBIDDEN, (hint + "\n").encode(), send_body)
        except FileNotFoundError:
            message = f"{source_label} does not exist on the VM.\n" + (f"{missing_hint}\n" if missing_hint else "")
            self._send(HTTPStatus.NOT_FOUND, message.encode(), send_body)
        except LogReadError as exc:
            print(f"[!] {exc}", file=sys.stderr)
            self._send(HTTPStatus.INTERNAL_SERVER_ERROR, f"{exc}\n".encode(), send_body)
        else:
            self._send(HTTPStatus.OK, body, send_body)

    def _send(self, status: HTTPStatus, body: bytes, send_body: bool, content_type: str = "text/plain") -> None:
        self.send_response(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for name, value in NO_CACHE_HEADERS.items():
            self.send_header(name, value)
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def log_request(self, code: int | str = "-", size: int | str = "-") -> None:
        # The dashboard polls every few seconds: only log problems unless --verbose.
        if self.server.verbose or str(code) != "200":
            super().log_request(code, size)


class LogServer(ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets two servers bind the same port silently.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, address, routes: dict[str, tuple[Callable[[], bytes], str, str]], verbose: bool = False) -> None:
        """routes: path -> (reader, source label, hint shown when the source is missing)."""
        super().__init__(address, LogHandler)
        self.routes = dict(routes)
        self.verbose = verbose

    def status_json(self) -> bytes:
        endpoints = {path: {"source": label, "state": _endpoint_state(label)} for path, (_r, label, _h) in self.routes.items()}
        return (json.dumps({"status": "ok", "endpoints": endpoints}, indent=2) + "\n").encode()


def guess_lan_ips() -> list[str]:
    """Best-effort list of this machine's non-loopback IPv4 addresses (no traffic is sent)."""
    ips: set[str] = set()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))  # UDP connect only picks a route
            ips.add(probe.getsockname()[0])
    except OSError:
        pass
    try:
        ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError:
        pass
    return sorted(ip for ip in ips if not ip.startswith("127."))


def build_reader(args: argparse.Namespace) -> tuple[Callable[[], bytes], str]:
    log_path = Path(args.log)
    use_journal = args.journal or (not log_path.exists() and shutil.which("journalctl") is not None)
    if use_journal:
        return journal_reader(args.max_bytes), "journalctl -u ssh"
    if not log_path.exists():
        print(f"[!] {log_path} does not exist and journalctl was not found.", file=sys.stderr)
    elif not os.access(log_path, os.R_OK):
        print(f"[!] {PERMISSION_HINT.format(source=log_path)}", file=sys.stderr)
    return file_reader(log_path, args.max_bytes), str(log_path)


def firewall_reader(path: Path, max_bytes: int, allow_journal: bool) -> Callable[[], bytes]:
    """Read the firewall log fresh each call: the file if it exists, otherwise (default path only) the
    firewall lines from the kernel journal. Decided per request, so a ufw.log that rsyslog creates
    after the server started is picked up without a restart."""
    read_file = file_reader(path, max_bytes)
    command = ["journalctl", "-k", "--no-pager", "-o", "short", "-n", "50000"]
    read_journal = journal_reader(max_bytes, command, b"SRC=")

    def read() -> bytes:
        if path.exists() or not (allow_journal and shutil.which("journalctl")):
            return read_file()  # FileNotFoundError -> 404 with UFW_HINT
        return read_journal()

    return read


def build_firewall_route(args: argparse.Namespace) -> dict[str, tuple[Callable[[], bytes], str, str]]:
    """The /ufw.log endpoint."""
    path = Path(args.ufw_log)
    reader = firewall_reader(path, args.max_bytes, allow_journal=args.ufw_log == DEFAULT_UFW_LOG)
    return {UFW_ROUTE: (reader, str(path), UFW_HINT)}


def _endpoint_state(label: str) -> str:
    if label.startswith("journalctl"):
        return "ok (systemd journal)"
    path = Path(label)
    if not path.exists():
        if label == DEFAULT_UFW_LOG and shutil.which("journalctl"):
            return "file not there yet: serving firewall lines from journalctl -k"
        return "not found (returns 404 with a hint)"
    return "ok" if os.access(path, os.R_OK) else "no read permission (run with sudo)"


def main() -> int:
    parser = argparse.ArgumentParser(description="Serve the live SSH auth log to the SSH Threat Analyzer dashboard.")
    parser.add_argument("--port", type=int, default=8000, help="port to listen on (default: 8000)")
    parser.add_argument("--bind", default="0.0.0.0", help="address to listen on (default: 0.0.0.0, all interfaces)")
    parser.add_argument("--log", default=DEFAULT_LOG, help=f"log file to serve (default: {DEFAULT_LOG})")
    parser.add_argument("--journal", action="store_true", help="read SSH entries from journalctl instead of a file")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="serve at most the newest N bytes")
    parser.add_argument("--ufw-log", default=DEFAULT_UFW_LOG, help=f"firewall log for {UFW_ROUTE} (default: {DEFAULT_UFW_LOG})")
    parser.add_argument("--verbose", action="store_true", help="log every request, not only errors")
    args = parser.parse_args()

    read_log, source_label = build_reader(args)
    try:
        perimeter_routes = build_firewall_route(args)
        server = LogServer((args.bind, args.port), {ROUTE: (read_log, source_label, ""), **perimeter_routes}, args.verbose)
    except PermissionError:
        print(f"[!] Port {args.port} needs root. Use a port above 1023 (default 8000) or sudo.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"[!] Cannot listen on {args.bind}:{args.port}: {exc.strerror or exc}", file=sys.stderr)
        print("    Is another server already using this port? Try --port 8001.", file=sys.stderr)
        return 1

    ips = guess_lan_ips() or ["<this-vm-ip>"]
    _reader, ufw_label, _hint = perimeter_routes[UFW_ROUTE]
    print("SSH Threat Analyzer - live log server")
    print(f"  Listen   : {args.bind}:{args.port}  (only these endpoints and {STATUS_ROUTE} are served, everything else is 404)")
    print(f"  SSH      : {ROUTE:<15} {source_label}")
    print(f"  Firewall : {UFW_ROUTE:<15} {ufw_label}  [{_endpoint_state(ufw_label)}]")
    print("  In the desktop app choose 'Kali / Linux VM' and enter:")
    for ip in ips:
        print(f"      VM IP: {ip:<16} Port: {args.port}   Filename: {ROUTE.lstrip('/')}")
    print("  Firewall / port scans: Firewall & Port Scans tab -> Kali VM Live (refreshes automatically)")
    print(f"  Quick test from Windows:  curl.exe http://{ips[0]}:{args.port}{ROUTE}   and   {UFW_ROUTE}")
    print("  No authentication: stop with Ctrl+C when you are done.", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
