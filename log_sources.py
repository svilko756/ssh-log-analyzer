"""Log source helpers shared by the web dashboard (app.py) and the desktop app (desktop_app.py).

No UI code lives here: these functions only read or download log text and run
the real LogParser on it.
"""

from __future__ import annotations

import ipaddress
from pathlib import Path
from urllib.parse import quote

import requests

from log_parser import LogParser

FETCH_TIMEOUT = 5  # seconds
FETCH_HEADERS = {"Cache-Control": "no-cache", "Pragma": "no-cache"}  # always get the live log
MAX_REMOTE_BYTES = 10 * 1024 * 1024


class SourceError(Exception):
    """A log source could not be read or fetched. The message is safe to show to the user."""


def read_local_log(path: Path) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise SourceError(f"File not found: {path}") from None
    except PermissionError:
        raise SourceError(f"Permission denied reading {path}. Copy the log somewhere you can read, "
                          "or on Linux run with sudo / join the adm group.") from None
    except IsADirectoryError:
        raise SourceError(f"{path} is a folder, not a log file.") from None
    except OSError as exc:
        raise SourceError(f"Could not read {path}: {exc.strerror or exc}") from None


KALI_START_HINT = "On the Kali VM run: sudo python3 kali_log_server.py --port {port}"


def _server_message(response: requests.Response) -> str:
    """Short plain-text explanation sent by kali_log_server.py in an error response, else ''."""
    if not response.headers.get("Content-Type", "").startswith("text/plain"):
        return ""  # e.g. the HTML error page of python -m http.server
    try:
        raw = response.raw.read(4096, decode_content=True) if response.raw else b""
    except Exception:  # noqa: BLE001 - best effort only
        return ""
    text = raw.decode("utf-8", errors="replace").strip()
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return " ".join(lines[:3])[:400]


def fetch_remote_log(host: str, port: int, filename: str, timeout: float = FETCH_TIMEOUT) -> tuple[str, str]:
    """Download a log from the Linux / Kali VM (kali_log_server.py or python3 -m http.server).

    Returns (text, url). Raises SourceError with a message that is safe to show to the user.
    """
    try:
        ip = ipaddress.ip_address(str(host).strip())
    except ValueError:
        raise SourceError(f"'{host}' is not a valid IP address.") from None
    name = str(filename).strip().lstrip("/")
    if not name:
        raise SourceError("Enter a filename, e.g. kali_auth.log.")

    host_part = f"[{ip}]" if ip.version == 6 else str(ip)
    url = f"http://{host_part}:{port}/{quote(name)}"
    try:
        with requests.get(url, timeout=timeout, stream=True, headers=FETCH_HEADERS) as response:
            if response.status_code != 200:
                detail = _server_message(response)
                if detail:  # kali_log_server.py explains what is wrong (e.g. needs sudo)
                    raise SourceError(f"HTTP {response.status_code} from {host_part}:{port}: {detail}")
            if response.status_code == 404:
                raise SourceError(
                    f"'{name}' was not found on {host_part}:{port}. Check the filename and the folder the server runs in."
                )
            if response.status_code == 403:
                raise SourceError(
                    "The VM refused to read the log (HTTP 403). Run kali_log_server.py with sudo "
                    "or add your user to the adm group."
                )
            if response.status_code != 200:
                raise SourceError(f"The server at {url} returned HTTP {response.status_code}.")
            chunks, size = [], 0
            for chunk in response.iter_content(64 * 1024):
                size += len(chunk)
                if size > MAX_REMOTE_BYTES:
                    raise SourceError("The remote file is larger than 10 MB. Trim it before fetching.")
                chunks.append(chunk)
    except requests.Timeout:
        raise SourceError(
            f"Timed out after {timeout:g}s waiting for {url}. Is the VM running and is port {port} reachable?"
        ) from None
    except requests.ConnectionError:
        raise SourceError(f"Could not connect to {host_part}:{port}. {KALI_START_HINT.format(port=port)}") from None
    except requests.RequestException as exc:
        raise SourceError(f"Fetching {url} failed: {type(exc).__name__}") from None
    return b"".join(chunks).decode("utf-8", errors="replace"), url


def skip_note(skipped: dict[str, int], public_only: bool) -> str:
    """Why IPs are missing from the results, e.g. "1 private/lab IP skipped - turn off 'Real Public IPs Only' to view"."""
    parts = []
    internal, rejected = skipped.get("internal", 0), skipped.get("rejected", 0)
    if internal:
        parts.append(f"{internal} private/lab IP{'s' if internal != 1 else ''} skipped"
                     + (" \u2014 turn off 'Real Public IPs Only' to view" if public_only else ""))
    if rejected:
        parts.append(f"{rejected} invalid/test/reserved IP{'s' if rejected != 1 else ''} ignored")
    return "; ".join(parts)


def skipped_counts(log_text: str, threshold: int, public_only: bool = True, include_probes: bool = True) -> dict[str, int]:
    """{'internal': n, 'rejected': n}: IPs that reached the threshold but were filtered out."""
    parser = LogParser.from_text(log_text, threshold, public_only, include_probes)
    parser.collect()
    return parser.skipped_counts(threshold)


def parse_log_text(log_text: str, threshold: int, public_only: bool = True, include_probes: bool = True) -> dict[str, int]:
    """{ip: suspicious attempts} at or above threshold, using the real LogParser on in-memory text."""
    return LogParser.from_text(log_text, threshold, public_only, include_probes).get_suspicious_ips()

