"""Parse Linux OpenSSH authentication logs (/var/log/auth.log) and detect brute-force candidates.

Supported lines:
  * classic syslog   Dec 12 15:01:10 kali sshd[311]: Failed password for root from 185.220.101.4 port 51001 ssh2
  * ISO-8601         2026-12-12T15:01:10.123456+00:00 kali sshd[311]: Failed password for invalid user admin from ...
  * rsyslog repeats  ... sshd[311]: message repeated 3 times: [ Failed password for root from 185.220.101.4 port 22 ssh2]
  * non-password SSH probes (include_probes=True, the default):
      - Invalid user bob from <ip> port <n>
      - Disconnected from / Connection closed by / Connection reset by [authenticating|invalid user <u>] <ip> port <n> [preauth]
      - error: maximum authentication attempts exceeded for [invalid user] <u> from <ip> port <n>
    Counting is per connection (ip + source port) so nothing is counted twice:
      - "Invalid user bob ... port 4001" + "Failed password for invalid user bob ... port 4001" = 1 Failed Password
      - a standalone "Invalid user" (the bot left without trying a password) = 1 Invalid User
      - a pre-auth disconnect / max-auth line only counts when its connection logged nothing else,
        which is exactly the key / banner scanner case.
    With include_probes=False only "Failed password" lines are counted (strict mode).
  * successful logins: "Accepted (password|publickey|keyboard-interactive/pam) for <user> from <ip> port <n>"
    -> parse_successful_logins(), each flagged after_failures=True when that IP had failed attempts earlier.

Only real addresses are reported. Every extracted IP goes through ip_utils.classify_ip():
  * invalid text, documentation / test ranges (RFC 5737), reserved, multicast, link-local and
    unspecified addresses are ALWAYS dropped;
  * with public_only=True (default) private / loopback lab addresses are dropped too, so every
    remaining IP is a globally routable internet address;
  * with public_only=False the private / loopback addresses are kept (lab VM testing).
What was dropped is remembered in LogParser.skipped so the UI can say so.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from collections import Counter
from functools import lru_cache
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ip_utils import INTERNAL, PUBLIC, REJECTED, classify_ip

# Timestamp at the start of the line: ISO-8601 (journald "short-iso", rsyslog high-precision) or classic syslog.
_TIMESTAMP_RE = re.compile(
    r"^\s*(?P<ts>"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"
    r")"
)
# rsyslog collapses identical lines: "message repeated 3 times: [ <original message>]"
_REPEAT_RE = re.compile(r"message repeated (?P<n>\d+) times: \[\s*(?P<msg>.*?)\s*\]\s*$")

# The source IP is taken from the END of the line ("from <ip> port <n> [ssh2]").
# Usernames are attacker-controlled and are logged earlier on the same line, so
# anchoring at the end stops a fake "from 1.2.3.4 port 22" in the username from
# being counted. The greedy (?P<user>.*) therefore always ends at the LAST "from".
_FAILED_RE = re.compile(
    r"Failed password for (?:(?P<invalid>invalid user) )?(?P<user>.*) "
    r"from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)(?: ssh2)?\s*$"
)
_IP = r"(?P<ip>[0-9A-Fa-f:.]+)"
_INVALID_USER_RE = re.compile(rf"Invalid user (?P<user>.*) from {_IP}(?: port (?P<port>\d+))?\s*$")
_PREAUTH_USER_RE = re.compile(
    rf"(?:Disconnected from|Connection closed by|Connection reset by) (?:authenticating|invalid) user (?P<user>.*) "
    rf"{_IP} port (?P<port>\d+) \[preauth\]\s*$"
)
_PREAUTH_RE = re.compile(rf"(?:Disconnected from|Connection closed by|Connection reset by) {_IP} port (?P<port>\d+) \[preauth\]\s*$")
_MAX_AUTH_RE = re.compile(
    rf"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*) from {_IP} port (?P<port>\d+)"
    r"(?: ssh2)?(?: \[preauth\])?\s*$"
)

# Event types, in display order
EVENT_FAILED_PASSWORD = "Failed Password"
EVENT_INVALID_USER = "Invalid User"
EVENT_PREAUTH = "Pre-Auth Disconnect"
EVENT_MAX_AUTH = "Max Auth Exceeded"
EVENT_ORDER = (EVENT_FAILED_PASSWORD, EVENT_INVALID_USER, EVENT_PREAUTH, EVENT_MAX_AUTH)
# "Accepted publickey for kali from 1.2.3.4 port 51234 ssh2: ED25519 SHA256:..." (key details after "ssh2:" are optional)
_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>[\w/-]+) for (?P<user>\S+) from (?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)(?: ssh2)?(?:: .*)?\s*$"
)


@lru_cache(maxsize=65536)  # attackers repeat thousands of times and live mode re-parses every few seconds
def _clean_ip(raw: str) -> str | None:
    """Return the normalised IP, or None if it is not a real IPv4/IPv6 address (e.g. 999.1.1.1)."""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _unwrap_repeat(line: str) -> tuple[str, int]:
    """rsyslog 'message repeated N times: [ msg ]' -> (msg, N); anything else -> (line, 1)."""
    if "message repeated" in line:
        repeat = _REPEAT_RE.search(line)
        if repeat:
            return repeat.group("msg"), int(repeat.group("n"))
    return line, 1


def _timestamp(line: str) -> str:
    ts = _TIMESTAMP_RE.match(line)
    return ts.group("ts") if ts else ""


def _entry(activity: dict[str, "IPActivity"], ip: str) -> "IPActivity":
    """activity[ip], created on first use. (dict.setdefault(ip, IPActivity()) would build a throwaway
    IPActivity on every single line, which made big logs several times slower.)"""
    entry = activity.get(ip)
    if entry is None:
        entry = activity[ip] = IPActivity()
    return entry


@dataclass
class FailedLogin:
    ip: str
    username: str
    timestamp: str
    count: int  # >1 for "message repeated N times" lines
    line: str
    invalid_user: bool
    port: str = ""


@dataclass
class ProbeEvent:
    kind: str        # EVENT_INVALID_USER, EVENT_PREAUTH or EVENT_MAX_AUTH
    ip: str
    username: str    # "" when the line has none (bare pre-auth disconnect)
    port: str        # "" when the line has none (old "Invalid user x from ip" format)
    timestamp: str
    count: int
    line: str


@dataclass
class IPActivity:
    failed_attempts: int = 0          # total suspicious attempts: failed passwords + counted probes (vs. threshold)
    password_failures: int = 0        # "Failed password" lines only
    usernames: set[str] = field(default_factory=set)
    first_seen: str = ""
    last_seen: str = ""
    raw_lines: list[str] = field(default_factory=list)
    breakdown: Counter = field(default_factory=Counter)
    compromised: bool = False         # Breach Alert: a successful login AFTER failed passwords from this IP

    def touch(self, timestamp: str, line: str) -> None:
        if timestamp:
            self.first_seen = self.first_seen or timestamp
            self.last_seen = timestamp  # logs are chronological
        self.raw_lines.append(line)

    def as_dict(self) -> dict[str, Any]:
        return {
            "failed_attempts": self.failed_attempts,
            "usernames": sorted(self.usernames),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "raw_lines": list(self.raw_lines),
            "event_breakdown": {kind: self.breakdown[kind] for kind in EVENT_ORDER if self.breakdown[kind] > 0},
            "compromised": self.compromised,
        }


class LogParser:
    """Reads a Linux sshd auth log and summarises failed password logins per IP.

    Used by main.py:
        extract_failed_ips() -> Counter {ip: suspicious attempts}
        get_suspicious_ips() -> {ip: suspicious attempts} at or above the threshold
        get_ip_details()     -> {ip: {failed_attempts, usernames, first_seen, last_seen, raw_lines, event_breakdown,
                                 compromised}}  (compromised IPs are included even below the threshold)
    "failed_attempts" is the total of failed passwords + non-password probes (or failed passwords only
    when include_probes=False).
    Also:
        LogParser.from_text(text, threshold) to parse in-memory text (live monitoring)
        public_only=True     keep only globally routable public IPs (False also keeps private / loopback lab IPs)
        skipped_counts()     how many internal / rejected IPs were dropped
        failed_log_lines()   the failed-login lines of the kept IPs
    """

    FAILED_MARKER = "Failed password"
    INVALID_USER_MARKER = "Invalid user"
    ACCEPTED_MARKER = "Accepted "
    PREAUTH_MARKER = "[preauth]"
    MAX_AUTH_MARKER = "maximum authentication attempts exceeded"

    def __init__(
        self, file_path: str | Path | None, threshold: int = 5, public_only: bool = True, include_probes: bool = True,
    ) -> None:
        if threshold < 1:
            raise ValueError(f"threshold must be at least 1, got {threshold}")
        self.file_path = Path(file_path) if file_path is not None else None
        self.threshold = threshold
        self.public_only = public_only
        self.include_probes = include_probes
        self._text: str | None = None
        self._all_lines: list[tuple[str, str]] = []   # (ip, matched line) for every valid IP
        self._summary_lines: list[str] = []           # same, only for the IPs that were kept
        # Dropped IPs: {ip: (INTERNAL | REJECTED, failed_attempts)}. Filled by collect().
        self.skipped: dict[str, tuple[str, int]] = {}
        self._all_logins: list[dict[str, Any]] = []   # every successful login with a valid IP, in log order
        self._logins: list[dict[str, Any]] = []       # same, only those that pass the IP filter
        self.skipped_logins: dict[str, int] = {INTERNAL: 0, REJECTED: 0}
        self._collected = False

    @classmethod
    def from_text(cls, text: str, threshold: int = 5, public_only: bool = True, include_probes: bool = True) -> "LogParser":
        parser = cls(None, threshold, public_only, include_probes)
        parser._text = text
        return parser

    # ------------------------------------------------------------- line level
    @staticmethod
    def parse_line(line: str) -> FailedLogin | None:
        """Parse one log line. Returns None for anything that is not a failed SSH password login."""
        line = line.strip()
        if not line or LogParser.FAILED_MARKER not in line:
            return None
        message, count = _unwrap_repeat(line)
        match = _FAILED_RE.search(message)
        if not match:
            return None
        ip = _clean_ip(match.group("ip"))
        if ip is None:
            return None
        return FailedLogin(
            ip=ip,
            username=match.group("user").strip(),
            timestamp=_timestamp(line),
            count=count,
            line=line,
            invalid_user=bool(match.group("invalid")),
            port=match.group("port"),
        )

    @staticmethod
    def parse_probe_line(line: str) -> ProbeEvent | None:
        """Parse one non-password probe line (invalid user, pre-auth disconnect, max auth exceeded), or None."""
        line = line.strip()
        message, count = _unwrap_repeat(line)
        match, kind = None, ""
        if LogParser.INVALID_USER_MARKER in message:
            match, kind = _INVALID_USER_RE.search(message), EVENT_INVALID_USER
        elif LogParser.MAX_AUTH_MARKER in message:
            match, kind = _MAX_AUTH_RE.search(message), EVENT_MAX_AUTH
        elif LogParser.PREAUTH_MARKER in message:
            match, kind = _PREAUTH_USER_RE.search(message) or _PREAUTH_RE.search(message), EVENT_PREAUTH
        if not match:
            return None
        ip = _clean_ip(match.group("ip"))
        if ip is None:
            return None
        groups = match.groupdict()
        return ProbeEvent(kind, ip, (groups.get("user") or "").strip(), groups.get("port") or "", _timestamp(line), count, line)

    @staticmethod
    def parse_accepted_line(line: str) -> dict[str, Any] | None:
        """Parse one 'Accepted <method> for <user> from <ip> port <n>' line, or return None."""
        line = line.strip()
        if LogParser.ACCEPTED_MARKER not in line:
            return None
        match = _ACCEPTED_RE.search(line)
        if not match:
            return None
        ip = _clean_ip(match.group("ip"))
        if ip is None:
            return None
        return {
            "timestamp": _timestamp(line),
            "username": match.group("user"),
            "ip": ip,
            "auth_method": match.group("method"),
            "port": match.group("port"),
            "raw_line": line,
        }

    # ------------------------------------------------------------- file level
    def _read_text(self) -> str:
        if self._text is not None:
            return self._text
        if self.file_path is None:
            raise ValueError("LogParser needs a file path or text")
        # errors="replace": a half-written line or odd bytes from a live log never crash parsing.
        return self.file_path.read_text(encoding="utf-8", errors="replace")

    def collect(self) -> dict[str, IPActivity]:
        """Single pass over the log: per-IP suspicious attempts, event breakdown, usernames, first/last seen, raw lines."""
        activity: dict[str, IPActivity] = {}
        self._all_lines = []
        self._all_logins = []
        counted_connections: set[tuple[str, str]] = set()        # (ip, port) that already counted an event
        pending_invalid: dict[tuple[str, str, str], bool] = {}    # (ip, port, user) Invalid User not yet matched
        probes = self.include_probes

        for line in self._read_text().splitlines():
            if self.ACCEPTED_MARKER in line:
                login = self.parse_accepted_line(line)
                if login is not None:
                    earlier = activity.get(login["ip"])
                    failures_before = earlier.password_failures if earlier else 0
                    login["failures_before"] = failures_before
                    login["after_failures"] = failures_before > 0  # failed passwords from this IP EARLIER in the log
                    if earlier is not None and failures_before > 0:
                        earlier.compromised = True  # Breach Alert, whatever the brute-force threshold
                    self._all_logins.append(login)
                    continue

            if self.FAILED_MARKER in line:
                event = self.parse_line(line)
                if event is None:
                    continue
                entry = _entry(activity, event.ip)
                converted = 0
                if probes and event.invalid_user:
                    # The "Invalid user" line of this same attempt was already counted: re-label it, don't add.
                    for key in ((event.ip, event.port, event.username), (event.ip, "", event.username)):
                        if pending_invalid.pop(key, False):
                            entry.breakdown[EVENT_INVALID_USER] -= 1
                            converted = 1
                            break
                entry.breakdown[EVENT_FAILED_PASSWORD] += event.count
                entry.failed_attempts += event.count - converted
                entry.password_failures += event.count
                if event.username:
                    entry.usernames.add(event.username)
                entry.touch(event.timestamp, event.line)
                self._all_lines.append((event.ip, event.line))
                counted_connections.add((event.ip, event.port))
                continue

            if not (self.INVALID_USER_MARKER in line or self.PREAUTH_MARKER in line or self.MAX_AUTH_MARKER in line):
                continue
            probe = self.parse_probe_line(line)
            if probe is None:
                continue
            if not probes:
                if probe.kind == EVENT_INVALID_USER and probe.username:  # strict mode: usernames only
                    _entry(activity, probe.ip).usernames.add(probe.username)
                continue
            entry = _entry(activity, probe.ip)
            connection = (probe.ip, probe.port)
            if probe.kind == EVENT_INVALID_USER:
                entry.breakdown[EVENT_INVALID_USER] += probe.count
                entry.failed_attempts += probe.count
                pending_invalid[(probe.ip, probe.port, probe.username)] = True
                counted_connections.add(connection)
            elif connection not in counted_connections:
                # Pre-auth disconnect / max auth with nothing else logged for this connection: a scanner.
                entry.breakdown[probe.kind] += probe.count
                entry.failed_attempts += probe.count
                counted_connections.add(connection)
            if probe.username:
                entry.usernames.add(probe.username)
            entry.touch(probe.timestamp, probe.line)
            self._all_lines.append((probe.ip, probe.line))
        return self._filter_ips(activity)

    def _filter_ips(self, activity: dict[str, IPActivity]) -> dict[str, IPActivity]:
        """Keep real IPs only. Dropped ones are remembered in self.skipped."""
        self.skipped = {}
        kept: dict[str, IPActivity] = {}
        for ip, entry in activity.items():
            if entry.failed_attempts <= 0:  # e.g. strict mode: only usernames from "Invalid user" lines
                continue
            kind = classify_ip(ip).kind
            if kind == PUBLIC or (kind == INTERNAL and not self.public_only):
                kept[ip] = entry
            else:
                self.skipped[ip] = (kind, entry.failed_attempts)
        self._summary_lines = [line for ip, line in self._all_lines if ip in kept]

        # Successful logins follow the same rule: fake / reserved IPs always dropped, lab IPs only if allowed.
        self._logins, self.skipped_logins = [], {INTERNAL: 0, REJECTED: 0}
        for login in self._all_logins:
            kind = classify_ip(login["ip"]).kind
            if kind == PUBLIC or (kind == INTERNAL and not self.public_only):
                self._logins.append(login)
            else:
                self.skipped_logins[kind] += 1
        self._collected = True
        return kept

    def all_successful_login_lines(self) -> list[str]:
        """Raw lines of EVERY successful login with a valid IP, including ones the IP filter hides."""
        if not self._collected:
            self.collect()
        return [login["raw_line"] for login in self._all_logins]

    def parse_successful_logins(self) -> list[dict[str, Any]]:
        """Successful SSH logins (log order) for the kept IPs:
        {timestamp, username, ip, auth_method, port, raw_line, failures_before, after_failures}."""
        if not self._collected:
            self.collect()
        return [dict(login) for login in self._logins]

    def skipped_counts(self, threshold: int | None = None) -> dict[str, int]:
        """{'internal': n, 'rejected': n}: dropped IPs that reached the threshold. Call after collect()."""
        limit = self.threshold if threshold is None else threshold
        counts = {INTERNAL: 0, REJECTED: 0}
        for kind, attempts in self.skipped.values():
            if attempts >= limit:
                counts[kind] += 1
        return counts

    def failed_log_lines(self) -> list[str]:
        """All matched lines (failed passwords + probe lines, or only failed passwords in strict mode) of the
        kept IPs, in log order. Call after collect() / get_ip_details()."""
        return list(self._summary_lines)

    def extract_failed_ips(self) -> Counter[str]:
        """Return a Counter of {ip: failed_attempts}. Raises FileNotFoundError if the file is missing."""
        return Counter({ip: a.failed_attempts for ip, a in self.collect().items()})

    def get_suspicious_ips(self) -> dict[str, int]:
        """Return IPs with failed attempts >= threshold, highest count first."""
        return {ip: count for ip, count in self.extract_failed_ips().most_common() if count >= self.threshold}

    def get_ip_details(self, threshold: int | None = None) -> dict[str, dict[str, Any]]:
        """Flagged IPs, highest count first, with usernames, first/last seen and raw lines.
        An IP is flagged at >= threshold attempts, or always when it is compromised (logged in after failing)."""
        limit = self.threshold if threshold is None else threshold
        activity = self.collect()
        ranked = sorted(activity.items(), key=lambda kv: kv[1].failed_attempts, reverse=True)
        return {ip: a.as_dict() for ip, a in ranked if a.failed_attempts >= limit or a.compromised}


if __name__ == "__main__":
    # Usage: python log_parser.py <auth.log> [threshold] [--include-private]
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    include_private = "--include-private" in sys.argv
    include_probes = "--no-probes" not in sys.argv
    if not args:
        print("Usage: python log_parser.py <auth.log> [threshold] [--include-private] [--no-probes]\n"
              "  e.g. python log_parser.py /var/log/auth.log 5\n"
              "       python log_parser.py kali_auth.log 5 --include-private", file=sys.stderr)
        sys.exit(2)
    log_path = args[0]

    try:
        threshold = int(args[1]) if len(args) > 1 else 5
        parser = LogParser(log_path, threshold, public_only=not include_private, include_probes=include_probes)
        all_failures = parser.extract_failed_ips()
        details = parser.get_ip_details()
    except FileNotFoundError:
        print(f"Error: log file not found: {log_path}", file=sys.stderr)
        sys.exit(1)
    except ValueError as exc:
        print(f"Error: invalid threshold: {exc}", file=sys.stderr)
        sys.exit(1)
    except OSError as exc:
        print(f"Error: could not read {log_path}: {exc}", file=sys.stderr)
        sys.exit(1)

    print(f"Log file:  {log_path}")
    print(f"Threshold: {threshold}   Mode: {'public + private/lab IPs' if include_private else 'public IPs only'}")
    print(f"\nAll failed attempts ({sum(all_failures.values())} total, {len(all_failures)} IPs):")
    for ip, count in all_failures.most_common():
        print(f"  {ip:<16} {count}")
    skipped = parser.skipped_counts(1)
    if skipped["internal"] or skipped["rejected"]:
        print(f"\nSkipped: {skipped['internal']} private/lab IP(s), {skipped['rejected']} invalid/test/reserved IP(s)")

    print(f"\nSuspicious IPs (>= {threshold} attempts): {len(details)}")
    for ip, info in details.items():
        users = ", ".join(info["usernames"]) or "-"
        print(f"  [!] {ip:<16} {info['failed_attempts']:<4} users: {users}  ({info['first_seen']} -> {info['last_seen']})")
        print(f"      {' | '.join(f'{k}: {v}' for k, v in info['event_breakdown'].items())}")
