"""Linux firewall log analysis: blocked traffic and port scans (ufw / iptables). Standard library only.

Parses kernel firewall log lines with SRC= / DST= fields:
  ufw:       Dec 16 10:00:00 kali kernel: [UFW BLOCK] IN=eth0 OUT= SRC=185.220.101.4 DST=172.26.212.118 PROTO=TCP SPT=40000 DPT=22
  iptables:  Dec 16 10:00:00 kali kernel: [ 99.1] IPTABLES-DROP: IN=eth0 OUT= SRC=... DST=... PROTO=TCP SPT=... DPT=...
(classic syslog or ISO-8601 timestamps). "[UFW ALLOW]" and "[UFW AUDIT]" lines are ignored: only
blocked / dropped traffic is analysed.

One finding per source IP:
  Port Scan       the source hit >= port_scan_threshold distinct destination ports
  Firewall Block  every other blocked source

IP rules (same ip_utils.classify_ip() as the SSH parser): fake / invalid / reserved / documentation
sources are always dropped; private / loopback (lab) sources are hidden when public_only=True.
"""

from __future__ import annotations

import ipaddress
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

from ip_utils import INTERNAL, REJECTED, classify_ip

FORMAT_FIREWALL = "Firewall"

CAT_PORT_SCAN = "Port Scan"
CAT_FIREWALL = "Firewall Block"

EV_PORT_SCAN = "Port Scan"
EV_FIREWALL_BLOCK = "Firewall Block"
FLAGGED_EVENTS = {EV_PORT_SCAN}

MAX_RAW_LINES = 300  # per source: enough context, bounded memory on huge logs

_TS_RE = re.compile(
    r"^\s*(?P<ts>"
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"   # ISO-8601
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}"                             # classic syslog
    r")"
)
_KV_RE = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT)=(\S*)")


@lru_cache(maxsize=65536)
def _ip(raw: str) -> str | None:
    """Canonical IP text, or None if raw is not an IP address."""
    try:
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return None


def _timestamp(line: str) -> str:
    match = _TS_RE.match(line)
    return match.group("ts") if match else ""


@dataclass
class PerimeterConfig:
    port_scan_threshold: int = 10      # distinct destination ports from one source -> Port Scan
    public_only: bool = True           # hide private / loopback (lab) sources


@dataclass
class _SourceActivity:
    count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    raw_lines: list[str] = field(default_factory=list)
    ports: set[int] = field(default_factory=set)
    destinations: Counter = field(default_factory=Counter)
    protocols: Counter = field(default_factory=Counter)

    def add(self, timestamp: str, line: str) -> None:
        self.count += 1
        if timestamp:
            self.first_seen = self.first_seen or timestamp
            self.last_seen = timestamp  # logs are chronological
        if len(self.raw_lines) < MAX_RAW_LINES:
            self.raw_lines.append(line)


class NetworkParser:
    """Parses a ufw / iptables firewall log (or in-memory text) and returns findings with analyze()."""

    def __init__(self, file_path: str | Path | None = None, config: PerimeterConfig | None = None, text: str | None = None) -> None:
        self.file_path = Path(file_path) if file_path is not None else None
        self.config = config or PerimeterConfig()
        self._text = text
        self.formats: set[str] = set()                 # {"Firewall"} once a firewall line was seen
        self.total_events = 0                           # blocked-packet lines that passed the IP rules
        self.skipped = {INTERNAL: 0, REJECTED: 0}       # distinct source IPs dropped by the IP rules
        self._skipped_ips: dict[str, set[str]] = {INTERNAL: set(), REJECTED: set()}
        self._sources: dict[str, _SourceActivity] = {}

    @classmethod
    def from_text(cls, text: str, config: PerimeterConfig | None = None) -> "NetworkParser":
        return cls(None, config, text)

    def _read_text(self) -> str:
        if self._text is not None:
            return self._text
        if self.file_path is None:
            raise ValueError("NetworkParser needs a file path or text")
        return self.file_path.read_text(encoding="utf-8", errors="replace")

    def _firewall_line(self, line: str) -> None:
        if "[UFW ALLOW]" in line or "[UFW AUDIT" in line:  # only blocked / dropped traffic is interesting
            return
        if "kernel:" not in line and "[UFW" not in line:  # syslog tag of real kernel firewall lines
            return
        fields = dict(_KV_RE.findall(line))
        src = _ip(fields.get("SRC", ""))
        if src is None:
            return
        self.formats.add(FORMAT_FIREWALL)  # detected even if the source is then filtered out
        kind = classify_ip(src).kind
        if kind == REJECTED or (kind == INTERNAL and self.config.public_only):
            self._skipped_ips[kind].add(src)
            return
        entry = self._sources.get(src)
        if entry is None:
            entry = self._sources[src] = _SourceActivity()
        entry.add(_timestamp(line), line.strip())
        dst = _ip(fields.get("DST", ""))
        if dst:
            entry.destinations[dst] += 1
        if fields.get("DPT", "").isdigit():
            entry.ports.add(int(fields["DPT"]))
        if fields.get("PROTO"):
            entry.protocols[fields["PROTO"].upper()] += 1
        self.total_events += 1

    def analyze(self) -> list[dict[str, Any]]:
        """Parse the log and return one finding per source, port scans first, then by hit count."""
        for line in self._read_text().splitlines():
            if "SRC=" in line and "DST=" in line:
                self._firewall_line(line)
        self.skipped = {kind: len(ips) for kind, ips in self._skipped_ips.items()}
        findings = [self._finding(src, entry) for src, entry in self._sources.items()]
        findings.sort(key=lambda f: (f["event_type"] != EV_PORT_SCAN, -f["unique_ports"], -f["count"]))
        return findings

    def _finding(self, src: str, entry: _SourceActivity) -> dict[str, Any]:
        ports = sorted(entry.ports)
        is_scan = len(ports) >= self.config.port_scan_threshold
        top_dst = entry.destinations.most_common()
        destination = top_dst[0][0] if top_dst else "-"
        if len(top_dst) > 1:
            destination += f" (+{len(top_dst) - 1} more)"
        shown = ", ".join(map(str, ports[:40])) + (" ..." if len(ports) > 40 else "")
        return {
            "category": CAT_PORT_SCAN if is_scan else CAT_FIREWALL,
            "event_type": EV_PORT_SCAN if is_scan else EV_FIREWALL_BLOCK,
            "source_ip": src,
            "destination": destination,
            "count": entry.count,
            "unique_ports": len(ports),
            "count_label": f"{len(ports)} ports · {entry.count} hits" if ports else f"{entry.count} hits",
            "first_seen": entry.first_seen,
            "last_seen": entry.last_seen,
            "raw_lines": list(entry.raw_lines),
            "lookup_ip": src,
            "flagged": is_scan,
            "details": {"ports": ports, "destinations": dict(top_dst), "protocols": dict(entry.protocols)},
            "detail": (f"Ports ({len(ports)}): {shown or '-'}  |  Protocols: "
                       + ", ".join(f"{p} {n}" for p, n in entry.protocols.most_common())),
        }


def block_rule(finding: dict[str, Any]) -> str | None:
    """Ready-to-copy ufw rule that blocks the source."""
    source = finding.get("source_ip")
    return f"sudo ufw deny from {source}" if source else None


if __name__ == "__main__":
    # Usage: python network_parser.py <ufw.log | kern.log> [--include-private]
    paths = [a for a in sys.argv[1:] if not a.startswith("--")]
    if not paths:
        print("Usage: python network_parser.py <ufw.log> [--include-private]", file=sys.stderr)
        sys.exit(2)
    try:
        parser = NetworkParser(paths[0], PerimeterConfig(public_only="--include-private" not in sys.argv))
        results = parser.analyze()
    except OSError as exc:
        print(f"Error: could not read {paths[0]}: {exc}", file=sys.stderr)
        sys.exit(1)
    print(f"Blocked events: {parser.total_events}   sources: {len(results)}   skipped: {parser.skipped}")
    for f in results:
        print(f"  [{f['event_type']}] {f['source_ip']} -> {f['destination']}  {f['count_label']}")
