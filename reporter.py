"""Render threat results as a color-coded terminal table and a CSV report."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

# Display label -> result dict key. The CSV uses the keys as its header row.
COLUMNS: list[tuple[str, str]] = [
    ("IP Address", "ip"),
    ("Attempts", "failed_attempts"),  # failed passwords + non-password probes (see event_breakdown)
    ("Country", "country"),
    ("ISP", "isp"),
    ("Abuse Score", "abuse_score"),
    ("Total Reports", "total_reports"),
    ("Status", "status"),
]
# Enriched fields from LogParser.get_ip_details() are exported too (usernames is a list).
CSV_FIELDS = [key for _, key in COLUMNS] + ["compromised", "event_breakdown", "usernames", "first_seen", "last_seen", "error"]

# Short labels for the terminal table; the CSV / desktop app use the full names.
_SHORT_EVENT = {"Failed Password": "pw", "Invalid User": "invalid", "Pre-Auth Disconnect": "preauth", "Max Auth Exceeded": "maxauth"}


def format_breakdown(breakdown: dict[str, int] | None, short: bool = False, sep: str = " | ") -> str:
    """{"Failed Password": 2, "Invalid User": 5} -> "Failed Password: 2 | Invalid User: 5" (or "pw 2, invalid 5")."""
    if not breakdown:
        return ""
    if short:
        return ", ".join(f"{_SHORT_EVENT.get(kind, kind)} {count}" for kind, count in breakdown.items())
    return sep.join(f"{kind}: {count}" for kind, count in breakdown.items())

# Successful SSH logins (LogParser.parse_successful_logins()).
LOGIN_COLUMNS: list[tuple[str, str]] = [
    ("Time", "timestamp"),
    ("User", "username"),
    ("Source IP", "ip"),
    ("Method", "auth_method"),
    ("Port", "port"),
    ("After Failures", "after_failures"),
]
LOGIN_CSV_FIELDS = [key for _, key in LOGIN_COLUMNS] + ["failures_before", "raw_line"]

# Firewall & port scan findings (network_parser.NetworkParser.analyze() + threat_checker.enrich_findings()).
PERIMETER_COLUMNS: list[tuple[str, str]] = [
    ("Event Type", "event_type"),
    ("Source IP", "source_ip"),
    ("Destination", "destination"),
    ("Count / Ports", "count_label"),
    ("Threat Score", "abuse_score"),
    ("Status", "status"),
]
PERIMETER_CSV_FIELDS = [key for _, key in PERIMETER_COLUMNS] + [
    "category", "count", "unique_ports", "first_seen", "last_seen", "lookup_ip", "country", "isp", "detail", "error",
]


def perimeter_style(finding: dict[str, Any]) -> str:
    """'severe' (crimson), 'warning' (orange), 'internal' (cyan) or 'normal' (green)."""
    status = finding.get("status")
    if finding.get("event_type") == "Port Scan" or status == "Malicious":
        return "severe"
    if status == "Suspicious":
        return "warning"
    if status == "Internal IP":
        return "internal"
    return "normal"

STATUS_STYLES = {
    "Malicious": "bold red",
    "Suspicious": "yellow",
    "Low Risk": "green",
    "Internal IP": "bold cyan",
}
ERROR_STYLE = "dim magenta"

# Cells starting with these characters are run as formulas by Excel / Sheets.
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


class Reporter:
    """Turns a list of result dicts into terminal and file output."""

    def __init__(self, console: Console | None = None) -> None:
        self.console = console or Console()

    def print_table(self, results: list[dict[str, Any]]) -> None:
        table = Table(title="SSH Brute-Force Threat Report", header_style="bold cyan")
        for label, key in COLUMNS:
            numeric = key in ("failed_attempts", "abuse_score", "total_reports")
            # overflow="fold" wraps long values onto the next line instead of
            # cutting them off with "…", so no data is hidden on narrow terminals.
            table.add_column(
                label,
                justify="right" if numeric else "left",
                # IP and Status are single tokens: never split them mid-word.
                no_wrap=key in ("ip", "status"),
                overflow="fold",
            )
        table.add_column("Activity", overflow="fold")  # concise event breakdown, e.g. "pw 3, invalid 4"

        errors: list[tuple[str, str]] = []
        for result in results:
            status = str(result.get("status", "Error"))
            style = STATUS_STYLES.get(status, ERROR_STYLE)
            if result.get("error"):
                errors.append((self._display(result.get("ip")), str(result["error"])))
            # Text() renders API data literally, so an ISP name like
            # "[red]x" cannot inject rich markup into the table.
            table.add_row(
                *(Text(self._display(result.get(key)), style=style if key == "status" else "") for _, key in COLUMNS),
                Text(format_breakdown(result.get("event_breakdown"), short=True) or "-", style="dim"),
            )

        self.console.print(table)
        if any(result.get("event_breakdown") for result in results):
            self.console.print(Text("  Activity: pw = failed password, invalid = invalid-user probe, "
                                    "preauth = pre-auth disconnect / scanner, maxauth = max auth attempts exceeded",
                                    style="dim"))
        # Error details go below the table so long messages don't squeeze the columns.
        for ip, message in errors:
            line = Text(f"  {ip}: ", style=ERROR_STYLE)
            line.append(message)
            self.console.print(line)

    def print_logins_table(self, logins: list[dict[str, Any]]) -> None:
        """Successful SSH logins. A login from an IP that failed first is highlighted: it may be a cracked password."""
        table = Table(title="Successful SSH Logins", header_style="bold cyan")
        for label, key in LOGIN_COLUMNS:
            table.add_column(label, no_wrap=key in ("ip", "timestamp"), overflow="fold")
        for login in logins:
            risky = bool(login.get("after_failures"))
            cells = []
            for _, key in LOGIN_COLUMNS:
                if key == "after_failures":
                    text = f"YES ({login.get('failures_before', 0)} failed first)" if risky else "no"
                else:
                    text = self._display(login.get(key))
                cells.append(Text(text, style="bold red" if risky else ""))
            table.add_row(*cells)
        self.console.print(table)

    def save_logins_to_csv(self, logins: list[dict[str, Any]], output_file: str) -> None:
        """Write successful logins to CSV. Raises OSError if the file cannot be written."""
        path = Path(output_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8-sig") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=LOGIN_CSV_FIELDS, extrasaction="ignore", restval="")
            writer.writeheader()
            for login in logins:
                writer.writerow({key: self._csv_safe(login.get(key)) for key in LOGIN_CSV_FIELDS})

    def print_perimeter_table(self, findings: list[dict[str, Any]], title: str = "Firewall & Port Scan Findings") -> None:
        styles = {"severe": "bold red", "warning": "yellow", "internal": "cyan", "normal": ""}
        table = Table(title=title, header_style="bold cyan")
        for label, key in PERIMETER_COLUMNS:
            table.add_column(label, justify="right" if key == "abuse_score" else "left",
                             no_wrap=key in ("source_ip", "event_type"), overflow="fold")
        for finding in findings:
            style = styles[perimeter_style(finding)]
            table.add_row(*(Text(self._display(finding.get(key) if finding.get(key) != "" else None), style=style)
                            for _, key in PERIMETER_COLUMNS))
        self.console.print(table)

    def save_perimeter_to_csv(self, findings: list[dict[str, Any]], output_file: str) -> None:
        """Write perimeter findings to CSV. Raises OSError if the file cannot be written."""
        path = Path(output_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8-sig") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=PERIMETER_CSV_FIELDS, extrasaction="ignore", restval="")
            writer.writeheader()
            for finding in findings:
                writer.writerow({key: self._csv_safe(finding.get(key)) for key in PERIMETER_CSV_FIELDS})

    def save_to_csv(self, results: list[dict[str, Any]], output_file: str) -> None:
        """Write results to CSV. Raises OSError if the file cannot be written."""
        path = Path(output_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        # utf-8-sig adds a BOM so Excel shows non-ASCII ISP names correctly.
        with path.open("w", newline="", encoding="utf-8-sig") as csv_file:
            writer = csv.DictWriter(csv_file, fieldnames=CSV_FIELDS, extrasaction="ignore", restval="")
            writer.writeheader()
            for result in results:
                writer.writerow({key: self._csv_safe(result.get(key)) for key in CSV_FIELDS})

    @staticmethod
    def _display(value: Any) -> str:
        return "-" if value is None else str(value)

    @staticmethod
    def _csv_safe(value: Any) -> Any:
        """Neutralise CSV formula injection in text that came from outside sources."""
        if isinstance(value, dict):
            value = format_breakdown(value, sep="; ")
        if isinstance(value, (list, tuple, set)):
            value = "; ".join(str(item) for item in value)
        if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
            return "'" + value
        return "" if value is None else value
