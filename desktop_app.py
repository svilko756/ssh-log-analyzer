"""SSH Log Analyzer & Threat Checker - native desktop SOC app (customtkinter).

Run with:  python desktop_app.py

Same pipeline as the CLI (main.py) and web dashboard (app.py): LogParser finds
brute-force IPs, ThreatChecker enriches them, Reporter writes the CSV.

Automatic refresh (no Analyze button needed)
  * On startup the app connects to the configured source on its own, and one after()
    loop re-polls BOTH the SSH source and the firewall source every 5 / 10 / 30 s.
    Pause / Resume freezes the view; "Sync Now" forces a full re-fetch.
  * Changing the source, switching tabs, or editing the VM IP / port / filename / path
    (600 ms debounce) triggers a refresh. Toggles and thresholds re-use the parsed log.
  * Unchanged data is skipped: local files by (path, mtime, size), Kali endpoints by a
    SHA-256 of the response body. Nothing is re-parsed or redrawn; only "checked" moves.
  * AbuseIPDB results are cached for the session: refreshes never re-query a known IP.
  * Unreachable VM: an inline status message and an exponential backoff (5 -> 60 s).

Threading model
  * At most ONE SSH worker and ONE firewall worker run at a time (overlap guard): a tick
    that finds its worker busy is skipped; a Sync Now / source change made meanwhile is
    queued and runs right after.
  * Workers never touch Tk (it is not thread-safe). They put results on a queue that the
    main thread drains every 50 ms with after(), so all widget updates run on the UI thread.
  * Every after() callback is tracked and cancelled on window close.
"""

from __future__ import annotations

import hashlib
import ipaddress
import queue
import re
import threading
import time
import tkinter as tk
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import filedialog, ttk
from typing import Any, Callable

import customtkinter as ctk

from log_parser import LogParser
from log_sources import SourceError, fetch_remote_log, read_local_log, skip_note
from network_parser import (
    CAT_FIREWALL, CAT_PORT_SCAN, EV_FIREWALL_BLOCK, EV_PORT_SCAN, NetworkParser, PerimeterConfig, block_rule,
)
from reporter import COLUMNS, LOGIN_COLUMNS, PERIMETER_COLUMNS, Reporter, format_breakdown
from ip_utils import INTERNAL, REJECTED, classify_ip
from threat_checker import ERROR_STATUS, INTERNAL_STATUS, MAX_PERIMETER_LOOKUPS, ThreatChecker, enrich_findings

APP_TITLE = "SSH Log Analyzer & Threat Checker"

SOURCE_LOCAL = "Local Log File"
SOURCE_KALI = "Kali / Linux VM"
INTERVALS = {"5s": 5, "10s": 10, "30s": 30}
SYNC_LABEL = "Sync Now"
SIDEBAR_W = 256          # fixed sidebar width
CTL_H = 30              # height of every input / button
RADIUS = 4              # interactive controls; layout containers are square
INPUT_DEBOUNCE_MS = 600   # wait this long after the last keystroke before re-fetching
MAX_BACKOFF_S = 60        # unreachable source: retry at most this far apart
MAX_RAW_LINES = 3000
UI_POLL_MS = 50          # how often the main thread applies results from workers
DELTA_VISIBLE_S = 15     # how long "+N new" stays in the status bar
API_ERROR_PAUSE_S = 30   # pause lookups after a timeout / network error instead of hammering
NUMERIC_KEYS = {"failed_attempts", "abuse_score", "total_reports"}

# ---------------------------------------------------------------------------------------------
# THEME: the ONLY place colours are defined ("Cool Slate"). Tinted neutral surfaces, one accent hue
# for interaction, and saturated colour only where it carries meaning (threat severity / state).
# ---------------------------------------------------------------------------------------------
THEME = {
    # tinted neutral surfaces (subtle elevation steps)
    "bg_app": "#0F141A",         # window canvas
    "bg_sidebar": "#141B23",     # sidebar / navigation
    "bg_surface": "#1A222C",     # cards, tables, panels
    "bg_elevated": "#222C38",    # inputs, dropdowns, secondary buttons, table headers
    "border_subtle": "#2A3543",  # hairline borders and dividers
    "border_strong": "#3A4859",  # hover / focus borders
    # typography
    "text_primary": "#EDF2F7",   # headings, KPI numbers, table values
    "text_secondary": "#A0B0C2", # labels, column headers, metadata
    "text_muted": "#728396",     # placeholders, timestamps, hints
    # the single accent hue: primary action, active tab / segment, focus, selection
    "accent": "#3B82F6",
    "accent_hover": "#2563EB",
    "accent_subtle": "#1C2E47",
    # intent-only semantic colours
    "danger": "#E5484D",         # Malicious, compromised / breach
    "danger_bg": "#2A171B",
    "warning": "#E59437",        # Suspicious, port scans, paused / reconnecting
    "warning_bg": "#2B2116",
    "success": "#30A46C",        # live, clean
    "success_bg": "#162820",
}

# Reusable widget styles built only from THEME.
SECONDARY_BTN = {  # neutral control: Browse, Export, Copy, Pause, Sync Now ...
    "fg_color": THEME["bg_elevated"], "hover_color": THEME["border_subtle"], "border_width": 1,
    "border_color": THEME["border_subtle"], "text_color": THEME["text_primary"], "corner_radius": RADIUS,
}
PRIMARY_BTN = {"fg_color": THEME["accent"], "hover_color": THEME["accent_hover"], "text_color": THEME["text_primary"],
               "corner_radius": RADIUS}
OPTION_MENU = {
    "fg_color": THEME["bg_elevated"], "button_color": THEME["bg_elevated"], "button_hover_color": THEME["border_subtle"],
    "text_color": THEME["text_primary"], "dropdown_fg_color": THEME["bg_elevated"],
    "dropdown_hover_color": THEME["border_subtle"], "dropdown_text_color": THEME["text_primary"], "corner_radius": RADIUS,
}
SEGMENTED = {
    "fg_color": THEME["bg_elevated"], "unselected_color": THEME["bg_elevated"], "unselected_hover_color": THEME["border_subtle"],
    "selected_color": THEME["accent"], "selected_hover_color": THEME["accent_hover"], "text_color": THEME["text_primary"],
    "corner_radius": RADIUS,
}


def apply_ctk_theme() -> None:
    """Point customtkinter's built-in defaults at THEME, so widgets created without explicit colours
    (entries, text boxes, switches, sliders, scrollbars, dropdowns) match the palette too."""
    t = THEME
    overrides = {
        "CTk": {"fg_color": t["bg_app"]},
        "CTkFrame": {"fg_color": t["bg_surface"], "top_fg_color": t["bg_surface"], "border_color": t["border_subtle"]},
        "CTkLabel": {"text_color": t["text_primary"]},
        "CTkButton": {"fg_color": t["accent"], "hover_color": t["accent_hover"], "border_color": t["border_subtle"],
                      "text_color": t["text_primary"], "text_color_disabled": t["text_muted"]},
        "CTkEntry": {"fg_color": t["bg_elevated"], "border_color": t["border_subtle"], "text_color": t["text_primary"],
                     "placeholder_text_color": t["text_muted"]},
        "CTkTextbox": {"fg_color": t["bg_app"], "border_color": t["border_subtle"], "text_color": t["text_primary"],
                       "scrollbar_button_color": t["border_subtle"], "scrollbar_button_hover_color": t["border_strong"]},
        "CTkSegmentedButton": {**{k: v for k, v in SEGMENTED.items()}, "text_color_disabled": t["text_muted"]},
        "CTkOptionMenu": {"fg_color": t["bg_elevated"], "button_color": t["border_subtle"],
                          "button_hover_color": t["border_strong"], "text_color": t["text_primary"],
                          "text_color_disabled": t["text_muted"]},
        "DropdownMenu": {"fg_color": t["bg_elevated"], "hover_color": t["border_subtle"], "text_color": t["text_primary"]},
        "CTkSwitch": {"fg_color": t["border_subtle"], "progress_color": t["accent"], "button_color": t["text_primary"],
                      "button_hover_color": t["text_secondary"], "text_color": t["text_primary"],
                      "text_color_disabled": t["text_muted"]},
        "CTkSlider": {"fg_color": t["border_subtle"], "progress_color": t["accent"], "button_color": t["accent"],
                      "button_hover_color": t["accent_hover"]},
        "CTkProgressBar": {"fg_color": t["bg_elevated"], "progress_color": t["accent"], "border_color": t["border_subtle"]},
        "CTkScrollbar": {"fg_color": t["bg_surface"], "button_color": t["border_subtle"], "button_hover_color": t["border_strong"]},
    }
    for widget, colours in overrides.items():
        section = ctk.ThemeManager.theme.get(widget)
        if section is None:
            continue
        for key, value in colours.items():
            if key in section:
                section[key] = [value, value]  # (light, dark): this app is always dark
    # square layout containers; small, consistent radius on interactive controls
    radii = {"CTkFrame": 0, "CTkTextbox": 0, "CTkButton": RADIUS, "CTkEntry": RADIUS, "CTkOptionMenu": RADIUS,
             "CTkSegmentedButton": RADIUS, "CTkProgressBar": 2, "CTkScrollbar": 4}
    for widget, radius in radii.items():
        section = ctk.ThemeManager.theme.get(widget)
        if section is not None and "corner_radius" in section:
            section["corner_radius"] = radius


# Threat Table rows: status -> (row text, row tint, severity colour for badges / inspector).
# Only real threats get a tinted row; everything else stays on the neutral surface.
STATUS_STYLE = {
    "Malicious": (THEME["text_primary"], THEME["danger_bg"], THEME["danger"]),
    "Suspicious": (THEME["text_primary"], THEME["warning_bg"], THEME["warning"]),
    INTERNAL_STATUS: (THEME["text_secondary"], THEME["bg_surface"], THEME["text_secondary"]),
    "Low Risk": (THEME["text_primary"], THEME["bg_surface"], THEME["success"]),
    ERROR_STATUS: (THEME["text_secondary"], THEME["bg_surface"], THEME["text_secondary"]),
}
COMPROMISED_TAG = "compromised"   # Breach Alert row: logged in after failing
STATUS_FILTERS = ["All", "Malicious", "Suspicious", INTERNAL_STATUS, "Low Risk", ERROR_STATUS]
EMPTY_PROMPT = (
    "No log loaded.\n"
    "Choose a Linux auth.log in Local Log File (e.g. a copy of /var/log/auth.log),\n"
    "connect to a Kali / Linux VM, or check a public IP in the Single IP Check tab."
)
START_STATUS = "No log loaded. Pick a Linux auth.log, connect to a Kali / Linux VM, or check a public IP in Single IP Check."
LEVEL_COLOR = {"info": THEME["text_secondary"], "ok": THEME["success"], "warn": THEME["warning"], "error": THEME["danger"]}

# Tabs, in display order
TAB_THREATS = "Threat Table"
TAB_LOGINS = "Successful Logins"
PERIM_TAB = "Firewall & Port Scans"
TAB_LOOKUP = "Single IP Check"
TAB_RAW = "Raw Logs"
SSH_TABS = (TAB_THREATS, TAB_LOGINS, TAB_RAW)   # tabs fed by the SSH source
# Global metric strip: (key, label, tone used only when the count is > 0)
METRICS = (
    ("flagged", "Flagged IPs", "warning"),
    ("compromised", "Compromised", "danger"),
    ("scans", "Port Scans", "warning"),
    ("malicious", "Malicious", "danger"),
    ("logins", "Successful Logins", None),
)

# Firewall & Port Scans tab
PERIM_LOCAL = "Local File"
PERIM_KALI = "Kali VM Live"
PERIM_KALI_FILE = "ufw.log"  # served by kali_log_server.py at /ufw.log
PERIM_FILTERS = ["All", CAT_PORT_SCAN, CAT_FIREWALL]
PERIM_TAG_STYLE = {  # perim_tag() -> (row text, row tint, severity colour)
    "danger": (THEME["text_primary"], THEME["danger_bg"], THEME["danger"]),        # Malicious source
    "warning": (THEME["text_primary"], THEME["warning_bg"], THEME["warning"]),     # Port Scan / Suspicious
    "internal": (THEME["text_secondary"], THEME["bg_surface"], THEME["text_secondary"]),
    "normal": (THEME["text_primary"], THEME["bg_surface"], THEME["success"]),
}


def perim_tag(finding: dict[str, Any]) -> str:
    """Row style for a firewall finding: danger for a malicious source, warning for a port scan or a
    suspicious source, neutral otherwise."""
    status = finding.get("status")
    if status == "Malicious":
        return "danger"
    if finding.get("event_type") == EV_PORT_SCAN or status == "Suspicious":
        return "warning"
    return "internal" if status == INTERNAL_STATUS else "normal"


def status_group(status: Any) -> str:
    """Map any status (incl. 'Invalid IP') onto one of the styled groups."""
    return status if status in STATUS_STYLE else ERROR_STATUS


def now_hms() -> str:
    return datetime.now().strftime("%H:%M:%S")


def display(value: Any) -> str:
    if value is None or value == "":
        return "-"
    if isinstance(value, (list, tuple, set)):
        return ", ".join(map(str, value)) or "-"
    return str(value)


def shorten(text: str, keep: int, middle: bool) -> str:
    if keep >= len(text):
        return text
    if keep <= 0:
        return "..."
    if middle:  # paths / URLs: keep the start and the file name
        head = keep // 2
        return text[:head] + "..." + text[len(text) - (keep - head):]
    return text[:keep].rstrip() + "..."


def fit_text(text: str, font: ctk.CTkFont, max_px: float, middle: bool = False) -> str:
    """Longest version of text (with '...') whose rendered width fits max_px (unscaled pixels)."""
    if max_px <= 0:
        return ""
    if font.measure(text) <= max_px:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if font.measure(shorten(text, mid, middle)) <= max_px:
            lo = mid
        else:
            hi = mid - 1
    return shorten(text, lo, middle)


def ip_line_matcher(needle: str) -> Callable[[str], bool]:
    """Exact match for an IP (1.2.3.4 must not match 1.2.3.45); case-insensitive substring otherwise."""
    needle = needle.strip()
    try:
        ip = str(ipaddress.ip_address(needle))
    except ValueError:
        folded = needle.casefold()
        return lambda line: folded in line.casefold()
    pattern = re.compile(rf"(?<![0-9A-Fa-f:.]){re.escape(ip)}(?![0-9A-Fa-f:.])")
    return lambda line: bool(pattern.search(line))


def containment_commands(ip: str) -> tuple[str, str]:
    """(ufw, iptables) block rules. ip has already been validated by ipaddress, so it is safe in a shell command."""
    iptables = "ip6tables" if ipaddress.ip_address(ip).version == 6 else "iptables"
    return f"sudo ufw deny from {ip}", f"sudo {iptables} -A INPUT -s {ip} -j DROP"


class ReputationCache:
    """Thread-safe in-memory AbuseIPDB cache. Each public IP is queried at most once per app run.

    Problems never raise and never leave the app stuck:
      * missing / rejected API key -> lookups stop until the next Sync Now
      * HTTP 429 -> lookups pause for Retry-After seconds
      * timeout / network error -> lookups pause for 30 s
    Paused lookups return an Error row immediately (not cached), so a live poll stays fast.
    """

    def __init__(self) -> None:
        self._results: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._api_lock = threading.Lock()  # one HTTP request at a time
        self._checker: ThreatChecker | None = None
        self._blocked: str | None = None
        self._paused_until = 0.0
        self._pause_reason = ""

    def is_cached(self, raw_ip: str) -> bool:
        """True when this IP's reputation is already known (no API call needed)."""
        ip = ThreatChecker.normalize_ip(raw_ip)
        with self._lock:
            return ip in self._results

    def reset_errors(self) -> None:
        """Sync Now: retry a missing / rejected key (rate-limit pauses are kept)."""
        with self._lock:
            self._blocked = None
            self._checker = None

    def check(self, raw_ip: str) -> tuple[dict[str, Any], str | None]:
        """Return (result, notice). notice is a short message for the status bar, or None."""
        local = ThreatChecker.classify_locally(raw_ip)
        if local is not None:
            return local, None  # invalid / internal / test range: no API, no key needed
        ip = ThreatChecker.normalize_ip(raw_ip)
        with self._api_lock:
            with self._lock:
                if ip in self._results:
                    return self._results[ip], None
                if self._blocked:
                    return ThreatChecker.error_result(ip, self._blocked), self._blocked
                if time.monotonic() < self._paused_until:
                    notice = f"AbuseIPDB lookups paused: {self._pause_reason}"
                    return ThreatChecker.error_result(ip, notice), notice
            if self._checker is None:
                try:
                    self._checker = ThreatChecker()
                except ValueError as exc:
                    with self._lock:
                        self._blocked = f"{exc} Internal and test IPs are still classified."
                        return ThreatChecker.error_result(ip, "AbuseIPDB API key is missing"), self._blocked
            result = self._checker.check_ip(ip)

        with self._lock:
            if result.get("status") != ERROR_STATUS:
                self._results[ip] = result
                return result, None
            if result.get("auth_failed"):
                self._blocked = f"{result['error']}. Fix .env, then click Sync Now."
                return result, self._blocked
            wait = int(result.get("retry_after") or API_ERROR_PAUSE_S)
            until = datetime.now() + timedelta(seconds=wait)
            self._paused_until = time.monotonic() + wait
            self._pause_reason = f"{result['error']} (retrying after {until:%H:%M:%S})"
            return result, f"AbuseIPDB lookups paused: {self._pause_reason}"


def load_with_signature(spec: dict[str, Any], last_sig: tuple | None = None) -> tuple[str | None, str, tuple]:
    """Read / fetch a source. Returns (text, label, signature); text is None when the source has not
    changed since last_sig, so the caller can skip parsing and redrawing. Raises SourceError.
      local file : signature = (path, mtime, size), checked BEFORE reading the file
      Kali VM    : signature = SHA-256 of the response body"""
    if spec["kind"] == "file":
        path = Path(spec["path"])
        try:
            stat = path.stat()
        except FileNotFoundError:
            raise SourceError(f"File not found: {path}") from None
        except OSError as exc:
            raise SourceError(f"Could not read {path}: {exc.strerror or exc}") from None
        sig = ("file", str(path), stat.st_mtime_ns, stat.st_size)
        if sig == last_sig:
            return None, str(path), sig
        return read_local_log(path), str(path), sig
    text, url = fetch_remote_log(spec["ip"], spec["port"], spec["file"])
    sig = ("http", url, hashlib.sha256(text.encode("utf-8", "replace")).hexdigest())
    if sig == last_sig:
        return None, url, sig
    return text, url, sig


def analyze(spec: dict[str, Any], threshold: int, cache: ReputationCache, text: str | None,
            public_only: bool = True, include_probes: bool = True, last_sig: tuple | None = None) -> dict[str, Any]:
    """Fetch (unless text is given), parse and enrich. Runs in a worker thread: no Tk calls here.
    Returns {"unchanged": True, ...} without parsing when the source matches last_sig."""
    label, sig = spec.get("label", ""), None
    if text is None:
        text, label, sig = load_with_signature(spec, last_sig)
        if text is None:
            return {"unchanged": True, "sig": sig, "label": label}
    parser = LogParser.from_text(text, 1, public_only=public_only, include_probes=include_probes)
    # Every kept IP with >= 1 failed login, highest first. Fake / invalid / non-routable IPs are
    # always dropped; private / loopback ones too unless public_only is False.
    details = parser.get_ip_details()
    rows, notices = [], []
    for ip, info in details.items():
        if info["failed_attempts"] < threshold and not info["compromised"]:
            continue  # below the threshold, unless it is a Breach Alert (logged in after failing)
        result, notice = cache.check(ip)
        if notice and notice not in notices:
            notices.append(notice)
        rows.append({
            "failed_attempts": info["failed_attempts"],
            "compromised": info["compromised"],
            "event_breakdown": info["event_breakdown"],
            "usernames": info["usernames"],
            "first_seen": info["first_seen"],
            "last_seen": info["last_seen"],
            **result,
        })
    return {
        "text": text,
        "label": label,
        "rows": rows,
        "total": sum(info["failed_attempts"] for info in details.values()),
        "details": details,
        "failed_lines": parser.failed_log_lines(),
        "public_only": public_only,
        "include_probes": include_probes,
        "skipped": parser.skipped_counts(threshold),
        # attempts from IPs the filter hid (private / lab when public_only, plus fake / reserved ones)
        "hidden_attempts": sum(attempts for _kind, attempts in parser.skipped.values()),
        "logins": parser.parse_successful_logins(),
        "all_login_lines": parser.all_successful_login_lines(),
        "skipped_logins": dict(parser.skipped_logins),
        "notices": notices,
        "sig": sig,
    }


def analyze_perimeter_source(spec: dict[str, Any], config: PerimeterConfig, cache: "ReputationCache", text: str | None = None,
                             on_partial: Callable[[dict[str, Any]], None] | None = None,
                             last_sig: tuple | None = None) -> dict[str, Any]:
    """Fetch (unless text is given), parse and enrich a firewall log. Runs in a worker thread: no Tk calls.
    on_partial receives the parsed findings before the (slower) AbuseIPDB enrichment.
    Returns {"unchanged": True, ...} without parsing when the source matches last_sig."""
    label, sig = spec.get("path", ""), None
    if text is None:
        text, label, sig = load_with_signature(spec, last_sig)
        if text is None:
            return {"unchanged": True, "sig": sig, "label": label}
    parser = NetworkParser.from_text(text, config)
    findings = parser.analyze()
    base = {"text": text, "label": label, "formats": set(parser.formats), "total_events": parser.total_events,
            "skipped": dict(parser.skipped)}
    if on_partial is not None:
        preview = [dict(f, status="Checking...", abuse_score=None) for f in findings]
        on_partial({**base, "findings": preview, "notices": [], "not_checked": 0})
    notices: list[str] = []

    def lookup(ip: str) -> dict[str, Any]:
        result, notice = cache.check(ip)
        if notice and notice not in notices:
            notices.append(notice)
        return result

    stats = enrich_findings(findings, lookup, MAX_PERIMETER_LOOKUPS, cache.is_cached)
    return {**base, "findings": findings, "notices": notices, "not_checked": stats["not_checked"], "sig": sig}


def hairline(parent, size: int = 1) -> tk.Frame:
    """1 px divider (plain Tk frame: CTkFrame cannot draw at 1 px). Grid / pack it with sticky 'ew' / 'ns' or fill."""
    return tk.Frame(parent, width=size, height=size, bg=THEME["border_subtle"], bd=0, highlightthickness=0)


class MetricCell(ctk.CTkFrame):
    """One cell of the flat metric strip: small uppercase label over a number. The number stays neutral at 0
    and only takes its semantic colour (tone) when an actual threat count is > 0."""

    def __init__(self, master, title: str, tone: str | None = None) -> None:
        super().__init__(master, fg_color="transparent", corner_radius=0)
        self.tone = tone
        ctk.CTkLabel(self, text=title.upper(), text_color=THEME["text_secondary"], font=ctk.CTkFont(size=11, weight="bold"),
                     height=16, anchor="w").pack(anchor="w")
        self.value = ctk.CTkLabel(self, text="-", text_color=THEME["text_primary"], font=ctk.CTkFont(size=20, weight="bold"),
                                  height=28, anchor="w")
        self.value.pack(anchor="w")

    def set(self, value: Any) -> None:
        threat = self.tone is not None and isinstance(value, (int, float)) and value > 0
        self.value.configure(text=display(value), text_color=THEME[self.tone] if threat else THEME["text_primary"])


class FlatTabs(ctk.CTkFrame):
    """Flat tab bar (plain text, 2 px accent underline on the active tab, 1 px hairline below) over a content
    area. Same small API as CTkTabview: add(name) -> page frame, set(name), get(); set() does not fire command."""

    def __init__(self, master, command: Callable[[], None] | None = None) -> None:
        super().__init__(master, fg_color="transparent", corner_radius=0)
        self._command = command
        self._tab_dict: dict[str, ctk.CTkFrame] = {}
        self._buttons: dict[str, tuple[ctk.CTkButton, tk.Frame]] = {}
        self._current: str | None = None
        self._font = ctk.CTkFont(size=13)
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self._bar = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        self._bar.grid(row=0, column=0, sticky="ew", padx=8, pady=(6, 0))
        hairline(self).grid(row=1, column=0, sticky="ew")
        self._body = ctk.CTkFrame(self, fg_color="transparent", corner_radius=0)
        self._body.grid(row=2, column=0, sticky="nsew")
        self._body.grid_columnconfigure(0, weight=1)
        self._body.grid_rowconfigure(0, weight=1)

    def add(self, name: str) -> ctk.CTkFrame:
        cell = ctk.CTkFrame(self._bar, fg_color="transparent", corner_radius=0)
        cell.pack(side="left", padx=(0, 2))
        button = ctk.CTkButton(cell, text=name, width=int(self._font.measure(name)) + 24, height=CTL_H, font=self._font,
                               fg_color="transparent", hover_color=THEME["bg_elevated"], text_color=THEME["text_secondary"],
                               corner_radius=RADIUS, command=lambda: self._select(name, notify=True))
        button.pack()
        underline = tk.Frame(cell, height=2, bg=THEME["bg_surface"], bd=0, highlightthickness=0)
        underline.pack(fill="x", pady=(4, 0))
        page = ctk.CTkFrame(self._body, fg_color="transparent", corner_radius=0)
        self._tab_dict[name] = page
        self._buttons[name] = (button, underline)
        if self._current is None:
            self._select(name, notify=False)
        return page

    def _select(self, name: str, notify: bool) -> None:
        if self._current == name:
            return
        if self._current is not None:
            button, underline = self._buttons[self._current]
            button.configure(text_color=THEME["text_secondary"])
            underline.configure(bg=THEME["bg_surface"])
            self._tab_dict[self._current].grid_forget()
        button, underline = self._buttons[name]
        button.configure(text_color=THEME["text_primary"])
        underline.configure(bg=THEME["accent"])
        self._tab_dict[name].grid(row=0, column=0, sticky="nsew")
        self._current = name
        if notify and self._command is not None:
            self._command()

    def set(self, name: str) -> None:
        self._select(name, notify=False)

    def get(self) -> str:
        return self._current or ""


class Field(ctk.CTkFrame):
    """Small 'TITLE / value' cell used by the inspector and the single-IP card."""

    def __init__(self, master, title: str, value_size: int = 13, bold: bool = False) -> None:
        super().__init__(master, fg_color="transparent")
        self._full = "-"
        self.font = ctk.CTkFont(size=value_size, weight="bold" if bold else "normal")
        ctk.CTkLabel(self, text=title.upper(), text_color=THEME["text_secondary"], font=ctk.CTkFont(size=10, weight="bold"), height=14).pack(anchor="w")
        self.value = ctk.CTkLabel(self, text="-", text_color=THEME["text_primary"], font=self.font, anchor="w", height=value_size + 9)
        self.value.pack(anchor="w", fill="x")
        self.bind("<Configure>", lambda _e: self._refit())

    def set(self, value: Any, color: str = THEME["text_primary"]) -> None:
        self._full = display(value)
        self.value.configure(text_color=color)
        self._refit()

    def _refit(self) -> None:
        """Truncate with '...' to the cell's real width, so long values never clip mid-character."""
        width = self.winfo_width()
        if width <= 1:
            self.value.configure(text=shorten(self._full, 40, middle=False))
            return
        scale = ctk.ScalingTracker.get_widget_scaling(self)
        self.value.configure(text=fit_text(self._full, self.font, width / scale - 6))


class SOCApp(ctk.CTk):
    def __init__(self, autostart: bool = True) -> None:
        """autostart=True (normal use): start in Kali VM mode, connect right away and keep refreshing.
        autostart=False: start idle in Local File mode with auto-refresh paused (tests / embedding)."""
        apply_ctk_theme()
        super().__init__()
        self._autostart = autostart
        self.title(APP_TITLE)
        self.geometry("1280x780")
        self.minsize(1080, 660)
        self.configure(fg_color=THEME["bg_app"])

        self.cache = ReputationCache()
        self.rows: list[dict[str, Any]] = []
        self.visible_rows: list[dict[str, Any]] = []
        self.details: dict[str, dict[str, Any]] = {}
        self.failed_lines: list[str] = []
        self.log_text: str | None = None
        self.active_spec: dict[str, Any] | None = None
        self.prev_total: int | None = None
        self.sort_state: tuple[str, bool] | None = None  # (column key, descending)
        self.selected_ip: str | None = None
        self.logins: list[dict[str, Any]] = []
        self.visible_logins: list[dict[str, Any]] = []
        self.skipped_logins: dict[str, int] = {}
        self._seen_login_lines: set[str] | None = None  # None until the first load of a source
        # Firewall & Port Scans tab state (main thread only)
        self.perim_findings: list[dict[str, Any]] = []
        self.perim_visible: list[dict[str, Any]] = []
        self.perim_text: str | None = None
        self.perim_spec: dict[str, Any] | None = None
        self.perim_prev_events: int | None = None
        self.perim_selected: str | None = None   # source IP of the selected finding (one finding per source)
        self._perim_worker: threading.Thread | None = None
        self._perim_pending: tuple | None = None
        self._public_only = True                 # mirrors the 'Real Public IPs Only' switch (read by worker threads)
        self._last_public_only: bool | None = None
        self._include_probes = True              # mirrors the 'Include Non-Password Probes' switch
        self._last_probes: bool | None = None
        self._prev_hidden: int | None = None
        self._skip_note = ""

        # Worker / scheduling state (main thread only)
        self._ui_queue: queue.SimpleQueue[tuple[Callable, tuple]] = queue.SimpleQueue()
        self._afters: dict[str, str] = {}
        self._worker: threading.Thread | None = None
        self._pending_manual: tuple[dict[str, Any], str] | None = None   # (spec, kind) queued behind a busy worker
        self._pending_rerun = False
        self._live = autostart                   # auto-refresh running (False = paused)
        # change detection + backoff
        self._ssh_sig: tuple | None = None
        self._perim_sig: tuple | None = None
        self._ssh_has_errors = False             # last SSH result had AbuseIPDB error rows -> don't skip unchanged data
        self._perim_has_errors = False
        self._ssh_failures = 0                   # consecutive failed refreshes (backoff)
        self._perim_failures = 0
        self._last_updated: str | None = None
        self._selected_login_line: str | None = None
        self._perim_status_level = "info"
        self._lookup_thread: threading.Thread | None = None
        self._closing = False

        # Full (untruncated) status-bar texts; the labels show fitted versions.
        self._status_full = ""
        self._status_level = "info"
        self._source_full = ""

        self.bar_font = ctk.CTkFont(size=12)
        self._build_sidebar()
        self._build_main()
        self._refresh_state_pill()
        if autostart:
            self.set_status(f"Connecting to {self.ip_var.get()}:{self.port_var.get()} \u2026 (auto-refresh every {self._interval()}s)", "info")
        else:
            self.set_status(START_STATUS, "info")
        self._update_export_state()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self._schedule("drain", UI_POLL_MS, self._drain_ui_queue)
        if autostart:
            self._schedule("auto", 300, self._auto_tick)  # first fetch right after the window appears

    # ================================================================ after() bookkeeping
    def _schedule(self, name: str, ms: int, func: Callable, *args) -> None:
        """Run func after ms on the main thread, replacing any pending callback with the same name."""
        self._cancel(name)
        if self._closing:
            return

        def run() -> None:
            self._afters.pop(name, None)
            func(*args)

        self._afters[name] = self.after(ms, run)

    def _cancel(self, name: str) -> None:
        after_id = self._afters.pop(name, None)
        if after_id is not None:
            try:
                self.after_cancel(after_id)
            except tk.TclError:
                pass

    def _scaling(self) -> float:
        return ctk.ScalingTracker.get_widget_scaling(self)

    # ================================================================ layout
    # Flat structure: square regions separated by 1 px hairlines; rounded corners (4 px) only on controls.
    @staticmethod
    def _hline(parent) -> tk.Frame:
        return hairline(parent)

    @staticmethod
    def _vline(parent) -> tk.Frame:
        return hairline(parent)

    @staticmethod
    def _field_label(parent, text: str) -> ctk.CTkLabel:
        return ctk.CTkLabel(parent, text=text, text_color=THEME["text_secondary"], font=ctk.CTkFont(size=12), height=18, anchor="w")

    def _section(self, parent, title: str) -> None:
        ctk.CTkLabel(parent, text=title, text_color=THEME["text_muted"], font=ctk.CTkFont(size=11, weight="bold"),
                     height=16, anchor="w").pack(fill="x", padx=16, pady=(0, 8))

    def _build_sidebar(self) -> None:
        self.grid_columnconfigure(2, weight=1)
        self.grid_rowconfigure(0, weight=1)

        bar = ctk.CTkFrame(self, width=SIDEBAR_W, fg_color=THEME["bg_sidebar"], corner_radius=0)
        bar.grid(row=0, column=0, sticky="nsw")
        bar.grid_propagate(False)
        bar.pack_propagate(False)
        self._vline(self).grid(row=0, column=1, sticky="ns")
        pad = {"padx": 16}

        ctk.CTkLabel(bar, text="SSH Threat Analyzer", font=ctk.CTkFont(size=15, weight="bold"), text_color=THEME["text_primary"],
                     height=22, anchor="w").pack(fill="x", pady=(14, 14), **pad)
        self._hline(bar).pack(fill="x", pady=(0, 14))

        # ---- SOURCE
        self._section(bar, "SOURCE")
        self.source_var = tk.StringVar(value=SOURCE_KALI if self._autostart else SOURCE_LOCAL)
        ctk.CTkSegmentedButton(
            bar, values=[SOURCE_LOCAL, SOURCE_KALI], variable=self.source_var, height=CTL_H,
            command=lambda _v: self._on_source_mode(), **SEGMENTED,
        ).pack(fill="x", pady=(0, 8), **pad)

        host = ctk.CTkFrame(bar, fg_color="transparent", corner_radius=0)
        host.pack(fill="x", **pad)
        self.local_frame = ctk.CTkFrame(host, fg_color="transparent", corner_radius=0)
        self.path_entry = ctk.CTkEntry(self.local_frame, placeholder_text="Path to auth.log", height=CTL_H)
        self.path_entry.pack(fill="x")
        self.path_entry.bind("<KeyRelease>", lambda _e: self._schedule("src_change", INPUT_DEBOUNCE_MS, self._on_source_inputs_changed))
        ctk.CTkButton(self.local_frame, text="Browse...", height=CTL_H, command=self.browse_file, **SECONDARY_BTN).pack(fill="x", pady=(8, 0))

        self.kali_frame = ctk.CTkFrame(host, fg_color="transparent", corner_radius=0)
        self.kali_frame.grid_columnconfigure(0, weight=1)
        self.ip_var = tk.StringVar(value="172.26.212.118")
        self.port_var = tk.StringVar(value="8000")
        self.file_var = tk.StringVar(value="kali_auth.log")
        self._field_label(self.kali_frame, "VM IP").grid(row=0, column=0, sticky="w")
        self._field_label(self.kali_frame, "Port").grid(row=0, column=1, sticky="w", padx=(8, 0))
        ctk.CTkEntry(self.kali_frame, textvariable=self.ip_var, height=CTL_H).grid(row=1, column=0, sticky="ew", pady=(2, 0))
        ctk.CTkEntry(self.kali_frame, textvariable=self.port_var, width=64, height=CTL_H).grid(row=1, column=1, padx=(8, 0), pady=(2, 0))
        self._field_label(self.kali_frame, "Log file").grid(row=2, column=0, sticky="w", pady=(8, 0))
        ctk.CTkEntry(self.kali_frame, textvariable=self.file_var, height=CTL_H).grid(row=3, column=0, columnspan=2, sticky="ew", pady=(2, 0))
        for var in (self.ip_var, self.port_var, self.file_var):
            # re-fetch 600 ms after the last edit (no request per keystroke)
            var.trace_add("write", lambda *_: self._schedule("src_change", INPUT_DEBOUNCE_MS, self._on_source_inputs_changed))
        self._show_source_frame()
        self._hline(bar).pack(fill="x", pady=16)

        # ---- DETECTION
        self._section(bar, "DETECTION")
        row = ctk.CTkFrame(bar, fg_color="transparent", corner_radius=0)
        row.pack(fill="x", **pad)
        ctk.CTkLabel(row, text="Attempt threshold", text_color=THEME["text_primary"], height=20).pack(side="left")
        self.threshold_label = ctk.CTkLabel(row, text="5", text_color=THEME["text_primary"], font=ctk.CTkFont(size=13, weight="bold"), height=20)
        self.threshold_label.pack(side="right")
        self.threshold = ctk.CTkSlider(bar, from_=1, to=20, number_of_steps=19, height=16, command=self._on_threshold)
        self.threshold.set(5)
        self.threshold.pack(fill="x", padx=10, pady=(6, 12))

        self.public_var = tk.BooleanVar(value=True)
        ctk.CTkSwitch(bar, text="Real Public IPs Only", variable=self.public_var, command=self._on_public_only,
                      switch_width=32, switch_height=16).pack(anchor="w", pady=(0, 10), **pad)
        self.probes_var = tk.BooleanVar(value=True)
        ctk.CTkSwitch(bar, text="Include Non-Password Probes", variable=self.probes_var, command=self._on_include_probes,
                      switch_width=32, switch_height=16).pack(anchor="w", **pad)
        self._hline(bar).pack(fill="x", pady=16)

        # ---- LIVE STATUS
        self._section(bar, "LIVE STATUS")
        state = ctk.CTkFrame(bar, fg_color="transparent", corner_radius=0)
        state.pack(fill="x", **pad)
        self.live_dot = ctk.CTkLabel(state, text="●", font=ctk.CTkFont(size=11), width=10, height=20)
        self.live_dot.pack(side="left")
        self.state_pill = ctk.CTkLabel(state, text="Idle", font=ctk.CTkFont(size=13, weight="bold"), height=20)
        self.state_pill.pack(side="left", padx=(6, 0))
        self.delta_label = ctk.CTkLabel(state, text="", text_color=THEME["warning"], font=ctk.CTkFont(size=12, weight="bold"), height=20)
        self.delta_label.pack(side="right")
        self.updated_label = ctk.CTkLabel(bar, text="Updated --:--:--", text_color=THEME["text_muted"], font=ctk.CTkFont(size=12),
                                          height=18, anchor="w")
        self.updated_label.pack(fill="x", pady=(2, 10), **pad)

        self.live_var = tk.BooleanVar(value=self._autostart)
        row = ctk.CTkFrame(bar, fg_color="transparent", corner_radius=0)
        row.pack(fill="x", **pad)
        self.pause_btn = ctk.CTkButton(row, text="Pause" if self._autostart else "Resume", width=76, height=CTL_H,
                                       command=self._toggle_pause, **SECONDARY_BTN)
        self.pause_btn.pack(side="left")
        self.interval_var = tk.StringVar(value="5s")
        ctk.CTkSegmentedButton(row, values=list(INTERVALS), variable=self.interval_var, height=CTL_H, command=self._on_interval,
                               **SEGMENTED).pack(side="left", fill="x", expand=True, padx=(8, 0))
        # optional: force a full re-fetch now (normally nothing needs clicking)
        self.analyze_btn = ctk.CTkButton(bar, text=SYNC_LABEL, height=CTL_H, command=self.analyze_now, **SECONDARY_BTN)
        self.analyze_btn.pack(fill="x", pady=(8, 0), **pad)

    def _build_main(self) -> None:
        main = ctk.CTkFrame(self, fg_color=THEME["bg_surface"], corner_radius=0)
        main.grid(row=0, column=2, sticky="nsew")
        main.grid_columnconfigure(0, weight=1)
        main.grid_rowconfigure(3, weight=1)

        # ---- row 0: flat metric strip, cells divided by vertical hairlines
        strip = ctk.CTkFrame(main, fg_color="transparent", corner_radius=0)
        strip.grid(row=0, column=0, sticky="ew")
        self.kpi: dict[str, MetricCell] = {}
        col = 0
        for index, (key, title, tone) in enumerate(METRICS):
            if index:
                self._vline(strip).grid(row=0, column=col, sticky="ns", pady=12)
                col += 1
            strip.grid_columnconfigure(col, weight=1, uniform="metric")
            cell = MetricCell(strip, title, tone)
            cell.grid(row=0, column=col, sticky="ew", padx=16, pady=10)
            self.kpi[key] = cell
            col += 1
        self._hline(main).grid(row=1, column=0, sticky="ew")

        # ---- row 2: breach banner, only while a compromised IP exists
        self.breach_banner = ctk.CTkFrame(main, fg_color=THEME["danger_bg"], border_width=1, border_color=THEME["danger"], corner_radius=0)
        self.breach_btn = ctk.CTkButton(self.breach_banner, text="Review", width=72, height=26, command=self.review_breach, **SECONDARY_BTN)
        self.breach_btn.pack(side="right", padx=8, pady=6)
        self.breach_text = ctk.CTkLabel(self.breach_banner, text="", text_color=THEME["danger"], font=ctk.CTkFont(size=13, weight="bold"),
                                        anchor="w", height=20)
        self.breach_text.pack(side="left", fill="x", expand=True, padx=(16, 8))

        # ---- row 3: flat tabs
        self.tabs = FlatTabs(main, command=self._on_tab_change)
        self.tabs.grid(row=3, column=0, sticky="nsew")
        self._style_tables()
        self._build_table_tab(self.tabs.add(TAB_THREATS))
        self._build_logins_tab(self.tabs.add(TAB_LOGINS))
        self._build_perimeter_tab(self.tabs.add(PERIM_TAB))
        self._build_lookup_tab(self.tabs.add(TAB_LOOKUP))
        self._build_raw_tab(self.tabs.add(TAB_RAW))

        # ---- row 5: status bar (message left, source right)
        self._hline(main).grid(row=4, column=0, sticky="ew")
        self.status_bar = ctk.CTkFrame(main, fg_color=THEME["bg_sidebar"], corner_radius=0, height=28)
        self.status_bar.grid(row=5, column=0, sticky="ew")
        self.status_bar.pack_propagate(False)
        self.source_label = ctk.CTkLabel(self.status_bar, text="", text_color=THEME["text_muted"], font=self.bar_font, anchor="e", height=28)
        self.source_label.pack(side="right", padx=(8, 16))
        self.status_label = ctk.CTkLabel(self.status_bar, text="", text_color=THEME["text_secondary"], font=self.bar_font, anchor="w", height=28)
        self.status_label.pack(side="left", fill="x", expand=True, padx=(16, 0))
        self.status_bar.bind("<Configure>", lambda _e: self._schedule("fit_bar", 30, self._fit_status_bar))

    @staticmethod
    def _toolbar(parent, row: int, pady: tuple[int, int] = (10, 10)) -> ctk.CTkFrame:
        """Inline control row directly under the tab bar."""
        bar = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        bar.grid(row=row, column=0, sticky="ew", padx=16, pady=pady)
        return bar

    def _style_tables(self) -> None:
        """Flat dark ttk.Treeview: no Tk borders or bevels, 30 px rows, flat elevated headers."""
        scale = self._scaling()
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure(
            "SOC.Treeview", background=THEME["bg_surface"], fieldbackground=THEME["bg_surface"], foreground=THEME["text_primary"],
            borderwidth=0, relief="flat", highlightthickness=0, bordercolor=THEME["bg_surface"],
            lightcolor=THEME["bg_surface"], darkcolor=THEME["bg_surface"], rowheight=int(30 * scale), font=("Segoe UI", 11),
        )
        style.configure(
            "SOC.Treeview.Heading", background=THEME["bg_elevated"], foreground=THEME["text_secondary"], relief="flat",
            borderwidth=1, bordercolor=THEME["border_subtle"], lightcolor=THEME["bg_elevated"], darkcolor=THEME["bg_elevated"],
            font=("Segoe UI", 10, "bold"), padding=(8, 6),
        )
        style.map("SOC.Treeview.Heading", background=[("active", THEME["border_subtle"])], relief=[("pressed", "flat"), ("active", "flat")])
        style.map("SOC.Treeview", background=[("selected", THEME["accent_subtle"])], foreground=[("selected", THEME["text_primary"])])
        style.layout("SOC.Treeview", [("SOC.Treeview.treearea", {"sticky": "nswe"})])

    def _make_table(self, parent, row: int, columns, widths: dict[str, int], numeric, stretch) -> tuple[ttk.Treeview, ctk.CTkFrame]:
        """Full-width Treeview + dark CTkScrollbar in their own host frame (empty-state labels are placed in it).
        Text columns are left-aligned, numeric ones right-aligned."""
        host = ctk.CTkFrame(parent, fg_color="transparent", corner_radius=0)
        host.grid(row=row, column=0, sticky="nsew")
        host.grid_columnconfigure(0, weight=1)
        host.grid_rowconfigure(0, weight=1)
        tree = ttk.Treeview(host, columns=[key for _, key in columns], show="headings", style="SOC.Treeview", selectmode="browse")
        for label, key in columns:
            anchor = "e" if key in numeric else "w"
            tree.heading(key, text=label, anchor=anchor)
            tree.column(key, width=widths[key], minwidth=60, anchor=anchor, stretch=key in stretch)
        tree.grid(row=0, column=0, sticky="nsew")
        scroll = ctk.CTkScrollbar(host, command=tree.yview, width=12)
        scroll.grid(row=0, column=1, sticky="ns")
        tree.configure(yscrollcommand=scroll.set)
        return tree, host

    def _empty_label(self, host, text: str) -> ctk.CTkLabel:
        label = ctk.CTkLabel(host, text=text, text_color=THEME["text_secondary"], fg_color=THEME["bg_surface"], justify="center", wraplength=560)
        label.place(relx=0.5, rely=0.45, anchor="center")
        return label

    # ---------------------------------------------------------------- Threat Table tab
    def _build_table_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        bar = self._toolbar(tab, 0)
        self.search_entry = ctk.CTkEntry(bar, placeholder_text="Search IP, country or ISP", width=240, height=CTL_H)
        self.search_entry.pack(side="left")
        self.search_entry.bind("<KeyRelease>", lambda _e: self._schedule("search", 150, self._render_table))
        ctk.CTkLabel(bar, text="Status", text_color=THEME["text_secondary"]).pack(side="left", padx=(16, 8))
        self.status_filter = ctk.CTkOptionMenu(bar, values=STATUS_FILTERS, width=150, height=CTL_H,
                                               command=lambda _v: self._render_table(), **OPTION_MENU)
        self.status_filter.set("All")
        self.status_filter.pack(side="left")
        ctk.CTkButton(bar, text="Reset", width=64, height=CTL_H, command=self._reset_filters, **SECONDARY_BTN).pack(side="left", padx=(8, 0))
        self.shown_label = ctk.CTkLabel(bar, text="", text_color=THEME["text_muted"])
        self.shown_label.pack(side="right")

        widths = {"ip": 150, "failed_attempts": 90, "country": 110, "isp": 220, "abuse_score": 100, "total_reports": 110, "status": 130}
        self.tree, host = self._make_table(tab, 1, COLUMNS, widths, NUMERIC_KEYS, ("isp", "country"))
        for label, key in COLUMNS:
            self.tree.heading(key, command=lambda k=key: self.sort_by(k))
        for status, (fg, bg, _accent) in STATUS_STYLE.items():
            self.tree.tag_configure(status, foreground=fg, background=bg)
        self.tree.tag_configure(COMPROMISED_TAG, foreground=THEME["danger"], background=THEME["danger_bg"])
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.empty_label = self._empty_label(host, EMPTY_PROMPT)

        self._hline(tab).grid(row=2, column=0, sticky="ew")
        self._build_inspector(tab)

    def _build_inspector(self, tab) -> None:
        """Selected IP Inspector: compact footer under the table."""
        box = ctk.CTkFrame(tab, fg_color="transparent", corner_radius=0)
        box.grid(row=3, column=0, sticky="ew", padx=16, pady=(12, 14))
        box.grid_columnconfigure(0, weight=1)

        head = ctk.CTkFrame(box, fg_color="transparent", corner_radius=0)
        head.grid(row=0, column=0, sticky="ew")
        self.export_btn = ctk.CTkButton(head, text="Export CSV", width=96, height=CTL_H, command=self.export_csv, **SECONDARY_BTN)
        self.export_btn.pack(side="right")
        self.view_logs_btn = ctk.CTkButton(head, text="View Logs", width=88, height=CTL_H, **SECONDARY_BTN,
                                           command=self.view_logs_for_selected, state="disabled")
        self.view_logs_btn.pack(side="right", padx=(0, 8))
        self.insp_title = ctk.CTkLabel(head, text="No IP selected", text_color=THEME["text_secondary"], font=ctk.CTkFont(size=14, weight="bold"))
        self.insp_title.pack(side="left")
        self.insp_note = ctk.CTkLabel(head, text="", text_color=THEME["warning"], font=ctk.CTkFont(size=12), anchor="w")
        self.insp_note.pack(side="left", fill="x", expand=True, padx=(16, 8))

        facts = ctk.CTkFrame(box, fg_color="transparent", corner_radius=0)
        facts.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        self.insp: dict[str, Field] = {}
        for col, (key, title) in enumerate((
            ("usernames", "Targeted Users"), ("breakdown", "Activity"), ("first_seen", "First Seen"), ("last_seen", "Last Seen"),
            ("country", "Country"), ("isp", "ISP"), ("abuse_score", "Abuse Score"),
        )):
            facts.grid_columnconfigure(col, weight={"usernames": 4, "breakdown": 4, "isp": 3, "country": 2, "abuse_score": 2}.get(key, 3),
                                       uniform="insp")
            cell = Field(facts, title)
            cell.grid(row=0, column=col, sticky="ew", padx=(0, 12))
            self.insp[key] = cell
        self.insp_breakdown = self.insp.pop("breakdown")

        cmds = ctk.CTkFrame(box, fg_color="transparent", corner_radius=0)
        cmds.grid(row=2, column=0, sticky="ew", pady=(10, 0))
        self.cmd_entries: dict[str, ctk.CTkEntry] = {}
        self.copy_btns: dict[str, ctk.CTkButton] = {}
        for index, (key, label) in enumerate((("ufw", "Linux (ufw)"), ("iptables", "Linux (iptables)"))):
            line = ctk.CTkFrame(cmds, fg_color="transparent", corner_radius=0)
            line.pack(side="left", fill="x", expand=True, padx=(0 if index == 0 else 16, 0))
            ctk.CTkLabel(line, text=label, text_color=THEME["text_secondary"], font=ctk.CTkFont(size=12), anchor="w").pack(side="left", padx=(0, 8))
            entry = ctk.CTkEntry(line, height=CTL_H, font=ctk.CTkFont(family="Consolas", size=12), fg_color=THEME["bg_app"])
            entry.pack(side="left", fill="x", expand=True)
            entry.configure(state="readonly")
            btn = ctk.CTkButton(line, text="Copy", width=60, height=CTL_H, **SECONDARY_BTN, state="disabled",
                                command=lambda k=key: self.copy_command(k))
            btn.pack(side="left", padx=(6, 0))
            self.cmd_entries[key], self.copy_btns[key] = entry, btn

    # ---------------------------------------------------------------- Single IP Check tab
    def _build_lookup_tab(self, tab) -> None:
        bar = ctk.CTkFrame(tab, fg_color="transparent", corner_radius=0)
        bar.pack(fill="x", padx=16, pady=10)
        self.lookup_entry = ctk.CTkEntry(bar, placeholder_text="Public IP address, e.g. 185.220.101.4", width=300, height=CTL_H)
        self.lookup_entry.pack(side="left")
        self.lookup_entry.bind("<Return>", lambda _e: self.lookup_ip())
        self.lookup_btn = ctk.CTkButton(bar, text="Check IP", width=96, height=CTL_H, command=self.lookup_ip, **PRIMARY_BTN)
        self.lookup_btn.pack(side="left", padx=(8, 0))
        ctk.CTkLabel(bar, text="Public IPs only. Private, reserved and test addresses are never sent to AbuseIPDB.",
                     text_color=THEME["text_muted"], font=ctk.CTkFont(size=12)).pack(side="left", padx=(16, 0))

        self.lookup_progress = ctk.CTkProgressBar(tab, mode="indeterminate", height=2)
        self.lookup_loading = ctk.CTkLabel(tab, text="", text_color=THEME["text_muted"], height=18, anchor="w")
        self.lookup_loading.pack(fill="x", padx=16, pady=(0, 6))
        self._hline(tab).pack(fill="x")

        result = ctk.CTkFrame(tab, fg_color="transparent", corner_radius=0)
        result.pack(fill="x", padx=16, pady=14)
        self.lookup_badge = ctk.CTkLabel(result, text="No lookup yet", text_color=THEME["text_secondary"],
                                         font=ctk.CTkFont(size=16, weight="bold"), height=24, anchor="w")
        self.lookup_badge.grid(row=0, column=0, columnspan=3, sticky="w", pady=(0, 12))
        self.lookup_fields: dict[str, Field] = {}
        for i, (key, title) in enumerate((
            ("abuse_score", "Abuse Score"), ("total_reports", "Total Reports"), ("country", "Country"),
            ("isp", "ISP"), ("status", "Classification"), ("in_log", "Seen in Current Log"),
        )):
            result.grid_columnconfigure(i % 3, weight=1, uniform="lk")
            cell = Field(result, title, value_size=14, bold=True)
            cell.grid(row=1 + i // 3, column=i % 3, sticky="ew", padx=(0, 16), pady=(0, 12))
            self.lookup_fields[key] = cell
        self.lookup_note = ctk.CTkLabel(result, text="", text_color=THEME["text_secondary"], wraplength=760, justify="left", anchor="w")
        self.lookup_note.grid(row=3, column=0, columnspan=3, sticky="w")

    # ---------------------------------------------------------------- Raw Logs tab (all matched lines)
    def _build_raw_tab(self, tab) -> None:
        bar = ctk.CTkFrame(tab, fg_color="transparent", corner_radius=0)
        bar.pack(fill="x", padx=16, pady=10)
        self.raw_filter_entry = ctk.CTkEntry(bar, placeholder_text="Filter lines (IP, username, text...)", width=300, height=CTL_H)
        self.raw_filter_entry.pack(side="left")
        self.raw_filter_entry.bind("<KeyRelease>", lambda _e: self._schedule("raw_filter", 200, self._render_raw))
        ctk.CTkButton(bar, text="Clear Filter", width=96, height=CTL_H, **SECONDARY_BTN,
                      command=lambda: self.set_raw_filter("")).pack(side="left", padx=(8, 0))
        self.raw_count = ctk.CTkLabel(bar, text="0 lines", text_color=THEME["text_muted"])
        self.raw_count.pack(side="right")
        self._hline(tab).pack(fill="x")
        self.raw_box = ctk.CTkTextbox(tab, font=ctk.CTkFont(family="Consolas", size=12), fg_color=THEME["bg_app"],
                                      text_color=THEME["text_primary"], border_width=0, corner_radius=0, wrap="none")
        self.raw_box.pack(fill="both", expand=True)
        self.raw_box.configure(state="disabled")

    # ---------------------------------------------------------------- Firewall & Port Scans tab
    def _build_perimeter_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(3, weight=1)

        # row 0: source + scan threshold + sync
        src = self._toolbar(tab, 0, pady=(10, 8))
        self.perim_source_var = tk.StringVar(value=PERIM_KALI if self._autostart else PERIM_LOCAL)
        ctk.CTkSegmentedButton(src, values=[PERIM_LOCAL, PERIM_KALI], variable=self.perim_source_var, height=CTL_H,
                               command=lambda _v: self._on_perim_source_mode(), **SEGMENTED).pack(side="left")
        self.perim_analyze_btn = ctk.CTkButton(src, text=SYNC_LABEL, width=96, height=CTL_H, command=self.analyze_perimeter,
                                               **SECONDARY_BTN)
        self.perim_analyze_btn.pack(side="right")
        self.perim_ports_var = tk.StringVar(value="10")
        ctk.CTkEntry(src, textvariable=self.perim_ports_var, width=48, height=CTL_H).pack(side="right", padx=(8, 8))
        self.perim_ports_var.trace_add("write", lambda *_: self._schedule("perim_ports", INPUT_DEBOUNCE_MS, self._on_perim_threshold))
        ctk.CTkLabel(src, text="Scan threshold (ports)", text_color=THEME["text_secondary"]).pack(side="right", padx=(16, 0))
        self.perim_path_entry = ctk.CTkEntry(src, placeholder_text="Firewall log: ufw.log or kern.log (iptables)", height=CTL_H)
        self.perim_path_entry.bind("<KeyRelease>", lambda _e: self._schedule("perim_change", INPUT_DEBOUNCE_MS, self._on_perim_inputs_changed))
        self.perim_browse_btn = ctk.CTkButton(src, text="Browse...", width=80, height=CTL_H, command=self.browse_perimeter_file,
                                              **SECONDARY_BTN)
        self.perim_kali_hint = ctk.CTkLabel(src, text="/ufw.log from the sidebar VM", text_color=THEME["text_muted"])
        self._show_perim_source()

        # row 1: filters + inline counts
        bar = self._toolbar(tab, 1, pady=(0, 6))
        self.perim_search = ctk.CTkEntry(bar, placeholder_text="Search IP or port", width=200, height=CTL_H)
        self.perim_search.pack(side="left")
        self.perim_search.bind("<KeyRelease>", lambda _e: self._schedule("perim_search", 150, self._render_perimeter))
        ctk.CTkLabel(bar, text="Category", text_color=THEME["text_secondary"]).pack(side="left", padx=(16, 8))
        self.perim_category = ctk.CTkOptionMenu(bar, values=PERIM_FILTERS, width=140, height=CTL_H, **OPTION_MENU,
                                                command=lambda _v: self._render_perimeter())
        self.perim_category.set("All")
        self.perim_category.pack(side="left")
        self.perim_shown = ctk.CTkLabel(bar, text="", text_color=THEME["text_muted"])
        self.perim_shown.pack(side="right")
        stats = ctk.CTkFrame(bar, fg_color="transparent", corner_radius=0)
        stats.pack(side="right", padx=(0, 16))
        self.perim_kpi: dict[str, ctk.CTkLabel] = {}
        for index, (key, title) in enumerate((("events", "Blocked"), ("scans", "Scans"), ("blocks", "Blocks"), ("malicious", "Malicious"))):
            if index:
                self._vline(stats).pack(side="left", fill="y", padx=10, pady=6)
            ctk.CTkLabel(stats, text=title.upper(), text_color=THEME["text_secondary"], font=ctk.CTkFont(size=10, weight="bold")).pack(side="left")
            value = ctk.CTkLabel(stats, text="-", text_color=THEME["text_primary"], font=ctk.CTkFont(size=13, weight="bold"))
            value.pack(side="left", padx=(6, 0))
            self.perim_kpi[key] = value

        # row 2: firewall source status
        self.perim_status = ctk.CTkLabel(tab, text="Connecting to the VM's /ufw.log …" if self._autostart
                                         else "Choose a ufw / iptables firewall log.", text_color=THEME["text_secondary"],
                                         font=ctk.CTkFont(size=12), anchor="w", height=18)
        self.perim_status.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 8))

        # row 3: table
        widths = {"event_type": 140, "source_ip": 140, "destination": 200, "count_label": 150, "abuse_score": 100, "status": 120}
        self.perim_tree, host = self._make_table(tab, 3, PERIMETER_COLUMNS, widths, ("count_label", "abuse_score"),
                                                 ("destination", "event_type"))
        for tag, (fg, bg, _severity) in PERIM_TAG_STYLE.items():
            self.perim_tree.tag_configure(tag, foreground=fg, background=bg)
        self.perim_tree.bind("<<TreeviewSelect>>", self._on_perim_select)
        self.perim_empty = self._empty_label(host, "No firewall log loaded.\nChoose a ufw / iptables log (Local File) or connect to Kali VM Live.")

        # rows 4-5: detail & action footer
        self._hline(tab).grid(row=4, column=0, sticky="ew")
        strip = ctk.CTkFrame(tab, fg_color="transparent", corner_radius=0)
        strip.grid(row=5, column=0, sticky="ew", padx=16, pady=(12, 14))
        strip.grid_columnconfigure(0, weight=1)
        head = ctk.CTkFrame(strip, fg_color="transparent", corner_radius=0)
        head.grid(row=0, column=0, sticky="ew")
        # buttons are packed first so they keep their space; the title gets what is left
        self.perim_export_btn = ctk.CTkButton(head, text="Export CSV", width=96, height=CTL_H, **SECONDARY_BTN,
                                              state="disabled", command=self.export_perimeter_csv)
        self.perim_export_btn.pack(side="right")
        self.perim_copy_btn = ctk.CTkButton(head, text="Copy UFW Rule", width=120, height=CTL_H, **SECONDARY_BTN,
                                            state="disabled", command=self.copy_perimeter_rule)
        self.perim_copy_btn.pack(side="right", padx=(0, 8))
        self.perim_detail_title = ctk.CTkLabel(head, text="No finding selected", text_color=THEME["text_secondary"],
                                               font=ctk.CTkFont(size=14, weight="bold"), anchor="w")
        self.perim_detail_title.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.perim_detail = ctk.CTkLabel(strip, text="", text_color=THEME["text_primary"], anchor="w", justify="left", wraplength=820)
        self.perim_detail.grid(row=1, column=0, sticky="ew", pady=(6, 0))
        self.perim_raw = ctk.CTkLabel(strip, text="", text_color=THEME["text_muted"], anchor="w", justify="left", wraplength=820,
                                      font=ctk.CTkFont(family="Consolas", size=11))
        self.perim_raw.grid(row=2, column=0, sticky="ew")

    def _show_perim_source(self) -> None:
        for widget in (self.perim_path_entry, self.perim_browse_btn, self.perim_kali_hint):
            widget.pack_forget()
        if self.perim_source_var.get() == PERIM_LOCAL:
            self.perim_path_entry.pack(side="left", fill="x", expand=True, padx=(8, 6))
            self.perim_browse_btn.pack(side="left")
        else:
            self.perim_kali_hint.pack(side="left", padx=(12, 0))

    def browse_perimeter_file(self) -> None:
        typed = self.perim_path_entry.get().strip().strip('"')
        start = Path(typed).parent if typed else Path.home()
        path = filedialog.askopenfilename(
            title="Choose a ufw / iptables firewall log",
            initialdir=str(start if start.exists() else Path.home()),
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")],
        )
        if path:
            self._replace_text(self.perim_path_entry, str(Path(path)))
            self._schedule("perim_change", 50, self._on_perim_inputs_changed)  # analyze the picked file right away

    def _perim_config(self) -> PerimeterConfig:
        try:
            ports = int(self.perim_ports_var.get().strip())
            if ports < 1:
                raise ValueError
        except ValueError:
            raise SourceError("Port Scan Ports must be a whole number >= 1.") from None
        return PerimeterConfig(port_scan_threshold=ports, public_only=self._public_only)

    def _perim_spec_from_inputs(self) -> dict[str, Any]:
        if self.perim_source_var.get() == PERIM_LOCAL:
            path = self.perim_path_entry.get().strip().strip('"')
            if not path:
                raise SourceError("Choose a firewall log first (Browse...).")
            return {"kind": "file", "path": path}
        if ThreatChecker.normalize_ip(self.ip_var.get()) is None:
            raise SourceError("Enter the Kali VM IP in the sidebar first.")
        return {"kind": "remote", "ip": self.ip_var.get().strip(), "port": self._port(self.port_var.get()),
                "file": PERIM_KALI_FILE}

    def _set_perim_status(self, text: str, level: str = "info") -> None:
        self._perim_status_level = level
        self.perim_status.configure(text=shorten(text, 160, middle=False), text_color=LEVEL_COLOR.get(level, THEME["text_secondary"]))

    def analyze_perimeter(self) -> None:
        """Sync Now on the firewall tab: full re-fetch, ignoring the unchanged-data check."""
        self.cache.reset_errors()
        self._sync_perimeter("manual")

    def _sync_perimeter(self, kind: str) -> None:
        """kind: 'live' (timer / tab switch, skips unchanged data), 'auto' (source changed) or 'manual'."""
        try:
            spec = self._perim_spec_from_inputs()
            config = self._perim_config()
        except SourceError as exc:
            if kind == "manual" or (kind == "auto" and self.perim_text is None):
                self._set_perim_status(str(exc), "error" if kind == "manual" else "info")
            return
        if spec != self.perim_spec:
            self.perim_prev_events, self._perim_sig = None, None
        self.perim_spec = spec
        last_sig = self._perim_sig if kind == "live" and not self._perim_has_errors else None
        self._start_perim_worker(spec, config, None, kind, last_sig)

    def _on_perim_source_mode(self) -> None:
        self._show_perim_source()
        self._schedule("perim_change", 50, self._on_perim_inputs_changed)

    def _on_perim_inputs_changed(self) -> None:
        if self._autostart:
            self._sync_perimeter("auto")

    def _on_perim_threshold(self) -> None:
        if self.perim_text is not None:
            self._perim_rerun()             # re-use the parsed log: no re-fetch, no API calls
        elif self._autostart:
            self._sync_perimeter("auto")

    def _perim_rerun(self) -> None:
        """Re-analyse the perimeter text already loaded (thresholds / IP filter changed): no re-fetch."""
        if self.perim_text is None or self.perim_spec is None:
            return
        try:
            config = self._perim_config()
        except SourceError as exc:
            self._set_perim_status(str(exc), "error")
            return
        self._start_perim_worker(self.perim_spec, config, self.perim_text, "rerun")

    def _start_perim_worker(self, spec: dict[str, Any], config: PerimeterConfig, text: str | None, kind: str,
                            last_sig: tuple | None = None) -> bool:
        """Overlap guard: never more than one firewall worker. Busy -> 'live' ticks are skipped, the rest queued."""
        if self._perim_worker is not None or self._closing:
            if kind != "live":
                self._perim_pending = (spec, config, text, kind)
            return False
        if kind == "manual":
            self.perim_analyze_btn.configure(state="disabled", text="Syncing...")
            self._set_perim_status("Fetching and analyzing...", "info")
        self._perim_worker = threading.Thread(target=self._perim_worker_main, args=(spec, config, text, kind, last_sig), daemon=True)
        self._perim_worker.start()
        return True

    def _perim_worker_main(self, spec, config, text, kind, last_sig) -> None:
        def partial(result: dict[str, Any]) -> None:
            self._post(self._apply_perimeter, spec, kind, result, True)
        try:
            outcome: Any = analyze_perimeter_source(spec, config, self.cache, text, partial, last_sig)
        except SourceError as exc:
            outcome = SourceError(str(exc))
        except Exception as exc:  # never let a worker die silently
            outcome = SourceError(f"Unexpected error: {type(exc).__name__}: {exc}")
        self._post(self._perim_worker_done, spec, kind, outcome)

    def _perim_worker_done(self, spec: dict[str, Any], kind: str, outcome: Any) -> None:
        self._perim_worker = None
        self.perim_analyze_btn.configure(state="normal", text=SYNC_LABEL)
        if spec == self.perim_spec:
            if isinstance(outcome, SourceError):
                if kind in ("live", "auto"):
                    self._perim_failures += 1
                if kind == "live":
                    self._set_perim_status(f"Live refresh failed: {outcome} Retrying in {self._next_delay_ms() // 1000}s.", "error")
                else:
                    self._set_perim_status(str(outcome), "error")
            elif outcome.get("unchanged"):  # same bytes as last time: nothing to parse or redraw
                self._perim_failures = 0
                self._perim_sig = outcome["sig"]
                if self._perim_status_level == "error":
                    self._set_perim_status("Reconnected. No new firewall lines since the last refresh.", "ok")
            else:
                self._perim_failures = 0
                if outcome.get("sig") is not None:
                    self._perim_sig = outcome["sig"]
                self._perim_has_errors = any(f.get("status") == ERROR_STATUS for f in outcome["findings"])
                self._apply_perimeter(spec, kind, outcome, False)
        if self._perim_pending is not None:
            pending, self._perim_pending = self._perim_pending, None
            self._start_perim_worker(*pending)

    def _apply_perimeter(self, spec: dict[str, Any], kind: str, result: dict[str, Any], partial: bool) -> None:
        if spec != self.perim_spec:
            return  # the user switched to another perimeter source meanwhile
        self.perim_text = result["text"]
        self.perim_findings = result["findings"]
        findings = self.perim_findings
        scans = sum(1 for f in findings if f["event_type"] == EV_PORT_SCAN)
        malicious = sum(1 for f in findings if f.get("status") == "Malicious")
        self.perim_kpi["events"].configure(text=str(result["total_events"]))
        self.perim_kpi["scans"].configure(text=str(scans), text_color=THEME["warning" if scans else "text_primary"])
        self.perim_kpi["blocks"].configure(text=str(sum(1 for f in findings if f["event_type"] == EV_FIREWALL_BLOCK)))
        self.perim_kpi["malicious"].configure(text=str(malicious), text_color=THEME["danger" if malicious else "text_primary"])
        self._render_perimeter()
        self._refresh_metrics()
        if partial:
            self._set_perim_status(f"Parsed {result['total_events']} event(s); checking IP reputation...", "info")
            return

        delta = None if self.perim_prev_events is None else result["total_events"] - self.perim_prev_events
        self.perim_prev_events = result["total_events"]
        formats = "Firewall" if result["formats"] else "no firewall lines recognised"
        skipped = result["skipped"]
        hidden = []
        if skipped.get("internal"):
            hidden.append(f"{skipped['internal']} private/lab IP(s) hidden by 'Real Public IPs Only'")
        if skipped.get("rejected"):
            hidden.append(f"{skipped['rejected']} invalid/test IP(s) ignored")
        if result["notices"]:
            self._set_perim_status(" | ".join(result["notices"]), "warn")
        elif delta and delta > 0:
            self._set_perim_status(f"{delta} new blocked event(s) at {now_hms()}", "warn")
        elif not result["formats"]:
            self._set_perim_status("No ufw / iptables firewall lines (SRC= ... DST=) recognised in this log.", "warn")
        else:
            not_checked = f" · {result['not_checked']} not checked (lookup limit)" if result["not_checked"] else ""
            flagged = sum(1 for f in findings if f.get("flagged"))
            self._set_perim_status(f"{formats}: {len(findings)} source(s), {flagged} flagged{not_checked}"
                                   + (f" · {'; '.join(hidden)}" if hidden else ""), "warn" if flagged else "ok")

    def _render_perimeter(self) -> None:
        needle = self.perim_search.get().strip().casefold()
        category = self.perim_category.get()
        visible = []
        for f in self.perim_findings:
            if category != "All" and f["category"] != category:
                continue
            if needle:
                haystack = " ".join(str(f.get(k) or "") for k in ("source_ip", "destination", "event_type", "detail", "lookup_ip"))
                if needle not in haystack.casefold():
                    continue
            visible.append(f)
        self.perim_visible = visible
        self.perim_tree.delete(*self.perim_tree.get_children())
        for index, f in enumerate(visible):
            values = []
            for _, key in PERIMETER_COLUMNS:
                value = display(f.get(key) if f.get(key) != "" else None)
                values.append(value)
            self.perim_tree.insert("", "end", iid=str(index), values=values, tags=(perim_tag(f),))
        self.perim_shown.configure(text=f"Showing {len(visible)} of {len(self.perim_findings)}" if self.perim_findings else "")
        if visible:
            self.perim_empty.place_forget()
        else:
            text = ("No firewall log loaded.\nChoose a ufw / iptables log (Local File) or connect to Kali VM Live." if self.perim_text is None
                    else "No findings match the current filter." if self.perim_findings else "No blocked traffic found.")
            self.perim_empty.configure(text=text)
            self.perim_empty.place(relx=0.5, rely=0.45, anchor="center")
        self.perim_export_btn.configure(state="normal" if visible else "disabled")
        # keep the selection (same source + destination) across live refreshes
        if self.perim_selected is not None:
            for index, f in enumerate(visible):
                if f["source_ip"] == self.perim_selected:
                    self.perim_tree.selection_set(str(index))
                    self._show_perim_detail(f)
                    return
        self._show_perim_detail(None)

    def _on_perim_select(self, _event=None) -> None:
        selection = self.perim_tree.selection()
        if selection:
            f = self.perim_visible[int(selection[0])]
            self.perim_selected = f["source_ip"]
            self._show_perim_detail(f)

    def _show_perim_detail(self, f: dict[str, Any] | None) -> None:
        if f is None:
            self.perim_selected = None
            self.perim_detail_title.configure(text="No finding selected", text_color=THEME["text_secondary"])
            self.perim_detail.configure(text="")
            self.perim_raw.configure(text="")
            self.perim_copy_btn.configure(state="disabled")
            return
        _fg, _bg, accent = PERIM_TAG_STYLE[perim_tag(f)]
        reputation = ""
        if f.get("abuse_score") is not None:
            reputation = f"  ·  AbuseIPDB {f.get('lookup_ip')}: score {f['abuse_score']}, {f.get('country') or '-'}, {f.get('isp') or '-'}"
        elif f.get("error"):
            reputation = f"  ·  {f.get('lookup_ip') or ''} not checked: {f['error']}"
        title = f"{f['event_type']}  ·  {f['source_ip']} → {f['destination']}"
        self.perim_detail_title.configure(text=shorten(title, 72, middle=False), text_color=accent)
        seen = f"Seen {f['first_seen'] or '?'} → {f['last_seen'] or '?'}  |  "
        self.perim_detail.configure(text=seen + f["detail"] + reputation)
        raw = f.get("raw_lines") or []
        self.perim_raw.configure(text="\n".join(shorten(line, 112, middle=False) for line in raw[-2:]))
        self.perim_copy_btn.configure(state="normal" if block_rule(f) else "disabled")

    def copy_perimeter_rule(self) -> None:
        f = next((x for x in self.perim_visible if x["source_ip"] == self.perim_selected), None)
        rule = block_rule(f) if f else None
        if not rule:
            return
        self.clipboard_clear()
        self.clipboard_append(rule)
        self.perim_copy_btn.configure(text="Copied!", fg_color=THEME["success_bg"], text_color=THEME["success"])
        self._schedule("perim_copy", 1500, lambda: self.perim_copy_btn.configure(
            text="Copy UFW Rule", fg_color=THEME["bg_elevated"], text_color=THEME["text_primary"]))
        self._set_perim_status(f"Copied: {rule}", "ok")

    def export_perimeter_csv(self, path: str | None = None) -> None:
        if not self.perim_visible:
            self._set_perim_status("Nothing to export.", "warn")
            return
        if path is None:
            path = filedialog.asksaveasfilename(title="Save perimeter findings", defaultextension=".csv",
                                                initialfile="perimeter_report.csv",
                                                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")])
            if not path:
                return
        try:
            Reporter().save_perimeter_to_csv(self.perim_visible, path)
        except OSError as exc:
            self._set_perim_status(f"Could not write {path}: {exc.strerror or exc} (is it open in Excel?)", "error")
            return
        self._set_perim_status(f"Saved {len(self.perim_visible)} finding(s) to {path}", "ok")

    # ---------------------------------------------------------------- Successful Logins tab
    def _build_logins_tab(self, tab) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)
        bar = self._toolbar(tab, 0)
        self.logins_summary = ctk.CTkLabel(bar, text="No log loaded.", text_color=THEME["text_secondary"], anchor="w")
        self.logins_summary.pack(side="left")
        self.logins_export_btn = ctk.CTkButton(bar, text="Export CSV", width=96, height=CTL_H, **SECONDARY_BTN,
                                               command=self.export_logins_csv, state="disabled")
        self.logins_export_btn.pack(side="right")
        self.logins_risky_var = tk.BooleanVar(value=False)
        ctk.CTkSwitch(bar, text="Only after failed attempts", variable=self.logins_risky_var, command=self._render_logins,
                      switch_width=32, switch_height=16).pack(side="right", padx=(0, 16))

        widths = {"timestamp": 190, "username": 120, "ip": 160, "auth_method": 200, "port": 80, "after_failures": 220}
        self.logins_tree, host = self._make_table(tab, 1, LOGIN_COLUMNS, widths, ("port",), ("username", "after_failures"))
        self.logins_tree.tag_configure("risky", foreground=THEME["text_primary"], background=THEME["danger_bg"])  # after failures
        self.logins_tree.tag_configure("ok", foreground=THEME["text_primary"], background=THEME["bg_surface"])
        self.logins_tree.bind("<<TreeviewSelect>>", self._on_login_select)
        self.logins_empty = self._empty_label(host, "No log loaded.")

        self._hline(tab).grid(row=2, column=0, sticky="ew")
        self.login_detail = ctk.CTkLabel(tab, text="Select a login to see its raw log line.", text_color=THEME["text_secondary"], anchor="w",
                                         justify="left", font=ctk.CTkFont(family="Consolas", size=12), wraplength=900)
        self.login_detail.grid(row=3, column=0, sticky="ew", padx=16, pady=(12, 14))

    def _render_logins(self) -> None:
        only_risky = self.logins_risky_var.get()
        newest_first = list(reversed(self.logins))
        self.visible_logins = [l for l in newest_first if l["after_failures"]] if only_risky else newest_first
        self.logins_tree.delete(*self.logins_tree.get_children())
        for index, login in enumerate(self.visible_logins):
            values = []
            for _, key in LOGIN_COLUMNS:
                if key == "after_failures":
                    values.append(f"YES \u2014 {login['failures_before']} failed first" if login["after_failures"] else "no")
                else:
                    values.append(display(login.get(key)))
            self.logins_tree.insert("", "end", iid=str(index), values=values, tags=("risky" if login["after_failures"] else "ok",))
        reselect = next((i for i, l in enumerate(self.visible_logins) if l["raw_line"] == self._selected_login_line), None)

        risky = sum(1 for l in self.logins if l["after_failures"])
        users = len({l["username"] for l in self.logins})
        hidden = self.skipped_logins.get("internal", 0)
        if self.log_text is None:
            summary = "No log loaded."
        else:
            summary = f"{len(self.logins)} successful login(s) \u00b7 {risky} after failed attempts \u00b7 {users} user(s)"
            if hidden and self._public_only:
                summary += f" \u00b7 {hidden} from private/lab IPs hidden"
        self.logins_summary.configure(text=summary, text_color=LEVEL_COLOR["error"] if risky else THEME["text_secondary"])

        if self.visible_logins:
            self.logins_empty.place_forget()
        else:
            if self.log_text is None:
                text = "No log loaded."
            elif self.logins:
                text = "No successful login came after failed attempts."
            elif hidden and self._public_only:
                text = (f"{hidden} successful login(s) from private/lab IPs are hidden.\n"
                        "Turn off 'Real Public IPs Only' to view them.")
            else:
                text = "No successful SSH logins in this log."
            self.logins_empty.configure(text=text)
            self.logins_empty.place(relx=0.5, rely=0.45, anchor="center")
        self.logins_export_btn.configure(state="normal" if self.visible_logins else "disabled")
        if reselect is not None:  # same login still listed: keep it selected (refreshes don't clear the detail)
            self.logins_tree.selection_set(str(reselect))
            self._on_login_select()
        else:
            self._selected_login_line = None
            self.login_detail.configure(text="Select a login to see its raw log line.", text_color=THEME["text_secondary"])

    def _on_login_select(self, _event=None) -> None:
        selection = self.logins_tree.selection()
        if selection:
            login = self.visible_logins[int(selection[0])]
            self._selected_login_line = login["raw_line"]
            self.login_detail.configure(text=login["raw_line"], text_color=THEME["danger"] if login["after_failures"] else THEME["text_primary"])

    def export_logins_csv(self, path: str | None = None) -> None:
        if not self.visible_logins:
            self.set_status("Nothing to export: there are no successful logins in the table.", "warn")
            return
        if path is None:
            path = filedialog.asksaveasfilename(
                title="Save successful logins", defaultextension=".csv", initialfile="successful_logins.csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            )
            if not path:
                return
        try:
            Reporter().save_logins_to_csv(self.visible_logins, path)
        except OSError as exc:
            self.set_status(f"Could not write {path}: {exc.strerror or exc} (is it open in Excel?)", "error")
            return
        self.set_status(f"Saved {len(self.visible_logins)} successful login(s) to {path}", "ok")

    def _new_login_message(self, result: dict[str, Any]) -> tuple[str, str] | None:
        """Status message for successful logins that appeared since the previous load of this source."""
        all_lines = result["all_login_lines"]
        first_load = self._seen_login_lines is None
        new_lines = set() if first_load else set(all_lines) - self._seen_login_lines
        self._seen_login_lines = set(all_lines)
        if first_load or not new_lines:
            return None
        new_kept = [l for l in result["logins"] if l["raw_line"] in new_lines]
        risky = [l for l in new_kept if l["after_failures"]]
        if risky:
            l = risky[-1]
            more = f" (+{len(risky) - 1} more)" if len(risky) > 1 else ""
            return (f"Successful login AFTER failed attempts: {l['username']} from {l['ip']} "
                    f"({l['failures_before']} failed first) at {l['timestamp'] or now_hms()}{more} \u2014 see Successful Logins", "error")
        if new_kept:
            l = new_kept[-1]
            more = f" (+{len(new_kept) - 1} more)" if len(new_kept) > 1 else ""
            return f"New successful login: {l['username']} from {l['ip']} ({l['auth_method']}){more}", "ok"
        return ("New successful login from a private/lab IP \u2014 turn off 'Real Public IPs Only' to view", "warn")

    # ================================================================ status bar, live state, metrics
    def set_status(self, message: str, level: str = "info") -> None:
        self._status_full, self._status_level = message, level
        self.status_label.configure(text_color=LEVEL_COLOR.get(level, THEME["text_secondary"]))
        self._fit_status_bar()

    def _set_source(self, text: str) -> None:
        self._source_full = text
        self._fit_status_bar()

    def _fit_status_bar(self) -> None:
        """Truncate with '...' so nothing clips: the source path / URL on the right gets at most 40 % of the bar
        (middle cut, so the file name stays visible); the status message gets the rest (end cut)."""
        width = self.status_bar.winfo_width()
        if width <= 1:  # not laid out yet: show full text, refit on <Configure>
            self.status_label.configure(text=self._status_full)
            self.source_label.configure(text=self._source_full)
            return
        avail = width / self._scaling() - 56
        source = fit_text(self._source_full, self.bar_font, avail * 0.4, middle=True)
        self.source_label.configure(text=source)
        self.status_label.configure(text=fit_text(self._status_full, self.bar_font, avail - self.bar_font.measure(source)))

    def _refresh_state_pill(self) -> None:
        """Sidebar live indicator: a small dot (success when live, warning when paused / syncing) and a plain label."""
        if self._live:
            text, color = f"Live · every {self._interval()}s", THEME["success"]
        elif self._worker is not None:
            text, color = "Syncing", THEME["warning"]
        elif self._autostart:
            text, color = "Paused", THEME["warning"]
        else:
            text, color = "Idle", THEME["text_muted"]
        self.live_dot.configure(text_color=color)
        self.state_pill.configure(text=text, text_color=THEME["text_primary"] if self._live else THEME["text_secondary"])

    def _mark_updated(self) -> None:
        self._last_updated = now_hms()
        self.updated_label.configure(text=f"Updated {self._last_updated}")
        self._fit_status_bar()

    def _mark_checked(self) -> None:
        """Source polled but unchanged: only the 'checked' time moves."""
        self.updated_label.configure(text=f"Updated {self._last_updated or '--:--:--'} · checked {now_hms()}")
        self._fit_status_bar()

    def _show_delta(self, delta: int) -> None:
        self.delta_label.configure(text=f"+{delta} new")
        self._schedule("delta", DELTA_VISIBLE_S * 1000, self._clear_delta)
        self._fit_status_bar()

    def _clear_delta(self) -> None:
        self.delta_label.configure(text="")
        self._fit_status_bar()

    def _refresh_metrics(self) -> None:
        """Global metric strip and breach banner, from the SSH results and the firewall findings."""
        ssh = self.log_text is not None
        fw = self.perim_text is not None
        compromised = [r["ip"] for r in self.rows if r.get("compromised")]
        malicious = {r["ip"] for r in self.rows if status_group(r.get("status")) == "Malicious"}
        malicious |= {f.get("lookup_ip") or f["source_ip"] for f in self.perim_findings if f.get("status") == "Malicious"}
        self.kpi["flagged"].set(len(self.rows) if ssh else None)
        self.kpi["compromised"].set(len(compromised) if ssh else None)
        self.kpi["scans"].set(sum(1 for f in self.perim_findings if f["event_type"] == EV_PORT_SCAN) if fw else None)
        self.kpi["malicious"].set(len(malicious) if ssh or fw else None)
        self.kpi["logins"].set(len(self.logins) if ssh else None)
        if compromised:
            more = f" (+{len(compromised) - 1} more)" if len(compromised) > 1 else ""
            self.breach_text.configure(text=f"Breach: {compromised[0]} logged in after failed attempts{more}")
            self.breach_banner.grid(row=2, column=0, sticky="ew")
        else:
            self.breach_banner.grid_forget()

    def review_breach(self) -> None:
        """Breach banner quick-jump: show the first compromised IP in the Threat Table."""
        ip = next((r["ip"] for r in self.rows if r.get("compromised")), None)
        if ip is None:
            return
        self.tabs.set(TAB_THREATS)
        if not self.tree.exists(ip):
            self._reset_filters()
        if self.tree.exists(ip):
            self.selected_ip = ip
            self.tree.selection_set(ip)
            self.tree.see(ip)
            self._update_inspector()

    # ================================================================ inputs
    def _on_source_mode(self) -> None:
        self._show_source_frame()
        self._schedule("src_change", 50, self._on_source_inputs_changed)

    def _on_source_inputs_changed(self) -> None:
        """Source mode / VM IP / port / filename / path changed (debounced): fetch the new source right away."""
        if not self._autostart:
            return
        self._sync_ssh("auto")
        if self.perim_source_var.get() == PERIM_KALI:  # the firewall tab uses the same VM IP / port
            self._sync_perimeter("auto")

    def _on_tab_change(self) -> None:
        """Switching tabs refreshes that tab's source (cheap: unchanged data is skipped)."""
        if not (self._autostart and self._live):
            return
        if self.tabs.get() == PERIM_TAB:
            self._sync_perimeter("live")
        elif self.tabs.get() in SSH_TABS:
            self._sync_ssh("live")

    def _show_source_frame(self) -> None:
        frames = {SOURCE_LOCAL: self.local_frame, SOURCE_KALI: self.kali_frame}
        for name, frame in frames.items():
            if name != self.source_var.get():
                frame.pack_forget()
        frames[self.source_var.get()].pack(fill="x")

    def _threshold_value(self) -> int:
        return int(round(self.threshold.get()))

    def _on_threshold(self, _value: float) -> None:
        self.threshold_label.configure(text=str(self._threshold_value()))
        # Debounced: re-analyse the text already loaded (no re-fetch, cached reputations).
        self._schedule("threshold", 300, self._rerun_cached)

    def _on_public_only(self) -> None:
        self._public_only = bool(self.public_var.get())
        self.perim_prev_events = None   # a different filter is not "new" traffic: no delta on this rerun
        if self.perim_text is not None:  # the perimeter tab follows the same switch
            self._schedule("perim_rerun", 150, self._perim_rerun)
        if self.log_text is None:
            self.set_status("Real Public IPs Only is " + ("on: private / lab IPs will be skipped." if self._public_only
                            else "off: private / lab IPs (127.x, 10.x, 172.16-31.x, 192.168.x) are included."), "info")
            return
        self._schedule("public", 100, self._rerun_cached)  # re-parse the loaded text: no re-fetch, cached reputations

    def _on_include_probes(self) -> None:
        self._include_probes = bool(self.probes_var.get())
        if self.log_text is None:
            self.set_status("Non-password probes are " + ("counted (invalid users, pre-auth disconnects, max auth)."
                            if self._include_probes else "ignored: only failed passwords count."), "info")
            return
        self._schedule("probes", 100, self._rerun_cached)

    def _on_interval(self, value: str) -> None:
        self._refresh_state_pill()
        if self._live:
            self.set_status(f"Auto-refresh every {INTERVALS[value]}s.", "info")
            self._schedule("auto", INTERVALS[value] * 1000, self._auto_tick)  # restart the timer with the new interval

    def _spec_from_inputs(self) -> dict[str, Any]:
        if self.source_var.get() == SOURCE_LOCAL:
            path = self.path_entry.get().strip().strip('"')
            if not path:
                raise SourceError("Choose a Linux auth.log file first (Browse...).")
            return {"kind": "file", "path": path}
        port = self._port(self.port_var.get())
        if ThreatChecker.normalize_ip(self.ip_var.get()) is None:
            raise SourceError(f"'{self.ip_var.get().strip()}' is not a valid VM IP address.")
        if not self.file_var.get().strip():
            raise SourceError("Enter the log filename, e.g. kali_auth.log.")
        return {"kind": "remote", "ip": self.ip_var.get().strip(), "port": port, "file": self.file_var.get().strip()}

    @staticmethod
    def _port(text: str) -> int:
        try:
            port = int(text.strip())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            raise SourceError("Port must be a number between 1 and 65535.") from None
        return port

    def _use_spec(self, spec: dict[str, Any]) -> None:
        if spec != self.active_spec:
            self.active_spec = spec
            self.prev_total = self._prev_hidden = None  # a new source has no meaningful delta
            self._seen_login_lines = None
            self._ssh_sig = None

    # ================================================================ actions
    def browse_file(self) -> None:
        typed = self.path_entry.get().strip().strip('"')
        start = Path(typed).parent if typed else Path.home()
        path = filedialog.askopenfilename(
            title="Choose a Linux SSH auth log",
            initialdir=str(start if start.exists() else Path.home()),
            filetypes=[("Log files", "*.log *.txt"), ("All files", "*.*")],
        )
        if path:
            self._replace_text(self.path_entry, str(Path(path)))
            self.source_var.set(SOURCE_LOCAL)
            self._show_source_frame()
            self._schedule("src_change", 50, self._on_source_inputs_changed)  # analyze the picked file right away

    def analyze_now(self) -> None:
        """Sync Now: full re-fetch of the SSH source, ignoring the unchanged-data check."""
        self.cache.reset_errors()
        self._sync_ssh("manual")

    def _sync_ssh(self, kind: str) -> None:
        """kind: 'live' (timer / tab switch, skips unchanged data), 'auto' (source changed) or 'manual' (Sync Now)."""
        try:
            spec = self._spec_from_inputs()
        except SourceError as exc:
            if kind == "manual":
                self.set_status(str(exc), "error")
            elif kind == "auto" and self.log_text is None:
                self.set_status(str(exc), "info")
            return
        self._use_spec(spec)
        last_sig = self._ssh_sig if kind == "live" and not self._ssh_has_errors else None
        if not self._start_worker(spec, self._threshold_value(), None, kind, last_sig) and kind != "live":
            self._pending_manual = (spec, kind)  # runs as soon as the current worker finishes

    def _rerun_cached(self) -> None:
        if self.log_text is None or self.active_spec is None:
            return
        if not self._start_worker(dict(self.active_spec), self._threshold_value(), self.log_text, "rerun"):
            self._pending_rerun = True

    # ================================================================ worker management
    def _start_worker(self, spec: dict[str, Any], threshold: int, text: str | None, kind: str,
                      last_sig: tuple | None = None) -> bool:
        """Start the single SSH worker (overlap guard). Returns False (and starts nothing) if one is already running."""
        if self._worker is not None or self._closing:
            return False
        if text is not None:
            spec = dict(spec, label=self._source_full)
        if kind == "manual":
            self.analyze_btn.configure(state="disabled", text="Syncing...")
            self.set_status("Fetching and analyzing...", "info")
        self._worker = threading.Thread(
            target=self._worker_main, args=(spec, threshold, text, kind, self._public_only, self._include_probes, last_sig),
            daemon=True)
        self._worker.start()
        self._refresh_state_pill()
        return True

    def _worker_main(self, spec, threshold, text, kind, public_only, include_probes, last_sig) -> None:
        try:
            outcome: Any = analyze(spec, threshold, self.cache, text, public_only, include_probes, last_sig)
        except SourceError as exc:
            outcome = SourceError(str(exc))
        except Exception as exc:  # never let a worker die silently
            outcome = SourceError(f"Unexpected error: {type(exc).__name__}: {exc}")
        self._post(self._worker_done, spec, kind, outcome)

    def _post(self, func: Callable, *args) -> None:
        """The only way worker threads talk to the UI: queue func(*args) for the main thread."""
        if not self._closing:
            self._ui_queue.put((func, args))

    def _drain_ui_queue(self) -> None:
        while True:
            try:
                func, args = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                func(*args)
            except Exception as exc:  # a UI bug must not stop future updates
                self.set_status(f"UI update failed: {type(exc).__name__}: {exc}", "error")
        self._schedule("drain", UI_POLL_MS, self._drain_ui_queue)

    def _worker_done(self, spec: dict[str, Any], kind: str, outcome: Any) -> None:
        self._worker = None
        if kind == "manual":
            self.analyze_btn.configure(state="normal", text=SYNC_LABEL)
        same_source = {k: v for k, v in spec.items() if k != "label"} == self.active_spec
        if isinstance(outcome, SourceError):
            if same_source:
                if kind in ("live", "auto"):
                    self._ssh_failures += 1
                keep = " Showing the last data." if self.log_text is not None else ""
                if kind == "live":
                    self.set_status(f"Live refresh failed: {outcome} Retrying in {self._next_delay_ms() // 1000}s.{keep}", "error")
                else:
                    self.set_status(f"{outcome}{keep}", "error")
        elif same_source and outcome.get("unchanged"):  # same bytes / mtime as last time: skip parse + redraw
            self._ssh_failures = 0
            self._ssh_sig = outcome["sig"]
            self._mark_checked()
            if self._status_level == "error":
                self.set_status("Reconnected. No new log lines since the last refresh.", "ok")
        elif same_source:  # results for a source the user has since switched away from are dropped
            self._ssh_failures = 0
            if outcome.get("sig") is not None:
                self._ssh_sig = outcome["sig"]
            self._ssh_has_errors = any(status_group(r.get("status")) == ERROR_STATUS for r in outcome["rows"])
            self._apply_result(outcome, kind)

        # Queued work first (never overlapping); the timer itself is driven by _auto_tick.
        if self._pending_manual is not None:
            (pending, pending_kind), self._pending_manual = self._pending_manual, None
            self._start_worker(pending, self._threshold_value(), None, pending_kind)
        elif self._pending_rerun:
            self._pending_rerun = False
            self._rerun_cached()
        self._refresh_state_pill()

    def _apply_result(self, result: dict[str, Any], kind: str) -> None:
        self.log_text = result["text"]
        self.rows = result["rows"]
        self.details = result["details"]
        self.failed_lines = result["failed_lines"]
        self.logins = result["logins"]
        self.skipped_logins = result["skipped_logins"]
        self._set_source(result["label"])
        self._mark_updated()

        # The live counter uses EVERY failed attempt in the log, including those from IPs the filter hides,
        # so new attempts are always noticed (and toggling the filter never fakes a change).
        hidden = result["hidden_attempts"]
        all_total = result["total"] + hidden
        mode_changed = self._last_public_only is not None and self._last_public_only != result["public_only"]
        probes_changed = self._last_probes is not None and self._last_probes != result["include_probes"]
        self._last_probes = result["include_probes"]
        delta = None if (self.prev_total is None or probes_changed) else all_total - self.prev_total
        hidden_delta = 0 if (self._prev_hidden is None or mode_changed) else hidden - self._prev_hidden
        self.prev_total, self._prev_hidden, self._last_public_only = all_total, hidden, result["public_only"]
        if delta and delta > 0:
            self._show_delta(delta)

        public_only = result["public_only"]
        skipped = result["skipped"]
        self._skip_note = skip_note(skipped, public_only)
        self._render_table()
        self._render_raw()
        self._render_logins()
        self._update_export_state()
        self._refresh_metrics()

        note = f" ({self._skip_note})" if self._skip_note else ""
        login_message = self._new_login_message(result)
        if login_message and login_message[1] == "error":  # a login after failed attempts beats everything else
            self.set_status(*login_message)
        elif result["notices"]:
            self.set_status(" | ".join(result["notices"]), "warn")
        elif delta and delta > 0:
            message = f"{delta} new suspicious attempt{'s' if delta != 1 else ''} detected at {now_hms()}"
            if hidden_delta > 0:
                where = ("hidden by 'Real Public IPs Only' \u2014 turn it off to view" if public_only
                         else "from invalid/test/reserved IPs (always ignored)")
                message += (f" \u2014 {where}" if hidden_delta >= delta else f" ({hidden_delta} {where})")
            self.set_status(message, "warn")
        elif login_message:
            self.set_status(*login_message)
        elif not self.rows and self._skip_note:
            self.set_status(f"0 {'public IPs' if public_only else 'IPs'} flagged{note}", "warn")
        elif not self.rows and result["total"] == 0:
            self.set_status("No suspicious SSH activity from real IPs found in this log.", "warn")
        elif kind == "live":
            if self._status_level == "error":
                self.set_status("Reconnected. Live refresh is running.", "ok")
            elif self._status_level != "warn":
                self.set_status(f"Watching for new attempts every {self._interval()}s.", "info")
        else:
            n = len(self.rows)
            what = "public IP(s)" if public_only else "IP(s)"
            self.set_status(f"Analysis complete: {n} {what} at or above {self._threshold_value()} attempts{note}.", "ok")

    # ================================================================ live mode
    def _interval(self) -> int:
        return INTERVALS[self.interval_var.get()]

    def _toggle_pause(self) -> None:
        self.live_var.set(not self.live_var.get())
        self.toggle_live()

    def toggle_live(self) -> None:
        """Pause / resume auto-refresh (live_var holds the wanted state)."""
        self._live = bool(self.live_var.get())
        if self._live:
            self._ssh_failures = self._perim_failures = 0
            self.set_status(f"Auto-refresh every {self._interval()}s. Only new IPs are sent to AbuseIPDB.", "info")
            self._schedule("auto", 0, self._auto_tick)
        else:
            self._cancel("auto")
            self.set_status("Auto-refresh paused: the view is frozen. Resume or Sync Now to update.", "info")
        self.pause_btn.configure(text="Pause" if self._live else "Resume")
        self._refresh_state_pill()

    def _next_delay_ms(self) -> int:
        """Normal interval; after repeated failures back off exponentially (5, 10, 20, 40 ... max 60 s)."""
        failures = max(self._ssh_failures, self._perim_failures)
        factor = 2 ** max(0, min(failures, 5) - 1)
        return min(self._interval() * factor, max(self._interval(), MAX_BACKOFF_S)) * 1000

    def _auto_tick(self) -> None:
        """One auto-refresh tick: poll the SSH source and the firewall source, then re-arm the timer.
        Busy workers are skipped (overlap guard); unchanged sources are not re-parsed."""
        if self._closing or not self._live:
            return
        self._sync_ssh("live")
        self._sync_perimeter("live")
        self._schedule("auto", self._next_delay_ms(), self._auto_tick)

    # ================================================================ table
    @staticmethod
    def _replace_text(entry: ctk.CTkEntry, text: str) -> None:
        entry.delete(0, "end")
        if text:
            entry.insert(0, text)
        elif entry.focus_get() is not entry._entry and hasattr(entry, "_activate_placeholder"):
            entry._activate_placeholder()  # show the grey hint again in an empty, unfocused box

    def set_raw_filter(self, text: str) -> None:
        self._replace_text(self.raw_filter_entry, text)
        self._cancel("raw_filter")
        self._render_raw()

    def _reset_filters(self) -> None:
        self._replace_text(self.search_entry, "")
        self.status_filter.set("All")
        self._render_table()

    def _filtered_rows(self) -> list[dict[str, Any]]:
        needle = self.search_entry.get().strip().casefold()
        wanted = self.status_filter.get()
        rows = []
        for row in self.rows:
            if wanted != "All" and status_group(row.get("status")) != wanted:
                continue
            haystack = " ".join(display(row.get(k)) for k in ("ip", "country", "isp")).casefold()
            if needle and needle not in haystack:
                continue
            rows.append(row)
        return rows

    @staticmethod
    def _sort_value(row: dict[str, Any], key: str) -> Any:
        value = row.get(key)
        if key in NUMERIC_KEYS:
            return float(value)
        if key == "ip":
            ip = ipaddress.ip_address(value)
            return (ip.version, int(ip))
        return str(value).casefold()

    def _sorted(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not self.sort_state:
            return rows
        key, descending = self.sort_state
        present, missing = [], []
        for row in rows:
            value = row.get(key)
            numeric_ok = key not in NUMERIC_KEYS or isinstance(value, (int, float))
            (present if value not in (None, "") and numeric_ok else missing).append(row)
        present.sort(key=lambda r: self._sort_value(r, key), reverse=descending)
        return present + missing  # rows without a value (errors) always go last

    def sort_by(self, key: str) -> None:
        if self.sort_state and self.sort_state[0] == key:
            descending = not self.sort_state[1]
        else:
            descending = key in NUMERIC_KEYS  # numbers: biggest first; text: A-Z first
        self.sort_state = (key, descending)
        for label, k in COLUMNS:
            self.tree.heading(k, text=label + ((" ▼" if descending else " ▲") if k == key else ""))
        self._render_table()

    def _render_table(self) -> None:
        self.visible_rows = self._sorted(self._filtered_rows())
        self.tree.delete(*self.tree.get_children())
        for row in self.visible_rows:
            group = status_group(row.get("status"))
            values = []
            for _, key in COLUMNS:
                value = display(row.get(key))
                values.append(value)
            self.tree.insert("", "end", iid=row["ip"], values=values,
                             tags=(COMPROMISED_TAG if row.get("compromised") else group,))

        total, shown = len(self.rows), len(self.visible_rows)
        self.shown_label.configure(text=f"Showing {shown} of {total}" if total else "")
        if shown:
            self.empty_label.place_forget()
        else:
            if self.log_text is None:
                text = EMPTY_PROMPT
            elif total:
                text = "No rows match the current filter."
            else:
                text = "No public IP reached the threshold." if self._public_only else "No IP reached the threshold."
                if self._skip_note:
                    text += f"\n{self._skip_note}"
            self.empty_label.configure(text=text)
            self.empty_label.place(relx=0.5, rely=0.45, anchor="center")

        if self.selected_ip and self.tree.exists(self.selected_ip):
            self.tree.selection_set(self.selected_ip)
        self._update_inspector()
        self._update_export_state()

    # ================================================================ inspector
    def _on_select(self, _event=None) -> None:
        selection = self.tree.selection()
        if selection:
            self.selected_ip = selection[0]
            self._update_inspector()

    def _row_for(self, ip: str | None) -> dict[str, Any] | None:
        return next((r for r in self.rows if r["ip"] == ip), None) if ip else None

    def _update_inspector(self) -> None:
        row = self._row_for(self.selected_ip)
        if row is None:
            self.selected_ip = None
            self.insp_title.configure(text="No IP selected", text_color=THEME["text_secondary"])
            for cell in self.insp.values():
                cell.set("-")
            self.insp_breakdown.set("-")
            for key in self.cmd_entries:
                self._set_entry(self.cmd_entries[key], "")
                self.copy_btns[key].configure(state="disabled")
            self.view_logs_btn.configure(state="disabled")
            self.insp_note.configure(text="")
            return
        group = status_group(row.get("status"))
        _fg, _bg, accent = STATUS_STYLE[group]
        self.insp_title.configure(text=f"{row['ip']}  \u00b7  {row.get('status')}  \u00b7  {row['failed_attempts']} attempts", text_color=accent)
        users = row.get("usernames") or []
        self.insp["usernames"].set(f"({len(users)}) " + ", ".join(users) if users else "-")
        self.insp_breakdown.set(format_breakdown(row.get("event_breakdown")) or "-", THEME["text_primary"])
        self.insp["first_seen"].set(row.get("first_seen"))
        self.insp["last_seen"].set(row.get("last_seen"))
        self.insp["country"].set(row.get("country"))
        self.insp["isp"].set(row.get("isp"))
        self.insp["abuse_score"].set(row.get("abuse_score"), accent)
        ufw, iptables = containment_commands(row["ip"])
        self._set_entry(self.cmd_entries["ufw"], ufw)
        self._set_entry(self.cmd_entries["iptables"], iptables)
        for btn in self.copy_btns.values():
            btn.configure(state="normal")
        self.view_logs_btn.configure(state="normal")
        ip_logins = [l for l in self.logins if l["ip"] == row["ip"]]
        self.insp_note.configure(text_color=THEME["danger"] if ip_logins else THEME["warning"])
        if ip_logins:
            note = (f"Breach: this IP also logged in successfully {len(ip_logins)} time(s) "
                    f"(last as '{ip_logins[-1]['username']}') \u2014 see Successful Logins.")
        elif group == INTERNAL_STATUS:
            note = "Internal / lab address: blocking it may cut off your own VM or host."
        elif row.get("error"):
            note = f"Lookup problem: {row['error']}"
        else:
            note = ""
        self.insp_note.configure(text=shorten(note, 140, middle=False))

    @staticmethod
    def _set_entry(entry: ctk.CTkEntry, text: str) -> None:
        entry.configure(state="normal")
        entry.delete(0, "end")
        entry.insert(0, text)
        entry.configure(state="readonly")

    def copy_command(self, key: str) -> None:
        text = self.cmd_entries[key].get()
        if not text:
            return
        self.clipboard_clear()
        self.clipboard_append(text)
        btn = self.copy_btns[key]
        btn.configure(text="Copied!", fg_color=THEME["success_bg"], text_color=THEME["success"])
        self._schedule(f"copy_{key}", 1500, lambda: btn.configure(text="Copy", fg_color=THEME["bg_elevated"],
                                                                   text_color=THEME["text_primary"]))

    def view_logs_for_selected(self) -> None:
        if self.selected_ip:
            self.set_raw_filter(self.selected_ip)
            self.tabs.set(TAB_RAW)

    # ================================================================ raw logs
    def _render_raw(self) -> None:
        needle = self.raw_filter_entry.get().strip()
        if needle:
            matches = ip_line_matcher(needle)
            lines = [line for line in self.failed_lines if matches(line)]
        else:
            lines = self.failed_lines
        shown = lines[-MAX_RAW_LINES:]
        total = len(self.failed_lines)
        if needle:
            count = f"Showing {len(lines)} of {total} lines matching '{shorten(needle, 30, False)}'"
        else:
            count = f"{total} matched line(s)"
        if len(lines) > MAX_RAW_LINES:
            count += f" (newest {MAX_RAW_LINES} shown)"
        self.raw_count.configure(text=count)

        if self.log_text is None:
            text = "(no log loaded yet)"
        elif not shown:
            text = "(no matching lines)"
        else:
            text = "\n".join(shown)
        current = self.raw_box.get("1.0", "end-1c")
        if text == current:
            return
        at_bottom = self.raw_box.yview()[1] >= 0.999
        self.raw_box.configure(state="normal")
        self.raw_box.delete("1.0", "end")
        self.raw_box.insert("1.0", text)
        self.raw_box.configure(state="disabled")
        if at_bottom or not current:
            self.raw_box.see("end")

    # ================================================================ single IP check
    def lookup_ip(self) -> None:
        if self._lookup_thread is not None:
            return  # one lookup at a time
        raw = self.lookup_entry.get().strip()
        self._replace_text(self.lookup_entry, raw)
        if not raw:
            self.lookup_loading.configure(text="Enter an IP address.", text_color=LEVEL_COLOR["warn"])
            return
        info = classify_ip(raw)
        if info.kind == REJECTED:  # invalid, or fake / reserved / multicast / link-local: never sent to AbuseIPDB
            hint = "Enter a real public IP address, e.g. 8.8.8.8." if info.ip is None else \
                "Enter a real public IP address (nothing was sent to AbuseIPDB)."
            self._show_lookup_message(f"{info.ip + ': ' if info.ip else ''}{info.reason}. {hint}")
            return
        if info.kind == INTERNAL:
            if self._public_only:
                self._show_lookup_message(
                    f"{info.ip} is a private / lab address and AbuseIPDB only knows public IPs. "
                    "Turn off 'Real Public IPs Only' to classify it as an Internal IP.")
            else:
                self._show_lookup(ThreatChecker.internal_result(info.ip), None, False)
            return
        self.lookup_btn.configure(state="disabled", text="Checking...")
        self.lookup_entry.configure(state="disabled")
        self.lookup_loading.configure(text=f"Querying AbuseIPDB for {raw}...", text_color=THEME["text_muted"])
        self.lookup_progress.pack(fill="x", padx=16, pady=(0, 6), before=self.lookup_loading)
        self.lookup_progress.start()
        self._lookup_thread = threading.Thread(target=self._lookup_worker, args=(raw,), daemon=True)
        self._lookup_thread.start()

    def _show_lookup_message(self, message: str) -> None:
        """Validation problem: no lookup was made, so show why instead of an empty / N/A result card."""
        self.lookup_loading.configure(text="")
        self.lookup_badge.configure(text="Not checked", text_color=THEME["warning"])
        for cell in self.lookup_fields.values():
            cell.set("-")
        self.lookup_note.configure(text=message, text_color=LEVEL_COLOR["warn"])

    def _lookup_worker(self, ip: str) -> None:
        try:
            result, notice = self.cache.check(ip)
        except Exception as exc:
            result, notice = ThreatChecker.error_result(ip, f"{type(exc).__name__}: {exc}"), None
        self._post(self._show_lookup, result, notice, True)

    def _show_lookup(self, result: dict[str, Any], notice: str | None, from_api: bool) -> None:
        self._lookup_thread = None
        self.lookup_progress.stop()
        self.lookup_progress.pack_forget()
        self.lookup_btn.configure(state="normal", text="Check IP")
        self.lookup_entry.configure(state="normal")
        self.lookup_loading.configure(text="")

        group = status_group(result.get("status"))
        _fg, _bg, accent = STATUS_STYLE[group]
        self.lookup_badge.configure(text=f"{result['ip']}  \u00b7  {result.get('status')}", text_color=accent)
        for key in ("total_reports", "country", "isp"):
            self.lookup_fields[key].set(result.get(key))
        self.lookup_fields["abuse_score"].set(result.get("abuse_score"), accent)
        self.lookup_fields["status"].set(result.get("status"), accent)
        info = self.details.get(result["ip"])
        if info:
            users = ", ".join(info["usernames"][:3]) or "-"
            self.lookup_fields["in_log"].set(f"{info['failed_attempts']} failed (users: {users})")
        else:
            self.lookup_fields["in_log"].set("Not in the loaded log")

        if result.get("error"):
            note, color = notice or result["error"], LEVEL_COLOR["error"]
        elif not from_api or group == INTERNAL_STATUS:
            note, color = "Classified locally - no AbuseIPDB request was made.", THEME["text_secondary"]
        else:
            note, color = "Result from AbuseIPDB (cached for this session).", THEME["text_secondary"]
        self.lookup_note.configure(text=note, text_color=color)

    # ================================================================ export
    def _update_export_state(self) -> None:
        self.export_btn.configure(state="normal" if self.visible_rows else "disabled")

    def export_csv(self, path: str | None = None) -> None:
        rows = self.visible_rows
        if not rows:
            self.set_status("Nothing to export: there are no rows in the table.", "warn")
            return
        if path is None:
            path = filedialog.asksaveasfilename(
                title="Save CSV report", defaultextension=".csv", initialfile="report.csv",
                filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            )
            if not path:
                return
        try:
            Reporter().save_to_csv(rows, path)
        except OSError as exc:
            self.set_status(f"Could not write {path}: {exc.strerror or exc} (is it open in Excel?)", "error")
            return
        filtered = " (current filter)" if len(rows) != len(self.rows) else ""
        self.set_status(f"Saved {len(rows)} row(s){filtered} to {path}", "ok")

    # ================================================================ shutdown
    def on_close(self) -> None:
        self._closing = True
        self._live = False
        for name in list(self._afters):
            self._cancel(name)
        self.destroy()


def main() -> None:
    ctk.set_appearance_mode("dark")
    ctk.set_default_color_theme("blue")
    app = SOCApp()
    app.mainloop()


if __name__ == "__main__":
    main()
