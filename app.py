"""SSH Threat Analyzer - Streamlit SOC dashboard.

Run with:  streamlit run app.py

This file is only the UI layer. Detection and enrichment come from the same
LogParser, ThreatChecker and Reporter classes that the CLI (main.py) uses.

Live mode: the Threat Overview and Raw Log Viewer are Streamlit fragments with
run_every=<interval>, so they re-fetch and re-parse the log on a timer without
rerunning the whole page. IP reputation is cached in session state, so each IP
is sent to AbuseIPDB only once.
"""

from __future__ import annotations

import html
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import streamlit as st

from log_parser import LogParser
from ip_utils import INTERNAL, REJECTED, classify_ip, is_real_public_ip
from log_sources import SourceError, fetch_remote_log, parse_log_text, read_local_log, skip_note, skipped_counts
from reporter import COLUMNS, Reporter
from threat_checker import INTERNAL_STATUS, ThreatChecker

PROJECT_DIR = Path(__file__).resolve().parent

STATUS_COLORS = {
    "Malicious": "#ef4444",
    "Suspicious": "#f59e0b",
    INTERNAL_STATUS: "#22d3ee",
    "Low Risk": "#22c55e",
    "Error": "#a78bfa",
}
STATUS_ORDER = list(STATUS_COLORS)

SOURCE_LOCAL = "Local Log File"
SOURCE_UPLOAD = "Upload Log File"
SOURCE_REMOTE = "Fetch from Kali / Remote VM"

SOURCE_MODES = [SOURCE_LOCAL, SOURCE_UPLOAD, SOURCE_REMOTE]

CACHE_KEY = "ip_reputation_cache"
SHARED_CACHE_TTL = 6 * 60 * 60  # reputation is reused across page reloads for 6 hours
REFRESH_CHOICES = [2, 5, 10, 30]
DEFAULT_THRESHOLD = 5
MAX_RAW_LINES = 500

CSS = """
<style>
.block-container { padding-top: 3.6rem; padding-bottom: 3rem; max-width: 1400px; }
#MainMenu, footer { visibility: hidden; }

.hero-title { font-size: 2.1rem; font-weight: 800; letter-spacing: -0.02em; margin: 0; }
.hero-sub { opacity: 0.7; margin: 0.25rem 0 1.2rem 0; font-size: 0.98rem; }

[data-testid="stMetric"] {
    background: linear-gradient(145deg, rgba(148,163,184,0.10), rgba(148,163,184,0.03));
    border: 1px solid rgba(148,163,184,0.22);
    border-left: 4px solid var(--accent, #64748b);
    border-radius: 14px;
    padding: 16px 20px;
}
[data-testid="stMetricLabel"] p {
    font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.08em; opacity: 0.75;
}
[data-testid="stMetricValue"] { font-size: 2.1rem; font-weight: 750; }
.st-key-kpi_flagged   { --accent: #38bdf8; }
.st-key-kpi_malicious { --accent: #ef4444; }
.st-key-kpi_internal  { --accent: #22d3ee; }
.st-key-kpi_attempts  { --accent: #f59e0b; }
.st-key-kpi_score, .st-key-kpi_country, .st-key-kpi_isp, .st-key-kpi_reports { --accent: #94a3b8; }

.status-badge {
    display: inline-block; padding: 0.35rem 0.9rem; border-radius: 999px;
    font-weight: 700; font-size: 0.95rem; border: 1px solid currentColor;
}

.live-bar {
    display: flex; flex-wrap: wrap; align-items: center; gap: 0.5rem 1.4rem;
    padding: 0.55rem 1rem; margin-bottom: 0.9rem; border-radius: 10px; font-size: 0.9rem;
    border: 1px solid rgba(148,163,184,0.22); background: rgba(148,163,184,0.06);
}
.live-state { display: inline-flex; align-items: center; gap: 0.5rem; font-weight: 800; letter-spacing: 0.08em; }
.live-dot { width: 10px; height: 10px; border-radius: 50%; background: #22c55e; animation: live-pulse 1.6s infinite; }
.live-off .live-dot { background: #64748b; animation: none; }
.live-on .live-state { color: #22c55e; }
.live-off .live-state { color: #94a3b8; }
.live-up { color: #f59e0b; font-weight: 700; }
.live-muted { opacity: 0.65; }
@keyframes live-pulse {
    0% { box-shadow: 0 0 0 0 rgba(34,197,94,0.6); }
    70% { box-shadow: 0 0 0 8px rgba(34,197,94,0); }
    100% { box-shadow: 0 0 0 0 rgba(34,197,94,0); }
}
</style>
"""


# ---------------------------------------------------------------------------
# Data helpers (reading / fetching / parsing lives in log_sources.py, shared with desktop_app.py)
# ---------------------------------------------------------------------------
@st.cache_data(show_spinner=False, max_entries=8)
def parse_log(log_text: str, threshold: int, public_only: bool = True) -> dict[str, int]:
    return parse_log_text(log_text, threshold, public_only)


@st.cache_data(show_spinner=False, max_entries=8)
def parse_skipped(log_text: str, threshold: int, public_only: bool = True) -> dict[str, int]:
    return skipped_counts(log_text, threshold, public_only)


def load_source(spec: dict[str, Any]) -> tuple[str, str]:
    """(Re)load a log from a stored source description. Used by the button and by live refresh."""
    if spec["kind"] == "file":
        path = Path(spec["path"])
        label = path.name if path.parent == PROJECT_DIR else str(path)
        return read_local_log(path), label
    if spec["kind"] == "remote":
        return fetch_remote_log(spec["ip"], spec["port"], spec["file"])
    raise SourceError("This source cannot be refreshed.")


def check_one(ip: str, checker: ThreatChecker | None) -> dict[str, Any]:
    if checker is not None:
        return checker.check_ip(ip)
    # No API key: invalid, internal and test / reserved IPs can still be classified locally.
    return ThreatChecker.classify_locally(ip) or ThreatChecker.error_result(ip, "AbuseIPDB API key is missing")


@st.cache_resource
def shared_reputation_cache() -> dict[str, tuple[float, dict[str, Any]]]:
    """Process-wide {ip: (checked_at, result)}. Survives page reloads, unlike session state."""
    return {}


def lookup(ips: list[str]) -> tuple[dict[str, dict[str, Any]], str | None]:
    """Return reputation for each IP, calling ThreatChecker only for IPs not already cached.

    Order: this session's cache -> shared cache (page reloads, max 6 h old) -> ThreatChecker.
    """
    cache: dict[str, dict[str, Any]] = st.session_state.setdefault(CACHE_KEY, {})
    shared = shared_reputation_cache()
    now = time.time()
    for ip in ips:
        if ip not in cache and ip in shared and now - shared[ip][0] < SHARED_CACHE_TTL:
            cache[ip] = shared[ip][1]
    missing = [ip for ip in ips if ip not in cache]
    key_error = None
    if missing:
        checker = None
        if any(is_real_public_ip(ip) for ip in missing):
            try:
                checker = ThreatChecker()
            except ValueError as exc:
                key_error = str(exc)
        with st.spinner(f"Checking {len(missing)} new IP(s) on AbuseIPDB..."):
            for ip in missing:
                result = check_one(ip, checker)
                cache[ip] = result
                if result.get("status") != "Error":  # never share failures (429, missing key)
                    shared[ip] = (now, result)
    return {ip: cache[ip] for ip in ips}, key_error


def drop_cached_errors() -> None:
    """Failed lookups (e.g. HTTP 429) are retried on the next manual analysis, not on every live tick."""
    cache = st.session_state.get(CACHE_KEY, {})
    for ip in [ip for ip, result in cache.items() if result.get("status") == "Error"]:
        del cache[ip]


def results_to_csv_bytes(rows: list[dict[str, Any]]) -> bytes:
    """Reuse Reporter.save_to_csv so the download matches the CLI report exactly."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "report.csv"
        Reporter().save_to_csv(rows, str(path))
        return path.read_bytes()


def status_group(status: str) -> str:
    return status if status in STATUS_COLORS else "Error"


def style_status(value: str) -> str:
    color = STATUS_COLORS[status_group(str(value))]
    return f"color: {color}; background-color: {color}1f; font-weight: 700"


def kpi(column, key: str, label: str, value: Any) -> None:
    with column.container(key=key):
        st.metric(label, value)


def now_hms() -> str:
    return datetime.now().strftime("%H:%M:%S")


# ---------------------------------------------------------------------------
# URL state: lets a page reload / bookmark restore the source and live settings
# ---------------------------------------------------------------------------
def param_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(st.query_params.get(name, default))
    except (TypeError, ValueError):
        return default
    return value if low <= value <= high else default


def spec_from_params() -> dict[str, Any] | None:
    params = st.query_params
    if params.get("src") == "remote" and params.get("ip"):
        return {
            "kind": "remote",
            "ip": params["ip"],
            "port": param_int("port", 8000, 1, 65535),
            "file": params.get("file", "kali_auth.log"),
        }
    if params.get("src") == "file" and params.get("path"):
        return {"kind": "file", "path": params["path"]}
    return None


def spec_to_params(spec: dict[str, Any]) -> dict[str, str]:
    if spec["kind"] == "remote":
        return {"src": "remote", "ip": spec["ip"], "port": str(spec["port"]), "file": spec["file"]}
    return {"src": "file", "path": spec["path"]}


# ---------------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------------
st.set_page_config(page_title="SSH Threat Analyzer", page_icon="🛡️", layout="wide")
st.markdown(CSS, unsafe_allow_html=True)

# ---- Sidebar ---------------------------------------------------------------
with st.sidebar:
    st.markdown("### 🛡️ SSH Threat Analyzer")
    st.caption("SOC triage for SSH brute-force activity")
    st.divider()

    # Widget defaults come from the URL, so a reload restores the last setup.
    url_spec = spec_from_params()
    url_path = Path(url_spec["path"]) if url_spec and url_spec["kind"] == "file" else None
    url_remote = url_spec if url_spec and url_spec["kind"] == "remote" else {}

    mode = st.radio("Log source", SOURCE_MODES, index=2 if url_remote else 0)

    selected_log = custom_path = uploaded = None
    if mode == SOURCE_LOCAL:
        local_logs = sorted(p.name for p in PROJECT_DIR.glob("*.log"))
        in_project = url_path is not None and url_path.parent == PROJECT_DIR and url_path.name in local_logs
        if local_logs:
            selected_log = st.selectbox(
                "Log file in project folder", local_logs, index=local_logs.index(url_path.name) if in_project else 0
            )
        else:
            st.caption("No .log files found in the project folder.")
        custom_path = st.text_input(
            "Or a custom path",
            value=str(url_path) if url_path is not None and not in_project else "",
            placeholder=r"C:\logs\auth.log",
        )
        run = st.button("Analyze Logs", type="primary", width="stretch")
    elif mode == SOURCE_UPLOAD:
        uploaded = st.file_uploader("Drop an SSH auth log", type=["log", "txt"])
        run = st.button("Analyze Logs", type="primary", width="stretch")
    else:
        vm_ip = st.text_input("VM IP", value=url_remote.get("ip", "172.26.212.118"))
        vm_port = st.number_input("Port", min_value=1, max_value=65535, value=url_remote.get("port", 8000), step=1)
        vm_file = st.text_input("Filename", value=url_remote.get("file", "kali_auth.log"))
        run = st.button("Fetch & Analyze", type="primary", width="stretch")

    st.divider()
    if mode == SOURCE_UPLOAD:
        auto_refresh = False
        refresh_interval = 5
        st.caption("Live Auto-Refresh works with Local Log File and Kali / Remote VM sources.")
    else:
        url_every = param_int("every", 5, 1, 60)
        auto_refresh = st.toggle(
            "Live Auto-Refresh",
            value=st.query_params.get("live") == "1",
            key="auto_refresh",
            help="Re-read the log on a timer. Only new IPs are sent to AbuseIPDB.",
        )
        refresh_interval = st.select_slider(
            "Refresh Interval (seconds)",
            options=REFRESH_CHOICES,
            value=url_every if url_every in REFRESH_CHOICES else 5,
            disabled=not auto_refresh,
        )

    st.divider()
    threshold = st.slider(
        "Failed-attempt threshold", min_value=1, max_value=20, value=param_int("t", DEFAULT_THRESHOLD, 1, 20)
    )
    public_only = st.toggle(
        "Real Public IPs Only", value=True,
        help="Show only globally routable internet IPs. Turn off to include private / lab IPs (127.x, 10.x, 172.16-31.x, 192.168.x). "
             "Fake, reserved, multicast and link-local addresses are always ignored.",
    )
    status_filter = st.multiselect("Status filter", STATUS_ORDER, default=STATUS_ORDER)
    ip_search = st.text_input("Search IP", placeholder="e.g. 172.26 or 185.220")

# ---- Load the selected source when the button is pressed ---------------------
if run:
    try:
        if mode == SOURCE_LOCAL:
            if custom_path and custom_path.strip():
                path = Path(custom_path.strip().strip('"')).expanduser()
            elif selected_log:
                path = PROJECT_DIR / selected_log
            else:
                raise SourceError("Select a log file or enter a custom path.")
            spec: dict[str, Any] = {"kind": "file", "path": str(path)}
            text, label = load_source(spec)
        elif mode == SOURCE_UPLOAD:
            if uploaded is None:
                raise SourceError("Upload a .log or .txt file first.")
            spec = {"kind": "upload"}
            text, label = uploaded.getvalue().decode("utf-8", errors="replace"), uploaded.name
        else:
            spec = {"kind": "remote", "ip": vm_ip, "port": int(vm_port), "file": vm_file}
            text, label = load_source(spec)
    except SourceError as exc:
        st.sidebar.error(str(exc))
    else:
        drop_cached_errors()
        st.session_state.update(
            log_text=text,
            source=label,
            source_spec=spec,
            loaded_at=now_hms(),
            prev_total=None,
            last_change=None,
            just_loaded=True,
        )

# ---- First run of a new browser session (e.g. after F5): restore from the URL ---
if "restore_done" not in st.session_state:
    st.session_state["restore_done"] = True
    if url_spec and "log_text" not in st.session_state and not run:
        try:
            text, label = load_source(url_spec)
        except SourceError as exc:
            # Keep the source so Live Auto-Refresh keeps retrying until the VM is back.
            st.session_state.update(source_spec=url_spec, loaded_at="-")
            st.sidebar.warning(f"Could not restore the last source yet: {exc}")
        else:
            st.session_state.update(
                log_text=text,
                source=label,
                source_spec=url_spec,
                loaded_at=now_hms(),
                prev_total=None,
                last_change=None,
                just_loaded=True,
            )

# ---- Keep the URL in sync so the next reload / bookmark restores this view ----
current_spec = st.session_state.get("source_spec")
desired_params: dict[str, str] = {}
if current_spec and current_spec["kind"] in ("file", "remote"):
    desired_params.update(spec_to_params(current_spec))
    if auto_refresh:
        desired_params.update(live="1", every=str(refresh_interval))
if threshold != DEFAULT_THRESHOLD:
    desired_params["t"] = str(threshold)
if st.query_params.to_dict() != desired_params:
    st.query_params.from_dict(desired_params)

source_spec: dict[str, Any] | None = st.session_state.get("source_spec")
live_active =bool(auto_refresh and source_spec and source_spec["kind"] in ("file", "remote"))
run_every = refresh_interval if live_active else None

# ---- Header ------------------------------------------------------------------
st.markdown(
    '<p class="hero-title">🛡️ SSH Threat Analyzer</p>'
    '<p class="hero-sub">Detects SSH brute-force attempts in auth logs and enriches each attacking IP '
    "with AbuseIPDB threat intelligence. Works with external logs and local Kali / VM lab traffic.</p>",
    unsafe_allow_html=True,
)

tab_overview, tab_lookup, tab_raw = st.tabs(["📊 Threat Overview", "🔎 Single IP Lookup", "📜 Raw Log Viewer"])


def refresh_live_source() -> str | None:
    """Re-read the stored source. Returns a warning message instead of raising."""
    try:
        text, label = load_source(source_spec)
    except SourceError as exc:
        if st.session_state.get("log_text") is None:
            return f"Waiting for the log source: {exc} Retrying every {refresh_interval}s."
        return f"Live refresh failed: {exc} Showing data from {st.session_state.get('loaded_at')}; retrying in {refresh_interval}s."
    st.session_state.update(log_text=text, source=label, loaded_at=now_hms())
    return None


def render_live_bar(log_total: int, delta: int | None) -> None:
    loaded_at = html.escape(str(st.session_state.get("loaded_at", "-")))
    source = html.escape(str(st.session_state.get("source", "")))
    if live_active:
        state = f'<span class="live-state"><span class="live-dot"></span>LIVE</span><span class="live-muted">every {refresh_interval}s</span>'
        css = "live-bar live-on"
    else:
        state = '<span class="live-state"><span class="live-dot"></span>SNAPSHOT</span>'
        css = "live-bar live-off"

    if delta:
        change = f'<span class="live-up">▲ +{delta} failed attempt{"s" if delta != 1 else ""} since last refresh</span>'
    else:
        last = st.session_state.get("last_change")
        change = (
            f'<span class="live-muted">No new attempts · last change +{last[0]} at {html.escape(last[1])}</span>'
            if last
            else '<span class="live-muted">No new attempts</span>'
        )

    st.markdown(
        f'<div class="{css}">{state}'
        f"<span>🕒 Last updated <b>{loaded_at}</b></span>"
        f"<span>Σ <b>{log_total}</b> failed attempts in log</span>"
        f"{change}"
        f'<span class="live-muted">📄 {source}</span></div>',
        unsafe_allow_html=True,
    )


@st.fragment(run_every=run_every)
def threat_overview() -> None:
    just_loaded = st.session_state.pop("just_loaded", False)  # the button already fetched in this run
    warning = refresh_live_source() if live_active and not just_loaded else None
    log_text: str | None = st.session_state.get("log_text")
    if log_text is None:
        if warning:  # restoring after a reload while the VM is unreachable: keep retrying
            st.warning(warning)
        else:
            st.info(
                "Choose a log source in the sidebar and click **Analyze Logs** (or **Fetch & Analyze** for your Kali VM)."
            )
        return

    # Total across ALL IPs (even below threshold), used for the live change indicator.
    log_total = sum(parse_log(log_text, 1, public_only).values())
    previous = st.session_state.get("prev_total")
    delta = None if previous is None else log_total - previous
    st.session_state["prev_total"] = log_total
    if delta and delta > 0:
        st.session_state["last_change"] = (delta, st.session_state.get("loaded_at", now_hms()))

    render_live_bar(log_total, delta if delta and delta > 0 else None)
    if warning:
        st.warning(warning)

    suspicious = parse_log(log_text, threshold, public_only)
    skipped_text = skip_note(parse_skipped(log_text, threshold, public_only), public_only)
    if not suspicious:
        what = "public IPs" if public_only else "IPs"
        st.info(f"0 {what} flagged at {threshold}+ failed attempts" + (f" ({skipped_text})." if skipped_text else ". Lower the threshold to see more."))
        return
    if skipped_text:
        st.caption(skipped_text)

    results_by_ip, key_error = lookup(list(suspicious))
    if key_error:
        st.warning(f"{key_error} Internal / lab IPs are still classified; public IPs need the key.")

    rows = [{"failed_attempts": attempts, **results_by_ip[ip]} for ip, attempts in suspicious.items()]
    df = pd.DataFrame(rows)
    df["group"] = df["status"].map(status_group)

    mask = df["group"].isin(status_filter)
    if ip_search.strip():
        mask &= df["ip"].str.contains(ip_search.strip(), regex=False)
    view = df[mask]

    k1, k2, k3, k4 = st.columns(4)
    kpi(k1, "kpi_flagged", "Flagged IPs", len(view))
    kpi(k2, "kpi_malicious", "Malicious IPs", int((view["group"] == "Malicious").sum()))
    kpi(k3, "kpi_internal", "Internal / Lab IPs", int((view["group"] == INTERNAL_STATUS).sum()))
    kpi(k4, "kpi_attempts", "Total Failed Attempts", int(view["failed_attempts"].sum()))

    if view.empty:
        st.info(f"{len(df)} IP(s) were flagged, but none match the current filters.")
        return

    st.markdown("#### Flagged IP addresses")
    table = view[[key for _, key in COLUMNS]].rename(columns={key: label for label, key in COLUMNS})
    st.dataframe(
        table.style.map(style_status, subset=["Status"]),
        hide_index=True,
        width="stretch",
        column_config={
            "Abuse Score": st.column_config.ProgressColumn("Abuse Score", min_value=0, max_value=100, format="%d"),
            "Failed Attempts": st.column_config.NumberColumn("Failed Attempts", format="%d"),
        },
    )

    if "error" in view:
        for _, row in view[view["error"].notna()].iterrows():
            st.warning(f"{row['ip']}: {row['error']}")

    color_scale = alt.Scale(domain=STATUS_ORDER, range=list(STATUS_COLORS.values()))
    chart_left, chart_right = st.columns([3, 2])
    with chart_left:
        st.markdown("#### Failed attempts by IP")
        bars = (
            alt.Chart(view)
            .mark_bar(cornerRadiusTopLeft=5, cornerRadiusTopRight=5)
            .encode(
                x=alt.X(
                    "ip:N", sort="-y", title=None, axis=alt.Axis(labelAngle=-30), scale=alt.Scale(paddingInner=0.45)
                ),
                y=alt.Y("failed_attempts:Q", title="Failed attempts"),
                color=alt.Color("group:N", scale=color_scale, legend=None),
                tooltip=[
                    alt.Tooltip("ip:N", title="IP"),
                    alt.Tooltip("failed_attempts:Q", title="Failed attempts"),
                    alt.Tooltip("status:N", title="Status"),
                ],
            )
            .properties(height=320)
        )
        st.altair_chart(bars, width="stretch")
    with chart_right:
        st.markdown("#### Status breakdown")
        breakdown = view["group"].value_counts().rename_axis("group").reset_index(name="count")
        donut = (
            alt.Chart(breakdown)
            .mark_arc(innerRadius=70, cornerRadius=4)
            .encode(
                theta=alt.Theta("count:Q"),
                color=alt.Color("group:N", scale=color_scale, legend=alt.Legend(title=None, orient="bottom")),
                tooltip=[alt.Tooltip("group:N", title="Status"), alt.Tooltip("count:Q", title="IPs")],
            )
            .properties(height=320)
        )
        st.altair_chart(donut, width="stretch")

    visible = set(view["ip"])
    st.download_button(
        "⬇️ Download CSV Report",
        data=results_to_csv_bytes([row for row in rows if row["ip"] in visible]),
        file_name="report.csv",
        mime="text/csv",
        type="primary",
        on_click="ignore",
    )


@st.fragment(run_every=run_every)
def raw_log_viewer() -> None:
    log_text: str | None = st.session_state.get("log_text")
    if log_text is None:
        st.info("Load a log first to inspect its raw lines here.")
        return
    lines = log_text.splitlines()
    col_toggle, col_filter = st.columns([1, 2], vertical_alignment="bottom")
    only_failed = col_toggle.toggle("Only failed-login lines", value=False)
    needle = col_filter.text_input("Filter lines", placeholder="e.g. 185.220.101.4 or invalid user")
    shown = [
        line for line in lines if (not only_failed or LogParser.FAILED_MARKER in line) and needle.lower() in line.lower()
    ]
    newest_first = list(reversed(shown))[:MAX_RAW_LINES]
    st.caption(
        f"Newest first · showing {len(newest_first)} of {len(shown)} matching lines ({len(lines)} total)"
        f" · updated {st.session_state.get('loaded_at', '-')}"
    )
    st.code("\n".join(newest_first) or "(no matching lines)", language="text")


# ---- Tab 1: Threat Overview (live fragment) -------------------------------------
with tab_overview:
    threat_overview()

# ---- Tab 2: Single IP Lookup (not refreshed, so typing is never interrupted) -----
with tab_lookup:
    st.markdown("#### Check any IP address")
    st.caption("Enter a real public IP address. It is checked on AbuseIPDB. Fake, reserved and private addresses are never sent.")
    with st.form("single_lookup", border=False):
        col_input, col_button = st.columns([4, 1], vertical_alignment="bottom")
        ip_input = col_input.text_input("IP address", placeholder="Public IP address, e.g. 185.220.101.4")
        submitted = col_button.form_submit_button("Check IP", type="primary", width="stretch")
    if submitted:
        ip_value = ip_input.strip()
        if not ip_value:
            st.session_state.pop("single_result", None)
            st.warning("Enter an IP address.")
        else:
            info = classify_ip(ip_value)
            st.session_state.pop("single_result", None)
            if info.kind == REJECTED:
                st.warning(f"{info.ip + ': ' if info.ip else ''}{info.reason}. Enter a real public IP address "
                           "(nothing was sent to AbuseIPDB).")
            elif info.kind == INTERNAL and public_only:
                st.warning(f"{info.ip} is a private / lab address and AbuseIPDB only knows public IPs. "
                           "Turn off 'Real Public IPs Only' in the sidebar to classify it as an Internal IP.")
            else:
                result, key_error = lookup([info.ip])
                st.session_state["single_result"] = result[info.ip]
                if key_error:
                    st.warning(key_error)

    single = st.session_state.get("single_result")
    if single:
        color = STATUS_COLORS[status_group(str(single["status"]))]
        st.markdown(
            f'<span class="status-badge" style="color:{color}; background:{color}1f">'
            f"{html.escape(str(single['ip']))} · {html.escape(str(single['status']))}</span>",
            unsafe_allow_html=True,
        )
        st.write("")
        c1, c2, c3, c4 = st.columns(4)

        def show(value: Any) -> Any:
            return "-" if value is None else value

        kpi(c1, "kpi_score", "Abuse Score", show(single.get("abuse_score")))
        kpi(c2, "kpi_country", "Country", show(single.get("country")))
        kpi(c3, "kpi_isp", "ISP", show(single.get("isp")))
        kpi(c4, "kpi_reports", "Total Reports", show(single.get("total_reports")))
        if single.get("error"):
            st.error(single["error"])

# ---- Tab 3: Raw Log Viewer (live fragment) ---------------------------------------
with tab_raw:
    raw_log_viewer()
