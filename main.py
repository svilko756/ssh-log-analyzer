"""Log Analyzer & Threat Checker - command-line entry point."""

from __future__ import annotations

import argparse
import sys

from rich.console import Console

from log_parser import LogParser
from network_parser import FLAGGED_EVENTS, NetworkParser, PerimeterConfig
from reporter import Reporter
from threat_checker import MAX_PERIMETER_LOOKUPS, ThreatChecker, enrich_findings


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"must be a whole number, got {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1, got {number}")
    return number


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-threat-analyzer",
        description="Detect SSH brute-force attempts in a Linux auth.log and check the attacking IPs on AbuseIPDB.",
        epilog=(
            "Examples:\n"
            "  python main.py -f /var/log/auth.log -t 5 -o report.csv\n"
            "  python main.py -f kali_auth.log --include-private     (lab VM testing)"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-f", "--file",
                        help="path to a real Linux OpenSSH log (/var/log/auth.log, or a copy of it)")
    parser.add_argument(
        "-t", "--threshold", type=positive_int, default=5,
        help="minimum suspicious attempts (failed passwords + probes) to flag an IP (default: 5)",
    )
    parser.add_argument("-o", "--output", default="report.csv", help="CSV report path (default: report.csv)")
    parser.add_argument("--logins-csv", metavar="FILE", help="also save the successful SSH logins to this CSV file")
    perimeter = parser.add_argument_group("firewall / port scan analysis (ufw / iptables)")
    perimeter.add_argument("--perimeter", metavar="LOGFILE", help="analyze a ufw / iptables firewall log (e.g. /var/log/ufw.log)")
    perimeter.add_argument("--perimeter-csv", metavar="FILE", help="save the firewall findings to this CSV file")
    perimeter.add_argument("--port-scan-ports", type=positive_int, default=10, metavar="N",
                           help="distinct destination ports from one source that count as a port scan (default: 10)")
    parser.add_argument(
        "--no-probes", action="store_true",
        help="count failed passwords only. By default non-password probes (invalid-user probes, pre-auth "
             "disconnects / key scanners, max auth attempts exceeded) are counted too, without double counting.",
    )
    parser.add_argument(
        "--include-private", action="store_true",
        help="also analyze private / loopback lab IPs (10.x, 172.16-31.x, 192.168.x, 127.x). "
             "By default only globally routable public IPs are reported. Fake, reserved, multicast and "
             "link-local addresses are always ignored.",
    )
    return parser


def run(args: argparse.Namespace, console: Console) -> int:
    codes = []
    if args.file:
        codes.append(run_ssh(args, console))
    if args.perimeter:
        if args.file:
            console.print()
        codes.append(run_perimeter(args, console))
    return max(codes)


def run_perimeter(args: argparse.Namespace, console: Console) -> int:
    """ufw / iptables firewall log: blocked sources and port scans."""
    config = PerimeterConfig(port_scan_threshold=args.port_scan_ports, public_only=not args.include_private)
    parser = NetworkParser(args.perimeter, config)
    try:
        findings = parser.analyze()
    except FileNotFoundError:
        console.print(f"[red]Error:[/red] firewall log not found: {args.perimeter}")
        return 1
    except OSError as exc:
        console.print(f"[red]Error:[/red] could not read {args.perimeter}: {exc.strerror or exc}")
        return 1
    if not parser.formats:
        console.print(f"[yellow]No ufw / iptables firewall lines recognised in {args.perimeter}.[/yellow]")
        return 0
    skipped = parser.skipped
    note = ""
    if skipped["internal"] or skipped["rejected"]:
        note = (f" ({skipped['internal']} private/lab IP(s) skipped; use --include-private"
                f" \u00b7 {skipped['rejected']} invalid/test/reserved IP(s) ignored)")
    flagged = [f for f in findings if f["event_type"] in FLAGGED_EVENTS]
    console.print(f"Firewall log: {parser.total_events} blocked events \u00b7 {len(findings)} source(s) \u00b7 "
                  f"[bold]{len(flagged)} port scan(s)[/bold]{note}")

    try:
        checker = ThreatChecker()
    except ValueError as exc:
        console.print(f"[yellow]{exc} Public IPs are listed as 'Not checked'.[/yellow]")
        checker = None
    with console.status("Checking perimeter IPs on AbuseIPDB..."):
        stats = enrich_findings(findings, checker.check_ip if checker else None, MAX_PERIMETER_LOOKUPS)
    if stats["not_checked"] and checker:
        console.print(f"[dim]{stats['not_checked']} IP(s) not checked: at most {MAX_PERIMETER_LOOKUPS} new lookups per run.[/dim]")

    shown = flagged + [f for f in findings if f["event_type"] not in FLAGGED_EVENTS][:20]
    reporter = Reporter(console)
    reporter.print_perimeter_table(shown)
    if len(shown) < len(findings):
        console.print(f"[dim]{len(findings) - len(shown)} more low-activity source(s) not shown"
                      + (" (all are in the CSV)." if args.perimeter_csv else "; use --perimeter-csv to save all.") + "[/dim]")
    if args.perimeter_csv:
        try:
            reporter.save_perimeter_to_csv(findings, args.perimeter_csv)
        except OSError as exc:
            console.print(f"[red]Error:[/red] could not write {args.perimeter_csv}: {exc.strerror or exc}")
            return 1
        console.print(f"Firewall findings saved to [bold]{args.perimeter_csv}[/bold]")
    return 0


def run_ssh(args: argparse.Namespace, console: Console) -> int:
    # 1. Parse the log and find brute-force candidates.
    parser = LogParser(args.file, args.threshold, public_only=not args.include_private, include_probes=not args.no_probes)
    try:
        details = parser.get_ip_details()
    except FileNotFoundError:
        console.print(f"[red]Error:[/red] log file not found: {args.file}")
        return 1
    except OSError as exc:
        console.print(f"[red]Error:[/red] could not read {args.file}: {exc.strerror or exc}")
        return 1

    suspicious = {ip: info["failed_attempts"] for ip, info in details.items()}
    reporter = Reporter(console)
    logins = parser.parse_successful_logins()
    skipped = parser.skipped_counts()
    skip_note = ""
    if skipped["internal"] or skipped["rejected"]:
        parts = []
        if skipped["internal"]:
            parts.append(f"{skipped['internal']} private/lab IP(s) skipped; use --include-private to analyze them")
        if skipped["rejected"]:
            parts.append(f"{skipped['rejected']} invalid/test/reserved IP(s) ignored")
        skip_note = " (" + "; ".join(parts) + ")"
    if not suspicious:
        kind = "IP" if args.include_private else "public IP"
        what = "failed passwords" if args.no_probes else "suspicious attempts"
        console.print(
            f"[green]No threats found:[/green] no {kind} reached {args.threshold} {what}{skip_note}. "
            "No report was written."
        )
        console.print()
        return report_logins(logins, args, reporter, console)

    what = "failed passwords" if args.no_probes else "suspicious attempts (failed passwords + probes)"
    console.print(f"Found [bold]{len(suspicious)}[/bold] IP(s) with >= {args.threshold} {what}{skip_note}.")
    breached = [ip for ip, info in details.items() if info["compromised"]]
    if breached:
        console.print(f"[bold red]BREACH ALERT:[/bold red] {', '.join(breached)} logged in successfully after failed passwords.")

    # 2. Enrich each IP with AbuseIPDB reputation data.
    try:
        checker = ThreatChecker()
    except ValueError as exc:
        console.print(f"[red]Error:[/red] {exc}")
        return 1

    results = []
    with console.status("Checking IP reputation on AbuseIPDB...") as status:
        for index, (ip, attempts) in enumerate(suspicious.items(), start=1):
            status.update(f"Checking {ip} ({index}/{len(suspicious)})...")
            info = details[ip]
            results.append({
                "failed_attempts": attempts,
                "compromised": info["compromised"],
                "event_breakdown": info["event_breakdown"],
                "usernames": info["usernames"],
                "first_seen": info["first_seen"],
                "last_seen": info["last_seen"],
                **checker.check_ip(ip),
            })

    # 3. Report.
    reporter.print_table(results)
    try:
        reporter.save_to_csv(results, args.output)
    except OSError as exc:
        console.print(
            f"[red]Error:[/red] could not write {args.output}: {exc.strerror or exc} "
            "(is it open in Excel?)"
        )
        return 1
    console.print(f"Report saved to [bold]{args.output}[/bold]\n")
    return report_logins(logins, args, reporter, console)


def report_logins(logins: list[dict], args: argparse.Namespace, reporter: Reporter, console: Console) -> int:
    """Print the successful SSH logins (and save them if --logins-csv was given). Returns an exit code."""
    if logins:
        risky = sum(1 for login in logins if login["after_failures"])
        reporter.print_logins_table(logins)
        summary = f"{len(logins)} successful SSH login(s)"
        if risky:
            summary += f", [bold red]{risky} after failed attempts from the same IP[/bold red] (possible cracked password)"
        console.print(summary)
    else:
        kind = "" if args.include_private else " from public IPs (use --include-private for lab IPs)"
        console.print(f"No successful SSH logins{kind}.")
    if args.logins_csv:
        try:
            reporter.save_logins_to_csv(logins, args.logins_csv)
        except OSError as exc:
            console.print(f"[red]Error:[/red] could not write {args.logins_csv}: {exc.strerror or exc}")
            return 1
        console.print(f"Successful logins saved to [bold]{args.logins_csv}[/bold]")
    return 0


def main() -> int:
    arg_parser = build_arg_parser()
    args = arg_parser.parse_args()
    if not args.file and not args.perimeter:
        arg_parser.error("give an SSH log with -f/--file and/or a perimeter log with --perimeter")
    console = Console()
    try:
        return run(args, console)
    except KeyboardInterrupt:
        console.print("\n[yellow]Interrupted.[/yellow]")
        return 130


if __name__ == "__main__":
    sys.exit(main())
