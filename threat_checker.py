"""Check IP reputation against the AbuseIPDB v2 API."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Callable

import requests
from dotenv import load_dotenv

from ip_utils import INTERNAL, classify_ip, is_real_public_ip

API_URL = "https://api.abuseipdb.com/api/v2/check"
ENV_VAR = "ABUSEIPDB_API_KEY"

MALICIOUS_THRESHOLD = 50
SUSPICIOUS_THRESHOLD = 10

INTERNAL_STATUS = "Internal IP"
INVALID_STATUS = "Invalid IP"   # not an IP, or a fake / non-routable one (documentation, reserved, multicast ...)
ERROR_STATUS = "Error"


class ThreatChecker:
    """Looks up IP addresses on AbuseIPDB and returns a clean result dict.

    check_ip() never raises for API or network problems: it returns a result
    whose status is "Error" (or "Invalid IP") so one bad lookup cannot stop a
    batch of checks.
    """

    def __init__(self, api_key: str | None = None, timeout: float = 10.0, max_age_days: int = 90) -> None:
        # Load .env from the project folder, whatever the current directory is.
        # Real environment variables take precedence over the .env file.
        load_dotenv(Path(__file__).with_name(".env"))
        key = api_key if api_key is not None else os.getenv(ENV_VAR, "")
        key = key.strip()
        if not key or key == "your_api_key_here":
            raise ValueError(
                f"{ENV_VAR} is missing or empty. Copy .env.example to .env and add your AbuseIPDB key."
            )

        self.timeout = timeout
        self.max_age_days = max_age_days
        self._session = requests.Session()
        self._session.headers.update({"Key": key, "Accept": "application/json"})

    def __repr__(self) -> str:
        # Never include the API key in repr/log output.
        return f"ThreatChecker(timeout={self.timeout}, max_age_days={self.max_age_days})"

    @staticmethod
    def normalize_ip(ip_address: Any) -> str | None:
        """Strip whitespace and validate. Returns the canonical IP string, or None if not an IP."""
        return classify_ip(ip_address).ip

    @staticmethod
    def classify_locally(ip_address: Any) -> dict[str, Any] | None:
        """Results that need no API call (and no API key).

        * invalid text, documentation / test ranges (RFC 5737), reserved, multicast, link-local,
          unspecified and other non-routable addresses -> an "Invalid IP" error result
        * private / loopback lab addresses -> "Internal IP"
        * None for real public IPs, which must be looked up on AbuseIPDB.
        """
        if is_real_public_ip(ip_address):
            return None
        info = classify_ip(ip_address)
        if info.kind == INTERNAL:
            return ThreatChecker.internal_result(info.ip)
        shown = info.ip or str(ip_address).strip() or "(empty)"
        return ThreatChecker.error_result(shown, info.reason, status=INVALID_STATUS)

    @staticmethod
    def internal_result(ip_address: str) -> dict[str, Any]:
        return {
            "ip": ip_address,
            "abuse_score": 0,
            "country": "Local Network",
            "isp": "Internal / VM Lab",
            "total_reports": 0,
            "status": INTERNAL_STATUS,
        }

    @staticmethod
    def classify(score: int) -> str:
        if score >= MALICIOUS_THRESHOLD:
            return "Malicious"
        if score >= SUSPICIOUS_THRESHOLD:
            return "Suspicious"
        return "Low Risk"

    def check_ip(self, ip_address: str) -> dict[str, Any]:
        """Return reputation data for one IP, or an error result. Never raises."""
        local = self.classify_locally(ip_address)
        if local is not None:
            # Invalid / fake / non-routable, or a LAN / VM lab IP: no API call, no quota used.
            return local
        ip_address = self.normalize_ip(ip_address)

        try:
            response = self._session.get(
                API_URL,
                params={"ipAddress": ip_address, "maxAgeInDays": self.max_age_days},
                timeout=self.timeout,
            )
        except requests.Timeout:
            return self.error_result(ip_address, f"request timed out after {self.timeout}s")
        except requests.ConnectionError:
            return self.error_result(ip_address, "network error: could not reach AbuseIPDB")
        except requests.RequestException as exc:
            return self.error_result(ip_address, f"request failed: {type(exc).__name__}")

        if response.status_code == 429:
            result = self.error_result(ip_address, self._describe_http_error(response))
            result["rate_limited"] = True
            result["retry_after"] = self._retry_after(response)
            return result
        if response.status_code != 200:
            result = self.error_result(ip_address, self._describe_http_error(response))
            if response.status_code in (401, 403):
                result["auth_failed"] = True  # every further request would fail the same way
            return result

        try:
            data = response.json()["data"]
            score = int(data["abuseConfidenceScore"])
        except (ValueError, KeyError, TypeError):
            return self.error_result(ip_address, "unexpected response format from AbuseIPDB")

        return {
            "ip": ip_address,
            "abuse_score": score,
            "country": data.get("countryCode") or "N/A",
            "isp": data.get("isp") or "N/A",
            "total_reports": data.get("totalReports", 0),
            "status": self.classify(score),
        }

    @staticmethod
    def _retry_after(response: requests.Response) -> int:
        """Seconds to wait after a 429 (Retry-After header), defaulting to 60."""
        try:
            return max(1, int(float(response.headers.get("Retry-After", "60"))))
        except (TypeError, ValueError):
            return 60

    @staticmethod
    def _describe_http_error(response: requests.Response) -> str:
        code = response.status_code
        if code in (401, 403):
            return f"HTTP {code}: API key rejected - check {ENV_VAR} in .env"
        if code == 429:
            retry = response.headers.get("Retry-After")
            wait = f", retry after {retry}s" if retry else ""
            return f"HTTP 429: daily rate limit reached{wait}"
        # AbuseIPDB error bodies look like {"errors": [{"detail": "..."}]}
        try:
            detail = response.json()["errors"][0]["detail"]
        except (ValueError, KeyError, IndexError, TypeError):
            detail = response.reason or "unknown error"
        return f"HTTP {code}: {detail}"

    @staticmethod
    def error_result(ip_address: str, message: str, status: str = ERROR_STATUS) -> dict[str, Any]:
        return {
            "ip": ip_address,
            "abuse_score": None,
            "country": "N/A",
            "isp": "N/A",
            "total_reports": None,
            "status": status,
            "error": message,
        }


MAX_PERIMETER_LOOKUPS = 25  # new AbuseIPDB lookups per perimeter analysis (cached IPs are free)


def enrich_findings(
    findings: list[dict[str, Any]],
    lookup: "Callable[[str], dict[str, Any]] | None",
    max_new_lookups: int = MAX_PERIMETER_LOOKUPS,
    is_cached: "Callable[[str], bool]" = lambda _ip: False,
) -> dict[str, int]:
    """Add abuse_score / status / country / isp to firewall findings, in place. Never raises.

    lookup(ip) returns a check_ip()-style result (None = no API available). Flagged findings are
    enriched first; at most max_new_lookups IPs that are not cached yet are sent to AbuseIPDB, so a
    firewall log full of scanners cannot burn the daily quota. Returns {"checked": n, "not_checked": n}.
    """
    stats = {"checked": 0, "not_checked": 0}
    new_lookups = 0
    order = sorted(findings, key=lambda f: (not f.get("flagged"), -int(f.get("count") or 0)))
    for finding in order:
        finding.update({"abuse_score": None, "country": None, "isp": None, "error": None})
        ip = finding.get("lookup_ip")
        if not ip:  # nothing to look up
            finding["status"] = INTERNAL_STATUS if classify_ip(finding.get("source_ip")).kind == INTERNAL else "Not checked"
            continue
        local = ThreatChecker.classify_locally(ip)
        if local is None:
            if lookup is None or (new_lookups >= max_new_lookups and not is_cached(ip)):
                finding["status"] = "Not checked"
                finding["error"] = "no AbuseIPDB key" if lookup is None else f"lookup limit ({max_new_lookups} new IPs per analysis)"
                stats["not_checked"] += 1
                continue
            if not is_cached(ip):
                new_lookups += 1
            local = lookup(ip)
            stats["checked"] += 1
        finding.update({
            "abuse_score": local.get("abuse_score"), "status": local.get("status"),
            "country": local.get("country"), "isp": local.get("isp"), "error": local.get("error"),
        })
    return stats


if __name__ == "__main__":
    test_ips = sys.argv[1:] or ["185.220.101.4", "8.8.8.8"]

    try:
        checker = ThreatChecker()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    for ip in test_ips:
        result = checker.check_ip(ip)
        if "error" in result:
            print(f"{ip:<16} {result['status']}: {result['error']}")
        else:
            print(
                f"{ip:<16} score={result['abuse_score']:<3} status={result['status']:<10} "
                f"country={result['country']:<3} reports={result['total_reports']:<6} isp={result['isp']}"
            )
