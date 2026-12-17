"""Shared helpers for the test suite: project path, sample log lines, fake HTTP responses."""

from __future__ import annotations

import sys
from pathlib import Path
from unittest import mock

PROJECT = Path(__file__).resolve().parent.parent
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

# Real, globally routable addresses (never contacted: every HTTP call is mocked).
PUB1, PUB2, PUB3 = "185.220.101.4", "45.155.205.233", "91.240.118.172"


def failed(ip: str, user: str = "root", port: int = 4000, ts: str = "Dec 16 10:00:00", invalid: bool = False) -> str:
    who = f"invalid user {user}" if invalid else user
    return f"{ts} kali sshd[100]: Failed password for {who} from {ip} port {port} ssh2"


def accepted(ip: str, user: str = "kali", method: str = "password", port: int = 5000, ts: str = "Dec 16 10:05:00") -> str:
    suffix = ": ED25519 SHA256:abc123" if method == "publickey" else ""
    return f"{ts} kali sshd[200]: Accepted {method} for {user} from {ip} port {port} ssh2{suffix}"


def ufw(src: str, dpt: int, i: int = 0, tag: str = "[UFW BLOCK]", dst: str = "172.26.212.118", proto: str = "TCP") -> str:
    return (f"Dec 16 11:00:{i % 60:02d} kali kernel: [ 1234.{i:03d}] {tag} IN=eth0 OUT= MAC=00:15:5d:01 SRC={src} DST={dst} "
            f"LEN=44 TTL=50 ID={500 + i} PROTO={proto} SPT={40000 + i} DPT={dpt} WINDOW=1024 RES=0x00 SYN URGP=0")


def http_response(status: int = 200, payload: dict | None = None, headers: dict | None = None) -> mock.Mock:
    response = mock.Mock()
    response.status_code = status
    response.headers = headers or {}
    response.reason = "test"
    response.json.return_value = payload if payload is not None else {}
    return response


def abuse_payload(score: int, country: str = "DE", isp: str = "Example ISP", reports: int = 7) -> dict:
    return {"data": {"abuseConfidenceScore": score, "countryCode": country, "isp": isp, "totalReports": reports}}
