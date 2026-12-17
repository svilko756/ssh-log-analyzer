"""One place that decides whether an IP address is real, internal or fake.

Every other module (log_parser, threat_checker, main, the apps) uses classify_ip()
so they all apply exactly the same rule.

    PUBLIC    globally routable internet address (the only kind AbuseIPDB knows)
    INTERNAL  private / loopback lab address: 10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7, 127/8, ::1
    REJECTED  never a real source: invalid text, RFC 5737 / RFC 3849 documentation ranges, reserved,
              multicast, link-local, unspecified (0.0.0.0) and other non-routable "bogon" space
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

PUBLIC = "public"
INTERNAL = "internal"
REJECTED = "rejected"

# Explicit networks. Python's ip.is_private is too broad here: it is also True for the
# documentation ranges and other reserved blocks, which are not "lab" hosts.
_INTERNAL_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in (
        "10.0.0.0/8",      # RFC 1918
        "172.16.0.0/12",   # RFC 1918 (includes Hyper-V / WSL 172.2x.x.x)
        "192.168.0.0/16",  # RFC 1918
        "100.64.0.0/10",   # carrier-grade NAT / Tailscale
        "fc00::/7",        # IPv6 unique local
    )
)
_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")  # RFC 5737 / RFC 3849
)


@dataclass(frozen=True)
class IPClass:
    kind: str            # PUBLIC, INTERNAL or REJECTED
    ip: str | None       # canonical text form, None if the input was not an IP at all
    reason: str          # short human-readable explanation


def classify_ip(value: Any) -> IPClass:
    """Classify one IP. Whitespace is stripped. Never raises."""
    return _classify_text(str(value if value is not None else "").strip())


@lru_cache(maxsize=65536)  # the same IPs are classified again on every live refresh
def _classify_text(text: str) -> IPClass:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return IPClass(REJECTED, None, f"'{text or '(empty)'}' is not a valid IP address")
    canonical = str(ip)

    if ip.is_unspecified:
        return IPClass(REJECTED, canonical, "unspecified address")
    if any(ip in net for net in _DOCUMENTATION_NETWORKS):
        rfc = "RFC 5737" if ip.version == 4 else "RFC 3849"
        return IPClass(REJECTED, canonical, f"documentation / test range ({rfc}), not a real internet host")
    if ip.is_multicast:
        return IPClass(REJECTED, canonical, "multicast address")
    if ip.is_link_local:
        return IPClass(REJECTED, canonical, "link-local address")
    if ip.is_loopback:  # before is_reserved: Python's IPv6 reserved block ::/8 also contains ::1
        return IPClass(INTERNAL, canonical, "private / loopback lab address")
    if ip.is_reserved:
        return IPClass(REJECTED, canonical, "reserved address")
    if any(ip in net for net in _INTERNAL_NETWORKS):
        return IPClass(INTERNAL, canonical, "private / loopback lab address")
    if ip.is_global:
        return IPClass(PUBLIC, canonical, "public internet address")
    return IPClass(REJECTED, canonical, "non-routable address")


def is_real_public_ip(value: Any) -> bool:
    """True only for a real, globally routable internet address (the only kind sent to AbuseIPDB).
    Private, loopback, RFC 5737 / 3849 documentation, reserved, multicast, link-local and malformed
    input are all False."""
    return classify_ip(value).kind == PUBLIC
