"""IP helpers.

`ipaddress.is_private` is not usable here: it also returns True for the RFC 5737
documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which this lab uses
as its fictional internet. Internal means RFC 1918, loopback, link-local or IPv6 ULA.
"""

import ipaddress
from functools import lru_cache

_INTERNAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
              "::1/128", "fc00::/7", "fe80::/10")
]

# FICTIONAL locations for documentation addresses. Not geolocation data: they exist so
# that "login from a new country" can be demonstrated without a GeoIP database.
SYNTHETIC_GEO = {
    ipaddress.ip_network("192.0.2.0/25"): "TR",
    ipaddress.ip_network("192.0.2.128/25"): "DE",
    ipaddress.ip_network("198.51.100.0/25"): "NL",
    ipaddress.ip_network("198.51.100.128/25"): "BR",
    ipaddress.ip_network("203.0.113.0/25"): "SG",
    ipaddress.ip_network("203.0.113.128/25"): "CA",
}


@lru_cache(maxsize=8192)
def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    # Windows often logs IPv4 clients as ::ffff:10.0.0.5
    return getattr(ip, "ipv4_mapped", None) or ip


@lru_cache(maxsize=8192)
def is_internal(value: str) -> bool:
    ip = parse_ip(value)
    return ip is not None and any(ip.version == n.version and ip in n for n in _INTERNAL)


@lru_cache(maxsize=8192)
def synthetic_country(value: str) -> str | None:
    ip = parse_ip(value)
    if ip is None or ip.version != 4:
        return None
    return next((c for net, c in SYNTHETIC_GEO.items() if ip in net), None)
