"""What "internal" means: to the rules that ask which way traffic goes, and to a brief.

Python's ``is_global`` treats the RFC 5737 documentation ranges the synthetic corpus uses
as non-global, so the rules keep their own explicit list: private, loopback, link-local,
carrier-grade NAT, unspecified, multicast and reserved space. Documentation and TEST-NET
addresses are, deliberately, "external" here.

A network can have public addresses of its own: a rented server has one, and every device of a house
with IPv6. Nothing in an address says whose it is, so the operator names those (``HOME_NETWORKS``),
and every rule is handed them with the window that it judges.
"""

from __future__ import annotations

from collections.abc import Sequence
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network
from typing import Final

INTERNAL_NETWORKS: Final = tuple(
    ip_network(cidr)
    for cidr in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    )
)


type Networks = Sequence[IPv4Network | IPv6Network]


def is_internal(address: str | IPv4Address | IPv6Address, home: Networks = ()) -> bool:
    """Whether an address belongs to the network that is watched. ``home`` are the operator's own
    networks among the public ones."""
    parsed = ip_address(address)
    return any(parsed in network for network in (*INTERNAL_NETWORKS, *home))
