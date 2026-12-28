"""Whose word a signature's match is.

Suricata names the two ends of the packet that matched and says whether the client or the server
had sent it. The rules that read matches (D-002 and D-006) ask who called whom, and in two ways
somebody outside can have it written down that a machine inside did what it never has:

- with an answer that nobody had asked for. When something that looks like a name server's answer
  comes to port 53, Suricata takes whoever sent it for the server and the machine at that port for
  the client. Everything that follows between the two is then written down the wrong way round;
- with a packet inside a packet. Suricata opens those (VXLAN, Geneve, Teredo, GRE, IP in IP) and
  names the addresses that it finds inside, which are whatever the sender wrote there.

Such a match says nothing about anybody, and both rules leave it out.
"""

from __future__ import annotations

from collections.abc import Mapping
from ipaddress import ip_address
from types import MappingProxyType
from typing import Final, NamedTuple

from aegisnet.domain.assets import IPAddress
from aegisnet.domain.detectors.addresses import Networks, is_internal
from aegisnet.domain.ports import EventRow

SERVERS_LISTEN_AT: Final[Mapping[str, int]] = MappingProxyType({"dns": 53, "ldap": 389})
"""The protocols whose answers Suricata believes without a question, LDAP since its version 8.
Whoever asks is given a port of their own, so a client at one of these is hardly ever one."""


class Call(NamedTuple):
    """Who opened a conversation, with whom, and at which port of theirs."""

    caller: IPAddress | None
    called: IPAddress | None
    port: int | None


def parse_outer(sender: object, receiver: object) -> tuple[IPAddress, IPAddress] | None:
    """Who had sent the outer packet, and to whom. Anything but two addresses is unknown."""
    if not isinstance(sender, str) or not isinstance(receiver, str):
        return None
    try:
        return ip_address(sender), ip_address(receiver)
    except ValueError:
        return None


def is_an_answer(event: EventRow) -> bool:
    """Whether the server's packet matched, and not the client's."""
    return event.direction == "to_client"


def call_behind(event: EventRow, home: Networks = ()) -> Call | None:
    """Who had called whom, whichever of the two sent the packet that matched. None when the
    record may say what somebody outside wanted it to say."""
    if _turned_round(event) or _brought_in(event, home):
        return None
    if is_an_answer(event):
        return Call(event.dest_ip, event.src_ip, event.src_port)
    return Call(event.src_ip, event.dest_ip, event.dest_port)


def _turned_round(event: EventRow) -> bool:
    """Whether the one that is said to have asked sits where servers listen. Some old name servers
    do ask from there. They are believed when nobody had spoken before them."""
    port = event.dest_port if is_an_answer(event) else event.src_port
    if port is None or port != SERVERS_LISTEN_AT.get(event.app_proto or ""):
        return False
    return is_an_answer(event) or event.pkts_toclient != 0


def _brought_in(event: EventRow, home: Networks) -> bool:
    """Whether the packet came wrapped in one that somebody outside had sent to a machine inside.
    Some providers wrap all the traffic of a house (DS-Lite, 6in4). That goes between two
    addresses of which neither is known as inside, and what it says is believed."""
    if event.wrapped_in is None:
        return False
    sender, receiver = event.wrapped_in
    return not is_internal(sender, home) and is_internal(receiver, home)
